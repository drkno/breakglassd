use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use breakglass_proto::{
    canonical_message, canonical_message_v2, decode_base64, encode_base64, encode_hex,
    extract_json_string, format_openssh_p384_pubkey, json_escape, key_id_for_key, sanitize_line,
    sanitize_terminal, Action, KeyAlgorithm, HYBRID_MLDSA65_P384_PK_BYTES, HYBRID_MLDSA65_P384_SIG_BYTES, MLDSA_CONTEXT,
    NONCE_HEX_LEN,
};
use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use scrypt::{scrypt, Params as ScryptParams};
use ssh_key::{LineEnding, PrivateKey};
use zeroize::Zeroize;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const BG_KEY_HEADER: &str = "-----BEGIN BREAKGLASS PRIVATE KEY-----";
const BG_KEY_FOOTER: &str = "-----END BREAKGLASS PRIVATE KEY-----";

enum LoadedSigningKey {
    HybridMlDsa65P384 {
        mldsa: Box<ml_dsa_65::PrivateKey>,
        p384: P384SigningKey,
        kid: String,
    },
    MlDsa65 {
        mldsa: Box<ml_dsa_65::PrivateKey>,
        kid: String,
    },
    EcdsaP384 {
        p384: P384SigningKey,
        kid: String,
    },
    Ed25519 {
        ed: EdSigningKey,
        kid: String,
    },
}

impl LoadedSigningKey {
    fn algorithm(&self) -> KeyAlgorithm {
        match self {
            LoadedSigningKey::HybridMlDsa65P384 { .. } => KeyAlgorithm::HybridMlDsa65P384,
            LoadedSigningKey::MlDsa65 { .. } => KeyAlgorithm::MlDsa65,
            LoadedSigningKey::EcdsaP384 { .. } => KeyAlgorithm::EcdsaP384,
            LoadedSigningKey::Ed25519 { .. } => KeyAlgorithm::Ed25519,
        }
    }

    fn key_id(&self) -> &str {
        match self {
            LoadedSigningKey::HybridMlDsa65P384 { kid, .. }
            | LoadedSigningKey::MlDsa65 { kid, .. }
            | LoadedSigningKey::EcdsaP384 { kid, .. }
            | LoadedSigningKey::Ed25519 { kid, .. } => kid,
        }
    }

    fn sign_request(&self, host: &str, action: Action, nonce: &str) -> Result<String, String> {
        let alg = self.algorithm();
        let nonce_lower = nonce.to_ascii_lowercase();
        let msg = canonical_message_v2(alg, host, action, &nonce_lower);

        match self {
            LoadedSigningKey::HybridMlDsa65P384 { mldsa, p384, kid } => {
                let mut rnd = [0u8; 32];
                getrandom::getrandom(&mut rnd).map_err(|e| format!("getrandom failed: {}", e))?;
                let ml_sig = mldsa
                    .try_sign_with_seed(&rnd, msg.as_bytes(), MLDSA_CONTEXT)
                    .map_err(|e| format!("ML-DSA-65 sign failed: {}", e))?;
                rnd.zeroize();
                let p384_sig: P384Signature = p384.sign(msg.as_bytes());
                let mut combined = Vec::with_capacity(HYBRID_MLDSA65_P384_SIG_BYTES);
                combined.extend_from_slice(&ml_sig);
                combined.extend_from_slice(p384_sig.to_bytes().as_slice());
                Ok(format!(
                    "{{\"action\":\"{}\",\"nonce\":\"{}\",\"alg\":\"{}\",\"kid\":\"{}\",\"sig_b64\":\"{}\"}}",
                    json_escape(action.as_str()),
                    json_escape(nonce),
                    alg.as_str(),
                    kid,
                    encode_base64(&combined)
                ))
            }
            LoadedSigningKey::MlDsa65 { mldsa, kid } => {
                let mut rnd = [0u8; 32];
                getrandom::getrandom(&mut rnd).map_err(|e| format!("getrandom failed: {}", e))?;
                let ml_sig = mldsa
                    .try_sign_with_seed(&rnd, msg.as_bytes(), MLDSA_CONTEXT)
                    .map_err(|e| format!("ML-DSA-65 sign failed: {}", e))?;
                rnd.zeroize();
                Ok(format!(
                    "{{\"action\":\"{}\",\"nonce\":\"{}\",\"alg\":\"{}\",\"kid\":\"{}\",\"sig_b64\":\"{}\"}}",
                    json_escape(action.as_str()),
                    json_escape(nonce),
                    alg.as_str(),
                    kid,
                    encode_base64(&ml_sig)
                ))
            }
            LoadedSigningKey::EcdsaP384 { p384, kid } => {
                let p384_sig: P384Signature = p384.sign(msg.as_bytes());
                Ok(format!(
                    "{{\"action\":\"{}\",\"nonce\":\"{}\",\"alg\":\"{}\",\"kid\":\"{}\",\"sig_b64\":\"{}\"}}",
                    json_escape(action.as_str()),
                    json_escape(nonce),
                    alg.as_str(),
                    kid,
                    encode_base64(p384_sig.to_bytes().as_slice())
                ))
            }
            LoadedSigningKey::Ed25519 { ed, .. } => {
                // Legacy v1 wire format for compatibility with older daemons.
                let v1_msg = canonical_message(host, action, &nonce_lower);
                let sig = ed.sign(v1_msg.as_bytes());
                Ok(format!(
                    "{{\"action\":\"{}\",\"nonce\":\"{}\",\"sig\":\"{}\"}}",
                    json_escape(action.as_str()),
                    json_escape(nonce),
                    encode_hex(&sig.to_bytes())
                ))
            }
        }
    }
}

fn main() {
    if let Err(e) = run() {
        // Errors can quote server responses.
        eprintln!("error: {}", sanitize_terminal(&e));
        std::process::exit(1);
    }
}

fn print_usage() {
    eprintln!(
        "breakglass {}\n\
         Client CLI for breakglassd.\n\n\
         USAGE:\n\
           breakglass health <host:port>   (exits non-zero unless the daemon reports ok)\n\
           breakglass status <host:port> [-k <key_path>] [--expect-host <name>]\n\
           breakglass dmesg <host:port> [-k <key_path>] [--expect-host <name>]\n\
           breakglass reboot <host:port> [-k <key_path>] [--expect-host <name> [--yes]]\n\
           breakglass force-reboot <host:port> [-k <key_path>] [--expect-host <name> [--yes]]\n\
           breakglass keygen [-t mldsa65-p384|mldsa65|p384|ed25519] [-o <path>] [-c <comment>] [--no-passphrase]\n\n\
         DEFAULTS:\n\
           keygen defaults to hybrid post-quantum 'mldsa65-p384' (ML-DSA-65 + ECDSA P-384)\n\
           -k defaults to the first of these in ~/.ssh: id_breakglass_mldsa65_p384, id_breakglass_mldsa65,\n\
             id_breakglass_ecdsa_p384, id_ecdsa_p384, id_ecdsa\n\
           --yes skips the confirmation prompt and requires --expect-host\n\
           reboot runs 'sync-and-reboot'; force-reboot runs 'force-reboot' (skips sync)\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        print_usage();
        return Err("missing subcommand".to_string());
    };

    if cmd == "-h" || cmd == "--help" {
        print_usage();
        return Ok(());
    }

    if cmd == "keygen" {
        return cmd_keygen(args);
    }

    let Some(target) = args.next() else {
        print_usage();
        return Err(format!("missing <host:port> for '{}'", cmd));
    };

    let mut key_path: Option<PathBuf> = None;
    let mut expect_host: Option<String> = None;
    let mut assume_yes = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-k" | "--key" => {
                let p = args.next().ok_or("missing value for --key")?;
                key_path = Some(PathBuf::from(p));
            }
            "--expect-host" => {
                let h = args.next().ok_or("missing value for --expect-host")?;
                expect_host = Some(h);
            }
            "-y" | "--yes" => assume_yes = true,
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => return Err(format!("unknown argument: {}", other)),
        }
    }

    let destructive = matches!(cmd.as_str(), "reboot" | "force-reboot");
    if destructive && assume_yes && expect_host.is_none() {
        // Without it we would sign for whatever hostname the server claims to have.
        return Err("--yes requires --expect-host <name> for reboot commands".to_string());
    }

    let addr = resolve_target(&target)?;

    if cmd == "health" {
        let (status, body) = http_request(addr, "GET", "/health", &[])?;
        if status != 200 {
            return Err(format!("HTTP {}: {}", status, body.trim()));
        }
        print_untrusted(&body);
        if !body.contains("\"ok\":true") {
            return Err(
                "daemon is reachable but not ready (memory not locked, or running with --dry-run)"
                    .to_string(),
            );
        }
        return Ok(());
    }

    let action = match cmd.as_str() {
        "status" => Action::Status,
        "dmesg" => Action::Dmesg,
        "reboot" => Action::SyncAndReboot,
        "force-reboot" => Action::ForceReboot,
        other => return Err(format!("unknown subcommand '{}' (see --help)", other)),
    };

    let key_file = match key_path {
        Some(p) => p,
        None => default_key_path()?,
    };
    let signing_key = load_signing_key(&key_file)?;
    if signing_key.algorithm().is_legacy() {
        eprintln!(
            "WARN: using legacy Ed25519 key '{}' (kid={}); migrate to mldsa65-p384 or p384",
            key_file.display(),
            signing_key.key_id()
        );
    }

    // For destructive actions, inspect target identity and pin it so /v1/challenge
    // cannot return a different hostname (prevents interactive confirmation TOCTOU).
    let mut confirmed_host: Option<String> = None;
    if destructive && !assume_yes {
        let (h_status, health_body) = http_request(addr, "GET", "/health", &[])?;
        if h_status != 200 {
            return Err(format!(
                "health pre-check failed (HTTP {}): {}",
                h_status,
                health_body.trim()
            ));
        }
        let target_host = extract_json_string(&health_body, "host")
            .ok_or_else(|| format!("missing host in /health response: {}", health_body))?;
        check_server_host(&target_host)?;
        if let Some(ref exp) = expect_host {
            if exp != &target_host {
                return Err(format!(
                    "target host mismatch: server reports '{}', expected '{}'",
                    target_host, exp
                ));
            }
        }
        eprint!(
            "Confirm '{}' on '{}' ({})? Type '{}' to proceed: ",
            action.as_str(),
            target_host,
            addr,
            target_host
        );
        io::stderr().flush().ok();
        let mut confirm = String::new();
        io::stdin()
            .read_line(&mut confirm)
            .map_err(|e| format!("failed to read confirmation: {}", e))?;
        if confirm.trim() != target_host {
            return Err("aborted".to_string());
        }
        confirmed_host = Some(target_host);
    }

    // Step 1: Request single-use challenge nonce
    let (ch_status, ch_body) = http_request(addr, "POST", "/v1/challenge", &[])?;
    if ch_status != 200 {
        return Err(format!(
            "challenge failed (HTTP {}): {}",
            ch_status,
            ch_body.trim()
        ));
    }

    let nonce = extract_json_string(&ch_body, "nonce")
        .ok_or_else(|| format!("missing nonce in challenge response: {}", ch_body))?;
    let server_host = extract_json_string(&ch_body, "host")
        .ok_or_else(|| format!("missing host in challenge response: {}", ch_body))?;
    check_server_host(&server_host)?;
    if nonce.len() != NONCE_HEX_LEN || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("server sent a malformed nonce".to_string());
    }

    if let Some(ref confirmed) = confirmed_host {
        if confirmed != &server_host {
            return Err(format!(
                "host changed between /health ('{}') and /v1/challenge ('{}'); aborting",
                confirmed, server_host
            ));
        }
    }
    if let Some(ref exp) = expect_host {
        if exp != &server_host {
            return Err(format!(
                "target host mismatch: server reports '{}', expected '{}'",
                server_host, exp
            ));
        }
    }

    // Step 2: Sign canonical domain-separated payload
    let req_body = signing_key.sign_request(&server_host, action, &nonce)?;

    // Step 3: Execute authenticated action
    let (act_status, act_body) =
        http_request(addr, "POST", "/v1/action", req_body.as_bytes())?;
    if act_status != 200 {
        return Err(format!(
            "action '{}' failed (HTTP {}): {}",
            action.as_str(),
            act_status,
            act_body.trim()
        ));
    }

    print_untrusted(&act_body);
    if destructive && act_body.contains("\"dry_run\":true") {
        eprintln!("WARN: the daemon is running with --dry-run; the host was NOT rebooted");
    }
    Ok(())
}

/// Prints server-supplied text without letting it control the terminal.
fn print_untrusted(text: &str) {
    let _ = io::stdout().write_all(sanitize_terminal(text).as_bytes());
}

/// Rejects hostnames that could disguise themselves in a prompt or in the signed message.
fn check_server_host(host: &str) -> Result<(), String> {
    if host.is_empty() || sanitize_line(host) != host {
        return Err(format!(
            "server reported an unsafe hostname: '{}'",
            sanitize_line(host)
        ));
    }
    Ok(())
}

fn cmd_keygen<I: Iterator<Item = String>>(mut args: I) -> Result<(), String> {
    let mut key_type = KeyAlgorithm::HybridMlDsa65P384;
    let mut out_path: Option<PathBuf> = None;
    let mut comment = "breakglass".to_string();
    let mut no_passphrase = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-t" | "--type" => {
                let t = args.next().ok_or("missing value for --type")?;
                key_type = match t.as_str() {
                    "mldsa65-p384" | "bg-mldsa65-p384" | "hybrid" => {
                        KeyAlgorithm::HybridMlDsa65P384
                    }
                    "mldsa65" | "bg-mldsa65" => KeyAlgorithm::MlDsa65,
                    "p384" | "ecdsa-p384" | "ecdsa-sha2-nistp384" => KeyAlgorithm::EcdsaP384,
                    "ed25519" | "ssh-ed25519" => KeyAlgorithm::Ed25519,
                    other => {
                        return Err(format!(
                            "unknown key type '{}' (expected: mldsa65-p384, mldsa65, p384, ed25519)",
                            other
                        ))
                    }
                };
            }
            "-o" | "--output" => {
                let p = args.next().ok_or("missing value for --output")?;
                out_path = Some(PathBuf::from(p));
            }
            "-c" | "--comment" => {
                comment = args.next().ok_or("missing value for --comment")?;
            }
            "--no-passphrase" => no_passphrase = true,
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => return Err(format!("unknown keygen argument: {}", other)),
        }
    }

    let default_name = match key_type {
        KeyAlgorithm::HybridMlDsa65P384 => ".ssh/id_breakglass_mldsa65_p384",
        KeyAlgorithm::MlDsa65 => ".ssh/id_breakglass_mldsa65",
        KeyAlgorithm::EcdsaP384 => ".ssh/id_breakglass_ecdsa_p384",
        KeyAlgorithm::Ed25519 => ".ssh/id_breakglass_ed25519",
    };

    let path = match out_path {
        Some(p) => p,
        None => {
            let home = std::env::var("HOME").map_err(|_| "HOME env var not set")?;
            PathBuf::from(home).join(default_name)
        }
    };

    let pub_path = PathBuf::from(format!("{}.pub", path.display()));
    for p in [&path, &pub_path] {
        if p.exists() {
            return Err(format!(
                "refusing to overwrite existing file '{}'",
                p.display()
            ));
        }
    }

    let mut passphrase: Option<String> = None;
    if !no_passphrase {
        let mut pw1 = rpassword::prompt_password("Enter passphrase (empty for none): ")
            .map_err(|e| format!("failed to read passphrase: {}", e))?;
        if !pw1.is_empty() {
            let mut pw2 = rpassword::prompt_password("Confirm passphrase: ")
                .map_err(|e| format!("failed to read passphrase: {}", e))?;
            if pw1 != pw2 {
                pw1.zeroize();
                pw2.zeroize();
                return Err("passphrases do not match".to_string());
            }
            pw2.zeroize();
            passphrase = Some(pw1);
        }
    }

    let (mut priv_pem, pub_line) = match key_type {
        KeyAlgorithm::HybridMlDsa65P384 => {
            let mut mldsa_seed = [0u8; 32];
            getrandom::getrandom(&mut mldsa_seed)
                .map_err(|e| format!("getrandom failed: {}", e))?;
            let (ml_pk, _ml_sk) = ml_dsa_65::KG::keygen_from_seed(&mldsa_seed);

            let p384_sk = generate_p384_signing_key()?;
            let mut p384_scalar = p384_sk.to_bytes();
            let p384_point = p384_sk.verifying_key().to_sec1_point(false);

            let mut secret_material = Vec::with_capacity(32 + 48);
            secret_material.extend_from_slice(&mldsa_seed);
            secret_material.extend_from_slice(p384_scalar.as_slice());
            mldsa_seed.zeroize();
            p384_scalar.zeroize();

            let mut combined_pk = Vec::with_capacity(HYBRID_MLDSA65_P384_PK_BYTES);
            combined_pk.extend_from_slice(&ml_pk.into_bytes());
            combined_pk.extend_from_slice(p384_point.as_bytes());
            let pub_line = format!(
                "bg-mldsa65-p384 {} {}",
                encode_base64(&combined_pk),
                comment
            );
            let pem = encode_bg_private_key(
                KeyAlgorithm::HybridMlDsa65P384,
                &secret_material,
                passphrase.as_deref(),
            )?;
            secret_material.zeroize();
            (pem, pub_line)
        }
        KeyAlgorithm::MlDsa65 => {
            let mut mldsa_seed = [0u8; 32];
            getrandom::getrandom(&mut mldsa_seed)
                .map_err(|e| format!("getrandom failed: {}", e))?;
            let (ml_pk, _ml_sk) = ml_dsa_65::KG::keygen_from_seed(&mldsa_seed);
            let pub_line = format!(
                "bg-mldsa65 {} {}",
                encode_base64(&ml_pk.into_bytes()),
                comment
            );
            let pem = encode_bg_private_key(
                KeyAlgorithm::MlDsa65,
                &mldsa_seed,
                passphrase.as_deref(),
            )?;
            mldsa_seed.zeroize();
            (pem, pub_line)
        }
        KeyAlgorithm::EcdsaP384 => {
            let p384_sk = generate_p384_signing_key()?;
            let mut scalar = p384_sk.to_bytes();
            let secret_key = p384::SecretKey::from_slice(scalar.as_slice())
                .map_err(|e| format!("invalid P-384 secret key: {}", e))?;
            scalar.zeroize();
            let ec_kp = ssh_key::private::EcdsaKeypair::NistP384 {
                public: p384_sk.verifying_key().to_sec1_point(false),
                private: ssh_key::private::EcdsaPrivateKey::<48>::from(secret_key),
            };
            let mut priv_key =
                PrivateKey::new(ssh_key::private::KeypairData::Ecdsa(ec_kp), comment.as_str())
                    .map_err(|e| format!("failed to construct ssh P-384 key: {}", e))?;
            if let Some(ref pw) = passphrase {
                let mut rng = GetrandomRng;
                priv_key = priv_key
                    .encrypt(&mut rng, pw.as_bytes())
                    .map_err(|e| format!("failed to encrypt private key: {}", e))?;
            }
            let pub_line = format_openssh_p384_pubkey(
                p384_sk.verifying_key().to_sec1_point(false).as_bytes(),
                &comment,
            );
            let pem = priv_key
                .to_openssh(LineEnding::LF)
                .map_err(|e| format!("failed to encode private key: {}", e))?
                .to_string();
            (pem, pub_line)
        }
        KeyAlgorithm::Ed25519 => {
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).map_err(|e| format!("getrandom failed: {}", e))?;
            let ed_kp = ssh_key::private::Ed25519Keypair::from_seed(&seed);
            seed.zeroize();
            let mut priv_key =
                PrivateKey::new(ssh_key::private::KeypairData::Ed25519(ed_kp), comment.as_str())
                    .map_err(|e| format!("failed to construct ssh key: {}", e))?;
            if let Some(ref pw) = passphrase {
                let mut rng = GetrandomRng;
                priv_key = priv_key
                    .encrypt(&mut rng, pw.as_bytes())
                    .map_err(|e| format!("failed to encrypt private key: {}", e))?;
            }
            let pub_line = priv_key
                .public_key()
                .to_openssh()
                .map_err(|e| format!("failed to encode public key: {}", e))?;
            let pem = priv_key
                .to_openssh(LineEnding::LF)
                .map_err(|e| format!("failed to encode private key: {}", e))?
                .to_string();
            (pem, pub_line)
        }
    };

    if let Some(mut pw) = passphrase {
        pw.zeroize();
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create '{}': {}", parent.display(), e))?;
        }
    }

    write_new_file(&path, priv_pem.as_bytes(), 0o600)?;
    priv_pem.zeroize();
    write_new_file(&pub_path, format!("{}\n", pub_line).as_bytes(), 0o644)?;

    println!("Algorithm:   {}", key_type.as_str());
    println!("Private key: {}", path.display());
    println!("Public key:  {}", pub_path.display());
    println!("\nAdd this line to breakglassd authorized_keys:\n{}", pub_line);
    Ok(())
}

fn generate_p384_signing_key() -> Result<P384SigningKey, String> {
    let mut bytes = [0u8; 48];
    for _ in 0..32 {
        getrandom::getrandom(&mut bytes).map_err(|e| format!("getrandom failed: {}", e))?;
        if let Ok(sk) = P384SigningKey::from_slice(&bytes) {
            bytes.zeroize();
            return Ok(sk);
        }
    }
    bytes.zeroize();
    Err("failed to generate valid P-384 signing key".to_string())
}

/// Encodes a compact breakglass PQ/hybrid private key file (seed-based, optionally
/// encrypted with scrypt N=2^15 r=8 p=1 + AES-256-GCM).
fn encode_bg_private_key(
    alg: KeyAlgorithm,
    secret_bytes: &[u8],
    passphrase: Option<&str>,
) -> Result<String, String> {
    let body = if let Some(pw) = passphrase {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        getrandom::getrandom(&mut salt).map_err(|e| format!("getrandom failed: {}", e))?;
        getrandom::getrandom(&mut nonce_bytes).map_err(|e| format!("getrandom failed: {}", e))?;

        let mut derived_key = [0u8; 32];
        let params = ScryptParams::new(15, 8, 1)
            .map_err(|e| format!("invalid scrypt params: {}", e))?;
        scrypt(pw.as_bytes(), &salt, &params, &mut derived_key)
            .map_err(|e| format!("scrypt failed: {}", e))?;

        let cipher = Aes256Gcm::new_from_slice(&derived_key)
            .map_err(|e| format!("aes-gcm init failed: {}", e))?;
        derived_key.zeroize();

        let ct = cipher
            .encrypt(&Nonce::from(nonce_bytes), secret_bytes)
            .map_err(|_| "aes-gcm encrypt failed".to_string())?;

        format!(
            "{{\"v\":1,\"alg\":\"{}\",\"kdf\":\"scrypt-15-8-1\",\"salt\":\"{}\",\"nonce\":\"{}\",\"ct\":\"{}\"}}",
            alg.as_str(),
            encode_base64(&salt),
            encode_base64(&nonce_bytes),
            encode_base64(&ct)
        )
    } else {
        format!(
            "{{\"v\":1,\"alg\":\"{}\",\"kdf\":\"none\",\"raw\":\"{}\"}}",
            alg.as_str(),
            encode_base64(secret_bytes)
        )
    };

    Ok(format!(
        "{}\n{}\n{}\n",
        BG_KEY_HEADER,
        encode_base64(body.as_bytes()),
        BG_KEY_FOOTER
    ))
}

fn load_bg_private_key(path: &Path, text: &str) -> Result<LoadedSigningKey, String> {
    let b64_lines: String = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != BG_KEY_HEADER && *l != BG_KEY_FOOTER)
        .collect();
    let json_bytes = decode_base64(&b64_lines)?;
    let json_str = std::str::from_utf8(&json_bytes)
        .map_err(|_| format!("invalid UTF-8 inside '{}'", path.display()))?;

    let alg_str = extract_json_string(json_str, "alg")
        .ok_or_else(|| format!("missing alg in '{}'", path.display()))?;
    let alg = KeyAlgorithm::from_name(&alg_str)
        .ok_or_else(|| format!("unsupported alg '{}' in '{}'", alg_str, path.display()))?;
    let kdf = extract_json_string(json_str, "kdf")
        .ok_or_else(|| format!("missing kdf in '{}'", path.display()))?;

    let mut secret_bytes = match kdf.as_str() {
        "none" => {
            let raw_b64 = extract_json_string(json_str, "raw")
                .ok_or_else(|| format!("missing raw key material in '{}'", path.display()))?;
            decode_base64(&raw_b64)?
        }
        "scrypt-15-8-1" => {
            let salt = decode_base64(
                &extract_json_string(json_str, "salt")
                    .ok_or_else(|| "missing salt".to_string())?,
            )?;
            let nonce_bytes = decode_base64(
                &extract_json_string(json_str, "nonce")
                    .ok_or_else(|| "missing nonce".to_string())?,
            )?;
            let ct = decode_base64(
                &extract_json_string(json_str, "ct").ok_or_else(|| "missing ct".to_string())?,
            )?;
            let nonce_bytes: [u8; 12] = nonce_bytes
                .try_into()
                .map_err(|_| "invalid AES-GCM nonce length".to_string())?;
            let prompt = format!("Enter passphrase for '{}': ", path.display());
            let mut pw = rpassword::prompt_password(prompt)
                .map_err(|e| format!("failed to read passphrase: {}", e))?;

            let mut derived_key = [0u8; 32];
            let params = ScryptParams::new(15, 8, 1)
                .map_err(|e| format!("invalid scrypt params: {}", e))?;
            let scrypt_res = scrypt(pw.as_bytes(), &salt, &params, &mut derived_key);
            pw.zeroize();
            scrypt_res.map_err(|e| format!("scrypt failed: {}", e))?;

            let cipher = Aes256Gcm::new_from_slice(&derived_key)
                .map_err(|e| format!("aes-gcm init failed: {}", e))?;
            derived_key.zeroize();

            cipher
                .decrypt(&Nonce::from(nonce_bytes), ct.as_slice())
                .map_err(|_| "failed to decrypt breakglass key (wrong passphrase?)".to_string())?
        }
        other => return Err(format!("unsupported kdf '{}'", other)),
    };

    let loaded = match alg {
        KeyAlgorithm::HybridMlDsa65P384 => {
            if secret_bytes.len() != 32 + 48 {
                secret_bytes.zeroize();
                return Err("invalid hybrid secret material length".to_string());
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&secret_bytes[..32]);
            let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            seed.zeroize();
            let p384_sk = P384SigningKey::from_slice(&secret_bytes[32..80])
                .map_err(|e| format!("invalid P-384 key material: {}", e))?;
            let mut combined_pk = Vec::with_capacity(HYBRID_MLDSA65_P384_PK_BYTES);
            combined_pk.extend_from_slice(&ml_pk.into_bytes());
            combined_pk.extend_from_slice(p384_sk.verifying_key().to_sec1_point(false).as_bytes());
            let kid = key_id_for_key(KeyAlgorithm::HybridMlDsa65P384, &combined_pk);
            LoadedSigningKey::HybridMlDsa65P384 {
                mldsa: Box::new(ml_sk),
                p384: p384_sk,
                kid,
            }
        }
        KeyAlgorithm::MlDsa65 => {
            if secret_bytes.len() != 32 {
                secret_bytes.zeroize();
                return Err("invalid ML-DSA-65 seed length".to_string());
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&secret_bytes[..32]);
            let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            seed.zeroize();
            let kid = key_id_for_key(KeyAlgorithm::MlDsa65, &ml_pk.into_bytes());
            LoadedSigningKey::MlDsa65 {
                mldsa: Box::new(ml_sk),
                kid,
            }
        }
        other => {
            secret_bytes.zeroize();
            return Err(format!(
                "unexpected algorithm '{}' in breakglass key file",
                other.as_str()
            ));
        }
    };
    secret_bytes.zeroize();
    Ok(loaded)
}

fn load_signing_key(path: &Path) -> Result<LoadedSigningKey, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read private key '{}': {}", path.display(), e))?;
    if text.contains(BG_KEY_HEADER) {
        return load_bg_private_key(path, &text);
    }

    let mut key = PrivateKey::from_openssh(&text)
        .map_err(|e| format!("failed to parse OpenSSH private key '{}': {}", path.display(), e))?;

    if key.is_encrypted() {
        let prompt = format!("Enter passphrase for '{}': ", path.display());
        let mut pw = rpassword::prompt_password(prompt)
            .map_err(|e| format!("failed to read passphrase: {}", e))?;
        let decrypted = key.decrypt(pw.as_bytes());
        pw.zeroize();
        key = decrypted.map_err(|e| format!("failed to decrypt key: {}", e))?;
    }

    match key.key_data() {
        ssh_key::private::KeypairData::Ecdsa(ssh_key::private::EcdsaKeypair::NistP384 {
            private,
            ..
        }) => {
            let p384 = P384SigningKey::from_slice(private.as_slice())
                .map_err(|e| format!("invalid P-384 private key: {}", e))?;
            let point = p384.verifying_key().to_sec1_point(false);
            let kid = key_id_for_key(KeyAlgorithm::EcdsaP384, point.as_bytes());
            Ok(LoadedSigningKey::EcdsaP384 { p384, kid })
        }
        ssh_key::private::KeypairData::Ed25519(ed) => {
            let mut seed = ed.private.to_bytes();
            let signing_key = EdSigningKey::from_bytes(&seed);
            seed.zeroize();
            let kid = key_id_for_key(KeyAlgorithm::Ed25519, signing_key.verifying_key().as_bytes());
            Ok(LoadedSigningKey::Ed25519 {
                ed: signing_key,
                kid,
            })
        }
        _ => Err(format!(
            "'{}' is not a supported key type (supported: bg-mldsa65-p384, bg-mldsa65, ecdsa-sha2-nistp384, ssh-ed25519)",
            path.display()
        )),
    }
}

/// Creates a file with the given Unix mode; fails if it already exists.
fn write_new_file(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed to create '{}': {}", path.display(), e))?;
    f.write_all(data)
        .map_err(|e| format!("failed to write '{}': {}", path.display(), e))
}

fn default_key_path() -> Result<PathBuf, String> {
    let home = std::env::var("HOME").map_err(|_| "HOME env var not set; pass -k <key_path>")?;
    let home_p = PathBuf::from(home);
    let candidates = [
        ".ssh/id_breakglass_mldsa65_p384",
        ".ssh/id_breakglass_mldsa65",
        ".ssh/id_breakglass_ecdsa_p384",
        ".ssh/id_ecdsa_p384",
        ".ssh/id_ecdsa",
    ];
    for rel in candidates {
        let p = home_p.join(rel);
        if p.exists() {
            return Ok(p);
        }
    }
    Ok(home_p.join(".ssh/id_breakglass_mldsa65_p384"))
}

fn resolve_target(raw: &str) -> Result<SocketAddr, String> {
    if raw.starts_with("https://") {
        return Err(
            "https:// is not supported (breakglassd speaks authenticated HTTP on LAN only; pass host:port or http://host:port)"
                .to_string(),
        );
    }
    let cleaned = raw
        .strip_prefix("http://")
        .unwrap_or(raw)
        .trim_end_matches('/');

    let host_port = if cleaned.contains(':') {
        cleaned.to_string()
    } else {
        format!("{}:9922", cleaned)
    };

    host_port
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve '{}': {}", host_port, e))?
        .next()
        .ok_or_else(|| format!("no address resolved for '{}'", host_port))
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|e| format!("connect {} failed: {}", addr, e))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        method,
        path,
        addr,
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write failed: {}", e))?;

    let mut raw = Vec::new();
    stream
        .take((MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read failed: {}", e))?;
    if raw.len() > MAX_RESPONSE_BYTES {
        return Err(format!(
            "HTTP response exceeded safety limit ({} bytes)",
            MAX_RESPONSE_BYTES
        ));
    }

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response (missing header terminator)".to_string())?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| "non-utf8 HTTP response headers".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: '{}'", status_line))?;
    let body_str = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    Ok((status_code, body_str))
}

struct GetrandomRng;

impl ssh_key::rand_core::TryRng for GetrandomRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::getrandom(dest).expect("OS CSPRNG failed");
        Ok(())
    }
}

impl ssh_key::rand_core::TryCryptoRng for GetrandomRng {}
