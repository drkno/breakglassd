use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use breakglass_proto::{
    canonical_message, canonical_message_v2, encode_base64, encode_hex, extract_json_string,
    format_openssh_p384_pubkey, Action, KeyAlgorithm, HYBRID_MLDSA65_P384_PK_BYTES,
    HYBRID_MLDSA65_P384_SIG_BYTES, MLDSA_CONTEXT,
};
use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn openssh_ed25519_pub(sk: &EdSigningKey, comment: &str) -> String {
    let vk = sk.verifying_key();
    let mut blob = Vec::new();
    let alg = b"ssh-ed25519";
    blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    blob.extend_from_slice(alg);
    blob.extend_from_slice(&(32u32).to_be_bytes());
    blob.extend_from_slice(vk.as_bytes());
    format!("ssh-ed25519 {} {}", encode_base64(&blob), comment)
}

fn http_call(addr: SocketAddr, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        method,
        path,
        addr,
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let code = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (code, String::from_utf8_lossy(&raw[split + 4..]).into_owned())
}

fn spawn_daemon(cfg_path: &std::path::Path, addr: SocketAddr) -> ChildGuard {
    spawn_daemon_with(cfg_path, addr, Stdio::null(), &[])
}

fn spawn_daemon_with(
    cfg_path: &std::path::Path,
    addr: SocketAddr,
    stderr: Stdio,
    extra_args: &[&str],
) -> ChildGuard {
    let bin = env!("CARGO_BIN_EXE_breakglassd");
    let child = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--dry-run",
            "--allow-unlocked",
        ])
        .args(extra_args)
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("spawn breakglassd");
    let guard = ChildGuard(child);

    let deadline = Instant::now() + Duration::from_secs(3);
    while TcpStream::connect(addr).is_err() {
        assert!(Instant::now() < deadline, "breakglassd did not start in time");
        thread::sleep(Duration::from_millis(25));
    }
    guard
}

#[test]
fn end_to_end_pqc_hybrid_p384_and_legacy_rejection() {
    let port = pick_free_port();
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    // Hybrid ML-DSA-65 + P-384 key
    let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x11; 32]);
    let hybrid_p384_sk = P384SigningKey::from_slice(&[0x22; 48]).unwrap();
    let mut combined_pk = Vec::with_capacity(HYBRID_MLDSA65_P384_PK_BYTES);
    combined_pk.extend_from_slice(&ml_pk.into_bytes());
    combined_pk.extend_from_slice(hybrid_p384_sk.verifying_key().to_sec1_point(false).as_bytes());
    let hybrid_pub_line = format!("bg-mldsa65-p384 {} pq@breakglass", encode_base64(&combined_pk));

    // Standalone OpenSSH P-384 key
    let p384_sk = P384SigningKey::from_slice(&[0x33; 48]).unwrap();
    let p384_pub_line = format_openssh_p384_pubkey(
        p384_sk.verifying_key().to_sec1_point(false).as_bytes(),
        "p384@breakglass",
    );

    // Legacy Ed25519 key (must be ignored when allow_legacy_ed25519 is default false)
    let legacy_sk = EdSigningKey::from_bytes(&[0x44; 32]);
    let legacy_pub_line = openssh_ed25519_pub(&legacy_sk, "legacy@breakglass");

    let tmp_dir = std::env::temp_dir().join(format!("breakglassd-e2e-pq-{}", port));
    fs::create_dir_all(&tmp_dir).unwrap();
    let cfg_path = tmp_dir.join("breakglassd.conf");
    fs::write(
        &cfg_path,
        format!(
            "bind = 127.0.0.1:{}\nhost = test-host\nallow = 127.0.0.1/32\nauthorized_key = {}\nauthorized_key = {}\nauthorized_key = {}\nworkers = 2\n",
            port, hybrid_pub_line, p384_pub_line, legacy_pub_line
        ),
    )
    .unwrap();

    let _guard = spawn_daemon(&cfg_path, addr);

    // 1. Health check
    let (code, body) = http_call(addr, "GET", "/health", "");
    assert_eq!(code, 200);
    // A dry-run daemon cannot reboot the host, so it must not claim to be healthy.
    assert!(body.contains("\"ok\":false"));
    assert!(body.contains("\"dry_run\":true"));

    // 2. Hybrid ML-DSA-65 + P-384 status succeeds
    let (code, ch) = http_call(addr, "POST", "/v1/challenge", "");
    assert_eq!(code, 200);
    assert!(ch.contains("bg-mldsa65-p384"));
    assert!(!ch.contains("ssh-ed25519"));
    let nonce = extract_json_string(&ch, "nonce").unwrap();

    let msg = canonical_message_v2(
        KeyAlgorithm::HybridMlDsa65P384,
        "test-host",
        Action::Status,
        &nonce,
    );
    let ml_sig = ml_sk.try_sign_with_seed(&[0u8; 32], msg.as_bytes(), MLDSA_CONTEXT).unwrap();
    let p384_sig: P384Signature = hybrid_p384_sk.sign(msg.as_bytes());
    let mut combined_sig = Vec::with_capacity(HYBRID_MLDSA65_P384_SIG_BYTES);
    combined_sig.extend_from_slice(&ml_sig);
    combined_sig.extend_from_slice(p384_sig.to_bytes().as_slice());

    let payload = format!(
        "{{\"action\":\"status\",\"nonce\":\"{}\",\"alg\":\"bg-mldsa65-p384\",\"sig_b64\":\"{}\"}}",
        nonce,
        encode_base64(&combined_sig)
    );
    let (code, status_body) = http_call(addr, "POST", "/v1/action", &payload);
    assert_eq!(code, 200);
    assert!(status_body.contains("=== breakglassd status (test-host) ==="));

    // Replay MUST fail with 401
    let (code, _) = http_call(addr, "POST", "/v1/action", &payload);
    assert_eq!(code, 401);

    // 3. Standalone P-384 dry-run force-reboot succeeds
    let (code, ch2) = http_call(addr, "POST", "/v1/challenge", "");
    assert_eq!(code, 200);
    let nonce2 = extract_json_string(&ch2, "nonce").unwrap();
    let msg2 = canonical_message_v2(
        KeyAlgorithm::EcdsaP384,
        "test-host",
        Action::ForceReboot,
        &nonce2,
    );
    let sig2: P384Signature = p384_sk.sign(msg2.as_bytes());
    let p384_payload = format!(
        "{{\"action\":\"force-reboot\",\"nonce\":\"{}\",\"alg\":\"ecdsa-sha2-nistp384\",\"sig_b64\":\"{}\"}}",
        nonce2,
        encode_base64(sig2.to_bytes().as_slice())
    );
    let (code, rb_body) = http_call(addr, "POST", "/v1/action", &p384_payload);
    assert_eq!(code, 200);
    assert!(rb_body.contains("\"dry_run\":true"));

    // 4. Legacy v1 Ed25519 MUST be rejected when allow_legacy_ed25519 is false
    let (code, ch3) = http_call(addr, "POST", "/v1/challenge", "");
    assert_eq!(code, 200);
    let nonce3 = extract_json_string(&ch3, "nonce").unwrap();
    let v1_msg = canonical_message("test-host", Action::Status, &nonce3);
    let v1_sig = encode_hex(&legacy_sk.sign(v1_msg.as_bytes()).to_bytes());
    let v1_payload = format!(
        "{{\"action\":\"status\",\"nonce\":\"{}\",\"sig\":\"{}\"}}",
        nonce3, v1_sig
    );
    let (code, _) = http_call(addr, "POST", "/v1/action", &v1_payload);
    assert_eq!(code, 401);

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn end_to_end_legacy_ed25519_opt_in_migration() {
    let port = pick_free_port();
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let good_sk = EdSigningKey::from_bytes(&[0x55; 32]);
    let bad_sk = EdSigningKey::from_bytes(&[0x66; 32]);
    let pub_line = openssh_ed25519_pub(&good_sk, "legacy@breakglass");

    let tmp_dir = std::env::temp_dir().join(format!("breakglassd-e2e-legacy-{}", port));
    fs::create_dir_all(&tmp_dir).unwrap();
    let cfg_path = tmp_dir.join("breakglassd.conf");
    fs::write(
        &cfg_path,
        format!(
            "bind = 127.0.0.1:{}\nhost = test-host\nallow = 127.0.0.1/32\nallow_legacy_ed25519 = true\nauthorized_key = {}\nworkers = 2\n",
            port, pub_line
        ),
    )
    .unwrap();

    let _guard = spawn_daemon(&cfg_path, addr);

    let (code, ch) = http_call(addr, "POST", "/v1/challenge", "");
    assert_eq!(code, 200);
    let nonce = extract_json_string(&ch, "nonce").unwrap();
    let msg = canonical_message("test-host", Action::Status, &nonce);

    // Bad key burns nonce
    let bad_payload = format!(
        "{{\"action\":\"status\",\"nonce\":\"{}\",\"sig\":\"{}\"}}",
        nonce,
        encode_hex(&bad_sk.sign(msg.as_bytes()).to_bytes())
    );
    let (code, _) = http_call(addr, "POST", "/v1/action", &bad_payload);
    assert_eq!(code, 401);

    let burned_payload = format!(
        "{{\"action\":\"status\",\"nonce\":\"{}\",\"sig\":\"{}\"}}",
        nonce,
        encode_hex(&good_sk.sign(msg.as_bytes()).to_bytes())
    );
    let (code, _) = http_call(addr, "POST", "/v1/action", &burned_payload);
    assert_eq!(code, 401);

    // Fresh nonce succeeds with opt-in legacy Ed25519
    let (code, ch2) = http_call(addr, "POST", "/v1/challenge", "");
    assert_eq!(code, 200);
    let nonce2 = extract_json_string(&ch2, "nonce").unwrap();
    let msg2 = canonical_message("test-host", Action::Status, &nonce2);
    let ok_payload = format!(
        "{{\"action\":\"status\",\"nonce\":\"{}\",\"sig\":\"{}\"}}",
        nonce2,
        encode_hex(&good_sk.sign(msg2.as_bytes()).to_bytes())
    );
    let (code, body) = http_call(addr, "POST", "/v1/action", &ok_payload);
    assert_eq!(code, 200);
    assert!(body.contains("=== breakglassd status (test-host) ==="));

    let _ = fs::remove_dir_all(&tmp_dir);
}

/// Writes a config with one P-384 key and returns its path and the daemon's port.
fn simple_config(name: &str, bind_ip: &str, extra: &str) -> (std::path::PathBuf, u16) {
    let port = pick_free_port();
    let sk = P384SigningKey::from_slice(&[0x33; 48]).unwrap();
    let pub_line =
        format_openssh_p384_pubkey(sk.verifying_key().to_sec1_point(false).as_bytes(), "t");
    let path = std::env::temp_dir().join(format!("breakglassd-e2e-{}-{}.conf", name, port));
    fs::write(
        &path,
        format!(
            "bind = {}:{}\nhost = test-host\nallow = 127.0.0.1/32, ::1/128\nauthorized_key = {}\n{}\n",
            bind_ip, port, pub_line, extra
        ),
    )
    .unwrap();
    (path, port)
}

/// An unauthenticated request that makes the daemon log a rejection.
fn rejected_request() -> String {
    format!(
        "{{\"action\":\"status\",\"nonce\":\"{}\",\"alg\":\"ecdsa-sha2-nistp384\",\"sig_b64\":\"AAAA\"}}",
        "00".repeat(32)
    )
}

#[test]
fn survives_stderr_reader_going_away() {
    let (cfg, port) = simple_config("closed", "127.0.0.1", "");
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let mut guard = spawn_daemon_with(&cfg, addr, Stdio::piped(), &[]);
    drop(guard.0.stderr.take());

    for _ in 0..3 {
        assert_eq!(http_call(addr, "POST", "/v1/action", &rejected_request()).0, 401);
    }
    thread::sleep(Duration::from_millis(200));
    assert!(guard.0.try_wait().unwrap().is_none(), "daemon died");
    assert_eq!(http_call(addr, "GET", "/health", "").0, 200);
    let _ = fs::remove_file(cfg);
}

#[cfg(unix)]
#[test]
fn survives_stderr_reader_hanging() {
    let (cfg, port) = simple_config("stuck", "127.0.0.1", "rate_limit_per_min = 600");
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    // Like journald: a stream socket, whose other end we never read.
    let (_never_read, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let stderr = Stdio::from(std::os::fd::OwnedFd::from(theirs));
    let _guard = spawn_daemon_with(&cfg, addr, stderr, &[]);

    // Far more log output than the socket and the log queue can hold.
    for _ in 0..590 {
        assert_eq!(http_call(addr, "POST", "/v1/action", &rejected_request()).0, 401);
    }
    assert_eq!(http_call(addr, "GET", "/health", "").0, 200);
    let _ = fs::remove_file(cfg);
}

/// Whether a listener on `[::]` also accepts IPv4 here (Linux: net.ipv6.bindv6only = 0).
fn dual_stack_available() -> bool {
    let Ok(l) = TcpListener::bind("[::]:0") else {
        return false;
    };
    let port = l.local_addr().unwrap().port();
    TcpStream::connect(("127.0.0.1", port)).is_ok() && TcpStream::connect(("::1", port)).is_ok()
}

#[test]
fn startup_failure_keeps_earlier_warnings() {
    let sk = EdSigningKey::from_bytes(&[0x44; 32]);
    let path = std::env::temp_dir().join(format!("breakglassd-e2e-fatal-{}.conf", std::process::id()));
    fs::write(
        &path,
        format!(
            "bind = 127.0.0.1:1\nallow = 127.0.0.1/32\nauthorized_key = {}\n",
            openssh_ed25519_pub(&sk, "legacy")
        ),
    )
    .unwrap();
    for _ in 0..20 {
        let out = Command::new(env!("CARGO_BIN_EXE_breakglassd"))
            .args(["--config", path.to_str().unwrap(), "--log-problems-only"])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2));
        assert!(err.contains("ignoring 1 legacy") && err.contains("no active"), "{}", err);
    }
    let _ = fs::remove_file(path);
}

#[test]
fn problems_only_keeps_requests_and_startup_details_off_stderr() {
    let (cfg, port) = simple_config("quiet", "127.0.0.1", "");
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    for (args, expected) in [(&[][..], true), (&["--log-problems-only"][..], false)] {
        let mut guard = spawn_daemon_with(&cfg, addr, Stdio::piped(), args);
        assert_eq!(http_call(addr, "POST", "/v1/action", &rejected_request()).0, 401);
        thread::sleep(Duration::from_millis(200));
        let _ = guard.0.kill();
        let mut err = String::new();
        guard.0.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        assert_eq!(err.contains("REJECT"), expected, "{}", err);
        assert_eq!(err.contains("allow=["), expected, "{}", err);
    }
    let _ = fs::remove_file(cfg);
}

#[test]
fn one_client_cannot_block_others() {
    if !dual_stack_available() {
        eprintln!("skipped: needs a dual-stack [::] listener to get two client addresses");
        return;
    }
    let (cfg, port) = simple_config("flood", "[::]", "");
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let attacker: SocketAddr = format!("[::1]:{}", port).parse().unwrap();
    let _guard = spawn_daemon(&cfg, addr);

    let mut idle = Vec::new();
    for _ in 0..8 {
        for _ in 0..40 {
            idle.extend(TcpStream::connect(attacker));
        }
        let start = Instant::now();
        assert_eq!(http_call(addr, "GET", "/health", "").0, 200);
        assert!(start.elapsed() < Duration::from_secs(1));
        thread::sleep(Duration::from_millis(500));
    }
    assert!(!idle.is_empty());
    let _ = fs::remove_file(cfg);
}

#[test]
fn slow_request_is_cut_off_at_the_deadline() {
    let (cfg, port) = simple_config("slow", "127.0.0.1", "");
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let _guard = spawn_daemon(&cfg, addr);

    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
    let start = Instant::now();
    let mut reply = Vec::new();
    // Trickle a byte at a time, never finishing the request.
    while start.elapsed() < Duration::from_secs(8) {
        let _ = s.write_all(b"G");
        let mut buf = [0u8; 256];
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => reply.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
    assert!(start.elapsed() < Duration::from_secs(5), "took {:?}", start.elapsed());
    assert!(reply.starts_with(b"HTTP/1.1 408"));
    let _ = fs::remove_file(cfg);
}
