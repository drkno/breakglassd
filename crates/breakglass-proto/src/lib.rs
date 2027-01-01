use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Instant;

use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use fips204::ml_dsa_65::{
    PublicKey as MlDsa65PublicKey, PK_LEN as MLDSA65_PK_LEN, SIG_LEN as MLDSA65_SIG_LEN,
};
use fips204::traits::{SerDes, Verifier as FipsVerifier};
use p384::ecdsa::{
    signature::Verifier as P384Verifier, Signature as P384Signature,
    VerifyingKey as P384VerifyingKey,
};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: &str = "breakglassd-v1";
pub const PROTOCOL_VERSION_V2: &str = "breakglassd-v2";
pub const MLDSA_CONTEXT: &[u8] = b"breakglassd-v2";

pub const NONCE_BYTES: usize = 32;
pub const NONCE_HEX_LEN: usize = NONCE_BYTES * 2;
pub const SIG_BYTES: usize = 64;
pub const SIG_HEX_LEN: usize = SIG_BYTES * 2;

pub const P384_PK_UNCOMPRESSED_LEN: usize = 97;
pub const P384_SIG_RAW_LEN: usize = 96;
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = MLDSA65_PK_LEN;
pub const MLDSA65_SIGNATURE_BYTES: usize = MLDSA65_SIG_LEN;
pub const HYBRID_MLDSA65_P384_PK_BYTES: usize = MLDSA65_PK_LEN + P384_PK_UNCOMPRESSED_LEN;
pub const HYBRID_MLDSA65_P384_SIG_BYTES: usize = MLDSA65_SIG_LEN + P384_SIG_RAW_LEN;

pub const MAX_HEADER_BYTES: usize = 4096;
pub const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    HybridMlDsa65P384,
    MlDsa65,
    EcdsaP384,
    Ed25519,
}

impl KeyAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyAlgorithm::HybridMlDsa65P384 => "bg-mldsa65-p384",
            KeyAlgorithm::MlDsa65 => "bg-mldsa65",
            KeyAlgorithm::EcdsaP384 => "ecdsa-sha2-nistp384",
            KeyAlgorithm::Ed25519 => "ssh-ed25519",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "bg-mldsa65-p384" => Some(KeyAlgorithm::HybridMlDsa65P384),
            "bg-mldsa65" => Some(KeyAlgorithm::MlDsa65),
            "ecdsa-sha2-nistp384" => Some(KeyAlgorithm::EcdsaP384),
            "ssh-ed25519" => Some(KeyAlgorithm::Ed25519),
            _ => None,
        }
    }

    pub fn is_legacy(self) -> bool {
        matches!(self, KeyAlgorithm::Ed25519)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Status,
    Dmesg,
    SyncAndReboot,
    ForceReboot,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Status => "status",
            Action::Dmesg => "dmesg",
            Action::SyncAndReboot => "sync-and-reboot",
            Action::ForceReboot => "force-reboot",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "status" => Some(Action::Status),
            "dmesg" => Some(Action::Dmesg),
            "sync-and-reboot" => Some(Action::SyncAndReboot),
            "force-reboot" => Some(Action::ForceReboot),
            _ => None,
        }
    }
}

/// Legacy v1 domain-separated canonical payload signed with Ed25519.
pub fn canonical_message(host: &str, action: Action, nonce_hex: &str) -> String {
    format!(
        "{}\nhost:{}\naction:{}\nnonce:{}\n",
        PROTOCOL_VERSION,
        host,
        action.as_str(),
        nonce_hex
    )
}

/// v2 domain-separated canonical payload binding protocol version, exact algorithm,
/// target hostname, action, and single-use nonce.
pub fn canonical_message_v2(
    alg: KeyAlgorithm,
    host: &str,
    action: Action,
    nonce_hex: &str,
) -> String {
    format!(
        "{}\nalg:{}\nhost:{}\naction:{}\nnonce:{}\n",
        PROTOCOL_VERSION_V2,
        alg.as_str(),
        host,
        action.as_str(),
        nonce_hex
    )
}

#[derive(Clone)]
pub enum VerifyingKeyKind {
    HybridMlDsa65P384 {
        mldsa: Box<MlDsa65PublicKey>,
        p384: P384VerifyingKey,
    },
    MlDsa65(Box<MlDsa65PublicKey>),
    EcdsaP384(P384VerifyingKey),
    Ed25519(Ed25519VerifyingKey),
}

impl std::fmt::Debug for VerifyingKeyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VerifyingKeyKind({})", self.algorithm().as_str())
    }
}

impl VerifyingKeyKind {
    pub fn algorithm(&self) -> KeyAlgorithm {
        match self {
            VerifyingKeyKind::HybridMlDsa65P384 { .. } => KeyAlgorithm::HybridMlDsa65P384,
            VerifyingKeyKind::MlDsa65(_) => KeyAlgorithm::MlDsa65,
            VerifyingKeyKind::EcdsaP384(_) => KeyAlgorithm::EcdsaP384,
            VerifyingKeyKind::Ed25519(_) => KeyAlgorithm::Ed25519,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthorizedKey {
    pub key: VerifyingKeyKind,
    pub key_id: String,
    pub comment: String,
}

impl AuthorizedKey {
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.key.algorithm()
    }

    /// Legacy v1 Ed25519 verification.
    pub fn verify_action(
        &self,
        host: &str,
        action: Action,
        nonce_hex: &str,
        sig_bytes: &[u8; SIG_BYTES],
    ) -> bool {
        let VerifyingKeyKind::Ed25519(ref vk) = self.key else {
            return false;
        };
        let msg = canonical_message(host, action, nonce_hex);
        let sig = Ed25519Signature::from_bytes(sig_bytes);
        vk.verify_strict(msg.as_bytes(), &sig).is_ok()
    }

    /// v2 verification binding the algorithm identifier into the signed transcript.
    pub fn verify_action_v2(
        &self,
        alg: KeyAlgorithm,
        host: &str,
        action: Action,
        nonce_hex: &str,
        sig_bytes: &[u8],
    ) -> bool {
        if self.algorithm() != alg {
            return false;
        }
        let msg = canonical_message_v2(alg, host, action, nonce_hex);
        match &self.key {
            VerifyingKeyKind::HybridMlDsa65P384 { mldsa, p384 } => {
                if sig_bytes.len() != HYBRID_MLDSA65_P384_SIG_BYTES {
                    return false;
                }
                let Ok(mldsa_sig): Result<[u8; MLDSA65_SIG_LEN], _> =
                    sig_bytes[..MLDSA65_SIG_LEN].try_into()
                else {
                    return false;
                };
                let Ok(p384_sig) = P384Signature::from_slice(&sig_bytes[MLDSA65_SIG_LEN..]) else {
                    return false;
                };
                // Both signatures MUST verify.
                let pq_ok = mldsa.verify(msg.as_bytes(), &mldsa_sig, MLDSA_CONTEXT);
                let cl_ok = p384.verify(msg.as_bytes(), &p384_sig).is_ok();
                pq_ok && cl_ok
            }
            VerifyingKeyKind::MlDsa65(mldsa) => {
                let Ok(mldsa_sig): Result<[u8; MLDSA65_SIG_LEN], _> = sig_bytes.try_into() else {
                    return false;
                };
                mldsa.verify(msg.as_bytes(), &mldsa_sig, MLDSA_CONTEXT)
            }
            VerifyingKeyKind::EcdsaP384(p384) => {
                if sig_bytes.len() != P384_SIG_RAW_LEN {
                    return false;
                }
                let Ok(p384_sig) = P384Signature::from_slice(sig_bytes) else {
                    return false;
                };
                p384.verify(msg.as_bytes(), &p384_sig).is_ok()
            }
            VerifyingKeyKind::Ed25519(vk) => {
                let Ok(arr): Result<[u8; SIG_BYTES], _> = sig_bytes.try_into() else {
                    return false;
                };
                let sig = Ed25519Signature::from_bytes(&arr);
                vk.verify_strict(msg.as_bytes(), &sig).is_ok()
            }
        }
    }
}

/// Stable 16-hex-char SHA-256 fingerprint over `alg:raw_pubkey_bytes`.
pub fn key_id_for_key(alg: KeyAlgorithm, raw_pk: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(alg.as_str().as_bytes());
    h.update(b":");
    h.update(raw_pk);
    let digest = h.finalize();
    encode_hex(&digest[..8])
}

/// Parses authorized_keys lines supporting `bg-mldsa65-p384`, `bg-mldsa65`,
/// `ecdsa-sha2-nistp384`, and (legacy) `ssh-ed25519`.
pub fn parse_authorized_keys(contents: &str) -> Result<Vec<AuthorizedKey>, String> {
    let mut keys = Vec::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let key = parse_authorized_key_line(line)
            .map_err(|e| format!("line {}: {}", idx + 1, e))?;
        keys.push(key);
    }
    Ok(keys)
}

pub fn parse_authorized_key_line(line: &str) -> Result<AuthorizedKey, String> {
    let mut parts = line.split_whitespace();
    let key_type = parts
        .next()
        .ok_or_else(|| "empty public key line".to_string())?;
    let b64 = parts
        .next()
        .ok_or_else(|| "missing base64 key blob".to_string())?;
    let comment = parts.collect::<Vec<_>>().join(" ");

    match key_type {
        "bg-mldsa65-p384" => parse_hybrid_mldsa65_p384_pubkey(b64, comment),
        "bg-mldsa65" => parse_mldsa65_pubkey(b64, comment),
        "ecdsa-sha2-nistp384" => parse_openssh_p384_pubkey(b64, comment),
        "ssh-ed25519" => parse_openssh_ed25519_blob(b64, comment),
        other => Err(format!(
            "unsupported key type '{}' (supported: bg-mldsa65-p384, bg-mldsa65, ecdsa-sha2-nistp384, ssh-ed25519)",
            other
        )),
    }
}

/// Backward-compatible alias for parsing a single authorized key line.
pub fn parse_openssh_ed25519_pubkey(line: &str) -> Result<AuthorizedKey, String> {
    parse_authorized_key_line(line)
}

fn parse_mldsa65_pubkey(b64: &str, comment: String) -> Result<AuthorizedKey, String> {
    let raw = decode_base64(b64)?;
    let arr: [u8; MLDSA65_PK_LEN] = raw.as_slice().try_into().map_err(|_| {
        format!(
            "invalid bg-mldsa65 public key length: {} (expected {})",
            raw.len(),
            MLDSA65_PK_LEN
        )
    })?;
    let pk = MlDsa65PublicKey::try_from_bytes(arr)
        .map_err(|e| format!("invalid ML-DSA-65 public key: {}", e))?;
    Ok(AuthorizedKey {
        key_id: key_id_for_key(KeyAlgorithm::MlDsa65, &raw),
        key: VerifyingKeyKind::MlDsa65(Box::new(pk)),
        comment,
    })
}

fn parse_hybrid_mldsa65_p384_pubkey(b64: &str, comment: String) -> Result<AuthorizedKey, String> {
    let raw = decode_base64(b64)?;
    if raw.len() != HYBRID_MLDSA65_P384_PK_BYTES {
        return Err(format!(
            "invalid bg-mldsa65-p384 public key length: {} (expected {})",
            raw.len(),
            HYBRID_MLDSA65_P384_PK_BYTES
        ));
    }
    let mldsa_arr: [u8; MLDSA65_PK_LEN] = raw[..MLDSA65_PK_LEN].try_into().unwrap();
    let mldsa_pk = MlDsa65PublicKey::try_from_bytes(mldsa_arr)
        .map_err(|e| format!("invalid ML-DSA-65 component in hybrid key: {}", e))?;
    let p384_pk = P384VerifyingKey::from_sec1_bytes(&raw[MLDSA65_PK_LEN..])
        .map_err(|e| format!("invalid P-384 component in hybrid key: {}", e))?;
    Ok(AuthorizedKey {
        key_id: key_id_for_key(KeyAlgorithm::HybridMlDsa65P384, &raw),
        key: VerifyingKeyKind::HybridMlDsa65P384 {
            mldsa: Box::new(mldsa_pk),
            p384: p384_pk,
        },
        comment,
    })
}

fn parse_openssh_p384_pubkey(b64: &str, comment: String) -> Result<AuthorizedKey, String> {
    let blob = decode_base64(b64)?;
    // Wire format: [u32 "ecdsa-sha2-nistp384"][u32 "nistp384"][u32 97][0x04 || X(48) || Y(48)]
    let (alg, rest) = read_ssh_bytes(&blob)?;
    if alg != b"ecdsa-sha2-nistp384" {
        return Err("embedded key algorithm mismatch (expected ecdsa-sha2-nistp384)".to_string());
    }
    let (curve, rest) = read_ssh_bytes(rest)?;
    if curve != b"nistp384" {
        return Err("embedded curve mismatch (expected nistp384)".to_string());
    }
    let (sec1_slice, trailing) = read_ssh_bytes(rest)?;
    if !trailing.is_empty() {
        return Err("unexpected trailing bytes in ecdsa-sha2-nistp384 blob".to_string());
    }
    if sec1_slice.len() != P384_PK_UNCOMPRESSED_LEN || sec1_slice[0] != 0x04 {
        return Err(format!(
            "invalid P-384 SEC1 point length {} (expected {} uncompressed)",
            sec1_slice.len(),
            P384_PK_UNCOMPRESSED_LEN
        ));
    }
    let vk = P384VerifyingKey::from_sec1_bytes(sec1_slice)
        .map_err(|e| format!("invalid P-384 public key: {}", e))?;
    Ok(AuthorizedKey {
        key_id: key_id_for_key(KeyAlgorithm::EcdsaP384, sec1_slice),
        key: VerifyingKeyKind::EcdsaP384(vk),
        comment,
    })
}

fn parse_openssh_ed25519_blob(b64: &str, comment: String) -> Result<AuthorizedKey, String> {
    let blob = decode_base64(b64)?;
    let (alg, rest) = read_ssh_bytes(&blob)?;
    if alg != b"ssh-ed25519" {
        return Err("embedded key algorithm mismatch".to_string());
    }
    let (pk_slice, trailing) = read_ssh_bytes(rest)?;
    if !trailing.is_empty() {
        return Err("unexpected trailing bytes in ssh-ed25519 blob".to_string());
    }
    if pk_slice.len() != 32 {
        return Err(format!(
            "invalid ed25519 public key length: {} (expected 32)",
            pk_slice.len()
        ));
    }
    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(pk_slice);
    let verifying_key = Ed25519VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("invalid ed25519 public key: {}", e))?;

    Ok(AuthorizedKey {
        key_id: key_id_for_key(KeyAlgorithm::Ed25519, &pk_bytes),
        key: VerifyingKeyKind::Ed25519(verifying_key),
        comment,
    })
}

/// Encodes an OpenSSH `ecdsa-sha2-nistp384` public key line.
pub fn format_openssh_p384_pubkey(sec1_uncompressed: &[u8], comment: &str) -> String {
    let mut blob = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + sec1_uncompressed.len());
    let alg = b"ecdsa-sha2-nistp384";
    let curve = b"nistp384";
    blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    blob.extend_from_slice(alg);
    blob.extend_from_slice(&(curve.len() as u32).to_be_bytes());
    blob.extend_from_slice(curve);
    blob.extend_from_slice(&(sec1_uncompressed.len() as u32).to_be_bytes());
    blob.extend_from_slice(sec1_uncompressed);
    if comment.is_empty() {
        format!("ecdsa-sha2-nistp384 {}", encode_base64(&blob))
    } else {
        format!("ecdsa-sha2-nistp384 {} {}", encode_base64(&blob), comment)
    }
}

fn read_ssh_bytes(input: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if input.len() < 4 {
        return Err("truncated ssh wire length".to_string());
    }
    let len = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let rest = &input[4..];
    if rest.len() < len {
        return Err("truncated ssh wire field".to_string());
    }
    Ok((&rest[..len], &rest[len..]))
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let bytes = s.as_bytes();
    if bytes.len() != N * 2 {
        return Err(format!(
            "invalid hex length: {} (expected {})",
            bytes.len(),
            N * 2
        ));
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_val(bytes[2 * i])?;
        let lo = hex_val(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{:02x}", b)),
    }
}

pub fn encode_base64(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    let mut pad_count: u8 = 0;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad_count += 1;
            if pad_count > 2 {
                return Err("excessive base64 padding".to_string());
            }
            continue;
        }
        if pad_count > 0 {
            return Err("invalid base64 data after padding".to_string());
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 char: '{}'", b as char)),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if bits >= 6 {
        return Err("truncated base64 input".to_string());
    }
    if bits > 0 && ((buf & ((1u32 << bits) - 1)) != 0) {
        return Err("non-canonical trailing base64 bits".to_string());
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        match (*self, normalized) {
            (Cidr::V4 { net, mask }, IpAddr::V4(addr)) => (u32::from(addr) & mask) == net,
            (Cidr::V6 { net, mask }, IpAddr::V6(addr)) => (u128::from(addr) & mask) == net,
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (addr_part, prefix_part) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let ip: IpAddr = addr_part
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR '{}'", s))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_part {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("invalid IPv4 prefix in '{}'", s))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix > 32 in '{}'", s));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Cidr::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_part {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("invalid IPv6 prefix in '{}'", s))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix > 128 in '{}'", s));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Cidr::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct IpAllowlist {
    cidrs: Vec<Cidr>,
    allow_any: bool,
}

impl IpAllowlist {
    pub fn from_cidrs(cidrs: Vec<Cidr>) -> Self {
        Self {
            cidrs,
            allow_any: false,
        }
    }

    pub fn allow_any() -> Self {
        Self {
            cidrs: Vec::new(),
            allow_any: true,
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        if self.allow_any {
            return true;
        }
        self.cidrs.iter().any(|c| c.contains(ip))
    }

    pub fn is_empty(&self) -> bool {
        !self.allow_any && self.cidrs.is_empty()
    }

    pub fn len(&self) -> usize {
        self.cidrs.len()
    }
}

pub fn format_cidr_list(cidrs: &[Cidr]) -> String {
    cidrs
        .iter()
        .map(|c| match *c {
            Cidr::V4 { net, mask } => format!("{}/{}", Ipv4Addr::from(net), mask.count_ones()),
            Cidr::V6 { net, mask } => format!("{}/{}", Ipv6Addr::from(net), mask.count_ones()),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Debug)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub enum HttpError {
    BadRequest(&'static str),
    PayloadTooLarge(&'static str),
    Timeout,
    Io(std::io::Error),
}

pub fn read_http_request<R: Read>(
    reader: &mut R,
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> Result<HttpRequest, HttpError> {
    read_http_request_with_deadline(reader, max_header_bytes, max_body_bytes, None)
}

/// Reads an HTTP/1.1 request with optional total-request deadline (Slowloris defense)
/// and safe framing (preserves body bytes read alongside headers, rejects duplicate
/// Content-Length and Transfer-Encoding).
pub fn read_http_request_with_deadline<R: Read>(
    reader: &mut R,
    max_header_bytes: usize,
    max_body_bytes: usize,
    deadline: Option<Instant>,
) -> Result<HttpRequest, HttpError> {
    let max_total = max_header_bytes
        .saturating_add(4)
        .saturating_add(max_body_bytes);
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end;

    loop {
        if let Some(pos) = find_header_end(&buf) {
            if pos > max_header_bytes {
                return Err(HttpError::PayloadTooLarge("headers too large"));
            }
            header_end = pos;
            break;
        }
        if buf.len() > max_header_bytes + 4 {
            return Err(HttpError::PayloadTooLarge("headers too large"));
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(HttpError::Timeout);
            }
        }
        let remaining_cap = max_total.saturating_sub(buf.len());
        if remaining_cap == 0 {
            return Err(HttpError::PayloadTooLarge("request too large"));
        }
        let to_read = tmp.len().min(remaining_cap);
        let n = reader.read(&mut tmp[..to_read]).map_err(map_read_error)?;
        if n == 0 {
            return Err(HttpError::BadRequest("unexpected EOF before headers"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpError::BadRequest("non-utf8 headers"))?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(HttpError::BadRequest("empty request line"))?;
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or(HttpError::BadRequest("missing method"))?
        .to_string();
    let raw_target = req_parts
        .next()
        .ok_or(HttpError::BadRequest("missing target"))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim();
            if k_trim.eq_ignore_ascii_case("transfer-encoding") {
                return Err(HttpError::BadRequest("transfer-encoding not supported"));
            }
            if k_trim.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err(HttpError::BadRequest("duplicate content-length"));
                }
                let parsed = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| HttpError::BadRequest("invalid content-length"))?;
                content_length = Some(parsed);
            }
        }
    }

    let content_length = content_length.unwrap_or(0);
    if content_length > max_body_bytes {
        return Err(HttpError::PayloadTooLarge("body too large"));
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if buf.len() > body_start {
        let already = &buf[body_start..];
        let take = already.len().min(content_length);
        body.extend_from_slice(&already[..take]);
    }
    while body.len() < content_length {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(HttpError::Timeout);
            }
        }
        let need = content_length - body.len();
        let chunk = need.min(tmp.len());
        let n = reader.read(&mut tmp[..chunk]).map_err(map_read_error)?;
        if n == 0 {
            return Err(HttpError::BadRequest("unexpected EOF in body"));
        }
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(HttpRequest { method, path, body })
}

fn map_read_error(e: std::io::Error) -> HttpError {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => HttpError::Timeout,
        _ => HttpError::Io(e),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub fn write_http_response<W: Write>(
    writer: &mut W,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        status_code,
        reason,
        content_type,
        body.len()
    );
    writer.write_all(head.as_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

/// Makes untrusted text safe to print: escapes control characters (including terminal
/// escape sequences) and bidirectional overrides, keeping newlines and tabs.
pub fn sanitize_terminal(s: &str) -> String {
    escape_unsafe(s, true)
}

/// Like [`sanitize_terminal`], but also escapes newlines and tabs.
pub fn sanitize_line(s: &str) -> String {
    escape_unsafe(s, false)
}

fn escape_unsafe(s: &str, keep_whitespace: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let kept = keep_whitespace && matches!(c, '\n' | '\t');
        let bidi = matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if (c.is_control() && !kept) || bidi {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Extracts a string value for `"key": "value"` from a flat JSON object.
/// Returns `None` if the key is missing or appears more than once (prevents ambiguity).
pub fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut found: Option<String> = None;

    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' if depth == 1 => {
                let (k, next_i) = parse_json_str(json, i)?;
                i = skip_ws(bytes, next_i);
                if i < bytes.len() && bytes[i] == b':' {
                    i = skip_ws(bytes, i + 1);
                    if k == key {
                        if found.is_some() {
                            return None;
                        }
                        if i < bytes.len() && bytes[i] == b'"' {
                            let (val, after_val) = parse_json_str(json, i)?;
                            found = Some(val);
                            i = after_val;
                        } else {
                            return None;
                        }
                    } else if i < bytes.len() && bytes[i] == b'"' {
                        let (_, after_val) = parse_json_str(json, i)?;
                        i = after_val;
                    }
                }
            }
            b'"' => {
                let (_, next_i) = parse_json_str(json, i)?;
                i = next_i;
            }
            _ => i += 1,
        }
    }
    found
}

/// Extracts an unsigned integer value for `"key": 123` from a flat JSON object.
pub fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' if depth == 1 => {
                let (k, next_i) = parse_json_str(json, i)?;
                i = skip_ws(bytes, next_i);
                if i < bytes.len() && bytes[i] == b':' {
                    i = skip_ws(bytes, i + 1);
                    if k == key {
                        let start = i;
                        while i < bytes.len() && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                        if i > start {
                            return json[start..i].parse::<u64>().ok();
                        }
                        return None;
                    }
                    if i < bytes.len() && bytes[i] == b'"' {
                        let (_, after_val) = parse_json_str(json, i)?;
                        i = after_val;
                    }
                }
            }
            b'"' => {
                let (_, next_i) = parse_json_str(json, i)?;
                i = next_i;
            }
            _ => i += 1,
        }
    }
    None
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn parse_json_str(json: &str, start_quote: usize) -> Option<(String, usize)> {
    let bytes = json.as_bytes();
    if bytes.get(start_quote) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start_quote + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                let esc = *bytes.get(i)?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = json.get(i + 1..i + 5)?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        out.push(char::from_u32(code)?);
                        i += 4;
                    }
                    _ => return None,
                }
                i += 1;
            }
            _ => {
                let ch = json[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, Signer as FipsSigner};
    use p384::ecdsa::SigningKey as P384SigningKey;
    use std::io::Cursor;

    fn make_openssh_ed25519_line(vk: &Ed25519VerifyingKey, comment: &str) -> String {
        let mut blob = Vec::new();
        let alg = b"ssh-ed25519";
        blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
        blob.extend_from_slice(alg);
        blob.extend_from_slice(&(32u32).to_be_bytes());
        blob.extend_from_slice(vk.as_bytes());
        format!("ssh-ed25519 {} {}", encode_base64(&blob), comment)
    }

    #[test]
    fn openssh_ed25519_parse_and_verify() {
        let sk = EdSigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let line = make_openssh_ed25519_line(&vk, "admin@laptop");
        let keys = parse_authorized_keys(&format!("# comment\n\n{}\n", line)).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].comment, "admin@laptop");

        let nonce = encode_hex(&[0xab; 32]);
        let msg = canonical_message("nas-1", Action::ForceReboot, &nonce);
        let sig = sk.sign(msg.as_bytes());
        assert!(keys[0].verify_action("nas-1", Action::ForceReboot, &nonce, &sig.to_bytes()));
        assert!(!keys[0].verify_action("server-1", Action::ForceReboot, &nonce, &sig.to_bytes()));
        assert!(!keys[0].verify_action("nas-1", Action::Status, &nonce, &sig.to_bytes()));
    }

    #[test]
    fn openssh_p384_parse_and_verify() {
        let sk = P384SigningKey::from_slice(&[0x42u8; 48]).unwrap();
        let vk = sk.verifying_key();
        let point = vk.to_sec1_point(false);
        let line = format_openssh_p384_pubkey(point.as_bytes(), "admin@p384");
        let keys = parse_authorized_keys(&line).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].algorithm(), KeyAlgorithm::EcdsaP384);

        let nonce = encode_hex(&[0xcd; 32]);
        let msg = canonical_message_v2(KeyAlgorithm::EcdsaP384, "nas-1", Action::Status, &nonce);
        let sig: P384Signature = sk.sign(msg.as_bytes());
        assert!(keys[0].verify_action_v2(
            KeyAlgorithm::EcdsaP384,
            "nas-1",
            Action::Status,
            &nonce,
            sig.to_bytes().as_slice()
        ));
        assert!(!keys[0].verify_action_v2(
            KeyAlgorithm::EcdsaP384,
            "server-1",
            Action::Status,
            &nonce,
            sig.to_bytes().as_slice()
        ));
    }

    #[test]
    fn hybrid_mldsa65_p384_parse_and_verify() {
        let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x33u8; 32]);
        let p384_sk = P384SigningKey::from_slice(&[0x44u8; 48]).unwrap();
        let p384_point = p384_sk.verifying_key().to_sec1_point(false);

        let mut combined_pk = Vec::with_capacity(HYBRID_MLDSA65_P384_PK_BYTES);
        combined_pk.extend_from_slice(&ml_pk.into_bytes());
        combined_pk.extend_from_slice(p384_point.as_bytes());
        let line = format!("bg-mldsa65-p384 {} admin@pq", encode_base64(&combined_pk));

        let keys = parse_authorized_keys(&line).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].algorithm(), KeyAlgorithm::HybridMlDsa65P384);

        let nonce = encode_hex(&[0xef; 32]);
        let msg = canonical_message_v2(
            KeyAlgorithm::HybridMlDsa65P384,
            "nas-1",
            Action::ForceReboot,
            &nonce,
        );
        let ml_sig = ml_sk.try_sign_with_seed(&[0u8; 32], msg.as_bytes(), MLDSA_CONTEXT).unwrap();
        let p384_sig: P384Signature = p384_sk.sign(msg.as_bytes());

        let mut combined_sig = Vec::with_capacity(HYBRID_MLDSA65_P384_SIG_BYTES);
        combined_sig.extend_from_slice(&ml_sig);
        combined_sig.extend_from_slice(p384_sig.to_bytes().as_slice());

        assert!(keys[0].verify_action_v2(
            KeyAlgorithm::HybridMlDsa65P384,
            "nas-1",
            Action::ForceReboot,
            &nonce,
            &combined_sig
        ));
        // Corrupting either half MUST fail
        let mut bad_pq = combined_sig.clone();
        bad_pq[0] ^= 0x01;
        assert!(!keys[0].verify_action_v2(
            KeyAlgorithm::HybridMlDsa65P384,
            "nas-1",
            Action::ForceReboot,
            &nonce,
            &bad_pq
        ));
        let mut bad_cl = combined_sig.clone();
        let last = bad_cl.len() - 1;
        bad_cl[last] ^= 0x01;
        assert!(!keys[0].verify_action_v2(
            KeyAlgorithm::HybridMlDsa65P384,
            "nas-1",
            Action::ForceReboot,
            &nonce,
            &bad_cl
        ));
    }

    #[test]
    fn cidr_matching_v4_v6_and_mapped() {
        let c4: Cidr = "192.0.2.0/24".parse().unwrap();
        assert!(c4.contains("192.0.2.155".parse().unwrap()));
        assert!(!c4.contains("198.51.100.1".parse().unwrap()));
        assert!(c4.contains("::ffff:192.0.2.1".parse().unwrap()));

        let c_single: Cidr = "203.0.113.1".parse().unwrap();
        assert!(c_single.contains("203.0.113.1".parse().unwrap()));
        assert!(!c_single.contains("203.0.113.2".parse().unwrap()));

        let c6: Cidr = "2001:db8:1::/48".parse().unwrap();
        assert!(c6.contains("2001:db8:1::1".parse().unwrap()));
        assert!(!c6.contains("2001:db8:2::1".parse().unwrap()));
    }

    #[test]
    fn http_request_parsing_framing_and_limits() {
        let raw = b"POST /v1/action?foo=1 HTTP/1.1\r\nHost: 192.0.2.155\r\nContent-Length: 18\r\n\r\n{\"action\":\"dmesg\"}";
        let mut cur = Cursor::new(&raw[..]);
        let req = read_http_request(&mut cur, MAX_HEADER_BYTES, MAX_BODY_BYTES).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/v1/action");
        assert_eq!(req.body, b"{\"action\":\"dmesg\"}");

        // Header right up to max_header_bytes with body immediately following must not truncate body
        let hdr_prefix = "POST /v1/action HTTP/1.1\r\nContent-Length: 5\r\nX-Pad: ";
        let pad_len = 256 - hdr_prefix.len();
        let full = format!("{}{}\r\n\r\nhello", hdr_prefix, "a".repeat(pad_len));
        let mut cur_edge = Cursor::new(full.as_bytes());
        let req_edge = read_http_request(&mut cur_edge, 256, 64).unwrap();
        assert_eq!(req_edge.body, b"hello");

        // Duplicate Content-Length rejected
        let dup = b"POST /v1/action HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        let mut cur_dup = Cursor::new(&dup[..]);
        assert!(matches!(
            read_http_request(&mut cur_dup, MAX_HEADER_BYTES, MAX_BODY_BYTES),
            Err(HttpError::BadRequest(_))
        ));

        let big = b"POST /v1/action HTTP/1.1\r\nContent-Length: 99999\r\n\r\n";
        let mut cur2 = Cursor::new(&big[..]);
        assert!(matches!(
            read_http_request(&mut cur2, MAX_HEADER_BYTES, MAX_BODY_BYTES),
            Err(HttpError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn untrusted_text_is_escaped_for_terminals() {
        assert_eq!(sanitize_terminal("a\n\tb"), "a\n\tb");
        assert_eq!(sanitize_terminal("\x1b[2J\r\u{9b}"), "\\u{1b}[2J\\u{d}\\u{9b}");
        assert_eq!(sanitize_line("a\nb\u{202e}"), "a\\u{a}b\\u{202e}");
        assert_eq!(sanitize_line("nas-1 é"), "nas-1 é");
    }

    #[test]
    fn json_roundtrip_escaping_and_duplicate_rejection() {
        let sample = "line1\n\"quoted\"\\tab\t";
        let encoded = format!("{{\"output\":\"{}\",\"expires_in\":30}}", json_escape(sample));
        assert_eq!(extract_json_string(&encoded, "output").as_deref(), Some(sample));
        assert_eq!(extract_json_u64(&encoded, "expires_in"), Some(30));

        // Duplicate keys must be rejected
        assert_eq!(extract_json_string("{\"a\":\"1\",\"a\":\"2\"}", "a"), None);
    }
}
