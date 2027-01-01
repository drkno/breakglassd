mod config;
mod log;
mod state;
mod sys;

use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use breakglass_proto::{
    decode_base64, decode_hex_fixed, encode_hex, extract_json_string, format_cidr_list,
    json_escape, read_http_request_with_deadline, write_http_response, Action, HttpError,
    KeyAlgorithm, MAX_BODY_BYTES, MAX_HEADER_BYTES, NONCE_BYTES, SIG_BYTES,
};

use config::{load_config, parse_cli, Config};
use state::{ConnGuard, ConnTracker, NonceStore, RateLimiter};
use sys::{
    collect_status, harden_memory, prefault_stack, read_dmesg, spawn_sync_helper, trigger_reboot,
    MemoryHardeningStatus, SyslogSender,
};

const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(3);
/// Longest wait for the next bytes of a request.
const SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Hard limit for receiving a whole request.
const TOTAL_REQUEST_DEADLINE: Duration = Duration::from_secs(3);
/// Most connections one client may have open or queued (fewer with under 4 workers).
const MAX_CONNS_PER_IP: usize = 2;
const BUSY_WRITE_TIMEOUT: Duration = Duration::from_millis(50);
const WORKER_STACK_BYTES: usize = 1024 * 1024;
const MAX_DMESG_BYTES: usize = 32 * 1024;

struct SharedState {
    cfg: Config,
    mem: MemoryHardeningStatus,
    syslog: Option<SyslogSender>,
    sync_tx: mpsc::SyncSender<()>,
    nonces: Mutex<NonceStore>,
    limiter: Mutex<RateLimiter>,
}

impl SharedState {
    fn audit_syslog(&self, msg: &str) {
        if let Some(ref s) = self.syslog {
            s.send(&self.cfg.host, msg);
        }
    }
}

/// Reads from a socket without ever waiting past `deadline`.
struct DeadlineReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream
            .set_read_timeout(Some(remaining.min(SOCKET_READ_TIMEOUT)))?;
        self.stream.read(buf)
    }
}

fn main() {
    if let Err(e) = log::init() {
        log::fatal(&format!("failed to start logger thread: {}", e));
        std::process::exit(1);
    }

    let cli = match parse_cli() {
        Ok(c) => c,
        Err(e) => {
            log::fatal(&e);
            std::process::exit(2);
        }
    };

    if cli.log_problems_only {
        log::set_problems_only();
    }

    let cfg = match load_config(&cli) {
        Ok(c) => c,
        Err(e) => {
            log::fatal(&format!("config error: {}", e));
            std::process::exit(2);
        }
    };

    // Bind network sockets BEFORE locking memory so resources are initialized early.
    let listener = match TcpListener::bind(cfg.bind) {
        Ok(l) => l,
        Err(e) => {
            log::fatal(&format!("failed to bind {}: {}", cfg.bind, e));
            std::process::exit(1);
        }
    };
    let syslog = cfg.syslog_udp.and_then(SyslogSender::new);

    let mem = match harden_memory(cfg.allow_unlocked) {
        Ok(m) => m,
        Err(e) => {
            log::fatal(&format!("memory hardening error: {}", e));
            std::process::exit(1);
        }
    };

    let sync_tx = match spawn_sync_helper() {
        Ok(tx) => tx,
        Err(e) => {
            log::fatal(&format!("failed to start sync helper thread: {}", e));
            std::process::exit(1);
        }
    };

    let allow_desc = if cfg.allow_cidrs_raw.is_empty() {
        "ANY (--allow-any-ip)".to_string()
    } else {
        format_cidr_list(&cfg.allow_cidrs_raw)
    };
    let key_ids: Vec<String> = cfg
        .authorized_keys
        .iter()
        .map(|k| {
            let alg = k.algorithm().as_str();
            if k.comment.is_empty() {
                format!("{}:{}", alg, k.key_id)
            } else {
                format!("{}:{}({})", alg, k.key_id, k.comment)
            }
        })
        .collect();

    let startup_msg = format!(
        "started host={} bind={} workers={} mlockall={} oom_adj={} dry_run={} legacy_ed25519={} allow=[{}] keys=[{}]",
        cfg.host,
        cfg.bind,
        cfg.workers,
        mem.mlockall_ok,
        mem.oom_adj_ok,
        cfg.dry_run,
        cfg.allow_legacy_ed25519,
        allow_desc,
        key_ids.join(", ")
    );
    log::info(&startup_msg);

    let workers = cfg.workers;
    let shared = Arc::new(SharedState {
        nonces: Mutex::new(NonceStore::new(cfg.nonce_ttl_secs)),
        limiter: Mutex::new(RateLimiter::new(cfg.rate_limit_per_min)),
        syslog,
        sync_tx,
        cfg,
        mem,
    });
    shared.audit_syslog(&startup_msg);

    // Pre-spawn fixed worker pool BEFORE entering the accept loop and pre-fault stacks
    // so ML-DSA verification never triggers page faults under memory/disk failure.
    let (tx, rx) = mpsc::sync_channel::<(TcpStream, SocketAddr, ConnGuard)>(workers * 4);
    let rx = Arc::new(Mutex::new(rx));

    for idx in 0..workers {
        let rx_clone = Arc::clone(&rx);
        let shared_clone = Arc::clone(&shared);
        thread::Builder::new()
            .name(format!("bg-worker-{}", idx))
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || {
                prefault_stack();
                loop {
                    let job = {
                        let guard = match rx_clone.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        guard.recv()
                    };
                    match job {
                        Ok((stream, peer, _guard)) => {
                            handle_connection(stream, peer, &shared_clone)
                        }
                        Err(_) => break,
                    }
                }
            })
            .expect("failed to spawn worker thread");
    }

    // Each client may hold only a few connections, so one host cannot occupy every worker.
    let conns = Arc::new(ConnTracker::new(MAX_CONNS_PER_IP.min((workers / 2).max(1))));

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let peer = match stream.peer_addr() {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if !shared.cfg.allowlist.contains(peer.ip()) {
                    continue;
                }
                let Some(guard) = ConnTracker::try_acquire(&conns, peer.ip()) else {
                    continue;
                };
                if let Err(mpsc::TrySendError::Full((mut s, _, _guard))) =
                    tx.try_send((stream, peer, guard))
                {
                    // Short timeout so a stalled peer can never block accept().
                    let _ = s.set_write_timeout(Some(BUSY_WRITE_TIMEOUT));
                    let _ = write_http_response(
                        &mut s,
                        503,
                        "Service Unavailable",
                        "application/json",
                        b"{\"error\":\"server busy\"}\n",
                    );
                }
            }
            Err(e) => {
                log::warn(&format!("accept error: {}", e));
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn handle_connection(mut stream: TcpStream, peer: SocketAddr, shared: &Arc<SharedState>) {
    let _ = stream.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let deadline = Instant::now() + TOTAL_REQUEST_DEADLINE;
    let req = match read_http_request_with_deadline(
        &mut DeadlineReader {
            stream: &stream,
            deadline,
        },
        MAX_HEADER_BYTES,
        MAX_BODY_BYTES,
        Some(deadline),
    ) {
        Ok(r) => r,
        Err(HttpError::PayloadTooLarge(msg)) => {
            let body = format!("{{\"error\":\"{}\"}}\n", json_escape(msg));
            let _ = write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                "application/json",
                body.as_bytes(),
            );
            return;
        }
        Err(HttpError::BadRequest(msg)) => {
            let body = format!("{{\"error\":\"{}\"}}\n", json_escape(msg));
            let _ = write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                body.as_bytes(),
            );
            return;
        }
        Err(HttpError::Timeout) => {
            let _ = write_http_response(
                &mut stream,
                408,
                "Request Timeout",
                "application/json",
                b"{\"error\":\"request timeout\"}\n",
            );
            return;
        }
        Err(HttpError::Io(_)) => return,
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            let body = format!(
                "{{\"ok\":{},\"host\":\"{}\",\"mlockall\":{},\"dry_run\":{}}}\n",
                // Only "ok" if this daemon is pinned in RAM and would really reboot.
                shared.mem.mlockall_ok && !shared.cfg.dry_run,
                json_escape(&shared.cfg.host),
                shared.mem.mlockall_ok,
                shared.cfg.dry_run
            );
            let _ = write_http_response(&mut stream, 200, "OK", "application/json", body.as_bytes());
        }
        ("POST", "/v1/challenge") => handle_challenge(&mut stream, peer, shared),
        ("POST", "/v1/action") => handle_action(&mut stream, peer, &req.body, shared),
        _ => {
            let _ = write_http_response(
                &mut stream,
                404,
                "Not Found",
                "application/json",
                b"{\"error\":\"not found\"}\n",
            );
        }
    }
}

fn handle_challenge(stream: &mut TcpStream, peer: SocketAddr, shared: &Arc<SharedState>) {
    let now = Instant::now();
    {
        let mut limiter = shared.limiter.lock().unwrap_or_else(|p| p.into_inner());
        if !limiter.check_and_record(peer.ip(), now) {
            let _ = write_http_response(
                stream,
                429,
                "Too Many Requests",
                "application/json",
                b"{\"error\":\"rate limited\"}\n",
            );
            return;
        }
    }

    let nonce = {
        let mut store = shared.nonces.lock().unwrap_or_else(|p| p.into_inner());
        match store.issue(peer.ip(), now) {
            Ok(n) => n,
            Err(_) => {
                let _ = write_http_response(
                    stream,
                    500,
                    "Internal Server Error",
                    "application/json",
                    b"{\"error\":\"rng failure\"}\n",
                );
                return;
            }
        }
    };

    let algs = if shared.cfg.allow_legacy_ed25519 {
        "[\"bg-mldsa65-p384\",\"bg-mldsa65\",\"ecdsa-sha2-nistp384\",\"ssh-ed25519\"]"
    } else {
        "[\"bg-mldsa65-p384\",\"bg-mldsa65\",\"ecdsa-sha2-nistp384\"]"
    };

    let body = format!(
        "{{\"nonce\":\"{}\",\"expires_in\":{},\"host\":\"{}\",\"algs\":{}}}\n",
        encode_hex(&nonce),
        shared.cfg.nonce_ttl_secs,
        json_escape(&shared.cfg.host),
        algs
    );
    let _ = write_http_response(stream, 200, "OK", "application/json", body.as_bytes());
}

fn handle_action(
    stream: &mut TcpStream,
    peer: SocketAddr,
    body_bytes: &[u8],
    shared: &Arc<SharedState>,
) {
    let now = Instant::now();
    {
        let mut limiter = shared.limiter.lock().unwrap_or_else(|p| p.into_inner());
        if !limiter.check_and_record(peer.ip(), now) {
            let _ = write_http_response(
                stream,
                429,
                "Too Many Requests",
                "application/json",
                b"{\"error\":\"rate limited\"}\n",
            );
            return;
        }
    }

    let body_str = match std::str::from_utf8(body_bytes) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                b"{\"error\":\"non-utf8 body\"}\n",
            );
            return;
        }
    };

    let Some(action_str) = extract_json_string(body_str, "action") else {
        let _ = write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            b"{\"error\":\"missing action\"}\n",
        );
        return;
    };
    let Some(action) = Action::from_name(&action_str) else {
        let _ = write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            b"{\"error\":\"unknown action\"}\n",
        );
        return;
    };
    let Some(nonce_hex) = extract_json_string(body_str, "nonce") else {
        let _ = write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            b"{\"error\":\"missing nonce\"}\n",
        );
        return;
    };
    let Ok(nonce_bytes) = decode_hex_fixed::<NONCE_BYTES>(&nonce_hex) else {
        let _ = write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            b"{\"error\":\"invalid nonce hex\"}\n",
        );
        return;
    };

    // Determine v2 ("alg" + "sig_b64") vs legacy v1 ("sig" hex Ed25519).
    let parsed_auth = if let Some(alg_str) = extract_json_string(body_str, "alg") {
        let Some(alg) = KeyAlgorithm::from_name(&alg_str) else {
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                b"{\"error\":\"unsupported algorithm\"}\n",
            );
            return;
        };
        if alg.is_legacy() && !shared.cfg.allow_legacy_ed25519 {
            let _ = write_http_response(
                stream,
                401,
                "Unauthorized",
                "application/json",
                b"{\"error\":\"legacy ed25519 disabled\"}\n",
            );
            return;
        }
        let Some(sig_b64) = extract_json_string(body_str, "sig_b64") else {
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                b"{\"error\":\"missing sig_b64\"}\n",
            );
            return;
        };
        let Ok(sig_bytes) = decode_base64(&sig_b64) else {
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                b"{\"error\":\"invalid sig_b64\"}\n",
            );
            return;
        };
        let kid = extract_json_string(body_str, "kid");
        AuthPayload::V2 {
            alg,
            kid,
            sig_bytes,
        }
    } else {
        if !shared.cfg.allow_legacy_ed25519 {
            let _ = write_http_response(
                stream,
                401,
                "Unauthorized",
                "application/json",
                b"{\"error\":\"legacy v1 ed25519 disabled; upgrade client key\"}\n",
            );
            return;
        }
        let Some(sig_hex) = extract_json_string(body_str, "sig") else {
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                b"{\"error\":\"missing sig\"}\n",
            );
            return;
        };
        let Ok(sig_bytes) = decode_hex_fixed::<SIG_BYTES>(&sig_hex) else {
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                b"{\"error\":\"invalid sig hex\"}\n",
            );
            return;
        };
        AuthPayload::LegacyV1 { sig_bytes }
    };

    // Always consume the nonce BEFORE signature verification to prevent replay/oracle attacks.
    let nonce_valid = {
        let mut store = shared.nonces.lock().unwrap_or_else(|p| p.into_inner());
        store.consume(&nonce_bytes, peer.ip(), now)
    };
    if !nonce_valid {
        let msg = format!(
            "REJECT invalid/expired nonce peer={} action={}",
            peer.ip(),
            action.as_str()
        );
        log::info(&msg);
        shared.audit_syslog(&msg);
        let _ = write_http_response(
            stream,
            401,
            "Unauthorized",
            "application/json",
            b"{\"error\":\"invalid or expired nonce\"}\n",
        );
        return;
    }

    let nonce_lower = nonce_hex.to_ascii_lowercase();
    let matched_key = match parsed_auth {
        AuthPayload::V2 {
            alg,
            ref kid,
            ref sig_bytes,
        } => shared.cfg.authorized_keys.iter().find(|k| {
            if k.algorithm() != alg {
                return false;
            }
            if let Some(ref want_kid) = kid {
                if &k.key_id != want_kid {
                    return false;
                }
            }
            k.verify_action_v2(alg, &shared.cfg.host, action, &nonce_lower, sig_bytes)
        }),
        AuthPayload::LegacyV1 { ref sig_bytes } => shared
            .cfg
            .authorized_keys
            .iter()
            .find(|k| k.verify_action(&shared.cfg.host, action, &nonce_lower, sig_bytes)),
    };

    let Some(key) = matched_key else {
        let msg = format!(
            "REJECT bad signature peer={} action={}",
            peer.ip(),
            action.as_str()
        );
        log::info(&msg);
        shared.audit_syslog(&msg);
        let _ = write_http_response(
            stream,
            401,
            "Unauthorized",
            "application/json",
            b"{\"error\":\"invalid signature\"}\n",
        );
        return;
    };

    let audit = format!(
        "ACCEPT peer={} alg={} key={} action={} dry_run={}",
        peer.ip(),
        key.algorithm().as_str(),
        key.key_id,
        action.as_str(),
        shared.cfg.dry_run
    );
    log::info(&audit);
    shared.audit_syslog(&audit);

    match action {
        Action::Status => {
            let text = collect_status(&shared.cfg.host, shared.mem, shared.cfg.dry_run);
            let _ = write_http_response(
                stream,
                200,
                "OK",
                "text/plain; charset=utf-8",
                text.as_bytes(),
            );
        }
        Action::Dmesg => {
            let text = read_dmesg(MAX_DMESG_BYTES);
            let _ = write_http_response(
                stream,
                200,
                "OK",
                "text/plain; charset=utf-8",
                text.as_bytes(),
            );
        }
        Action::SyncAndReboot => {
            let resp = format!(
                "{{\"ok\":true,\"action\":\"sync-and-reboot\",\"dry_run\":{}}}\n",
                shared.cfg.dry_run
            );
            let _ = write_http_response(stream, 200, "OK", "application/json", resp.as_bytes());
            trigger_reboot(
                true,
                shared.cfg.sync_timeout_secs,
                shared.cfg.dry_run,
                &shared.sync_tx,
            );
        }
        Action::ForceReboot => {
            let resp = format!(
                "{{\"ok\":true,\"action\":\"force-reboot\",\"dry_run\":{}}}\n",
                shared.cfg.dry_run
            );
            let _ = write_http_response(stream, 200, "OK", "application/json", resp.as_bytes());
            trigger_reboot(
                false,
                shared.cfg.sync_timeout_secs,
                shared.cfg.dry_run,
                &shared.sync_tx,
            );
        }
    }
}

enum AuthPayload {
    V2 {
        alg: KeyAlgorithm,
        kid: Option<String>,
        sig_bytes: Vec<u8>,
    },
    LegacyV1 {
        sig_bytes: [u8; SIG_BYTES],
    },
}
