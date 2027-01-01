use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use breakglass_proto::{
    parse_authorized_key_line, parse_authorized_keys, AuthorizedKey, Cidr, IpAllowlist,
};

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub host: String,
    pub allowlist: IpAllowlist,
    pub allow_cidrs_raw: Vec<Cidr>,
    pub authorized_keys: Vec<AuthorizedKey>,
    pub allow_legacy_ed25519: bool,
    pub nonce_ttl_secs: u64,
    pub rate_limit_per_min: u32,
    pub workers: usize,
    pub sync_timeout_secs: u64,
    pub syslog_udp: Option<SocketAddr>,
    pub dry_run: bool,
    pub allow_unlocked: bool,
}

pub struct CliArgs {
    pub config_path: PathBuf,
    pub dry_run: bool,
    pub allow_unlocked: bool,
    pub allow_any_ip: bool,
    pub log_problems_only: bool,
}

pub fn parse_cli() -> Result<CliArgs, String> {
    let mut config_path: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut allow_unlocked = false;
    let mut allow_any_ip = false;
    let mut log_problems_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                let p = args
                    .next()
                    .ok_or_else(|| "missing value for --config".to_string())?;
                config_path = Some(PathBuf::from(p));
            }
            "--dry-run" => dry_run = true,
            "--allow-unlocked" => allow_unlocked = true,
            "--allow-any-ip" => allow_any_ip = true,
            "--log-problems-only" => log_problems_only = true,
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {}", other)),
        }
    }

    let config_path =
        config_path.ok_or_else(|| "missing required --config <path> (see --help)".to_string())?;
    Ok(CliArgs {
        config_path,
        dry_run,
        allow_unlocked,
        allow_any_ip,
        log_problems_only,
    })
}

fn print_usage() {
    eprintln!(
        "breakglassd {}\n\
         In-memory-only break-glass recovery daemon.\n\n\
         USAGE:\n\
           breakglassd --config <path> [--dry-run] [--allow-unlocked] [--allow-any-ip] [--log-problems-only]\n\n\
         FLAGS:\n\
           -c, --config <path>   Path to config file (read once at startup)\n\
               --dry-run         Log reboot requests instead of rebooting the host\n\
               --allow-unlocked  Continue if mlockall() fails (dev/non-root testing)\n\
               --allow-any-ip    Allow connections from any IP if 'allow' is unset\n\
               --log-problems-only  Keep startup details and the request audit trail off stderr\n\
                                 (syslog_udp still gets them); use when stderr is the kernel log\n",
        env!("CARGO_PKG_VERSION")
    );
}

pub fn load_config(cli: &CliArgs) -> Result<Config, String> {
    let raw = fs::read_to_string(&cli.config_path)
        .map_err(|e| format!("failed to read config '{}': {}", cli.config_path.display(), e))?;

    let mut bind: Option<SocketAddr> = None;
    let mut host: Option<String> = None;
    let mut allow_cidrs: Vec<Cidr> = Vec::new();
    let mut authorized_keys: Vec<AuthorizedKey> = Vec::new();
    let mut authorized_keys_files: Vec<PathBuf> = Vec::new();
    let mut allow_legacy_ed25519 = false;
    let mut nonce_ttl_secs: u64 = 30;
    let mut rate_limit_per_min: u32 = 20;
    let mut workers: usize = 8;
    let mut sync_timeout_secs: u64 = 3;
    let mut syslog_udp: Option<SocketAddr> = None;

    for (line_no, raw_line) in raw.lines().enumerate() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("config line {}: expected 'key = value'", line_no + 1))?;
        let key = k.trim();
        let val = unquote(v.trim());

        match key {
            "bind" => {
                bind = Some(val.parse::<SocketAddr>().map_err(|e| {
                    format!("config line {}: invalid bind '{}': {}", line_no + 1, val, e)
                })?);
            }
            "host" => {
                if val.is_empty() {
                    return Err(format!("config line {}: host cannot be empty", line_no + 1));
                }
                host = Some(val.to_string());
            }
            "allow" => {
                for part in val.split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        let cidr = p
                            .parse::<Cidr>()
                            .map_err(|e| format!("config line {}: {}", line_no + 1, e))?;
                        allow_cidrs.push(cidr);
                    }
                }
            }
            "authorized_keys_file" => {
                authorized_keys_files.push(PathBuf::from(val));
            }
            "authorized_key" => {
                let ak = parse_authorized_key_line(val)
                    .map_err(|e| format!("config line {}: {}", line_no + 1, e))?;
                authorized_keys.push(ak);
            }
            "allow_legacy_ed25519" => {
                allow_legacy_ed25519 = parse_bool(val).ok_or_else(|| {
                    format!(
                        "config line {}: invalid allow_legacy_ed25519 '{}' (expected true/false)",
                        line_no + 1,
                        val
                    )
                })?;
            }
            "nonce_ttl_secs" => {
                nonce_ttl_secs = val
                    .parse::<u64>()
                    .map_err(|_| format!("config line {}: invalid nonce_ttl_secs", line_no + 1))?
                    .clamp(5, 120);
            }
            "rate_limit_per_min" => {
                rate_limit_per_min = val
                    .parse::<u32>()
                    .map_err(|_| {
                        format!("config line {}: invalid rate_limit_per_min", line_no + 1)
                    })?
                    .clamp(1, 600);
            }
            "workers" => {
                workers = val
                    .parse::<usize>()
                    .map_err(|_| format!("config line {}: invalid workers", line_no + 1))?
                    .clamp(1, 16);
            }
            "sync_timeout_secs" => {
                sync_timeout_secs = val
                    .parse::<u64>()
                    .map_err(|_| {
                        format!("config line {}: invalid sync_timeout_secs", line_no + 1)
                    })?
                    .clamp(1, 15);
            }
            "syslog_udp" => {
                if !val.is_empty() {
                    syslog_udp = Some(val.parse::<SocketAddr>().map_err(|e| {
                        format!(
                            "config line {}: invalid syslog_udp '{}': {}",
                            line_no + 1,
                            val,
                            e
                        )
                    })?);
                }
            }
            other => {
                return Err(format!(
                    "config line {}: unknown key '{}'",
                    line_no + 1,
                    other
                ));
            }
        }
    }

    for path in &authorized_keys_files {
        let key_text = fs::read_to_string(path).map_err(|e| {
            format!("failed to read authorized_keys_file '{}': {}", path.display(), e)
        })?;
        let mut parsed = parse_authorized_keys(&key_text)
            .map_err(|e| format!("{}: {}", path.display(), e))?;
        authorized_keys.append(&mut parsed);
    }

    if !allow_legacy_ed25519 {
        let legacy_count = authorized_keys
            .iter()
            .filter(|k| k.algorithm().is_legacy())
            .count();
        if legacy_count > 0 {
            crate::log::warn(&format!(
                "ignoring {} legacy ssh-ed25519 key(s) (set allow_legacy_ed25519 = true to enable during migration)",
                legacy_count
            ));
        }
        authorized_keys.retain(|k| !k.algorithm().is_legacy());
    }

    if authorized_keys.is_empty() {
        return Err(
            "no active authorized_key or authorized_keys_file entries loaded (use bg-mldsa65-p384, bg-mldsa65, or ecdsa-sha2-nistp384; or set allow_legacy_ed25519 = true during migration)"
                .to_string(),
        );
    }

    let bind = bind.ok_or_else(|| "missing required 'bind = <ip:port>' in config".to_string())?;

    let allowlist = if !allow_cidrs.is_empty() {
        IpAllowlist::from_cidrs(allow_cidrs.clone())
    } else if cli.allow_any_ip {
        IpAllowlist::allow_any()
    } else {
        return Err(
            "no 'allow = <cidr,...>' configured (fail-closed; pass --allow-any-ip to override)"
                .to_string(),
        );
    };

    let host = match host {
        Some(h) => h,
        None => get_system_hostname(),
    };

    Ok(Config {
        bind,
        host,
        allowlist,
        allow_cidrs_raw: allow_cidrs,
        authorized_keys,
        allow_legacy_ed25519,
        nonce_ttl_secs,
        rate_limit_per_min,
        workers,
        sync_timeout_secs,
        syslog_udp,
        dry_run: cli.dry_run,
        allow_unlocked: cli.allow_unlocked,
    })
}

fn parse_bool(val: &str) -> Option<bool> {
    match val.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn strip_comment(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        ""
    } else {
        line
    }
}

fn unquote(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

fn get_system_hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len() - 1) };
    if rc == 0 {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len() - 1);
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}
