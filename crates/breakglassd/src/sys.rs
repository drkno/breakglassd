use std::fmt::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc;
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
use breakglass_proto::sanitize_line;

use crate::log;

/// Twice what `prefault_stack` touches, so the helper never runs close to its guard page.
const SYNC_HELPER_STACK_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct MemoryHardeningStatus {
    pub mlockall_ok: bool,
    pub oom_adj_ok: bool,
}

/// Pre-faults `128 KiB` of the calling thread's stack so pages are physically mapped
/// before handling requests (especially ML-DSA verification scratch space) under mlockall.
pub fn prefault_stack() {
    let mut stack_probe = [0u8; 128 * 1024];
    for i in (0..stack_probe.len()).step_by(4096) {
        stack_probe[i] = (i & 0xff) as u8;
    }
    std::hint::black_box(&stack_probe);
}

/// Pins process pages in physical RAM and protects against OOM killer on Linux.
/// Must be called AFTER loading config/keys and BEFORE entering the serve loop.
pub fn harden_memory(allow_unlocked: bool) -> Result<MemoryHardeningStatus, String> {
    prefault_stack();

    #[cfg(target_os = "linux")]
    {
        let oom_adj_ok = std::fs::write("/proc/self/oom_score_adj", b"-1000\n").is_ok();
        let rc = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if !allow_unlocked {
                return Err(format!(
                    "mlockall(MCL_CURRENT|MCL_FUTURE) failed: {} (run as root or with CAP_IPC_LOCK + LimitMEMLOCK=infinity, or pass --allow-unlocked for dev)",
                    err
                ));
            }
            log::warn(&format!(
                "mlockall failed ({}), continuing due to --allow-unlocked",
                err
            ));
            return Ok(MemoryHardeningStatus {
                mlockall_ok: false,
                oom_adj_ok,
            });
        }
        Ok(MemoryHardeningStatus {
            mlockall_ok: true,
            oom_adj_ok,
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = allow_unlocked;
        log::info("non-Linux host: mlockall, oom_score_adj and sysrq are Linux-only (dev mode)");
        Ok(MemoryHardeningStatus {
            mlockall_ok: false,
            oom_adj_ok: false,
        })
    }
}

/// Pre-bound non-blocking UDP syslog sender (avoids creating sockets at runtime).
pub struct SyslogSender {
    sock: UdpSocket,
    target: SocketAddr,
}

impl SyslogSender {
    pub fn new(target: SocketAddr) -> Option<Self> {
        let bind_addr = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = UdpSocket::bind(bind_addr).ok()?;
        let _ = sock.set_nonblocking(true);
        Some(Self { sock, target })
    }

    pub fn send(&self, host: &str, msg: &str) {
        // Priority 37 = auth (4)*8 + notice (5)
        let packet = format!("<37>breakglassd[{}]: [{}] {}", std::process::id(), host, msg);
        let _ = self.sock.send_to(packet.as_bytes(), self.target);
    }
}

/// Pre-spawned SysRq 's' helper thread so `sync-and-reboot` never spawns threads at runtime.
pub fn spawn_sync_helper() -> std::io::Result<mpsc::SyncSender<()>> {
    let (tx, rx) = mpsc::sync_channel::<()>(1);
    std::thread::Builder::new()
        .name("bg-sync-helper".to_string())
        .stack_size(SYNC_HELPER_STACK_BYTES)
        .spawn(move || {
            prefault_stack();
            while rx.recv().is_ok() {
                #[cfg(target_os = "linux")]
                {
                    let _ = std::fs::write("/proc/sysrq-trigger", b"s");
                }
            }
        })?;
    Ok(tx)
}

/// Pure kernel/procfs status collector — NEVER touches disk filesystems or spawns subprocesses.
pub fn collect_status(host: &str, mem: MemoryHardeningStatus, dry_run: bool) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "=== breakglassd status ({}) ===", host);
    let _ = writeln!(
        out,
        "pid={} mlockall={} oom_score_adj={} dry_run={}",
        std::process::id(),
        mem.mlockall_ok,
        mem.oom_adj_ok,
        dry_run
    );

    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            let mut rss = "?";
            let mut lck = "?";
            for line in status.lines() {
                if let Some(v) = line.strip_prefix("VmRSS:") {
                    rss = v.trim();
                } else if let Some(v) = line.strip_prefix("VmLck:") {
                    lck = v.trim();
                }
            }
            let _ = writeln!(out, "daemon_mem: VmRSS={} VmLck={}", rss, lck);
        }

        if let Ok(up) = std::fs::read_to_string("/proc/uptime") {
            let _ = writeln!(out, "uptime: {}", up.trim());
        }
        if let Ok(la) = std::fs::read_to_string("/proc/loadavg") {
            let _ = writeln!(out, "loadavg: {}", la.trim());
        }
        if let Ok(mi) = std::fs::read_to_string("/proc/meminfo") {
            let _ = writeln!(out, "\n--- meminfo ---");
            for line in mi.lines() {
                if line.starts_with("MemTotal:")
                    || line.starts_with("MemFree:")
                    || line.starts_with("MemAvailable:")
                    || line.starts_with("SwapTotal:")
                    || line.starts_with("SwapFree:")
                {
                    let _ = writeln!(out, "{}", line);
                }
            }
        }

        if let Ok(entries) = std::fs::read_dir("/sys/class/nvme") {
            let _ = writeln!(out, "\n--- nvme ---");
            let mut names: Vec<String> = entries
                .filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect();
            names.sort();
            for name in names {
                let base = format!("/sys/class/nvme/{}", name);
                let state = std::fs::read_to_string(format!("{}/state", base))
                    .unwrap_or_else(|_| "?".into());
                let model = std::fs::read_to_string(format!("{}/model", base))
                    .unwrap_or_else(|_| "?".into());
                let fw = std::fs::read_to_string(format!("{}/firmware_rev", base))
                    .unwrap_or_else(|_| "?".into());
                let _ = writeln!(
                    out,
                    "{}: state={} model={} fw={}",
                    name,
                    state.trim(),
                    model.trim(),
                    fw.trim()
                );
            }
        }

        if let Ok(md) = std::fs::read_to_string("/proc/mdstat") {
            let _ = writeln!(out, "\n--- mdstat ---\n{}", md.trim());
        }

        let mut total_procs = 0usize;
        let mut d_state: Vec<String> = Vec::new();
        if let Ok(proc_dir) = std::fs::read_dir("/proc") {
            for entry in proc_dir.flatten() {
                let fname = entry.file_name();
                let Some(s) = fname.to_str() else { continue };
                if !s.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                total_procs += 1;
                let stat_path = format!("/proc/{}/stat", s);
                if let Ok(raw) = std::fs::read(&stat_path) {
                    // Process names are arbitrary bytes chosen by local users.
                    let stat = String::from_utf8_lossy(&raw);
                    if let Some(rparen) = stat.rfind(')') {
                        let rest = stat[rparen + 1..].trim_start();
                        if rest.starts_with('D') {
                            let comm = stat
                                .find('(')
                                .map(|lp| &stat[lp + 1..rparen])
                                .unwrap_or("?");
                            if d_state.len() < 50 {
                                d_state.push(format!("  pid={} comm={}", s, sanitize_line(comm)));
                            }
                        }
                    }
                }
            }
        }
        let _ = writeln!(
            out,
            "\n--- processes ---\ntotal={} d_state_count={}",
            total_procs,
            d_state.len()
        );
        for line in &d_state {
            let _ = writeln!(out, "{}", line);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = writeln!(out, "(Linux /proc and /sys metrics unavailable on this OS)");
    }

    out
}

/// Reads the kernel ring buffer via the Linux syslog(2) syscall (zero disk I/O, zero subprocesses).
pub fn read_dmesg(max_tail_bytes: usize) -> String {
    #[cfg(target_os = "linux")]
    {
        const SYSLOG_ACTION_READ_ALL: libc::c_int = 3;
        const SYSLOG_ACTION_SIZE_BUFFER: libc::c_int = 10;

        let buf_size = unsafe {
            let sz = libc::syscall(libc::SYS_syslog, SYSLOG_ACTION_SIZE_BUFFER, 0, 0);
            if sz > 0 {
                (sz as usize).min(256 * 1024)
            } else {
                64 * 1024
            }
        };
        let mut buf = vec![0u8; buf_size];
        let n = unsafe {
            libc::syscall(
                libc::SYS_syslog,
                SYSLOG_ACTION_READ_ALL,
                buf.as_mut_ptr(),
                buf.len() as libc::c_int,
            )
        };
        if n < 0 {
            return format!(
                "syslog(SYSLOG_ACTION_READ_ALL) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let n = (n as usize).min(buf.len());
        let slice = if n > max_tail_bytes {
            &buf[n - max_tail_bytes..n]
        } else {
            &buf[..n]
        };
        let text = String::from_utf8_lossy(slice);
        if n > max_tail_bytes {
            if let Some(pos) = text.find('\n') {
                return text[pos + 1..].to_string();
            }
        }
        text.into_owned()
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = max_tail_bytes;
        "(dmesg via syslog(2) is only available on Linux)".to_string()
    }
}

/// Triggers an immediate kernel reboot without invoking any userspace binaries
/// or spawning threads at runtime.
pub fn trigger_reboot(
    sync_first: bool,
    sync_timeout_secs: u64,
    dry_run: bool,
    sync_tx: &mpsc::SyncSender<()>,
) {
    if dry_run {
        log::warn(&format!(
            "DRY-RUN: would execute reboot (sync_first={}, sync_timeout_secs={})",
            sync_first, sync_timeout_secs
        ));
        return;
    }

    #[cfg(target_os = "linux")]
    {
        std::thread::sleep(Duration::from_millis(250));

        let _ = std::fs::write("/proc/sys/kernel/sysrq", b"1");

        if sync_first {
            // Wake the pre-spawned sync helper thread; never spawns threads at runtime.
            let _ = sync_tx.try_send(());
            std::thread::sleep(Duration::from_secs(sync_timeout_secs));
        }

        if std::fs::write("/proc/sysrq-trigger", b"b").is_err() {
            unsafe {
                libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
            }
        }
        std::thread::sleep(Duration::from_millis(500));
        unsafe {
            libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sync_first, sync_timeout_secs, sync_tx);
        log::info("reboot requested on non-Linux dev host (no-op)");
    }
}
