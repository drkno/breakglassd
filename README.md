# `breakglassd`

Minimal, auditable, **in-memory-only** Rust recovery daemon (`breakglassd`) and operator CLI (`breakglass`) designed to survive dead storage pools, wedged ZFS/NVMe controllers, and locked-out SSH/Web UIs.

## Why It Survives When Storage Dies

When a root or system storage pool locks up (for example, an NVMe controller failure suspending a NAS storage pool), regular daemons hang in kernel `D`-state on page faults, `.so` loads, disk writes, or subprocess `exec`s.

`breakglassd` avoids every one of those failure modes:
- **Zero C dependencies, 100% static `musl` binary** (under 1 MiB stripped).
- **`mlockall(MCL_CURRENT | MCL_FUTURE)`** + 128 KiB stack pre-fault per thread (1 MiB worker stacks) + `oom_score_adj = -1000` at startup (fails closed on Linux if `mlockall` fails unless `--allow-unlocked` is passed).
- **Config and authorized keys loaded once at startup** into pinned RAM.
- **Pre-spawned fixed worker pool & sync helper** (`workers = 8`, bounded queue, at most 2 connections per client, 3 s total request deadline against Slowloris, pre-bound syslog UDP socket) — zero runtime thread creation or unbounded heap growth.
- **Logging that cannot block:** log lines go through a bounded queue to one thread and are dropped if stderr (usually journald) stalls or disappears.
- **Zero disk I/O and zero subprocesses at runtime:**
  - `status` reads only `/proc` and `/sys` (uptime, load, meminfo, `mdstat`, `/sys/class/nvme/*/state`, and processes stuck in `D`-state).
  - `dmesg` reads the kernel ring buffer directly via `syslog(2)` (`SYSLOG_ACTION_READ_ALL`).
  - `sync-and-reboot` writes `1` to `/proc/sys/kernel/sysrq`, fires SysRq `s` on a detached thread capped at `sync_timeout_secs`, then fires SysRq `b` (with `reboot(2)` syscall fallback).
  - `force-reboot` skips sync and fires SysRq `b` immediately.
- **Strong, post-quantum, replay-proof auth:**
  - Fail-closed IP CIDR allowlist (`allow = ...`).
  - Fixed-size per-IP rate limiter (`rate_limit_per_min`) and per-IP nonce cap (max 4 active nonces per IP).
  - Single-use 32-byte `getrandom(2)` challenge nonce bound to client IP (constant-time compared via `subtle`) and expiring in `nonce_ttl_secs` (always burned on first attempt, even on bad signature).
  - **Hybrid Post-Quantum (`bg-mldsa65-p384`, FIPS 204 ML-DSA-65 + ECDSA P-384)**, **pure FIPS 204 ML-DSA-65 (`bg-mldsa65`)**, and **standard OpenSSH ECDSA P-384 (`ecdsa-sha2-nistp384`)** over a v2 canonical payload binding `breakglassd-v2`, `alg`, target `host`, `action`, and `nonce` (plus FIPS 204 context `b"breakglassd-v2"`).
  - Legacy `ssh-ed25519` is **disabled by default** (opt-in via `allow_legacy_ed25519 = true` during migration).

## Workspace Layout

- `crates/breakglass-proto` — shared protocol, public key parser, CIDR matcher, bounded HTTP/1.1 parser, JSON helpers.
- `crates/breakglassd` — minimal static Linux daemon (8 direct external crates, including those of `breakglass-proto`: `ed25519-dalek`, `fips204`, `getrandom`, `libc`, `p384`, `sha2`, `subtle`, `zeroize`; `cargo tree -p breakglassd -e normal` lists everything).
- `crates/breakglass` — operator CLI (`health`, `status`, `dmesg`, `reboot`, `force-reboot`, `keygen`).
- `deploy/` — example config, hardened `systemd` unit, and QNAP `autorun` launcher and supervisor.

## Security Model and Limits

- Requests are signed; **responses are not authenticated or encrypted.** Someone who can intercept traffic can read `status`/`dmesg` output, block requests, or fake a reply. They cannot forge a request. Confirm a reboot independently (ping, uptime), and use a VPN across untrusted networks.
- Reboot commands with `--yes` require `--expect-host`, so a signature is never made for a host you did not name.
- Per-client limits stop one machine from blocking the others. Several allowlisted machines acting together can still exhaust the workers, so keep `allow` narrow.
- The `fips204` ML-DSA implementation has no published independent audit that we know of; the default hybrid key also requires a valid ECDSA P-384 signature.

## Build

Requires Rust 1.101 or newer. Release builds use `trim-paths`, so your home directory does not end up in the binaries; debug builds still contain local paths and should not be shared.

### 1. Run tests & build operator CLI (macOS or Linux)
```bash
cargo test --locked --workspace
cargo build --locked --release -p breakglass
# Binary: target/release/breakglass
```

### 2. Build static Linux `x86_64` musl daemon (`breakglassd`)

**Option A — Cross-compile directly from macOS (pure Rust, no C cross-compiler needed):**
```bash
rustup target add x86_64-unknown-linux-musl
make daemon-musl
# Binary: target/x86_64-unknown-linux-musl/release/breakglassd
```

**Option B — Docker build (pinned toolchain image and locked dependencies):**
```bash
docker build -f Dockerfile.build --output type=local,dest=./dist .
```

**Option C — Native build on a Linux host :**
```bash
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --target x86_64-unknown-linux-musl -p breakglassd
```

Verify static linking on Linux:
```bash
file breakglassd   # statically linked
ldd breakglassd    # not a dynamic executable
```

## Usage

```bash
# Create a dedicated hybrid post-quantum keypair (ML-DSA-65 + ECDSA P-384, default)
./target/release/breakglass keygen -t mldsa65-p384 -o ~/.ssh/id_breakglass_mldsa65_p384 -c "admin-breakglass"

# Or reuse/generate a standard OpenSSH ECDSA P-384 key:
# ./target/release/breakglass keygen -t p384 -o ~/.ssh/id_breakglass_ecdsa_p384 -c "admin-breakglass"

# Unauthenticated health probe (still IP-allowlisted; suitable for Uptime Kuma)
# Exits non-zero if the daemon is unreachable, not locked in memory, or in --dry-run
breakglass health 192.0.2.10:9922

# Authenticated pure-kernel diagnostics
breakglass status 192.0.2.10:9922 -k ~/.ssh/id_breakglass_mldsa65_p384
breakglass dmesg  192.0.2.10:9922 -k ~/.ssh/id_breakglass_mldsa65_p384

# Authenticated kernel reboot (prompts to type target hostname unless --yes)
breakglass reboot       192.0.2.10:9922 -k ~/.ssh/id_breakglass_mldsa65_p384 --expect-host nas-1
breakglass force-reboot 192.0.2.10:9922 -k ~/.ssh/id_breakglass_mldsa65_p384 --expect-host nas-1
```

## Deployment

### Linux with systemd (e.g. Ubuntu)
```bash
sudo install -m 755 -o root -g root breakglassd /usr/local/sbin/breakglassd
sudo install -d -m 700 /etc/breakglassd
sudo install -m 600 deploy/config.example.conf /etc/breakglassd/breakglassd.conf
# Edit bind IP, host, allow CIDRs, and authorized_keys_file -> /etc/breakglassd/authorized_keys
sudo install -m 644 deploy/breakglassd.service /etc/systemd/system/breakglassd.service
sudo systemctl daemon-reload
sudo systemctl enable --now breakglassd
sudo systemctl status breakglassd
```
Confirm memory locking is active via `breakglass status <ip>:9922` (`mlockall=true`, `VmLck` ≈ `VmRSS`).

### QNAP QuTS hero
Store everything on **`/etc/config/.breakglass/`** (the system partition — **never** on a storage pool or `/share/...`):
1. `sudo mkdir -p /etc/config/.breakglass && sudo chmod 700 /etc/config/.breakglass`
2. Copy static `breakglassd` to `/etc/config/.breakglass/breakglassd` (`chmod 700`).
3. Create `/etc/config/.breakglass/breakglassd.conf` and `/etc/config/.breakglass/authorized_keys` (`chmod 600`).
4. Launch via [`deploy/qnap/autorun-snippet.sh`](deploy/qnap/autorun-snippet.sh) from QNAP's `autorun.sh`. It restarts the daemon if it exits and sends problems to the kernel log (`dmesg | grep breakglassd`). The request audit trail is left out there, because that log may be world-readable; set `syslog_udp` to keep one.

### Uptime Kuma Monitoring
Add an HTTP(s) monitor for `http://<host-lan-ip>:9922/health` (JSON query `ok == true`) so you know if `breakglassd` stops running. `ok` is also `false` if memory is not locked or the daemon was left in `--dry-run`. The HTTP status is 200 either way, so check the JSON value.
