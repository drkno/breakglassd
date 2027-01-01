use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use breakglass_proto::NONCE_BYTES;
use subtle::ConstantTimeEq;

const MAX_NONCES: usize = 64;
const MAX_NONCES_PER_CLIENT: usize = 4;
const MAX_RATE_ENTRIES: usize = 64;
/// Above the most connections that can be open or queued at once (16 workers, 4 queued each).
const MAX_TRACKED_CLIENTS: usize = 128;

/// Identity used for per-client limits. IPv6 clients are grouped by /64, because one
/// machine can use any address in its /64.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (!0u128 << 64))),
        },
    }
}

/// Fixed-capacity count of open and queued connections per client.
pub struct ConnTracker {
    slots: Mutex<[Option<(IpAddr, usize)>; MAX_TRACKED_CLIENTS]>,
    max_per_client: usize,
}

/// Releases its connection slot when dropped.
pub struct ConnGuard {
    tracker: Arc<ConnTracker>,
    client: IpAddr,
}

impl ConnTracker {
    pub fn new(max_per_client: usize) -> Self {
        Self {
            slots: Mutex::new([None; MAX_TRACKED_CLIENTS]),
            max_per_client,
        }
    }

    /// Returns `None` if this client already has its maximum number of connections.
    pub fn try_acquire(tracker: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let client = client_key(ip);
        let mut slots = tracker.slots.lock().unwrap_or_else(|p| p.into_inner());
        let idx = slots
            .iter()
            .position(|s| matches!(s, Some((c, _)) if *c == client))
            .or_else(|| slots.iter().position(Option::is_none))?;
        let open = slots[idx].map_or(0, |(_, n)| n);
        if open >= tracker.max_per_client {
            return None;
        }
        slots[idx] = Some((client, open + 1));
        Some(ConnGuard {
            tracker: Arc::clone(tracker),
            client,
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut slots = self.tracker.slots.lock().unwrap_or_else(|p| p.into_inner());
        for slot in slots.iter_mut() {
            if let Some((c, n)) = slot {
                if *c == self.client {
                    *n -= 1;
                    if *n == 0 {
                        *slot = None;
                    }
                    return;
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct NonceSlot {
    nonce: [u8; NONCE_BYTES],
    expires_at: Instant,
    issued_to: IpAddr,
}

/// Fixed-capacity in-memory single-use nonce store (zero unbounded heap growth)
/// with a per-client slot cap so one noisy allowlisted client cannot evict others.
/// The cap counts by [`client_key`], but a nonce is only valid from the exact address it
/// was issued to, so neighbours in the same /64 cannot use or burn it.
pub struct NonceStore {
    slots: [Option<NonceSlot>; MAX_NONCES],
    ttl: Duration,
}

impl NonceStore {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            slots: [None; MAX_NONCES],
            ttl: Duration::from_secs(ttl_secs),
        }
    }

    pub fn issue(&mut self, client_ip: IpAddr, now: Instant) -> Result<[u8; NONCE_BYTES], String> {
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::getrandom(&mut nonce).map_err(|e| format!("getrandom failed: {}", e))?;

        let entry = NonceSlot {
            nonce,
            expires_at: now + self.ttl,
            issued_to: client_ip,
        };

        // Purge expired slots and track per-client usage so one client cannot starve others.
        let client = client_key(client_ip);
        let mut free_idx: Option<usize> = None;
        let mut same_client_count = 0usize;
        let mut same_client_oldest_idx: Option<usize> = None;
        let mut same_client_oldest_exp = now + Duration::from_secs(3600);
        let mut global_oldest_idx = 0usize;
        let mut global_oldest_exp = now + Duration::from_secs(3600);

        for (i, slot) in self.slots.iter_mut().enumerate() {
            match *slot {
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(i);
                    }
                }
                Some(s) if s.expires_at <= now => {
                    *slot = None;
                    if free_idx.is_none() {
                        free_idx = Some(i);
                    }
                }
                Some(s) => {
                    if client_key(s.issued_to) == client {
                        same_client_count += 1;
                        if s.expires_at < same_client_oldest_exp {
                            same_client_oldest_exp = s.expires_at;
                            same_client_oldest_idx = Some(i);
                        }
                    }
                    if s.expires_at < global_oldest_exp {
                        global_oldest_exp = s.expires_at;
                        global_oldest_idx = i;
                    }
                }
            }
        }

        let target_idx = if same_client_count >= MAX_NONCES_PER_CLIENT {
            same_client_oldest_idx.unwrap_or(global_oldest_idx)
        } else {
            free_idx.unwrap_or(global_oldest_idx)
        };

        self.slots[target_idx] = Some(entry);
        Ok(nonce)
    }

    /// Consumes a nonce if it exists, is unexpired, and was issued to `client_ip`.
    /// Always deletes a matching nonce on first attempt (even if caller's sig fails).
    pub fn consume(&mut self, nonce: &[u8; NONCE_BYTES], client_ip: IpAddr, now: Instant) -> bool {
        let mut matched = false;
        for slot in self.slots.iter_mut() {
            if let Some(s) = *slot {
                if s.expires_at <= now {
                    *slot = None;
                    continue;
                }
                if bool::from(s.nonce.ct_eq(nonce)) {
                    *slot = None;
                    if s.issued_to == client_ip {
                        matched = true;
                    }
                }
            }
        }
        matched
    }
}

#[derive(Clone, Copy)]
struct RateSlot {
    ip: IpAddr,
    window_start: Instant,
    count: u32,
}

/// Fixed-capacity in-memory per-IP rate limiter.
pub struct RateLimiter {
    slots: [Option<RateSlot>; MAX_RATE_ENTRIES],
    max_per_min: u32,
}

impl RateLimiter {
    pub fn new(max_per_min: u32) -> Self {
        Self {
            slots: [None; MAX_RATE_ENTRIES],
            max_per_min,
        }
    }

    pub fn check_and_record(&mut self, ip: IpAddr, now: Instant) -> bool {
        let window = Duration::from_secs(60);
        let ip = client_key(ip);

        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_time = now;

        for (i, slot) in self.slots.iter_mut().enumerate() {
            match slot {
                Some(s) if s.ip == ip => {
                    if now.duration_since(s.window_start) >= window {
                        s.window_start = now;
                        s.count = 1;
                        return true;
                    }
                    if s.count >= self.max_per_min {
                        return false;
                    }
                    s.count += 1;
                    return true;
                }
                Some(s) => {
                    if now.duration_since(s.window_start) >= window {
                        *slot = None;
                        if free_idx.is_none() {
                            free_idx = Some(i);
                        }
                    } else if s.window_start < oldest_time {
                        oldest_time = s.window_start;
                        oldest_idx = i;
                    }
                }
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(i);
                    }
                }
            }
        }

        let idx = free_idx.unwrap_or(oldest_idx);
        self.slots[idx] = Some(RateSlot {
            ip,
            window_start: now,
            count: 1,
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_single_use_and_ip_bound() {
        let mut store = NonceStore::new(30);
        let now = Instant::now();
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();

        let n = store.issue(ip1, now).unwrap();
        assert!(!store.consume(&n, ip2, now + Duration::from_secs(1)));
        assert!(!store.consume(&n, ip1, now + Duration::from_secs(1)));

        let n2 = store.issue(ip1, now).unwrap();
        assert!(store.consume(&n2, ip1, now + Duration::from_secs(10)));
        assert!(!store.consume(&n2, ip1, now + Duration::from_secs(11)));

        let n3 = store.issue(ip1, now).unwrap();
        assert!(!store.consume(&n3, ip1, now + Duration::from_secs(31)));
    }

    #[test]
    fn per_ip_nonce_cap_protects_other_ips() {
        let mut store = NonceStore::new(30);
        let now = Instant::now();
        let victim: IpAddr = "192.0.2.10".parse().unwrap();
        let noisy: IpAddr = "192.0.2.99".parse().unwrap();

        let victim_nonce = store.issue(victim, now).unwrap();
        for i in 0..100 {
            let _ = store.issue(noisy, now + Duration::from_millis(i)).unwrap();
        }
        assert!(store.consume(&victim_nonce, victim, now + Duration::from_secs(1)));
    }

    #[test]
    fn nonce_cap_covers_an_ipv6_64_but_nonces_stay_bound_to_one_address() {
        let mut store = NonceStore::new(30);
        let now = Instant::now();
        let victim: IpAddr = "192.0.2.10".parse().unwrap();
        let victim_nonce = store.issue(victim, now).unwrap();
        for i in 0..200u32 {
            let ip: IpAddr = format!("2001:db8::{:x}", i + 1).parse().unwrap();
            store.issue(ip, now + Duration::from_millis(i.into())).unwrap();
        }
        assert!(store.consume(&victim_nonce, victim, now + Duration::from_secs(1)));

        let a: IpAddr = "2001:db8:1::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1::2".parse().unwrap();
        let n = store.issue(a, now).unwrap();
        assert!(!store.consume(&n, b, now));
    }

    #[test]
    fn connection_cap_is_per_client_and_released_on_drop() {
        let t = Arc::new(ConnTracker::new(2));
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let a_mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let g1 = ConnTracker::try_acquire(&t, a).unwrap();
        let _g2 = ConnTracker::try_acquire(&t, a_mapped).unwrap();
        assert!(ConnTracker::try_acquire(&t, a).is_none());
        assert!(ConnTracker::try_acquire(&t, b).is_some());
        drop(g1);
        assert!(ConnTracker::try_acquire(&t, a).is_some());

        // Addresses in one IPv6 /64 share a limit.
        let v6 = |s: &str| ConnTracker::try_acquire(&t, s.parse().unwrap());
        let _g3 = v6("2001:db8::1").unwrap();
        let _g4 = v6("2001:db8::2").unwrap();
        assert!(v6("2001:db8::3").is_none());
        assert!(v6("2001:db8:0:1::1").is_some());
    }

    #[test]
    fn rate_limiter_enforces_window() {
        let mut rl = RateLimiter::new(3);
        let now = Instant::now();
        let ip: IpAddr = "203.0.113.2".parse().unwrap();
        assert!(rl.check_and_record(ip, now));
        assert!(rl.check_and_record(ip, now + Duration::from_secs(1)));
        assert!(rl.check_and_record(ip, now + Duration::from_secs(2)));
        assert!(!rl.check_and_record(ip, now + Duration::from_secs(3)));
        assert!(rl.check_and_record(ip, now + Duration::from_secs(61)));
    }
}
