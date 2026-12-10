use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const MAX_TRACKED_PEERS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNet {
    V4 { addr: u32, mask: u32 },
    V6 { addr: u128, mask: u128 },
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

impl IpNet {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty CIDR".to_string());
        }
        let (addr_str, prefix_opt) = match trimmed.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (trimmed, None),
        };
        let ip: IpAddr = addr_str
            .parse()
            .map_err(|_| format!("invalid IP address: {trimmed}"))?;
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("invalid IPv4 prefix: {trimmed}"))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix out of range: {trimmed}"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                let addr = u32::from(v4) & mask;
                Ok(IpNet::V4 { addr, mask })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("invalid IPv6 prefix: {trimmed}"))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix out of range: {trimmed}"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                let addr = u128::from(v6) & mask;
                Ok(IpNet::V6 { addr, mask })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, normalize_ip(ip)) {
            (IpNet::V4 { addr, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == addr,
            (IpNet::V6 { addr, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == addr,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    pub enforced: bool,
    pub nets: Vec<IpNet>,
}

impl Allowlist {
    pub fn from_cidrs(enforced: bool, cidrs: &[String]) -> Result<Self, String> {
        let mut nets = Vec::with_capacity(cidrs.len());
        for raw in cidrs {
            nets.push(IpNet::parse(raw)?);
        }
        Ok(Self { enforced, nets })
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        if norm.is_loopback() {
            return true;
        }
        if !self.enforced {
            return true;
        }
        self.nets.iter().any(|net| net.contains(norm))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Credential {
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub passwords: Vec<String>,
    #[serde(default)]
    pub expiring: Vec<(String, f64)>,
    #[serde(default)]
    pub anonymous: bool,
}

impl Credential {
    pub fn enabled(&self) -> bool {
        self.anonymous || !self.passwords.is_empty() || !self.expiring.is_empty()
    }

    pub fn accepts(&self, head: &[u8], now_unix: Option<f64>) -> bool {
        if self.anonymous {
            return true;
        }
        if self.passwords.is_empty() && self.expiring.is_empty() {
            return false;
        }
        let Some(supplied) = extract_basic_token(head) else {
            return false;
        };
        let mut expected = Vec::with_capacity(self.user.len() + 64);
        for password in &self.passwords {
            if password.is_empty() {
                continue;
            }
            expected.clear();
            expected.extend_from_slice(self.user.as_bytes());
            expected.push(b':');
            expected.extend_from_slice(password.as_bytes());
            if ct_eq(&supplied, &expected) {
                return true;
            }
        }
        if !self.expiring.is_empty() {
            let now = now_unix.unwrap_or_else(unix_now);
            for (password, until) in &self.expiring {
                if password.is_empty() || now >= *until {
                    continue;
                }
                expected.clear();
                expected.extend_from_slice(self.user.as_bytes());
                expected.push(b':');
                expected.extend_from_slice(password.as_bytes());
                if ct_eq(&supplied, &expected) {
                    return true;
                }
            }
        }
        false
    }
}

pub fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Constant-time byte slice comparison (does not short-circuit on mismatch).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= ba ^ bb;
    }
    diff == 0
}

fn extract_basic_token(head: &[u8]) -> Option<Vec<u8>> {
    let mut lines = head.split(|&b| b == b'\n');
    // Skip request line.
    lines.next()?;
    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = trim_ascii(&line[..colon]);
        if !name.eq_ignore_ascii_case(b"proxy-authorization") {
            continue;
        }
        let value = trim_ascii(&line[colon + 1..]);
        let space = value.iter().position(|&b| b == b' ' || b == b'\t')?;
        let scheme = &value[..space];
        if !scheme.eq_ignore_ascii_case(b"basic") {
            return None;
        }
        let token = trim_ascii(&value[space + 1..]);
        return decode_base64(token);
    }
    None
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Standard Base64 decoder (matches Python `base64.b64decode(token, validate=False)`
/// by ignoring non-alphabet ASCII whitespace/control characters cleanly).
pub fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    let mut padding = 0usize;
    for &b in input {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            _ if b.is_ascii_whitespace() => continue,
            _ => continue,
        };
        if padding > 0 {
            return None;
        }
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    match vals.len() - i {
        2 => {
            let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            let n = ((vals[i] as u32) << 18)
                | ((vals[i + 1] as u32) << 12)
                | ((vals[i + 2] as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => {}
    }
    Some(out)
}

#[derive(Default)]
struct LimiterMaps {
    fails: HashMap<String, (u32, Instant)>,
    reject_log: HashMap<String, Instant>,
}

pub struct AuthLimiter {
    limit: u32,
    window: Duration,
    maps: Mutex<LimiterMaps>,
    rejected: AtomicU64,
}

impl AuthLimiter {
    pub fn new(limit: u32, window_secs: f64) -> Self {
        Self {
            limit,
            window: Duration::from_secs_f64(window_secs.max(1.0)),
            maps: Mutex::new(LimiterMaps::default()),
            rejected: AtomicU64::new(0),
        }
    }

    pub fn rejected_count(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// Record an authentication failure for `peer`.
    /// Returns `(over_budget, should_log, total_rejected)`.
    pub fn record_failure(&self, peer: &str) -> (bool, bool, u64) {
        let total = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        let now = Instant::now();
        let mut guard = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        if guard.fails.len() >= MAX_TRACKED_PEERS {
            self.prune(&mut guard, now);
        }
        let entry = guard.fails.entry(peer.to_string()).or_insert((0, now));
        if now.duration_since(entry.1) > self.window {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);
        let over_budget = entry.0 >= self.limit;

        let should_log = match guard.reject_log.get(peer) {
            Some(&last) => now.duration_since(last) >= Duration::from_secs(5),
            None => true,
        };
        if should_log {
            guard.reject_log.insert(peer.to_string(), now);
        }
        (over_budget, should_log, total)
    }

    fn prune(&self, maps: &mut LimiterMaps, now: Instant) {
        let win = self.window;
        maps.fails
            .retain(|_, (_, started)| now.duration_since(*started) <= win);
        let log_win = win.max(Duration::from_secs(60));
        maps.reject_log
            .retain(|_, ts| now.duration_since(*ts) <= log_win);
        if maps.fails.len() >= MAX_TRACKED_PEERS {
            let excess = maps.fails.len() - (MAX_TRACKED_PEERS / 2);
            let keys: Vec<String> = maps.fails.keys().take(excess).cloned().collect();
            for k in keys {
                maps.fails.remove(&k);
            }
        }
        if maps.reject_log.len() >= MAX_TRACKED_PEERS {
            let excess = maps.reject_log.len() - (MAX_TRACKED_PEERS / 2);
            let keys: Vec<String> = maps.reject_log.keys().take(excess).cloned().collect();
            for k in keys {
                maps.reject_log.remove(&k);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_and_expiring_grace() {
        let cred = Credential {
            user: "relayd".to_string(),
            passwords: vec!["current".to_string()],
            expiring: vec![("grace".to_string(), 1000.0)],
            anonymous: false,
        };
        // base64("relayd:current") = cmVsYXlkOmN1cnJlbnQ=
        let ok_head = b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic cmVsYXlkOmN1cnJlbnQ=\r\n\r\n";
        assert!(cred.accepts(ok_head, Some(500.0)));

        // base64("relayd:grace") = cmVsYXlkOmdyYWNl
        let grace_head = b"CONNECT example.com:443 HTTP/1.1\r\nproxy-authorization: basic cmVsYXlkOmdyYWNl\r\n\r\n";
        assert!(cred.accepts(grace_head, Some(999.0)));
        assert!(!cred.accepts(grace_head, Some(1001.0)));

        // wrong password
        let bad_head = b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic cmVsYXlkOndyb25n\r\n\r\n";
        assert!(!cred.accepts(bad_head, Some(500.0)));
    }

    #[test]
    fn rate_limiter_trips_at_budget() {
        let limiter = AuthLimiter::new(3, 60.0);
        assert!(!limiter.record_failure("10.0.0.1").0);
        assert!(!limiter.record_failure("10.0.0.1").0);
        assert!(limiter.record_failure("10.0.0.1").0);
        assert_eq!(limiter.rejected_count(), 3);
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn allowlist_matches_ipv4_cidr_mapped_ipv6_and_loopback() {
        let list = Allowlist::from_cidrs(
            true,
            &["35.94.50.168".to_string(), "10.20.0.0/16".to_string()],
        )
        .unwrap();
        assert!(list.allows("35.94.50.168".parse().unwrap()));
        assert!(list.allows("::ffff:35.94.50.168".parse().unwrap()));
        assert!(list.allows("10.20.5.9".parse().unwrap()));
        assert!(list.allows("127.0.0.1".parse().unwrap()));
        assert!(list.allows("::1".parse().unwrap()));
        assert!(!list.allows("35.94.50.169".parse().unwrap()));
        assert!(!list.allows("192.168.1.1".parse().unwrap()));

        // Enforced with empty nets blocks all non-loopback peers (all unchecked).
        let paused = Allowlist::from_cidrs(true, &[]).unwrap();
        assert!(paused.allows("127.0.0.1".parse().unwrap()));
        assert!(!paused.allows("35.94.50.168".parse().unwrap()));

        // Unenforced allows everyone (0 saved entries).
        let open = Allowlist::from_cidrs(false, &[]).unwrap();
        assert!(open.allows("35.94.50.168".parse().unwrap()));
    }
}
