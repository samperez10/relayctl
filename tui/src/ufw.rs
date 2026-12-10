//! Scoped UFW synchronization and IP/CIDR validation for the TUI.
//!
//! Only rules tagged with ``# relayd-allow`` are ever added or deleted, so SSH
//! and operator-managed firewall rules cannot be touched.

use std::collections::HashSet;
use std::net::IpAddr;
use std::process::Command;

pub const UFW_COMMENT: &str = "relayd-allow";

/// Validate and normalize one IPv4, IPv6, or CIDR string.
/// Host addresses (`/32` for IPv4, `/128` for IPv6) are returned without suffix.
pub fn parse_and_normalize_ip(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("enter an IPv4, IPv6, or CIDR (e.g. 35.94.50.168)".to_string());
    }
    let (addr_part, prefix_opt) = match trimmed.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (trimmed, None),
    };
    let ip: IpAddr = addr_part
        .parse()
        .map_err(|_| format!("invalid IP address: {trimmed}"))?;
    match ip {
        IpAddr::V4(v4) => match prefix_opt {
            None => Ok(v4.to_string()),
            Some(p) => {
                let prefix: u32 = p
                    .parse()
                    .map_err(|_| format!("invalid IPv4 prefix: {trimmed}"))?;
                if prefix > 32 {
                    return Err(format!("IPv4 prefix must be 0..=32: {trimmed}"));
                }
                if prefix == 32 {
                    return Ok(v4.to_string());
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                let net = std::net::Ipv4Addr::from(u32::from(v4) & mask);
                Ok(format!("{net}/{prefix}"))
            }
        },
        IpAddr::V6(v6) => match prefix_opt {
            None => Ok(v6.to_string()),
            Some(p) => {
                let prefix: u32 = p
                    .parse()
                    .map_err(|_| format!("invalid IPv6 prefix: {trimmed}"))?;
                if prefix > 128 {
                    return Err(format!("IPv6 prefix must be 0..=128: {trimmed}"));
                }
                if prefix == 128 {
                    return Ok(v6.to_string());
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                let net = std::net::Ipv6Addr::from(u128::from(v6) & mask);
                Ok(format!("{net}/{prefix}"))
            }
        },
    }
}

/// Parse `ufw status numbered` output and return `(rule_number, ip)` pairs for
/// rules carrying `# relayd-allow`.
pub fn parse_ufw_managed(output: &str) -> Vec<(u32, String)> {
    let mut found = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if !line.starts_with('[') || !line.contains("# relayd-allow") {
            continue;
        }
        let Some(close) = line.find(']') else {
            continue;
        };
        let Ok(number) = line[1..close].trim().parse::<u32>() else {
            continue;
        };
        let rest = line[close + 1..].trim();
        let Some(comment_idx) = rest.find('#') else {
            continue;
        };
        let before_comment = rest[..comment_idx].trim();
        let tokens: Vec<&str> = before_comment.split_whitespace().collect();
        // Expect e.g. `4001:4100/tcp ALLOW IN 35.94.50.168` or
        // `4001:4100/tcp (v6) ALLOW IN 2001:db8::1`.
        if !tokens.contains(&"ALLOW") {
            continue;
        }
        let Some(source) = tokens.last() else {
            continue;
        };
        let canonical = parse_and_normalize_ip(source).unwrap_or_else(|_| (*source).to_string());
        found.push((number, canonical));
    }
    found
}

fn is_root() -> bool {
    if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                // Real UID, Effective UID, Saved UID, FS UID
                if let Some(euid) = parts.nth(1) {
                    return euid == "0";
                }
            }
        }
    }
    false
}

/// Reconcile `# relayd-allow` rules in UFW when running as root and UFW is active.
/// Returns a concise status string suitable for the TUI toast.
pub fn sync_ufw(enabled_ips: &[String], span_low: u16, span_high: u16) -> String {
    if !is_root() {
        return "front enforced (run as root to sync ufw)".to_string();
    }
    let output = match Command::new("ufw").args(["status", "numbered"]).output() {
        Ok(out) => out,
        Err(_) => return "front enforced (ufw not installed)".to_string(),
    };
    if !output.status.success() {
        return "front enforced (ufw status failed)".to_string();
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !stdout.contains("Status: active") {
        return "front enforced (ufw inactive)".to_string();
    }

    let mut wanted = Vec::new();
    let mut wanted_set = HashSet::new();
    for raw in enabled_ips {
        if let Ok(ip) = parse_and_normalize_ip(raw) {
            if wanted_set.insert(ip.clone()) {
                wanted.push(ip);
            }
        }
    }

    let existing = parse_ufw_managed(&stdout);
    let mut kept = HashSet::new();
    let mut to_delete = Vec::new();
    for (number, ip) in existing {
        if wanted_set.contains(&ip) && kept.insert(ip) {
            continue;
        }
        to_delete.push(number);
    }

    let to_add: Vec<String> = wanted.into_iter().filter(|ip| !kept.contains(ip)).collect();

    // Delete highest rule numbers first so indices never shift.
    to_delete.sort_unstable_by(|a, b| b.cmp(a));
    let mut removed = 0usize;
    for number in to_delete {
        if let Ok(res) = Command::new("ufw")
            .args(["--force", "delete", &number.to_string()])
            .output()
        {
            if res.status.success() {
                removed += 1;
            }
        }
    }

    let port_range = format!("{span_low}:{span_high}");
    let mut added = 0usize;
    for ip in to_add {
        if let Ok(res) = Command::new("ufw")
            .args([
                "allow",
                "from",
                &ip,
                "to",
                "any",
                "port",
                &port_range,
                "proto",
                "tcp",
                "comment",
                UFW_COMMENT,
            ])
            .output()
        {
            if res.status.success() {
                added += 1;
            }
        }
    }

    if added == 0 && removed == 0 {
        "front + ufw in sync".to_string()
    } else {
        let mut parts = Vec::new();
        if added > 0 {
            parts.push(format!("+{added}"));
        }
        if removed > 0 {
            parts.push(format!("-{removed}"));
        }
        format!("front + ufw {}", parts.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_normalizes_ips_and_cidrs() {
        assert_eq!(
            parse_and_normalize_ip("35.94.50.168").unwrap(),
            "35.94.50.168"
        );
        assert_eq!(
            parse_and_normalize_ip("35.94.50.168/32").unwrap(),
            "35.94.50.168"
        );
        assert_eq!(
            parse_and_normalize_ip("35.94.50.168/24").unwrap(),
            "35.94.50.0/24"
        );
        assert_eq!(
            parse_and_normalize_ip("2001:db8::1").unwrap(),
            "2001:db8::1"
        );
        assert!(parse_and_normalize_ip("not-an-ip").is_err());
        assert!(parse_and_normalize_ip("35.94.50.168/99").is_err());
        assert!(parse_and_normalize_ip("").is_err());
    }

    #[test]
    fn parses_only_relayd_allow_ufw_rules() {
        let sample = "\
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 4001:4100/tcp              ALLOW IN    35.94.50.168               # relayd-allow
[ 3] 4001:4100/tcp              ALLOW IN    198.51.100.0/24            # relayd-allow
[ 4] 4001:4100/tcp              ALLOW IN    10.0.0.5                   # manual-rule
[ 5] 4001:4100/tcp (v6)         ALLOW IN    2001:db8::1                # relayd-allow
";
        let rules = parse_ufw_managed(sample);
        assert_eq!(
            rules,
            vec![
                (2, "35.94.50.168".to_string()),
                (3, "198.51.100.0/24".to_string()),
                (5, "2001:db8::1".to_string()),
            ]
        );
    }
}
