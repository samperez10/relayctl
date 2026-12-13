//! Wire types deserialized from the daemon's Unix control socket.
//! Every field defaults gracefully so a minor daemon/client mismatch degrades
//! instead of panicking.

use serde::{Deserialize, Serialize};

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Engine {
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub outbounds: usize,
    #[serde(default)]
    pub rss_mb: Option<f64>,
    #[serde(default)]
    pub open_fds: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Front {
    #[serde(default)]
    pub tunnels: usize,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub rejected: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Status {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub uptime_s: u64,
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub nodes: usize,
    #[serde(default)]
    pub slots: usize,
    #[serde(default)]
    pub engine: Engine,
    #[serde(default)]
    pub front: Front,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub rejected: u64,
    #[serde(default)]
    pub memory_mb: Option<f64>,
}

impl Status {
    pub fn effective_username(&self) -> &str {
        if !self.username.is_empty() {
            &self.username
        } else {
            &self.front.username
        }
    }

    pub fn effective_rejected(&self) -> u64 {
        if self.rejected > 0 {
            self.rejected
        } else {
            self.front.rejected
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PortRow {
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub socks_port: u16,
    #[serde(default)]
    pub node: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub exit_ip: String,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub chain_ok: Option<bool>,
    #[serde(default)]
    pub chain_ms: Option<f64>,
    #[serde(default)]
    pub failures: u64,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default = "yes")]
    pub bound: bool,
    #[serde(default)]
    pub backups: Vec<String>,
    #[serde(default)]
    pub tunnels: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NodeRow {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub assigned: bool,
    #[serde(default)]
    pub in_engine: bool,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default)]
    pub score: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Connection {
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub node: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub is_probe: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LiveData {
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub connections: Vec<Connection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SecretRow {
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub configured: bool,
    #[serde(default)]
    pub age_s: Option<i64>,
    #[serde(default)]
    pub grace_s: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SecretData {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub legacy_grace_s: i64,
    #[serde(default)]
    pub ports: Vec<SecretRow>,
}

/// One saved egress IP/CIDR entry with checkbox state and optional label.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowEntry {
    #[serde(default)]
    pub ip: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub label: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FirewallData {
    #[serde(default)]
    pub enforced: bool,
    #[serde(default = "default_range")]
    pub range: [u16; 2],
    #[serde(default)]
    pub entries: Vec<AllowEntry>,
    #[serde(default)]
    pub rules: Vec<String>,
}

fn default_range() -> [u16; 2] {
    [4001, 4100]
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UsageTotals {
    #[serde(default)]
    pub down: u64,
    #[serde(default)]
    pub up: u64,
    #[serde(default)]
    pub rate_down: u64,
    #[serde(default)]
    pub rate_up: u64,
    #[serde(default)]
    pub tunnels: u64,
    #[serde(default)]
    pub errors_502: u64,
    #[serde(default)]
    pub peak_down_bps: u64,
    #[serde(default)]
    pub peak_up_bps: u64,
    #[serde(default)]
    pub spark: Vec<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UsageSeries {
    #[serde(default)]
    pub down_bps: Vec<u64>,
    #[serde(default)]
    pub up_bps: Vec<u64>,
    #[serde(default)]
    pub tunnels: Vec<u64>,
    #[serde(default)]
    pub errors_502: Vec<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UsagePortRow {
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub node: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub down: u64,
    #[serde(default)]
    pub up: u64,
    #[serde(default)]
    pub total_down: u64,
    #[serde(default)]
    pub total_up: u64,
    #[serde(default)]
    pub rate_down: u64,
    #[serde(default)]
    pub rate_up: u64,
    #[serde(default)]
    pub tunnels: u64,
    #[serde(default)]
    pub errors_502: u64,
    #[serde(default)]
    pub spark: Vec<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UsageData {
    #[serde(default)]
    pub totals: UsageTotals,
    #[serde(default)]
    pub series: UsageSeries,
    #[serde(default)]
    pub ports: Vec<UsagePortRow>,
}

/// A probe or chain result for one port.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProbeRow {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub ms: Option<f64>,
    #[serde(default)]
    pub status: Option<i64>,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub exit_ip: String,
}
