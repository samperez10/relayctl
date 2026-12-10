//! Wire types. Every field is optional on the way in: the daemon is a separate
//! program with its own version, so a missing key must degrade, never panic.
//!
//! These mirror the daemon's JSON exactly, including fields no screen reads yet
//! (`uptime_s`, `recent_swaps`, `binary`, ...). Keeping them is what makes a
//! future screen a paint job rather than a protocol change.
#![allow(dead_code)]

use serde::Deserialize;

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Engine {
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub binary: String,
    #[serde(default)]
    pub api_port: u16,
    #[serde(default)]
    pub outbounds: usize,
    #[serde(default)]
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Front {
    #[serde(default)]
    pub bind_ip: String,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub tunnels: usize,
    #[serde(default)]
    pub authenticated: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Swap {
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub old: String,
    #[serde(default)]
    pub new: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Status {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub pid: Option<u32>,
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
    pub public_host: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub rejected: u64,
    #[serde(default)]
    pub recent_swaps: Vec<Swap>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PortRow {
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub bind_ip: String,
    #[serde(default)]
    pub socks_port: u16,
    #[serde(default)]
    pub node: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub server: String,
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
    #[serde(default = "yes")]
    pub configured: bool,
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
    pub exit_ip: String,
    #[serde(default)]
    pub failures: u64,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default)]
    pub score: f64,
    #[serde(default)]
    pub chain_ok: Option<bool>,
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
    pub source: String,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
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

/// What `node.import` and `node.add` answer with.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ImportResult {
    #[serde(default)]
    pub added_count: usize,
    #[serde(default)]
    pub duplicates: usize,
    #[serde(default)]
    pub skipped_count: usize,
    #[serde(default)]
    pub created: bool,
    #[serde(default)]
    pub node: String,
    #[serde(default)]
    pub enabled: bool,
}
