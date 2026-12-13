//! Bounded background worker threads for daemon RPCs and log tailing.
//!
//! Exactly two lightweight threads exist at runtime (spawned lazily on first
//! live call, so offline tests spawn zero threads):
//!   1. Refresh worker — coalesces rapid screen switches so tabbing never queues.
//!   2. Action worker — executes user mutations/probes without blocking the UI.

use crate::app::Screen;
use crate::client::Client;
use crate::model::{
    AllowEntry, FirewallData, LiveData, NodeRow, PortRow, SecretData, Status, UsageData,
};
use crate::ufw;
use serde_json::{json, Value};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

const LOG_TAIL_BYTES: u64 = 65_536;

pub struct RefreshReq {
    pub gen: u64,
    pub screen: Screen,
    pub root: String,
    pub follow_logs: bool,
    pub also_nodes: bool,
    pub usage_window: String,
    pub usage_port: Option<u16>,
    pub usage_ports: Option<Vec<u16>>,
}

pub enum RefreshPayload {
    Ports(Vec<PortRow>, Option<Vec<NodeRow>>),
    Nodes(Vec<NodeRow>),
    Live(LiveData),
    Usage(UsageData),
    Secrets(SecretData),
    Lines(Vec<String>),
    Settings(Vec<(String, Value)>, Vec<AllowEntry>),
    Firewall(FirewallData),
    Logs(Option<Vec<String>>),
    Check,
}

pub struct RefreshReply {
    pub gen: u64,
    pub status: Result<Status, String>,
    pub body: Result<RefreshPayload, String>,
}

pub struct ActionReq {
    pub id: u64,
    pub label: String,
    pub op: String,
    pub args: Value,
    pub timeout: Duration,
}

pub struct ActionReply {
    pub id: u64,
    pub label: String,
    pub op: String,
    pub outcome: Result<Value, String>,
}

pub struct ActiveAction {
    pub id: u64,
    pub label: String,
    pub started: Instant,
}

pub struct Worker {
    client: Arc<Client>,
    refresh_tx: Option<Sender<RefreshReq>>,
    refresh_rx: Option<Receiver<RefreshReply>>,
    action_tx: Option<Sender<ActionReq>>,
    action_rx: Option<Receiver<ActionReply>>,
}

impl Worker {
    pub fn new(client: Arc<Client>) -> Self {
        Worker {
            client,
            refresh_tx: None,
            refresh_rx: None,
            action_tx: None,
            action_rx: None,
        }
    }

    fn ensure_refresh(&mut self) {
        if self.refresh_tx.is_some() {
            return;
        }
        let (req_tx, req_rx) = channel::<RefreshReq>();
        let (rep_tx, rep_rx) = channel::<RefreshReply>();
        let client = self.client.clone();
        std::thread::spawn(move || {
            while let Ok(mut req) = req_rx.recv() {
                while let Ok(newer) = req_rx.try_recv() {
                    req = newer;
                }
                let reply = run_refresh(&client, &req);
                if rep_tx.send(reply).is_err() {
                    break;
                }
            }
        });
        self.refresh_tx = Some(req_tx);
        self.refresh_rx = Some(rep_rx);
    }

    fn ensure_action(&mut self) {
        if self.action_tx.is_some() {
            return;
        }
        let (req_tx, req_rx) = channel::<ActionReq>();
        let (rep_tx, rep_rx) = channel::<ActionReply>();
        let client = self.client.clone();
        std::thread::spawn(move || {
            while let Ok(req) = req_rx.recv() {
                let mut outcome = client.call_within(&req.op, req.args, req.timeout);
                if req.op == "allowlist.set" {
                    if let Ok(Value::Object(ref mut map)) = outcome {
                        let enabled: Vec<String> = map
                            .get("allow_from")
                            .and_then(Value::as_array)
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let (low, high) = map
                            .get("range")
                            .and_then(Value::as_array)
                            .and_then(|arr| {
                                let lo = arr.first()?.as_u64()? as u16;
                                let hi = arr.get(1)?.as_u64()? as u16;
                                Some((lo, hi))
                            })
                            .unwrap_or((4001, 4100));
                        let summary = ufw::sync_ufw(&enabled, low, high);
                        map.insert("ufw_sync".to_string(), Value::String(summary));
                    }
                }
                let reply = ActionReply {
                    id: req.id,
                    label: req.label,
                    op: req.op,
                    outcome,
                };
                if rep_tx.send(reply).is_err() {
                    break;
                }
            }
        });
        self.action_tx = Some(req_tx);
        self.action_rx = Some(rep_rx);
    }

    pub fn send_refresh(&mut self, req: RefreshReq) {
        self.ensure_refresh();
        if let Some(tx) = &self.refresh_tx {
            let _ = tx.send(req);
        }
    }

    pub fn send_action(&mut self, req: ActionReq) {
        self.ensure_action();
        if let Some(tx) = &self.action_tx {
            let _ = tx.send(req);
        }
    }

    pub fn drain_refreshes(&self) -> Vec<RefreshReply> {
        let mut out = Vec::new();
        if let Some(rx) = &self.refresh_rx {
            while let Ok(reply) = rx.try_recv() {
                out.push(reply);
            }
        }
        out
    }

    pub fn drain_actions(&self) -> Vec<ActionReply> {
        let mut out = Vec::new();
        if let Some(rx) = &self.action_rx {
            while let Ok(reply) = rx.try_recv() {
                out.push(reply);
            }
        }
        out
    }
}

fn run_refresh(client: &Client, req: &RefreshReq) -> RefreshReply {
    let status = client
        .call_within("status", json!({}), Duration::from_secs(5))
        .and_then(|value| {
            serde_json::from_value::<Status>(value)
                .map_err(|error| format!("malformed status: {error}"))
        });
    let fallback_root = if req.root.is_empty() {
        "/etc/relayd"
    } else {
        req.root.as_str()
    };
    let root = status
        .as_ref()
        .ok()
        .map(|s| s.root.as_str())
        .filter(|r| !r.is_empty())
        .unwrap_or(fallback_root);

    let body = match req.screen {
        Screen::Ports => client
            .call_within("ports", json!({}), Duration::from_secs(5))
            .map(|value| {
                let ports = serde_json::from_value::<Vec<PortRow>>(value).unwrap_or_default();
                let nodes = if req.also_nodes {
                    client
                        .call_within("nodes", json!({}), Duration::from_secs(5))
                        .ok()
                        .and_then(|v| serde_json::from_value::<Vec<NodeRow>>(v).ok())
                } else {
                    None
                };
                RefreshPayload::Ports(ports, nodes)
            }),
        Screen::Nodes => client
            .call_within("nodes", json!({}), Duration::from_secs(5))
            .map(|value| {
                RefreshPayload::Nodes(
                    serde_json::from_value::<Vec<NodeRow>>(value).unwrap_or_default(),
                )
            }),
        Screen::Live => client
            .call_within("live", json!({}), Duration::from_secs(5))
            .map(|value| {
                RefreshPayload::Live(serde_json::from_value::<LiveData>(value).unwrap_or_default())
            }),
        Screen::Usage => client
            .call_within(
                "usage",
                json!({
                    "window": req.usage_window,
                    "port": req.usage_port,
                    "ports": req.usage_ports,
                }),
                Duration::from_secs(5),
            )
            .map(|value| {
                RefreshPayload::Usage(
                    serde_json::from_value::<UsageData>(value).unwrap_or_default(),
                )
            }),
        Screen::Secrets => client
            .call_within("cred.list", json!({}), Duration::from_secs(5))
            .map(|value| {
                RefreshPayload::Secrets(
                    serde_json::from_value::<SecretData>(value).unwrap_or_default(),
                )
            }),
        Screen::Lines => client
            .call_within("export", json!({}), Duration::from_secs(5))
            .map(|value| {
                RefreshPayload::Lines(
                    value
                        .as_str()
                        .unwrap_or("")
                        .lines()
                        .map(str::to_string)
                        .collect(),
                )
            }),
        Screen::Settings => client
            .call_within("settings.get", json!({}), Duration::from_secs(5))
            .map(|value| {
                let entries = value
                    .get("allow_entries")
                    .and_then(|v| serde_json::from_value::<Vec<AllowEntry>>(v.clone()).ok())
                    .unwrap_or_default();
                let pairs = value
                    .as_object()
                    .map(|map| {
                        map.iter()
                            .filter(|(k, _)| k.as_str() != "allow_entries")
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                RefreshPayload::Settings(pairs, entries)
            }),
        Screen::Firewall => client
            .call_within("firewall", json!({}), Duration::from_secs(5))
            .map(|value| {
                let data = serde_json::from_value::<FirewallData>(value).unwrap_or_default();
                RefreshPayload::Firewall(data)
            }),
        Screen::Logs => Ok(RefreshPayload::Logs(if req.follow_logs {
            Some(read_logs(root))
        } else {
            None
        })),
        Screen::Check => Ok(RefreshPayload::Check),
    };
    RefreshReply {
        gen: req.gen,
        status,
        body,
    }
}

fn read_tail(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len > max_bytes {
        file.seek(SeekFrom::End(-(max_bytes as i64)))?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn read_logs(root: &str) -> Vec<String> {
    let mut lines = Vec::new();
    if let Ok(output) = std::process::Command::new("journalctl")
        .args(["-u", "relayd", "-n", "80", "--no-pager", "-o", "cat"])
        .output()
    {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if !line.trim().is_empty() {
                lines.push(line.to_string());
            }
        }
        if lines.len() > 60 {
            lines = lines.split_off(lines.len() - 60);
        }
    }
    let log_path = Path::new(root).join("engine.log");
    if let Ok(text) = read_tail(&log_path, LOG_TAIL_BYTES) {
        lines.push("-- engine.log --".into());
        let tail: Vec<&str> = text.lines().rev().take(30).collect();
        for line in tail.iter().rev() {
            lines.push(line.to_string());
        }
    }
    if lines.is_empty() {
        lines.push("nothing logged yet".into());
    }
    lines
}
