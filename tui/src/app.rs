//! Application state and input. Drawing lives in `screens`, so every key
//! decision here is testable without a terminal.

use crate::client::Client;
use crate::format;
use crate::model::*;
use crate::theme::{Theme, Tone};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::{json, Value};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const TOAST: Duration = Duration::from_secs(3);
const BODY_TTL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Ports,
    Nodes,
    Check,
    Lines,
    Secrets,
    Live,
    Logs,
    Settings,
    Firewall,
}

impl Screen {
    pub const ALL: [Screen; 9] = [
        Screen::Ports,
        Screen::Nodes,
        Screen::Check,
        Screen::Lines,
        Screen::Secrets,
        Screen::Live,
        Screen::Logs,
        Screen::Settings,
        Screen::Firewall,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Screen::Ports => "ports",
            Screen::Nodes => "nodes",
            Screen::Check => "check",
            Screen::Lines => "lines",
            Screen::Secrets => "secrets",
            Screen::Live => "live",
            Screen::Logs => "logs",
            Screen::Settings => "settings",
            Screen::Firewall => "firewall",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Screen::Ports => "every public port, its upstream and its health",
            Screen::Nodes => "the inventory, ranked by measured latency",
            Screen::Check => "liveness of each port, or the whole public path",
            Screen::Lines => "host:port:user:pass rows for the client",
            Screen::Secrets => "one password per port, with age and grace",
            Screen::Live => "tunnels that are open right now",
            Screen::Logs => "recent daemon journal and engine output",
            Screen::Settings => "tunables",
            Screen::Firewall => "the rules the assigned range needs",
        }
    }

    pub fn keys(self) -> &'static str {
        match self {
            Screen::Ports => "⏎ open  a add  m move  d remove  p pin  c path  y show",
            Screen::Nodes => "p probe  P all  e on/off  x remove  i import  u uri",
            Screen::Check => "l liveness  c full path  R again",
            Screen::Lines => "y show  w save file",
            Screen::Secrets => "r rotate  R all  y show row",
            Screen::Live => "space pause  R refresh",
            Screen::Logs => "f follow  R refresh",
            Screen::Settings => "⏎ edit",
            Screen::Firewall => "c copy rule",
        }
    }

    pub fn selectable(self) -> bool {
        matches!(
            self,
            Screen::Ports | Screen::Nodes | Screen::Secrets | Screen::Live
        )
    }
}

#[derive(Debug, Clone, Default)]
pub enum Overlay {
    #[default]
    None,
    Help,
    Palette {
        query: String,
        index: usize,
    },
    Modal {
        title: String,
        lines: Vec<String>,
        prompt: String,
        input: String,
        action: ModalAction,
    },
    Composer {
        text: String,
    },
    Reveal {
        title: String,
        body: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalAction {
    RemovePort(u16),
    MovePort(u16),
    AddPort(u16),
    ConfirmRotateAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Rotate(u16),
    RotateAll,
    ProbeNode(usize),
    ProbeAllNodes,
    ProbePorts,
    ChainPorts,
    AddPort,
    MovePort(u16),
    RemovePort(u16),
    PinPort(u16),
    ToggleNode(usize),
    RemoveNode(usize),
    Import,
    SaveLines,
    Reveal,
    EditSetting(usize),
    Refresh,
    RestartEngine,
}

pub struct Pending {
    pub label: String,
    pub op: String,
    pub rx: Receiver<Result<Value, String>>,
    pub started: Instant,
}

pub struct App {
    pub client: Arc<Client>,
    pub theme: Theme,
    pub offline: bool,
    pub screen: Screen,
    pub status: Status,
    pub ports: Vec<PortRow>,
    pub nodes: Vec<NodeRow>,
    pub live: LiveData,
    pub secrets: SecretData,
    pub settings: Vec<(String, Value)>,
    pub firewall: Vec<String>,
    pub lines: Vec<String>,
    pub check: Vec<(u16, ProbeRow, bool)>,
    pub logs: Vec<String>,
    pub selected: usize,
    pub offset: usize,
    pub filter: String,
    pub message: Option<(String, Tone, Instant)>,
    pub overlay: Overlay,
    pub pending: Option<Pending>,
    pub spinner: usize,
    pub quit: bool,
    pub width: usize,
    pub height: usize,
    pub body_refreshed: Instant,
    pub banner: Option<String>,
    pub following: bool,
    pub paused: bool,
}

impl App {
    pub fn new(client: Arc<Client>, theme: Theme) -> Self {
        App {
            client,
            theme,
            offline: false,
            screen: Screen::Ports,
            status: Status::default(),
            ports: Vec::new(),
            nodes: Vec::new(),
            live: LiveData::default(),
            secrets: SecretData::default(),
            settings: Vec::new(),
            firewall: Vec::new(),
            lines: Vec::new(),
            check: Vec::new(),
            logs: Vec::new(),
            selected: 0,
            offset: 0,
            filter: String::new(),
            message: None,
            overlay: Overlay::None,
            pending: None,
            spinner: 0,
            quit: false,
            width: 80,
            height: 24,
            body_refreshed: Instant::now(),
            banner: None,
            following: true,
            paused: false,
        }
    }

    // -- talking to the daemon ---------------------------------------------

    pub fn toast(&mut self, text: impl Into<String>, tone: Tone) {
        self.message = Some((text.into(), tone, Instant::now()));
    }

    pub fn note(&mut self, text: impl Into<String>) {
        self.toast(text, Tone::Ok);
    }

    pub fn warn(&mut self, text: impl Into<String>) {
        self.toast(text, Tone::Warn);
    }

    pub fn fail(&mut self, text: impl Into<String>) {
        self.toast(text, Tone::Bad);
    }

    fn spawn(&mut self, label: impl Into<String>, op: &str, args: Value, timeout: Duration) {
        if self.offline {
            return;
        }
        let client = self.client.clone();
        let name = op.to_string();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(client.call_within(&name, args, timeout));
        });
        self.pending = Some(Pending {
            label: label.into(),
            op: op.to_string(),
            rx,
            started: Instant::now(),
        });
    }

    pub fn poll(&mut self) {
        self.spinner = self.spinner.wrapping_add(1);
        let Some(pending) = &self.pending else {
            return;
        };
        let outcome = match pending.rx.try_recv() {
            Ok(outcome) => outcome,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if pending.started.elapsed() > Duration::from_secs(300) {
                    let label = pending.label.clone();
                    self.pending = None;
                    self.fail(format!("{label} timed out"));
                }
                return;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.pending = None;
                self.fail("the worker stopped");
                return;
            }
        };
        let pending = self.pending.take().expect("checked above");
        match outcome {
            Ok(value) => self.apply_result(&pending.op, value, &pending.label),
            Err(error) => {
                self.banner = Some(error.clone());
                self.fail(error)
            }
        }
    }

    fn apply_result(&mut self, op: &str, value: Value, label: &str) {
        match op {
            "probe" | "chain" => {
                let chain = op == "chain";
                let mut rows = Vec::new();
                if let Some(map) = value.as_object() {
                    for (port, item) in map {
                        if let (Ok(port), Ok(row)) = (
                            port.parse::<u16>(),
                            serde_json::from_value::<ProbeRow>(item.clone()),
                        ) {
                            rows.push((port, row, chain));
                        }
                    }
                }
                rows.sort_by_key(|(port, _, _)| *port);
                let failed = rows.iter().filter(|(_, row, _)| !row.ok).count();
                self.check = rows;
                self.screen = Screen::Check;
                self.selected = 0;
                self.offset = 0;
                if failed == 0 {
                    self.note(format!("{label}: all ports passed"));
                } else {
                    self.warn(format!("{label}: {failed} port(s) failed"));
                }
            }
            "node.probe" => {
                if let Some(map) = value.as_object() {
                    let total = map.len();
                    let ok = map
                        .values()
                        .filter(|item| item.get("ok").and_then(Value::as_bool).unwrap_or(false))
                        .count();
                    self.note(format!("probed {total}: {ok} ok"));
                }
            }
            "cred.rotate" => {
                let ports = value
                    .get("rotated")
                    .and_then(Value::as_array)
                    .map(|items| items.len())
                    .unwrap_or(0);
                let grace = value.get("grace_s").and_then(Value::as_i64).unwrap_or(0);
                let first = value
                    .get("lines")
                    .and_then(Value::as_array)
                    .and_then(|lines| lines.first())
                    .and_then(Value::as_str)
                    .map(str::to_string);
                self.note(format!("rotated {ports} port(s), old valid {grace}s"));
                if let Some(line) = first {
                    self.reveal("new line", vec![line]);
                }
            }
            "slot.add" | "slot.swap" | "slot.rm" | "slot.pin" | "node.enable" | "node.rm" => {
                let text = value
                    .get("port")
                    .and_then(Value::as_u64)
                    .map(|port| {
                        let old = value.get("old").and_then(Value::as_str).unwrap_or("");
                        let new = value.get("new").and_then(Value::as_str).unwrap_or("");
                        if old.is_empty() {
                            format!("port {port} done")
                        } else {
                            format!("port {port}: {old} -> {new}")
                        }
                    })
                    .or_else(|| {
                        value
                            .get("node")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| label.to_string());
                self.note(text);
            }
            "node.import" => {
                let added = value
                    .get("added_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let duplicates = value.get("duplicates").and_then(Value::as_u64).unwrap_or(0);
                self.note(format!("imported {added}, {duplicates} duplicate(s)"));
            }
            "node.add" => {
                let node = value.get("node").and_then(Value::as_str).unwrap_or("node");
                let enabled = value
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if enabled {
                    self.note(format!("{node} registered and probed"));
                } else {
                    self.warn(format!("{node} registered but failed its probe"));
                }
            }
            "engine.restart" => self.note("engine restarted"),
            "settings.set" => self.note("setting saved"),
            _ => self.note(label.to_string()),
        }
        self.body_refreshed = Instant::now() - BODY_TTL;
    }

    pub fn reveal(&mut self, title: &str, body: Vec<String>) {
        self.overlay = Overlay::Reveal {
            title: title.to_string(),
            body,
        };
    }

    /// Reload whatever the current screen shows. Header data comes along.
    pub fn refresh(&mut self) {
        if self.offline {
            return;
        }
        let status = self
            .client
            .call_within("status", json!({}), Duration::from_secs(5));
        match status {
            Ok(value) => {
                if let Ok(parsed) = serde_json::from_value::<Status>(value) {
                    self.status = parsed;
                }
                self.banner = None;
            }
            Err(error) => {
                self.banner = Some(error);
            }
        }
        let result = match self.screen {
            Screen::Ports => self
                .client
                .call_within("ports", json!({}), Duration::from_secs(5))
                .map(|value| {
                    self.ports = serde_json::from_value::<Vec<PortRow>>(value).unwrap_or_default();
                }),
            Screen::Nodes => self
                .client
                .call_within("nodes", json!({}), Duration::from_secs(5))
                .map(|value| {
                    self.nodes = serde_json::from_value::<Vec<NodeRow>>(value).unwrap_or_default();
                }),
            Screen::Live => self
                .client
                .call_within("live", json!({}), Duration::from_secs(5))
                .map(|value| {
                    self.live = serde_json::from_value::<LiveData>(value).unwrap_or_default();
                }),
            Screen::Secrets => self
                .client
                .call_within("cred.list", json!({}), Duration::from_secs(5))
                .map(|value| {
                    self.secrets = serde_json::from_value::<SecretData>(value).unwrap_or_default();
                }),
            Screen::Lines => self
                .client
                .call_within("export", json!({}), Duration::from_secs(5))
                .map(|value| {
                    self.lines = value
                        .as_str()
                        .unwrap_or("")
                        .lines()
                        .map(str::to_string)
                        .collect();
                }),
            Screen::Settings => self
                .client
                .call_within("settings.get", json!({}), Duration::from_secs(5))
                .map(|value| {
                    if let Some(map) = value.as_object() {
                        self.settings = map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                    }
                }),
            Screen::Firewall => self
                .client
                .call_within("firewall", json!({}), Duration::from_secs(5))
                .map(|value| {
                    self.firewall = value
                        .get("rules")
                        .and_then(Value::as_array)
                        .map(|rules| {
                            rules
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                }),
            Screen::Logs => {
                if self.following {
                    self.logs = read_logs();
                }
                Ok(())
            }
            Screen::Check => Ok(()),
        };
        if let Err(error) = result {
            self.banner = Some(error);
        }
        self.body_refreshed = Instant::now();
        self.clamp();
    }

    pub fn tick(&mut self) {
        self.poll();
        if self.screen.selectable()
            && self.body_refreshed.elapsed() > BODY_TTL
            && self.pending.is_none()
        {
            self.refresh();
        }
    }

    // -- selection ---------------------------------------------------------

    pub fn row_count(&self) -> usize {
        match self.screen {
            Screen::Ports => self.filtered_ports().len(),
            Screen::Nodes => self.filtered_nodes().len(),
            Screen::Secrets => self.secrets.ports.len(),
            Screen::Live => self.live.connections.len(),
            Screen::Check => self.check.len(),
            _ => 0,
        }
    }

    pub fn filtered_ports(&self) -> Vec<PortRow> {
        let needle = self.filter.to_lowercase();
        self.ports
            .iter()
            .filter(|row| {
                needle.is_empty()
                    || row.node.to_lowercase().contains(&needle)
                    || row.port.to_string().contains(&needle)
                    || row.tier.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }

    pub fn filtered_nodes(&self) -> Vec<NodeRow> {
        let needle = self.filter.to_lowercase();
        self.nodes
            .iter()
            .filter(|row| {
                needle.is_empty()
                    || row.id.to_lowercase().contains(&needle)
                    || row.server.to_lowercase().contains(&needle)
                    || row.tier.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }

    pub fn selected_port(&self) -> Option<PortRow> {
        self.filtered_ports().get(self.selected).cloned()
    }

    pub fn selected_node(&self) -> Option<NodeRow> {
        self.filtered_nodes().get(self.selected).cloned()
    }

    pub fn clamp(&mut self) {
        let total = self.row_count();
        if total == 0 {
            self.selected = 0;
            self.offset = 0;
            return;
        }
        self.selected = self.selected.min(total - 1);
        let height = self.rows_height().max(1);
        if self.selected < self.offset {
            self.offset = self.selected;
        } else if self.selected >= self.offset + height {
            self.offset = self.selected + 1 - height;
        }
        self.offset = self.offset.min(total.saturating_sub(1));
    }

    pub fn rows_height(&self) -> usize {
        // header, blank, title, column header, rule, blank, key bar, plus the
        // detail block when the ports screen has room for it.
        let chrome = 5;
        let detail = if self.screen == Screen::Ports && self.detail_visible() {
            4
        } else {
            0
        };
        self.height.saturating_sub(chrome + detail).max(1)
    }

    pub fn detail_visible(&self) -> bool {
        self.screen == Screen::Ports && self.width >= 86 && self.height >= 20
    }

    pub fn move_by(&mut self, delta: isize) {
        let total = self.row_count() as isize;
        if total == 0 {
            return;
        }
        let next = (self.selected as isize + delta).clamp(0, total - 1);
        self.selected = next as usize;
        self.clamp();
    }

    pub fn screen_by(&mut self, delta: isize) {
        let index = Screen::ALL
            .iter()
            .position(|item| *item == self.screen)
            .unwrap_or(0) as isize;
        let next = (index + delta).rem_euclid(Screen::ALL.len() as isize) as usize;
        self.switch(Screen::ALL[next]);
    }

    pub fn switch(&mut self, screen: Screen) {
        self.screen = screen;
        self.selected = 0;
        self.offset = 0;
        self.filter.clear();
        self.refresh();
    }

    // -- commands ----------------------------------------------------------

    pub fn run(&mut self, command: Command) {
        match command {
            Command::Rotate(port) => {
                self.spawn(
                    format!("rotate {port}"),
                    "cred.rotate",
                    json!({"port": port}),
                    Duration::from_secs(30),
                );
            }
            Command::RotateAll => {
                self.spawn(
                    "rotate all",
                    "cred.rotate",
                    json!({"all_ports": true}),
                    Duration::from_secs(60),
                );
            }
            Command::ProbeNode(index) => {
                if let Some(node) = self.filtered_nodes().get(index) {
                    let id = node.id.clone();
                    self.spawn(
                        format!("probe {id}"),
                        "node.probe",
                        json!({"node_ids": [id]}),
                        Duration::from_secs(120),
                    );
                }
            }
            Command::ProbeAllNodes => {
                self.spawn(
                    "probe all nodes",
                    "node.probe",
                    json!({}),
                    Duration::from_secs(600),
                );
            }
            Command::ProbePorts => {
                self.spawn("liveness", "probe", json!({}), Duration::from_secs(600));
            }
            Command::ChainPorts => {
                self.spawn("full path", "chain", json!({}), Duration::from_secs(600));
            }
            Command::AddPort => {
                let used: Vec<u16> = self.ports.iter().map(|row| row.port).collect();
                let free = (4001..=4100)
                    .find(|port| !used.contains(port))
                    .unwrap_or(4026);
                let best = self
                    .nodes
                    .iter()
                    .filter(|row| row.enabled && !row.assigned)
                    .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap())
                    .map(|row| row.id.clone())
                    .unwrap_or_default();
                self.overlay = Overlay::Modal {
                    title: format!("add {free}"),
                    lines: vec![
                        format!(
                            "best available: {}",
                            if best.is_empty() { "(none)" } else { &best }
                        ),
                        "type a node id, or press enter for the best one".into(),
                    ],
                    prompt: "node".into(),
                    input: String::new(),
                    action: ModalAction::AddPort(free),
                };
            }
            Command::MovePort(port) => {
                let backups = self
                    .selected_port()
                    .map(|row| row.backups)
                    .unwrap_or_default();
                if backups.is_empty() {
                    self.warn("no backup candidate of the same tier");
                    return;
                }
                self.overlay = Overlay::Modal {
                    title: format!("move {port}"),
                    lines: backups
                        .iter()
                        .enumerate()
                        .map(|(index, id)| format!("{}. {id}", index + 1))
                        .collect(),
                    prompt: "node id or number".into(),
                    input: String::new(),
                    action: ModalAction::MovePort(port),
                };
            }
            Command::RemovePort(port) => {
                self.overlay = Overlay::Modal {
                    title: format!("remove {port}"),
                    lines: vec!["this unbinds the listener and forgets its secret".into()],
                    prompt: format!("type {port} to confirm"),
                    input: String::new(),
                    action: ModalAction::RemovePort(port),
                };
            }
            Command::PinPort(port) => {
                let pinned = self
                    .ports
                    .iter()
                    .find(|row| row.port == port)
                    .map(|row| row.pinned)
                    .unwrap_or(false);
                self.spawn(
                    format!("pin {port}"),
                    "slot.pin",
                    json!({"port": port, "pinned": !pinned}),
                    Duration::from_secs(15),
                );
            }
            Command::ToggleNode(index) => {
                if let Some(node) = self.filtered_nodes().get(index) {
                    let id = node.id.clone();
                    let enabled = !node.enabled;
                    self.spawn(
                        format!("{} {id}", if enabled { "enable" } else { "disable" }),
                        "node.enable",
                        json!({"node_id": id, "enabled": enabled}),
                        Duration::from_secs(120),
                    );
                }
            }
            Command::RemoveNode(index) => {
                if let Some(node) = self.filtered_nodes().get(index) {
                    let id = node.id.clone();
                    self.spawn(
                        format!("remove {id}"),
                        "node.rm",
                        json!({"node_id": id}),
                        Duration::from_secs(60),
                    );
                }
            }
            Command::Import => {
                self.overlay = Overlay::Modal {
                    title: "import inventory".into(),
                    lines: vec!["path to a JSON file with shadowsocks / vless sections".into()],
                    prompt: "file".into(),
                    input: "seeds/inventory.json".into(),
                    action: ModalAction::AddPort(0),
                };
            }
            Command::SaveLines => {
                if self.lines.is_empty() {
                    self.warn("no lines to save");
                    return;
                }
                self.overlay = Overlay::Modal {
                    title: "save lines".into(),
                    lines: vec![format!("{} rows will be written 0600", self.lines.len())],
                    prompt: "path".into(),
                    input: "/root/proxies.txt".into(),
                    action: ModalAction::AddPort(1),
                };
            }
            Command::Reveal => {
                let body = self.reveal_body();
                self.reveal("row", body);
            }
            Command::EditSetting(index) => {
                if let Some((key, value)) = self.settings.get(index).cloned() {
                    self.overlay = Overlay::Modal {
                        title: format!("edit {key}"),
                        lines: vec![format!("now: {value}")],
                        prompt: key,
                        input: String::new(),
                        action: ModalAction::AddPort(2),
                    };
                }
            }
            Command::Refresh => self.refresh(),
            Command::RestartEngine => {
                self.spawn(
                    "restart engine",
                    "engine.restart",
                    json!({}),
                    Duration::from_secs(120),
                );
            }
        }
    }

    pub fn reveal_body(&self) -> Vec<String> {
        match self.screen {
            Screen::Lines => self
                .selected_row_line()
                .map(|line| vec![line])
                .unwrap_or_else(|| vec!["no row selected".into()]),
            Screen::Secrets => self
                .client
                .call("export", json!({}))
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .map(|text| {
                    let port = self.secrets.ports.get(self.selected).map(|row| row.port);
                    text.lines()
                        .filter(|line| match port {
                            Some(port) => line.contains(&format!(":{port}:")),
                            None => false,
                        })
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_else(|| vec!["could not read the line".into()]),
            _ => {
                let body = self.selected_node().map(|node| {
                    vec![
                        format!("id      {}", node.id),
                        format!("server  {}:{}", node.server, node.port),
                        format!("tier    {}", node.tier),
                        format!("score   {:.1}", node.score),
                    ]
                });
                body.unwrap_or_else(|| vec!["nothing selected".into()])
            }
        }
    }

    fn selected_row_line(&self) -> Option<String> {
        let port = self.selected_port()?.port;
        self.lines
            .iter()
            .find(|line| line.contains(&format!(":{port}:")))
            .cloned()
    }

    // -- keys --------------------------------------------------------------

    pub fn on_key(&mut self, key: KeyEvent) {
        if let Some(handled) = self.overlay_key(key) {
            if handled {
                return;
            }
        }
        let code = key.code;
        let modifiers = key.modifiers;
        if modifiers.contains(KeyModifiers::CONTROL) {
            match code {
                KeyCode::Char('p') => return self.open_palette(),
                KeyCode::Char('r') => return self.refresh(),
                KeyCode::Char('d') => return self.move_by(self.rows_height() as isize),
                KeyCode::Char('u') => return self.move_by(-(self.rows_height() as isize)),
                _ => {}
            }
        }
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Esc => {
                if self.filter.is_empty() {
                    self.quit = true;
                } else {
                    self.filter.clear();
                    self.clamp();
                }
            }
            KeyCode::Char('?') => self.overlay = Overlay::Help,
            KeyCode::Tab => self.screen_by(1),
            KeyCode::BackTab => self.screen_by(-1),
            KeyCode::Char('j') | KeyCode::Down => self.move_by(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_by(-1),
            KeyCode::Char('g') => {
                self.selected = 0;
                self.clamp();
            }
            KeyCode::Char('G') => {
                self.selected = self.row_count().saturating_sub(1);
                self.clamp();
            }
            KeyCode::Char('R') => {
                if self.screen == Screen::Secrets {
                    self.confirm_rotate_all();
                } else if self.screen == Screen::Nodes {
                    self.run(Command::ProbeAllNodes);
                } else {
                    self.refresh();
                }
            }
            KeyCode::Char('/') => {
                self.overlay = Overlay::Composer {
                    text: self.filter.clone(),
                }
            }
            KeyCode::Char(digit) if digit.is_ascii_digit() => {
                if let Some(index) = digit.to_digit(10) {
                    if (1..=9).contains(&index) {
                        self.switch(Screen::ALL[(index - 1) as usize]);
                    }
                }
            }
            KeyCode::Enter => match self.screen {
                Screen::Ports => {
                    if let Some(row) = self.selected_port() {
                        let port = row.port;
                        let lines = vec![
                            format!("{} · {} · {}", row.node, row.tier, row.scheme),
                            format!(
                                "exit {} · {} · path {}",
                                if row.exit_ip.is_empty() {
                                    "-"
                                } else {
                                    &row.exit_ip
                                },
                                format::latency(row.latency_ms),
                                match row.chain_ok {
                                    None => "-",
                                    Some(true) => "pass",
                                    Some(false) => "fail",
                                }
                            ),
                            format!("backups  {}", row.backups.join("  ")),
                            format!("engine port {} · {} tunnels", row.socks_port, row.tunnels),
                        ];
                        let _ = port;
                        self.reveal(&row.node, lines);
                    }
                }
                Screen::Nodes => self.run(Command::ProbeNode(self.selected)),
                Screen::Settings => self.run(Command::EditSetting(self.selected)),
                _ => {}
            },
            KeyCode::Char('a') if self.screen == Screen::Ports => self.run(Command::AddPort),
            KeyCode::Char('m') if self.screen == Screen::Ports => {
                if let Some(row) = self.selected_port() {
                    self.run(Command::MovePort(row.port));
                }
            }
            KeyCode::Char('d') if self.screen == Screen::Ports => {
                if let Some(row) = self.selected_port() {
                    self.run(Command::RemovePort(row.port));
                }
            }
            KeyCode::Char('p') if self.screen == Screen::Ports => {
                if let Some(row) = self.selected_port() {
                    self.run(Command::PinPort(row.port));
                }
            }
            KeyCode::Char('c') if self.screen == Screen::Ports || self.screen == Screen::Check => {
                self.run(Command::ChainPorts)
            }
            KeyCode::Char('l') if self.screen == Screen::Check => self.run(Command::ProbePorts),
            KeyCode::Char('y') => self.run(Command::Reveal),
            KeyCode::Char('w') if self.screen == Screen::Lines => self.run(Command::SaveLines),
            KeyCode::Char('p') if self.screen == Screen::Nodes => {
                self.run(Command::ProbeNode(self.selected))
            }
            KeyCode::Char('P') if self.screen == Screen::Nodes => self.run(Command::ProbeAllNodes),
            KeyCode::Char('e') if self.screen == Screen::Nodes => {
                self.run(Command::ToggleNode(self.selected))
            }
            KeyCode::Char('x') if self.screen == Screen::Nodes => {
                self.run(Command::RemoveNode(self.selected))
            }
            KeyCode::Char('i') if self.screen == Screen::Nodes => self.run(Command::Import),
            KeyCode::Char('u') if self.screen == Screen::Nodes => self.run(Command::Reveal),
            KeyCode::Char('r') if self.screen == Screen::Secrets => {
                if let Some(row) = self.secrets.ports.get(self.selected) {
                    self.run(Command::Rotate(row.port));
                }
            }
            KeyCode::Char(' ') if self.screen == Screen::Live => self.paused = !self.paused,
            KeyCode::Char('f') if self.screen == Screen::Logs => {
                self.following = !self.following;
            }
            _ => {}
        }
    }

    fn confirm_rotate_all(&mut self) {
        self.overlay = Overlay::Modal {
            title: "rotate every port".into(),
            lines: vec!["clients keep working for the grace window".into()],
            prompt: "type all".into(),
            input: String::new(),
            action: ModalAction::ConfirmRotateAll,
        };
    }

    fn open_palette(&mut self) {
        self.overlay = Overlay::Palette {
            query: String::new(),
            index: 0,
        };
    }

    /// True when the overlay consumed the key.
    fn overlay_key(&mut self, key: KeyEvent) -> Option<bool> {
        let overlay = std::mem::take(&mut self.overlay);
        match overlay {
            Overlay::None => {
                self.overlay = Overlay::None;
                None
            }
            Overlay::Help => {
                self.overlay = Overlay::None;
                Some(true)
            }
            Overlay::Reveal { title, body } => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    self.overlay = Overlay::None;
                } else {
                    self.overlay = Overlay::Reveal { title, body };
                }
                Some(true)
            }
            Overlay::Composer { mut text } => {
                match key.code {
                    KeyCode::Esc => {
                        self.overlay = Overlay::None;
                    }
                    KeyCode::Enter => {
                        self.filter = text;
                        self.selected = 0;
                        self.offset = 0;
                        self.overlay = Overlay::None;
                        self.clamp();
                    }
                    KeyCode::Backspace => {
                        text.pop();
                        self.filter = text.clone();
                        self.selected = 0;
                        self.overlay = Overlay::Composer { text };
                    }
                    KeyCode::Char(character) => {
                        text.push(character);
                        self.filter = text.clone();
                        self.selected = 0;
                        self.overlay = Overlay::Composer { text };
                    }
                    _ => self.overlay = Overlay::Composer { text },
                }
                Some(true)
            }
            Overlay::Palette {
                mut query,
                mut index,
            } => {
                let items = self.palette_items(&query);
                match key.code {
                    KeyCode::Esc => self.overlay = Overlay::None,
                    KeyCode::Enter => {
                        if let Some(item) = items.get(index) {
                            let command = item.command;
                            self.overlay = Overlay::None;
                            self.run(command);
                        } else {
                            self.overlay = Overlay::None;
                        }
                    }
                    KeyCode::Down => {
                        index = (index + 1).min(items.len().saturating_sub(1));
                        self.overlay = Overlay::Palette { query, index };
                    }
                    KeyCode::Up => {
                        index = index.saturating_sub(1);
                        self.overlay = Overlay::Palette { query, index };
                    }
                    KeyCode::Backspace => {
                        query.pop();
                        self.overlay = Overlay::Palette { query, index: 0 };
                    }
                    KeyCode::Char(character) => {
                        query.push(character);
                        self.overlay = Overlay::Palette { query, index: 0 };
                    }
                    _ => self.overlay = Overlay::Palette { query, index },
                }
                Some(true)
            }
            Overlay::Modal {
                title,
                lines,
                prompt,
                mut input,
                action,
            } => {
                match key.code {
                    KeyCode::Esc => self.overlay = Overlay::None,
                    KeyCode::Enter => {
                        self.overlay = Overlay::None;
                        self.confirm(action, lines, input);
                    }
                    KeyCode::Backspace => {
                        input.pop();
                        self.overlay = Overlay::Modal {
                            title,
                            lines,
                            prompt,
                            input,
                            action,
                        };
                    }
                    KeyCode::Char(character) => {
                        input.push(character);
                        self.overlay = Overlay::Modal {
                            title,
                            lines,
                            prompt,
                            input,
                            action,
                        };
                    }
                    _ => {
                        self.overlay = Overlay::Modal {
                            title,
                            lines,
                            prompt,
                            input,
                            action,
                        }
                    }
                }
                Some(true)
            }
        }
    }

    fn confirm(&mut self, action: ModalAction, lines: Vec<String>, input: String) {
        match action {
            ModalAction::RemovePort(port) => {
                if input.trim() == port.to_string() {
                    self.spawn(
                        format!("remove {port}"),
                        "slot.rm",
                        json!({"port": port}),
                        Duration::from_secs(30),
                    );
                } else {
                    self.warn("cancelled");
                }
            }
            ModalAction::MovePort(port) => {
                let node = self.resolve_node(&input, &lines);
                match node {
                    Some(node) => {
                        self.spawn(
                            format!("move {port}"),
                            "slot.swap",
                            json!({"port": port, "node_id": node}),
                            Duration::from_secs(60),
                        );
                    }
                    None => self.warn("no such node"),
                }
            }
            ModalAction::AddPort(port) => {
                if port == 0 {
                    return self.import_from(&input);
                }
                if port == 1 {
                    return self.save_lines(&input);
                }
                if port == 2 {
                    return;
                }
                let node = if input.trim().is_empty() {
                    self.best_node()
                } else {
                    Some(input.trim().to_string())
                };
                match node {
                    Some(node) => {
                        self.spawn(
                            format!("add {port}"),
                            "slot.add",
                            json!({"port": port, "node_id": node}),
                            Duration::from_secs(120),
                        );
                    }
                    None => self.warn("no enabled node available"),
                }
            }
            ModalAction::ConfirmRotateAll => {
                if input.trim().eq_ignore_ascii_case("all") {
                    self.run(Command::RotateAll);
                } else {
                    self.warn("cancelled");
                }
            }
        }
    }

    fn resolve_node(&self, input: &str, lines: &[String]) -> Option<String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(index) = trimmed.parse::<usize>() {
            if index >= 1 {
                if let Some(line) = lines.get(index - 1) {
                    if let Some(rest) = line.split_once(". ") {
                        return Some(rest.1.to_string());
                    }
                }
            }
        }
        Some(trimmed.to_string())
    }

    fn import_from(&mut self, path: &str) {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => return self.fail(format!("{path}: {error}")),
        };
        let payload: Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(error) => return self.fail(format!("{path} is not JSON: {error}")),
        };
        self.spawn(
            "import",
            "node.import",
            json!({"payload": payload, "source": path}),
            Duration::from_secs(600),
        );
    }

    fn save_lines(&mut self, path: &str) {
        if path.trim().is_empty() {
            return;
        }
        let text = self.lines.join("\n") + "\n";
        match std::fs::write(path, text) {
            Ok(()) => {
                let _ = set_private(path);
                self.note(format!("wrote {} lines to {path}", self.lines.len()));
            }
            Err(error) => self.fail(format!("{path}: {error}")),
        }
    }

    pub fn best_node(&self) -> Option<String> {
        self.nodes
            .iter()
            .filter(|row| row.enabled && !row.assigned)
            .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap())
            .map(|row| row.id.clone())
    }

    // -- palette -----------------------------------------------------------

    pub fn palette_items(&self, query: &str) -> Vec<PaletteItem> {
        let mut items = Vec::new();
        if let Some(row) = self.selected_port() {
            items.push(PaletteItem {
                label: format!("rotate secret for {}", row.port),
                hint: format!("{} · {}", row.port, row.tier),
                command: Command::Rotate(row.port),
            });
            if let Some(backup) = row.backups.first() {
                items.push(PaletteItem {
                    label: format!("move {} to {backup}", row.port),
                    hint: backup.clone(),
                    command: Command::MovePort(row.port),
                });
            }
            items.push(PaletteItem {
                label: format!("remove {}", row.port),
                hint: "unbind and forget its secret".into(),
                command: Command::RemovePort(row.port),
            });
            items.push(PaletteItem {
                label: format!("pin {}", row.port),
                hint: "stop automatic promotion".into(),
                command: Command::PinPort(row.port),
            });
        }
        items.extend([
            PaletteItem {
                label: "rotate every port".into(),
                hint: format!("{} ports", self.ports.len()),
                command: Command::RotateAll,
            },
            PaletteItem {
                label: "check liveness of every port".into(),
                hint: "one round trip each".into(),
                command: Command::ProbePorts,
            },
            PaletteItem {
                label: "check the full public path".into(),
                hint: "port, secret, engine, upstream".into(),
                command: Command::ChainPorts,
            },
            PaletteItem {
                label: "add a port".into(),
                hint: "bind the next free port".into(),
                command: Command::AddPort,
            },
            PaletteItem {
                label: "save the lines to a file".into(),
                hint: "0600, one per port".into(),
                command: Command::SaveLines,
            },
            PaletteItem {
                label: "restart the engine".into(),
                hint: "rebind 100 listeners, ~100ms".into(),
                command: Command::RestartEngine,
            },
            PaletteItem {
                label: "refresh".into(),
                hint: "ctrl-r".into(),
                command: Command::Refresh,
            },
        ]);
        let needle = query.to_lowercase();
        items.retain(|item| {
            needle.is_empty()
                || item.label.to_lowercase().contains(&needle)
                || item.hint.to_lowercase().contains(&needle)
        });
        items
    }
}

pub struct PaletteItem {
    pub label: String,
    pub hint: String,
    pub command: Command,
}

impl Clone for PaletteItem {
    fn clone(&self) -> Self {
        PaletteItem {
            label: self.label.clone(),
            hint: self.hint.clone(),
            command: self.command,
        }
    }
}

fn read_logs() -> Vec<String> {
    let mut lines = Vec::new();
    if let Ok(output) = std::process::Command::new("journalctl")
        .args(["-u", "relayd", "-n", "60", "--no-pager", "-o", "cat"])
        .output()
    {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if !line.trim().is_empty() {
                lines.push(line.to_string());
            }
        }
        if lines.len() > 40 {
            lines = lines.split_off(lines.len() - 40);
        }
    }
    if let Ok(text) = std::fs::read_to_string("/etc/relayd/engine.log") {
        lines.push("-- engine.log --".into());
        let tail: Vec<&str> = text.lines().rev().take(20).collect();
        for line in tail.iter().rev() {
            lines.push(line.to_string());
        }
    }
    if lines.is_empty() {
        lines.push("nothing logged yet".into());
    }
    lines
}

fn set_private(path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{fixture, Case};
    use crate::theme::{Depth, Theme};

    fn app() -> App {
        fixture(&Case {
            name: "ports-100",
            screen: Screen::Ports,
            overlay: Overlay::None,
            ascii: false,
        })
    }

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn typed(app: &mut App, text: &str) {
        for character in text.chars() {
            press(app, KeyCode::Char(character));
        }
    }

    #[test]
    fn digits_switch_screens() {
        let mut app = app();
        for (index, screen) in Screen::ALL.iter().enumerate() {
            press(&mut app, KeyCode::Char(char::from(b'1' + index as u8)));
            assert_eq!(app.screen, *screen);
            assert_eq!(app.selected, 0);
        }
    }

    #[test]
    fn tab_cycles_and_wraps() {
        let mut app = app();
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.screen, Screen::Nodes);
        press(&mut app, KeyCode::BackTab);
        assert_eq!(app.screen, Screen::Ports);
        press(&mut app, KeyCode::BackTab);
        assert_eq!(app.screen, Screen::Firewall);
    }

    #[test]
    fn q_quits() {
        let mut app = app();
        press(&mut app, KeyCode::Char('q'));
        assert!(app.quit);
    }

    #[test]
    fn esc_clears_a_filter_before_it_quits() {
        let mut app = app();
        app.filter = "premium".into();
        press(&mut app, KeyCode::Esc);
        assert!(app.filter.is_empty());
        assert!(!app.quit);
        press(&mut app, KeyCode::Esc);
        assert!(app.quit);
    }

    #[test]
    fn the_composer_filters_and_enter_applies() {
        let mut app = app();
        assert_eq!(app.row_count(), 4);
        press(&mut app, KeyCode::Char('/'));
        typed(&mut app, "premium");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.filter, "premium");
        assert_eq!(app.row_count(), 2);
        assert!(matches!(app.overlay, Overlay::None));
    }

    #[test]
    fn selection_stops_at_the_edges() {
        let mut app = app();
        press(&mut app, KeyCode::Up);
        assert_eq!(app.selected, 0);
        press(&mut app, KeyCode::Char('G'));
        assert_eq!(app.selected, 3);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.selected, 3);
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn cursor_keys_and_vim_keys_agree() {
        let mut app = app();
        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.selected, 1);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.selected, 2);
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.selected, 1);
        press(&mut app, KeyCode::Up);
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn the_palette_filters_actions_and_runs_the_first() {
        let mut app = app();
        press(&mut app, KeyCode::Char('p'));
        // 'p' is pin on ports; put the palette back in front of the check.
        app.overlay = Overlay::None;
        app.on_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL));
        assert!(matches!(app.overlay, Overlay::Palette { .. }));
        typed(&mut app, "rotate every");
        let items = app.palette_items("rotate every");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].command, Command::RotateAll);
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.overlay, Overlay::None));
    }

    #[test]
    fn palette_offers_row_actions_for_the_selection() {
        let mut app = app();
        let labels: Vec<String> = app
            .palette_items("")
            .into_iter()
            .map(|item| item.label)
            .collect();
        assert!(labels
            .iter()
            .any(|label| label.contains("rotate secret for 4001")));
        assert!(labels.iter().any(|label| label == "rotate every port"));
        assert!(labels.iter().any(|label| label.contains("move 4001")));
    }

    #[test]
    fn removing_a_port_requires_the_port_number() {
        let mut app = app();
        app.run(Command::RemovePort(4001));
        assert!(matches!(app.overlay, Overlay::Modal { .. }));
        typed(&mut app, "4002");
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.overlay, Overlay::None));
        assert_eq!(
            app.message.as_ref().map(|(text, _, _)| text.clone()),
            Some("cancelled".to_string())
        );

        app.run(Command::RemovePort(4001));
        typed(&mut app, "4001");
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.overlay, Overlay::None));
        // Offline, so the spawn is a no-op and the toast stays empty.
        assert!(app.pending.is_none());
    }

    #[test]
    fn moving_a_port_offers_its_backups() {
        let mut app = app();
        app.run(Command::MovePort(4001));
        match &app.overlay {
            Overlay::Modal { lines, .. } => {
                assert!(lines[0].contains("1. vl-85-122-114-42"));
            }
            other => panic!("expected a modal, got {other:?}"),
        }
    }

    #[test]
    fn adding_a_port_picks_the_next_free_one() {
        let mut app = app();
        press(&mut app, KeyCode::Char('a'));
        match &app.overlay {
            Overlay::Modal { title, .. } => assert_eq!(title, "add 4003"),
            other => panic!("expected a modal, got {other:?}"),
        }
    }

    #[test]
    fn help_opens_and_any_key_closes_it() {
        let mut app = app();
        press(&mut app, KeyCode::Char('?'));
        assert!(matches!(app.overlay, Overlay::Help));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.overlay, Overlay::None));
    }

    #[test]
    fn a_toast_expires() {
        let mut app = app();
        app.note("rotated 4013");
        assert!(app.message.is_some());
        let theme = Theme {
            depth: Depth::None,
            ascii: false,
        };
        let line = crate::screens::header_for_test(&app, &theme, 160);
        assert!(line.contains("rotated 4013"));
        app.message = Some((
            "old".into(),
            Tone::Ok,
            Instant::now() - TOAST - Duration::from_secs(1),
        ));
        let line = crate::screens::header_for_test(&app, &theme, 160);
        assert!(!line.contains("old"));
    }

    #[test]
    fn filtering_hides_rows_without_losing_the_selection_owner() {
        let mut app = app();
        app.filter = "4013".into();
        assert_eq!(app.row_count(), 1);
        assert_eq!(app.selected_port().unwrap().port, 4013);
    }
}
