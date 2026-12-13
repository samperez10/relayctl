//! Application state, sorting/filtering, stable selection, and input handling.
//! Pure drawing lives in `screens`; daemon RPCs live in `worker`.

use crate::client::Client;
use crate::format;
use crate::input::{InputField, PickerOption, PickerState};
use crate::model::*;
use crate::theme::{Theme, Tone};
use crate::ufw;
use crate::worker::{ActionReq, ActiveAction, RefreshPayload, RefreshReq, Worker};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const TOAST: Duration = Duration::from_secs(3);
const BODY_TTL: Duration = Duration::from_secs(5);
const TIER_CYCLE: [&str; 5] = ["premium", "ss", "free", "recommend", "custom"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Ports,
    Nodes,
    Check,
    Lines,
    Secrets,
    Live,
    Usage,
    Logs,
    Settings,
    Firewall,
}

impl Screen {
    pub const ALL: [Screen; 10] = [
        Screen::Ports,
        Screen::Nodes,
        Screen::Check,
        Screen::Lines,
        Screen::Secrets,
        Screen::Live,
        Screen::Usage,
        Screen::Logs,
        Screen::Settings,
        Screen::Firewall,
    ];

    pub fn index(self) -> usize {
        Screen::ALL
            .iter()
            .position(|item| *item == self)
            .unwrap_or(0)
    }

    pub fn nav_key(self) -> char {
        match self.index() {
            9 => '0',
            idx => char::from_digit((idx + 1) as u32, 10).unwrap_or('1'),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Screen::Ports => "ports",
            Screen::Nodes => "nodes",
            Screen::Check => "check",
            Screen::Lines => "lines",
            Screen::Secrets => "secrets",
            Screen::Live => "live",
            Screen::Usage => "usage",
            Screen::Logs => "logs",
            Screen::Settings => "settings",
            Screen::Firewall => "firewall",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Screen::Settings => "set",
            Screen::Firewall => "fw",
            other => other.label(),
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Screen::Ports => "every public port, its upstream and its health",
            Screen::Nodes => "inventory, ranked by score and latency",
            Screen::Check => "liveness of each port, or the whole public path",
            Screen::Lines => "host:port:user:pass rows for the client",
            Screen::Secrets => "one password per port, with age and grace",
            Screen::Live => "tunnels open right now",
            Screen::Usage => "throughput graph and per-proxy traffic history",
            Screen::Logs => "recent daemon journal and engine output",
            Screen::Settings => "tunables",
            Screen::Firewall => "rules for the assigned port range",
        }
    }

    pub fn keys(self) -> &'static str {
        match self {
            Screen::Ports => "⏎ open  a add  m move  d rm  p pin  r rot  s sort  c path  y copy",
            Screen::Nodes => "p probe  P all  b bind  e on/off  x rm  s sort  t tier  i imp  u uri",
            Screen::Check => "⏎ detail  l liveness  c full path",
            Screen::Lines => "v mask/show  y copy  w save 0600",
            Screen::Secrets => "r rotate  R all  y copy row",
            Screen::Live => "space pause  p probes  s sort  R refresh",
            Screen::Usage => "↑↓ proxy  w window  m metric  g graph  s sort  / filter  R refresh",
            Screen::Logs => "f follow  e level  / filter  R refresh",
            Screen::Settings => "⏎ edit/toggle  R refresh",
            Screen::Firewall => "a add  space toggle  d rm  e manage  c copy rule  R refresh",
        }
    }

    pub fn auto_refreshes(self) -> bool {
        matches!(
            self,
            Screen::Ports
                | Screen::Nodes
                | Screen::Secrets
                | Screen::Live
                | Screen::Usage
                | Screen::Logs
        )
    }

    pub fn filterable(self) -> bool {
        matches!(
            self,
            Screen::Ports | Screen::Nodes | Screen::Lines | Screen::Usage | Screen::Logs
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortSort {
    #[default]
    Port,
    Latency,
    Health,
    Sessions,
    Tier,
}

impl PortSort {
    pub fn next(self) -> Self {
        match self {
            PortSort::Port => PortSort::Latency,
            PortSort::Latency => PortSort::Health,
            PortSort::Health => PortSort::Sessions,
            PortSort::Sessions => PortSort::Tier,
            PortSort::Tier => PortSort::Port,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            PortSort::Port => "port",
            PortSort::Latency => "latency",
            PortSort::Health => "health",
            PortSort::Sessions => "sessions",
            PortSort::Tier => "tier",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NodeSort {
    #[default]
    Score,
    Latency,
    State,
    Tier,
}

impl NodeSort {
    pub fn next(self) -> Self {
        match self {
            NodeSort::Score => NodeSort::Latency,
            NodeSort::Latency => NodeSort::State,
            NodeSort::State => NodeSort::Tier,
            NodeSort::Tier => NodeSort::Score,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            NodeSort::Score => "score",
            NodeSort::Latency => "latency",
            NodeSort::State => "state",
            NodeSort::Tier => "tier",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LiveSort {
    #[default]
    Download,
    Upload,
    Port,
}

impl LiveSort {
    pub fn next(self) -> Self {
        match self {
            LiveSort::Download => LiveSort::Upload,
            LiveSort::Upload => LiveSort::Port,
            LiveSort::Port => LiveSort::Download,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            LiveSort::Download => "down",
            LiveSort::Upload => "up",
            LiveSort::Port => "port",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsageWindow {
    #[default]
    M15,
    H1,
    H24,
}

impl UsageWindow {
    pub fn next(self) -> Self {
        match self {
            UsageWindow::M15 => UsageWindow::H1,
            UsageWindow::H1 => UsageWindow::H24,
            UsageWindow::H24 => UsageWindow::M15,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            UsageWindow::M15 => "15m",
            UsageWindow::H1 => "1h",
            UsageWindow::H24 => "24h",
        }
    }

    pub fn axis_labels(self) -> [&'static str; 4] {
        match self {
            UsageWindow::M15 => ["-15m", "-10m", "-5m", "now"],
            UsageWindow::H1 => ["-1h", "-40m", "-20m", "now"],
            UsageWindow::H24 => ["-24h", "-16h", "-8h", "now"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsageMetric {
    #[default]
    Throughput,
    Tunnels,
    Errors502,
}

impl UsageMetric {
    pub fn next(self) -> Self {
        match self {
            UsageMetric::Throughput => UsageMetric::Tunnels,
            UsageMetric::Tunnels => UsageMetric::Errors502,
            UsageMetric::Errors502 => UsageMetric::Throughput,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            UsageMetric::Throughput => "throughput",
            UsageMetric::Tunnels => "tunnels",
            UsageMetric::Errors502 => "502 errors",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsageStyle {
    #[default]
    Mirrored,
    Braille,
}

impl UsageStyle {
    pub fn toggle(self) -> Self {
        match self {
            UsageStyle::Mirrored => UsageStyle::Braille,
            UsageStyle::Braille => UsageStyle::Mirrored,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            UsageStyle::Mirrored => "mirrored",
            UsageStyle::Braille => "line",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsageSort {
    #[default]
    Total,
    Rate,
    Errors,
    Port,
}

impl UsageSort {
    pub fn next(self) -> Self {
        match self {
            UsageSort::Total => UsageSort::Rate,
            UsageSort::Rate => UsageSort::Errors,
            UsageSort::Errors => UsageSort::Port,
            UsageSort::Port => UsageSort::Total,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            UsageSort::Total => "total",
            UsageSort::Rate => "rate",
            UsageSort::Errors => "502",
            UsageSort::Port => "port",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    #[default]
    All,
    Warn,
    Error,
}

impl LogLevel {
    pub fn next(self) -> Self {
        match self {
            LogLevel::All => LogLevel::Warn,
            LogLevel::Warn => LogLevel::Error,
            LogLevel::Error => LogLevel::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            LogLevel::All => "all",
            LogLevel::Warn => "warn+",
            LogLevel::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SelectionAnchor {
    Port(u16),
    Node(String),
    Setting(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerAction {
    MovePort(u16),
    AddPort(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    RemovePort(u16),
    RemoveNode(String),
    RotateAll,
    RestartEngine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptAction {
    Import,
    SaveLines,
    EditSetting(String),
    AddUri,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressFocus {
    List,
    IpInput,
    LabelInput,
}

#[derive(Debug, Clone)]
pub struct EgressModal {
    pub entries: Vec<AllowEntry>,
    pub selected: usize,
    pub focus: EgressFocus,
    pub ip_input: InputField,
    pub label_input: InputField,
    pub error: Option<String>,
}

impl EgressModal {
    pub fn new(entries: Vec<AllowEntry>, focus_add: bool) -> Self {
        let focus = if focus_add || entries.is_empty() {
            EgressFocus::IpInput
        } else {
            EgressFocus::List
        };
        Self {
            entries,
            selected: 0,
            focus,
            ip_input: InputField::default(),
            label_input: InputField::default(),
            error: None,
        }
    }

    pub fn active_count(&self) -> usize {
        self.entries.iter().filter(|e| e.enabled).count()
    }
}

#[derive(Debug, Clone, Default)]
pub enum Overlay {
    #[default]
    None,
    Help,
    Palette {
        query: InputField,
        index: usize,
    },
    Composer {
        input: InputField,
    },
    Picker {
        state: PickerState,
        action: PickerAction,
    },
    Confirm {
        title: String,
        lines: Vec<String>,
        required_word: Option<String>,
        input: InputField,
        action: ConfirmAction,
    },
    Prompt {
        title: String,
        lines: Vec<String>,
        prompt: String,
        input: InputField,
        action: PromptAction,
    },
    Egress(EgressModal),
    Reveal {
        title: String,
        body: Vec<String>,
    },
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
    BindSelectedNode,
    AddUri,
    MovePort(u16),
    RemovePort(u16),
    PinPort(u16),
    ToggleNode(usize),
    RemoveNode(usize),
    Import,
    SaveLines,
    Reveal,
    EditSetting(usize),
    ManageEgress,
    Refresh,
    RestartEngine,
}

pub struct App {
    pub theme: Theme,
    pub offline: bool,
    pub screen: Screen,
    pub status: Status,
    pub ports: Vec<PortRow>,
    pub nodes: Vec<NodeRow>,
    pub live: LiveData,
    pub usage: UsageData,
    pub secrets: SecretData,
    pub settings: Vec<(String, Value)>,
    pub firewall: Vec<String>,
    pub allow_entries: Vec<AllowEntry>,
    pub allow_enforced: bool,
    pub allow_range: [u16; 2],
    pub lines: Vec<String>,
    pub check: Vec<(u16, ProbeRow, bool)>,
    pub logs: Vec<String>,
    pub selected: usize,
    pub offset: usize,
    pub filter: String,
    pub port_sort: PortSort,
    pub node_sort: NodeSort,
    pub live_sort: LiveSort,
    pub usage_window: UsageWindow,
    pub usage_metric: UsageMetric,
    pub usage_style: UsageStyle,
    pub usage_sort: UsageSort,
    pub show_probes: bool,
    pub tier_filter: Option<&'static str>,
    pub log_level: LogLevel,
    pub secrets_visible: bool,
    pub dl_rate_bps: Option<u64>,
    pub ul_rate_bps: Option<u64>,
    prev_live: Option<(u64, u64, Instant)>,
    pub message: Option<(String, Tone, Instant)>,
    pub overlay: Overlay,
    pub pending: Option<ActiveAction>,
    pub spinner: usize,
    pub quit: bool,
    pub width: usize,
    pub height: usize,
    pub body_refreshed: Instant,
    pub banner: Option<String>,
    pub following: bool,
    pub paused: bool,
    pub dirty: bool,
    pub refreshing: bool,
    clipboard: Option<String>,
    refresh_gen: u64,
    next_action_id: u64,
    worker: Worker,
}

impl App {
    pub fn new(client: Arc<Client>, theme: Theme) -> Self {
        App {
            theme,
            offline: false,
            screen: Screen::Ports,
            status: Status::default(),
            ports: Vec::new(),
            nodes: Vec::new(),
            live: LiveData::default(),
            usage: UsageData::default(),
            secrets: SecretData::default(),
            settings: Vec::new(),
            firewall: Vec::new(),
            allow_entries: Vec::new(),
            allow_enforced: false,
            allow_range: [4001, 4100],
            lines: Vec::new(),
            check: Vec::new(),
            logs: Vec::new(),
            selected: 0,
            offset: 0,
            filter: String::new(),
            port_sort: PortSort::Port,
            node_sort: NodeSort::Score,
            live_sort: LiveSort::Download,
            usage_window: UsageWindow::M15,
            usage_metric: UsageMetric::Throughput,
            usage_style: UsageStyle::Mirrored,
            usage_sort: UsageSort::Total,
            show_probes: false,
            tier_filter: None,
            log_level: LogLevel::All,
            secrets_visible: false,
            dl_rate_bps: None,
            ul_rate_bps: None,
            prev_live: None,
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
            dirty: true,
            refreshing: false,
            clipboard: None,
            refresh_gen: 0,
            next_action_id: 0,
            worker: Worker::new(client),
        }
    }

    pub fn is_animating(&self) -> bool {
        self.pending.is_some() || self.refreshing || self.active_toast().is_some()
    }

    pub fn active_toast(&self) -> Option<(String, Tone)> {
        self.message
            .as_ref()
            .filter(|(_, _, at)| at.elapsed() < TOAST)
            .map(|(text, tone, _)| (text.clone(), *tone))
    }

    pub fn take_clipboard(&mut self) -> Option<String> {
        self.clipboard.take()
    }

    fn copy_to_clipboard(&mut self, text: impl Into<String>) {
        self.clipboard = Some(text.into());
    }

    // -- toasts & worker dispatch ------------------------------------------

    pub fn toast(&mut self, text: impl Into<String>, tone: Tone) {
        self.message = Some((text.into(), tone, Instant::now()));
        self.dirty = true;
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

    fn dispatch(&mut self, label: impl Into<String>, op: &str, args: Value, timeout: Duration) {
        if self.offline {
            return;
        }
        self.next_action_id = self.next_action_id.wrapping_add(1);
        let id = self.next_action_id;
        let label = label.into();
        self.pending = Some(ActiveAction {
            id,
            label: label.clone(),
            started: Instant::now(),
        });
        self.worker.send_action(ActionReq {
            id,
            label,
            op: op.to_string(),
            args,
            timeout,
        });
        self.dirty = true;
    }

    pub fn poll(&mut self) {
        if let Some((_, _, at)) = &self.message {
            if at.elapsed() >= TOAST {
                self.message = None;
                self.dirty = true;
            }
        }

        if self.pending.is_some() || self.refreshing {
            self.spinner = self.spinner.wrapping_add(1);
            self.dirty = true;
        }

        self.poll_refreshes();
        self.poll_actions();
    }

    fn poll_refreshes(&mut self) {
        let replies = self.worker.drain_refreshes();
        for reply in replies {
            match reply.status {
                Ok(status) => {
                    self.status = status;
                    self.banner = None;
                }
                Err(error) => {
                    self.banner = Some(error);
                }
            }
            if reply.gen != self.refresh_gen {
                continue;
            }
            let anchor = self.capture_anchor();
            self.refreshing = false;
            match reply.body {
                Ok(RefreshPayload::Ports(ports, maybe_nodes)) => {
                    self.ports = ports;
                    if let Some(nodes) = maybe_nodes {
                        self.nodes = nodes;
                    }
                }
                Ok(RefreshPayload::Nodes(nodes)) => self.nodes = nodes,
                Ok(RefreshPayload::Live(live)) => {
                    self.update_live_rates(&live);
                    self.live = live;
                }
                Ok(RefreshPayload::Usage(usage)) => {
                    self.usage = usage;
                }
                Ok(RefreshPayload::Secrets(secrets)) => self.secrets = secrets,
                Ok(RefreshPayload::Lines(lines)) => self.lines = lines,
                Ok(RefreshPayload::Settings(mut settings, entries)) => {
                    settings.sort_by(|a, b| a.0.cmp(&b.0));
                    self.settings = settings;
                    self.allow_enforced = !entries.is_empty();
                    self.allow_entries = entries;
                }
                Ok(RefreshPayload::Firewall(data)) => {
                    self.firewall = data.rules;
                    self.allow_entries = data.entries;
                    self.allow_enforced = data.enforced;
                    self.allow_range = data.range;
                }
                Ok(RefreshPayload::Logs(Some(logs))) => {
                    self.logs = logs;
                    if self.following {
                        self.selected = self.row_count().saturating_sub(1);
                    }
                }
                Ok(RefreshPayload::Logs(None)) | Ok(RefreshPayload::Check) => {}
                Err(error) => {
                    self.banner = Some(error);
                }
            }
            self.restore_anchor(anchor);
            self.body_refreshed = Instant::now();
            self.clamp();
            self.dirty = true;
        }
    }

    fn poll_actions(&mut self) {
        if let Some(active) = &self.pending {
            if active.started.elapsed() > Duration::from_secs(300) {
                let label = active.label.clone();
                self.pending = None;
                self.fail(format!("{label} timed out"));
            }
        }
        let replies = self.worker.drain_actions();
        for reply in replies {
            if self.pending.as_ref().map(|a| a.id) == Some(reply.id) {
                self.pending = None;
            }
            self.dirty = true;
            match reply.outcome {
                Ok(value) => self.apply_result(&reply.op, value, &reply.label),
                Err(error) => {
                    self.banner = Some(error.clone());
                    self.fail(error);
                }
            }
        }
    }

    fn update_live_rates(&mut self, next: &LiveData) {
        let now = Instant::now();
        if let Some((prev_dl, prev_ul, prev_at)) = self.prev_live {
            let secs = now.duration_since(prev_at).as_secs_f64();
            if secs >= 0.5 && next.download >= prev_dl && next.upload >= prev_ul {
                self.dl_rate_bps = Some(((next.download - prev_dl) as f64 / secs) as u64);
                self.ul_rate_bps = Some(((next.upload - prev_ul) as f64 / secs) as u64);
            }
        }
        self.prev_live = Some((next.download, next.upload, now));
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
            "export" => {
                let text = value.as_str().unwrap_or("");
                let rows: Vec<String> = text.lines().map(str::to_string).collect();
                if rows.is_empty() {
                    self.warn("no proxy line available (set public_host)");
                } else {
                    self.copy_to_clipboard(rows.join("\n"));
                    self.note("copied to clipboard");
                    self.reveal(label, rows);
                }
                return;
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
                let lines: Vec<String> = value
                    .get("lines")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                self.note(format!("rotated {ports} port(s), old valid {grace}s"));
                if !lines.is_empty() {
                    self.copy_to_clipboard(lines.join("\n"));
                    let title = if lines.len() == 1 {
                        "new line (copied)"
                    } else {
                        "new lines (copied)"
                    };
                    self.reveal(title, lines);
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
                            format!("port {port} updated")
                        } else {
                            format!("port {port}: {old} -> {new}")
                        }
                    })
                    .or_else(|| {
                        value
                            .get("removed")
                            .and_then(Value::as_str)
                            .map(|id| format!("removed {id}"))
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
            "allowlist.set" => {
                if let Some(entries) = value
                    .get("entries")
                    .and_then(|v| serde_json::from_value::<Vec<AllowEntry>>(v.clone()).ok())
                {
                    self.allow_enforced = value
                        .get("enforced")
                        .and_then(Value::as_bool)
                        .unwrap_or(!entries.is_empty());
                    self.allow_entries = entries.clone();
                    if let Overlay::Egress(ref mut modal) = self.overlay {
                        modal.entries = entries;
                        if modal.entries.is_empty() {
                            modal.selected = 0;
                        } else {
                            modal.selected = modal.selected.min(modal.entries.len() - 1);
                        }
                    }
                }
                let sync = value
                    .get("ufw_sync")
                    .and_then(Value::as_str)
                    .unwrap_or("front enforced");
                self.note(format!("{label} · {sync}"));
            }
            "settings.set" => {
                let restart = value
                    .get("restart_required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if restart {
                    self.warn("setting saved (restart relayd to apply)");
                } else {
                    self.note("setting saved");
                }
            }
            _ => self.note(label.to_string()),
        }
        self.refresh();
    }

    pub fn reveal(&mut self, title: &str, body: Vec<String>) {
        self.overlay = Overlay::Reveal {
            title: title.to_string(),
            body,
        };
        self.dirty = true;
    }

    pub fn refresh(&mut self) {
        if self.offline {
            return;
        }
        self.refresh_gen = self.refresh_gen.wrapping_add(1);
        self.refreshing = true;
        self.dirty = true;
        let (usage_port, usage_ports) = if self.screen == Screen::Usage {
            if let Some(row) = self.selected_usage_port() {
                (Some(row.port), None)
            } else if !self.filter.is_empty() {
                let ids: Vec<u16> = self.filtered_usage_ports().iter().map(|r| r.port).collect();
                (None, Some(ids))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        self.worker.send_refresh(RefreshReq {
            gen: self.refresh_gen,
            screen: self.screen,
            root: self.status.root.clone(),
            follow_logs: self.following || self.logs.is_empty(),
            also_nodes: self.screen == Screen::Ports && self.nodes.is_empty(),
            usage_window: self.usage_window.as_str().to_string(),
            usage_port,
            usage_ports,
        });
    }

    pub fn tick(&mut self) {
        self.poll();
        if self.offline || self.refreshing || self.pending.is_some() {
            return;
        }
        if self.screen == Screen::Live && self.paused {
            return;
        }
        if self.screen == Screen::Logs && !self.following {
            return;
        }
        if self.screen.auto_refreshes() && self.body_refreshed.elapsed() >= BODY_TTL {
            self.refresh();
        }
    }

    // -- stable selection & sorted/filtered views --------------------------

    fn capture_anchor(&self) -> Option<SelectionAnchor> {
        match self.screen {
            Screen::Ports => self
                .selected_port()
                .map(|row| SelectionAnchor::Port(row.port)),
            Screen::Nodes => self
                .selected_node()
                .map(|row| SelectionAnchor::Node(row.id)),
            Screen::Secrets => self
                .secrets
                .ports
                .get(self.selected)
                .map(|row| SelectionAnchor::Port(row.port)),
            Screen::Settings => self
                .settings
                .get(self.selected)
                .map(|(key, _)| SelectionAnchor::Setting(key.clone())),
            _ => None,
        }
    }

    fn restore_anchor(&mut self, anchor: Option<SelectionAnchor>) {
        let Some(anchor) = anchor else {
            return;
        };
        let pos = match (self.screen, anchor) {
            (Screen::Ports, SelectionAnchor::Port(port)) => self
                .filtered_ports()
                .iter()
                .position(|row| row.port == port),
            (Screen::Nodes, SelectionAnchor::Node(id)) => {
                self.filtered_nodes().iter().position(|row| row.id == id)
            }
            (Screen::Secrets, SelectionAnchor::Port(port)) => {
                self.secrets.ports.iter().position(|row| row.port == port)
            }
            (Screen::Settings, SelectionAnchor::Setting(key)) => {
                self.settings.iter().position(|(k, _)| k == &key)
            }
            _ => None,
        };
        if let Some(index) = pos {
            self.selected = index;
        }
    }

    pub fn row_count(&self) -> usize {
        match self.screen {
            Screen::Ports => self.filtered_ports().len(),
            Screen::Nodes => self.filtered_nodes().len(),
            Screen::Secrets => self.secrets.ports.len(),
            Screen::Live => self.sorted_live().len(),
            Screen::Usage => 1 + self.filtered_usage_ports().len(),
            Screen::Check => self.check.len(),
            Screen::Lines => self.filtered_lines().len(),
            Screen::Logs => self.filtered_logs().len(),
            Screen::Settings => self.settings.len(),
            Screen::Firewall => {
                if self.allow_entries.is_empty() {
                    self.firewall.len()
                } else {
                    self.allow_entries.len() + self.firewall.len()
                }
            }
        }
    }

    pub fn filtered_ports(&self) -> Vec<PortRow> {
        let needle = self.filter.to_lowercase();
        let mut rows: Vec<PortRow> = self
            .ports
            .iter()
            .filter(|row| {
                needle.is_empty()
                    || row.node.to_lowercase().contains(&needle)
                    || row.port.to_string().contains(&needle)
                    || row.tier.to_lowercase().contains(&needle)
                    || row.exit_ip.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect();
        match self.port_sort {
            PortSort::Port => rows.sort_by_key(|row| row.port),
            PortSort::Latency => rows.sort_by(|a, b| {
                let la = a.latency_ms.unwrap_or(f64::INFINITY);
                let lb = b.latency_ms.unwrap_or(f64::INFINITY);
                la.total_cmp(&lb).then_with(|| a.port.cmp(&b.port))
            }),
            PortSort::Health => rows.sort_by(|a, b| {
                // Unbound & unhealthy first so failures jump to the top.
                let rank = |r: &PortRow| -> u8 {
                    if !r.bound {
                        0
                    } else if !r.healthy {
                        1
                    } else if r.chain_ok == Some(false) {
                        2
                    } else {
                        3
                    }
                };
                rank(a)
                    .cmp(&rank(b))
                    .then_with(|| b.failures.cmp(&a.failures))
                    .then_with(|| a.port.cmp(&b.port))
            }),
            PortSort::Sessions => {
                rows.sort_by(|a, b| b.tunnels.cmp(&a.tunnels).then_with(|| a.port.cmp(&b.port)))
            }
            PortSort::Tier => {
                rows.sort_by(|a, b| a.tier.cmp(&b.tier).then_with(|| a.port.cmp(&b.port)))
            }
        }
        rows
    }

    pub fn filtered_nodes(&self) -> Vec<NodeRow> {
        let needle = self.filter.to_lowercase();
        let mut rows: Vec<NodeRow> = self
            .nodes
            .iter()
            .filter(|row| {
                if let Some(tier) = self.tier_filter {
                    if row.tier != tier {
                        return false;
                    }
                }
                needle.is_empty()
                    || row.id.to_lowercase().contains(&needle)
                    || row.server.to_lowercase().contains(&needle)
                    || row.tier.to_lowercase().contains(&needle)
                    || row.scheme.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect();
        match self.node_sort {
            NodeSort::Score => {
                rows.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)))
            }
            NodeSort::Latency => rows.sort_by(|a, b| {
                let la = a.latency_ms.unwrap_or(f64::INFINITY);
                let lb = b.latency_ms.unwrap_or(f64::INFINITY);
                la.total_cmp(&lb).then_with(|| a.id.cmp(&b.id))
            }),
            NodeSort::State => rows.sort_by(|a, b| {
                let rank = |r: &NodeRow| -> u8 {
                    if r.assigned {
                        0
                    } else if r.enabled && !r.quarantined && r.in_engine {
                        1
                    } else if r.enabled && !r.quarantined {
                        2
                    } else if r.quarantined {
                        3
                    } else {
                        4
                    }
                };
                rank(a)
                    .cmp(&rank(b))
                    .then_with(|| b.score.total_cmp(&a.score))
            }),
            NodeSort::Tier => rows.sort_by(|a, b| {
                a.tier
                    .cmp(&b.tier)
                    .then_with(|| b.score.total_cmp(&a.score))
            }),
        }
        rows
    }

    pub fn hidden_probe_count(&self) -> usize {
        if self.show_probes {
            return 0;
        }
        self.live.connections.iter().filter(|c| c.is_probe).count()
    }

    pub fn sorted_live(&self) -> Vec<Connection> {
        let mut rows: Vec<Connection> = self
            .live
            .connections
            .iter()
            .filter(|row| self.show_probes || !row.is_probe)
            .cloned()
            .collect();
        match self.live_sort {
            LiveSort::Download => rows.sort_by_key(|row| std::cmp::Reverse(row.download)),
            LiveSort::Upload => rows.sort_by_key(|row| std::cmp::Reverse(row.upload)),
            LiveSort::Port => rows.sort_by_key(|row| row.port.unwrap_or(u16::MAX)),
        }
        rows
    }

    pub fn filtered_usage_ports(&self) -> Vec<UsagePortRow> {
        let needle = self.filter.to_lowercase();
        let mut rows: Vec<UsagePortRow> = self
            .usage
            .ports
            .iter()
            .filter(|row| {
                needle.is_empty()
                    || row.port.to_string().contains(&needle)
                    || row.node.to_lowercase().contains(&needle)
                    || row.tier.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect();
        match self.usage_sort {
            UsageSort::Total => {
                rows.sort_by_key(|r| (std::cmp::Reverse(r.down.saturating_add(r.up)), r.port))
            }
            UsageSort::Rate => rows.sort_by_key(|r| {
                (
                    std::cmp::Reverse(r.rate_down.saturating_add(r.rate_up)),
                    r.port,
                )
            }),
            UsageSort::Errors => rows.sort_by_key(|r| (std::cmp::Reverse(r.errors_502), r.port)),
            UsageSort::Port => rows.sort_by_key(|r| r.port),
        }
        rows
    }

    pub fn selected_usage_port(&self) -> Option<UsagePortRow> {
        if self.selected == 0 {
            return None;
        }
        self.filtered_usage_ports().get(self.selected - 1).cloned()
    }

    pub fn filtered_lines(&self) -> Vec<String> {
        let needle = self.filter.to_lowercase();
        self.lines
            .iter()
            .filter(|line| needle.is_empty() || line.to_lowercase().contains(&needle))
            .cloned()
            .collect()
    }

    pub fn filtered_logs(&self) -> Vec<String> {
        let needle = self.filter.to_lowercase();
        self.logs
            .iter()
            .filter(|line| {
                let level_ok = match self.log_level {
                    LogLevel::All => true,
                    LogLevel::Warn => line.contains("WARNING") || line.contains("ERROR"),
                    LogLevel::Error => line.contains("ERROR"),
                };
                level_ok && (needle.is_empty() || line.to_lowercase().contains(&needle))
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
        let mut chrome = 5usize;
        if self.banner.is_some() {
            chrome += 1;
        }
        if matches!(
            self.screen,
            Screen::Nodes | Screen::Secrets | Screen::Live | Screen::Lines | Screen::Logs
        ) {
            chrome += 1;
        }
        if self.screen == Screen::Usage {
            chrome += self.usage_chart_height() + 2;
        }
        let detail = if self.detail_visible() { 4 } else { 0 };
        self.height.saturating_sub(chrome + detail).max(1)
    }

    pub fn usage_chart_height(&self) -> usize {
        if self.height >= 28 {
            10
        } else if self.height >= 20 {
            8
        } else {
            6
        }
    }

    pub fn detail_visible(&self) -> bool {
        self.screen == Screen::Ports && self.width >= 86 && self.height >= 20
    }

    pub fn move_by(&mut self, delta: isize) {
        let total = self.row_count() as isize;
        if total == 0 {
            return;
        }
        let prev_scope = if self.screen == Screen::Usage {
            self.selected_usage_port().map(|r| r.port)
        } else {
            None
        };
        let next = (self.selected as isize + delta).clamp(0, total - 1) as usize;
        if self.screen == Screen::Logs && next < self.selected {
            self.following = false;
        }
        self.selected = next;
        self.clamp();
        self.dirty = true;
        if self.screen == Screen::Usage {
            let next_scope = self.selected_usage_port().map(|r| r.port);
            if next_scope != prev_scope {
                self.refresh();
            }
        }
    }

    pub fn screen_by(&mut self, delta: isize) {
        let index = self.screen.index() as isize;
        let next = (index + delta).rem_euclid(Screen::ALL.len() as isize) as usize;
        self.switch(Screen::ALL[next]);
    }

    pub fn switch(&mut self, screen: Screen) {
        self.screen = screen;
        self.selected = if screen == Screen::Logs && self.following {
            self.logs.len().saturating_sub(1)
        } else {
            0
        };
        self.offset = 0;
        self.filter.clear();
        self.dirty = true;
        self.refresh();
    }

    fn cycle_sort(&mut self) {
        let anchor = self.capture_anchor();
        match self.screen {
            Screen::Ports => {
                self.port_sort = self.port_sort.next();
                self.note(format!("sorted ports by {}", self.port_sort.label()));
            }
            Screen::Nodes => {
                self.node_sort = self.node_sort.next();
                self.note(format!("sorted nodes by {}", self.node_sort.label()));
            }
            Screen::Live => {
                self.live_sort = self.live_sort.next();
                self.note(format!("sorted tunnels by {}", self.live_sort.label()));
            }
            Screen::Usage => {
                self.usage_sort = self.usage_sort.next();
                self.note(format!("sorted usage by {}", self.usage_sort.label()));
            }
            _ => return,
        }
        self.restore_anchor(anchor);
        self.clamp();
    }

    fn cycle_tier(&mut self) {
        let anchor = self.capture_anchor();
        self.tier_filter = match self.tier_filter {
            None => Some(TIER_CYCLE[0]),
            Some(current) => TIER_CYCLE
                .iter()
                .position(|item| *item == current)
                .and_then(|idx| TIER_CYCLE.get(idx + 1).copied()),
        };
        self.restore_anchor(anchor);
        self.clamp();
        self.dirty = true;
    }

    fn next_free_port(&self) -> Option<u16> {
        let used: Vec<u16> = self.ports.iter().map(|row| row.port).collect();
        (4001..=4100).find(|port| !used.contains(port))
    }

    // -- commands ----------------------------------------------------------

    pub fn run(&mut self, command: Command) {
        self.dirty = true;
        match command {
            Command::Rotate(port) => {
                self.dispatch(
                    format!("rotate {port}"),
                    "cred.rotate",
                    json!({"port": port}),
                    Duration::from_secs(30),
                );
            }
            Command::RotateAll => {
                self.overlay = Overlay::Confirm {
                    title: "rotate every port".into(),
                    lines: vec![
                        format!("{} ports will receive fresh secrets", self.ports.len()),
                        "clients keep working during the grace window".into(),
                    ],
                    required_word: Some("all".into()),
                    input: InputField::default(),
                    action: ConfirmAction::RotateAll,
                };
            }
            Command::ProbeNode(index) => {
                if let Some(node) = self.filtered_nodes().get(index) {
                    let id = node.id.clone();
                    self.dispatch(
                        format!("probe {id}"),
                        "node.probe",
                        json!({"node_ids": [id]}),
                        Duration::from_secs(120),
                    );
                }
            }
            Command::ProbeAllNodes => {
                self.dispatch(
                    "probe all nodes",
                    "node.probe",
                    json!({}),
                    Duration::from_secs(600),
                );
            }
            Command::ProbePorts => {
                self.dispatch("liveness", "probe", json!({}), Duration::from_secs(600));
            }
            Command::ChainPorts => {
                self.dispatch("full path", "chain", json!({}), Duration::from_secs(600));
            }
            Command::AddPort => self.open_add_port_picker(),
            Command::BindSelectedNode => {
                let Some(node) = self.selected_node() else {
                    self.warn("no node selected");
                    return;
                };
                if !node.enabled {
                    self.warn(format!("{} is disabled — enable it first", node.id));
                    return;
                }
                let Some(free) = self.next_free_port() else {
                    self.warn("all public ports 4001-4100 are assigned");
                    return;
                };
                self.dispatch(
                    format!("bind {free} -> {}", node.id),
                    "slot.add",
                    json!({"port": free, "node_id": node.id}),
                    Duration::from_secs(120),
                );
            }
            Command::AddUri => {
                self.overlay = Overlay::Prompt {
                    title: "add share link".into(),
                    lines: vec!["paste a vless://, vmess://, ss:// or hy2:// URI".into()],
                    prompt: "uri".into(),
                    input: InputField::default(),
                    action: PromptAction::AddUri,
                };
            }
            Command::MovePort(port) => self.open_move_port_picker(port),
            Command::RemovePort(port) => {
                self.overlay = Overlay::Confirm {
                    title: format!("remove port {port}"),
                    lines: vec!["this unbinds the listener and forgets its secret".into()],
                    required_word: Some(port.to_string()),
                    input: InputField::default(),
                    action: ConfirmAction::RemovePort(port),
                };
            }
            Command::PinPort(port) => {
                let pinned = self
                    .ports
                    .iter()
                    .find(|row| row.port == port)
                    .map(|row| row.pinned)
                    .unwrap_or(false);
                self.dispatch(
                    format!("{} {port}", if pinned { "unpin" } else { "pin" }),
                    "slot.pin",
                    json!({"port": port, "pinned": !pinned}),
                    Duration::from_secs(15),
                );
            }
            Command::ToggleNode(index) => {
                if let Some(node) = self.filtered_nodes().get(index) {
                    let id = node.id.clone();
                    let enabled = !node.enabled;
                    self.dispatch(
                        format!("{} {id}", if enabled { "enable" } else { "disable" }),
                        "node.enable",
                        json!({"node_id": id, "enabled": enabled}),
                        Duration::from_secs(120),
                    );
                }
            }
            Command::RemoveNode(index) => {
                if let Some(node) = self.filtered_nodes().get(index) {
                    if node.assigned {
                        self.warn(format!(
                            "{} is assigned to a port; move or remove the port first",
                            node.id
                        ));
                        return;
                    }
                    self.overlay = Overlay::Confirm {
                        title: format!("remove {}", node.id),
                        lines: vec![format!(
                            "delete {} ({} · {}) from nodes.json?",
                            node.id, node.tier, node.scheme
                        )],
                        required_word: None,
                        input: InputField::default(),
                        action: ConfirmAction::RemoveNode(node.id.clone()),
                    };
                }
            }
            Command::Import => {
                self.overlay = Overlay::Prompt {
                    title: "import inventory".into(),
                    lines: vec!["path to a JSON file or share-link list".into()],
                    prompt: "file".into(),
                    input: InputField::new("seeds/inventory.json"),
                    action: PromptAction::Import,
                };
            }
            Command::SaveLines => {
                if self.lines.is_empty() {
                    self.warn("open the lines screen first (press 4)");
                    return;
                }
                self.overlay = Overlay::Prompt {
                    title: "save lines".into(),
                    lines: vec![format!("{} rows will be written 0600", self.lines.len())],
                    prompt: "path".into(),
                    input: InputField::new("/root/proxies.txt"),
                    action: PromptAction::SaveLines,
                };
            }
            Command::Reveal => self.trigger_reveal(),
            Command::EditSetting(index) => {
                if let Some((key, value)) = self.settings.get(index).cloned() {
                    if key == "allow_from" {
                        self.open_egress_modal(false);
                        return;
                    }
                    if let Value::Bool(current) = value {
                        let mut map = serde_json::Map::new();
                        map.insert(key.clone(), Value::Bool(!current));
                        self.dispatch(
                            format!("{key} = {}", !current),
                            "settings.set",
                            Value::Object(map),
                            Duration::from_secs(15),
                        );
                        return;
                    }
                    let current = format_setting_value(&value);
                    let mut lines = Vec::new();
                    let doc = format::setting_doc(&key);
                    if !doc.is_empty() {
                        lines.push(doc.to_string());
                    }
                    lines.push(format!("current: {current}"));
                    self.overlay = Overlay::Prompt {
                        title: format!("edit {key}"),
                        lines,
                        prompt: "value".into(),
                        input: InputField::new(current),
                        action: PromptAction::EditSetting(key),
                    };
                }
            }
            Command::ManageEgress => self.open_egress_modal(false),
            Command::Refresh => self.refresh(),
            Command::RestartEngine => {
                self.overlay = Overlay::Confirm {
                    title: "restart sing-box engine".into(),
                    lines: vec!["drains active tunnels briefly and rebinds all listeners".into()],
                    required_word: None,
                    input: InputField::default(),
                    action: ConfirmAction::RestartEngine,
                };
            }
        }
    }

    fn open_add_port_picker(&mut self) {
        let Some(free) = self.next_free_port() else {
            self.warn("all public ports 4001-4100 are assigned");
            return;
        };
        let mut candidates: Vec<&NodeRow> = self
            .nodes
            .iter()
            .filter(|row| row.enabled && !row.assigned && !row.quarantined)
            .collect();
        candidates.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
        let options: Vec<PickerOption> = candidates
            .into_iter()
            .map(|node| PickerOption {
                value: node.id.clone(),
                label: node.id.clone(),
                detail: format!(
                    "{} · {} · {:.1}",
                    node.tier,
                    format::latency(node.latency_ms),
                    node.score
                ),
                force: false,
            })
            .collect();
        self.overlay = Overlay::Picker {
            state: PickerState::new(
                format!("add port {free}"),
                "choose an available node (type to filter, enter to bind)",
                options,
            ),
            action: PickerAction::AddPort(free),
        };
    }

    fn open_move_port_picker(&mut self, port: u16) {
        let Some(current) = self.ports.iter().find(|row| row.port == port).cloned() else {
            self.warn(format!("port {port} not found"));
            return;
        };
        let mut options = Vec::new();
        let mut seen = std::collections::HashSet::new();
        seen.insert(current.node.clone());

        // 1. Recommended same-tier backups first
        for backup_id in &current.backups {
            if seen.insert(backup_id.clone()) {
                let detail = self
                    .nodes
                    .iter()
                    .find(|n| &n.id == backup_id)
                    .map(|n| format!("backup · {} · {}", n.tier, format::latency(n.latency_ms)))
                    .unwrap_or_else(|| format!("backup · {}", current.tier));
                options.push(PickerOption {
                    value: backup_id.clone(),
                    label: backup_id.clone(),
                    detail,
                    force: false,
                });
            }
        }

        // 2. Any other enabled unassigned node (cross-tier marked force)
        let mut others: Vec<&NodeRow> = self
            .nodes
            .iter()
            .filter(|n| n.enabled && !n.quarantined && !n.assigned && !seen.contains(&n.id))
            .collect();
        others.sort_by(|a, b| {
            let a_same = a.tier == current.tier;
            let b_same = b.tier == current.tier;
            b_same
                .cmp(&a_same)
                .then_with(|| b.score.total_cmp(&a.score))
        });
        for node in others {
            let cross = node.tier != current.tier;
            options.push(PickerOption {
                value: node.id.clone(),
                label: node.id.clone(),
                detail: format!(
                    "{} · {}{}",
                    node.tier,
                    format::latency(node.latency_ms),
                    if cross { " · cross-tier" } else { "" }
                ),
                force: cross,
            });
        }

        if options.is_empty() {
            self.warn("no enabled replacement node available");
            return;
        }
        self.overlay = Overlay::Picker {
            state: PickerState::new(
                format!("move port {port}"),
                format!(
                    "currently {} ({}) — choose replacement",
                    current.node, current.tier
                ),
                options,
            ),
            action: PickerAction::MovePort(port),
        };
    }

    pub fn open_egress_modal(&mut self, focus_add: bool) {
        let mut entries = self.allow_entries.clone();
        if entries.is_empty() {
            if let Some((_, Value::Array(items))) =
                self.settings.iter().find(|(k, _)| k == "allow_from")
            {
                for item in items {
                    if let Some(ip) = item.as_str() {
                        if !ip.trim().is_empty() {
                            entries.push(AllowEntry {
                                ip: ip.trim().to_string(),
                                enabled: true,
                                label: String::new(),
                            });
                        }
                    }
                }
            }
        }
        self.overlay = Overlay::Egress(EgressModal::new(entries, focus_add));
        self.dirty = true;
    }

    fn submit_egress(&mut self, entries: Vec<AllowEntry>, label: String) {
        self.allow_enforced = !entries.is_empty();
        self.allow_entries = entries.clone();
        let active: Vec<Value> = entries
            .iter()
            .filter(|e| e.enabled)
            .map(|e| Value::String(e.ip.clone()))
            .collect();
        if let Some((_, val)) = self.settings.iter_mut().find(|(k, _)| k == "allow_from") {
            *val = Value::Array(active);
        }
        let payload = serde_json::to_value(&entries).unwrap_or_else(|_| json!([]));
        if self.offline {
            self.note(label);
        } else {
            self.dispatch(
                label,
                "allowlist.set",
                json!({"entries": payload}),
                Duration::from_secs(20),
            );
        }
    }

    fn handle_egress_key(&mut self, mut modal: EgressModal, key: KeyEvent) {
        match modal.focus {
            EgressFocus::List => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.overlay = Overlay::None;
                    return;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if !modal.entries.is_empty() {
                        modal.selected = (modal.selected + 1).min(modal.entries.len() - 1);
                    }
                    modal.error = None;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    modal.selected = modal.selected.saturating_sub(1);
                    modal.error = None;
                }
                KeyCode::Char(' ') | KeyCode::Enter => {
                    if let Some(entry) = modal.entries.get_mut(modal.selected) {
                        entry.enabled = !entry.enabled;
                        let verb = if entry.enabled {
                            format!("enabled {}", entry.ip)
                        } else {
                            format!("paused {}", entry.ip)
                        };
                        let updated = modal.entries.clone();
                        modal.error = None;
                        self.overlay = Overlay::Egress(modal);
                        self.submit_egress(updated, verb);
                        return;
                    }
                    modal.focus = EgressFocus::IpInput;
                }
                KeyCode::Char('a') | KeyCode::Tab => {
                    modal.focus = EgressFocus::IpInput;
                    modal.error = None;
                }
                KeyCode::Char('d') | KeyCode::Char('x') | KeyCode::Delete
                    if modal.selected < modal.entries.len() =>
                {
                    let removed = modal.entries.remove(modal.selected);
                    if modal.entries.is_empty() {
                        modal.selected = 0;
                    } else {
                        modal.selected = modal.selected.min(modal.entries.len() - 1);
                    }
                    let updated = modal.entries.clone();
                    modal.error = None;
                    self.overlay = Overlay::Egress(modal);
                    self.submit_egress(updated, format!("removed {}", removed.ip));
                    return;
                }
                _ => {}
            },
            EgressFocus::IpInput | EgressFocus::LabelInput => match key.code {
                KeyCode::Esc => {
                    modal.error = None;
                    if modal.entries.is_empty()
                        && modal.ip_input.text().is_empty()
                        && modal.label_input.text().is_empty()
                    {
                        self.overlay = Overlay::None;
                        return;
                    }
                    modal.focus = EgressFocus::List;
                }
                KeyCode::Tab | KeyCode::BackTab => {
                    modal.focus = match modal.focus {
                        EgressFocus::IpInput => EgressFocus::LabelInput,
                        EgressFocus::LabelInput => EgressFocus::IpInput,
                        EgressFocus::List => EgressFocus::IpInput,
                    };
                    modal.error = None;
                }
                KeyCode::Down if modal.focus == EgressFocus::IpInput => {
                    modal.focus = EgressFocus::LabelInput;
                }
                KeyCode::Up if modal.focus == EgressFocus::LabelInput => {
                    modal.focus = EgressFocus::IpInput;
                }
                KeyCode::Up if modal.focus == EgressFocus::IpInput && !modal.entries.is_empty() => {
                    modal.focus = EgressFocus::List;
                }
                KeyCode::Enter => match ufw::parse_and_normalize_ip(modal.ip_input.text()) {
                    Ok(ip) => {
                        if modal.entries.iter().any(|e| e.ip == ip) {
                            modal.error = Some(format!("{ip} is already in the list"));
                        } else {
                            let label: String = modal
                                .label_input
                                .text()
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ")
                                .chars()
                                .take(32)
                                .collect();
                            modal.entries.push(AllowEntry {
                                ip: ip.clone(),
                                enabled: true,
                                label,
                            });
                            modal.selected = modal.entries.len() - 1;
                            modal.ip_input = InputField::default();
                            modal.label_input = InputField::default();
                            modal.error = None;
                            modal.focus = EgressFocus::List;
                            let updated = modal.entries.clone();
                            self.overlay = Overlay::Egress(modal);
                            self.submit_egress(updated, format!("allowed {ip}"));
                            return;
                        }
                    }
                    Err(err) => {
                        modal.error = Some(err);
                    }
                },
                _ => {
                    modal.error = None;
                    if modal.focus == EgressFocus::IpInput {
                        modal.ip_input.handle_key(key);
                    } else {
                        modal.label_input.handle_key(key);
                    }
                }
            },
        }
        self.overlay = Overlay::Egress(modal);
    }

    fn trigger_reveal(&mut self) {
        match self.screen {
            Screen::Lines => {
                if let Some(line) = self.filtered_lines().get(self.selected).cloned() {
                    self.copy_to_clipboard(line.clone());
                    self.note("copied proxy line");
                    self.reveal("proxy line (copied)", vec![line]);
                } else {
                    self.warn("no row selected");
                }
            }
            Screen::Ports => {
                let Some(row) = self.selected_port() else {
                    self.warn("no port selected");
                    return;
                };
                if let Some(cached) = self
                    .lines
                    .iter()
                    .find(|line| line.contains(&format!(":{}:", row.port)))
                    .cloned()
                {
                    self.copy_to_clipboard(cached.clone());
                    self.note(format!("copied port {}", row.port));
                    self.reveal(&format!("port {} (copied)", row.port), vec![cached]);
                } else if !self.offline {
                    self.dispatch(
                        format!("port {}", row.port),
                        "export",
                        json!({"port": row.port}),
                        Duration::from_secs(15),
                    );
                } else {
                    self.reveal(&format!("port {}", row.port), vec!["no line loaded".into()]);
                }
            }
            Screen::Secrets => {
                let Some(row) = self.secrets.ports.get(self.selected) else {
                    self.warn("no port selected");
                    return;
                };
                let port = row.port;
                if let Some(cached) = self
                    .lines
                    .iter()
                    .find(|line| line.contains(&format!(":{port}:")))
                    .cloned()
                {
                    self.copy_to_clipboard(cached.clone());
                    self.note(format!("copied port {port}"));
                    self.reveal(&format!("port {port} (copied)"), vec![cached]);
                } else if !self.offline {
                    self.dispatch(
                        format!("port {port}"),
                        "export",
                        json!({"port": port}),
                        Duration::from_secs(15),
                    );
                } else {
                    self.reveal(&format!("port {port}"), vec!["no line loaded".into()]);
                }
            }
            Screen::Firewall => {
                if !self.allow_entries.is_empty() && self.selected < self.allow_entries.len() {
                    self.open_egress_modal(false);
                    return;
                }
                let rule_idx = self.selected.saturating_sub(self.allow_entries.len());
                if let Some(rule) = self.firewall.get(rule_idx).cloned() {
                    self.copy_to_clipboard(rule.clone());
                    self.note("copied firewall rule");
                    self.reveal("firewall rule (copied)", vec![rule]);
                } else {
                    self.warn("no firewall rule selected");
                }
            }
            Screen::Nodes => {
                if let Some(node) = self.selected_node() {
                    self.reveal(
                        &node.id,
                        vec![
                            format!("id      {}", node.id),
                            format!("server  {}:{}", node.server, node.port),
                            format!("tier    {} ({})", node.tier, node.scheme),
                            format!("latency {}", format::latency(node.latency_ms)),
                            format!("score   {:.1}", node.score),
                            format!("state   {}", format::node_state(&node)),
                        ],
                    );
                } else {
                    self.warn("no node selected");
                }
            }
            Screen::Check => {
                if let Some((port, row, chain)) = self.check.get(self.selected).cloned() {
                    let lat = if chain { row.ms } else { row.latency_ms };
                    let mut lines = vec![
                        format!(
                            "kind     {}",
                            if chain {
                                "full public path"
                            } else {
                                "engine liveness"
                            }
                        ),
                        format!("result   {}", if row.ok { "PASS" } else { "FAIL" }),
                        format!("latency  {}", format::latency(lat)),
                    ];
                    if let Some(code) = row.status {
                        lines.push(format!("http     {code}"));
                    }
                    if !row.exit_ip.is_empty() {
                        lines.push(format!("exit ip  {}", row.exit_ip));
                    }
                    if !row.error.is_empty() {
                        lines.push(format!("error    {}", row.error));
                    }
                    self.reveal(&format!("check port {port}"), lines);
                }
            }
            _ => {}
        }
    }

    fn reveal_usage_detail(&mut self) {
        let win = self.usage_window.as_str();
        if let Some(row) = self.selected_usage_port() {
            let lines = vec![
                format!(
                    "node     {} ({})",
                    if row.node.is_empty() { "-" } else { &row.node },
                    if row.tier.is_empty() { "-" } else { &row.tier }
                ),
                format!(
                    "{win:<8} ↓ {}   ↑ {}",
                    format::human_bytes(row.down),
                    format::human_bytes(row.up)
                ),
                format!(
                    "all-time ↓ {}   ↑ {}",
                    format::human_bytes(row.total_down),
                    format::human_bytes(row.total_up)
                ),
                format!(
                    "rate     ↓ {}/s   ↑ {}/s",
                    format::human_bytes(row.rate_down),
                    format::human_bytes(row.rate_up)
                ),
                format!(
                    "tunnels  {} active · {} 502 errors ({win})",
                    row.tunnels, row.errors_502
                ),
            ];
            self.reveal(&format!("usage port {}", row.port), lines);
        } else {
            let t = &self.usage.totals;
            let lines = vec![
                format!("scope    ALL ({} ports)", self.filtered_usage_ports().len()),
                format!(
                    "{win:<8} ↓ {}   ↑ {}",
                    format::human_bytes(t.down),
                    format::human_bytes(t.up)
                ),
                format!(
                    "rate     ↓ {}/s   ↑ {}/s",
                    format::human_bytes(t.rate_down),
                    format::human_bytes(t.rate_up)
                ),
                format!(
                    "peak     ↓ {}/s   ↑ {}/s",
                    format::human_bytes(t.peak_down_bps),
                    format::human_bytes(t.peak_up_bps)
                ),
                format!(
                    "tunnels  {} active · {} 502 errors ({win})",
                    t.tunnels, t.errors_502
                ),
            ];
            self.reveal(&format!("usage summary ({win})"), lines);
        }
    }

    // -- keyboard handling -------------------------------------------------

    pub fn on_key(&mut self, key: KeyEvent) {
        self.dirty = true;
        if let Some(handled) = self.overlay_key(key) {
            if handled {
                return;
            }
        }
        let code = key.code;
        let modifiers = key.modifiers;
        if modifiers.contains(KeyModifiers::CONTROL) {
            match code {
                KeyCode::Char('c') => {
                    self.quit = true;
                    return;
                }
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
                if !self.filter.is_empty() {
                    self.filter.clear();
                    self.clamp();
                    if self.screen == Screen::Usage {
                        self.refresh();
                    }
                } else if self.screen == Screen::Nodes && self.tier_filter.is_some() {
                    self.tier_filter = None;
                    self.clamp();
                } else if self.screen == Screen::Logs && self.log_level != LogLevel::All {
                    self.log_level = LogLevel::All;
                    self.clamp();
                } else {
                    self.quit = true;
                }
            }
            KeyCode::Char('?') => self.overlay = Overlay::Help,
            KeyCode::Tab | KeyCode::Right => self.screen_by(1),
            KeyCode::BackTab | KeyCode::Left => self.screen_by(-1),
            KeyCode::Char('j') | KeyCode::Down => self.move_by(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_by(-1),
            KeyCode::PageDown => self.move_by(self.rows_height() as isize),
            KeyCode::PageUp => self.move_by(-(self.rows_height() as isize)),
            KeyCode::Char('g') | KeyCode::Home => {
                if self.screen == Screen::Usage && key.code == KeyCode::Char('g') {
                    self.usage_style = self.usage_style.toggle();
                    self.note(format!("graph style: {}", self.usage_style.label()));
                } else {
                    if self.screen == Screen::Logs {
                        self.following = false;
                    }
                    let prev_scope = if self.screen == Screen::Usage {
                        self.selected_usage_port().map(|r| r.port)
                    } else {
                        None
                    };
                    self.selected = 0;
                    self.clamp();
                    if self.screen == Screen::Usage
                        && self.selected_usage_port().map(|r| r.port) != prev_scope
                    {
                        self.refresh();
                    }
                }
            }
            KeyCode::Char('G') | KeyCode::End => {
                let prev_scope = if self.screen == Screen::Usage {
                    self.selected_usage_port().map(|r| r.port)
                } else {
                    None
                };
                self.selected = self.row_count().saturating_sub(1);
                self.clamp();
                if self.screen == Screen::Usage
                    && self.selected_usage_port().map(|r| r.port) != prev_scope
                {
                    self.refresh();
                }
            }
            KeyCode::Char('s')
                if matches!(
                    self.screen,
                    Screen::Ports | Screen::Nodes | Screen::Live | Screen::Usage
                ) =>
            {
                self.cycle_sort();
            }
            KeyCode::Char('t') if self.screen == Screen::Nodes => self.cycle_tier(),
            KeyCode::Char('v') if self.screen == Screen::Lines => {
                self.secrets_visible = !self.secrets_visible;
                self.note(if self.secrets_visible {
                    "secrets visible on screen"
                } else {
                    "secrets masked"
                });
            }
            KeyCode::Char('e') if self.screen == Screen::Logs => {
                self.log_level = self.log_level.next();
                self.clamp();
            }
            KeyCode::Char('R') => {
                if self.screen == Screen::Secrets {
                    self.run(Command::RotateAll);
                } else if self.screen == Screen::Nodes {
                    self.run(Command::ProbeAllNodes);
                } else {
                    self.refresh();
                }
            }
            KeyCode::Char('/') if self.screen.filterable() => {
                self.overlay = Overlay::Composer {
                    input: InputField::new(self.filter.clone()),
                }
            }
            KeyCode::Char(digit) if digit.is_ascii_digit() => {
                if let Some(index) = digit.to_digit(10) {
                    let target = if index == 0 {
                        Some(9usize)
                    } else {
                        Some((index - 1) as usize)
                    };
                    if let Some(slot) = target {
                        if let Some(screen) = Screen::ALL.get(slot).copied() {
                            self.switch(screen);
                        }
                    }
                }
            }
            KeyCode::Enter => match self.screen {
                Screen::Ports => {
                    if let Some(row) = self.selected_port() {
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
                            format!(
                                "backups  {}",
                                if row.backups.is_empty() {
                                    "none".to_string()
                                } else {
                                    row.backups.join("  ")
                                }
                            ),
                            format!(
                                "engine port {} · {} tunnels{}",
                                row.socks_port,
                                row.tunnels,
                                if row.pinned { " · pinned" } else { "" }
                            ),
                        ];
                        self.reveal(&format!("port {}", row.port), lines);
                    }
                }
                Screen::Nodes => self.run(Command::ProbeNode(self.selected)),
                Screen::Settings => self.run(Command::EditSetting(self.selected)),
                Screen::Usage => self.reveal_usage_detail(),
                Screen::Lines | Screen::Secrets | Screen::Firewall | Screen::Check => {
                    self.run(Command::Reveal)
                }
                _ => {}
            },
            KeyCode::Char(' ') if self.screen == Screen::Settings => {
                if let Some((_, Value::Bool(_))) = self.settings.get(self.selected) {
                    self.run(Command::EditSetting(self.selected));
                }
            }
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
            KeyCode::Char('r') if self.screen == Screen::Ports => {
                if let Some(row) = self.selected_port() {
                    self.run(Command::Rotate(row.port));
                }
            }
            KeyCode::Char('l') if self.screen == Screen::Ports || self.screen == Screen::Check => {
                self.run(Command::ProbePorts)
            }
            KeyCode::Char('c') if self.screen == Screen::Ports || self.screen == Screen::Check => {
                self.run(Command::ChainPorts)
            }
            KeyCode::Char('c') if self.screen == Screen::Firewall => {
                let rule_idx = self.selected.saturating_sub(self.allow_entries.len());
                if let Some(rule) = self.firewall.get(rule_idx).cloned() {
                    self.copy_to_clipboard(rule.clone());
                    self.note("copied firewall rule");
                    self.reveal("firewall rule (copied)", vec![rule]);
                } else if let Some(rule) = self.firewall.first().cloned() {
                    self.copy_to_clipboard(rule.clone());
                    self.note("copied firewall rule");
                    self.reveal("firewall rule (copied)", vec![rule]);
                } else {
                    self.warn("no firewall rule available");
                }
            }
            KeyCode::Char('a') if self.screen == Screen::Firewall => self.open_egress_modal(true),
            KeyCode::Char('e') if self.screen == Screen::Firewall => self.open_egress_modal(false),
            KeyCode::Char(' ') if self.screen == Screen::Firewall => {
                if self.selected < self.allow_entries.len() {
                    let mut entries = self.allow_entries.clone();
                    entries[self.selected].enabled = !entries[self.selected].enabled;
                    let verb = if entries[self.selected].enabled {
                        format!("enabled {}", entries[self.selected].ip)
                    } else {
                        format!("paused {}", entries[self.selected].ip)
                    };
                    self.submit_egress(entries, verb);
                }
            }
            KeyCode::Char('d') | KeyCode::Delete if self.screen == Screen::Firewall => {
                if self.selected < self.allow_entries.len() {
                    let mut entries = self.allow_entries.clone();
                    let removed = entries.remove(self.selected);
                    self.submit_egress(entries, format!("removed {}", removed.ip));
                    self.clamp();
                }
            }
            KeyCode::Char('y') => self.run(Command::Reveal),
            KeyCode::Char('w') if self.screen == Screen::Lines => self.run(Command::SaveLines),
            KeyCode::Char('p') if self.screen == Screen::Nodes => {
                self.run(Command::ProbeNode(self.selected))
            }
            KeyCode::Char('P') if self.screen == Screen::Nodes => self.run(Command::ProbeAllNodes),
            KeyCode::Char('b') if self.screen == Screen::Nodes => {
                self.run(Command::BindSelectedNode)
            }
            KeyCode::Char('e') if self.screen == Screen::Nodes => {
                self.run(Command::ToggleNode(self.selected))
            }
            KeyCode::Char('x') if self.screen == Screen::Nodes => {
                self.run(Command::RemoveNode(self.selected))
            }
            KeyCode::Char('i') if self.screen == Screen::Nodes => self.run(Command::Import),
            KeyCode::Char('u') if self.screen == Screen::Nodes => self.run(Command::AddUri),
            KeyCode::Char('r') if self.screen == Screen::Secrets => {
                if let Some(row) = self.secrets.ports.get(self.selected) {
                    self.run(Command::Rotate(row.port));
                }
            }
            KeyCode::Char(' ') if self.screen == Screen::Live => {
                self.paused = !self.paused;
            }
            KeyCode::Char('p') if self.screen == Screen::Live => {
                self.show_probes = !self.show_probes;
                self.clamp();
                self.note(if self.show_probes {
                    "showing internal health probes"
                } else {
                    "hiding internal health probes"
                });
            }
            KeyCode::Char('w') if self.screen == Screen::Usage => {
                self.usage_window = self.usage_window.next();
                self.note(format!("usage window: {}", self.usage_window.as_str()));
                self.refresh();
            }
            KeyCode::Char('m') if self.screen == Screen::Usage => {
                self.usage_metric = self.usage_metric.next();
                self.note(format!("usage metric: {}", self.usage_metric.label()));
            }
            KeyCode::Char('f') if self.screen == Screen::Logs => {
                self.following = !self.following;
                if self.following {
                    self.selected = self.row_count().saturating_sub(1);
                    self.clamp();
                    self.refresh();
                }
            }
            _ => {}
        }
    }

    fn open_palette(&mut self) {
        self.overlay = Overlay::Palette {
            query: InputField::default(),
            index: 0,
        };
    }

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
            Overlay::Composer { mut input } => {
                match key.code {
                    KeyCode::Esc => self.overlay = Overlay::None,
                    KeyCode::Enter => {
                        self.filter = input.value;
                        self.selected = 0;
                        self.offset = 0;
                        self.overlay = Overlay::None;
                        self.clamp();
                        if self.screen == Screen::Usage {
                            self.refresh();
                        }
                    }
                    _ => {
                        if input.handle_key(key) {
                            self.filter = input.value.clone();
                            self.selected = 0;
                            self.offset = 0;
                        }
                        self.overlay = Overlay::Composer { input };
                    }
                }
                Some(true)
            }
            Overlay::Palette {
                mut query,
                mut index,
            } => {
                let items = self.palette_items(query.text());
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
                    _ => {
                        if query.handle_key(key) {
                            index = 0;
                        }
                        self.overlay = Overlay::Palette { query, index };
                    }
                }
                Some(true)
            }
            Overlay::Picker { mut state, action } => {
                match key.code {
                    KeyCode::Esc => self.overlay = Overlay::None,
                    KeyCode::Down => {
                        let len = state.filtered().len();
                        if len > 0 {
                            state.index = (state.index + 1).min(len - 1);
                        }
                        self.overlay = Overlay::Picker { state, action };
                    }
                    KeyCode::Up => {
                        state.index = state.index.saturating_sub(1);
                        self.overlay = Overlay::Picker { state, action };
                    }
                    KeyCode::Enter => {
                        let chosen = state.selected();
                        let typed = state.query.text().trim().to_string();
                        self.overlay = Overlay::None;
                        self.apply_picker(action, chosen, typed);
                    }
                    _ => {
                        if state.query.handle_key(key) {
                            state.index = 0;
                            state.clamp();
                        }
                        self.overlay = Overlay::Picker { state, action };
                    }
                }
                Some(true)
            }
            Overlay::Confirm {
                title,
                lines,
                required_word,
                mut input,
                action,
            } => {
                match key.code {
                    KeyCode::Esc => {
                        self.overlay = Overlay::None;
                        self.warn("cancelled");
                    }
                    KeyCode::Char('n') | KeyCode::Char('N') if required_word.is_none() => {
                        self.overlay = Overlay::None;
                        self.warn("cancelled");
                    }
                    KeyCode::Char('y') | KeyCode::Char('Y') if required_word.is_none() => {
                        self.overlay = Overlay::None;
                        self.execute_confirm(action);
                    }
                    KeyCode::Enter => {
                        let ok = match &required_word {
                            None => true,
                            Some(word) => input.text().trim().eq_ignore_ascii_case(word),
                        };
                        self.overlay = Overlay::None;
                        if ok {
                            self.execute_confirm(action);
                        } else {
                            self.warn("cancelled");
                        }
                    }
                    _ => {
                        if required_word.is_some() {
                            input.handle_key(key);
                        }
                        self.overlay = Overlay::Confirm {
                            title,
                            lines,
                            required_word,
                            input,
                            action,
                        };
                    }
                }
                Some(true)
            }
            Overlay::Egress(modal) => {
                self.handle_egress_key(modal, key);
                Some(true)
            }
            Overlay::Prompt {
                title,
                lines,
                prompt,
                mut input,
                action,
            } => {
                match key.code {
                    KeyCode::Esc => self.overlay = Overlay::None,
                    KeyCode::Enter => {
                        let value = input.value;
                        self.overlay = Overlay::None;
                        self.execute_prompt(action, value);
                    }
                    _ => {
                        input.handle_key(key);
                        self.overlay = Overlay::Prompt {
                            title,
                            lines,
                            prompt,
                            input,
                            action,
                        };
                    }
                }
                Some(true)
            }
        }
    }

    fn apply_picker(&mut self, action: PickerAction, chosen: Option<PickerOption>, typed: String) {
        match action {
            PickerAction::AddPort(port) => {
                let target = chosen
                    .map(|opt| opt.value)
                    .or_else(|| (!typed.is_empty()).then_some(typed))
                    .or_else(|| self.best_node());
                match target {
                    Some(node) => self.dispatch(
                        format!("add {port}"),
                        "slot.add",
                        json!({"port": port, "node_id": node}),
                        Duration::from_secs(120),
                    ),
                    None => self.warn("no enabled node available"),
                }
            }
            PickerAction::MovePort(port) => {
                let (target, force) = match chosen {
                    Some(opt) => (Some(opt.value), opt.force),
                    None => ((!typed.is_empty()).then_some(typed), false),
                };
                match target {
                    Some(node) => self.dispatch(
                        format!("move {port}"),
                        "slot.swap",
                        json!({"port": port, "node_id": node, "force": force}),
                        Duration::from_secs(60),
                    ),
                    None => self.warn("no such node"),
                }
            }
        }
    }

    fn execute_confirm(&mut self, action: ConfirmAction) {
        match action {
            ConfirmAction::RemovePort(port) => self.dispatch(
                format!("remove {port}"),
                "slot.rm",
                json!({"port": port}),
                Duration::from_secs(30),
            ),
            ConfirmAction::RemoveNode(id) => self.dispatch(
                format!("remove {id}"),
                "node.rm",
                json!({"node_id": id}),
                Duration::from_secs(60),
            ),
            ConfirmAction::RotateAll => self.dispatch(
                "rotate all",
                "cred.rotate",
                json!({"all_ports": true}),
                Duration::from_secs(60),
            ),
            ConfirmAction::RestartEngine => self.dispatch(
                "restart engine",
                "engine.restart",
                json!({}),
                Duration::from_secs(120),
            ),
        }
    }

    fn execute_prompt(&mut self, action: PromptAction, raw: String) {
        let trimmed = raw.trim();
        match action {
            PromptAction::Import => self.import_from(trimmed),
            PromptAction::SaveLines => self.save_lines(trimmed),
            PromptAction::EditSetting(key) => {
                let existing = self
                    .settings
                    .iter()
                    .find(|(k, _)| k == &key)
                    .map(|(_, v)| v.clone());
                let coerced = coerce_setting(existing.as_ref(), trimmed);
                let mut map = serde_json::Map::new();
                map.insert(key.clone(), coerced);
                self.dispatch(
                    format!("save {key}"),
                    "settings.set",
                    Value::Object(map),
                    Duration::from_secs(15),
                );
            }
            PromptAction::AddUri => {
                if trimmed.is_empty() {
                    self.warn("cancelled");
                } else {
                    self.dispatch(
                        "add uri",
                        "node.add",
                        json!({"uri": trimmed}),
                        Duration::from_secs(120),
                    );
                }
            }
        }
    }

    fn import_from(&mut self, path: &str) {
        if path.is_empty() {
            self.warn("cancelled");
            return;
        }
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => return self.fail(format!("{path}: {error}")),
        };
        let payload: Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(_) => Value::String(text),
        };
        self.dispatch(
            "import",
            "node.import",
            json!({"payload": payload, "source": path}),
            Duration::from_secs(600),
        );
    }

    fn save_lines(&mut self, path: &str) {
        if path.is_empty() {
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
            .filter(|row| row.enabled && !row.assigned && !row.quarantined)
            .max_by(|a, b| a.score.total_cmp(&b.score))
            .map(|row| row.id.clone())
    }

    // -- palette -----------------------------------------------------------

    pub fn palette_items(&self, query: &str) -> Vec<PaletteItem> {
        let mut items = Vec::new();
        if self.screen == Screen::Ports {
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
                    label: format!("{} {}", if row.pinned { "unpin" } else { "pin" }, row.port),
                    hint: "stop automatic promotion".into(),
                    command: Command::PinPort(row.port),
                });
            }
        } else if self.screen == Screen::Nodes {
            if let Some(node) = self.selected_node() {
                if node.enabled && !node.assigned {
                    items.push(PaletteItem {
                        label: format!("bind {} to next free port", node.id),
                        hint: format!("{} · {:.1}", node.tier, node.score),
                        command: Command::BindSelectedNode,
                    });
                }
                items.push(PaletteItem {
                    label: format!("probe {}", node.id),
                    hint: node.server.clone(),
                    command: Command::ProbeNode(self.selected),
                });
            }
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
                hint: "pick a node for the next free port".into(),
                command: Command::AddPort,
            },
            PaletteItem {
                label: "add a share link URI".into(),
                hint: "vless / vmess / ss / hy2".into(),
                command: Command::AddUri,
            },
            PaletteItem {
                label: "import inventory file".into(),
                hint: "JSON or share-link list".into(),
                command: Command::Import,
            },
            PaletteItem {
                label: "save the lines to a file".into(),
                hint: "0600, one per port".into(),
                command: Command::SaveLines,
            },
            PaletteItem {
                label: "manage egress IPs".into(),
                hint: "add, pause or remove allowed source IPs".into(),
                command: Command::ManageEgress,
            },
            PaletteItem {
                label: "restart the engine".into(),
                hint: "drain & rebind listeners".into(),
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

#[derive(Clone)]
pub struct PaletteItem {
    pub label: String,
    pub hint: String,
    pub command: Command,
}

fn format_setting_value(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    }
}

fn coerce_setting(existing: Option<&Value>, raw: &str) -> Value {
    match existing {
        Some(Value::Bool(_)) => {
            let lower = raw.to_lowercase();
            Value::Bool(matches!(lower.as_str(), "1" | "true" | "yes" | "on"))
        }
        Some(Value::Array(_)) => Value::Array(
            raw.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_string()))
                .collect(),
        ),
        Some(Value::Number(num)) if num.is_i64() || num.is_u64() => raw
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(raw.to_string())),
        Some(Value::Number(_)) => raw
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(raw.to_string())),
        _ => {
            if let Ok(int) = raw.parse::<i64>() {
                Value::from(int)
            } else if matches!(raw.to_lowercase().as_str(), "true" | "false") {
                Value::Bool(raw.eq_ignore_ascii_case("true"))
            } else {
                Value::String(raw.to_string())
            }
        }
    }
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
        for screen in Screen::ALL {
            press(&mut app, KeyCode::Char(screen.nav_key()));
            assert_eq!(app.screen, screen);
            if screen != Screen::Logs {
                assert_eq!(app.selected, 0);
            }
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
    fn sorting_ports_preserves_selected_port() {
        let mut app = app();
        // Select port 4013 (lowest latency: 196ms)
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.selected_port().unwrap().port, 4013);
        // Sort by latency -> 4013 moves to row 0 and stays selected!
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.port_sort, PortSort::Latency);
        assert_eq!(app.selected_port().unwrap().port, 4013);
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn nodes_tier_filter_and_sort_work() {
        let mut app = app();
        app.switch(Screen::Nodes);
        assert_eq!(app.row_count(), 6);
        press(&mut app, KeyCode::Char('t'));
        assert_eq!(app.tier_filter, Some("premium"));
        assert_eq!(app.row_count(), 3);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tier_filter, None);
        assert!(!app.quit);
    }

    #[test]
    fn settings_screen_opens_typed_prompt_and_toggles_bools() {
        let mut app = app();
        app.switch(Screen::Settings);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert!(matches!(
            app.overlay,
            Overlay::Prompt {
                action: PromptAction::EditSetting(_),
                ..
            }
        ));
    }

    #[test]
    fn lines_mask_secrets_by_default_and_copy_plaintext() {
        let mut app = app();
        app.switch(Screen::Lines);
        assert!(!app.secrets_visible);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('y'));
        assert!(app.take_clipboard().unwrap().contains(":4002:relayd:"));
        app.overlay = Overlay::None;
        press(&mut app, KeyCode::Char('v'));
        assert!(app.secrets_visible);
    }

    #[test]
    fn firewall_and_check_reveal_details() {
        let mut app = app();
        app.switch(Screen::Firewall);
        press(&mut app, KeyCode::Char('c'));
        assert!(app.take_clipboard().unwrap().contains("ufw"));
        app.overlay = Overlay::None;

        app.switch(Screen::Check);
        press(&mut app, KeyCode::Char('G'));
        press(&mut app, KeyCode::Enter);
        match &app.overlay {
            Overlay::Reveal { body, .. } => {
                assert!(body.iter().any(|l| l.contains("connection refused")));
            }
            other => panic!("expected check detail reveal, got {other:?}"),
        }
    }

    #[test]
    fn the_palette_filters_actions_and_confirms_rotate_all() {
        let mut app = app();
        app.on_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL));
        assert!(matches!(app.overlay, Overlay::Palette { .. }));
        typed(&mut app, "rotate every");
        let items = app.palette_items("rotate every");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].command, Command::RotateAll);
        press(&mut app, KeyCode::Enter);
        assert!(matches!(
            app.overlay,
            Overlay::Confirm {
                action: ConfirmAction::RotateAll,
                ..
            }
        ));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.overlay, Overlay::None));
    }

    #[test]
    fn palette_offers_row_actions_for_the_selection() {
        let app = app();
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
        assert!(matches!(app.overlay, Overlay::Confirm { .. }));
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
        assert!(app.pending.is_none());
    }

    #[test]
    fn moving_a_port_opens_interactive_picker_with_backups() {
        let mut app = app();
        app.run(Command::MovePort(4001));
        match &app.overlay {
            Overlay::Picker { state, .. } => {
                assert_eq!(state.options[0].value, "vl-85-122-114-42");
                assert!(!state.options[0].force);
            }
            other => panic!("expected picker, got {other:?}"),
        }
    }

    #[test]
    fn adding_a_port_opens_picker_for_next_free_port() {
        let mut app = app();
        press(&mut app, KeyCode::Char('a'));
        match &app.overlay {
            Overlay::Picker { state, action } => {
                assert_eq!(state.title, "add port 4003");
                assert_eq!(*action, PickerAction::AddPort(4003));
                assert!(!state.options.is_empty());
            }
            other => panic!("expected picker, got {other:?}"),
        }
    }

    #[test]
    fn removing_a_node_asks_for_confirmation() {
        let mut app = app();
        app.switch(Screen::Nodes);
        press(&mut app, KeyCode::Char('x'));
        assert!(matches!(
            app.overlay,
            Overlay::Confirm {
                action: ConfirmAction::RemoveNode(_),
                ..
            }
        ));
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

    #[test]
    fn coerce_setting_preserves_types() {
        assert_eq!(coerce_setting(Some(&json!(true)), "false"), json!(false));
        assert_eq!(coerce_setting(Some(&json!(60)), "30"), json!(30));
        assert_eq!(
            coerce_setting(Some(&json!(["1.2.3.4"])), "1.1.1.1, 2.2.2.2"),
            json!(["1.1.1.1", "2.2.2.2"])
        );
    }

    #[test]
    fn best_node_handles_nan_scores_without_panicking() {
        let mut app = app();
        app.nodes[0].score = f64::NAN;
        assert!(app.best_node().is_some());
    }

    #[test]
    fn egress_modal_adds_validates_toggles_and_deletes_ips() {
        let mut app = app();
        app.switch(Screen::Settings);
        // Select allow_from (index 0) and press Enter -> opens Egress modal.
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.overlay, Overlay::Egress(_)));

        // Focus Add form, try an invalid IP first -> error shown, list unchanged.
        press(&mut app, KeyCode::Char('a'));
        for ch in "not-an-ip".chars() {
            press(&mut app, KeyCode::Char(ch));
        }
        press(&mut app, KeyCode::Enter);
        match &app.overlay {
            Overlay::Egress(modal) => assert!(modal.error.is_some()),
            other => panic!("expected Egress modal, got {other:?}"),
        }

        // Clear with Ctrl+U, type valid IP, Tab to label, type label, press Enter.
        app.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for ch in "203.0.113.5".chars() {
            press(&mut app, KeyCode::Char(ch));
        }
        press(&mut app, KeyCode::Tab);
        for ch in "staging".chars() {
            press(&mut app, KeyCode::Char(ch));
        }
        press(&mut app, KeyCode::Enter);
        assert!(app
            .allow_entries
            .iter()
            .any(|e| e.ip == "203.0.113.5" && e.enabled && e.label == "staging"));

        // Toggle checkbox on newly added entry (now selected) with Space.
        press(&mut app, KeyCode::Char(' '));
        assert!(app
            .allow_entries
            .iter()
            .any(|e| e.ip == "203.0.113.5" && !e.enabled));

        // Delete it with 'd'.
        press(&mut app, KeyCode::Char('d'));
        assert!(!app.allow_entries.iter().any(|e| e.ip == "203.0.113.5"));

        // Esc closes the modal.
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.overlay, Overlay::None));
    }

    #[test]
    fn usage_screen_switches_window_metric_style_sort_and_scope() {
        let mut app = app();
        press(&mut app, KeyCode::Char('7'));
        assert_eq!(app.screen, Screen::Usage);
        assert_eq!(app.selected, 0);
        assert!(app.selected_usage_port().is_none());

        press(&mut app, KeyCode::Down);
        assert_eq!(app.selected_usage_port().unwrap().port, 4001);

        press(&mut app, KeyCode::Char('w'));
        assert_eq!(app.usage_window, UsageWindow::H1);
        press(&mut app, KeyCode::Char('w'));
        assert_eq!(app.usage_window, UsageWindow::H24);

        press(&mut app, KeyCode::Char('m'));
        assert_eq!(app.usage_metric, UsageMetric::Tunnels);
        press(&mut app, KeyCode::Char('m'));
        assert_eq!(app.usage_metric, UsageMetric::Errors502);

        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.usage_style, UsageStyle::Braille);
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.usage_style, UsageStyle::Mirrored);

        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.usage_sort, UsageSort::Rate);

        // Key '0' jumps to Firewall (10th screen).
        press(&mut app, KeyCode::Char('0'));
        assert_eq!(app.screen, Screen::Firewall);
    }

    #[test]
    fn live_screen_hides_probes_by_default_and_toggles_with_p() {
        let mut app = app();
        app.switch(Screen::Live);
        assert!(!app.show_probes);
        assert_eq!(app.hidden_probe_count(), 1);
        assert_eq!(app.sorted_live().len(), 2);

        press(&mut app, KeyCode::Char('p'));
        assert!(app.show_probes);
        assert_eq!(app.hidden_probe_count(), 0);
        assert_eq!(app.sorted_live().len(), 3);
    }
}
