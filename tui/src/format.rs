//! Pure formatting: every decision about what a cell says. No terminal, so all
//! of it is unit-tested, and the drawn frame stays a thin paint step.

use crate::model::{PortRow, Status};

/// Width available to the table body: the marker gutter plus column padding.
pub const MARKER: usize = 2;
pub const GAP: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortField {
    Port,
    Node,
    Exit,
    Lat,
    Tier,
    State,
    Path,
    Live,
}

impl PortField {
    pub fn label(self) -> &'static str {
        match self {
            PortField::Port => "PORT",
            PortField::Node => "NODE",
            PortField::Exit => "EXIT",
            PortField::Lat => "LAT",
            PortField::Tier => "TIER",
            PortField::State => "STATE",
            PortField::Path => "PATH",
            PortField::Live => "SESS",
        }
    }

    pub fn width(self) -> usize {
        match self {
            PortField::Port => 4,
            PortField::Node => 22,
            PortField::Exit => 15,
            PortField::Lat => 6,
            PortField::Tier => 9,
            PortField::State => 8,
            PortField::Path => 5,
            PortField::Live => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeField {
    Node,
    Tier,
    Scheme,
    Server,
    Lat,
    Score,
    State,
}

impl NodeField {
    pub fn label(self) -> &'static str {
        match self {
            NodeField::Node => "NODE",
            NodeField::Tier => "TIER",
            NodeField::Scheme => "SCHEME",
            NodeField::Server => "SERVER",
            NodeField::Lat => "LAT",
            NodeField::Score => "SCORE",
            NodeField::State => "STATE",
        }
    }

    pub fn width(self) -> usize {
        match self {
            NodeField::Node => 21,
            NodeField::Tier => 9,
            NodeField::Scheme => 7,
            NodeField::Server => 16,
            NodeField::Lat => 6,
            NodeField::Score => 6,
            NodeField::State => 11,
        }
    }
}

fn row_width(widths: impl IntoIterator<Item = usize>) -> usize {
    let mut total = MARKER;
    for (index, width) in widths.into_iter().enumerate() {
        if index > 0 {
            total += GAP;
        }
        total += width;
    }
    total
}

/// Columns that fit, dropping the least useful first.
pub fn port_columns(width: usize) -> Vec<PortField> {
    let mut fields = vec![
        PortField::Port,
        PortField::Node,
        PortField::Exit,
        PortField::Lat,
        PortField::Tier,
        PortField::State,
        PortField::Path,
        PortField::Live,
    ];
    let drop_order = [
        PortField::Live,
        PortField::Path,
        PortField::Tier,
        PortField::Lat,
        PortField::Exit,
    ];
    for field in drop_order {
        if row_width(fields.iter().map(|item| item.width())) <= width {
            break;
        }
        fields.retain(|item| *item != field);
    }
    // PORT and NODE are always kept; squeeze NODE when even that overflows.
    fields
}

pub fn node_columns(width: usize) -> Vec<NodeField> {
    let mut fields = vec![
        NodeField::Node,
        NodeField::Tier,
        NodeField::Scheme,
        NodeField::Server,
        NodeField::Lat,
        NodeField::Score,
        NodeField::State,
    ];
    let drop_order = [
        NodeField::Scheme,
        NodeField::Score,
        NodeField::Server,
        NodeField::Tier,
        NodeField::Lat,
    ];
    for field in drop_order {
        if row_width(fields.iter().map(|item| item.width())) <= width {
            break;
        }
        fields.retain(|item| *item != field);
    }
    fields
}

/// Truncate to `width` characters, marking the cut. Never splits a grapheme that
/// matters (digits and ASCII names are all we render).
pub fn fit(text: &str, width: usize, ascii: bool) -> String {
    let mark = if ascii { '~' } else { '…' };
    let count = text.chars().count();
    if count <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(width - 1).collect();
    out.push(mark);
    out
}

pub fn pad(text: &str, width: usize, ascii: bool) -> String {
    let fitted = fit(text, width, ascii);
    let mut out = fitted.clone();
    let missing = width.saturating_sub(fitted.chars().count());
    out.push_str(&" ".repeat(missing));
    out
}

pub fn human_bytes(value: u64) -> String {
    let mut number = value as f64;
    for unit in ["B", "K", "M", "G"] {
        if number < 1024.0 || unit == "G" {
            return if unit == "B" {
                format!("{number:.0}{unit}")
            } else {
                format!("{number:.1}{unit}")
            };
        }
        number /= 1024.0;
    }
    format!("{number:.1}G")
}

/// "8s", "45m", "2h 14m", "3d 4h".
pub fn age(seconds: i64) -> String {
    if seconds < 0 {
        return "-".into();
    }
    if seconds < 60 {
        return format!("{seconds}s");
    }
    let minutes = seconds / 60;
    if minutes < 60 {
        return format!("{minutes}m");
    }
    let hours = minutes / 60;
    if hours < 24 {
        let rest = minutes % 60;
        return if rest == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {rest}m")
        };
    }
    format!("{}d {}h", hours / 24, hours % 24)
}

/// "268ms", "1.9s", "-".
pub fn latency(value: Option<f64>) -> String {
    match value {
        None => "-".into(),
        Some(ms) if ms < 1000.0 => format!("{ms:.0}ms"),
        Some(ms) => format!("{:.1}s", ms / 1000.0),
    }
}

/// Dot plus a word, so colour is never the only signal.
pub fn health(healthy: bool, failures: u64, bound: bool, pinned: bool, ascii: bool) -> String {
    let dot = if ascii { "*" } else { "●" };
    let mut text = if !bound {
        format!("{dot} unbnd")
    } else if healthy {
        format!("{dot} up")
    } else if failures > 0 {
        format!("{dot} down{failures}")
    } else {
        format!("{dot} down")
    };
    if pinned {
        text.push('P');
    }
    text
}

pub fn port_value(row: &PortRow, field: PortField, ascii: bool) -> String {
    match field {
        PortField::Port => row.port.to_string(),
        PortField::Node => row.node.clone(),
        PortField::Exit => {
            if row.exit_ip.is_empty() {
                "-".into()
            } else {
                row.exit_ip.clone()
            }
        }
        PortField::Lat => latency(row.latency_ms),
        PortField::Tier => row.tier.clone(),
        PortField::State => health(row.healthy, row.failures, row.bound, row.pinned, ascii),
        PortField::Path => match row.chain_ok {
            None => "-".into(),
            Some(true) => "pass".into(),
            Some(false) => "fail".into(),
        },
        PortField::Live => row.tunnels.to_string(),
    }
}

pub fn node_state(row: &crate::model::NodeRow) -> &'static str {
    if !row.enabled {
        "off"
    } else if row.quarantined {
        "quarantined"
    } else if row.assigned {
        "in use"
    } else if row.in_engine {
        "ready"
    } else {
        "idle"
    }
}

pub fn node_value(row: &crate::model::NodeRow, field: NodeField) -> String {
    match field {
        NodeField::Node => row.id.clone(),
        NodeField::Tier => row.tier.clone(),
        NodeField::Scheme => row.scheme.clone(),
        NodeField::Server => {
            if row.server.is_empty() {
                row.label.clone()
            } else {
                row.server.clone()
            }
        }
        NodeField::Lat => latency(row.latency_ms),
        NodeField::Score => format!("{:.1}", row.score),
        NodeField::State => node_state(row).to_string(),
    }
}

/// Header line: required parts first, optional parts dropped rather than cut.
pub fn status_line(status: &Status, width: usize, ascii: bool) -> String {
    let version = if status.version.is_empty() {
        env!("CARGO_PKG_VERSION")
    } else {
        &status.version
    };
    let required = vec![
        format!("relayd {version} by xnote12"),
        format!("{} ports", status.slots),
        format!("{} nodes", status.nodes),
        format!(
            "engine {}",
            if status.engine.running { "up" } else { "down" }
        ),
    ];
    let mut optional = vec![format!("{} tunnels", status.front.tunnels)];
    if status.rejected > 0 {
        optional.push(format!("{} refused", status.rejected));
    }
    if !status.username.is_empty() {
        optional.push(format!("user {}", status.username));
    }
    let join = |parts: &Vec<String>| parts.join(if ascii { " | " } else { " · " });
    let mut text = join(&{
        let mut all = required.clone();
        all.extend(optional.iter().cloned());
        all
    });
    while text.chars().count() > width && !optional.is_empty() {
        optional.pop();
        let mut all = required.clone();
        all.extend(optional.iter().cloned());
        text = join(&all);
    }
    fit(&text, width, ascii)
}

/// Visible `(start, end)` for a selection inside a viewport of `height` rows.
pub fn window(total: usize, selected: usize, height: usize) -> (usize, usize) {
    if height == 0 || total == 0 {
        return (0, 0);
    }
    let selected = selected.min(total - 1);
    let start = if selected < height {
        0
    } else {
        selected + 1 - height
    };
    (start, (start + height).min(total))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> Status {
        Status {
            version: "0.2.0".into(),
            slots: 25,
            nodes: 112,
            engine: crate::model::Engine {
                running: true,
                ..Default::default()
            },
            front: crate::model::Front {
                tunnels: 3,
                ..Default::default()
            },
            username: "relayd".into(),
            rejected: 2,
            ..Default::default()
        }
    }

    #[test]
    fn fit_marks_the_cut() {
        assert_eq!(fit("abcdef", 4, false), "abc…");
        assert_eq!(fit("abcdef", 4, true), "abc~");
        assert_eq!(fit("ab", 4, false), "ab");
        assert_eq!(fit("abcdef", 0, false), "");
    }

    #[test]
    fn pad_fills_to_width() {
        assert_eq!(pad("ab", 5, false), "ab   ");
        assert_eq!(pad("abcdef", 5, false).chars().count(), 5);
    }

    #[test]
    fn bytes_use_one_decimal_above_a_kilobyte() {
        assert_eq!(human_bytes(0), "0B");
        assert_eq!(human_bytes(2048), "2.0K");
        assert_eq!(human_bytes(5 * 1048576), "5.0M");
    }

    #[test]
    fn ages_read_like_a_person_wrote_them() {
        assert_eq!(age(8), "8s");
        assert_eq!(age(45 * 60), "45m");
        assert_eq!(age(2 * 3600 + 14 * 60), "2h 14m");
        assert_eq!(age(3 * 86400 + 4 * 3600), "3d 4h");
        assert_eq!(age(-1), "-");
    }

    #[test]
    fn latency_switches_unit_at_a_second() {
        assert_eq!(latency(None), "-");
        assert_eq!(latency(Some(268.0)), "268ms");
        assert_eq!(latency(Some(1900.0)), "1.9s");
    }

    #[test]
    fn health_always_carries_a_word() {
        assert_eq!(health(true, 0, true, false, false), "● up");
        assert_eq!(health(false, 3, true, false, false), "● down3");
        assert_eq!(health(false, 0, false, false, false), "● unbnd");
        assert_eq!(health(true, 0, true, true, true), "* upP");
    }

    #[test]
    fn columns_drop_from_the_right_as_width_shrinks() {
        // Everything fits at 89 and above.
        let wide = port_columns(120);
        assert_eq!(wide.len(), 8);
        assert!(wide.contains(&PortField::Live));

        // An 80-column SSH session keeps exit, latency, tier and health.
        let console = port_columns(80);
        assert!(!console.contains(&PortField::Live));
        assert!(!console.contains(&PortField::Path));
        assert!(console.contains(&PortField::Exit));
        assert!(console.contains(&PortField::State));

        // Below 60 only the identity and the verdict survive.
        let narrow = port_columns(50);
        assert_eq!(
            narrow,
            vec![PortField::Port, PortField::Node, PortField::State]
        );

        let tiny = port_columns(40);
        assert!(tiny.contains(&PortField::Port));
        assert!(tiny.contains(&PortField::Node));
        assert_eq!(port_columns(1).len(), 3);
    }

    #[test]
    fn node_columns_keep_node_and_state() {
        let tiny = node_columns(40);
        assert_eq!(tiny[0], NodeField::Node);
        assert!(tiny.contains(&NodeField::State));
        assert!(!tiny.contains(&NodeField::Score));
    }

    #[test]
    fn status_line_never_cuts_a_word() {
        let wide = status_line(&status(), 200, false);
        assert!(wide.contains("user relayd"));
        let narrow = status_line(&status(), 60, false);
        assert!(!narrow.contains("user relayd"));
        assert!(!narrow.contains("refused"));
        assert!(narrow.contains("relayd 0.2.0 by xnote12"));
    }

    #[test]
    fn status_line_reports_the_daemons_version() {
        let mut stale = status();
        stale.version = "0.1.0".into();
        assert!(status_line(&stale, 200, false).contains("relayd 0.1.0"));
    }

    #[test]
    fn window_follows_the_selection() {
        assert_eq!(window(0, 0, 5), (0, 0));
        assert_eq!(window(10, 0, 5), (0, 5));
        assert_eq!(window(10, 7, 5), (3, 8));
        assert_eq!(window(10, 99, 5), (5, 10));
    }

    #[test]
    fn port_values_come_from_the_row() {
        let row = PortRow {
            port: 4013,
            node: "vl-au".into(),
            exit_ip: "139.99.202.40".into(),
            latency_ms: Some(196.0),
            tier: "premium".into(),
            healthy: true,
            bound: true,
            tunnels: 2,
            ..Default::default()
        };
        assert_eq!(port_value(&row, PortField::Port, false), "4013");
        assert_eq!(port_value(&row, PortField::Node, false), "vl-au");
        assert_eq!(port_value(&row, PortField::Exit, false), "139.99.202.40");
        assert_eq!(port_value(&row, PortField::Lat, false), "196ms");
        assert_eq!(port_value(&row, PortField::State, false), "● up");
        assert_eq!(port_value(&row, PortField::Path, false), "-");
        assert_eq!(port_value(&row, PortField::Live, false), "2");
    }
}
