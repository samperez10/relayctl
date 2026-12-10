//! Drawing. Layout decisions that depend on data live here; the text itself
//! comes from `format`, so the look is reviewable as plain strings.

use crate::app::{App, Overlay, Screen};
use crate::format::{self, NodeField, PortField, GAP, MARKER};
use crate::model::{Connection, PortRow, ProbeRow, SecretRow};
use crate::theme::{Theme, Tone};
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use ratatui::Frame;

const CHROME: usize = 5; // header, blank, title, column header, rule
const DETAIL: usize = 4;

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    app.width = area.width as usize;
    app.height = area.height as usize;
    app.clamp();

    let theme = app.theme;
    let width = app.width;
    {
        let mut painter = Painter {
            frame,
            theme,
            y: area.y,
        };

        painter.line(header_line(app, &theme, width));
        painter.blank();
        painter.line(title_line(app, &theme, width));

        if let Some(banner) = app.banner.clone() {
            painter.line(Line::from(vec![
                Span::styled("  ! ", theme.bad()),
                Span::styled(
                    format::fit(&banner, width.saturating_sub(4), theme.ascii),
                    theme.dim(),
                ),
            ]));
        }

        let detail = if app.detail_visible() { DETAIL } else { 0 };
        let body_height = area
            .height
            .saturating_sub((CHROME + 2 + detail) as u16)
            .max(1) as usize;

        match app.screen {
            Screen::Ports => ports(app, &theme, width, body_height, &mut painter),
            Screen::Nodes => nodes(app, &theme, width, body_height, &mut painter),
            Screen::Check => check(app, &theme, width, body_height, &mut painter),
            Screen::Lines => lines(app, &theme, width, body_height, &mut painter),
            Screen::Secrets => secrets(app, &theme, width, body_height, &mut painter),
            Screen::Live => live(app, &theme, width, body_height, &mut painter),
            Screen::Logs => logs(app, &theme, width, body_height, &mut painter),
            Screen::Settings => settings(app, &theme, width, body_height, &mut painter),
            Screen::Firewall => firewall(app, &theme, width, body_height, &mut painter),
        }

        if app.detail_visible() {
            painter.line(Line::from(Span::styled(
                format!("  {}", theme.rule().repeat(width.saturating_sub(2))),
                theme.dim(),
            )));
            for line in detail_lines(app, &theme, width) {
                painter.line(line);
            }
        }

        painter.blank();
        if let Overlay::Palette { .. } = app.overlay {
            palette(app, &theme, width, &mut painter);
        }
        if let Overlay::Composer { .. } = app.overlay {
            composer(app, &theme, width, &mut painter);
        } else {
            painter.line(key_line(app, &theme, width));
        }
    }
    let theme = app.theme;

    match &app.overlay {
        Overlay::Help => help(frame, &theme, area),
        Overlay::Modal {
            title,
            lines,
            prompt,
            input,
            ..
        } => modal(frame, app, &theme, area, title, lines, prompt, input),
        Overlay::Reveal { title, body } => {
            modal(frame, app, &theme, area, title, body, "esc to close", "")
        }
        _ => {}
    }

    if app.pending.is_some() {
        let spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"][app.spinner % 10];
        let label = app
            .pending
            .as_ref()
            .map(|pending| pending.label.clone())
            .unwrap_or_default();
        let text = format!(" {} {label}", if theme.ascii { "*" } else { spinner });
        let x = area.width.saturating_sub(text.chars().count() as u16 + 1);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(text, theme.accent()))),
            Rect {
                x,
                y: area.y,
                width: area.width.saturating_sub(x),
                height: 1,
            },
        );
    }
}

/// Map every glyph a restricted terminal may not have.
pub fn ascii_fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '⏎' => out.push_str("enter"),
            '·' => out.push('|'),
            '›' | '▸' => out.push('>'),
            '↓' => out.push('v'),
            '↑' => out.push('^'),
            '●' => out.push('*'),
            '─' => out.push('-'),
            '█' => out.push('_'),
            '…' => out.push('~'),
            '⠋' | '⠙' | '⠹' | '⠸' | '⠼' | '⠴' | '⠦' | '⠧' | '⠇' | '⠏' => {
                out.push('*')
            }
            other => out.push(other),
        }
    }
    out
}

struct Painter<'a, 'b> {
    frame: &'a mut Frame<'b>,
    theme: Theme,
    y: u16,
}

impl Painter<'_, '_> {
    fn line(&mut self, mut line: Line<'static>) {
        if self.theme.ascii {
            for span in line.spans.iter_mut() {
                span.content = std::borrow::Cow::Owned(ascii_fold(&span.content));
            }
        }
        let screen = self.frame.area();
        if self.y < screen.height {
            let area = Rect {
                x: 0,
                y: self.y,
                width: screen.width,
                height: 1,
            };
            self.frame.render_widget(Paragraph::new(line), area);
        }
        self.y = self.y.saturating_add(1);
    }

    fn blank(&mut self) {
        self.y = self.y.saturating_add(1);
    }

    fn columns(&mut self, labels: Vec<(&'static str, usize)>) {
        let mut spans = vec![Span::raw(" ".repeat(MARKER))];
        for (index, (label, width)) in labels.iter().enumerate() {
            if index > 0 {
                spans.push(Span::raw(" ".repeat(GAP)));
            }
            spans.push(Span::styled(
                format::pad(label, *width, self.theme.ascii),
                self.theme.dim(),
            ));
        }
        self.line(Line::from(spans));
        let total: usize = MARKER
            + labels.iter().map(|(_, width)| *width).sum::<usize>()
            + GAP * labels.len().saturating_sub(1);
        self.line(Line::from(Span::styled(
            format!("  {}", self.theme.rule().repeat(total.saturating_sub(2))),
            self.theme.dim(),
        )));
    }
}

#[cfg(test)]
pub fn header_for_test(app: &App, theme: &Theme, width: usize) -> String {
    let text: String = header_line(app, theme, width)
        .spans
        .iter()
        .map(|span| span.content.to_string())
        .collect();
    if theme.ascii {
        ascii_fold(&text)
    } else {
        text
    }
}

fn header_line(app: &App, theme: &Theme, width: usize) -> Line<'static> {
    let status = format::status_line(&app.status, width.saturating_sub(1), theme.ascii);
    let left = format!(" {status}");
    let toast = app
        .message
        .as_ref()
        .filter(|(_, _, at)| at.elapsed() < crate::app::TOAST)
        .cloned();
    match toast {
        None => Line::from(Span::styled(left, theme.dim())),
        Some((text, tone, _)) => {
            let room = width.saturating_sub(left.chars().count() + 2);
            let text = format::fit(&text, room, theme.ascii);
            let pad = width.saturating_sub(left.chars().count() + text.chars().count() + 1);
            let style = match tone {
                Tone::Ok => theme.ok(),
                Tone::Warn => theme.warn(),
                Tone::Bad => theme.bad(),
            };
            Line::from(vec![
                Span::styled(left, theme.dim()),
                Span::raw(" ".repeat(pad)),
                Span::styled(text, style),
            ])
        }
    }
}

fn title_line(app: &App, theme: &Theme, width: usize) -> Line<'static> {
    let left = format!(" relayd › {}", app.screen.label());
    let right = app.screen.title();
    let room = width.saturating_sub(left.chars().count() + 2);
    let right = format::fit(right, room, theme.ascii);
    let left_style = Style::default().add_modifier(ratatui::style::Modifier::BOLD);
    Line::from(vec![
        Span::styled(left.clone(), left_style),
        Span::raw(" ".repeat(room.saturating_sub(right.chars().count()) + 2)),
        Span::styled(right, theme.dim()),
    ])
}

// --------------------------------------------------------------------------- //
// Ports
// --------------------------------------------------------------------------- //

fn port_widths(fields: &[PortField], width: usize) -> Vec<usize> {
    if fields.is_empty() {
        return Vec::new();
    }
    let gaps = GAP * (fields.len() - 1);
    let fixed: usize = fields
        .iter()
        .filter(|field| **field != PortField::Node)
        .map(|field| field.width())
        .sum();
    let node = width.saturating_sub(MARKER + gaps + fixed).max(6);
    fields
        .iter()
        .map(|field| {
            if *field == PortField::Node {
                node
            } else {
                field.width()
            }
        })
        .collect()
}

fn state_style(theme: &Theme, healthy: bool, bound: bool) -> Style {
    if !bound {
        theme.warn()
    } else if healthy {
        theme.ok()
    } else {
        theme.bad()
    }
}

fn ports(app: &App, theme: &Theme, width: usize, height: usize, painter: &mut Painter<'_, '_>) {
    let fields = format::port_columns(width);
    let widths = port_widths(&fields, width);
    painter.columns(
        fields
            .iter()
            .zip(widths.iter())
            .map(|(field, width)| (field.label(), *width))
            .collect(),
    );

    let rows = app.filtered_ports();
    if rows.is_empty() {
        painter.line(Line::from(Span::styled(
            if app.filter.is_empty() {
                "  no ports assigned yet — press a to bind one"
            } else {
                "  no port matches the filter"
            },
            theme.dim(),
        )));
        return;
    }
    let (start, end) = format::window(rows.len(), app.selected, height);
    for (index, row) in rows.iter().enumerate().skip(start).take(end - start) {
        painter.line(port_line(
            app,
            theme,
            row,
            &fields,
            &widths,
            index == app.selected,
        ));
    }
}

fn port_line(
    app: &App,
    theme: &Theme,
    row: &PortRow,
    fields: &[PortField],
    widths: &[usize],
    selected: bool,
) -> Line<'static> {
    let _ = app;
    let mut spans = vec![Span::styled(
        if selected { theme.marker() } else { "  " }.to_string(),
        theme.accent(),
    )];
    for (index, (field, width)) in fields.iter().zip(widths.iter()).enumerate() {
        if index > 0 {
            spans.push(Span::raw(" ".repeat(GAP)));
        }
        let text = format::port_value(row, *field, theme.ascii);
        match field {
            PortField::State => {
                let style = state_style(theme, row.healthy, row.bound);
                let (dot, _) = theme.dot(tone_for(row.healthy, row.bound));
                let word = text.chars().skip(1).collect::<String>();
                spans.push(Span::styled(dot.to_string(), style));
                spans.push(Span::raw(format::pad(
                    &word,
                    width.saturating_sub(1),
                    theme.ascii,
                )));
            }
            PortField::Port => spans.push(Span::styled(
                format::pad(&text, *width, theme.ascii),
                if selected {
                    theme.accent()
                } else {
                    Style::default()
                },
            )),
            PortField::Node => spans.push(Span::styled(
                format::pad(&text, *width, theme.ascii),
                if selected {
                    theme.strong()
                } else {
                    Style::default()
                },
            )),
            PortField::Path => {
                let style = match row.chain_ok {
                    Some(true) => theme.ok(),
                    Some(false) => theme.bad(),
                    None => Style::default(),
                };
                spans.push(Span::styled(format::pad(&text, *width, theme.ascii), style));
            }
            _ => spans.push(Span::raw(format::pad(&text, *width, theme.ascii))),
        }
    }
    Line::from(spans)
}

fn tone_for(healthy: bool, bound: bool) -> Tone {
    if !bound {
        Tone::Warn
    } else if healthy {
        Tone::Ok
    } else {
        Tone::Bad
    }
}

fn detail_lines(app: &App, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let Some(row) = app.selected_port() else {
        return vec![Line::from(Span::styled("  nothing selected", theme.dim()))];
    };
    let path = match row.chain_ok {
        None => "-".to_string(),
        Some(true) => format!("pass {}", format::latency(row.chain_ms)),
        Some(false) => "fail".to_string(),
    };
    let line = |text: String| {
        Line::from(Span::styled(
            format!(
                "  {}",
                format::fit(&text, width.saturating_sub(3), theme.ascii)
            ),
            theme.dim(),
        ))
    };
    let mut head = format!("{} · {}", row.node, row.tier);
    if !row.scheme.is_empty() && row.scheme != row.tier {
        head.push_str(&format!(" · {}", row.scheme));
    }
    if row.pinned {
        head.push_str(" · pinned");
    }
    vec![
        line(head),
        line(format!(
            "exit {} · path {} · engine port {} · {} live",
            if row.exit_ip.is_empty() {
                "-"
            } else {
                &row.exit_ip
            },
            path,
            row.socks_port,
            row.tunnels
        )),
        line(format!(
            "backups  {}",
            if row.backups.is_empty() {
                "none".to_string()
            } else {
                row.backups.join("  ")
            }
        )),
    ]
}

// --------------------------------------------------------------------------- //
// Nodes
// --------------------------------------------------------------------------- //

fn node_widths(fields: &[NodeField], width: usize) -> Vec<usize> {
    if fields.is_empty() {
        return Vec::new();
    }
    let gaps = GAP * (fields.len() - 1);
    let fixed: usize = fields
        .iter()
        .filter(|field| **field != NodeField::Node)
        .map(|field| field.width())
        .sum();
    let node = width.saturating_sub(MARKER + gaps + fixed).max(8);
    fields
        .iter()
        .map(|field| {
            if *field == NodeField::Node {
                node
            } else {
                field.width()
            }
        })
        .collect()
}

fn nodes(app: &App, theme: &Theme, width: usize, height: usize, painter: &mut Painter<'_, '_>) {
    let fields = format::node_columns(width);
    let widths = node_widths(&fields, width);
    let rows = app.filtered_nodes();
    let info = format!(
        "{}/{} · filter: {}",
        if rows.is_empty() { 0 } else { app.selected + 1 },
        rows.len(),
        if app.filter.is_empty() {
            "none"
        } else {
            &app.filter
        }
    );
    painter.line(Line::from(Span::styled(format!("  {info}"), theme.dim())));
    painter.columns(
        fields
            .iter()
            .zip(widths.iter())
            .map(|(field, width)| (field.label(), *width))
            .collect(),
    );
    if rows.is_empty() {
        painter.line(Line::from(Span::styled(
            "  inventory is empty — press i to import",
            theme.dim(),
        )));
        return;
    }
    let (start, end) = format::window(rows.len(), app.selected, height);
    for (index, row) in rows.iter().enumerate().skip(start).take(end - start) {
        let selected = index == app.selected;
        let mut spans = vec![Span::styled(
            if selected { theme.marker() } else { "  " }.to_string(),
            theme.accent(),
        )];
        for (position, (field, column)) in fields.iter().zip(widths.iter()).enumerate() {
            if position > 0 {
                spans.push(Span::raw(" ".repeat(GAP)));
            }
            let text = format::node_value(row, *field);
            let style = match field {
                NodeField::State => {
                    if row.quarantined || !row.enabled {
                        theme.warn()
                    } else if row.assigned {
                        theme.ok()
                    } else {
                        theme.dim()
                    }
                }
                NodeField::Node if selected => theme.strong(),
                _ => Style::default(),
            };
            spans.push(Span::styled(
                format::pad(&text, *column, theme.ascii),
                style,
            ));
        }
        painter.line(Line::from(spans));
    }
}

// --------------------------------------------------------------------------- //
// Check
// --------------------------------------------------------------------------- //

fn check(app: &App, theme: &Theme, width: usize, height: usize, painter: &mut Painter<'_, '_>) {
    if app.check.is_empty() {
        painter.line(Line::from(Span::styled(
            "  l — liveness of every port      c — the whole public path",
            theme.dim(),
        )));
        return;
    }
    let columns = if width >= 90 { 3 } else { 1 };
    let cell = width / columns;
    let per_column = app.check.len().div_ceil(columns);
    let visible = per_column.min(height.max(1));
    for line in 0..visible {
        let mut spans = Vec::new();
        for column in 0..columns {
            let index = column * per_column + line;
            let Some((port, row, chain)) = app.check.get(index) else {
                continue;
            };
            spans.extend(check_cells(theme, *port, row, *chain, cell));
        }
        painter.line(Line::from(spans));
    }
    let failed = app.check.iter().filter(|(_, row, _)| !row.ok).count();
    let summary = if failed == 0 {
        format!("{} ports · all passed", app.check.len())
    } else {
        format!("{} ports · {} failed", app.check.len(), failed)
    };
    painter.blank();
    painter.line(Line::from(Span::styled(
        format!("  {summary}"),
        theme.dim(),
    )));
}

fn check_cells(
    theme: &Theme,
    port: u16,
    row: &ProbeRow,
    chain: bool,
    cell: usize,
) -> Vec<Span<'static>> {
    let verdict = if row.ok { "ok  " } else { "FAIL" };
    let detail = if row.ok {
        if chain {
            format::latency(row.ms)
        } else {
            format::latency(row.latency_ms)
        }
    } else {
        let text = if row.error.is_empty() {
            format!(
                "HTTP {}",
                row.status
                    .map(|value| value.to_string())
                    .unwrap_or_default()
            )
        } else {
            row.error.clone()
        };
        text
    };
    let room = cell.saturating_sub(16);
    vec![
        Span::styled(format!("  {port:<5}"), Style::default()),
        Span::styled(
            format!("{verdict:<4} "),
            if row.ok { theme.ok() } else { theme.bad() },
        ),
        Span::styled(
            format::pad(&format::fit(&detail, room, theme.ascii), room, theme.ascii),
            if row.ok {
                Style::default()
            } else {
                theme.bad()
            },
        ),
    ]
}

// --------------------------------------------------------------------------- //
// Lines / secrets / live / logs / settings / firewall
// --------------------------------------------------------------------------- //

fn lines(app: &App, theme: &Theme, width: usize, height: usize, painter: &mut Painter<'_, '_>) {
    if app.lines.is_empty() {
        painter.line(Line::from(Span::styled(
            "  no lines; assign a port first",
            theme.dim(),
        )));
        return;
    }
    painter.line(Line::from(Span::styled(
        format!("  {} rows · press y to show one in full", app.lines.len()),
        theme.dim(),
    )));
    for line in app.lines.iter().take(height.saturating_sub(2)) {
        painter.line(Line::from(vec![
            Span::raw("  "),
            Span::styled(
                format::fit(line, width.saturating_sub(4), theme.ascii),
                Style::default(),
            ),
        ]));
    }
    if app.lines.len() > height {
        painter.line(Line::from(Span::styled(
            format!("  … {} more", app.lines.len() - height),
            theme.dim(),
        )));
    }
}

fn secrets(app: &App, theme: &Theme, width: usize, height: usize, painter: &mut Painter<'_, '_>) {
    let mut info = format!("  user {}", app.secrets.username);
    if app.secrets.legacy_grace_s > 0 {
        info.push_str(&format!(
            " · legacy shared secret accepted for {}",
            format::age(app.secrets.legacy_grace_s)
        ));
    }
    painter.line(Line::from(Span::styled(info, theme.dim())));
    painter.columns(vec![
        ("PORT", 5),
        ("AGE", 9),
        ("OLD VALID", 10),
        ("STATE", 8),
    ]);
    if app.secrets.ports.is_empty() {
        painter.line(Line::from(Span::styled(
            "  no ports assigned yet",
            theme.dim(),
        )));
        return;
    }
    let rows = &app.secrets.ports;
    let (start, end) = format::window(rows.len(), app.selected, height);
    for (index, row) in rows.iter().enumerate().skip(start).take(end - start) {
        painter.line(secret_line(theme, row, index == app.selected, width));
    }
}

fn secret_line(theme: &Theme, row: &SecretRow, selected: bool, width: usize) -> Line<'static> {
    let _ = width;
    let age = row.age_s.map(format::age).unwrap_or_else(|| "-".into());
    let grace = if row.grace_s > 0 {
        format::age(row.grace_s)
    } else {
        String::new()
    };
    let state = if row.configured { "set" } else { "MISSING" };
    let style = if row.configured {
        theme.ok()
    } else {
        theme.bad()
    };
    Line::from(vec![
        Span::styled(
            if selected { theme.marker() } else { "  " }.to_string(),
            theme.accent(),
        ),
        Span::styled(
            format::pad(&row.port.to_string(), 5, theme.ascii),
            if selected {
                theme.strong()
            } else {
                Style::default()
            },
        ),
        Span::raw(" ".repeat(GAP)),
        Span::raw(format::pad(&age, 9, theme.ascii)),
        Span::raw(" ".repeat(GAP)),
        Span::raw(format::pad(&grace, 10, theme.ascii)),
        Span::raw(" ".repeat(GAP)),
        Span::styled(format::pad(state, 8, theme.ascii), style),
    ])
}

fn live(app: &App, theme: &Theme, width: usize, height: usize, painter: &mut Painter<'_, '_>) {
    if !app.live.available {
        painter.line(Line::from(Span::styled(
            "  engine is not running",
            theme.warn(),
        )));
        return;
    }
    painter.line(Line::from(Span::styled(
        format!(
            "  ↓ {}   ↑ {}{}",
            format::human_bytes(app.live.download),
            format::human_bytes(app.live.upload),
            if app.paused { "   paused" } else { "" }
        ),
        theme.dim(),
    )));
    let (name, destination) = live_widths(width);
    painter.columns(vec![
        ("PORT", 5),
        ("NODE", name),
        ("DESTINATION", destination),
        ("DOWN", 8),
        ("UP", 8),
    ]);
    if app.live.connections.is_empty() {
        painter.line(Line::from(Span::styled("  no active tunnels", theme.dim())));
        return;
    }
    let rows = &app.live.connections;
    let (start, end) = format::window(rows.len(), app.selected, height);
    for (index, row) in rows.iter().enumerate().skip(start).take(end - start) {
        painter.line(live_line(theme, row, index == app.selected, width));
    }
}

fn live_widths(width: usize) -> (usize, usize) {
    let fixed = MARKER + 5 + 8 + 8 + 4 * GAP;
    let spare = width.saturating_sub(fixed);
    let name = (spare * 2 / 5).max(8);
    let destination = spare.saturating_sub(name).max(10);
    (name, destination)
}

fn live_line(theme: &Theme, row: &Connection, selected: bool, width: usize) -> Line<'static> {
    let port = row
        .port
        .map(|port| port.to_string())
        .unwrap_or_else(|| "?".into());
    let (name, destination_width) = live_widths(width);
    let destination = if row.host.is_empty() {
        row.destination.clone()
    } else {
        row.host.clone()
    };
    Line::from(vec![
        Span::styled(
            if selected { theme.marker() } else { "  " }.to_string(),
            theme.accent(),
        ),
        Span::styled(
            format::pad(&port, 5, theme.ascii),
            if selected {
                theme.strong()
            } else {
                Style::default()
            },
        ),
        Span::raw(" ".repeat(GAP)),
        Span::raw(format::pad(&row.node, name, theme.ascii)),
        Span::raw(" ".repeat(GAP)),
        Span::raw(format::pad(&destination, destination_width, theme.ascii)),
        Span::raw(" ".repeat(GAP)),
        Span::raw(format::pad(
            &format::human_bytes(row.download),
            8,
            theme.ascii,
        )),
        Span::raw(" ".repeat(GAP)),
        Span::raw(format::pad(
            &format::human_bytes(row.upload),
            8,
            theme.ascii,
        )),
    ])
}

fn logs(app: &App, theme: &Theme, width: usize, height: usize, painter: &mut Painter<'_, '_>) {
    painter.line(Line::from(Span::styled(
        format!(
            "  {} lines · follow {}",
            app.logs.len(),
            if app.following { "on" } else { "off" }
        ),
        theme.dim(),
    )));
    let start = app.logs.len().saturating_sub(height);
    for line in app.logs.iter().skip(start) {
        let style = if line.contains("ERROR") {
            theme.bad()
        } else if line.contains("WARNING") {
            theme.warn()
        } else {
            theme.dim()
        };
        painter.line(Line::from(Span::styled(
            format!(
                "  {}",
                format::fit(line, width.saturating_sub(3), theme.ascii)
            ),
            style,
        )));
    }
}

fn settings(app: &App, theme: &Theme, width: usize, height: usize, painter: &mut Painter<'_, '_>) {
    if app.settings.is_empty() {
        painter.line(Line::from(Span::styled(
            "  no settings loaded",
            theme.dim(),
        )));
        return;
    }
    let (start, end) = format::window(app.settings.len(), app.selected, height);
    for (index, (key, value)) in app
        .settings
        .iter()
        .enumerate()
        .skip(start)
        .take(end - start)
    {
        let selected = index == app.selected;
        painter.line(Line::from(vec![
            Span::styled(
                if selected { theme.marker() } else { "  " }.to_string(),
                theme.accent(),
            ),
            Span::styled(
                format::pad(key, 20, theme.ascii),
                if selected {
                    theme.strong()
                } else {
                    Style::default()
                },
            ),
            Span::raw(" ".repeat(GAP)),
            Span::styled(
                format::fit(
                    &match value {
                        serde_json::Value::String(text) => text.clone(),
                        other => other.to_string(),
                    },
                    width.saturating_sub(28),
                    theme.ascii,
                ),
                theme.dim(),
            ),
        ]));
    }
}

fn firewall(app: &App, theme: &Theme, width: usize, _height: usize, painter: &mut Painter<'_, '_>) {
    if app.firewall.is_empty() {
        painter.line(Line::from(Span::styled(
            "  no ports assigned yet",
            theme.dim(),
        )));
        return;
    }
    for rule in &app.firewall {
        painter.line(Line::from(vec![
            Span::raw("  "),
            Span::styled(
                format::fit(rule, width.saturating_sub(4), theme.ascii),
                Style::default(),
            ),
        ]));
    }
    painter.blank();
    painter.line(Line::from(Span::styled(
        "  applying this is privileged: run it yourself",
        theme.dim(),
    )));
}

// --------------------------------------------------------------------------- //
// Overlays
// --------------------------------------------------------------------------- //

fn palette(app: &App, theme: &Theme, width: usize, painter: &mut Painter<'_, '_>) {
    let (query, index) = match &app.overlay {
        Overlay::Palette { query, index } => (query.clone(), *index),
        _ => return,
    };
    let items = app.palette_items(&query);
    let visible = 6usize.min(items.len().max(1));
    let start = if index < visible {
        0
    } else {
        index + 1 - visible
    };
    painter.line(Line::from(vec![
        Span::styled("  › ", theme.accent()),
        Span::styled(query, Style::default()),
    ]));
    if items.is_empty() {
        painter.line(Line::from(Span::styled("   nothing matches", theme.dim())));
    }
    for (position, item) in items.iter().enumerate().skip(start).take(visible) {
        let selected = position == index;
        let hint = format::fit(&item.hint, width / 3, theme.ascii);
        let label = format::fit(
            &item.label,
            width.saturating_sub(hint.chars().count() + 6),
            theme.ascii,
        );
        painter.line(Line::from(vec![
            Span::styled(
                format!("   {label}"),
                if selected {
                    theme.accent()
                } else {
                    Style::default()
                },
            ),
            Span::raw("  "),
            Span::styled(hint, theme.dim()),
        ]));
    }
    painter.line(Line::from(Span::styled(
        "   enter run   ↑↓ choose   esc close",
        theme.dim(),
    )));
}

fn composer(app: &App, theme: &Theme, width: usize, painter: &mut Painter<'_, '_>) {
    let text = match &app.overlay {
        Overlay::Composer { text } => text.clone(),
        _ => return,
    };
    let cursor = if theme.ascii { "_" } else { "█" };
    painter.line(Line::from(vec![
        Span::styled(" / ", theme.accent()),
        Span::styled(
            format::fit(
                &format!("{text}{cursor}"),
                width.saturating_sub(4),
                theme.ascii,
            ),
            Style::default(),
        ),
    ]));
}

fn key_line(app: &App, theme: &Theme, width: usize) -> Line<'static> {
    let keys = app.screen.keys();
    let full = format!("  {keys}   1-9 screens  ? help  ctrl-p palette  q quit");
    let short = format!("  {keys}   ? help  q quit");
    let minimal = format!("  {keys}");
    let text = if full.chars().count() <= width {
        full
    } else if short.chars().count() <= width {
        short
    } else {
        minimal
    };
    Line::from(Span::styled(
        format::fit(&text, width, theme.ascii),
        theme.dim(),
    ))
}

fn help(frame: &mut Frame, theme: &Theme, area: Rect) {
    let rows = vec![
        ("1-9 tab", "switch screen"),
        ("j k ↑ ↓", "move"),
        ("g G", "first, last"),
        ("ctrl-d ctrl-u", "page"),
        ("/", "filter this screen"),
        ("ctrl-p", "palette of actions"),
        ("enter", "open the selected row"),
        ("a m d p", "ports: add, move, remove, pin"),
        ("c", "check the full public path"),
        ("p P e x i", "nodes: probe, all, toggle, remove, import"),
        ("r R", "secrets: rotate one, rotate all"),
        ("y w", "show a row, save the lines"),
        ("ctrl-r", "refresh"),
        ("q", "quit"),
    ];
    let key_width = rows
        .iter()
        .map(|(key, _)| key.chars().count())
        .max()
        .unwrap_or(6)
        + 2;
    let widest = rows
        .iter()
        .map(|(key, what)| key.chars().count() + 2 + what.chars().count())
        .max()
        .unwrap_or(20);
    let height = rows.len() as u16 + 2;
    let rect = centered(area, (widest.max(key_width) + 6) as u16, height);
    let lines: Vec<Line> = rows
        .iter()
        .map(|(key, what)| {
            Line::from(vec![
                Span::styled(format!("  {key:<key_width$}"), theme.accent()),
                Span::styled(format!(" {what}"), Style::default()),
            ])
        })
        .collect();
    render_box(frame, theme, rect, "keys", lines);
}

#[allow(clippy::too_many_arguments)]
fn modal(
    frame: &mut Frame,
    app: &App,
    theme: &Theme,
    area: Rect,
    title: &str,
    body: &[String],
    prompt: &str,
    input: &str,
) {
    let _ = app;
    let widest = body
        .iter()
        .map(|line| line.chars().count())
        .chain(std::iter::once(
            prompt.chars().count() + input.chars().count(),
        ))
        .max()
        .unwrap_or(20);
    let width = (widest + 4).clamp(28, 76) as u16;
    let height = (body.len() + if prompt.is_empty() { 1 } else { 3 }) as u16;
    let rect = centered(area, width, height);

    let mut lines: Vec<Line> = body
        .iter()
        .map(|line| Line::from(Span::styled(format!("  {line}"), Style::default())))
        .collect();
    if !prompt.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(format!("  {prompt}: "), theme.accent()),
            Span::styled(
                format!("{input}{}", if theme.ascii { "_" } else { "█" }),
                Style::default(),
            ),
        ]));
    }
    render_box(frame, theme, rect, title, lines);
}

fn render_box(
    frame: &mut Frame,
    theme: &Theme,
    rect: Rect,
    title: &str,
    lines: Vec<Line<'static>>,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.dim())
        .title(Span::styled(format!(" {title} "), theme.accent()));
    let paragraph = Paragraph::new(lines).block(block);
    // Clear the whole screen, not just the box: half a table showing through a
    // modal is what makes a TUI look unfinished.
    frame.render_widget(Clear, frame.area());
    frame.render_widget(paragraph, rect);
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width.saturating_sub(width)) / 2,
        y: area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    }
}
