//! Drawing. Structured Ratatui layouts and semantic widgets (`Tabs`, `Table`,
//! `Scrollbar`, `Block`, `Paragraph`) driven by pure formatting helpers.

use crate::app::{
    App, EgressFocus, EgressModal, LiveSort, NodeSort, Overlay, PortSort, Screen, UsageMetric,
    UsageSort, UsageStyle,
};
use crate::format::{self, NodeField, PortField, GAP, MARKER};
use crate::input::{InputField, PickerState};
use crate::model::{PortRow, ProbeRow};
use crate::theme::{Theme, Tone};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::symbols::{scrollbar, Marker};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Axis, Block, Borders, Cell, Chart, Clear, Dataset, GraphType, Paragraph, Row, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Table, TableState, Tabs, Wrap,
};
use ratatui::Frame;

const DETAIL_HEIGHT: u16 = 4;

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    app.width = area.width as usize;
    app.height = area.height as usize;
    app.clamp();

    let theme = app.theme;
    let width = app.width;

    let mut constraints = vec![
        Constraint::Length(1), // status header
        Constraint::Length(1), // navigation tabs / title
        Constraint::Length(1), // subtle rule separating chrome from content
    ];
    let has_banner = app.banner.is_some();
    if has_banner {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(1)); // main content
    let show_detail = app.detail_visible();
    if show_detail {
        constraints.push(Constraint::Length(DETAIL_HEIGHT));
    }
    constraints.push(Constraint::Length(1)); // bottom-anchored footer

    let chunks = Layout::vertical(constraints).split(area);
    let mut cursor = 0;

    let header_area = chunks[cursor];
    cursor += 1;
    let nav_area = chunks[cursor];
    cursor += 1;
    let rule_area = chunks[cursor];
    cursor += 1;
    let banner_area = if has_banner {
        let rect = chunks[cursor];
        cursor += 1;
        Some(rect)
    } else {
        None
    };
    let body_area = chunks[cursor];
    cursor += 1;
    let detail_area = if show_detail {
        let rect = chunks[cursor];
        cursor += 1;
        Some(rect)
    } else {
        None
    };
    let footer_area = chunks[cursor];

    // 1. Top status header with semantic color badges
    let header = maybe_ascii(header_line(app, &theme, width), theme.ascii);
    frame.render_widget(Paragraph::new(header), header_area);

    // 2. Navigation tabs (wide) or compact title strip (narrow)
    render_nav(frame, app, &theme, nav_area);

    // 2b. Subtle horizontal divider between navigation and screen content
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            theme.rule().repeat(rule_area.width as usize),
            theme.dim(),
        ))),
        rule_area,
    );

    // 3. Optional error/status banner
    if let (Some(rect), Some(banner)) = (banner_area, app.banner.as_deref()) {
        let line = maybe_ascii(
            Line::from(vec![
                Span::styled("  ! ", theme.bad()),
                Span::styled(
                    format::fit(banner, rect.width.saturating_sub(4) as usize, theme.ascii),
                    theme.warn(),
                ),
            ]),
            theme.ascii,
        );
        frame.render_widget(Paragraph::new(line), rect);
    }

    // 4. Screen body
    match app.screen {
        Screen::Ports => render_ports(frame, app, &theme, body_area),
        Screen::Nodes => render_nodes(frame, app, &theme, body_area),
        Screen::Check => render_check(frame, app, &theme, body_area),
        Screen::Lines => render_lines(frame, app, &theme, body_area),
        Screen::Secrets => render_secrets(frame, app, &theme, body_area),
        Screen::Live => render_live(frame, app, &theme, body_area),
        Screen::Usage => render_usage(frame, app, &theme, body_area),
        Screen::Logs => render_logs(frame, app, &theme, body_area),
        Screen::Settings => render_settings(frame, app, &theme, body_area),
        Screen::Firewall => render_firewall(frame, app, &theme, body_area),
    }

    // 5. Anchored detail pane on Ports
    if let Some(rect) = detail_area {
        render_detail(frame, app, &theme, rect);
    }

    // 6. Bottom-anchored footer / filter composer
    let footer = if let Overlay::Composer { input } = &app.overlay {
        composer_line(app, input, &theme, footer_area.width as usize)
    } else {
        key_line(app, &theme, footer_area.width as usize)
    };
    frame.render_widget(
        Paragraph::new(maybe_ascii(footer, theme.ascii)),
        footer_area,
    );

    // 7. Floating overlays on a clean canvas between top rule and footer
    if !matches!(app.overlay, Overlay::None | Overlay::Composer { .. }) {
        let canvas = Rect {
            x: area.x,
            y: rule_area.y.saturating_add(1),
            width: area.width,
            height: area.height.saturating_sub(rule_area.y.saturating_add(2)),
        };
        frame.render_widget(Clear, canvas);
        match &app.overlay {
            Overlay::Help => render_help(frame, &theme, canvas),
            Overlay::Palette { query, index } => {
                render_palette(frame, app, &theme, canvas, query, *index)
            }
            Overlay::Picker { state, .. } => render_picker(frame, &theme, canvas, state),
            Overlay::Confirm {
                title,
                lines,
                required_word,
                input,
                ..
            } => render_confirm(
                frame,
                &theme,
                canvas,
                title,
                lines,
                required_word.as_deref(),
                input,
            ),
            Overlay::Prompt {
                title,
                lines,
                prompt,
                input,
                ..
            } => render_prompt(frame, &theme, canvas, title, lines, prompt, input),
            Overlay::Egress(modal) => render_egress_modal(frame, &theme, canvas, modal),
            Overlay::Reveal { title, body } => render_reveal(frame, &theme, canvas, title, body),
            _ => {}
        }
    }

    // 8. Activity spinner in top-right corner when a background action runs
    if let Some(pending) = &app.pending {
        let spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"][app.spinner % 10];
        let glyph = if theme.ascii { "*" } else { spinner };
        let text = format!(" {glyph} {} ", pending.label);
        let text_len = text.chars().count() as u16;
        let x = area.width.saturating_sub(text_len);
        let rect = Rect {
            x,
            y: area.y,
            width: area.width.saturating_sub(x),
            height: 1,
        };
        frame.render_widget(Clear, rect);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(text, theme.accent()))),
            rect,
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
            '↓' | '▼' => out.push('v'),
            '↑' | '▲' => out.push('^'),
            '←' => out.push('<'),
            '→' => out.push('>'),
            '●' => out.push('*'),
            '•' => out.push('*'),
            '─' => out.push('-'),
            '│' | '┃' | '║' => out.push('|'),
            '┌' | '┐' | '└' | '┘' => out.push('+'),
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

fn maybe_ascii(mut line: Line<'static>, ascii: bool) -> Line<'static> {
    if ascii {
        for span in line.spans.iter_mut() {
            span.content = std::borrow::Cow::Owned(ascii_fold(&span.content));
        }
    }
    line
}

fn render_input_spans(input: &InputField, theme: &Theme, max_width: usize) -> Vec<Span<'static>> {
    let text_len = input.value.chars().count();
    if text_len + 1 > max_width && max_width > 2 {
        // Keep the tail around the cursor visible when input exceeds box width.
        let fitted = format::fit(input.text(), max_width.saturating_sub(1), theme.ascii);
        return vec![
            Span::raw(fitted),
            Span::styled(if theme.ascii { "_" } else { "█" }, theme.accent()),
        ];
    }
    let (before, under, after) = input.split_for_render();
    let mut spans = Vec::new();
    if !before.is_empty() {
        spans.push(Span::raw(before.to_string()));
    }
    match under {
        Some(ch) => spans.push(Span::styled(
            ch.to_string(),
            Style::default().add_modifier(Modifier::REVERSED),
        )),
        None => spans.push(Span::styled(
            if theme.ascii { "_" } else { "█" },
            theme.accent(),
        )),
    }
    if !after.is_empty() {
        spans.push(Span::raw(after.to_string()));
    }
    spans
}

fn render_scrollbar(frame: &mut Frame, theme: &Theme, area: Rect, total: usize, position: usize) {
    if area.height == 0 || total <= area.height as usize {
        return;
    }
    let symbols = if theme.ascii {
        scrollbar::Set {
            track: "|",
            thumb: "#",
            begin: "^",
            end: "v",
        }
    } else {
        scrollbar::VERTICAL
    };
    let mut state = ScrollbarState::new(total.saturating_sub(area.height as usize))
        .viewport_content_length(area.height as usize)
        .position(position.min(total.saturating_sub(1)));
    let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .symbols(symbols)
        .begin_symbol(None)
        .end_symbol(None)
        .track_style(theme.dim())
        .thumb_style(theme.accent());
    frame.render_stateful_widget(bar, area, &mut state);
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
    let sep = if theme.ascii { " | " } else { " · " };
    let version = if app.status.version.is_empty() {
        env!("CARGO_PKG_VERSION")
    } else {
        &app.status.version
    };

    let (engine_dot, engine_style) = if app.status.engine.running {
        (if theme.ascii { "* up" } else { "● up" }, theme.ok())
    } else {
        (if theme.ascii { "* down" } else { "● down" }, theme.bad())
    };

    let mut segments: Vec<(String, Style)> = vec![
        (format!("relayd {version}"), theme.strong()),
        (format!("engine {engine_dot}"), engine_style),
        (format!("{} ports", app.status.slots), theme.dim()),
        (format!("{} nodes", app.status.nodes), theme.dim()),
    ];

    let mut optional: Vec<(String, Style)> = Vec::new();
    if let Some(mem) = app.status.memory_mb {
        let style = if mem >= 400.0 {
            theme.bad()
        } else if mem >= 300.0 {
            theme.warn()
        } else {
            theme.dim()
        };
        optional.push((format!("{mem:.0}M RAM"), style));
    }
    optional.push((format!("{} tunnels", app.status.front.tunnels), theme.dim()));
    let rejected = app.status.effective_rejected();
    if rejected > 0 {
        optional.push((format!("{rejected} refused"), theme.warn()));
    }
    if app.status.uptime_s > 0 {
        optional.push((
            format!("up {}", format::age(app.status.uptime_s as i64)),
            theme.dim(),
        ));
    }
    let username = app.status.effective_username();
    if !username.is_empty() {
        optional.push((format!("user {username}"), theme.dim()));
    }

    let toast = app.active_toast();
    let toast_reserve = toast
        .as_ref()
        .map(|(text, _)| text.chars().count().min(width / 3) + 3)
        .unwrap_or(0);
    let left_budget = width.saturating_sub(toast_reserve + 1);

    let total_len = |base: &[(String, Style)], extra: &[(String, Style)]| -> usize {
        let count = base.len() + extra.len();
        let text: usize = base
            .iter()
            .chain(extra.iter())
            .map(|(s, _)| s.chars().count())
            .sum();
        1 + text + count.saturating_sub(1) * sep.chars().count()
    };

    while total_len(&segments, &optional) > left_budget && !optional.is_empty() {
        optional.pop();
    }
    segments.extend(optional);

    let mut spans = vec![Span::raw(" ")];
    let mut left_len = 1usize;
    for (idx, (text, style)) in segments.into_iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(sep, theme.dim()));
            left_len += sep.chars().count();
        }
        left_len += text.chars().count();
        spans.push(Span::styled(text, style));
    }

    if let Some((text, tone)) = toast {
        let room = width.saturating_sub(left_len + 2);
        let fitted = format::fit(&text, room, theme.ascii);
        let pad = width.saturating_sub(left_len + fitted.chars().count() + 1);
        let style = match tone {
            Tone::Ok => theme.ok(),
            Tone::Warn => theme.warn(),
            Tone::Bad => theme.bad(),
        };
        spans.push(Span::raw(" ".repeat(pad)));
        spans.push(Span::styled(fitted, style));
    }

    Line::from(spans)
}

fn render_nav(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let width = area.width as usize;
    if width >= 92 {
        let compact = width < 108;
        let titles: Vec<Line> = Screen::ALL
            .iter()
            .map(|screen| {
                let num = screen.nav_key().to_string();
                let name = if compact {
                    screen.short_label()
                } else {
                    screen.label()
                };
                let active = *screen == app.screen;
                if active {
                    Line::from(vec![
                        Span::styled(num, theme.accent().add_modifier(Modifier::BOLD)),
                        Span::styled(
                            format!(" {name}"),
                            theme.accent().add_modifier(Modifier::BOLD),
                        ),
                    ])
                } else {
                    Line::from(vec![
                        Span::styled(num, theme.dim()),
                        Span::styled(format!(" {name}"), theme.dim()),
                    ])
                }
            })
            .collect();
        let divider = if width >= 98 {
            if theme.ascii {
                " | "
            } else {
                " · "
            }
        } else {
            " "
        };
        let inset = Rect {
            x: area.x.saturating_add(1),
            y: area.y,
            width: area.width.saturating_sub(1),
            height: area.height,
        };
        let tabs = Tabs::new(titles)
            .select(app.screen.index())
            .divider(Span::styled(divider, theme.dim()))
            .padding("", "");
        frame.render_widget(tabs, inset);
        return;
    }

    let sep = if theme.ascii { ">" } else { "›" };
    let left = format!(
        " relayd {sep} {} [{}/{}]",
        app.screen.label(),
        app.screen.index() + 1,
        Screen::ALL.len()
    );
    let left_len = left.chars().count();
    let room = width.saturating_sub(left_len + 2);
    let right = format::fit(app.screen.title(), room, theme.ascii);
    let pad = width.saturating_sub(left_len + right.chars().count() + 1);
    let line = maybe_ascii(
        Line::from(vec![
            Span::styled(left, theme.strong()),
            Span::raw(" ".repeat(pad)),
            Span::styled(right, theme.dim()),
        ]),
        theme.ascii,
    );
    frame.render_widget(Paragraph::new(line), area);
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
    let node = width.saturating_sub(MARKER + gaps + fixed + 1).max(6);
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

fn port_header_label(field: PortField, sort: PortSort, ascii: bool) -> String {
    let base = field.label();
    let arrow = match (field, sort) {
        (PortField::Lat, PortSort::Latency) => Some(if ascii { "^" } else { "▲" }),
        (PortField::State, PortSort::Health) => Some(if ascii { "v" } else { "▼" }),
        (PortField::Live, PortSort::Sessions) => Some(if ascii { "v" } else { "▼" }),
        (PortField::Tier, PortSort::Tier) => Some(if ascii { "^" } else { "▲" }),
        _ => None,
    };
    match arrow {
        Some(mark) => format!("{base}{mark}"),
        None => base.to_string(),
    }
}

fn render_ports(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let rows_data = app.filtered_ports();
    if rows_data.is_empty() {
        let msg = if app.banner.is_some() {
            "  daemon unreachable — press R to retry or check: systemctl status relayd"
        } else if app.filter.is_empty() {
            "  no ports assigned yet — press a to bind one"
        } else {
            "  no port matches the filter (press esc to clear)"
        };
        frame.render_widget(
            Paragraph::new(maybe_ascii(
                Line::from(Span::styled(msg, theme.dim())),
                theme.ascii,
            )),
            area,
        );
        return;
    }

    let width = area.width as usize;
    let fields = format::port_columns(width);
    let widths = port_widths(&fields, width);

    let header_cells: Vec<Cell> = fields
        .iter()
        .zip(widths.iter())
        .map(|(field, w)| {
            let label = port_header_label(*field, app.port_sort, theme.ascii);
            let is_sorted = matches!(
                (*field, app.port_sort),
                (PortField::Lat, PortSort::Latency)
                    | (PortField::State, PortSort::Health)
                    | (PortField::Live, PortSort::Sessions)
                    | (PortField::Tier, PortSort::Tier)
            );
            let style = if is_sorted {
                theme.accent()
            } else {
                theme.dim()
            };
            let line = if matches!(field, PortField::Lat | PortField::Live) {
                Line::from(Span::styled(label, style)).alignment(Alignment::Right)
            } else {
                Line::from(Span::styled(format::fit(&label, *w, theme.ascii), style))
            };
            Cell::from(line)
        })
        .collect();

    let header = Row::new(header_cells).height(1);

    let table_rows: Vec<Row> = rows_data
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let selected = index == app.selected;
            let cells: Vec<Cell> = fields
                .iter()
                .zip(widths.iter())
                .map(|(field, col_w)| port_cell(theme, row, *field, *col_w, selected))
                .collect();
            Row::new(cells).height(1)
        })
        .collect();

    let col_constraints: Vec<Constraint> = widths
        .iter()
        .map(|w| Constraint::Length(*w as u16))
        .collect();

    let table = Table::new(table_rows, col_constraints)
        .header(header)
        .column_spacing(GAP as u16)
        .highlight_symbol(Span::styled(theme.marker(), theme.accent()))
        .row_highlight_style(theme.selected_row());

    let mut state = TableState::default().with_selected(Some(app.selected));
    *state.offset_mut() = app.offset;

    let inner = Rect {
        x: area.x,
        y: area.y,
        width: area.width.saturating_sub(1),
        height: area.height,
    };
    frame.render_stateful_widget(table, inner, &mut state);
    let body_rect = Rect {
        x: area.x,
        y: area.y.saturating_add(1),
        width: area.width,
        height: area.height.saturating_sub(1),
    };
    render_scrollbar(frame, theme, body_rect, rows_data.len(), app.offset);
}

fn port_cell(
    theme: &Theme,
    row: &PortRow,
    field: PortField,
    width: usize,
    selected: bool,
) -> Cell<'static> {
    let text = format::port_value(row, field, theme.ascii);
    match field {
        PortField::State => {
            let style = state_style(theme, row.healthy, row.bound);
            let (dot, _) = theme.dot(tone_for(row.healthy, row.bound));
            let word: String = text.chars().skip(1).collect();
            let fitted = format::fit(&word, width.saturating_sub(1), theme.ascii);
            Cell::from(maybe_ascii(
                Line::from(vec![
                    Span::styled(dot.to_string(), style),
                    Span::raw(fitted),
                ]),
                theme.ascii,
            ))
        }
        PortField::Port => Cell::from(Line::from(Span::styled(
            format::fit(&text, width, theme.ascii),
            if selected {
                theme.accent()
            } else {
                Style::default()
            },
        ))),
        PortField::Node => Cell::from(Line::from(Span::styled(
            format::fit(&text, width, theme.ascii),
            if selected {
                theme.strong()
            } else {
                Style::default()
            },
        ))),
        PortField::Lat | PortField::Live => Cell::from(
            Line::from(Span::raw(format::fit(&text, width, theme.ascii)))
                .alignment(Alignment::Right),
        ),
        PortField::Path => {
            let style = match row.chain_ok {
                Some(true) => theme.ok(),
                Some(false) => theme.bad(),
                None => theme.dim(),
            };
            Cell::from(Line::from(Span::styled(
                format::fit(&text, width, theme.ascii),
                style,
            )))
        }
        _ => Cell::from(Line::from(Span::raw(format::fit(
            &text,
            width,
            theme.ascii,
        )))),
    }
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

fn tone_for(healthy: bool, bound: bool) -> Tone {
    if !bound {
        Tone::Warn
    } else if healthy {
        Tone::Ok
    } else {
        Tone::Bad
    }
}

fn render_detail(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let block = Block::default()
        .borders(Borders::TOP)
        .border_set(theme.border_set())
        .border_style(theme.dim());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let width = inner.width as usize;
    let lines = match app.selected_port() {
        None => vec![Line::from(Span::styled("  nothing selected", theme.dim()))],
        Some(row) => {
            let path = match row.chain_ok {
                None => "-".to_string(),
                Some(true) => format!("pass {}", format::latency(row.chain_ms)),
                Some(false) => "fail".to_string(),
            };
            let mut head = format!("{} · {}", row.node, row.tier);
            if !row.scheme.is_empty() && row.scheme != row.tier {
                head.push_str(&format!(" · {}", row.scheme));
            }
            if row.pinned {
                head.push_str(" · pinned");
            }
            let fmt_line = |text: String, style: Style| {
                maybe_ascii(
                    Line::from(Span::styled(
                        format!(
                            "  {}",
                            format::fit(&text, width.saturating_sub(2), theme.ascii)
                        ),
                        style,
                    )),
                    theme.ascii,
                )
            };
            vec![
                fmt_line(head, theme.strong()),
                fmt_line(
                    format!(
                        "exit {} · path {} · engine port {} · {} live",
                        if row.exit_ip.is_empty() {
                            "-"
                        } else {
                            &row.exit_ip
                        },
                        path,
                        row.socks_port,
                        row.tunnels
                    ),
                    theme.dim(),
                ),
                fmt_line(
                    format!(
                        "backups  {}",
                        if row.backups.is_empty() {
                            "none".to_string()
                        } else {
                            row.backups.join("  ")
                        }
                    ),
                    theme.dim(),
                ),
            ]
        }
    };
    frame.render_widget(Paragraph::new(lines), inner);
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
    let node = width.saturating_sub(MARKER + gaps + fixed + 1).max(8);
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

fn node_header_label(field: NodeField, sort: NodeSort, ascii: bool) -> (String, bool) {
    let base = field.label();
    let arrow = match (field, sort) {
        (NodeField::Score, NodeSort::Score) => Some(if ascii { "v" } else { "▼" }),
        (NodeField::Lat, NodeSort::Latency) => Some(if ascii { "^" } else { "▲" }),
        (NodeField::State, NodeSort::State) => Some(if ascii { "^" } else { "▲" }),
        (NodeField::Tier, NodeSort::Tier) => Some(if ascii { "^" } else { "▲" }),
        _ => None,
    };
    match arrow {
        Some(mark) => (format!("{base}{mark}"), true),
        None => (base.to_string(), false),
    }
}

fn render_nodes(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(area);
    let rows_data = app.filtered_nodes();
    let info = format!(
        "  {}/{} · tier: {} · sort: {} · filter: {}",
        if rows_data.is_empty() {
            0
        } else {
            app.selected + 1
        },
        rows_data.len(),
        app.tier_filter.unwrap_or("all"),
        app.node_sort.label(),
        if app.filter.is_empty() {
            "none"
        } else {
            &app.filter
        }
    );
    frame.render_widget(
        Paragraph::new(maybe_ascii(
            Line::from(Span::styled(info, theme.dim())),
            theme.ascii,
        )),
        chunks[0],
    );

    if rows_data.is_empty() {
        let msg = if app.nodes.is_empty() {
            "  inventory is empty — press i to import or u to add a URI"
        } else {
            "  no node matches the filter (press esc to clear)"
        };
        frame.render_widget(
            Paragraph::new(maybe_ascii(
                Line::from(Span::styled(msg, theme.dim())),
                theme.ascii,
            )),
            chunks[1],
        );
        return;
    }

    let width = chunks[1].width as usize;
    let fields = format::node_columns(width);
    let widths = node_widths(&fields, width);

    let header_cells: Vec<Cell> = fields
        .iter()
        .zip(widths.iter())
        .map(|(field, w)| {
            let (label, sorted) = node_header_label(*field, app.node_sort, theme.ascii);
            let style = if sorted { theme.accent() } else { theme.dim() };
            let line = if matches!(field, NodeField::Lat | NodeField::Score) {
                Line::from(Span::styled(label, style)).alignment(Alignment::Right)
            } else {
                Line::from(Span::styled(format::fit(&label, *w, theme.ascii), style))
            };
            Cell::from(line)
        })
        .collect();

    let table_rows: Vec<Row> = rows_data
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let selected = index == app.selected;
            let cells: Vec<Cell> = fields
                .iter()
                .zip(widths.iter())
                .map(|(field, col_w)| {
                    let text = format::node_value(row, *field);
                    let fitted = format::fit(&text, *col_w, theme.ascii);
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
                    if matches!(field, NodeField::Lat | NodeField::Score) {
                        Cell::from(
                            Line::from(Span::styled(fitted, style)).alignment(Alignment::Right),
                        )
                    } else {
                        Cell::from(Line::from(Span::styled(fitted, style)))
                    }
                })
                .collect();
            Row::new(cells).height(1)
        })
        .collect();

    let col_constraints: Vec<Constraint> = widths
        .iter()
        .map(|w| Constraint::Length(*w as u16))
        .collect();

    let table = Table::new(table_rows, col_constraints)
        .header(Row::new(header_cells).height(1))
        .column_spacing(GAP as u16)
        .highlight_symbol(Span::styled(theme.marker(), theme.accent()))
        .row_highlight_style(theme.selected_row());

    let mut state = TableState::default().with_selected(Some(app.selected));
    *state.offset_mut() = app.offset;

    let inner = Rect {
        x: chunks[1].x,
        y: chunks[1].y,
        width: chunks[1].width.saturating_sub(1),
        height: chunks[1].height,
    };
    frame.render_stateful_widget(table, inner, &mut state);
    let body_rect = Rect {
        x: chunks[1].x,
        y: chunks[1].y.saturating_add(1),
        width: chunks[1].width,
        height: chunks[1].height.saturating_sub(1),
    };
    render_scrollbar(frame, theme, body_rect, rows_data.len(), app.offset);
}

// --------------------------------------------------------------------------- //
// Check
// --------------------------------------------------------------------------- //

fn render_check(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    if app.check.is_empty() {
        frame.render_widget(
            Paragraph::new(maybe_ascii(
                Line::from(Span::styled(
                    "  l — liveness of every port      c — the whole public path",
                    theme.dim(),
                )),
                theme.ascii,
            )),
            area,
        );
        return;
    }

    let chunks = Layout::vertical([Constraint::Min(1), Constraint::Length(2)]).split(area);
    let width = chunks[0].width as usize;
    let height = chunks[0].height as usize;

    let columns = if width >= 90 {
        3
    } else if width >= 60 {
        2
    } else {
        1
    };
    let cell = width / columns;
    let per_column = app.check.len().div_ceil(columns);
    let visible = per_column.min(height.max(1));

    let mut grid_lines = Vec::with_capacity(visible);
    for line in 0..visible {
        let mut spans = Vec::new();
        for column in 0..columns {
            let index = column * per_column + line;
            let Some((port, row, chain)) = app.check.get(index) else {
                continue;
            };
            let selected = index == app.selected;
            spans.extend(check_cells(theme, *port, row, *chain, cell, selected));
        }
        grid_lines.push(maybe_ascii(Line::from(spans), theme.ascii));
    }
    frame.render_widget(Paragraph::new(grid_lines), chunks[0]);

    let failed = app.check.iter().filter(|(_, row, _)| !row.ok).count();
    let (summary, style) = if failed == 0 {
        (
            format!(
                "  {} ports · all passed · enter for detail",
                app.check.len()
            ),
            theme.ok(),
        )
    } else {
        (
            format!(
                "  {} ports · {} failed · enter on a port to read full error",
                app.check.len(),
                failed
            ),
            theme.bad(),
        )
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(""),
            maybe_ascii(Line::from(Span::styled(summary, style)), theme.ascii),
        ]),
        chunks[1],
    );
}

fn check_cells(
    theme: &Theme,
    port: u16,
    row: &ProbeRow,
    chain: bool,
    cell: usize,
    selected: bool,
) -> Vec<Span<'static>> {
    let marker = if selected { theme.marker() } else { "  " };
    let verdict = if row.ok { "ok  " } else { "FAIL" };
    let detail = if row.ok {
        if chain {
            format::latency(row.ms)
        } else {
            format::latency(row.latency_ms)
        }
    } else if row.error.is_empty() {
        format!(
            "HTTP {}",
            row.status
                .map(|value| value.to_string())
                .unwrap_or_default()
        )
    } else {
        row.error.clone()
    };
    let room = cell.saturating_sub(14);
    vec![
        Span::styled(marker.to_string(), theme.accent()),
        Span::styled(
            format!("{port:<5}"),
            if selected {
                theme.accent().add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            },
        ),
        Span::styled(
            format!("{verdict:<4} "),
            if row.ok { theme.ok() } else { theme.bad() },
        ),
        Span::styled(
            format::pad(&format::fit(&detail, room, theme.ascii), room, theme.ascii),
            if row.ok { theme.dim() } else { theme.bad() },
        ),
    ]
}

// --------------------------------------------------------------------------- //
// Lines / secrets / live / logs / settings / firewall
// --------------------------------------------------------------------------- //

fn render_lines(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let rows_data = app.filtered_lines();
    if rows_data.is_empty() {
        let msg = if app.lines.is_empty() {
            "  no lines; assign a port and set public_host first"
        } else {
            "  no line matches the filter (press esc to clear)"
        };
        frame.render_widget(
            Paragraph::new(maybe_ascii(
                Line::from(Span::styled(msg, theme.dim())),
                theme.ascii,
            )),
            area,
        );
        return;
    }

    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(area);
    let mode = if app.secrets_visible {
        "visible (v to mask)"
    } else {
        "masked (v to show)"
    };
    let info = format!(
        "  {}/{} rows · {mode} · y copy · w save 0600",
        app.selected + 1,
        rows_data.len()
    );
    frame.render_widget(
        Paragraph::new(maybe_ascii(
            Line::from(Span::styled(info, theme.dim())),
            theme.ascii,
        )),
        chunks[0],
    );

    let avail = chunks[1].width.saturating_sub(MARKER as u16 + 2) as usize;
    let table_rows: Vec<Row> = rows_data
        .iter()
        .enumerate()
        .map(|(index, line)| {
            let shown = if app.secrets_visible {
                line.clone()
            } else {
                format::mask_line(line, theme.ascii)
            };
            let style = if index == app.selected {
                theme.strong()
            } else {
                Style::default()
            };
            Row::new(vec![Cell::from(Line::from(Span::styled(
                format::fit(&shown, avail, theme.ascii),
                style,
            )))])
            .height(1)
        })
        .collect();

    let table = Table::new(table_rows, [Constraint::Fill(1)])
        .highlight_symbol(Span::styled(theme.marker(), theme.accent()))
        .row_highlight_style(theme.selected_row());

    let mut state = TableState::default().with_selected(Some(app.selected));
    *state.offset_mut() = app.offset;

    let inner = Rect {
        x: chunks[1].x,
        y: chunks[1].y,
        width: chunks[1].width.saturating_sub(1),
        height: chunks[1].height,
    };
    frame.render_stateful_widget(table, inner, &mut state);
    render_scrollbar(frame, theme, chunks[1], rows_data.len(), app.offset);
}

fn render_secrets(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(area);
    let mut info = format!("  user {}", app.secrets.username);
    if app.secrets.legacy_grace_s > 0 {
        info.push_str(&format!(
            " · legacy shared secret accepted for {}",
            format::age(app.secrets.legacy_grace_s)
        ));
    }
    frame.render_widget(
        Paragraph::new(maybe_ascii(
            Line::from(Span::styled(info, theme.dim())),
            theme.ascii,
        )),
        chunks[0],
    );

    if app.secrets.ports.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "  no ports assigned yet",
                theme.dim(),
            ))),
            chunks[1],
        );
        return;
    }

    let header = Row::new(vec![
        Cell::from(Span::styled("PORT", theme.dim())),
        Cell::from(Span::styled("AGE", theme.dim())),
        Cell::from(Span::styled("OLD VALID", theme.dim())),
        Cell::from(Span::styled("STATE", theme.dim())),
    ])
    .height(1);

    let table_rows: Vec<Row> = app
        .secrets
        .ports
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let selected = index == app.selected;
            let age = row.age_s.map(format::age).unwrap_or_else(|| "-".into());
            let grace = if row.grace_s > 0 {
                format::age(row.grace_s)
            } else {
                "-".into()
            };
            let state_text = if row.configured { "set" } else { "MISSING" };
            let state_style = if row.configured {
                theme.ok()
            } else {
                theme.bad()
            };
            Row::new(vec![
                Cell::from(Span::styled(
                    row.port.to_string(),
                    if selected {
                        theme.accent()
                    } else {
                        Style::default()
                    },
                )),
                Cell::from(age),
                Cell::from(Span::styled(
                    grace,
                    if row.grace_s > 0 {
                        theme.warn()
                    } else {
                        theme.dim()
                    },
                )),
                Cell::from(Span::styled(state_text, state_style)),
            ])
            .height(1)
        })
        .collect();

    let table = Table::new(
        table_rows,
        [
            Constraint::Length(5),
            Constraint::Length(9),
            Constraint::Length(10),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .column_spacing(GAP as u16)
    .highlight_symbol(Span::styled(theme.marker(), theme.accent()))
    .row_highlight_style(theme.selected_row());

    let mut state = TableState::default().with_selected(Some(app.selected));
    *state.offset_mut() = app.offset;

    let inner = Rect {
        x: chunks[1].x,
        y: chunks[1].y,
        width: chunks[1].width.saturating_sub(1),
        height: chunks[1].height,
    };
    frame.render_stateful_widget(table, inner, &mut state);
    let body_rect = Rect {
        x: chunks[1].x,
        y: chunks[1].y.saturating_add(1),
        width: chunks[1].width,
        height: chunks[1].height.saturating_sub(1),
    };
    render_scrollbar(frame, theme, body_rect, app.secrets.ports.len(), app.offset);
}

fn live_widths(width: usize) -> (usize, usize) {
    let fixed = MARKER + 5 + 8 + 8 + 4 * GAP + 1;
    let spare = width.saturating_sub(fixed);
    let name = (spare * 2 / 5).max(8);
    let destination = spare.saturating_sub(name).max(10);
    (name, destination)
}

fn render_live(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    if !app.live.available {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "  engine is not running",
                theme.warn(),
            ))),
            area,
        );
        return;
    }

    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(area);
    let dl_rate = app
        .dl_rate_bps
        .map(|bps| format!(" ({}/s)", format::human_bytes(bps)))
        .unwrap_or_default();
    let ul_rate = app
        .ul_rate_bps
        .map(|bps| format!(" ({}/s)", format::human_bytes(bps)))
        .unwrap_or_default();
    let mut engine_meta = String::new();
    if app.status.engine.outbounds > 0 {
        engine_meta.push_str(&format!(" · {} outbounds", app.status.engine.outbounds));
    }
    if let Some(rss) = app.status.engine.rss_mb {
        engine_meta.push_str(&format!(" · engine {rss:.0}M"));
    }
    if let Some(fds) = app.status.engine.open_fds {
        engine_meta.push_str(&format!(" ({fds} fds)"));
    }
    let mut spans = vec![Span::styled(
        format!(
            "  ↓ {}{dl_rate}   ↑ {}{ul_rate} · sort: {}{engine_meta}",
            format::human_bytes(app.live.download),
            format::human_bytes(app.live.upload),
            app.live_sort.label(),
        ),
        theme.dim(),
    )];
    if app.paused {
        spans.push(Span::styled("   PAUSED", theme.warn()));
    }
    let hidden_probes = app.hidden_probe_count();
    if hidden_probes > 0 {
        spans.push(Span::styled(
            format!(" · {hidden_probes} probes hidden"),
            theme.dim(),
        ));
    } else if app.show_probes {
        spans.push(Span::styled(" · probes shown", theme.accent()));
    }
    frame.render_widget(
        Paragraph::new(maybe_ascii(Line::from(spans), theme.ascii)),
        chunks[0],
    );

    let rows_data = app.sorted_live();
    if rows_data.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled("  no active tunnels", theme.dim()))),
            chunks[1],
        );
        return;
    }

    let width = chunks[1].width as usize;
    let (name_w, dest_w) = live_widths(width);
    let arrow = if theme.ascii { "v" } else { "▼" };
    let down_hdr = if app.live_sort == LiveSort::Download {
        Span::styled(format!("DOWN{arrow}"), theme.accent())
    } else {
        Span::styled("DOWN", theme.dim())
    };
    let up_hdr = if app.live_sort == LiveSort::Upload {
        Span::styled(format!("UP{arrow}"), theme.accent())
    } else {
        Span::styled("UP", theme.dim())
    };
    let port_hdr = if app.live_sort == LiveSort::Port {
        Span::styled("PORT", theme.accent())
    } else {
        Span::styled("PORT", theme.dim())
    };

    let header = Row::new(vec![
        Cell::from(port_hdr),
        Cell::from(Span::styled("NODE", theme.dim())),
        Cell::from(Span::styled("DESTINATION", theme.dim())),
        Cell::from(Line::from(down_hdr).alignment(Alignment::Right)),
        Cell::from(Line::from(up_hdr).alignment(Alignment::Right)),
    ])
    .height(1);

    let table_rows: Vec<Row> = rows_data
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let selected = index == app.selected;
            let port = row
                .port
                .map(|port| port.to_string())
                .unwrap_or_else(|| "?".into());
            let destination = if row.host.is_empty() {
                row.destination.as_str()
            } else {
                row.host.as_str()
            };
            Row::new(vec![
                Cell::from(Span::styled(
                    port,
                    if selected {
                        theme.accent()
                    } else {
                        Style::default()
                    },
                )),
                Cell::from(format::fit(&row.node, name_w, theme.ascii)),
                Cell::from(format::fit(destination, dest_w, theme.ascii)),
                Cell::from(
                    Line::from(format::human_bytes(row.download)).alignment(Alignment::Right),
                ),
                Cell::from(Line::from(format::human_bytes(row.upload)).alignment(Alignment::Right)),
            ])
            .height(1)
        })
        .collect();

    let table = Table::new(
        table_rows,
        [
            Constraint::Length(5),
            Constraint::Length(name_w as u16),
            Constraint::Length(dest_w as u16),
            Constraint::Length(8),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .column_spacing(GAP as u16)
    .highlight_symbol(Span::styled(theme.marker(), theme.accent()))
    .row_highlight_style(theme.selected_row());

    let mut state = TableState::default().with_selected(Some(app.selected));
    *state.offset_mut() = app.offset;

    let inner = Rect {
        x: chunks[1].x,
        y: chunks[1].y,
        width: chunks[1].width.saturating_sub(1),
        height: chunks[1].height,
    };
    frame.render_stateful_widget(table, inner, &mut state);
    let body_rect = Rect {
        x: chunks[1].x,
        y: chunks[1].y.saturating_add(1),
        width: chunks[1].width,
        height: chunks[1].height.saturating_sub(1),
    };
    render_scrollbar(frame, theme, body_rect, rows_data.len(), app.offset);
}

// --------------------------------------------------------------------------- //
// Usage (mirrored area chart + Braille line chart + per-proxy breakdown)
// --------------------------------------------------------------------------- //

fn resample_max(values: &[u64], width: usize) -> Vec<u64> {
    if width == 0 {
        return Vec::new();
    }
    if values.is_empty() {
        return vec![0; width];
    }
    let n = values.len();
    let mut out = Vec::with_capacity(width);
    for col in 0..width {
        let start = (col * n) / width;
        let end = (((col + 1) * n) / width).max(start + 1).min(n);
        let peak = values[start..end].iter().copied().max().unwrap_or(0);
        out.push(peak);
    }
    out
}

fn sparkline_str(values: &[u64], width: usize, ascii: bool) -> String {
    let glyphs: &[char] = if ascii {
        &['_', '.', ':', '-', '=', '+', '*', '#']
    } else {
        &['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█']
    };
    let bins = resample_max(values, width);
    let max_val = bins.iter().copied().max().unwrap_or(0);
    let mut out = String::with_capacity(width * 3);
    for v in bins {
        if max_val == 0 || v == 0 {
            out.push(glyphs[0]);
        } else {
            let idx = (((v as f64 / max_val as f64) * (glyphs.len() - 1) as f64).round() as usize)
                .min(glyphs.len() - 1);
            out.push(glyphs[idx]);
        }
    }
    out
}

fn share_bar_str(part: u64, total: u64, width: usize, ascii: bool) -> String {
    if width == 0 {
        return String::new();
    }
    let (full, empty) = if ascii { ('#', '-') } else { ('█', '░') };
    let filled = if total == 0 || part == 0 {
        0
    } else {
        (((part as f64 / total as f64) * width as f64).round() as usize).clamp(1, width)
    };
    let mut out = String::with_capacity(width * 3);
    for _ in 0..filled {
        out.push(full);
    }
    for _ in filled..width {
        out.push(empty);
    }
    out
}

fn fmt_rate(bps: u64) -> String {
    format!("{}/s", format::human_bytes(bps))
}

fn render_usage(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let chart_h = app.usage_chart_height() as u16;
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(chart_h),
        Constraint::Min(3),
    ])
    .split(area);

    let rows_data = app.filtered_usage_ports();
    let scope_label = match app.selected_usage_port() {
        Some(row) => {
            if row.node.is_empty() {
                format!("port {}", row.port)
            } else {
                format!("port {} ({})", row.port, row.node)
            }
        }
        None => {
            if app.filter.is_empty() {
                format!("ALL ({} ports)", rows_data.len())
            } else {
                format!("ALL filtered ({} ports)", rows_data.len())
            }
        }
    };

    let t = &app.usage.totals;
    let summary = format!(
        "  scope: {scope_label} · {} · ↓ {} ({}) · ↑ {} ({}) · {} 502s",
        app.usage_window.as_str(),
        format::human_bytes(t.down),
        fmt_rate(t.rate_down),
        format::human_bytes(t.up),
        fmt_rate(t.rate_up),
        t.errors_502,
    );
    frame.render_widget(
        Paragraph::new(maybe_ascii(
            Line::from(Span::styled(
                format::fit(&summary, chunks[0].width as usize, theme.ascii),
                theme.dim(),
            )),
            theme.ascii,
        )),
        chunks[0],
    );

    match app.usage_style {
        UsageStyle::Mirrored => render_mirrored_chart(frame, app, theme, chunks[1]),
        UsageStyle::Braille => render_braille_chart(frame, app, theme, chunks[1]),
    }

    render_usage_table(frame, app, theme, chunks[2], &rows_data);
}

fn render_mirrored_chart(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let win = app.usage_window.as_str();
    let title = match app.usage_metric {
        UsageMetric::Throughput => format!(" throughput · mirrored ({win} · down ↑  up ↓) "),
        UsageMetric::Tunnels => format!(" active tunnels · area ({win}) "),
        UsageMetric::Errors502 => format!(" 502 errors · area ({win}) "),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(theme.border_set())
        .border_style(theme.dim())
        .title(Span::styled(
            if theme.ascii {
                ascii_fold(&title)
            } else {
                title
            },
            theme.strong(),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width < 16 || inner.height < 3 {
        return;
    }

    let axis_w: usize = 9;
    let plot_w = (inner.width as usize).saturating_sub(axis_w + 1);
    let plot_rows = (inner.height as usize).saturating_sub(1);
    if plot_w == 0 || plot_rows == 0 {
        return;
    }

    let up_glyphs: &[char] = if theme.ascii {
        &[' ', '.', ':', '+', '#']
    } else {
        &[' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█']
    };
    let dn_glyphs: &[char] = if theme.ascii {
        &[' ', '.', ':', '+', '#']
    } else {
        &[' ', '⠉', '⠛', '⠿', '⣿']
    };

    let mut lines: Vec<Line<'static>> = Vec::with_capacity(inner.height as usize);
    let sep_v = if theme.ascii { "|" } else { "│" };
    let sep_cross = if theme.ascii { "+" } else { "┼" };
    let sep_h = if theme.ascii { "-" } else { "─" };

    match app.usage_metric {
        UsageMetric::Throughput if plot_rows >= 3 => {
            let up_rows = (plot_rows - 1) / 2;
            let dn_rows = plot_rows - 1 - up_rows;
            let down_bins = resample_max(&app.usage.series.down_bps, plot_w);
            let up_bins = resample_max(&app.usage.series.up_bps, plot_w);
            let max_down = down_bins.iter().copied().max().unwrap_or(0).max(1);
            let max_up = up_bins.iter().copied().max().unwrap_or(0).max(1);

            for r in 0..up_rows {
                let band_low = (up_rows - 1 - r) as f64 / up_rows as f64;
                let band_span = 1.0 / up_rows as f64;
                let label = if r == 0 {
                    format!("{:>8} ", format!("↓{}", format::human_bytes(max_down)))
                } else {
                    " ".repeat(axis_w)
                };
                let mut row_str = String::with_capacity(plot_w * 3);
                for &val in &down_bins {
                    let norm = val as f64 / max_down as f64;
                    let fill = ((norm - band_low) / band_span).clamp(0.0, 1.0);
                    let idx = (fill * (up_glyphs.len() - 1) as f64).round() as usize;
                    row_str.push(up_glyphs[idx.min(up_glyphs.len() - 1)]);
                }
                lines.push(maybe_ascii(
                    Line::from(vec![
                        Span::styled(label, theme.ok()),
                        Span::styled(sep_v, theme.dim()),
                        Span::styled(row_str, theme.ok()),
                    ]),
                    theme.ascii,
                ));
            }

            lines.push(maybe_ascii(
                Line::from(vec![
                    Span::styled(format!("{:>8} ", "0B/s"), theme.dim()),
                    Span::styled(sep_cross, theme.dim()),
                    Span::styled(sep_h.repeat(plot_w), theme.dim()),
                ]),
                theme.ascii,
            ));

            for r in 0..dn_rows {
                let band_low = r as f64 / dn_rows as f64;
                let band_span = 1.0 / dn_rows as f64;
                let label = if r + 1 == dn_rows {
                    format!("{:>8} ", format!("↑{}", format::human_bytes(max_up)))
                } else {
                    " ".repeat(axis_w)
                };
                let mut row_str = String::with_capacity(plot_w * 3);
                for &val in &up_bins {
                    let norm = val as f64 / max_up as f64;
                    let fill = ((norm - band_low) / band_span).clamp(0.0, 1.0);
                    let idx = (fill * (dn_glyphs.len() - 1) as f64).round() as usize;
                    row_str.push(dn_glyphs[idx.min(dn_glyphs.len() - 1)]);
                }
                lines.push(maybe_ascii(
                    Line::from(vec![
                        Span::styled(label, theme.warn()),
                        Span::styled(sep_v, theme.dim()),
                        Span::styled(row_str, theme.warn()),
                    ]),
                    theme.ascii,
                ));
            }
        }
        _ => {
            let (raw, style, unit) = match app.usage_metric {
                UsageMetric::Throughput => (&app.usage.series.down_bps, theme.ok(), "B/s"),
                UsageMetric::Tunnels => (&app.usage.series.tunnels, theme.accent(), ""),
                UsageMetric::Errors502 => (&app.usage.series.errors_502, theme.bad(), ""),
            };
            let bins = resample_max(raw, plot_w);
            let max_val = bins.iter().copied().max().unwrap_or(0).max(1);
            for r in 0..plot_rows {
                let band_low = (plot_rows - 1 - r) as f64 / plot_rows as f64;
                let band_span = 1.0 / plot_rows as f64;
                let label = if r == 0 {
                    let top = if unit.is_empty() {
                        max_val.to_string()
                    } else {
                        format::human_bytes(max_val)
                    };
                    format!("{top:>8} ")
                } else if r + 1 == plot_rows {
                    format!("{:>8} ", "0")
                } else {
                    " ".repeat(axis_w)
                };
                let mut row_str = String::with_capacity(plot_w * 3);
                for &val in &bins {
                    let norm = val as f64 / max_val as f64;
                    let fill = ((norm - band_low) / band_span).clamp(0.0, 1.0);
                    let idx = (fill * (up_glyphs.len() - 1) as f64).round() as usize;
                    row_str.push(up_glyphs[idx.min(up_glyphs.len() - 1)]);
                }
                lines.push(maybe_ascii(
                    Line::from(vec![
                        Span::styled(label, style),
                        Span::styled(sep_v, theme.dim()),
                        Span::styled(row_str, style),
                    ]),
                    theme.ascii,
                ));
            }
        }
    }

    let labels = app.usage_window.axis_labels();
    let mut x_axis = vec![' '; plot_w];
    for (idx, lbl) in labels.iter().enumerate() {
        let pos = if idx == labels.len() - 1 {
            plot_w.saturating_sub(lbl.len())
        } else {
            (idx * plot_w) / (labels.len() - 1)
        };
        for (o, ch) in lbl.chars().enumerate() {
            if pos + o < plot_w {
                x_axis[pos + o] = ch;
            }
        }
    }
    let x_str: String = x_axis.into_iter().collect();
    lines.push(Line::from(vec![
        Span::raw(" ".repeat(axis_w + 1)),
        Span::styled(x_str, theme.dim()),
    ]));

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_braille_chart(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let win = app.usage_window.as_str();
    let marker = if theme.ascii {
        Marker::Dot
    } else {
        Marker::Braille
    };

    let (title, series_a, series_b, style_a, style_b, max_y, top_lbl) = match app.usage_metric {
        UsageMetric::Throughput => {
            let down: Vec<(f64, f64)> = app
                .usage
                .series
                .down_bps
                .iter()
                .enumerate()
                .map(|(i, &v)| (i as f64, v as f64))
                .collect();
            let up: Vec<(f64, f64)> = app
                .usage
                .series
                .up_bps
                .iter()
                .enumerate()
                .map(|(i, &v)| (i as f64, v as f64))
                .collect();
            let peak = app
                .usage
                .series
                .down_bps
                .iter()
                .chain(app.usage.series.up_bps.iter())
                .copied()
                .max()
                .unwrap_or(0)
                .max(1);
            (
                format!(" throughput · line ({win} · green=down  yellow=up) "),
                down,
                Some(up),
                theme.ok(),
                theme.warn(),
                peak as f64,
                fmt_rate(peak),
            )
        }
        UsageMetric::Tunnels => {
            let pts: Vec<(f64, f64)> = app
                .usage
                .series
                .tunnels
                .iter()
                .enumerate()
                .map(|(i, &v)| (i as f64, v as f64))
                .collect();
            let peak = app
                .usage
                .series
                .tunnels
                .iter()
                .copied()
                .max()
                .unwrap_or(0)
                .max(1);
            (
                format!(" active tunnels · line ({win}) "),
                pts,
                None,
                theme.accent(),
                theme.dim(),
                peak as f64,
                peak.to_string(),
            )
        }
        UsageMetric::Errors502 => {
            let pts: Vec<(f64, f64)> = app
                .usage
                .series
                .errors_502
                .iter()
                .enumerate()
                .map(|(i, &v)| (i as f64, v as f64))
                .collect();
            let peak = app
                .usage
                .series
                .errors_502
                .iter()
                .copied()
                .max()
                .unwrap_or(0)
                .max(1);
            (
                format!(" 502 errors · line ({win}) "),
                pts,
                None,
                theme.bad(),
                theme.dim(),
                peak as f64,
                peak.to_string(),
            )
        }
    };

    let x_max = series_a.len().saturating_sub(1).max(1) as f64;
    let mut datasets = vec![Dataset::default()
        .marker(marker)
        .graph_type(GraphType::Line)
        .style(style_a)
        .data(&series_a)];
    if let Some(ref b) = series_b {
        datasets.push(
            Dataset::default()
                .marker(marker)
                .graph_type(GraphType::Line)
                .style(style_b)
                .data(b),
        );
    }

    let x_labels: Vec<Span> = app
        .usage_window
        .axis_labels()
        .iter()
        .map(|s| Span::styled(*s, theme.dim()))
        .collect();
    let y_labels = vec![
        Span::styled("0", theme.dim()),
        Span::styled(top_lbl, theme.dim()),
    ];

    let chart = Chart::new(datasets)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_set(theme.border_set())
                .border_style(theme.dim())
                .title(Span::styled(
                    if theme.ascii {
                        ascii_fold(&title)
                    } else {
                        title
                    },
                    theme.strong(),
                )),
        )
        .x_axis(Axis::default().bounds([0.0, x_max]).labels(x_labels))
        .y_axis(Axis::default().bounds([0.0, max_y]).labels(y_labels));

    frame.render_widget(chart, area);
}

fn render_usage_table(
    frame: &mut Frame,
    app: &App,
    theme: &Theme,
    area: Rect,
    rows_data: &[crate::model::UsagePortRow],
) {
    let width = area.width as usize;
    let show_spark = width >= 80;
    let show_share = width >= 66;
    let arrow = if theme.ascii { "v" } else { "▼" };

    let total_bytes: u64 = rows_data.iter().map(|r| r.down.saturating_add(r.up)).sum();

    let mut header_cells = vec![
        Cell::from(Span::styled(
            if app.usage_sort == UsageSort::Port {
                format!("PORT{arrow}")
            } else {
                "PORT".into()
            },
            if app.usage_sort == UsageSort::Port {
                theme.accent()
            } else {
                theme.dim()
            },
        )),
        Cell::from(Span::styled("NODE", theme.dim())),
        Cell::from(
            Line::from(Span::styled(
                if app.usage_sort == UsageSort::Total {
                    format!("DOWN{arrow}")
                } else {
                    "DOWN".into()
                },
                if app.usage_sort == UsageSort::Total {
                    theme.accent()
                } else {
                    theme.dim()
                },
            ))
            .alignment(Alignment::Right),
        ),
        Cell::from(Line::from(Span::styled("UP", theme.dim())).alignment(Alignment::Right)),
        Cell::from(
            Line::from(Span::styled(
                if app.usage_sort == UsageSort::Rate {
                    format!("RATE{arrow}")
                } else {
                    "RATE".into()
                },
                if app.usage_sort == UsageSort::Rate {
                    theme.accent()
                } else {
                    theme.dim()
                },
            ))
            .alignment(Alignment::Right),
        ),
        Cell::from(
            Line::from(Span::styled(
                if app.usage_sort == UsageSort::Errors {
                    format!("502{arrow}")
                } else {
                    "502".into()
                },
                if app.usage_sort == UsageSort::Errors {
                    theme.accent()
                } else {
                    theme.dim()
                },
            ))
            .alignment(Alignment::Right),
        ),
    ];
    let mut constraints = vec![
        Constraint::Length(5),
        Constraint::Fill(1),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(9),
        Constraint::Length(4),
    ];
    if show_share {
        header_cells.push(Cell::from(Span::styled("SHARE", theme.dim())));
        constraints.push(Constraint::Length(8));
    }
    if show_spark {
        header_cells.push(Cell::from(Span::styled(
            format!("ACTIVITY ({})", app.usage_window.as_str()),
            theme.dim(),
        )));
        constraints.push(Constraint::Length(16));
    }

    let mut table_rows: Vec<Row> = Vec::with_capacity(1 + rows_data.len());
    let all_down: u64 = rows_data.iter().map(|r| r.down).sum();
    let all_up: u64 = rows_data.iter().map(|r| r.up).sum();
    let all_rate: u64 = rows_data
        .iter()
        .map(|r| r.rate_down.saturating_add(r.rate_up))
        .sum();
    let all_502: u64 = rows_data.iter().map(|r| r.errors_502).sum();
    let all_label = if app.filter.is_empty() {
        format!("all {} ports", rows_data.len())
    } else {
        format!("filtered ({} ports)", rows_data.len())
    };
    let mut all_cells = vec![
        Cell::from(Span::styled(
            "ALL",
            theme.accent().add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(all_label, theme.strong())),
        Cell::from(
            Line::from(Span::styled(format::human_bytes(all_down), theme.ok()))
                .alignment(Alignment::Right),
        ),
        Cell::from(
            Line::from(Span::styled(format::human_bytes(all_up), theme.warn()))
                .alignment(Alignment::Right),
        ),
        Cell::from(Line::from(fmt_rate(all_rate)).alignment(Alignment::Right)),
        Cell::from(
            Line::from(Span::styled(
                all_502.to_string(),
                if all_502 > 0 {
                    theme.bad()
                } else {
                    theme.dim()
                },
            ))
            .alignment(Alignment::Right),
        ),
    ];
    if show_share {
        all_cells.push(Cell::from(Span::styled(
            share_bar_str(total_bytes, total_bytes.max(1), 8, theme.ascii),
            theme.accent(),
        )));
    }
    if show_spark {
        all_cells.push(Cell::from(Span::styled(
            sparkline_str(&app.usage.totals.spark, 16, theme.ascii),
            theme.ok(),
        )));
    }
    table_rows.push(Row::new(all_cells).height(1));

    for (idx, row) in rows_data.iter().enumerate() {
        let selected = idx + 1 == app.selected;
        let row_total = row.down.saturating_add(row.up);
        let row_rate = row.rate_down.saturating_add(row.rate_up);
        let mut cells = vec![
            Cell::from(Span::styled(
                row.port.to_string(),
                if selected {
                    theme.accent()
                } else {
                    Style::default()
                },
            )),
            Cell::from(Span::styled(
                if row.node.is_empty() {
                    "-".to_string()
                } else {
                    row.node.clone()
                },
                if selected {
                    theme.strong()
                } else {
                    Style::default()
                },
            )),
            Cell::from(
                Line::from(Span::styled(
                    format::human_bytes(row.down),
                    if row.down > 0 {
                        theme.ok()
                    } else {
                        theme.dim()
                    },
                ))
                .alignment(Alignment::Right),
            ),
            Cell::from(
                Line::from(Span::styled(
                    format::human_bytes(row.up),
                    if row.up > 0 {
                        theme.warn()
                    } else {
                        theme.dim()
                    },
                ))
                .alignment(Alignment::Right),
            ),
            Cell::from(
                Line::from(Span::styled(
                    fmt_rate(row_rate),
                    if row_rate > 0 {
                        Style::default()
                    } else {
                        theme.dim()
                    },
                ))
                .alignment(Alignment::Right),
            ),
            Cell::from(
                Line::from(Span::styled(
                    row.errors_502.to_string(),
                    if row.errors_502 > 0 {
                        theme.bad()
                    } else {
                        theme.dim()
                    },
                ))
                .alignment(Alignment::Right),
            ),
        ];
        if show_share {
            cells.push(Cell::from(Span::styled(
                share_bar_str(row_total, total_bytes, 8, theme.ascii),
                if row_total > 0 {
                    theme.accent()
                } else {
                    theme.dim()
                },
            )));
        }
        if show_spark {
            cells.push(Cell::from(Span::styled(
                sparkline_str(&row.spark, 16, theme.ascii),
                if row_total > 0 {
                    theme.ok()
                } else {
                    theme.dim()
                },
            )));
        }
        table_rows.push(Row::new(cells).height(1));
    }

    let table = Table::new(table_rows, constraints)
        .header(Row::new(header_cells).height(1))
        .column_spacing(GAP as u16)
        .highlight_symbol(Span::styled(theme.marker(), theme.accent()))
        .row_highlight_style(theme.selected_row());

    let mut state = TableState::default().with_selected(Some(app.selected));
    *state.offset_mut() = app.offset;

    let inner = Rect {
        x: area.x,
        y: area.y,
        width: area.width.saturating_sub(1),
        height: area.height,
    };
    frame.render_stateful_widget(table, inner, &mut state);
    let body_rect = Rect {
        x: area.x,
        y: area.y.saturating_add(1),
        width: area.width,
        height: area.height.saturating_sub(1),
    };
    render_scrollbar(frame, theme, body_rect, 1 + rows_data.len(), app.offset);
}

fn render_logs(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(area);
    let rows_data = app.filtered_logs();
    let info = format!(
        "  {} lines · follow {} · level: {}{}",
        rows_data.len(),
        if app.following { "on" } else { "off" },
        app.log_level.label(),
        if app.filter.is_empty() {
            String::new()
        } else {
            format!(" · filter: {}", app.filter)
        }
    );
    frame.render_widget(
        Paragraph::new(maybe_ascii(
            Line::from(Span::styled(info, theme.dim())),
            theme.ascii,
        )),
        chunks[0],
    );

    if rows_data.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "  no log lines match",
                theme.dim(),
            ))),
            chunks[1],
        );
        return;
    }

    let avail = chunks[1].width.saturating_sub(MARKER as u16 + 2) as usize;
    let table_rows: Vec<Row> = rows_data
        .iter()
        .map(|line| {
            let style = if line.contains("ERROR") {
                theme.bad()
            } else if line.contains("WARNING") {
                theme.warn()
            } else {
                theme.dim()
            };
            Row::new(vec![Cell::from(maybe_ascii(
                Line::from(Span::styled(format::fit(line, avail, theme.ascii), style)),
                theme.ascii,
            ))])
            .height(1)
        })
        .collect();

    let table = Table::new(table_rows, [Constraint::Fill(1)])
        .highlight_symbol(Span::styled(theme.marker(), theme.accent()))
        .row_highlight_style(theme.selected_row());

    let mut state = TableState::default().with_selected(Some(app.selected));
    *state.offset_mut() = app.offset;

    let inner = Rect {
        x: chunks[1].x,
        y: chunks[1].y,
        width: chunks[1].width.saturating_sub(1),
        height: chunks[1].height,
    };
    frame.render_stateful_widget(table, inner, &mut state);
    render_scrollbar(frame, theme, chunks[1], rows_data.len(), app.offset);
}

fn render_settings(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    if app.settings.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "  no settings loaded",
                theme.dim(),
            ))),
            area,
        );
        return;
    }

    let show_desc = area.width >= 76;
    let val_w: usize = if show_desc {
        20
    } else {
        area.width.saturating_sub(24) as usize
    };
    let desc_w = area.width.saturating_sub(46) as usize;

    let mut header_cells = vec![
        Cell::from(Span::styled("SETTING", theme.dim())),
        Cell::from(Span::styled("VALUE", theme.dim())),
    ];
    if show_desc {
        header_cells.push(Cell::from(Span::styled("DESCRIPTION", theme.dim())));
    }

    let table_rows: Vec<Row> = app
        .settings
        .iter()
        .enumerate()
        .map(|(index, (key, value))| {
            let selected = index == app.selected;
            let val_text = if key == "allow_from" {
                let total = app.allow_entries.len();
                let active = app.allow_entries.iter().filter(|e| e.enabled).count();
                if total > 0 {
                    format!("{active}/{total} active (enter)")
                } else if let serde_json::Value::Array(items) = value {
                    if items.is_empty() {
                        "open (enter to add)".to_string()
                    } else {
                        format!("{} active (enter)", items.len())
                    }
                } else {
                    "open (enter to add)".to_string()
                }
            } else {
                match value {
                    serde_json::Value::String(text) => text.clone(),
                    other => other.to_string(),
                }
            };
            let val_style = if key == "allow_from" {
                if app.allow_enforced {
                    theme.ok()
                } else {
                    theme.accent()
                }
            } else {
                match value {
                    serde_json::Value::Bool(true) => theme.ok(),
                    serde_json::Value::Bool(false) => theme.warn(),
                    _ => Style::default(),
                }
            };
            let mut cells = vec![
                Cell::from(Span::styled(
                    format::fit(key, 18, theme.ascii),
                    if selected {
                        theme.strong()
                    } else {
                        Style::default()
                    },
                )),
                Cell::from(Span::styled(
                    format::fit(&val_text, val_w, theme.ascii),
                    val_style,
                )),
            ];
            if show_desc {
                cells.push(Cell::from(Span::styled(
                    format::fit(format::setting_doc(key), desc_w, theme.ascii),
                    theme.dim(),
                )));
            }
            Row::new(cells).height(1)
        })
        .collect();

    let constraints = if show_desc {
        vec![
            Constraint::Length(18),
            Constraint::Length(val_w as u16),
            Constraint::Fill(1),
        ]
    } else {
        vec![Constraint::Length(18), Constraint::Fill(1)]
    };

    let table = Table::new(table_rows, constraints)
        .header(Row::new(header_cells).height(1))
        .column_spacing(GAP as u16)
        .highlight_symbol(Span::styled(theme.marker(), theme.accent()))
        .row_highlight_style(theme.selected_row());

    let mut state = TableState::default().with_selected(Some(app.selected));
    *state.offset_mut() = app.offset;

    let inner = Rect {
        x: area.x,
        y: area.y,
        width: area.width.saturating_sub(1),
        height: area.height,
    };
    frame.render_stateful_widget(table, inner, &mut state);
    let body_rect = Rect {
        x: area.x,
        y: area.y.saturating_add(1),
        width: area.width,
        height: area.height.saturating_sub(1),
    };
    render_scrollbar(frame, theme, body_rect, app.settings.len(), app.offset);
}

fn render_firewall(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(2),
    ])
    .split(area);

    let total_entries = app.allow_entries.len();
    let active_entries = app.allow_entries.iter().filter(|e| e.enabled).count();
    let status_line = if total_entries == 0 {
        format!(
            "  egress allowlist: open (auth-only) · ports {}-{} · press a to add an IP",
            app.allow_range[0], app.allow_range[1]
        )
    } else if active_entries == 0 {
        format!(
            "  egress allowlist: 0/{total_entries} active (paused — non-loopback blocked) · ports {}-{}",
            app.allow_range[0], app.allow_range[1]
        )
    } else {
        format!(
            "  egress allowlist: {active_entries}/{total_entries} active · front enforced · ports {}-{}",
            app.allow_range[0], app.allow_range[1]
        )
    };
    let status_style = if total_entries == 0 {
        theme.dim()
    } else if active_entries == 0 {
        theme.warn()
    } else {
        theme.ok()
    };
    frame.render_widget(
        Paragraph::new(maybe_ascii(
            Line::from(Span::styled(status_line, status_style)),
            theme.ascii,
        )),
        chunks[0],
    );

    if app.allow_entries.is_empty() && app.firewall.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "  no egress IPs or rules yet — press a to add an allowed IP",
                theme.dim(),
            ))),
            chunks[1],
        );
        return;
    }

    let avail = chunks[1].width.saturating_sub(MARKER as u16 + 2) as usize;
    let check_on = if theme.ascii { "[x]" } else { "[✓]" };
    let check_off = "[ ]";
    let mut table_rows: Vec<Row> = Vec::with_capacity(app.allow_entries.len() + app.firewall.len());

    for (index, entry) in app.allow_entries.iter().enumerate() {
        let selected = index == app.selected;
        let box_span = if entry.enabled {
            Span::styled(check_on, theme.ok())
        } else {
            Span::styled(check_off, theme.warn())
        };
        let ip_style = if selected {
            theme.strong()
        } else if entry.enabled {
            Style::default()
        } else {
            theme.dim()
        };
        let mut spans = vec![
            box_span,
            Span::raw("  "),
            Span::styled(entry.ip.clone(), ip_style),
        ];
        if !entry.label.is_empty() {
            spans.push(Span::raw("  "));
            spans.push(Span::styled(entry.label.clone(), theme.dim()));
        }
        if !entry.enabled {
            spans.push(Span::styled("  (paused)", theme.warn()));
        }
        table_rows.push(
            Row::new(vec![Cell::from(maybe_ascii(
                Line::from(spans),
                theme.ascii,
            ))])
            .height(1),
        );
    }

    for (idx, rule) in app.firewall.iter().enumerate() {
        let row_idx = app.allow_entries.len() + idx;
        let style = if row_idx == app.selected {
            theme.strong()
        } else {
            theme.dim()
        };
        table_rows.push(
            Row::new(vec![Cell::from(Line::from(Span::styled(
                format::fit(rule, avail, theme.ascii),
                style,
            )))])
            .height(1),
        );
    }

    let table = Table::new(table_rows, [Constraint::Fill(1)])
        .highlight_symbol(Span::styled(theme.marker(), theme.accent()))
        .row_highlight_style(theme.selected_row());

    let mut state = TableState::default().with_selected(Some(app.selected));
    *state.offset_mut() = app.offset;

    let inner = Rect {
        x: chunks[1].x,
        y: chunks[1].y,
        width: chunks[1].width.saturating_sub(1),
        height: chunks[1].height,
    };
    frame.render_stateful_widget(table, inner, &mut state);
    render_scrollbar(
        frame,
        theme,
        chunks[1],
        app.allow_entries.len() + app.firewall.len(),
        app.offset,
    );

    frame.render_widget(
        Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "  changes auto-enforce in relayd-front and sync tagged ufw rules when run as root",
                theme.dim(),
            )),
        ]),
        chunks[2],
    );
}

// --------------------------------------------------------------------------- //
// Footer & Overlays
// --------------------------------------------------------------------------- //

fn composer_line(app: &App, input: &InputField, theme: &Theme, width: usize) -> Line<'static> {
    let count = format!(" {} matches", app.row_count());
    let left_room = width.saturating_sub(count.chars().count() + 5);
    let mut spans = vec![Span::styled(" / ", theme.accent())];
    spans.extend(render_input_spans(input, theme, left_room));
    let used: usize = spans.iter().map(|s| s.content.chars().count()).sum();
    let pad = width.saturating_sub(used + count.chars().count() + 1);
    spans.push(Span::raw(" ".repeat(pad)));
    spans.push(Span::styled(count, theme.dim()));
    Line::from(spans)
}

fn key_line(app: &App, theme: &Theme, width: usize) -> Line<'static> {
    let keys = app.screen.keys();
    if !app.filter.is_empty() {
        let badge = format!("  [filter: {} · esc clear]  ", app.filter);
        let room = width.saturating_sub(badge.chars().count());
        return Line::from(vec![
            Span::styled(badge, theme.accent()),
            Span::styled(format::fit(keys, room, theme.ascii), theme.dim()),
        ]);
    }
    let full = format!("  {keys}   ? help  ctrl-p palette  q quit");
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

fn render_palette(
    frame: &mut Frame,
    app: &App,
    theme: &Theme,
    area: Rect,
    query: &InputField,
    index: usize,
) {
    let items = app.palette_items(query.text());
    let visible = 8usize.min(items.len().max(1));
    let start = if index < visible {
        0
    } else {
        index + 1 - visible
    };

    let width = ((area.width as usize * 7) / 10)
        .clamp(46, 74)
        .min(area.width as usize) as u16;
    let height = (visible + 5).min(area.height as usize) as u16;
    let rect = centered(area, width, height);

    let inner_w = rect.width.saturating_sub(2) as usize;
    let prompt_glyph = if theme.ascii { "> " } else { "› " };

    let mut lines = Vec::with_capacity(visible + 3);
    let mut input_line = vec![Span::styled(format!(" {prompt_glyph}"), theme.accent())];
    input_line.extend(render_input_spans(query, theme, inner_w.saturating_sub(4)));
    lines.push(maybe_ascii(Line::from(input_line), theme.ascii));
    lines.push(Line::from(Span::styled(
        theme.rule().repeat(inner_w),
        theme.dim(),
    )));

    if items.is_empty() {
        lines.push(Line::from(Span::styled("  nothing matches", theme.dim())));
    } else {
        for (position, item) in items.iter().enumerate().skip(start).take(visible) {
            let selected = position == index;
            let marker = if selected { theme.marker() } else { "  " };
            let hint_budget = inner_w / 3;
            let hint = format::fit(&item.hint, hint_budget, theme.ascii);
            let label_budget = inner_w.saturating_sub(hint.chars().count() + 6);
            let label = format::fit(&item.label, label_budget, theme.ascii);
            let pad = inner_w
                .saturating_sub(3 + label.chars().count() + hint.chars().count() + 1)
                .max(1);
            lines.push(maybe_ascii(
                Line::from(vec![
                    Span::styled(format!(" {marker}"), theme.accent()),
                    Span::styled(
                        label,
                        if selected {
                            theme.accent().add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        },
                    ),
                    Span::raw(" ".repeat(pad)),
                    Span::styled(hint, theme.dim()),
                ]),
                theme.ascii,
            ));
        }
    }

    lines.push(maybe_ascii(
        Line::from(Span::styled(
            "  enter run   ↑↓ choose   esc close",
            theme.dim(),
        )),
        theme.ascii,
    ));

    render_box(frame, theme, rect, "palette", lines, false);
}

fn render_picker(frame: &mut Frame, theme: &Theme, area: Rect, state: &PickerState) {
    let items = state.filtered();
    let visible = 8usize.min(items.len().max(1));
    let start = if state.index < visible {
        0
    } else {
        state.index + 1 - visible
    };

    let width = ((area.width as usize * 7) / 10)
        .clamp(48, 76)
        .min(area.width as usize) as u16;
    // 2 borders + subtitle + query + rule + visible items + footer
    let height = (visible + 6).min(area.height as usize) as u16;
    let rect = centered(area, width, height);
    let inner_w = rect.width.saturating_sub(2) as usize;
    let prompt_glyph = if theme.ascii { "> " } else { "› " };

    let mut lines = Vec::with_capacity(visible + 4);
    lines.push(maybe_ascii(
        Line::from(Span::styled(
            format!(
                "  {}",
                format::fit(&state.subtitle, inner_w.saturating_sub(3), theme.ascii)
            ),
            theme.dim(),
        )),
        theme.ascii,
    ));
    let mut query_spans = vec![Span::styled(format!(" {prompt_glyph}"), theme.accent())];
    query_spans.extend(render_input_spans(
        &state.query,
        theme,
        inner_w.saturating_sub(4),
    ));
    lines.push(maybe_ascii(Line::from(query_spans), theme.ascii));
    lines.push(Line::from(Span::styled(
        theme.rule().repeat(inner_w),
        theme.dim(),
    )));

    if items.is_empty() {
        lines.push(Line::from(Span::styled(
            "  no matching nodes (enter submits typed node id)",
            theme.dim(),
        )));
    } else {
        for (position, opt) in items.iter().enumerate().skip(start).take(visible) {
            let selected = position == state.index;
            let marker = if selected { theme.marker() } else { "  " };
            let detail_budget = inner_w / 2;
            let detail = format::fit(&opt.detail, detail_budget, theme.ascii);
            let label_budget = inner_w.saturating_sub(detail.chars().count() + 6);
            let label = format::fit(&opt.label, label_budget, theme.ascii);
            let pad = inner_w
                .saturating_sub(3 + label.chars().count() + detail.chars().count() + 1)
                .max(1);
            lines.push(maybe_ascii(
                Line::from(vec![
                    Span::styled(format!(" {marker}"), theme.accent()),
                    Span::styled(
                        label,
                        if selected {
                            theme.accent().add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        },
                    ),
                    Span::raw(" ".repeat(pad)),
                    Span::styled(detail, if opt.force { theme.warn() } else { theme.dim() }),
                ]),
                theme.ascii,
            ));
        }
    }

    lines.push(maybe_ascii(
        Line::from(Span::styled(
            "  enter select   ↑↓ move   type to filter   esc cancel",
            theme.dim(),
        )),
        theme.ascii,
    ));
    render_box(frame, theme, rect, &state.title, lines, false);
}

fn render_confirm(
    frame: &mut Frame,
    theme: &Theme,
    area: Rect,
    title: &str,
    body: &[String],
    required_word: Option<&str>,
    input: &InputField,
) {
    let widest = body
        .iter()
        .map(|line| line.chars().count())
        .chain(std::iter::once(36))
        .max()
        .unwrap_or(36);
    let width = (widest + 6).clamp(38, 72).min(area.width as usize) as u16;
    let height = (body.len() + 4).min(area.height as usize) as u16;
    let rect = centered(area, width, height);
    let inner_w = rect.width.saturating_sub(4) as usize;

    let mut lines: Vec<Line> = body
        .iter()
        .map(|line| {
            maybe_ascii(
                Line::from(Span::styled(format!("  {line}"), Style::default())),
                theme.ascii,
            )
        })
        .collect();
    lines.push(Line::from(""));
    match required_word {
        Some(word) => {
            let prompt = format!("  type {word} to confirm: ");
            let mut spans = vec![Span::styled(prompt.clone(), theme.warn())];
            spans.extend(render_input_spans(
                input,
                theme,
                inner_w.saturating_sub(prompt.chars().count()),
            ));
            lines.push(maybe_ascii(Line::from(spans), theme.ascii));
        }
        None => {
            lines.push(Line::from(vec![
                Span::styled("  [y/enter]", theme.warn().add_modifier(Modifier::BOLD)),
                Span::styled(" confirm   ", Style::default()),
                Span::styled("[n/esc]", theme.dim()),
                Span::styled(" cancel", theme.dim()),
            ]));
        }
    }
    render_box(frame, theme, rect, title, lines, true);
}

fn render_prompt(
    frame: &mut Frame,
    theme: &Theme,
    area: Rect,
    title: &str,
    body: &[String],
    prompt: &str,
    input: &InputField,
) {
    let widest = body
        .iter()
        .map(|line| line.chars().count())
        .chain(std::iter::once(
            prompt.chars().count() + input.text().chars().count() + 6,
        ))
        .max()
        .unwrap_or(32);
    let width = (widest + 6).clamp(38, 78).min(area.width as usize) as u16;
    let height = (body.len() + 5).min(area.height as usize) as u16;
    let rect = centered(area, width, height);
    let inner_w = rect.width.saturating_sub(4) as usize;

    let mut lines: Vec<Line> = body
        .iter()
        .map(|line| {
            maybe_ascii(
                Line::from(Span::styled(format!("  {line}"), theme.dim())),
                theme.ascii,
            )
        })
        .collect();
    lines.push(Line::from(""));
    let prefix = format!("  {prompt}: ");
    let mut input_spans = vec![Span::styled(prefix.clone(), theme.accent())];
    input_spans.extend(render_input_spans(
        input,
        theme,
        inner_w.saturating_sub(prefix.chars().count()),
    ));
    lines.push(maybe_ascii(Line::from(input_spans), theme.ascii));
    lines.push(Line::from(Span::styled(
        "  enter save   ctrl-u clear   esc cancel",
        theme.dim(),
    )));
    render_box(frame, theme, rect, title, lines, true);
}

fn render_egress_modal(frame: &mut Frame, theme: &Theme, area: Rect, modal: &EgressModal) {
    let total = modal.entries.len();
    let active = modal.active_count();
    let visible = 6usize.min(total.max(1));
    let start = if modal.selected < visible {
        0
    } else {
        modal.selected + 1 - visible
    };

    let width = ((area.width as usize * 75) / 100)
        .clamp(54, 78)
        .min(area.width as usize) as u16;
    let extra_err = usize::from(modal.error.is_some());
    // 2 borders + visible rows + divider + 2 form lines + err + divider + footer
    let height = (visible + 7 + extra_err).min(area.height as usize) as u16;
    let rect = centered(area, width, height);
    let inner_w = rect.width.saturating_sub(2) as usize;

    let check_on = if theme.ascii { "[x]" } else { "[✓]" };
    let check_off = "[ ]";
    let mut lines: Vec<Line> = Vec::with_capacity(visible + 6);

    if modal.entries.is_empty() {
        lines.push(Line::from(Span::styled(
            "  no egress IPs yet (currently open to any valid credential)",
            theme.dim(),
        )));
    } else {
        for (pos, entry) in modal.entries.iter().enumerate().skip(start).take(visible) {
            let selected = modal.focus == EgressFocus::List && pos == modal.selected;
            let marker = if selected { theme.marker() } else { "  " };
            let box_span = if entry.enabled {
                Span::styled(check_on, theme.ok())
            } else {
                Span::styled(check_off, theme.warn())
            };
            let ip_text = format::pad(&entry.ip, 22, theme.ascii);
            let ip_style = if selected {
                theme.accent().add_modifier(Modifier::BOLD)
            } else if entry.enabled {
                Style::default()
            } else {
                theme.dim()
            };
            let mut spans = vec![
                Span::styled(format!(" {marker}"), theme.accent()),
                box_span,
                Span::raw("  "),
                Span::styled(ip_text, ip_style),
            ];
            let used = 3 + 3 + 2 + 22;
            let rem = inner_w.saturating_sub(used + 2);
            if !entry.label.is_empty() && rem > 0 {
                let tag = if entry.enabled {
                    entry.label.clone()
                } else {
                    format!("{} (paused)", entry.label)
                };
                spans.push(Span::styled(
                    format::fit(&tag, rem, theme.ascii),
                    if entry.enabled {
                        theme.dim()
                    } else {
                        theme.warn()
                    },
                ));
            } else if !entry.enabled && rem > 0 {
                spans.push(Span::styled("(paused)", theme.warn()));
            }
            lines.push(maybe_ascii(Line::from(spans), theme.ascii));
        }
    }

    lines.push(Line::from(Span::styled(
        theme.rule().repeat(inner_w),
        theme.dim(),
    )));

    let ip_focused = modal.focus == EgressFocus::IpInput;
    let label_focused = modal.focus == EgressFocus::LabelInput;
    let ip_prefix = "  + IP / CIDR : ";
    let label_prefix = "    Label     : ";
    let field_w = inner_w.saturating_sub(ip_prefix.len() + 2);

    let mut ip_spans = vec![Span::styled(
        ip_prefix,
        if ip_focused {
            theme.accent().add_modifier(Modifier::BOLD)
        } else {
            theme.dim()
        },
    )];
    if ip_focused {
        ip_spans.extend(render_input_spans(&modal.ip_input, theme, field_w));
    } else if modal.ip_input.text().is_empty() {
        ip_spans.push(Span::styled("press a to add an IP or CIDR", theme.dim()));
    } else {
        ip_spans.push(Span::raw(format::fit(
            modal.ip_input.text(),
            field_w,
            theme.ascii,
        )));
    }
    lines.push(maybe_ascii(Line::from(ip_spans), theme.ascii));

    let mut label_spans = vec![Span::styled(
        label_prefix,
        if label_focused {
            theme.accent().add_modifier(Modifier::BOLD)
        } else {
            theme.dim()
        },
    )];
    if label_focused {
        label_spans.extend(render_input_spans(&modal.label_input, theme, field_w));
    } else if modal.label_input.text().is_empty() {
        label_spans.push(Span::styled("optional note (e.g. aws-prod)", theme.dim()));
    } else {
        label_spans.push(Span::raw(format::fit(
            modal.label_input.text(),
            field_w,
            theme.ascii,
        )));
    }
    lines.push(maybe_ascii(Line::from(label_spans), theme.ascii));

    if let Some(err) = &modal.error {
        lines.push(maybe_ascii(
            Line::from(Span::styled(
                format!(
                    "  ! {}",
                    format::fit(err, inner_w.saturating_sub(5), theme.ascii)
                ),
                theme.bad(),
            )),
            theme.ascii,
        ));
    }

    lines.push(Line::from(Span::styled(
        theme.rule().repeat(inner_w),
        theme.dim(),
    )));

    let hint = match modal.focus {
        EgressFocus::List => "  space toggle   a add   d delete   esc close  (applies live)",
        EgressFocus::IpInput | EgressFocus::LabelInput => {
            "  enter add & allow   tab next field   esc back"
        }
    };
    lines.push(maybe_ascii(
        Line::from(Span::styled(
            format::fit(hint, inner_w.saturating_sub(1), theme.ascii),
            theme.dim(),
        )),
        theme.ascii,
    ));

    let title = if total == 0 {
        "egress ip allowlist (open)".to_string()
    } else {
        format!("egress ip allowlist ({active}/{total} active)")
    };
    render_box(frame, theme, rect, &title, lines, false);
}

fn render_help(frame: &mut Frame, theme: &Theme, area: Rect) {
    let rows = vec![
        ("1-9, 0 / ← → / tab", "switch screen (7 usage · 0 firewall)"),
        ("j k ↑ ↓ / PgUp Dn", "move selection / page"),
        ("g G / Home End", "first / last row (usage: g graph style)"),
        ("/", "filter current screen"),
        ("s / t / e", "sort table / node tier / log level"),
        ("w / m / p", "usage: window / metric · live: probes"),
        ("ctrl-p", "open command palette"),
        ("enter", "open detail / edit / toggle bool"),
        ("a m d p r", "ports: add, move, rm, pin, rotate"),
        ("l / c", "liveness / full path / copy rule"),
        (
            "p P b e x i u",
            "nodes: probe, all, bind, toggle, rm, imp, uri",
        ),
        ("r R", "secrets: rotate one, rotate all"),
        ("v y w", "lines: mask/show, copy (OSC 52), save"),
        ("ctrl-r", "refresh"),
        ("q / ctrl-c", "quit"),
    ];
    let key_width = rows
        .iter()
        .map(|(key, _)| key.chars().count())
        .max()
        .unwrap_or(6)
        + 2;
    let desc_width = rows
        .iter()
        .map(|(_, what)| what.chars().count())
        .max()
        .unwrap_or(20);
    let box_width = (key_width + desc_width + 7) as u16;
    let box_height = (rows.len() + 2) as u16;
    let rect = centered(area, box_width, box_height);

    let lines: Vec<Line> = rows
        .iter()
        .map(|(key, what)| {
            maybe_ascii(
                Line::from(vec![
                    Span::styled(
                        format!("  {}", format::pad(key, key_width, theme.ascii)),
                        theme.accent(),
                    ),
                    Span::styled(format!(" {what}"), Style::default()),
                ]),
                theme.ascii,
            )
        })
        .collect();
    render_box(frame, theme, rect, "keys", lines, false);
}

fn render_reveal(frame: &mut Frame, theme: &Theme, area: Rect, title: &str, body: &[String]) {
    let widest = body
        .iter()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(24);
    let width = (widest + 6).clamp(34, 84).min(area.width as usize) as u16;
    let inner_w = width.saturating_sub(4).max(1) as usize;
    let wrapped_rows: usize = body
        .iter()
        .map(|line| (line.chars().count() + 2).div_ceil(inner_w).max(1))
        .sum();
    let height = (wrapped_rows + 4).min(area.height as usize) as u16;
    let rect = centered(area, width, height);

    let mut lines: Vec<Line> = body
        .iter()
        .map(|line| {
            maybe_ascii(
                Line::from(Span::styled(format!("  {line}"), Style::default())),
                theme.ascii,
            )
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("  esc to close", theme.dim())));
    render_box(frame, theme, rect, title, lines, true);
}

fn render_box(
    frame: &mut Frame,
    theme: &Theme,
    rect: Rect,
    title: &str,
    lines: Vec<Line<'static>>,
    wrap: bool,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(theme.border_set())
        .border_style(theme.accent())
        .title(Span::styled(format!(" {title} "), theme.accent()));
    let paragraph = if wrap {
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false })
    } else {
        Paragraph::new(lines).block(block)
    };
    frame.render_widget(Clear, rect);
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
