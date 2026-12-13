//! Golden frames. `--snapshot` prints them, `--snapshot --write DIR` writes
//! them, and the test compares the repository's copy against a fresh render.
//! TestBackend makes a frame a plain string, so layout changes are reviewable.

use crate::app::{App, EgressModal, Overlay, Screen};
use crate::client::Client;
use crate::input::InputField;
use crate::model::*;
use crate::theme::Theme;
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use std::path::Path;
use std::sync::Arc;

pub struct Case {
    pub name: &'static str,
    pub screen: Screen,
    pub overlay: Overlay,
    pub ascii: bool,
}

pub fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "ports-70",
            screen: Screen::Ports,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "ports-100",
            screen: Screen::Ports,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "ports-120",
            screen: Screen::Ports,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "nodes-100",
            screen: Screen::Nodes,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "check-100",
            screen: Screen::Check,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "lines-100",
            screen: Screen::Lines,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "secrets-100",
            screen: Screen::Secrets,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "live-100",
            screen: Screen::Live,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "usage-100",
            screen: Screen::Usage,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "settings-100",
            screen: Screen::Settings,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "firewall-100",
            screen: Screen::Firewall,
            overlay: Overlay::None,
            ascii: false,
        },
        Case {
            name: "egress-100",
            screen: Screen::Firewall,
            overlay: Overlay::Egress(EgressModal::new(
                vec![
                    AllowEntry {
                        ip: "35.94.50.168".into(),
                        enabled: true,
                        label: "aws-prod".into(),
                    },
                    AllowEntry {
                        ip: "198.51.100.0/24".into(),
                        enabled: false,
                        label: "office-vpn".into(),
                    },
                ],
                false,
            )),
            ascii: false,
        },
        Case {
            name: "help-100",
            screen: Screen::Ports,
            overlay: Overlay::Help,
            ascii: false,
        },
        Case {
            name: "palette-100",
            screen: Screen::Ports,
            overlay: Overlay::Palette {
                query: InputField::new("rot"),
                index: 0,
            },
            ascii: false,
        },
        Case {
            name: "ports-100-ascii",
            screen: Screen::Ports,
            overlay: Overlay::None,
            ascii: true,
        },
    ]
}

fn width_of(case: &Case) -> u16 {
    case.name
        .rsplit('-')
        .next()
        .and_then(|part| part.parse().ok())
        .filter(|value| *value >= 40)
        .unwrap_or(100)
}

pub fn theme_for(case: &Case) -> Theme {
    Theme {
        depth: crate::theme::Depth::None,
        ascii: case.ascii,
    }
}

pub fn fixture(case: &Case) -> App {
    let theme = theme_for(case);
    let mut app = App::new(Arc::new(Client::new("/nonexistent")), theme);
    app.offline = true;
    app.screen = case.screen;
    app.overlay = case.overlay.clone();
    app.status = Status {
        version: "0.2.0".into(),
        uptime_s: 8_940,
        root: "/etc/relayd".into(),
        nodes: 112,
        slots: 25,
        engine: Engine {
            running: true,
            outbounds: 109,
            rss_mb: Some(36.4),
            open_fds: Some(138),
        },
        front: Front {
            tunnels: 3,
            username: "relayd".into(),
            rejected: 2,
        },
        username: "relayd".into(),
        rejected: 2,
        memory_mb: Some(54.2),
    };
    app.ports = vec![
        port(
            4001,
            "ss-amsterdam-ii",
            "ss",
            "108.181.59.57",
            268.0,
            true,
            1,
        ),
        port(
            4002,
            "ss-ashburn-ii",
            "ss",
            "108.181.133.97",
            305.0,
            true,
            0,
        ),
        port(
            4013,
            "vl-139-99-202-40",
            "premium",
            "139.99.202.40",
            196.0,
            true,
            2,
        ),
        port(
            4025,
            "vl-146-59-83-117",
            "premium",
            "146.59.83.117",
            318.0,
            true,
            0,
        ),
    ];
    app.nodes = vec![
        node(
            "vl-159-195-213-154",
            "free",
            "159.195.213.154",
            1830.0,
            97.2,
            "ready",
        ),
        node(
            "vl-152-53-127-196",
            "free",
            "152.53.127.196",
            1990.0,
            96.9,
            "ready",
        ),
        node(
            "vl-94-16-104-34",
            "premium",
            "94.16.104.34",
            1970.0,
            96.8,
            "in use",
        ),
        node(
            "vl-152-53-236-22",
            "free",
            "152.53.236.22",
            1970.0,
            96.7,
            "ready",
        ),
        node(
            "vl-185-253-117-147",
            "premium",
            "185.253.117.147",
            2110.0,
            94.1,
            "ready",
        ),
        node(
            "vl-146-59-83-117",
            "premium",
            "146.59.83.117",
            3280.0,
            88.4,
            "in use",
        ),
    ];
    app.secrets = SecretData {
        username: "relayd".into(),
        legacy_grace_s: 0,
        ports: vec![secret(4001, 8040), secret(4013, 8), secret(4025, 8040)],
    };
    app.live = LiveData {
        available: true,
        download: 2 * 1048576,
        upload: 12 * 1024,
        connections: vec![
            Connection {
                port: Some(4013),
                node: "vl-139-99-202-40".into(),
                host: "speed.cloudflare.com".into(),
                destination: "104.16.0.1:443".into(),
                upload: 1740,
                download: 1_990_000,
                is_probe: false,
            },
            Connection {
                port: Some(4002),
                node: "ss-ashburn-ii".into(),
                host: "api.example.com".into(),
                destination: "93.184.216.34:443".into(),
                upload: 8_100,
                download: 123_000,
                is_probe: false,
            },
            Connection {
                port: Some(4017),
                node: "vl-140-99-164-248".into(),
                host: "www.gstatic.com".into(),
                destination: "142.250.0.1:80".into(),
                upload: 226,
                download: 0,
                is_probe: true,
            },
        ],
    };
    app.usage = UsageData {
        totals: UsageTotals {
            down: 12_600_000,
            up: 7_400_000,
            rate_down: 1_850,
            rate_up: 940,
            tunnels: 4,
            errors_502: 0,
            peak_down_bps: 4_200,
            peak_up_bps: 2_100,
            spark: vec![
                200, 600, 1400, 2100, 1800, 900, 400, 1200, 3200, 4200, 3600, 2200, 1500, 2800,
                3900, 2400,
            ],
        },
        series: UsageSeries {
            down_bps: vec![
                150, 450, 1000, 1600, 1300, 650, 300, 900, 2400, 4200, 3100, 1800, 1100, 2100,
                3800, 1900,
            ],
            up_bps: vec![
                80, 210, 480, 750, 610, 320, 140, 420, 1100, 2100, 1500, 880, 520, 1020, 1950, 940,
            ],
            tunnels: vec![1, 2, 2, 3, 3, 2, 1, 2, 4, 4, 4, 3, 2, 3, 4, 4],
            errors_502: vec![0; 16],
        },
        ports: vec![
            UsagePortRow {
                port: 4001,
                node: "ss-amsterdam-ii".into(),
                tier: "ss".into(),
                down: 5_200_000,
                up: 2_900_000,
                total_down: 5_200_000,
                total_up: 2_900_000,
                rate_down: 740,
                rate_up: 380,
                tunnels: 2,
                errors_502: 0,
                spark: vec![
                    100, 250, 600, 900, 750, 400, 200, 500, 1400, 1900, 1600, 900, 600, 1100, 1700,
                    1120,
                ],
            },
            UsagePortRow {
                port: 4002,
                node: "ss-ashburn-ii".into(),
                tier: "ss".into(),
                down: 4_100_000,
                up: 2_400_000,
                total_down: 4_100_000,
                total_up: 2_400_000,
                rate_down: 620,
                rate_up: 310,
                tunnels: 1,
                errors_502: 0,
                spark: vec![
                    60, 180, 450, 700, 620, 300, 120, 420, 1000, 1400, 1200, 700, 500, 950, 1300,
                    930,
                ],
            },
            UsagePortRow {
                port: 4013,
                node: "vl-139-99-202-40".into(),
                tier: "premium".into(),
                down: 3_300_000,
                up: 2_100_000,
                total_down: 3_300_000,
                total_up: 2_100_000,
                rate_down: 490,
                rate_up: 250,
                tunnels: 1,
                errors_502: 0,
                spark: vec![
                    40, 170, 350, 500, 430, 200, 80, 280, 800, 900, 800, 600, 400, 750, 900, 740,
                ],
            },
        ],
    };
    app.check = vec![
        (4001, probe(true, 268.0), false),
        (4002, probe(true, 305.0), false),
        (4013, probe(true, 196.0), false),
        (4019, probe(true, 1900.0), false),
        (4025, probe(false, 0.0), false),
    ];
    app.lines = vec![
        "159.223.150.182:4001:relayd:V7xQpLm2Rt9Ks4Bd".into(),
        "159.223.150.182:4002:relayd:J2hLmPq8Nc3Vz7Rt".into(),
        "159.223.150.182:4013:relayd:D9kRzT4Wm6Yb1Ns".into(),
        "159.223.150.182:4025:relayd:Q3fHjL8Pv2Xc5Zt".into(),
    ];
    app.settings = vec![
        ("allow_from".into(), serde_json::json!(["35.94.50.168"])),
        ("probe_interval".into(), serde_json::json!(60)),
        ("chain_interval".into(), serde_json::json!(600)),
        ("auth_grace".into(), serde_json::json!(900)),
        ("failures".into(), serde_json::json!(2)),
        ("auto_swap".into(), serde_json::json!(true)),
        ("public_host".into(), serde_json::json!("159.223.150.182")),
        ("bind_ip".into(), serde_json::json!("0.0.0.0")),
    ];
    app.allow_enforced = true;
    app.allow_entries = vec![
        AllowEntry {
            ip: "35.94.50.168".into(),
            enabled: true,
            label: "aws-prod".into(),
        },
        AllowEntry {
            ip: "198.51.100.0/24".into(),
            enabled: false,
            label: "office-vpn".into(),
        },
    ];
    app.firewall = vec![
        "ufw allow from 35.94.50.168 to any port 4001:4100 proto tcp comment 'relayd-allow'".into(),
        "# cloud firewall: allow TCP 4001-4100 from 35.94.50.168".into(),
    ];
    app.logs = vec![
        "14:22:03 WARNING port 4013 moved vl-139-99-202-40 -> vl-149-33-13-11".into(),
        "14:22:41 WARNING bad credential from 35.94.50.168 on port 4017 (3 refused)".into(),
        "14:23:10 ERROR   engine process is not running; restarting it".into(),
        "14:23:14 WARNING engine restarted (109 outbounds)".into(),
    ];
    app.height = 22;
    app.width = width_of(case) as usize;
    app
}

fn port(
    port: u16,
    node: &str,
    tier: &str,
    exit: &str,
    latency: f64,
    healthy: bool,
    tunnels: u64,
) -> PortRow {
    PortRow {
        port,
        node: node.into(),
        tier: tier.into(),
        scheme: if tier == "ss" { "ss" } else { "vless" }.into(),
        exit_ip: exit.into(),
        latency_ms: Some(latency),
        chain_ok: Some(true),
        chain_ms: Some(latency + 700.0),
        healthy,
        bound: true,
        backups: vec![
            "vl-85-122-114-42".into(),
            "vl-149-33-13-11".into(),
            "vl-37-27-219-241".into(),
        ],
        tunnels,
        socks_port: 4100 + (port - 4000),
        failures: 0,
        pinned: false,
    }
}

fn node(id: &str, tier: &str, server: &str, latency: f64, score: f64, state: &str) -> NodeRow {
    NodeRow {
        id: id.into(),
        label: id.into(),
        tier: tier.into(),
        scheme: "vless".into(),
        server: server.into(),
        port: 443,
        enabled: state != "off",
        assigned: state == "in use",
        in_engine: state != "idle",
        latency_ms: Some(latency),
        quarantined: state == "quarantined",
        score,
    }
}

fn secret(port: u16, age: i64) -> SecretRow {
    SecretRow {
        port,
        configured: true,
        age_s: Some(age),
        grace_s: 0,
    }
}

fn probe(ok: bool, latency: f64) -> ProbeRow {
    ProbeRow {
        ok,
        latency_ms: if ok { Some(latency) } else { None },
        ms: None,
        status: if ok { Some(204) } else { Some(0) },
        error: if ok {
            String::new()
        } else {
            "connection refused".into()
        },
        exit_ip: String::new(),
    }
}

pub fn render(case: &Case, width: u16, height: u16) -> String {
    let mut app = fixture(case);
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test backend");
    terminal
        .draw(|frame| crate::screens::draw(frame, &mut app))
        .expect("draw");
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        let mut line = String::new();
        for x in 0..buffer.area.width {
            line.push_str(buffer[(x, y)].symbol());
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

pub fn frames() -> Vec<(String, String)> {
    cases()
        .into_iter()
        .map(|case| {
            let width = width_of(&case);
            let body = render(&case, width, 22);
            (format!("{}.txt", case.name), body)
        })
        .collect()
}

pub fn write(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for (name, body) in frames() {
        std::fs::write(dir.join(name), body)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_frames_match_the_repository() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/snapshots");
        let mut missing = Vec::new();
        for (name, body) in frames() {
            match std::fs::read_to_string(dir.join(&name)) {
                Ok(expected) => assert_eq!(
                    expected, body,
                    "{name} changed; regenerate with: cargo run -- --snapshot --write tests/snapshots"
                ),
                Err(_) => missing.push(name),
            }
        }
        assert!(missing.is_empty(), "missing golden frames: {missing:?}");
    }

    #[test]
    fn frames_are_the_size_of_the_terminal() {
        let case = &cases()[1];
        let body = render(case, 100, 22);
        assert_eq!(body.lines().count(), 22);
        assert!(body.lines().all(|line| line.chars().count() <= 100));
    }

    #[test]
    fn the_ascii_frame_has_no_box_drawing() {
        let case = cases()
            .into_iter()
            .find(|item| item.name.contains("ascii"))
            .unwrap();
        let body = render(&case, 100, 22);
        for glyph in ["●", "▸", "─", "·"] {
            assert!(!body.contains(glyph), "{glyph} leaked into the ascii frame");
        }
    }
}
