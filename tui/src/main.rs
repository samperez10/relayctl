//! relayd-tui: a full-screen menu for a running relayd.

mod app;
mod client;
mod format;
mod input;
mod model;
mod screens;
mod snapshot;
mod theme;
mod ufw;
mod worker;

use app::App;
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use theme::Theme;

const USAGE: &str = "\
relayd-tui — a full-screen menu for relayd

    relayd-tui [--socket PATH] [--no-color] [--ascii]

    --socket PATH   control socket (default /run/relayd.sock)
    --no-color      render without colour
    --ascii         replace ● ▸ ─ with ASCII
    --snapshot      print golden frames and exit
    --write DIR     with --snapshot: write the frames to DIR
    --version       print the version and exit

Every action is also available as `relayctl <verb>`, which is what scripts and
systemd should use.
";

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(error) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(error);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(terminal) => Ok(TerminalGuard { terminal }),
            Err(error) => {
                let _ = disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen);
                Err(error)
            }
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        let _ = execute!(io::stdout(), crossterm::cursor::Show);
        previous(info);
    }));
}

fn main() {
    let mut socket: Option<PathBuf> = None;
    let mut no_color = false;
    let mut ascii = false;
    let mut snap = false;
    let mut write: Option<PathBuf> = None;
    let mut terms = std::env::args().skip(1).peekable();
    while let Some(argument) = terms.next() {
        match argument.as_str() {
            "--version" | "-V" => {
                println!("relayd-tui {} by xnote12", client::VERSION);
                return;
            }
            "--help" | "-h" => {
                print!("{USAGE}");
                return;
            }
            "--socket" => socket = terms.next().map(PathBuf::from),
            "--no-color" => no_color = true,
            "--ascii" => ascii = true,
            "--snapshot" => snap = true,
            "--write" => write = terms.next().map(PathBuf::from),
            other => {
                eprintln!("relayd-tui: unknown argument {other:?}\n\n{USAGE}");
                std::process::exit(2);
            }
        }
    }

    let theme = Theme::detect(no_color, ascii);
    if snap {
        if let Some(dir) = write {
            match snapshot::write(&dir) {
                Ok(()) => println!(
                    "wrote {} frames to {}",
                    snapshot::frames().len(),
                    dir.display()
                ),
                Err(error) => {
                    eprintln!("cannot write {}: {error}", dir.display());
                    std::process::exit(1);
                }
            }
            return;
        }
        for (name, body) in snapshot::frames() {
            println!("== {name} ==");
            print!("{body}");
        }
        return;
    }

    if let Err(error) = run(theme, socket) {
        eprintln!("relayd-tui: {error}");
        std::process::exit(1);
    }
}

fn run(theme: Theme, socket: Option<PathBuf>) -> io::Result<()> {
    install_panic_hook();
    let path = socket.unwrap_or_else(client::Client::default_path);
    let client = Arc::new(client::Client::new(path));
    let mut app = App::new(client, theme);
    app.refresh();

    let mut guard = TerminalGuard::enter()?;

    loop {
        if let Some(payload) = app.take_clipboard() {
            let encoded = format::base64_encode(payload.as_bytes());
            let _ = write!(guard.terminal.backend_mut(), "\x1b]52;c;{encoded}\x07");
            let _ = guard.terminal.backend_mut().flush();
        }
        if app.dirty {
            guard
                .terminal
                .draw(|frame| screens::draw(frame, &mut app))?;
            app.dirty = false;
        }
        let poll_timeout = if app.is_animating() {
            Duration::from_millis(80)
        } else {
            Duration::from_millis(250)
        };
        if event::poll(poll_timeout)? {
            match event::read()? {
                Event::Key(key)
                    if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                {
                    app.on_key(key);
                }
                Event::Resize(_, _) => {
                    app.dirty = true;
                }
                _ => {}
            }
        }
        app.tick();
        if app.quit {
            return Ok(());
        }
    }
}
