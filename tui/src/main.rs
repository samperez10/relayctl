//! relayd-tui: a full-screen menu for a running relayd.

mod app;
mod client;
mod format;
mod model;
mod screens;
mod snapshot;
mod theme;

use app::App;
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io;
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
    let path = socket.unwrap_or_else(client::Client::default_path);
    let client = Arc::new(client::Client::new(path));
    let mut app = App::new(client, theme);
    app.refresh();

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let outcome = loop {
        if let Err(error) = terminal.draw(|frame| screens::draw(frame, &mut app)) {
            break Err(error);
        }
        match event::poll(Duration::from_millis(80)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => app.on_key(key),
                Ok(_) => {}
                Err(error) => break Err(error),
            },
            Ok(false) => {}
            Err(error) => break Err(error),
        }
        app.tick();
        if app.quit {
            break Ok(());
        }
    };

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    outcome
}
