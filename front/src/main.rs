mod auth;
mod control;
mod proxy;

use std::env;
use std::path::PathBuf;
use std::process;

use tokio::signal;

use crate::control::ControlServer;
use crate::proxy::{FrontCore, Limits};

struct Config {
    control: PathBuf,
    pdeathsig: bool,
    limits: Limits,
}

fn parse_args() -> Result<Option<Config>, String> {
    let mut args = env::args().skip(1);
    let mut control: Option<PathBuf> = None;
    let mut pdeathsig = false;
    let mut limits = Limits::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("relayd-front {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--help" | "-h" => {
                println!(
                    "relayd-front {} - low-memory TCP/HTTP CONNECT data plane\n\
                     usage: relayd-front --control <socket> [--pdeathsig] [--global-cap N] \
                     [--per-slot-cap N] [--dial S] [--header S] [--idle S] \
                     [--max-header N] [--retries N] [--auth-fail-limit N] [--auth-fail-window S]",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(None);
            }
            "--pdeathsig" => pdeathsig = true,
            "--control" => {
                let v = args.next().ok_or("--control requires a path")?;
                control = Some(PathBuf::from(v));
            }
            "--global-cap" => {
                limits.global_cap = next_parse(&mut args, "--global-cap")?;
            }
            "--per-slot-cap" => {
                limits.per_slot_cap = next_parse(&mut args, "--per-slot-cap")?;
            }
            "--dial" => {
                limits.dial_s = next_parse(&mut args, "--dial")?;
            }
            "--header" => {
                limits.header_s = next_parse(&mut args, "--header")?;
            }
            "--idle" => {
                limits.idle_s = next_parse(&mut args, "--idle")?;
            }
            "--max-header" => {
                limits.max_header = next_parse(&mut args, "--max-header")?;
            }
            "--retries" => {
                limits.retries = next_parse(&mut args, "--retries")?;
            }
            "--auth-fail-limit" => {
                limits.auth_fail_limit = next_parse(&mut args, "--auth-fail-limit")?;
            }
            "--auth-fail-window" => {
                limits.auth_fail_window_s = next_parse(&mut args, "--auth-fail-window")?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let control = control.ok_or("missing required --control <socket>")?;
    Ok(Some(Config {
        control,
        pdeathsig,
        limits,
    }))
}

fn next_parse<T: std::str::FromStr>(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<T, String> {
    let raw = args
        .next()
        .ok_or_else(|| format!("{flag} requires a value"))?;
    raw.parse::<T>()
        .map_err(|_| format!("invalid value for {flag}: {raw}"))
}

#[cfg(target_os = "linux")]
fn set_pdeathsig() {
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
    }
}

#[cfg(not(target_os = "linux"))]
fn set_pdeathsig() {}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cfg = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(err) => {
            eprintln!("relayd-front: {err}");
            process::exit(2);
        }
    };
    if cfg.pdeathsig {
        set_pdeathsig();
    }

    let core = FrontCore::new(cfg.limits);
    let server = match ControlServer::bind(&cfg.control, core.clone()) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("relayd-front: {err}");
            process::exit(1);
        }
    };

    let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = server.run() => {}
        _ = signal::ctrl_c() => {}
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
    core.stop_accepting().await;
}
