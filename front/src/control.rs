use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::auth::Credential;
use crate::proxy::{FrontCore, RouteSpec};

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Command {
    Ping,
    Rebind {
        routes: Vec<RouteSpec>,
    },
    Bind {
        host: String,
        port: u16,
        socks_port: u16,
        credential: Option<Credential>,
    },
    Unbind {
        host: String,
        port: u16,
    },
    SetCredential {
        host: String,
        port: u16,
        credential: Credential,
    },
    SetAllowlist {
        enforced: bool,
        cidrs: Vec<String>,
    },
    StopAccepting,
    Drain {
        grace_s: Option<f64>,
    },
    Stats,
}

pub struct ControlServer {
    path: PathBuf,
    listener: UnixListener,
    core: Arc<FrontCore>,
}

impl ControlServer {
    pub fn bind(path: &Path, core: Arc<FrontCore>) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        let listener = UnixListener::bind(path)
            .map_err(|e| format!("failed to bind {}: {e}", path.display()))?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        Ok(Self {
            path: path.to_path_buf(),
            listener,
            core,
        })
    }

    pub async fn run(&self) {
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => {
                    let core = Arc::clone(&self.core);
                    tokio::spawn(async move {
                        serve_client(stream, core).await;
                    });
                }
                Err(err) => {
                    eprintln!("relayd-front control accept error: {err}");
                    break;
                }
            }
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

async fn serve_client(stream: UnixStream, core: Arc<FrontCore>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let reply = dispatch(&line, &core).await;
        let mut encoded = serde_json::to_vec(&reply)
            .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"serialization failure\"}".to_vec());
        encoded.push(b'\n');
        if writer.write_all(&encoded).await.is_err() {
            break;
        }
    }
}

async fn dispatch(line: &str, core: &Arc<FrontCore>) -> Value {
    let cmd: Command = match serde_json::from_str(line) {
        Ok(c) => c,
        Err(err) => return json!({"ok": false, "error": format!("invalid request: {err}")}),
    };
    match cmd {
        Command::Ping => json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "pid": std::process::id(),
        }),
        Command::Rebind { routes } => {
            let (bound, failed) = core.rebind(routes).await;
            json!({"ok": true, "bound": bound, "failed": failed})
        }
        Command::Bind {
            host,
            port,
            socks_port,
            credential,
        } => match core.bind(host, port, socks_port, credential).await {
            Ok(()) => json!({"ok": true}),
            Err(err) => json!({"ok": false, "error": err}),
        },
        Command::Unbind { host, port } => {
            let removed = core.unbind(&host, port).await;
            json!({"ok": true, "removed": removed})
        }
        Command::SetCredential {
            host,
            port,
            credential,
        } => match core.set_credential(&host, port, credential).await {
            Ok(()) => json!({"ok": true}),
            Err(err) => json!({"ok": false, "error": err}),
        },
        Command::SetAllowlist { enforced, cidrs } => match core.set_allowlist(enforced, &cidrs) {
            Ok(()) => json!({"ok": true}),
            Err(err) => json!({"ok": false, "error": err}),
        },
        Command::StopAccepting => {
            core.stop_accepting().await;
            json!({"ok": true})
        }
        Command::Drain { grace_s } => {
            let grace = grace_s.unwrap_or(core.limits.dial_s);
            let remaining = core.drain(grace).await;
            json!({"ok": true, "remaining": remaining})
        }
        Command::Stats => {
            let stats = core.stats().await;
            json!({
                "ok": true,
                "tunnels": stats.tunnels,
                "rejected": stats.rejected,
                "allowlist_blocked": stats.allowlist_blocked,
                "bound": stats.bound,
                "failed": stats.failed,
                "per_port": stats.per_port,
            })
        }
    }
}
