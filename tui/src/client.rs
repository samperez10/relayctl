//! The control socket: one JSON request per connection, with the same version
//! handshake the Python CLI performs.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Client {
    pub path: PathBuf,
}

impl Client {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Client { path: path.into() }
    }

    pub fn default_path() -> PathBuf {
        if let Ok(configured) = std::env::var("RELAYD_SOCKET") {
            return PathBuf::from(configured);
        }
        let preferred = PathBuf::from("/run/relayd/relayd.sock");
        if preferred.exists() {
            return preferred;
        }
        let legacy = PathBuf::from("/run/relayd.sock");
        if legacy.exists() {
            return legacy;
        }
        // A dev run on a laptop or phone keeps its socket under the home dir.
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".relayd").join("relayd.sock");
        }
        preferred
    }

    pub fn call_within(&self, op: &str, args: Value, timeout: Duration) -> Result<Value, String> {
        let stream = UnixStream::connect(&self.path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                format!(
                    "daemon is not running: {} does not exist",
                    self.path.display()
                )
            } else {
                format!(
                    "cannot talk to the daemon on {}: {error}",
                    self.path.display()
                )
            }
        })?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|error| format!("cannot set a read timeout: {error}"))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|error| format!("cannot set a write timeout: {error}"))?;

        let request = json!({ "op": op, "args": args });
        let mut writer = stream
            .try_clone()
            .map_err(|error| format!("cannot clone the socket: {error}"))?;
        writer
            .write_all(format!("{request}\n").as_bytes())
            .map_err(|error| format!("cannot send the request: {error}"))?;
        writer
            .flush()
            .map_err(|error| format!("cannot flush the request: {error}"))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|error| format!("no answer within {}s: {error}", timeout.as_secs()))?;
        if line.trim().is_empty() {
            return Err("daemon closed the connection without answering".into());
        }
        let payload: Value =
            serde_json::from_str(&line).map_err(|error| format!("malformed answer: {error}"))?;

        let daemon = payload.get("daemon").and_then(Value::as_str);
        let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if !ok {
            let message = payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("daemon reported an error");
            let code = payload.get("code").and_then(Value::as_str).unwrap_or("");
            if code == "internal" || message.contains("unknown operation") {
                return Err(format!("{message} ({})", mismatch(daemon)));
            }
            return Err(message.to_string());
        }
        if daemon != Some(VERSION) {
            return Err(mismatch(daemon));
        }
        Ok(payload.get("result").cloned().unwrap_or(Value::Null))
    }
}

fn mismatch(daemon: Option<&str>) -> String {
    match daemon {
        None => format!(
            "the running relayd predates the version handshake, so it cannot be trusted. \
             This relayd-tui is {VERSION}. Run: systemctl restart relayd"
        ),
        Some(version) => format!(
            "daemon is {version}, this relayd-tui is {VERSION}. Run: systemctl restart relayd"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_socket_is_explained_not_a_panic() {
        let client = Client::new("/nonexistent/relayd.sock");
        let error = client
            .call_within("status", json!({}), Duration::from_secs(2))
            .unwrap_err();
        assert!(error.contains("daemon is not running"), "{error}");
    }

    #[test]
    fn mismatch_names_both_versions_and_the_fix() {
        let message = mismatch(Some("0.1.0"));
        assert!(message.contains("0.1.0"));
        assert!(message.contains(VERSION));
        assert!(message.contains("systemctl restart relayd"));
        assert!(mismatch(None).contains("predates the version handshake"));
    }
}
