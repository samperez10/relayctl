use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{self, Instant};

use crate::auth::{Allowlist, AuthLimiter, Credential};

const CHUNK: usize = 65536;

pub type PortKey = (String, u16);

#[derive(Debug, Clone)]
pub struct Limits {
    pub global_cap: usize,
    pub per_slot_cap: usize,
    pub dial_s: f64,
    pub header_s: f64,
    pub idle_s: f64,
    pub max_header: usize,
    pub retries: usize,
    pub auth_fail_limit: u32,
    pub auth_fail_window_s: f64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            global_cap: 400,
            per_slot_cap: 8,
            dial_s: 6.0,
            header_s: 8.0,
            idle_s: 300.0,
            max_header: 16384,
            retries: 1,
            auth_fail_limit: 30,
            auth_fail_window_s: 60.0,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RouteSpec {
    pub host: String,
    pub port: u16,
    pub socks_port: u16,
    pub credential: Option<Credential>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortStats {
    pub tunnels: u64,
    pub errors_502: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FrontStats {
    pub tunnels: u64,
    pub rejected: u64,
    pub allowlist_blocked: u64,
    pub bound: Vec<PortKey>,
    pub failed: HashMap<String, String>,
    pub per_port: HashMap<String, PortStats>,
}

pub struct PortState {
    pub key: PortKey,
    pub socks_port: AtomicU16,
    pub credential: RwLock<Credential>,
    pub slot_sem: Arc<Semaphore>,
    pub tunnels: AtomicU64,
    pub errors_502: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

struct ListenerHandle {
    state: Arc<PortState>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

pub struct FrontCore {
    pub limits: Limits,
    global_sem: Arc<Semaphore>,
    total_tunnels: Arc<AtomicU64>,
    auth_limiter: Arc<AuthLimiter>,
    allowlist: RwLock<Allowlist>,
    allowlist_blocked: AtomicU64,
    listeners: Mutex<HashMap<PortKey, ListenerHandle>>,
    failed: Mutex<HashMap<PortKey, String>>,
}

impl FrontCore {
    pub fn new(limits: Limits) -> Arc<Self> {
        let global_sem = Arc::new(Semaphore::new(limits.global_cap.max(1)));
        let auth_limiter = Arc::new(AuthLimiter::new(
            limits.auth_fail_limit,
            limits.auth_fail_window_s,
        ));
        Arc::new(Self {
            limits,
            global_sem,
            total_tunnels: Arc::new(AtomicU64::new(0)),
            auth_limiter,
            allowlist: RwLock::new(Allowlist::default()),
            allowlist_blocked: AtomicU64::new(0),
            listeners: Mutex::new(HashMap::new()),
            failed: Mutex::new(HashMap::new()),
        })
    }

    pub fn set_allowlist(&self, enforced: bool, cidrs: &[String]) -> Result<(), String> {
        let next = Allowlist::from_cidrs(enforced, cidrs)?;
        let mut guard = self.allowlist.write().unwrap_or_else(|e| e.into_inner());
        *guard = next;
        Ok(())
    }

    pub async fn bind(
        self: &Arc<Self>,
        host: String,
        port: u16,
        socks_port: u16,
        credential: Option<Credential>,
    ) -> Result<(), String> {
        let key = (host.clone(), port);
        {
            let guard = self.listeners.lock().await;
            if guard.contains_key(&key) {
                return Err(format!("{}:{} is already bound", key.0, key.1));
            }
        }
        let loopback = is_loopback(&host);
        let cred = match credential {
            Some(c) => {
                if !loopback && !c.enabled() {
                    return Err(format!(
                        "refusing to bind {}:{} without a credential",
                        key.0, key.1
                    ));
                }
                c
            }
            None => {
                if !loopback {
                    return Err(format!(
                        "refusing to bind {}:{} without a credential",
                        key.0, key.1
                    ));
                }
                Credential {
                    anonymous: true,
                    ..Credential::default()
                }
            }
        };

        let listener = bind_tcp(&host, port).await?;
        let state = Arc::new(PortState {
            key: key.clone(),
            socks_port: AtomicU16::new(socks_port),
            credential: RwLock::new(cred),
            slot_sem: Arc::new(Semaphore::new(self.limits.per_slot_cap.max(1))),
            tunnels: AtomicU64::new(0),
            errors_502: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let core = Arc::clone(self);
        let task_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            accept_loop(core, task_state, listener, shutdown_rx).await;
        });

        {
            let mut guard = self.listeners.lock().await;
            guard.insert(
                key.clone(),
                ListenerHandle {
                    state,
                    shutdown_tx,
                    accept_task,
                },
            );
        }
        self.failed.lock().await.remove(&key);
        Ok(())
    }

    pub async fn unbind(&self, host: &str, port: u16) -> bool {
        let key = (host.to_string(), port);
        let handle = {
            let mut guard = self.listeners.lock().await;
            guard.remove(&key)
        };
        let Some(handle) = handle else {
            return false;
        };
        let _ = handle.shutdown_tx.send(true);
        let _ = handle.accept_task.await;
        true
    }

    pub async fn rebind(
        self: &Arc<Self>,
        routes: Vec<RouteSpec>,
    ) -> (Vec<PortKey>, HashMap<String, String>) {
        let mut wanted: HashMap<PortKey, (u16, Option<Credential>)> = HashMap::new();
        for route in routes {
            wanted.insert(
                (route.host, route.port),
                (route.socks_port, route.credential),
            );
        }
        let existing_keys: Vec<PortKey> = {
            let guard = self.listeners.lock().await;
            guard.keys().cloned().collect()
        };
        for key in existing_keys {
            if !wanted.contains_key(&key) {
                self.unbind(&key.0, key.1).await;
            }
        }
        let mut new_failed: HashMap<PortKey, String> = HashMap::new();
        for (key, (socks_port, credential)) in wanted {
            let already_bound = {
                let guard = self.listeners.lock().await;
                if let Some(handle) = guard.get(&key) {
                    handle.state.socks_port.store(socks_port, Ordering::Relaxed);
                    if let Some(cred) = credential.clone() {
                        if let Ok(mut w) = handle.state.credential.write() {
                            *w = cred;
                        }
                    }
                    true
                } else {
                    false
                }
            };
            if already_bound {
                continue;
            }
            if let Err(err) = self
                .bind(key.0.clone(), key.1, socks_port, credential)
                .await
            {
                new_failed.insert(key, err);
            }
        }
        let failed_map: HashMap<String, String> = new_failed
            .iter()
            .map(|((h, p), msg)| (format!("{h}:{p}"), msg.clone()))
            .collect();
        *self.failed.lock().await = new_failed;

        let mut bound: Vec<PortKey> = {
            let guard = self.listeners.lock().await;
            guard.keys().cloned().collect()
        };
        bound.sort();
        (bound, failed_map)
    }

    pub async fn set_credential(
        &self,
        host: &str,
        port: u16,
        credential: Credential,
    ) -> Result<(), String> {
        let key = (host.to_string(), port);
        if !credential.enabled() {
            return Err(format!(
                "refusing to leave {}:{} without a credential",
                key.0, key.1
            ));
        }
        let guard = self.listeners.lock().await;
        let Some(handle) = guard.get(&key) else {
            return Err(format!("{}:{} is not bound", key.0, key.1));
        };
        let mut w = handle
            .state
            .credential
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *w = credential;
        Ok(())
    }

    pub async fn stop_accepting(&self) {
        let handles: Vec<ListenerHandle> = {
            let mut guard = self.listeners.lock().await;
            guard.drain().map(|(_, h)| h).collect()
        };
        for h in &handles {
            let _ = h.shutdown_tx.send(true);
        }
        for h in handles {
            let _ = h.accept_task.await;
        }
    }

    pub async fn drain(&self, grace_s: f64) -> u64 {
        self.stop_accepting().await;
        let deadline = Instant::now() + Duration::from_secs_f64(grace_s.max(0.0));
        while self.total_tunnels.load(Ordering::Relaxed) > 0 && Instant::now() < deadline {
            time::sleep(Duration::from_millis(25)).await;
        }
        self.total_tunnels.load(Ordering::Relaxed)
    }

    pub async fn stats(&self) -> FrontStats {
        let mut bound = Vec::new();
        let mut per_port = HashMap::new();
        {
            let guard = self.listeners.lock().await;
            for (key, handle) in guard.iter() {
                bound.push(key.clone());
                let st = &handle.state;
                per_port.insert(
                    format!("{}:{}", key.0, key.1),
                    PortStats {
                        tunnels: st.tunnels.load(Ordering::Relaxed),
                        errors_502: st.errors_502.load(Ordering::Relaxed),
                        bytes_in: st.bytes_in.load(Ordering::Relaxed),
                        bytes_out: st.bytes_out.load(Ordering::Relaxed),
                    },
                );
            }
        }
        bound.sort();
        let failed: HashMap<String, String> = self
            .failed
            .lock()
            .await
            .iter()
            .map(|((h, p), msg)| (format!("{h}:{p}"), msg.clone()))
            .collect();
        FrontStats {
            tunnels: self.total_tunnels.load(Ordering::Relaxed),
            rejected: self.auth_limiter.rejected_count(),
            allowlist_blocked: self.allowlist_blocked.load(Ordering::Relaxed),
            bound,
            failed,
            per_port,
        }
    }
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "localhost" | "::ffff:127.0.0.1")
        || host.starts_with("127.")
}

async fn bind_tcp(host: &str, port: u16) -> Result<TcpListener, String> {
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("could not bind {host}:{port}: {e}"))
}

async fn accept_loop(
    core: Arc<FrontCore>,
    state: Arc<PortState>,
    listener: TcpListener,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let core_clone = Arc::clone(&core);
                        let state_clone = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_connection(core_clone, state_clone, stream, peer).await;
                        });
                    }
                    Err(err) => {
                        // Brief backoff on EMFILE/ENFILE so accept does not spin 100% CPU.
                        eprintln!("relayd-front accept error on {}:{}: {}", state.key.0, state.key.1, err);
                        time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

struct TunnelGuard {
    total: Arc<AtomicU64>,
    port: Arc<PortState>,
}

impl TunnelGuard {
    fn new(total: Arc<AtomicU64>, port: Arc<PortState>) -> Self {
        total.fetch_add(1, Ordering::Relaxed);
        port.tunnels.fetch_add(1, Ordering::Relaxed);
        Self { total, port }
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        self.total.fetch_sub(1, Ordering::Relaxed);
        self.port.tunnels.fetch_sub(1, Ordering::Relaxed);
    }
}

enum HeadRead {
    Ok(Vec<u8>, Vec<u8>),
    TooLarge,
    Closed,
}

async fn read_http_head(stream: &mut TcpStream, max_header: usize, timeout: Duration) -> HeadRead {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let deadline = Instant::now() + timeout;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return HeadRead::Closed;
        }
        let rem = deadline - now;
        let n = match time::timeout(rem, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return HeadRead::Closed,
            Ok(Ok(n)) => n,
            Ok(Err(_)) | Err(_) => return HeadRead::Closed,
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            let head_len = pos + 4;
            if head_len > max_header {
                return HeadRead::TooLarge;
            }
            let leftover = buf.split_off(head_len);
            return HeadRead::Ok(buf, leftover);
        }
        if buf.len() > max_header {
            return HeadRead::TooLarge;
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParsedRequest {
    Connect {
        host: String,
        port: u16,
    },
    PlainHttp {
        host: String,
        port: u16,
        rewritten: Vec<u8>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    BadRequest,
    MethodNotAllowed,
}

pub fn parse_http_request(head: &[u8]) -> Result<ParsedRequest, ParseError> {
    let first_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or(ParseError::BadRequest)?;
    let first_line = &head[..first_end];
    let rest = &head[first_end + 2..];
    let first_str = std::str::from_utf8(first_line).map_err(|_| ParseError::BadRequest)?;
    let mut parts = first_str.split_whitespace();
    let method_raw = parts.next().ok_or(ParseError::BadRequest)?;
    let target = parts.next().ok_or(ParseError::BadRequest)?;
    let method = method_raw.to_ascii_uppercase();

    if method == "CONNECT" {
        let (host_raw, port_str) = target.rsplit_once(':').ok_or(ParseError::BadRequest)?;
        let host = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw)
            .to_string();
        let port: u16 = port_str.parse().map_err(|_| ParseError::BadRequest)?;
        if host.is_empty() || port == 0 {
            return Err(ParseError::BadRequest);
        }
        return Ok(ParsedRequest::Connect { host, port });
    }

    if target.len() < 7 || !target[..7].eq_ignore_ascii_case("http://") {
        return Err(ParseError::MethodNotAllowed);
    }
    let after_scheme = &target[7..];
    let (authority, path_and_query) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => match after_scheme.find('?') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, "/"),
        },
    };
    let path = if path_and_query.starts_with('?') {
        format!("/{path_and_query}")
    } else if path_and_query.is_empty() {
        "/".to_string()
    } else {
        path_and_query.to_string()
    };
    // Strip optional userinfo@
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    let (host, port) = if hostport.starts_with('[') {
        let close = hostport.find(']').ok_or(ParseError::BadRequest)?;
        let h = &hostport[1..close];
        let rem = &hostport[close + 1..];
        let p = if let Some(ps) = rem.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| ParseError::BadRequest)?
        } else if rem.is_empty() {
            80
        } else {
            return Err(ParseError::BadRequest);
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = hostport.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| ParseError::BadRequest)?;
        (h.to_string(), p)
    } else {
        (hostport.to_string(), 80)
    };
    if host.is_empty() || port == 0 {
        return Err(ParseError::BadRequest);
    }

    // Reconstruct headers without Proxy-Authorization or Proxy-Connection.
    let mut rewritten = Vec::with_capacity(head.len());
    rewritten.extend_from_slice(format!("{method} {path} HTTP/1.1\r\n").as_bytes());
    let mut pos = 0;
    while pos < rest.len() {
        let next = rest[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|o| pos + o);
        let line = match next {
            Some(end) => &rest[pos..end],
            None => &rest[pos..],
        };
        if line.is_empty() {
            rewritten.extend_from_slice(b"\r\n");
            break;
        }
        let skip = if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = line[..colon].trim_ascii();
            name.eq_ignore_ascii_case(b"proxy-authorization")
                || name.eq_ignore_ascii_case(b"proxy-connection")
        } else {
            false
        };
        if !skip {
            rewritten.extend_from_slice(line);
            rewritten.extend_from_slice(b"\r\n");
        }
        pos = match next {
            Some(end) => end + 2,
            None => rest.len(),
        };
    }

    Ok(ParsedRequest::PlainHttp {
        host,
        port,
        rewritten,
    })
}

async fn handle_connection(
    core: Arc<FrontCore>,
    state: Arc<PortState>,
    mut client: TcpStream,
    peer: SocketAddr,
) {
    {
        let allowlist = core.allowlist.read().unwrap_or_else(|e| e.into_inner());
        if !allowlist.allows(peer.ip()) {
            core.allowlist_blocked.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    let _guard = TunnelGuard::new(Arc::clone(&core.total_tunnels), Arc::clone(&state));
    let header_timeout = Duration::from_secs_f64(core.limits.header_s.max(0.5));
    let (head, leftover) =
        match read_http_head(&mut client, core.limits.max_header, header_timeout).await {
            HeadRead::Ok(h, l) => (h, l),
            HeadRead::TooLarge => {
                respond(&mut client, b"431 Request Header Fields Too Large", b"").await;
                return;
            }
            HeadRead::Closed => return,
        };

    let accepted = {
        let cred = state.credential.read().unwrap_or_else(|e| e.into_inner());
        cred.accepts(&head, None)
    };
    if !accepted {
        let peer_ip = peer.ip().to_string();
        let (over_budget, should_log, total_rejected) = core.auth_limiter.record_failure(&peer_ip);
        if should_log {
            eprintln!(
                "bad credential from {} on port {} ({} refused since start)",
                peer_ip, state.key.1, total_rejected
            );
        }
        if !over_budget {
            respond(
                &mut client,
                b"407 Proxy Authentication Required",
                b"Proxy-Authenticate: Basic realm=\"relayd\"\r\n",
            )
            .await;
        }
        return;
    }

    let parsed = match parse_http_request(&head) {
        Ok(p) => p,
        Err(ParseError::BadRequest) => {
            respond(&mut client, b"400 Bad Request", b"").await;
            return;
        }
        Err(ParseError::MethodNotAllowed) => {
            respond(&mut client, b"405 Method Not Allowed", b"").await;
            return;
        }
    };

    let socks_port = state.socks_port.load(Ordering::Relaxed);
    if socks_port == 0 {
        respond(&mut client, b"502 Bad Gateway", b"X-Relay: no-upstream\r\n").await;
        return;
    }

    let wait_cap = Duration::from_secs_f64(core.limits.dial_s.max(0.5));
    let Ok(_global_permit) = time::timeout(wait_cap, core.global_sem.acquire()).await else {
        respond(
            &mut client,
            b"503 Service Unavailable",
            b"X-Relay: busy\r\n",
        )
        .await;
        return;
    };
    let Ok(_global_permit) = _global_permit else {
        return;
    };

    let Ok(_slot_permit) = time::timeout(wait_cap, state.slot_sem.acquire()).await else {
        respond(
            &mut client,
            b"503 Service Unavailable",
            b"X-Relay: slot-busy\r\n",
        )
        .await;
        return;
    };
    let Ok(_slot_permit) = _slot_permit else {
        return;
    };

    let (host, port, is_connect, plain_req) = match parsed {
        ParsedRequest::Connect { host, port } => (host, port, true, Vec::new()),
        ParsedRequest::PlainHttp {
            host,
            port,
            rewritten,
        } => (host, port, false, rewritten),
    };

    let dial_timeout = Duration::from_secs_f64(core.limits.dial_s.max(0.5));
    let mut upstream =
        match dial_socks5(socks_port, &host, port, dial_timeout, core.limits.retries).await {
            Ok(stream) => stream,
            Err(_) => {
                state.errors_502.fetch_add(1, Ordering::Relaxed);
                respond(&mut client, b"502 Bad Gateway", b"").await;
                return;
            }
        };

    tune_socket(&client);
    tune_socket(&upstream);

    if is_connect {
        respond(&mut client, b"200 Connection Established", b"").await;
        if !leftover.is_empty() && upstream.write_all(&leftover).await.is_err() {
            return;
        }
    } else {
        if upstream.write_all(&plain_req).await.is_err() {
            return;
        }
        if !leftover.is_empty() && upstream.write_all(&leftover).await.is_err() {
            return;
        }
    }

    let idle = Duration::from_secs_f64(core.limits.idle_s.max(1.0));
    pump_bidirectional(client, upstream, idle, &state).await;
}

async fn dial_socks5(
    socks_port: u16,
    host: &str,
    port: u16,
    timeout: Duration,
    retries: usize,
) -> Result<TcpStream, ()> {
    let attempts = retries.saturating_add(1).max(1);
    for attempt in 0..attempts {
        match time::timeout(timeout, socks5_handshake(socks_port, host, port)).await {
            Ok(Ok(stream)) => return Ok(stream),
            _ => {
                if attempt + 1 < attempts {
                    time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }
    Err(())
}

async fn socks5_handshake(socks_port: u16, host: &str, port: u16) -> Result<TcpStream, ()> {
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .map_err(|_| ())?;
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|_| ())?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.map_err(|_| ())?;
    if greeting != [0x05, 0x00] {
        return Err(());
    }

    let mut req = Vec::with_capacity(6 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(());
            }
            req.push(0x03);
            req.push(bytes.len() as u8);
            req.extend_from_slice(bytes);
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.map_err(|_| ())?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.map_err(|_| ())?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(());
    }
    let addr_len = match hdr[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|_| ())?;
            len[0] as usize
        }
        _ => return Err(()),
    };
    let mut tail = vec![0u8; addr_len + 2];
    stream.read_exact(&mut tail).await.map_err(|_| ())?;
    Ok(stream)
}

async fn pump_bidirectional(
    client: TcpStream,
    upstream: TcpStream,
    idle: Duration,
    state: &PortState,
) {
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let half_close_grace = idle.min(Duration::from_secs(30));

    let c2u = copy_half(&mut cr, &mut uw, idle, &state.bytes_out);
    let u2c = copy_half(&mut ur, &mut cw, idle, &state.bytes_in);

    tokio::pin!(c2u);
    tokio::pin!(u2c);

    tokio::select! {
        res = &mut c2u => {
            if res.is_ok() {
                let _ = time::timeout(half_close_grace, &mut u2c).await;
            }
        }
        res = &mut u2c => {
            if res.is_ok() {
                let _ = time::timeout(half_close_grace, &mut c2u).await;
            }
        }
    }
}

async fn copy_half<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle: Duration,
    counter: &AtomicU64,
) -> Result<(), ()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match time::timeout(idle, reader.read(&mut buf)).await {
            Ok(Ok(0)) => {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            Ok(Ok(n)) => n,
            Ok(Err(_)) | Err(_) => return Err(()),
        };
        counter.fetch_add(n as u64, Ordering::Relaxed);
        match time::timeout(idle, writer.write_all(&buf[..n])).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return Err(()),
        }
    }
}

fn tune_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_keepalive(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let keepalive = TcpKeepalive::new()
            .with_time(Duration::from_secs(60))
            .with_interval(Duration::from_secs(15));
        let _ = sock.set_tcp_keepalive(&keepalive);
    }
}

async fn respond(stream: &mut TcpStream, status: &[u8], extra: &[u8]) {
    let mut msg = Vec::with_capacity(64 + status.len() + extra.len());
    msg.extend_from_slice(b"HTTP/1.1 ");
    msg.extend_from_slice(status);
    msg.extend_from_slice(b"\r\nContent-Length: 0\r\n");
    msg.extend_from_slice(extra);
    msg.extend_from_slice(b"\r\n");
    let _ = stream.write_all(&msg).await;
}

#[allow(dead_code)]
pub fn bound_port_set(bound: &[PortKey]) -> HashSet<u16> {
    bound.iter().map(|(_, p)| *p).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connect_ipv4_domain_and_ipv6() {
        let r1 = parse_http_request(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            r1,
            ParsedRequest::Connect {
                host: "example.com".to_string(),
                port: 443
            }
        );

        let r2 =
            parse_http_request(b"CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n").unwrap();
        assert_eq!(
            r2,
            ParsedRequest::Connect {
                host: "::1".to_string(),
                port: 8443
            }
        );
    }

    #[test]
    fn parses_plain_http_and_strips_proxy_headers() {
        let raw = b"GET http://example.com:8080/hello?a=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\nX-Custom: ok\r\n\r\n";
        let parsed = parse_http_request(raw).unwrap();
        match parsed {
            ParsedRequest::PlainHttp {
                host,
                port,
                rewritten,
            } => {
                assert_eq!(host, "example.com");
                assert_eq!(port, 8080);
                let text = String::from_utf8(rewritten).unwrap();
                assert!(text.starts_with("GET /hello?a=1 HTTP/1.1\r\n"));
                assert!(text.contains("X-Custom: ok\r\n"));
                assert!(!text.to_ascii_lowercase().contains("proxy-authorization"));
                assert!(!text.to_ascii_lowercase().contains("proxy-connection"));
            }
            _ => panic!("expected PlainHttp"),
        }
    }

    #[test]
    fn rejects_non_http_method_target() {
        let raw = b"GET /relative HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(parse_http_request(raw), Err(ParseError::MethodNotAllowed));
    }

    #[tokio::test]
    async fn end_to_end_connect_through_socks5() {
        // Start an echo target server.
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // Start a minimal fake SOCKS5 server forwarding to echo_port.
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = socks.accept().await {
                let mut g = [0u8; 3];
                let _ = s.read_exact(&mut g).await;
                let _ = s.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                let _ = s.read_exact(&mut hdr).await;
                let mut addr = [0u8; 6];
                let _ = s.read_exact(&mut addr).await;
                let _ = s
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let mut target = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut target).await;
            }
        });

        // Pick a free front port.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_port = probe.local_addr().unwrap().port();
        drop(probe);

        let core = FrontCore::new(Limits::default());
        core.bind(
            "127.0.0.1".to_string(),
            front_port,
            socks_port,
            Some(Credential {
                user: "relayd".to_string(),
                passwords: vec!["s3cr3t".to_string()],
                expiring: vec![],
                anonymous: false,
            }),
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", front_port)).await.unwrap();
        // base64("relayd:s3cr3t") = cmVsYXlkOnMzY3IzdA==
        let req = format!(
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: Basic cmVsYXlkOnMzY3IzdA==\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 128];
        let n = client.read(&mut resp).await.unwrap();
        let head = String::from_utf8_lossy(&resp[..n]);
        assert!(head.starts_with("HTTP/1.1 200"), "got: {head}");

        client.write_all(b"ping-rust").await.unwrap();
        let mut echoed = [0u8; 9];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping-rust");

        core.stop_accepting().await;
    }
}
