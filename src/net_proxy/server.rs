//! Listener, request parsing, policy checks and the byte relay of the CONNECT proxy.
use super::allowlist::{Allowlist, Host, Target, TargetError, parse_authority};
use super::sni::{self, Sni};
use super::{DenyReason, ProxyCounters, ProxyTotals, ReceiptLog, RunReceipt};
use crate::core::WorkerError;
use async_trait::async_trait;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Where the proxy listens. TCP listeners bind loopback only (IPv4 and, when available, IPv6).
#[derive(Debug, Clone)]
pub enum Bind {
    /// A given port; 0 picks a free port.
    Port(u16),
    /// First free port inside the inclusive range.
    Range(u16, u16),
    /// Unix socket path (Linux/macOS); created with mode 0600.
    #[cfg(unix)]
    Unix(PathBuf),
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_connections: usize,
    /// Bytes relayed in both directions over the whole run.
    pub max_total_bytes: u64,
    pub idle_timeout: Duration,
    pub header_timeout: Duration,
    /// Deadline for the request head before authentication succeeded.
    pub pre_auth_timeout: Duration,
    /// Connections that have not authenticated yet; separate from `max_connections`.
    pub max_pre_auth: usize,
    pub max_header_bytes: usize,
    pub resolve_timeout: Duration,
    pub connect_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 32,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            idle_timeout: Duration::from_secs(60),
            header_timeout: Duration::from_secs(10),
            pre_auth_timeout: Duration::from_secs(2),
            max_pre_auth: 16,
            max_header_bytes: 8 * 1024,
            resolve_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Clone)]
pub struct ProxyConfig {
    pub bind: Bind,
    /// Per-run secret; `None` generates a random one.
    pub token: Option<String>,
    pub limits: Limits,
    /// Close tunnels whose TLS ClientHello names another host than the CONNECT target.
    pub sni_check: bool,
    /// Address acceptance policy. The default is `runtime::public_ip`; only tests replace it.
    pub address_ok: fn(IpAddr) -> bool,
    /// With `Bind::Range`: also hold the unused range ports so no other local process can
    /// squat them; start fails if one is already taken. Default false.
    pub reserve_range: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind: Bind::Port(0),
            token: None,
            limits: Limits::default(),
            sni_check: true,
            address_ok: crate::runtime::public_ip,
            reserve_range: false,
        }
    }
}

#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
}

pub struct SystemResolver;

#[async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }
}

/// 256 bits of OS randomness as hex.
pub fn generate_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Constant-time equality (digests are compared, so length does not leak either).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let (x, y) = (Sha256::digest(a), Sha256::digest(b));
    x.iter()
        .zip(y.iter())
        .fold(0u8, |acc, (p, q)| acc | (p ^ q))
        == 0
}

struct Shared {
    cfg: ProxyConfig,
    token: String,
    allow: Allowlist,
    resolver: Arc<dyn Resolver>,
    counters: ProxyCounters,
    receipt: ReceiptLog,
    total_bytes: AtomicU64,
    permits: Arc<Semaphore>,
    pre_auth: Arc<Semaphore>,
    cancel: CancellationToken,
}

/// Ends the proxy (cancels every task) when the last owner is gone. [`ProxyHandle::keepalive`]
/// hands out more owners, so a supervisor thread can keep the proxy and its range alive for
/// exactly as long as the sandboxed process tree.
struct ProxyLife(CancellationToken);

impl Drop for ProxyLife {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub struct ProxyHandle {
    shared: Arc<Shared>,
    life: Arc<ProxyLife>,
    /// Bound loopback addresses (IPv4 first); empty for a Unix socket.
    pub addrs: Vec<SocketAddr>,
    #[cfg(unix)]
    pub unix_path: Option<PathBuf>,
}

impl ProxyHandle {
    pub fn token(&self) -> &str {
        &self.shared.token
    }
    pub fn port(&self) -> Option<u16> {
        self.addrs.first().map(|a| a.port())
    }
    /// `Proxy-Authorization` header value for clients.
    pub fn auth_header(&self) -> String {
        let raw = format!("run:{}", self.shared.token);
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }
    pub fn totals(&self) -> ProxyTotals {
        self.shared.counters.snapshot()
    }
    pub fn receipt(&self) -> RunReceipt {
        self.shared.receipt.snapshot()
    }
    /// Explicit end of the proxy, whoever else still holds a keepalive.
    pub fn shutdown(&self) {
        self.shared.cancel.cancel();
    }
    /// A token that keeps the proxy (and the range it holds) running after this handle is
    /// dropped: the proxy ends when the handle and every keepalive are gone, or at `shutdown`.
    pub fn keepalive(&self) -> Arc<dyn std::any::Any + Send + Sync> {
        self.life.clone()
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(p) = &self.unix_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Exclusive socket bound to `addr` (not listening yet). On Windows it gets
/// `SO_EXCLUSIVEADDRUSE` before `bind`, so a local process cannot bind the same port with
/// `SO_REUSEADDR` and steal connections (the filters permit the whole port range). A foreign
/// bind to a wildcard address can still succeed next to a specific loopback bind; the specific
/// loopback listener then wins the connections.
fn bind_exclusive(addr: SocketAddr) -> std::io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(
        if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            SO_EXCLUSIVEADDRUSE, SOL_SOCKET, setsockopt,
        };
        let on: i32 = 1;
        let code = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&on as *const i32).cast(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if code != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    Ok(socket)
}

/// Plain (non-Tokio) exclusive listening socket: it holds its port without any accept loop.
fn listen_std(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let socket = bind_exclusive(addr)?;
    socket.listen(1024)?;
    Ok(socket.into())
}

fn listen_exclusive(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let listener = listen_std(addr)?;
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

/// A deny-all holder: plain listening sockets on every port of a range, on 127.0.0.1 and (when
/// the host has it) ::1, each exclusive. Nothing else can bind there, and no accept loop or
/// runtime is needed (connections just wait in the backlog). Dropping releases the ports;
/// `std::mem::forget` keeps them until the process exits.
pub struct RangeHold {
    _sockets: Vec<std::net::TcpListener>,
}

/// A range port that something else already holds.
#[derive(Debug)]
pub struct RangeBusy {
    pub port: u16,
    /// The address (and so the family) whose bind failed: `127.0.0.1`, `[::1]`, `0.0.0.0`
    /// (a wildcard IPv4 listener) or `[::]` (a wildcard IPv6 listener).
    pub address: String,
    pub detail: String,
}

/// Binds the placeholder listeners of one port: `Err` when the port is taken (a wildcard
/// listener counts); IPv6 is skipped only when the host has no IPv6 loopback at all.
fn reserve_port(port: u16) -> Result<Vec<std::net::TcpListener>, std::io::Error> {
    reserve_port_at(port).map_err(|(_, e)| e)
}

/// Like `reserve_port`, but a failure also names the address that could not be bound.
fn reserve_port_at(port: u16) -> Result<Vec<std::net::TcpListener>, (SocketAddr, std::io::Error)> {
    refuse_wildcard_listener_at(port)?;
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut held = vec![listen_std(v4).map_err(|e| (v4, e))?];
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    match listen_std(v6) {
        Ok(l) => held.push(l),
        Err(e) if ipv6_loopback_missing(&e) => {}
        Err(e) => return Err((v6, e)),
    }
    Ok(held)
}

/// Fails when anything listens on `port` on a wildcard address (0.0.0.0 or [::]). Binding the
/// loopback address specifically would still succeed next to it and win the connections, but a
/// wildcard listener on a permitted port is a foreign service that should not be there, so the
/// range counts as taken. The probe only binds (never listens, so no firewall prompt and no
/// moment of accepting LAN connections) and closes the socket again at once.
fn refuse_wildcard_listener(port: u16) -> Result<(), std::io::Error> {
    refuse_wildcard_listener_at(port).map_err(|(_, e)| e)
}

fn refuse_wildcard_listener_at(port: u16) -> Result<(), (SocketAddr, std::io::Error)> {
    let v4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    bind_exclusive(v4).map_err(|e| (v4, e))?;
    let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
    match bind_exclusive(v6) {
        Ok(_) => Ok(()),
        Err(e) if ipv6_loopback_missing(&e) => Ok(()),
        Err(e) => Err((v6, e)),
    }
}

/// Winsock errors that mean "this host has no IPv6 loopback" (not "the port is taken").
fn ipv6_loopback_missing(e: &std::io::Error) -> bool {
    // WSAEAFNOSUPPORT, WSAEADDRNOTAVAIL, WSAEPROTONOSUPPORT, WSAESOCKTNOSUPPORT
    matches!(e.raw_os_error(), Some(10047 | 10049 | 10043 | 10044))
        || e.kind() == std::io::ErrorKind::AddrNotAvailable
        || e.kind() == std::io::ErrorKind::Unsupported
}

/// Accepts and drops, so a client of a placeholder port sees the connection end at once.
fn spawn_placeholder(l: std::net::TcpListener, cancel: CancellationToken) -> std::io::Result<()> {
    l.set_nonblocking(true)?;
    let l = TcpListener::from_std(l)?;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                r = l.accept() => if r.is_err() { tokio::time::sleep(Duration::from_millis(50)).await },
            }
        }
    });
    Ok(())
}

/// Holds every port of `a..=b` without running a proxy (a deny-all holder). Nothing is held
/// when it fails (every socket made so far is dropped).
pub fn hold_range(a: u16, b: u16) -> Result<RangeHold, RangeBusy> {
    let mut sockets = Vec::new();
    for port in a..=b {
        sockets.extend(reserve_port_at(port).map_err(|(addr, e)| RangeBusy {
            port,
            address: match addr.ip() {
                std::net::IpAddr::V4(ip) => ip.to_string(),
                std::net::IpAddr::V6(ip) => format!("[{ip}]"),
            },
            detail: e.to_string(),
        })?);
    }
    Ok(RangeHold { _sockets: sockets })
}

fn bind_err(e: impl std::fmt::Display) -> WorkerError {
    WorkerError::new("proxy_bind_failed", format!("Cannot bind proxy: {e}"))
}

async fn bind_tcp(bind: &Bind, reserve: bool) -> Result<Vec<TcpListener>, WorkerError> {
    let candidates: Vec<u16> = match bind {
        Bind::Port(0) => vec![0; 16],
        Bind::Port(p) => vec![*p],
        Bind::Range(a, b) if a <= b => (*a..=*b).collect(),
        _ => return Err(bind_err("invalid port range")),
    };
    let mut last = None;
    for port in candidates {
        if reserve
            && port != 0
            && let Err(e) = refuse_wildcard_listener(port)
        {
            last = Some(e);
            continue;
        }
        let v4 = match listen_exclusive(SocketAddr::from((Ipv4Addr::LOCALHOST, port))) {
            Ok(l) => l,
            Err(e) => {
                last = Some(e);
                continue;
            }
        };
        let actual = v4.local_addr().map_err(bind_err)?.port();
        match listen_exclusive(SocketAddr::from((Ipv6Addr::LOCALHOST, actual))) {
            Ok(v6) => return Ok(vec![v4, v6]),
            // IPv6 loopback not available on this host: IPv4 only.
            Err(e) if ipv6_loopback_missing(&e) => return Ok(vec![v4]),
            Err(e) => {
                last = Some(e);
            }
        }
    }
    Err(bind_err(last.map_or("no port".into(), |e| e.to_string())))
}

/// Binds a Unix socket at `path` that is private (0600) from the moment it exists at `path`,
/// without touching the process-wide umask (which would race with other threads creating files).
/// The socket is bound inside a fresh staging directory created with mode 0700 next to `path`
/// (same filesystem); nobody else can reach it through that directory, so the chmod to 0600 and
/// the rename to `path` happen without any window where another user could connect. A bound
/// socket keeps working after `rename`, because connect resolves the path to the inode.
#[cfg(unix)]
fn bind_unix_private(path: &std::path::Path) -> Result<tokio::net::UnixListener, WorkerError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct Staging(std::path::PathBuf);
    impl Drop for Staging {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| bind_err("unix socket path has no file name"))?;
    let dir = parent.join(format!(
        ".wwsock-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    // mode() is only masked further by the umask, so the directory is never more permissive.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(bind_err)?;
    let staging = Staging(dir);
    let meta = std::fs::symlink_metadata(&staging.0).map_err(bind_err)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != me || meta.mode() & 0o077 != 0 {
        return Err(bind_err("unix socket staging directory is not private"));
    }
    let staged = staging.0.join(name);
    let listener = tokio::net::UnixListener::bind(&staged).map_err(bind_err)?;
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600)).map_err(bind_err)?;
    std::fs::rename(&staged, path).map_err(bind_err)?;
    Ok(listener)
}

fn new_shared(cfg: ProxyConfig, allow: Allowlist, resolver: Arc<dyn Resolver>) -> Arc<Shared> {
    let token = cfg.token.clone().unwrap_or_else(generate_token);
    Arc::new(Shared {
        permits: Arc::new(Semaphore::new(cfg.limits.max_connections)),
        pre_auth: Arc::new(Semaphore::new(cfg.limits.max_pre_auth.max(1))),
        token,
        allow,
        resolver,
        counters: ProxyCounters::default(),
        receipt: ReceiptLog::default(),
        total_bytes: AtomicU64::new(0),
        cancel: CancellationToken::new(),
        cfg,
    })
}

/// Accept loop of one TCP listener. It ends, and drops (closes) the listener, on cancel.
fn spawn_tcp_accept(sh: Arc<Shared>, listener: TcpListener) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = sh.cancel.cancelled() => break,
                r = listener.accept() => match r {
                    Ok((s, _)) => spawn_conn(sh.clone(), s),
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                },
            }
        }
    });
}

fn handle_for(shared: Arc<Shared>, addrs: Vec<SocketAddr>) -> ProxyHandle {
    ProxyHandle {
        life: Arc::new(ProxyLife(shared.cancel.clone())),
        shared,
        addrs,
        #[cfg(unix)]
        unix_path: None,
    }
}

/// Serves an already bound and listening socket (for example one opened inside a job's network
/// namespace). `cfg.bind` and `cfg.reserve_range` are ignored. Shutdown stops the accept loop
/// and closes the listener.
pub async fn start_on(
    listener: std::net::TcpListener,
    cfg: ProxyConfig,
    allow: Allowlist,
    resolver: Arc<dyn Resolver>,
) -> Result<ProxyHandle, WorkerError> {
    let serve_err = |e: std::io::Error| {
        WorkerError::new(
            "proxy_bind_failed",
            format!("Cannot serve proxy listener: {e}"),
        )
    };
    listener.set_nonblocking(true).map_err(serve_err)?;
    let addr = listener.local_addr().map_err(serve_err)?;
    let listener = TcpListener::from_std(listener).map_err(serve_err)?;
    let shared = new_shared(cfg, allow, resolver);
    spawn_tcp_accept(shared.clone(), listener);
    Ok(handle_for(shared, vec![addr]))
}

/// Both loopback listeners of one ephemeral port, strictly: `[::1]` that is missing or taken
/// is an error (there is no IPv4-only fallback), so no other local process can hold `[::1]:P`
/// and receive a direct connection that the sandbox profile allows for `localhost:P`.
pub fn bind_loopback_dual_strict() -> Result<Vec<std::net::TcpListener>, WorkerError> {
    bind_dual_strict_with(&listen_std)
}

/// [`bind_loopback_dual_strict`] with an injectable socket factory (tests).
#[doc(hidden)]
pub fn bind_dual_strict_with(
    listen: &dyn Fn(SocketAddr) -> std::io::Result<std::net::TcpListener>,
) -> Result<Vec<std::net::TcpListener>, WorkerError> {
    let mut last = None;
    for _ in 0..16 {
        let v4 = listen(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).map_err(bind_err)?;
        let port = v4.local_addr().map_err(bind_err)?.port();
        match listen(SocketAddr::from((Ipv6Addr::LOCALHOST, port))) {
            Ok(v6) => return Ok(vec![v4, v6]),
            // The port is taken on ::1 only: try another one.
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => last = Some(e),
            Err(e) => return Err(bind_err(format!("[::1] is unavailable: {e}"))),
        }
    }
    Err(bind_err(last.map_or("no port".into(), |e| e.to_string())))
}

/// [`start_on`] for several already bound listeners that share one proxy (one token, one set
/// of counters).
pub async fn start_on_many(
    listeners: Vec<std::net::TcpListener>,
    cfg: ProxyConfig,
    allow: Allowlist,
    resolver: Arc<dyn Resolver>,
) -> Result<ProxyHandle, WorkerError> {
    let serve_err = |e: std::io::Error| {
        WorkerError::new(
            "proxy_bind_failed",
            format!("Cannot serve proxy listener: {e}"),
        )
    };
    let mut prepared = Vec::new();
    for listener in listeners {
        listener.set_nonblocking(true).map_err(serve_err)?;
        let addr = listener.local_addr().map_err(serve_err)?;
        prepared.push((addr, TcpListener::from_std(listener).map_err(serve_err)?));
    }
    let shared = new_shared(cfg, allow, resolver);
    let mut addrs = Vec::new();
    for (addr, listener) in prepared {
        addrs.push(addr);
        spawn_tcp_accept(shared.clone(), listener);
    }
    Ok(handle_for(shared, addrs))
}

pub async fn start(
    cfg: ProxyConfig,
    allow: Allowlist,
    resolver: Arc<dyn Resolver>,
) -> Result<ProxyHandle, WorkerError> {
    let shared = new_shared(cfg, allow, resolver);
    #[cfg(unix)]
    if let Bind::Unix(path) = shared.cfg.bind.clone() {
        let _ = std::fs::remove_file(&path);
        let listener = bind_unix_private(&path)?;
        let sh = shared.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sh.cancel.cancelled() => break,
                    r = listener.accept() => match r {
                        Ok((s, _)) => spawn_conn(sh.clone(), s),
                        Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                    },
                }
            }
        });
        let mut handle = handle_for(shared, Vec::new());
        handle.unix_path = Some(path);
        return Ok(handle);
    }
    let mut addrs = Vec::new();
    let listeners = bind_tcp(&shared.cfg.bind, shared.cfg.reserve_range).await?;
    if let (true, Bind::Range(a, b)) = (shared.cfg.reserve_range, &shared.cfg.bind) {
        let own = listeners[0].local_addr().map_err(bind_err)?.port();
        // Reserve every port first and start the placeholders only when all succeeded: a
        // failure drops the sockets made so far, nothing is left holding the range.
        let mut placeholders = Vec::new();
        for port in (*a..=*b).filter(|p| *p != own) {
            let held = reserve_port(port)
                .map_err(|e| bind_err(format!("range port {port} is already in use ({e})")))?;
            placeholders.extend(held);
        }
        for l in placeholders {
            spawn_placeholder(l, shared.cancel.clone()).map_err(bind_err)?;
        }
    }
    for listener in listeners {
        addrs.push(listener.local_addr().map_err(bind_err)?);
        spawn_tcp_accept(shared.clone(), listener);
    }
    Ok(handle_for(shared, addrs))
}

fn spawn_conn<S>(sh: Arc<Shared>, stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        // Unauthenticated peers only ever hold a pre-auth slot, briefly.
        let Ok(pre) = sh.pre_auth.clone().try_acquire_owned() else {
            sh.counters.deny(DenyReason::Limit);
            sh.receipt.denied(None, DenyReason::Limit);
            let mut s = stream;
            let _ = reply(
                &mut s,
                "503 Service Unavailable",
                Some(DenyReason::Limit),
                &[],
            )
            .await;
            return;
        };
        handle(&sh, stream, pre).await;
    });
}

async fn reply<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    status: &str,
    reason: Option<DenyReason>,
    extra: &[&str],
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n");
    if let Some(r) = reason {
        out.push_str(&format!("X-Werk-Proxy-Error: {}\r\n", r.error_code()));
    }
    for h in extra {
        out.push_str(h);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    s.write_all(out.as_bytes()).await?;
    s.shutdown().await?;
    // Briefly drain unread request bytes so closing does not reset the connection
    // and discard the response we just sent.
    let _ = tokio::time::timeout(
        Duration::from_millis(50),
        tokio::io::copy(s, &mut tokio::io::sink()),
    )
    .await;
    Ok(())
}

/// Read until the blank line; returns the header block and any bytes read past it.
async fn read_head<S: AsyncRead + Unpin>(
    s: &mut S,
    max: usize,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(pos + 4);
            return Ok((buf, rest));
        }
        if buf.len() > max {
            return Err("431 Request Header Fields Too Large");
        }
        match s.read(&mut chunk).await {
            Ok(0) | Err(_) => return Err("400 Bad Request"),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn auth_ok(head: &str, token: &str) -> bool {
    let expected = format!("run:{token}");
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let value = value.trim();
        let Some((scheme, cred)) = value.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(cred.trim()) else {
            return false;
        };
        return ct_eq(&raw, expected.as_bytes());
    }
    false
}

fn display_target(t: &Target) -> String {
    match &t.host {
        Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", t.port),
        h => format!("{}:{}", h.canonical(), t.port),
    }
}

async fn handle<S>(sh: &Shared, mut client: S, pre: tokio::sync::OwnedSemaphorePermit)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let limits = &sh.cfg.limits;
    let head = tokio::time::timeout(
        limits.header_timeout.min(limits.pre_auth_timeout),
        read_head(&mut client, limits.max_header_bytes),
    )
    .await;
    let (head, mut early) = match head {
        Ok(Ok(v)) => v,
        Ok(Err(status)) => {
            let _ = reply(&mut client, status, None, &[]).await;
            return;
        }
        Err(_) => {
            let _ = reply(&mut client, "408 Request Timeout", None, &[]).await;
            return;
        }
    };
    let Ok(head) = std::str::from_utf8(&head) else {
        let _ = reply(&mut client, "400 Bad Request", None, &[]).await;
        return;
    };
    if !auth_ok(head, &sh.token) {
        sh.counters.deny(DenyReason::BadAuth);
        sh.receipt.denied(None, DenyReason::BadAuth);
        let _ = reply(
            &mut client,
            "407 Proxy Authentication Required",
            Some(DenyReason::BadAuth),
            &["Proxy-Authenticate: Basic realm=\"werk-proxy\""],
        )
        .await;
        return;
    }
    // Authenticated: take a real connection slot and release the pre-auth one.
    let Ok(_permit) = sh.permits.clone().try_acquire_owned() else {
        deny(sh, &mut client, None, DenyReason::Limit).await;
        return;
    };
    drop(pre);
    let line = head.split("\r\n").next().unwrap_or("");
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        let _ = reply(&mut client, "400 Bad Request", None, &[]).await;
        return;
    }
    if parts[0] != "CONNECT" {
        let _ = reply(
            &mut client,
            "405 Method Not Allowed",
            None,
            &["Allow: CONNECT"],
        )
        .await;
        return;
    }
    let target = match parse_authority(parts[1], super::allowlist::DEFAULT_PORT) {
        Ok(t) => t,
        Err(e) => {
            // Userinfo, non-ASCII or malformed names: refuse without echoing the raw text.
            let _: TargetError = e;
            deny(sh, &mut client, None, DenyReason::NotAllowed).await;
            return;
        }
    };
    let shown = display_target(&target);
    if !sh.allow.allows(&target) {
        deny(sh, &mut client, Some(&shown), DenyReason::NotAllowed).await;
        return;
    }
    if sh.total_bytes.load(Ordering::Relaxed) >= limits.max_total_bytes {
        deny(sh, &mut client, Some(&shown), DenyReason::Limit).await;
        return;
    }
    // Resolve once on the host; every address must pass; connect only to those addresses.
    let addrs: Vec<SocketAddr> = match &target.host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
        Host::Name(name) => {
            match tokio::time::timeout(
                limits.resolve_timeout,
                sh.resolver.resolve(name, target.port),
            )
            .await
            {
                Ok(Ok(a)) => a,
                _ => {
                    let _ = reply(&mut client, "502 Bad Gateway", None, &[]).await;
                    return;
                }
            }
        }
    };
    if addrs.is_empty() || addrs.len() > 16 || addrs.iter().any(|a| !(sh.cfg.address_ok)(a.ip())) {
        if addrs.is_empty() {
            let _ = reply(&mut client, "502 Bad Gateway", None, &[]).await;
        } else {
            deny(sh, &mut client, Some(&shown), DenyReason::PrivateAddress).await;
        }
        return;
    }
    let mut upstream = None;
    for addr in &addrs {
        if let Ok(Ok(s)) =
            tokio::time::timeout(limits.connect_timeout, TcpStream::connect(addr)).await
        {
            upstream = Some(s);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        let _ = reply(&mut client, "502 Bad Gateway", None, &[]).await;
        return;
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    if sh.cfg.sni_check && matches!(target.host, Host::Name(_)) {
        let want = target.host.canonical();
        let peek = tokio::time::timeout(limits.header_timeout, async {
            let mut chunk = [0u8; 2048];
            loop {
                match sni::parse_client_hello(&early) {
                    Sni::Incomplete => {}
                    other => return other,
                }
                if early.len() > sni::MAX_RECORD + 5 {
                    return Sni::NotTls;
                }
                match client.read(&mut chunk).await {
                    Ok(0) | Err(_) => return Sni::NotTls,
                    Ok(n) => early.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await
        .unwrap_or(Sni::NotTls);
        // Mismatch, missing/non-TLS, or ECH (an outer SNI could hide the inner name).
        if peek != Sni::Name(want) {
            sh.counters.deny(DenyReason::SniMismatch);
            sh.receipt.denied(Some(&shown), DenyReason::SniMismatch);
            return; // dropping both sockets closes the tunnel
        }
    }
    sh.counters.allow();
    sh.receipt.allowed(&shown);
    relay(sh, &mut client, &mut upstream, &early).await;
}

async fn deny<S: AsyncRead + AsyncWrite + Unpin>(
    sh: &Shared,
    client: &mut S,
    target: Option<&str>,
    reason: DenyReason,
) {
    sh.counters.deny(reason);
    sh.receipt.denied(target, reason);
    let status = match reason {
        DenyReason::Limit => "503 Service Unavailable",
        _ => "403 Forbidden",
    };
    let _ = reply(client, status, Some(reason), &[]).await;
}

async fn relay<A, B>(sh: &Shared, client: &mut A, upstream: &mut B, early: &[u8])
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let idle = sh.cfg.limits.idle_timeout;
    let max = sh.cfg.limits.max_total_bytes;
    let spend = |n: usize| -> bool {
        let used = sh.total_bytes.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
        if used > max {
            sh.counters.byte_limit();
            false
        } else {
            true
        }
    };
    if !early.is_empty() {
        if !spend(early.len()) || upstream.write_all(early).await.is_err() {
            return;
        }
        sh.counters.bytes(early.len() as u64, 0);
    }
    let (mut a, mut b) = ([0u8; 16 * 1024], [0u8; 16 * 1024]);
    let (mut client_done, mut upstream_done) = (false, false);
    while !(client_done && upstream_done) {
        tokio::select! {
            r = client.read(&mut a), if !client_done => match r {
                Ok(n) if n > 0 => {
                    if !spend(n) { return; }
                    sh.counters.bytes(n as u64, 0);
                    if !matches!(tokio::time::timeout(idle, upstream.write_all(&a[..n])).await, Ok(Ok(()))) { return; }
                }
                _ => { client_done = true; let _ = upstream.shutdown().await; }
            },
            r = upstream.read(&mut b), if !upstream_done => match r {
                Ok(n) if n > 0 => {
                    if !spend(n) { return; }
                    sh.counters.bytes(0, n as u64);
                    if !matches!(tokio::time::timeout(idle, client.write_all(&b[..n])).await, Ok(Ok(()))) { return; }
                }
                _ => { upstream_done = true; let _ = client.shutdown().await; }
            },
            _ = tokio::time::sleep(idle) => return,
            _ = sh.cancel.cancelled() => return,
        }
    }
}
