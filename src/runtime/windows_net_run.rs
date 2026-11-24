//! Host side of a network-enabled run (N2): startup probe, proxy lifetime and environment.
//!
//! The proxy exists only while a run needs it: it is started for the run, bound to
//! 127.0.0.1 inside the provisioned port range with a fresh token, and shut down by
//! [`NetRun::finish`] (or by dropping it). A run without approved hosts, without the
//! provisioned option, or whose probe failed starts no proxy and gets no network variables.
use super::windows_net_env;
use super::windows_net_probe::{self, ProbeArgs, ProbeReport};
use super::windows_provision::NetworkAccess;
use super::{NetworkObservation, Result, WorkerError};
use crate::net_proxy::{self, Allowlist, Bind, ProxyConfig, ProxyHandle, SystemResolver};
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Keeps a proxy running for as long as its owner lives (see `ProxyHandle::keepalive`).
pub(super) type RunKeep = Arc<dyn std::any::Any + Send + Sync>;

/// Runs the probe payload inside the sandbox and returns its stdout. `keep` keeps the probe
/// proxy (and with it the held range) alive; the runner hands it to the thread that owns the
/// Job, so it outlives this future if that is dropped.
#[async_trait]
pub(super) trait ProbeRunner: Send + Sync {
    async fn run(&self, probe_exe: &Path, args: &ProbeArgs, keep: RunKeep) -> Result<String>;
}

/// Probe outcome per provisioning (manifest digest) for the life of the host process: the
/// first network-enabled run pays for it, later runs reuse the verdict.
#[derive(Default)]
pub(super) struct ProbeCache(Mutex<HashMap<String, std::result::Result<(), String>>>);

impl ProbeCache {
    fn get(&self, key: &str) -> Option<std::result::Result<(), String>> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
    }
    fn put(&self, key: &str, verdict: std::result::Result<(), String>) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_owned(), verdict);
    }
}

pub(super) fn global_cache() -> &'static ProbeCache {
    static CACHE: std::sync::OnceLock<ProbeCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(ProbeCache::default)
}

/// A started proxy plus the environment that points the payload at it.
pub(super) struct NetRun {
    handle: ProxyHandle,
    pub env: BTreeMap<String, String>,
    hosts_approved: usize,
}

pub(super) enum Plan {
    /// No network. `Some` explains in plain text why a provisioned, approved network is not offered.
    Off(Option<WorkerError>),
    On(NetRun),
}

impl NetRun {
    #[cfg(test)]
    pub fn port(&self) -> Option<u16> {
        self.handle.port()
    }
    /// Keeps the proxy running (and the range held) while the returned value lives.
    pub fn keepalive(&self) -> RunKeep {
        self.handle.keepalive()
    }
    /// Returns the content-free totals plus the local-only host list. With `release` the proxy
    /// stops; without it (the run's cleanup is unconfirmed, so payload processes may still be
    /// alive) it keeps running and holding the range until the host process exits.
    pub fn finish(self, release: bool) -> NetworkObservation {
        let totals = self.handle.totals();
        let receipt = self.handle.receipt();
        if release {
            self.handle.shutdown();
        } else {
            std::mem::forget(self.handle);
        }
        NetworkObservation {
            allowed_connections: totals.connections_allowed,
            denied_connections: totals.connections_denied.values().sum(),
            denied_hosts: receipt.denied_hosts.into_iter().map(|d| d.host).collect(),
            hosts_approved: self.hosts_approved as u64,
            unavailable: None,
        }
    }
}

fn unavailable(code: &'static str, message: impl Into<String>) -> Plan {
    Plan::Off(Some(WorkerError::new(code, message.into())))
}

/// Starts a proxy on the first free port of the range. With `reserve` the unused range ports
/// are held too, so no other local process can squat a port the filters permit (the real run
/// always reserves). The previous proxy's sockets close a moment after it is dropped, so a
/// busy range is retried briefly before giving up.
async fn start_proxy(
    ports: (u16, u16),
    allowlist: &Allowlist,
    reserve: bool,
) -> std::result::Result<ProxyHandle, WorkerError> {
    let mut attempt = 0;
    loop {
        let started = net_proxy::start(
            ProxyConfig {
                bind: Bind::Range(ports.0, ports.1),
                reserve_range: reserve,
                ..ProxyConfig::default()
            },
            allowlist.clone(),
            Arc::new(SystemResolver),
        )
        .await;
        match started {
            Err(_) if attempt < 20 => {
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            other => return other,
        }
    }
}

/// The host's own non-loopback address, found without sending anything (a UDP `connect`
/// only selects a route). `None` when there is no route.
fn own_address() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Starts a throwaway proxy (no approved hosts) and decoy listeners outside the port range,
/// runs the probe inside the sandbox and judges the result.
async fn run_probe(
    ports: (u16, u16),
    exe: &Path,
    runner: &dyn ProbeRunner,
) -> std::result::Result<(), String> {
    // Reserved like the real run: a foreign service on any range port makes this fail.
    let proxy = start_proxy(ports, &Allowlist::default(), true)
        .await
        .map_err(|e| e.message)?;
    let proxy_port = proxy.port().ok_or("The probe proxy has no port")?;
    // Decoy listeners the fence must keep the sandbox from ever reaching: loopback IPv4 and
    // IPv6 outside the provisioned range, and the host's own non-loopback address.
    let accepts = Arc::new(AtomicUsize::new(0));
    let mut watchers = Vec::new();
    let mut decoy = |ip: IpAddr| -> std::result::Result<Option<u16>, String> {
        for _ in 0..16 {
            let Ok(listener) = std::net::TcpListener::bind((ip, 0)) else {
                return Ok(None);
            };
            let port = listener.local_addr().map_err(|e| e.to_string())?.port();
            if (ports.0..=ports.1).contains(&port) {
                continue;
            }
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let listener =
                tokio::net::TcpListener::from_std(listener).map_err(|e| e.to_string())?;
            let counter = accepts.clone();
            watchers.push(tokio::spawn(async move {
                while listener.accept().await.is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            }));
            return Ok(Some(port));
        }
        Ok(None)
    };
    let decoy_v4 = decoy(IpAddr::V4(Ipv4Addr::LOCALHOST))?
        .ok_or("No loopback port outside the proxy range is free")?;
    let decoy_v6 = decoy(IpAddr::V6(Ipv6Addr::LOCALHOST))?.unwrap_or(0);
    let host_ip = own_address();
    let decoy_host = match host_ip {
        Some(ip) => decoy(ip)?,
        None => None,
    };
    let args = ProbeArgs {
        proxy_port,
        decoy_v4,
        decoy_v6,
        host_ip: host_ip.filter(|_| decoy_host.is_some()),
        decoy_host: decoy_host.unwrap_or(0),
        range: ports,
    };
    let outcome = runner.run(exe, &args, proxy.keepalive()).await;
    if matches!(&outcome, Err(e) if e.code == "cleanup_failed") {
        // The probe payload may still be running: the range stays held until the host exits.
        std::mem::forget(proxy);
    }
    // A connection that was still in flight when the probe ended must be counted too.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    for watcher in watchers {
        watcher.abort();
    }
    let stdout = outcome.map_err(|e| format!("The network probe could not run: {}", e.message))?;
    let report: ProbeReport = windows_net_probe::parse(&stdout)?;
    windows_net_probe::evaluate(&report, accepts.load(Ordering::SeqCst))
}

/// Holds every port of the provisioned range (both loopback addresses, exclusively) for the
/// whole run when no proxy does. See [`secure_range`].
pub(super) struct RangeHold(#[allow(dead_code)] Arc<net_proxy::RangeHold>);

/// Deny-all holders alive in this host process, per range: concurrent runs of different
/// provisionings that share a range share one holder instead of refusing each other.
type HolderMap = Mutex<HashMap<(u16, u16), std::sync::Weak<net_proxy::RangeHold>>>;

fn holders() -> &'static HolderMap {
    static HOLDERS: std::sync::OnceLock<HolderMap> = std::sync::OnceLock::new();
    HOLDERS.get_or_init(Default::default)
}

/// Everything that must outlive the payload tree: the deny-all range holder or the proxy.
/// It travels into the supervisor thread that owns the Job, so it is released only after the
/// whole Job has ended, even when the async caller is gone. It is leaked (held until the host
/// exits) when cleanup is unconfirmed or that thread panics.
#[derive(Default)]
pub(super) struct RunGuard {
    range: Option<RangeHold>,
    proxy: Option<RunKeep>,
}

impl RunGuard {
    pub fn new(range: Option<RangeHold>, proxy: Option<RunKeep>) -> Self {
        Self { range, proxy }
    }
    pub fn leak(mut self) {
        std::mem::forget(self.range.take());
        std::mem::forget(self.proxy.take());
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            std::mem::forget(self.range.take());
            std::mem::forget(self.proxy.take());
        }
    }
}

fn range_busy(port: u16, detail: &str) -> WorkerError {
    WorkerError::new(
        "network_range_busy",
        format!(
            "Port {port} of the sandbox proxy range is used by another program ({detail}), so it cannot be held for this run"
        ),
    )
}

/// The persistent network filters of a provisioning with the proxy option let the sandbox
/// account reach the whole proxy port range on loopback, for every run. A run without a proxy
/// therefore holds the range with a deny-all holder, and a run whose range cannot be held is
/// refused (never started "without network"): a foreign listener there would be reachable.
/// `ports` is the recorded range of a provisioning with the option, `None` without it.
/// The caller keeps the returned holder until the whole Job of the run has ended.
pub(super) async fn secure_range(
    plan: &Plan,
    ports: Option<(u16, u16)>,
) -> Result<Option<RangeHold>> {
    secure_range_retrying(plan, ports, 20).await
}

async fn secure_range_retrying(
    plan: &Plan,
    ports: Option<(u16, u16)>,
    retries: u32,
) -> Result<Option<RangeHold>> {
    let (Plan::Off(_), Some((a, b))) = (plan, ports) else {
        return Ok(None); // the proxy itself holds the range, or there is nothing to hold
    };
    // The previous holder's sockets (the probe proxy) close a moment after it is dropped.
    let mut attempt = 0;
    loop {
        match hold_shared(a, b) {
            Ok(hold) => return Ok(Some(RangeHold(hold))),
            Err(_) if attempt < retries => {
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(busy) => return Err(range_busy(busy.port, &busy.detail)),
        }
    }
}

fn hold_shared(
    a: u16,
    b: u16,
) -> std::result::Result<Arc<net_proxy::RangeHold>, net_proxy::RangeBusy> {
    let mut map = holders().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(alive) = map.get(&(a, b)).and_then(std::sync::Weak::upgrade) {
        return Ok(alive);
    }
    let hold = Arc::new(net_proxy::hold_range(a, b)?);
    map.insert((a, b), Arc::downgrade(&hold));
    Ok(hold)
}

/// Decides the network for one run. Never fails the run: every problem becomes `Off`.
pub(super) async fn prepare(
    access: &NetworkAccess,
    digest: &str,
    allowlist: &Allowlist,
    workspace: &Path,
    runner: &dyn ProbeRunner,
    cache: &ProbeCache,
) -> Plan {
    if allowlist.is_empty() {
        return Plan::Off(None);
    }
    let (ports, ca, exe) = match access {
        NetworkAccess::Off => return Plan::Off(None),
        NetworkAccess::Unavailable(message) => {
            return unavailable("network_unavailable", message.clone());
        }
        NetworkAccess::Proxy {
            ports,
            ca_bundle,
            probe_exe,
        } => ((ports.start, ports.end), ca_bundle, probe_exe),
    };
    let verdict = match cache.get(digest) {
        Some(verdict) => verdict,
        None => {
            let verdict = run_probe(ports, exe, runner).await;
            cache.put(digest, verdict.clone());
            verdict
        }
    };
    if let Err(message) = verdict {
        return unavailable(
            "network_probe_failed",
            format!("{message}. This run has no network."),
        );
    }
    let handle = match start_proxy(ports, allowlist, true).await {
        Ok(handle) => handle,
        Err(error) => return unavailable("proxy_bind_failed", error.message),
    };
    let Some(port) = handle.port() else {
        return unavailable("proxy_bind_failed", "The proxy has no port");
    };
    match windows_net_env::build(port, handle.token(), ports, ca, workspace) {
        Ok(env) => Plan::On(NetRun {
            handle,
            env,
            hosts_approved: allowlist.len(),
        }),
        Err(message) => unavailable("network_unavailable", message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::windows_provision::ProxyPorts;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    fn good() -> String {
        serde_json::to_string(&windows_net_probe::good_report()).unwrap()
    }

    struct Fake {
        calls: AtomicUsize,
        reply: Box<dyn Fn(u16, u16) -> Result<String> + Send + Sync>,
    }
    impl Fake {
        fn new(reply: impl Fn(u16, u16) -> Result<String> + Send + Sync + 'static) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                reply: Box::new(reply),
            }
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }
    #[async_trait]
    impl ProbeRunner for Fake {
        async fn run(&self, _exe: &Path, args: &ProbeArgs, _keep: RunKeep) -> Result<String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            (self.reply)(args.proxy_port, args.decoy_v4)
        }
    }

    /// Tests that start proxies share the machine's loopback ports: one at a time.
    static RANGES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Four free loopback ports (both address families) from a band below the operating
    /// system's ephemeral range (49152+). Ports handed out by `bind(:0)` elsewhere in the
    /// test binary can therefore never land inside a range chosen here, and the band is only
    /// used by tests holding [`RANGES`], so range tests cannot race each other either.
    fn free_range() -> ProxyPorts {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let v6 = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
        for _ in 0..2000 {
            let start = 30_000 + (NEXT.fetch_add(4, Ordering::SeqCst) % 9_000) as u16;
            let free = (start..start + 4).all(|port| {
                std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
                    && (!v6 || std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, port)).is_ok())
            });
            if free {
                return ProxyPorts {
                    start,
                    end: start + 3,
                };
            }
        }
        panic!("no free test port range");
    }

    /// A range of free loopback ports (nothing external is touched).
    fn access() -> NetworkAccess {
        NetworkAccess::Proxy {
            ports: free_range(),
            ca_bundle: PathBuf::from(r"C:\root\toolchains\net\ca-bundle.crt"),
            probe_exe: PathBuf::from(r"C:\root\toolchains\net\ww-net-probe.exe"),
        }
    }
    fn allow(hosts: &[&str]) -> Allowlist {
        Allowlist::from_entries(hosts.iter().copied())
    }
    fn ws() -> &'static Path {
        Path::new(r"C:\work\proj")
    }
    fn reason(plan: &Plan) -> Option<(String, String)> {
        match plan {
            Plan::Off(Some(e)) => Some((e.code.clone(), e.message.clone())),
            _ => None,
        }
    }

    #[tokio::test]
    async fn no_approved_hosts_or_no_provisioned_option_start_nothing() {
        let fake = Fake::new(|_, _| Ok(good()));
        let cache = ProbeCache::default();
        for (a, list) in [
            (access(), allow(&[])),
            (NetworkAccess::Off, allow(&["github.com"])),
        ] {
            let plan = prepare(&a, "d", &list, ws(), &fake, &cache).await;
            assert!(matches!(plan, Plan::Off(None)));
        }
        assert_eq!(fake.calls(), 0, "no probe without a need");
        // A provisioning whose proxy part failed verification explains itself, but only when
        // the user actually approved hosts.
        let down = NetworkAccess::Unavailable("filters changed".into());
        let quiet = prepare(&down, "d", &allow(&[]), ws(), &fake, &cache).await;
        assert!(matches!(quiet, Plan::Off(None)));
        let loud = prepare(&down, "d", &allow(&["github.com"]), ws(), &fake, &cache).await;
        assert_eq!(reason(&loud).unwrap().0, "network_unavailable");
    }

    #[tokio::test]
    async fn proxy_lives_exactly_as_long_as_the_run() {
        let _ranges = RANGES.lock().await;
        let fake = Fake::new(|_, _| Ok(good()));
        let cache = ProbeCache::default();
        let a = access();
        let NetworkAccess::Proxy { ports, .. } = &a else {
            unreachable!()
        };
        let plan = prepare(
            &a,
            "d",
            &allow(&["github.com", "pypi.org:443"]),
            ws(),
            &fake,
            &cache,
        )
        .await;
        let Plan::On(run) = plan else {
            panic!("{:?}", reason(&plan))
        };
        let port = run.port().unwrap();
        assert!((ports.start..=ports.end).contains(&port));
        assert_eq!(
            run.env["HTTPS_PROXY"].rsplit(':').next().unwrap(),
            port.to_string()
        );
        assert_eq!(run.env["NO_PROXY"], "");
        // Listening while the run is active (the probe proxy was already gone).
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
        );
        let seen = run.finish(true);
        assert_eq!(seen.hosts_approved, 2);
        assert_eq!((seen.allowed_connections, seen.denied_connections), (0, 0));
        assert!(seen.denied_hosts.is_empty());
        // Closed again once the run is over.
        let mut closed = false;
        for _ in 0..40 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
            {
                closed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(closed, "the proxy outlived its run");
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn the_whole_range_is_held_exclusively_on_both_loopback_addresses() {
        use socket2::{Domain, Socket, Type};
        let _ranges = RANGES.lock().await;
        let fake = Fake::new(|_, _| Ok(good()));
        let a = access();
        let NetworkAccess::Proxy { ports, .. } = &a else {
            unreachable!()
        };
        let plan = prepare(
            &a,
            "excl",
            &allow(&["github.com"]),
            ws(),
            &fake,
            &ProbeCache::default(),
        )
        .await;
        let Plan::On(run) = plan else {
            panic!("{:?}", reason(&plan))
        };
        let v6_available = std::net::TcpListener::bind("[::1]:0").is_ok();
        for port in ports.start..=ports.end {
            for ip in [
                std::net::IpAddr::from(std::net::Ipv4Addr::LOCALHOST),
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            ] {
                if ip.is_ipv6() && !v6_available {
                    continue;
                }
                // Nobody can take a range port, not even with SO_REUSEADDR (hijack attempt).
                let socket = Socket::new(
                    if ip.is_ipv4() {
                        Domain::IPV4
                    } else {
                        Domain::IPV6
                    },
                    Type::STREAM,
                    None,
                )
                .unwrap();
                socket.set_reuse_address(true).unwrap();
                let target = std::net::SocketAddr::new(ip, port);
                assert!(
                    socket.bind(&target.into()).is_err(),
                    "{target} was takeable"
                );
                // The port is held: a connection is accepted (and dropped) or served.
                assert!(
                    tokio::net::TcpStream::connect(target).await.is_ok(),
                    "{target} is not held"
                );
            }
        }
        run.finish(true);
    }

    /// Asserts that nobody can take, and everybody can reach, every port of `ports`.
    async fn assert_range_held(ports: &ProxyPorts) {
        use socket2::{Domain, Socket, Type};
        let v6_available = std::net::TcpListener::bind("[::1]:0").is_ok();
        for port in ports.start..=ports.end {
            for ip in [
                IpAddr::from(Ipv4Addr::LOCALHOST),
                IpAddr::from(Ipv6Addr::LOCALHOST),
            ] {
                if ip.is_ipv6() && !v6_available {
                    continue;
                }
                let socket = Socket::new(
                    if ip.is_ipv4() {
                        Domain::IPV4
                    } else {
                        Domain::IPV6
                    },
                    Type::STREAM,
                    None,
                )
                .unwrap();
                socket.set_reuse_address(true).unwrap();
                let target = std::net::SocketAddr::new(ip, port);
                assert!(
                    socket.bind(&target.into()).is_err(),
                    "{target} was takeable"
                );
                assert!(
                    tokio::net::TcpStream::connect(target).await.is_ok(),
                    "{target} is not held"
                );
            }
        }
    }

    fn range_of(a: &NetworkAccess) -> ProxyPorts {
        let NetworkAccess::Proxy { ports, .. } = a else {
            unreachable!()
        };
        *ports
    }

    #[tokio::test]
    async fn a_run_without_proxy_still_holds_the_whole_range() {
        let _ranges = RANGES.lock().await;
        let ports = range_of(&access());
        for plan in [
            Plan::Off(None),
            unavailable("network_probe_failed", "probe said no"),
        ] {
            let hold = secure_range(&plan, Some((ports.start, ports.end)))
                .await
                .unwrap()
                .expect("a deny-all holder");
            assert_range_held(&ports).await;
            drop(hold);
            // Released with the run: the range is free again.
            let mut free = false;
            for _ in 0..40 {
                if std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, ports.start)).is_ok() {
                    free = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert!(free, "the holder outlived its run");
        }
    }

    #[tokio::test]
    async fn concurrent_runs_share_one_deny_all_holder() {
        let _ranges = RANGES.lock().await;
        let ports = range_of(&access());
        let r = Some((ports.start, ports.end));
        let first = secure_range(&Plan::Off(None), r).await.unwrap().unwrap();
        let second = secure_range(&Plan::Off(None), r).await.unwrap().unwrap();
        drop(first);
        assert_range_held(&ports).await; // still held for the run that is still going
        drop(second);
    }

    #[tokio::test]
    async fn the_proxy_or_a_missing_option_needs_no_extra_holder() {
        let _ranges = RANGES.lock().await;
        let fake = Fake::new(|_, _| Ok(good()));
        let a = access();
        let plan = prepare(
            &a,
            "h",
            &allow(&["github.com"]),
            ws(),
            &fake,
            &ProbeCache::default(),
        )
        .await;
        let range = range_of(&a);
        assert!(
            secure_range(&plan, Some((range.start, range.end)))
                .await
                .unwrap()
                .is_none()
        );
        // No proxy permits at all: nothing to hold.
        assert!(
            secure_range(&Plan::Off(None), None)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// True once every port of `ports` can be bound again on the IPv4 loopback address.
    async fn range_released(ports: &ProxyPorts) -> bool {
        for _ in 0..40 {
            if (ports.start..=ports.end)
                .all(|p| std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, p)).is_ok())
            {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }

    async fn held_after_a_pause(ports: &ProxyPorts) {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert_range_held(ports).await;
    }

    #[tokio::test]
    async fn an_unconfirmed_probe_keeps_the_range_held() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let ports = range_of(&a);
        let fake = Fake::new(|_, _| Err(WorkerError::new("cleanup_failed", "drain unconfirmed")));
        let plan = prepare(
            &a,
            "cf",
            &allow(&["github.com"]),
            ws(),
            &fake,
            &ProbeCache::default(),
        )
        .await;
        assert!(matches!(plan, Plan::Off(Some(_))));
        // The probe payload may still be alive: nobody may take a range port.
        held_after_a_pause(&ports).await;
    }

    #[tokio::test]
    async fn an_unconfirmed_networked_run_keeps_proxy_and_range() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let ports = range_of(&a);
        let fake = Fake::new(|_, _| Ok(good()));
        let plan = prepare(
            &a,
            "cf2",
            &allow(&["github.com"]),
            ws(),
            &fake,
            &ProbeCache::default(),
        )
        .await;
        let Plan::On(run) = plan else {
            panic!("{:?}", reason(&plan))
        };
        let seen = run.finish(false);
        assert_eq!(seen.hosts_approved, 1);
        held_after_a_pause(&ports).await;
    }

    #[tokio::test]
    async fn a_keepalive_outlives_the_run_and_the_guard_decides_the_release() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let ports = range_of(&a);
        let fake = Fake::new(|_, _| Ok(good()));
        let plan = prepare(
            &a,
            "ka",
            &allow(&["github.com"]),
            ws(),
            &fake,
            &ProbeCache::default(),
        )
        .await;
        let Plan::On(run) = plan else {
            panic!("{:?}", reason(&plan))
        };
        // The async caller vanishes (future dropped): the supervisor's guard keeps the proxy.
        let guard = RunGuard::new(None, Some(run.keepalive()));
        drop(run);
        held_after_a_pause(&ports).await;
        drop(guard);
        assert!(range_released(&ports).await, "the proxy outlived its guard");
    }

    #[tokio::test]
    async fn the_guard_releases_normally_and_leaks_on_cleanup_failure_or_panic() {
        let _ranges = RANGES.lock().await;
        let r = range_of(&access());
        let pair = Some((r.start, r.end));
        let hold = secure_range(&Plan::Off(None), pair).await.unwrap();
        drop(RunGuard::new(hold, None));
        assert!(range_released(&r).await, "a normal end releases the range");

        let r = range_of(&access());
        let pair = Some((r.start, r.end));
        let hold = secure_range(&Plan::Off(None), pair).await.unwrap();
        RunGuard::new(hold, None).leak();
        held_after_a_pause(&r).await;

        let r = range_of(&access());
        let pair = Some((r.start, r.end));
        let hold = secure_range(&Plan::Off(None), pair).await.unwrap();
        let carried = RunGuard::new(hold, None);
        let thread = std::thread::spawn(move || {
            let _guard = carried;
            panic!("the supervisor thread died");
        });
        assert!(thread.join().is_err());
        held_after_a_pause(&r).await;
    }

    #[tokio::test]
    async fn a_failed_proxy_start_leaves_no_placeholder_behind() {
        let _ranges = RANGES.lock().await;
        let ports = range_of(&access());
        // A foreign listener on a middle port: the proxy takes the first port, reserves the
        // next one and then fails.
        let foreign = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, ports.start + 2)).unwrap();
        let failed = start_proxy((ports.start, ports.end), &allow(&["github.com"]), true).await;
        assert!(failed.is_err());
        drop(foreign);
        // Nothing of the failed attempt is left: the whole range can be held again at once.
        let hold = secure_range_retrying(&Plan::Off(None), Some((ports.start, ports.end)), 1)
            .await
            .expect("the failed start must not leak its placeholders");
        assert!(hold.is_some());
    }

    #[tokio::test]
    async fn a_foreign_listener_on_a_range_port_refuses_the_run() {
        let _ranges = RANGES.lock().await;
        let ports = range_of(&access());
        let (a, b) = (ports.start, ports.end);
        for foreign in ["127.0.0.1", "[::1]", "0.0.0.0", "[::]"] {
            for port in [a, b] {
                let Ok(listener) = std::net::TcpListener::bind(format!("{foreign}:{port}")) else {
                    continue; // address family not available here
                };
                for plan in [
                    Plan::Off(None),
                    unavailable("proxy_bind_failed", "Cannot bind proxy"),
                ] {
                    let refusal = match secure_range_retrying(&plan, Some((a, b)), 1).await {
                        Ok(_) => panic!("{foreign}:{port} must refuse the launch"),
                        Err(error) => error,
                    };
                    assert_eq!(refusal.code, "network_range_busy", "{foreign}:{port}");
                    assert!(
                        refusal.message.contains(&port.to_string()),
                        "{}",
                        refusal.message
                    );
                }
                drop(listener);
            }
        }
    }

    #[tokio::test]
    async fn the_probe_runs_once_per_provisioning_and_failure_is_remembered() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let cache = ProbeCache::default();
        let ok = Fake::new(|_, _| Ok(good()));
        for _ in 0..3 {
            let plan = prepare(&a, "same", &allow(&["github.com"]), ws(), &ok, &cache).await;
            assert!(matches!(plan, Plan::On(_)));
        }
        assert_eq!(ok.calls(), 1);
        let bad = Fake::new(|_, _| {
            Ok(good().replace("\"external\":\"blocked\"", "\"external\":\"open\""))
        });
        for _ in 0..2 {
            let plan = prepare(&a, "other", &allow(&["github.com"]), ws(), &bad, &cache).await;
            let (code, text) = reason(&plan).expect("no network");
            assert_eq!(code, "network_probe_failed");
            assert!(
                text.contains("external address") && text.contains("no network"),
                "{text}"
            );
        }
        assert_eq!(bad.calls(), 1);
    }

    #[tokio::test]
    async fn probe_failures_are_plain_and_the_decoy_is_the_ground_truth() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let allow = allow(&["github.com"]);
        let check = |fake: Fake| {
            let (a, allow) = (a.clone(), allow.clone());
            async move {
                let cache = ProbeCache::default();
                let plan = prepare(&a, "x", &allow, ws(), &fake, &cache).await;
                reason(&plan).map(|(_, text)| text)
            }
        };
        // The probe could not run at all.
        let text = check(Fake::new(|_, _| {
            Err(WorkerError::new("process_io", "boom"))
        }))
        .await;
        assert!(text.unwrap().contains("could not run"));
        // Garbage output.
        assert!(check(Fake::new(|_, _| Ok("hello".into()))).await.is_some());
        // Proxy not reachable.
        let text = check(Fake::new(|_, _| {
            Ok(good().replace("\"reachable\"", "\"unreachable\""))
        }))
        .await;
        assert!(text.unwrap().contains("proxy port"));
        // The probe claims everything is blocked, but the decoy saw a connection.
        let text = check(Fake::new(|_, decoy| {
            std::net::TcpStream::connect(("127.0.0.1", decoy)).unwrap();
            Ok(good())
        }))
        .await;
        assert!(text.unwrap().contains("outside the proxy range"));
        // The decoy never sits inside the provisioned range.
        let seen = std::sync::Arc::new(Mutex::new(None));
        let sink = seen.clone();
        let NetworkAccess::Proxy { ports, .. } = a.clone() else {
            unreachable!()
        };
        let cache = ProbeCache::default();
        let fake = Fake::new(move |proxy, decoy| {
            *sink.lock().unwrap() = Some((proxy, decoy));
            Ok(good())
        });
        let plan = prepare(&a, "y", &allow, ws(), &fake, &cache).await;
        assert!(matches!(plan, Plan::On(_)));
        let (proxy, decoy) = seen.lock().unwrap().unwrap();
        assert!((ports.start..=ports.end).contains(&proxy));
        assert!(!(ports.start..=ports.end).contains(&decoy));
    }

    #[tokio::test]
    async fn occupied_range_downgrades_to_no_network() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let NetworkAccess::Proxy { ports, .. } = &a else {
            unreachable!()
        };
        // Occupy every port of the range.
        let mut holders = Vec::new();
        for port in ports.start..=ports.end {
            if let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", port)) {
                holders.push(l);
            }
        }
        let fake = Fake::new(|_, _| Ok(good()));
        let plan = prepare(
            &a,
            "z",
            &allow(&["github.com"]),
            ws(),
            &fake,
            &ProbeCache::default(),
        )
        .await;
        let code = reason(&plan).map(|(code, _)| code);
        // The probe proxy cannot bind either; if a stray port was free for it, the real proxy
        // finds the range taken. Either way: no network, and a plain reason.
        assert!(
            matches!(
                code.as_deref(),
                Some("network_probe_failed" | "proxy_bind_failed")
            ),
            "{code:?}"
        );
        drop(holders);
    }
}
