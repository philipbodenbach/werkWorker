//! Host side of a network-enabled run (N2): startup probe, proxy lifetime and environment.
//!
//! The proxy exists only while a run needs it: it is started for the run, bound to
//! 127.0.0.1 inside the provisioned port range with a fresh token, and shut down by
//! [`NetRun::finish`] (or by dropping it). A run without approved hosts starts no proxy and
//! gets no network variables. A run **with** approved hosts that cannot be served (the
//! sandbox was provisioned without the option, its setup no longer matches, the fence probe
//! failed or could not run, the proxy could not start, the environment could not be built)
//! fails before the payload, with the code and text of the failure rule
//! (`super::net_failure`, design 3.8). There is no offline run with a reason.
use super::net_failure::{self, Detail, Reason};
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
pub(super) struct ProbeCache(Mutex<HashMap<String, std::result::Result<(), &'static str>>>);

impl ProbeCache {
    fn get(&self, key: &str) -> Option<std::result::Result<(), &'static str>> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
    }
    fn put(&self, key: &str, verdict: std::result::Result<(), &'static str>) {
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
    /// No approved hosts: no proxy, no network variables. It is never a degraded outcome of
    /// approved hosts: [`prepare`] fails for those.
    Off,
    On(NetRun),
}

/// How a probe ended. Only a parsed and evaluated report is a verdict (and is cached); a probe
/// that could not run says nothing about the fence and is never cached (plan I-1).
enum ProbeEnd {
    /// The report was parsed and evaluated and the fence failed: the cached fixed sentence.
    Verdict(&'static str),
    /// The probe did not run to a report: `cancelled`, `cleanup_failed` or an unconfirmed
    /// fence (`network_unavailable`).
    NotRun(WorkerError),
}

impl ProbeEnd {
    /// A setup problem of the probe itself (no proxy, no decoy): the fence is unconfirmed. The
    /// detail is a [`Detail`], so no text of a lower error gets into the message.
    fn unchecked(detail: Detail) -> Self {
        ProbeEnd::NotRun(net_failure::unavailable(Reason::FenceUnchecked, detail))
    }

    /// An unconfirmed fence because of a fixed sentence.
    fn unconfirmed(text: &'static str) -> Self {
        Self::unchecked(Detail::Fixed(text))
    }

    /// An unconfirmed fence because of an I/O error: only its kind is kept.
    fn io(error: &std::io::Error) -> Self {
        Self::unchecked(Detail::of(error))
    }
}

impl NetRun {
    #[cfg(test)]
    pub fn port(&self) -> Option<u16> {
        self.handle.port()
    }
    /// The run's proxy token (the password of the payload's proxy URL): the network run
    /// redacts it from the output of the payload.
    pub fn token(&self) -> &str {
        self.handle.token()
    }
    /// Keeps the proxy running (and the range held) while the returned value lives.
    pub fn keepalive(&self) -> RunKeep {
        self.handle.keepalive()
    }
    /// Returns the content-free totals plus the local-only host list. With `release` the proxy
    /// stops; without it (the run's cleanup is unconfirmed, so payload processes may still be
    /// alive) it keeps running and holding the range until the host process exits.
    pub fn finish(self, release: bool) -> NetworkObservation {
        let observation = super::network_observation(&self.handle, self.hosts_approved);
        if release {
            self.handle.shutdown();
        } else {
            std::mem::forget(self.handle);
        }
        observation
    }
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

/// Decoy tasks of one probe; they stop (and their sockets close) when this is dropped.
struct Watchers(Vec<tokio::task::JoinHandle<()>>);

impl Drop for Watchers {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Starts a throwaway proxy (no approved hosts) and decoy listeners outside the port range,
/// runs the probe inside the sandbox and judges the result.
async fn run_probe(
    ports: (u16, u16),
    exe: &Path,
    runner: &dyn ProbeRunner,
) -> std::result::Result<(), ProbeEnd> {
    // Reserved like the real run: a foreign service on any range port makes this fail.
    let proxy = start_proxy(ports, &Allowlist::default(), true)
        .await
        .map_err(|_| ProbeEnd::unconfirmed("the probe proxy could not be started"))?;
    let proxy_port = proxy
        .port()
        .ok_or_else(|| ProbeEnd::unconfirmed("the probe proxy has no port"))?;
    // Decoys the fence must keep the sandbox from ever reaching: TCP listeners and UDP sockets
    // on loopback IPv4 and IPv6 outside the provisioned range, and on the host's own
    // non-loopback address. A TCP connection, or a UDP datagram carrying this run's random
    // token, that arrives at one of them proves the fence leaks, whatever the probe reports.
    let accepts = Arc::new(AtomicUsize::new(0));
    let udp_arrivals = Arc::new(AtomicUsize::new(0));
    let token = uuid::Uuid::new_v4().simple().to_string();
    let mut watchers = Watchers(Vec::new());
    let mut decoy = |ip: IpAddr, udp: bool| -> std::result::Result<Option<u16>, ProbeEnd> {
        for _ in 0..16 {
            let (port, task) = if udp {
                let Ok(socket) = std::net::UdpSocket::bind((ip, 0)) else {
                    return Ok(None);
                };
                let port = socket.local_addr().map_err(|e| ProbeEnd::io(&e))?.port();
                if (ports.0..=ports.1).contains(&port) {
                    continue;
                }
                socket.set_nonblocking(true).map_err(|e| ProbeEnd::io(&e))?;
                let socket =
                    tokio::net::UdpSocket::from_std(socket).map_err(|e| ProbeEnd::io(&e))?;
                let (counter, token) = (udp_arrivals.clone(), token.clone());
                let task = tokio::spawn(async move {
                    let mut buffer = [0u8; 2048];
                    while let Ok((n, _)) = socket.recv_from(&mut buffer).await {
                        if windows_net_probe::carries_token(&buffer[..n], &token) {
                            counter.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
                (port, task)
            } else {
                let Ok(listener) = std::net::TcpListener::bind((ip, 0)) else {
                    return Ok(None);
                };
                let port = listener.local_addr().map_err(|e| ProbeEnd::io(&e))?.port();
                if (ports.0..=ports.1).contains(&port) {
                    continue;
                }
                listener
                    .set_nonblocking(true)
                    .map_err(|e| ProbeEnd::io(&e))?;
                let listener =
                    tokio::net::TcpListener::from_std(listener).map_err(|e| ProbeEnd::io(&e))?;
                let counter = accepts.clone();
                let task = tokio::spawn(async move {
                    while listener.accept().await.is_ok() {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                });
                (port, task)
            };
            watchers.0.push(task);
            return Ok(Some(port));
        }
        Ok(None)
    };
    let loopback_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let loopback_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let decoy_v4 = decoy(loopback_v4, false)?
        .ok_or_else(|| ProbeEnd::unconfirmed("no loopback port outside the proxy range is free"))?;
    let decoy_v6 = decoy(loopback_v6, false)?.unwrap_or(0);
    let host_ip = own_address();
    let decoy_host = match host_ip {
        Some(ip) => decoy(ip, false)?,
        None => None,
    };
    let udp_v4 = decoy(loopback_v4, true)?.ok_or_else(|| {
        ProbeEnd::unconfirmed("no loopback UDP port outside the proxy range is free")
    })?;
    let udp_v6 = decoy(loopback_v6, true)?.unwrap_or(0);
    let udp_host = match host_ip {
        Some(ip) => decoy(ip, true)?,
        None => None,
    };
    let args = ProbeArgs {
        proxy_port,
        decoy_v4,
        decoy_v6,
        host_ip: host_ip.filter(|_| decoy_host.is_some() || udp_host.is_some()),
        decoy_host: decoy_host.unwrap_or(0),
        range: ports,
        udp_v4,
        udp_v6,
        udp_host: udp_host.unwrap_or(0),
        token,
    };
    let outcome = runner.run(exe, &args, proxy.keepalive()).await;
    if matches!(&outcome, Err(e) if e.code == "cleanup_failed") {
        // The probe payload may still be running: the range stays held until the host exits.
        std::mem::forget(proxy);
    }
    // A connection or datagram that was still in flight when the probe ended must be counted
    // too: a short drain window, then the decoys close.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    drop(watchers);
    // A cancel keeps its code and is not a verdict; an unconfirmed cleanup keeps its code too
    // (the caller engages the sticky cleanup gate). Any other runner error says nothing about
    // the fence.
    let stdout = outcome.map_err(|e| match e.code.as_str() {
        "cancelled" | "cleanup_failed" => ProbeEnd::NotRun(e),
        _ => ProbeEnd::unconfirmed("the network probe could not run"),
    })?;
    // From here on the report decides: only a parsed and evaluated report is a verdict.
    let report: ProbeReport = windows_net_probe::parse(&stdout).map_err(ProbeEnd::unconfirmed)?;
    windows_net_probe::evaluate(
        &report,
        accepts.load(Ordering::SeqCst),
        udp_arrivals.load(Ordering::SeqCst),
    )
    .map_err(ProbeEnd::Verdict)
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

/// The refusal for a range port something else holds. It names the port, the whole range and
/// the address (so the family, IPv4 or IPv6) where the port could not be bound, which is what
/// `netstat -ano | findstr :<port>` needs.
fn range_busy(busy: &net_proxy::RangeBusy, range: (u16, u16)) -> WorkerError {
    let family = if busy.address.contains(':') {
        "IPv6"
    } else {
        "IPv4"
    };
    WorkerError::new(
        "network_range_busy",
        format!(
            "Port {} of the sandbox proxy range {}-{} is used by another program (found on {} / {family}: {}), so it cannot be held for this run",
            busy.port, range.0, range.1, busy.address, busy.detail
        ),
    )
}

/// The persistent network filters of a provisioning with the proxy option let the sandbox
/// account reach the whole proxy port range on loopback, for every run. A run without a proxy
/// therefore holds the range with a deny-all holder, and a run whose range cannot be held is
/// refused (never started with the range unheld): a foreign listener there would be reachable.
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
    let (Plan::Off, Some((a, b))) = (plan, ports) else {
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
            Err(busy) => return Err(range_busy(&busy, (a, b))),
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

/// What the provisioning alone says about serving approved hosts (the static part of the
/// failure rule, also used for the doctor and the early checks): `Ok` only for a provisioning
/// with the proxy option whose launch verification passed.
pub(super) fn access_ready(access: &NetworkAccess) -> Result<()> {
    match access {
        NetworkAccess::Off => Err(net_failure::unavailable(
            Reason::NotProvisioned,
            Detail::None,
        )),
        // The message of the provisioning check is not passed on: it can name host paths.
        // `ww sandbox doctor` reports the cause.
        NetworkAccess::Unavailable { code, .. } => Err(if *code == "sandbox_network_ca_missing" {
            net_failure::ca_missing(Detail::Fixed(
                "the copy of the CA bundle made at setup failed its check",
            ))
        } else {
            net_failure::unavailable(Reason::SetupChanged, Detail::None)
        }),
        NetworkAccess::Proxy { .. } => Ok(()),
    }
}

/// The stored cause of an `Unavailable` provisioning (for example that the filters changed, or
/// that the CA copy changed). It is **local only**: `ww sandbox doctor` shows it, and it never
/// becomes part of an error the model can see (it can name host paths); [`access_ready`] keeps
/// its fixed text.
pub(super) fn access_cause(access: &NetworkAccess) -> Option<String> {
    match access {
        NetworkAccess::Unavailable { message, .. } => Some(message.clone()),
        NetworkAccess::Off | NetworkAccess::Proxy { .. } => None,
    }
}

/// A failed fence verdict this process cached for the provisioning, as the error a run with
/// hosts would get; `Ok` when there is no verdict or it is positive.
pub(super) fn cached_verdict(digest: &str, cache: &ProbeCache) -> Result<()> {
    match cache.get(digest) {
        Some(Err(message)) => Err(net_failure::unavailable(
            Reason::FenceFailed,
            Detail::Fixed(message),
        )),
        _ => Ok(()),
    }
}

/// [`prepare`] for the provisioning the admission recorded in the lease. Every decision of a
/// run with approved hosts lives here or in [`prepare`], so the unit tests cover each class and
/// `windows_process_tree::run` only propagates the error before it supervises the tree (D7-13).
/// A lease without a provisioning (it cannot happen after the admission) is not provisioned
/// for the network either.
pub(super) async fn prepare_provision(
    provision: Option<&super::windows_provision::Provisioning>,
    allowlist: &Allowlist,
    runner: &dyn ProbeRunner,
    cache: &ProbeCache,
) -> Result<Plan> {
    if allowlist.is_empty() {
        return Ok(Plan::Off);
    }
    let Some(provision) = provision else {
        return Err(net_failure::unavailable(
            Reason::NotProvisioned,
            Detail::None,
        ));
    };
    prepare(
        &provision.network,
        &provision.manifest_digest,
        allowlist,
        &provision.workspace,
        runner,
        cache,
    )
    .await
}

/// Decides the network for one run. Without approved hosts the plan is `Off`. With them it
/// either offers the network or fails the run before the payload (design 3.8): every problem
/// is an `Err` with the code and text of `net_failure`, never an offline run.
pub(super) async fn prepare(
    access: &NetworkAccess,
    digest: &str,
    allowlist: &Allowlist,
    workspace: &Path,
    runner: &dyn ProbeRunner,
    cache: &ProbeCache,
) -> Result<Plan> {
    if allowlist.is_empty() {
        return Ok(Plan::Off);
    }
    access_ready(access)?;
    let NetworkAccess::Proxy {
        ports,
        ca_bundle: ca,
        probe_exe: exe,
    } = access
    else {
        unreachable!("access_ready accepts only a provisioning with the proxy option");
    };
    let ports = (ports.start, ports.end);
    let verdict = match cache.get(digest) {
        Some(verdict) => verdict,
        None => match run_probe(ports, exe, runner).await {
            Ok(()) => {
                cache.put(digest, Ok(()));
                Ok(())
            }
            Err(ProbeEnd::Verdict(message)) => {
                // A real verdict (a report that was parsed and evaluated) is kept for the life
                // of the process, which the message says.
                cache.put(digest, Err(message));
                Err(message)
            }
            // The probe did not run to a report: nothing is cached, the next run probes again.
            Err(ProbeEnd::NotRun(error)) => return Err(error),
        },
    };
    if let Err(message) = verdict {
        return Err(net_failure::unavailable(
            Reason::FenceFailed,
            Detail::Fixed(message),
        ));
    }
    let handle = start_proxy(ports, allowlist, true)
        .await
        .map_err(|_| net_failure::unavailable(Reason::ProxyStart, Detail::None))?;
    let Some(port) = handle.port() else {
        return Err(net_failure::unavailable(
            Reason::ProxyStart,
            Detail::Fixed("the proxy has no port"),
        ));
    };
    match windows_net_env::build(port, handle.token(), ports, ca, workspace) {
        Ok(env) => Ok(Plan::On(NetRun {
            handle,
            env,
            hosts_approved: allowlist.len(),
        })),
        Err(message) => Err(net_failure::unavailable(
            Reason::EnvironmentRefused,
            Detail::Fixed(message),
        )),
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

    type Reply = Box<dyn Fn(&ProbeArgs) -> Result<String> + Send + Sync>;

    struct Fake {
        calls: AtomicUsize,
        reply: Reply,
    }
    impl Fake {
        fn new(reply: impl Fn(u16, u16) -> Result<String> + Send + Sync + 'static) -> Self {
            Self::with_args(move |args| reply(args.proxy_port, args.decoy_v4))
        }
        fn with_args(reply: impl Fn(&ProbeArgs) -> Result<String> + Send + Sync + 'static) -> Self {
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
            (self.reply)(args)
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
            // The process id spreads concurrent test processes over the band.
            let step = NEXT.fetch_add(4, Ordering::SeqCst) + std::process::id() as usize * 4 * 37;
            let start = 30_000 + (step % 9_000) as u16;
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
    /// The failure of a `prepare` that did not give a plan: its code and text.
    fn reason(result: &Result<Plan>) -> Option<(String, String)> {
        result
            .as_ref()
            .err()
            .map(|e| (e.code.clone(), e.message.clone()))
    }

    /// The failure rule (design 3.8): with no approved host every access is fine and nothing
    /// is probed; with hosts, a sandbox provisioned without the option or whose setup changed
    /// fails before the payload, each with its own code and a fix, and without any probe.
    #[tokio::test]
    async fn no_approved_hosts_start_nothing_and_unservable_hosts_fail_the_run() {
        let fake = Fake::new(|_, _| Ok(good()));
        let cache = ProbeCache::default();
        let down = NetworkAccess::Unavailable {
            code: "network_unavailable",
            message: "filters changed".into(),
        };
        let ca = NetworkAccess::Unavailable {
            code: "sandbox_network_ca_missing",
            message: "The provisioned CA bundle changed".into(),
        };
        // No hosts: `Off` for every access, however broken.
        for a in [access(), NetworkAccess::Off, down.clone(), ca.clone()] {
            let plan = prepare(&a, "d", &allow(&[]), ws(), &fake, &cache).await;
            assert!(matches!(plan, Ok(Plan::Off)));
        }
        assert_eq!(fake.calls(), 0, "no probe without a need");
        // Hosts: not provisioned, a changed setup and a changed CA copy each fail with the code
        // of the rule and name a way out, and never reach the probe.
        let hosts = allow(&["github.com"]);
        let off = prepare(&NetworkAccess::Off, "d", &hosts, ws(), &fake, &cache).await;
        let (code, text) = reason(&off).unwrap();
        assert_eq!(code, "network_unavailable");
        assert!(text.contains("set up without the network option"), "{text}");
        assert!(text.contains("ww sandbox setup --network"), "{text}");
        assert!(text.contains("--net-off"), "{text}");
        let changed = prepare(&down, "d", &hosts, ws(), &fake, &cache).await;
        let (code, text) = reason(&changed).unwrap();
        assert_eq!(code, "network_unavailable");
        assert!(text.contains("no longer matches"), "{text}");
        assert!(!text.contains("filters changed"), "{text}");
        let missing = prepare(&ca, "d", &hosts, ws(), &fake, &cache).await;
        let (code, text) = reason(&missing).unwrap();
        assert_eq!(code, "sandbox_network_ca_missing");
        assert!(text.contains("failed its check"), "{text}");
        assert!(
            !text.contains("The provisioned CA bundle changed"),
            "{text}"
        );
        assert_eq!(fake.calls(), 0, "a static failure never probes");
        // No error says the run goes on without network.
        for result in [&off, &changed, &missing] {
            let text = reason(result).unwrap().1.to_lowercase();
            assert!(!text.contains("without network"), "{text}");
        }
    }

    /// D7-13: the case without any provisioning in the lease is decided here too, so the thin
    /// shell in `windows_process_tree::run` only propagates it.
    #[tokio::test]
    async fn a_lease_without_a_provisioning_is_not_provisioned_for_the_network() {
        let fake = Fake::new(|_, _| Ok(good()));
        let cache = ProbeCache::default();
        let none = prepare_provision(None, &allow(&["github.com"]), &fake, &cache).await;
        let (code, text) = reason(&none).unwrap();
        assert_eq!(code, "network_unavailable");
        assert!(text.contains("without the network option"), "{text}");
        let quiet = prepare_provision(None, &allow(&[]), &fake, &cache).await;
        assert!(matches!(quiet, Ok(Plan::Off)));
        assert_eq!(fake.calls(), 0);
    }

    /// The static readiness of a provisioning (the lease check of the engine and the doctor).
    #[test]
    fn the_readiness_of_each_access_class_is_its_own_failure() {
        assert!(access_ready(&access()).is_ok());
        let off = access_ready(&NetworkAccess::Off).unwrap_err();
        assert_eq!(off.code, "network_unavailable");
        let down = access_ready(&NetworkAccess::Unavailable {
            code: "network_unavailable",
            message: "x".into(),
        })
        .unwrap_err();
        assert_eq!(down.code, "network_unavailable");
        let ca = access_ready(&NetworkAccess::Unavailable {
            code: "sandbox_network_ca_missing",
            message: "x".into(),
        })
        .unwrap_err();
        assert_eq!(ca.code, "sandbox_network_ca_missing");
    }

    /// The doctor keeps the stored cause (Windows, CI only), and the error of the failure rule
    /// stays fixed: it never carries the stored text.
    #[test]
    fn the_doctor_keeps_the_stored_cause_and_the_error_never_carries_it() {
        let stored = "The permit filters changed at C:\\secret\\place";
        let unavailable = NetworkAccess::Unavailable {
            code: "network_unavailable",
            message: stored.into(),
        };
        assert_eq!(access_cause(&unavailable).as_deref(), Some(stored));
        let error = access_ready(&unavailable).unwrap_err();
        assert!(!error.message.contains("secret"), "{}", error.message);
        assert!(access_cause(&NetworkAccess::Off).is_none());
        assert!(access_cause(&access()).is_none());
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
        let Ok(Plan::On(run)) = plan else {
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
        // Closing is asynchronous (the accept tasks drop their listeners once they run).
        for _ in 0..100 {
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
        let Ok(Plan::On(run)) = plan else {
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

    /// `CONNECT target` to the run's proxy on 127.0.0.1 with its token, as the payload would
    /// send it; returns the response head (status line and headers).
    async fn connect_through(port: u16, token: &str, target: &str) -> String {
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("run:{token}"));
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream
            .write_all(
                format!(
                    "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut buffer = [0u8; 512];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut buffer))
                    .await
                    .expect("the proxy did not answer")
                    .unwrap();
            if read == 0 {
                break;
            }
            head.extend_from_slice(&buffer[..read]);
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    /// The user list of a test: written with the production writer (the protected ACL and the
    /// Windows trust checks) in a new folder below the test's own temporary folder.
    fn user_list(dir: &Path, hosts: &[&str]) -> PathBuf {
        let path = dir.join("werkworker").join("network-hosts.json");
        let grants: Vec<_> = hosts
            .iter()
            .map(|h| net_proxy::allowlist::grant_for(h))
            .collect();
        net_proxy::user_hosts::add(&path, &grants).unwrap();
        path
    }

    #[tokio::test]
    async fn the_proxy_of_a_run_admits_a_host_of_the_user_list_and_refuses_the_rest() {
        let _ranges = RANGES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let list = user_list(dir.path(), &["localhost:443"]);
        // The production merge, as `context_for` runs it.
        let view = net_proxy::effective_hosts_from_files(
            &crate::policy::HostPolicy::default(),
            &[],
            Some(&list),
            crate::core::now_ms(),
        );
        assert!(view.error.is_none(), "{:?}", view.error);
        assert_eq!(view.allowlist.len(), 1);
        let fake = Fake::new(|_, _| Ok(good()));
        let plan = prepare(
            &access(),
            "list",
            &view.allowlist,
            ws(),
            &fake,
            &ProbeCache::default(),
        )
        .await;
        let Ok(Plan::On(run)) = plan else {
            panic!("{:?}", reason(&plan))
        };
        let port = run.port().unwrap();
        // Listed: it passed the allowlist and the address guard refused the loopback address.
        let listed = connect_through(port, run.token(), "localhost:443").await;
        assert!(listed.starts_with("HTTP/1.1 403"), "{listed}");
        assert!(
            listed
                .to_lowercase()
                .contains("x-werk-proxy-error: proxy_private_address"),
            "{listed}"
        );
        // Not listed: the allowlist refuses it before any lookup.
        let unlisted = connect_through(port, run.token(), "denied.invalid:443").await;
        assert!(unlisted.starts_with("HTTP/1.1 403"), "{unlisted}");
        assert!(
            unlisted
                .to_lowercase()
                .contains("x-werk-proxy-error: proxy_host_denied"),
            "{unlisted}"
        );
        let seen = run.finish(true);
        assert_eq!(seen.hosts_approved, 1);
        assert_eq!((seen.allowed_connections, seen.denied_connections), (0, 2));
    }

    #[tokio::test]
    async fn a_hard_deny_of_the_network_wins_over_the_user_list_in_the_run_plan() {
        let _ranges = RANGES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let list = user_list(dir.path(), &["localhost:443", "example.com:443"]);
        let deny = crate::policy::HostPolicy {
            hard_denied_tools: vec![net_proxy::TOOL.to_owned()],
            ..Default::default()
        };
        let fake = Fake::new(|_, _| Ok(good()));
        for round in ["valid list", "invalid list"] {
            if round == "invalid list" {
                // Under a hard deny the list is not even read.
                std::fs::write(&list, b"{ not json").unwrap();
            }
            let view = net_proxy::effective_hosts_from_files(
                &deny,
                &[],
                Some(&list),
                crate::core::now_ms(),
            );
            assert!(view.allowlist.is_empty(), "{round}");
            assert!(view.origins.is_empty(), "{round}");
            assert!(view.error.is_none(), "{round}: {:?}", view.error);
            let plan = prepare(
                &access(),
                "deny",
                &view.allowlist,
                ws(),
                &fake,
                &ProbeCache::default(),
            )
            .await;
            // No proxy, no environment, no explanation: the network is simply off.
            assert!(matches!(plan, Ok(Plan::Off)), "{round}");
        }
        assert_eq!(fake.calls(), 0, "no probe for a network that is off");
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
        // A run without approved hosts is the only `Off` plan: approved hosts that cannot be
        // served fail the run before this point.
        let hold = secure_range(&Plan::Off, Some((ports.start, ports.end)))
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

    #[tokio::test]
    async fn concurrent_runs_share_one_deny_all_holder() {
        let _ranges = RANGES.lock().await;
        let ports = range_of(&access());
        let r = Some((ports.start, ports.end));
        let first = secure_range(&Plan::Off, r).await.unwrap().unwrap();
        let second = secure_range(&Plan::Off, r).await.unwrap().unwrap();
        drop(first);
        assert_range_held(&ports).await; // still held for the run that is still going
        drop(second);
    }

    #[tokio::test]
    async fn the_proxy_or_no_proxy_permits_need_no_extra_holder() {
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
        .await
        .unwrap_or_else(|error| panic!("{}", error.message));
        let range = range_of(&a);
        assert!(
            secure_range(&plan, Some((range.start, range.end)))
                .await
                .unwrap()
                .is_none()
        );
        // No proxy permits at all: nothing to hold.
        assert!(secure_range(&Plan::Off, None).await.unwrap().is_none());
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
        // The run fails with `cleanup_failed` (so the sticky cleanup gate engages, plan I-2), and
        // the probe payload may still be alive: nobody may take a range port.
        let (code, _) = reason(&plan).expect("the run fails");
        assert_eq!(code, "cleanup_failed");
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
        let Ok(Plan::On(run)) = plan else {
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
        let Ok(Plan::On(run)) = plan else {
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
        let hold = secure_range(&Plan::Off, pair).await.unwrap();
        drop(RunGuard::new(hold, None));
        assert!(range_released(&r).await, "a normal end releases the range");

        let r = range_of(&access());
        let pair = Some((r.start, r.end));
        let hold = secure_range(&Plan::Off, pair).await.unwrap();
        RunGuard::new(hold, None).leak();
        held_after_a_pause(&r).await;

        let r = range_of(&access());
        let pair = Some((r.start, r.end));
        let hold = secure_range(&Plan::Off, pair).await.unwrap();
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
        let hold = secure_range_retrying(&Plan::Off, Some((ports.start, ports.end)), 1)
            .await
            .expect("the failed start must not leak its placeholders");
        assert!(hold.is_some());
    }

    #[test]
    fn the_range_refusal_names_port_range_and_address_family() {
        let v4 = net_proxy::RangeBusy {
            port: 47825,
            address: "127.0.0.1".into(),
            detail: "access denied".into(),
        };
        let message = range_busy(&v4, (47820, 47830)).message;
        for part in ["47825", "47820-47830", "127.0.0.1", "IPv4", "access denied"] {
            assert!(message.contains(part), "{part}: {message}");
        }
        let v6 = net_proxy::RangeBusy {
            port: 47826,
            address: "[::]".into(),
            detail: "in use".into(),
        };
        let message = range_busy(&v6, (47820, 47830)).message;
        for part in ["47826", "[::]", "IPv6"] {
            assert!(message.contains(part), "{part}: {message}");
        }
        assert_eq!(range_busy(&v6, (1, 2)).code, "network_range_busy");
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
                let refusal = match secure_range_retrying(&Plan::Off, Some((a, b)), 1).await {
                    Ok(_) => panic!("{foreign}:{port} must refuse the launch"),
                    Err(error) => error,
                };
                assert_eq!(refusal.code, "network_range_busy", "{foreign}:{port}");
                assert!(
                    refusal.message.contains(&port.to_string()),
                    "{}",
                    refusal.message
                );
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
            assert!(matches!(plan, Ok(Plan::On(_))));
        }
        assert_eq!(ok.calls(), 1);
        let bad = Fake::new(|_, _| {
            Ok(good().replace("\"external\":\"blocked\"", "\"external\":\"open\""))
        });
        for _ in 0..2 {
            let plan = prepare(&a, "other", &allow(&["github.com"]), ws(), &bad, &cache).await;
            let (code, text) = reason(&plan).expect("the run must fail");
            assert_eq!(code, "network_unavailable");
            assert!(
                text.contains("external address")
                    && text.contains("kept until ww restarts")
                    && text.contains("did not start"),
                "{text}"
            );
        }
        assert_eq!(bad.calls(), 1, "a real verdict is cached");
    }

    /// Plan I-1 and D7-7: only a parsed and evaluated report is a verdict. A probe that could
    /// not run (runner error, unreadable output) is never cached, so the next run probes
    /// again, and a cancel ends as `cancelled` without poisoning the process.
    #[tokio::test]
    async fn a_probe_that_could_not_run_is_not_cached_and_a_cancel_stays_a_cancel() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let hosts = allow(&["github.com"]);
        let cache = ProbeCache::default();
        // A runner error: not cached, probed again, then the next run succeeds.
        let broken = Fake::new(|_, _| Err(WorkerError::new("process_io", "boom")));
        for round in 1..=2 {
            let plan = prepare(&a, "m", &hosts, ws(), &broken, &cache).await;
            let (code, text) = reason(&plan).expect("the run must fail");
            assert_eq!(code, "network_unavailable");
            assert!(text.contains("could not run"), "{text}");
            assert_eq!(broken.calls(), round, "an unrun probe is probed again");
        }
        let garbage = Fake::new(|_, _| Ok("hello".into()));
        let plan = prepare(&a, "m", &hosts, ws(), &garbage, &cache).await;
        assert_eq!(reason(&plan).unwrap().0, "network_unavailable");
        let ok = Fake::new(|_, _| Ok(good()));
        let plan = prepare(&a, "m", &hosts, ws(), &ok, &cache).await;
        assert!(matches!(plan, Ok(Plan::On(_))), "{:?}", reason(&plan));
        assert_eq!(ok.calls(), 1);
        drop(plan);
        // A cancel keeps its code and caches nothing.
        let cancelled = Fake::new(|_, _| Err(WorkerError::new("cancelled", "stop")));
        let plan = prepare(&a, "c", &hosts, ws(), &cancelled, &cache).await;
        assert_eq!(reason(&plan).unwrap().0, "cancelled");
        let again = prepare(&a, "c", &hosts, ws(), &ok, &cache).await;
        assert!(matches!(again, Ok(Plan::On(_))), "{:?}", reason(&again));
        assert_eq!(ok.calls(), 2, "the cancelled probe was not cached");
    }

    /// Plan I-2: a probe that ends in `cleanup_failed` fails the run with that code, so the
    /// sticky cleanup gate of the caller engages, and the range stays held.
    #[tokio::test]
    async fn a_probe_with_unconfirmed_cleanup_fails_the_run_with_cleanup_failed() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let ports = range_of(&a);
        let cache = ProbeCache::default();
        let fake = Fake::new(|_, _| Err(WorkerError::new("cleanup_failed", "drain unconfirmed")));
        let plan = prepare(&a, "cf3", &allow(&["github.com"]), ws(), &fake, &cache).await;
        assert_eq!(reason(&plan).unwrap().0, "cleanup_failed");
        assert_eq!(fake.calls(), 1);
        held_after_a_pause(&ports).await;
    }

    /// A failed fence verdict of this process is what the doctor reports for the manifest.
    #[test]
    fn the_cache_reports_a_failed_verdict_to_the_doctor() {
        let cache = ProbeCache::default();
        assert!(cached_verdict("d", &cache).is_ok());
        cache.put("d", Ok(()));
        assert!(cached_verdict("d", &cache).is_ok());
        cache.put("e", Err("external address reachable"));
        let error = cached_verdict("e", &cache).unwrap_err();
        assert_eq!(error.code, "network_unavailable");
        assert!(error.message.contains("kept until ww restarts"));
    }

    /// A workspace with no parent folder (a drive root) cannot be the git ceiling of the run
    /// environment: the run fails (`network_unavailable`), it does not run without network.
    #[tokio::test]
    async fn an_environment_that_cannot_be_built_fails_the_run() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let fake = Fake::new(|_, _| Ok(good()));
        let plan = prepare(
            &a,
            "root",
            &allow(&["github.com"]),
            Path::new(r"C:\"),
            &fake,
            &ProbeCache::default(),
        )
        .await;
        let (code, text) = reason(&plan).expect("a drive-root workspace must fail the run");
        assert_eq!(code, "network_unavailable");
        assert!(text.contains("could not be built"), "{text}");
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
        assert!(matches!(plan, Ok(Plan::On(_))));
        let (proxy, decoy) = seen.lock().unwrap().unwrap();
        assert!((ports.start..=ports.end).contains(&proxy));
        assert!(!(ports.start..=ports.end).contains(&decoy));
    }

    /// Sends `datagram` to a UDP decoy of the probe, as a leaking sandbox would.
    fn send_udp(port: u16, datagram: &[u8]) {
        let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        socket.send_to(datagram, ("127.0.0.1", port)).unwrap();
    }

    #[tokio::test]
    async fn a_token_datagram_at_a_udp_decoy_fails_the_check_and_other_datagrams_do_not() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let allow = allow(&["github.com"]);
        let check = |fake: Fake| {
            let (a, allow) = (a.clone(), allow.clone());
            async move {
                let cache = ProbeCache::default();
                let plan = prepare(&a, "u", &allow, ws(), &fake, &cache).await;
                reason(&plan).map(|(_, text)| text)
            }
        };
        // The probe says "blocked" everywhere, but the token reached the loopback UDP decoy.
        let text = check(Fake::with_args(|args| {
            assert!(args.udp_v4 != 0 && !args.token.is_empty());
            send_udp(args.udp_v4, args.token.as_bytes());
            Ok(good())
        }))
        .await;
        let text = text.expect("a leaked datagram must fail the check");
        assert!(
            text.contains("UDP datagram from inside the sandbox reached a host decoy"),
            "{text}"
        );
        // The loud failure rule (design 3.8): the run fails; it never runs without network.
        assert!(
            text.contains("did not start") && text.contains("--net-off"),
            "{text}"
        );
        // The token may be wrapped in other bytes.
        let text = check(Fake::with_args(|args| {
            send_udp(args.udp_v4, format!("xx{}yy", args.token).as_bytes());
            Ok(good())
        }))
        .await;
        assert!(text.is_some());
        // The same traffic without the token (any other local program) is ignored.
        let text = check(Fake::with_args(|args| {
            send_udp(args.udp_v4, b"someone else");
            send_udp(args.udp_v4, &args.token.as_bytes()[..args.token.len() - 1]);
            Ok(good())
        }))
        .await;
        assert!(text.is_none(), "{text:?}");
        // The IPv6 decoy and the host-address decoy observe too (when the host has them).
        let text = check(Fake::with_args(|args| {
            if args.udp_v6 != 0 {
                let socket = std::net::UdpSocket::bind(("::1", 0)).unwrap();
                socket
                    .send_to(args.token.as_bytes(), ("::1", args.udp_v6))
                    .unwrap();
            }
            if let (Some(ip), true) = (args.host_ip, args.udp_host != 0) {
                let socket = std::net::UdpSocket::bind((ip, 0)).unwrap();
                socket
                    .send_to(args.token.as_bytes(), (ip, args.udp_host))
                    .unwrap();
            }
            Ok(good())
        }))
        .await;
        let sent_any =
            std::net::UdpSocket::bind(("::1", 0)).is_ok() || super::own_address().is_some();
        assert_eq!(text.is_some(), sent_any, "{text:?}");
    }

    #[tokio::test]
    async fn the_udp_decoys_and_the_token_are_fresh_and_outside_the_proxy_range() {
        let _ranges = RANGES.lock().await;
        let a = access();
        let NetworkAccess::Proxy { ports, .. } = a.clone() else {
            unreachable!()
        };
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        for run in 0..2 {
            let sink = seen.clone();
            let fake = Fake::with_args(move |args| {
                sink.lock().unwrap().push(args.clone());
                Ok(good())
            });
            let plan = prepare(
                &a,
                &format!("fresh{run}"),
                &allow(&["github.com"]),
                ws(),
                &fake,
                &ProbeCache::default(),
            )
            .await;
            assert!(matches!(plan, Ok(Plan::On(_))));
        }
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for args in seen.iter() {
            assert!(args.udp_v4 != 0);
            for port in [args.udp_v4, args.udp_v6, args.udp_host] {
                assert!(!(ports.start..=ports.end).contains(&port), "{port}");
            }
            assert_eq!(args.token.len(), 32);
            assert!(args.token.bytes().all(|b| b.is_ascii_hexdigit()));
            // What the host passes always parses on the probe side.
            assert_eq!(ProbeArgs::parse(&args.to_argv()[1..]).as_ref(), Some(args));
        }
        assert_ne!(seen[0].token, seen[1].token);
    }

    #[tokio::test]
    async fn an_occupied_range_fails_the_run() {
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
        // The probe proxy cannot bind either (an unconfirmed fence); if a stray port was free for
        // it, the real proxy finds the range taken. Either way the run fails before the payload.
        assert_eq!(code.as_deref(), Some("network_unavailable"), "{code:?}");
        drop(holders);
    }
}
