//! Localhost-only tests: every upstream is a 127.0.0.1 test server.
use super::allowlist::{self, Allowlist, Host, TargetError, grant_for, parse_authority};
use super::server::{Bind, Limits, ProxyConfig, ProxyHandle, Resolver, start, start_on};
use super::sni::{build_client_hello, build_hello};
use super::*;
use crate::policy::{HostPolicy, ToolPermission};
use async_trait::async_trait;
use base64::Engine as _;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "test-token";

struct MapResolver {
    map: HashMap<String, SocketAddr>,
    calls: AtomicUsize,
}
#[async_trait]
impl Resolver for MapResolver {
    async fn resolve(&self, host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.map
            .get(host)
            .map(|a| vec![*a])
            .ok_or_else(|| std::io::Error::other("nxdomain"))
    }
}

async fn echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn cfg(limits: Limits, sni: bool) -> ProxyConfig {
    ProxyConfig {
        bind: Bind::Port(0),
        token: Some(TOKEN.into()),
        limits,
        sni_check: sni,
        address_ok: |_| true,
        reserve_range: false,
    }
}

async fn proxy_with(
    allow: &[&str],
    upstream: Option<SocketAddr>,
    cfg: ProxyConfig,
) -> (ProxyHandle, Arc<MapResolver>) {
    let mut map = HashMap::new();
    if let Some(u) = upstream {
        map.insert("example.test".to_string(), u);
        map.insert("other.test".to_string(), u);
    }
    let resolver = Arc::new(MapResolver {
        map,
        calls: AtomicUsize::new(0),
    });
    let h = start(
        cfg,
        Allowlist::from_entries(allow.iter().copied()),
        resolver.clone(),
    )
    .await
    .unwrap();
    (h, resolver)
}

fn auth(token: &str) -> String {
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        base64::engine::general_purpose::STANDARD.encode(format!("run:{token}"))
    )
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !out.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).await.unwrap_or(0) == 0 {
                break;
            }
            out.push(b[0]);
        }
    })
    .await
    .unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

async fn request(p: &ProxyHandle, raw: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(p.addrs[0]).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let head = read_head(&mut s).await;
    (s, head)
}

fn connect(target: &str, token: &str) -> String {
    format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{}\r\n",
        auth(token)
    )
}

async fn closed(s: &mut TcpStream) -> bool {
    let mut b = [0u8; 16];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

#[tokio::test]
async fn missing_or_wrong_token_gets_407() {
    let (p, _) = proxy_with(&["example.test"], None, cfg(Limits::default(), false)).await;
    let (_, h) = request(&p, "CONNECT example.test:443 HTTP/1.1\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 407"), "{h}");
    assert!(h.contains("Proxy-Authenticate: Basic"));
    let (_, h) = request(&p, &connect("example.test:443", "wrong")).await;
    assert!(h.starts_with("HTTP/1.1 407"), "{h}");
    let (_, h) = request(
        &p,
        "CONNECT example.test:443 HTTP/1.1\r\nProxy-Authorization: Basic !!!\r\n\r\n",
    )
    .await;
    assert!(h.starts_with("HTTP/1.1 407"), "{h}");
    assert_eq!(p.totals().connections_denied["bad_auth"], 3);
    assert_eq!(p.totals().connections_allowed, 0);
}

#[tokio::test]
async fn only_connect_is_accepted() {
    let (p, _) = proxy_with(&["example.test"], None, cfg(Limits::default(), false)).await;
    for method in ["GET http://example.test/ HTTP/1.1", "POST / HTTP/1.1"] {
        let (_, h) = request(&p, &format!("{method}\r\n{}\r\n", auth(TOKEN))).await;
        assert!(h.starts_with("HTTP/1.1 405"), "{h}");
        assert!(h.contains("Allow: CONNECT"));
    }
    let (_, h) = request(&p, &format!("garbage\r\n{}\r\n", auth(TOKEN))).await;
    assert!(h.starts_with("HTTP/1.1 400"), "{h}");
}

#[tokio::test]
async fn oversized_headers_are_rejected() {
    let (p, _) = proxy_with(&[], None, cfg(Limits::default(), false)).await;
    let big = format!(
        "CONNECT a.test:443 HTTP/1.1\r\nX: {}\r\n\r\n",
        "a".repeat(20_000)
    );
    let (_, h) = request(&p, &big).await;
    assert!(h.starts_with("HTTP/1.1 431"), "{h}");
}

#[tokio::test]
async fn slow_headers_time_out() {
    let limits = Limits {
        header_timeout: Duration::from_millis(200),
        ..Limits::default()
    };
    let (p, _) = proxy_with(&[], None, cfg(limits, false)).await;
    let (_, h) = request(&p, "CONNECT a.test:443 HTTP/1.1\r\n").await;
    assert!(h.starts_with("HTTP/1.1 408"), "{h}");
}

#[test]
fn normalisation_and_rejections() {
    let t = parse_authority("Index.Crates.IO.:443", 443).unwrap();
    assert_eq!(t.host, Host::Name("index.crates.io".into()));
    assert_eq!(parse_authority("pypi.org", 443).unwrap().port, 443);
    assert_eq!(
        parse_authority("xn--bcher-kva.example:8443", 443)
            .unwrap()
            .port,
        8443
    );
    assert_eq!(
        parse_authority("b\u{fc}cher.example:443", 443),
        Err(TargetError::NonAscii)
    );
    assert_eq!(
        parse_authority("user:pw@example.test:443", 443),
        Err(TargetError::Userinfo)
    );
    for bad in [
        "*.example.test:443",
        "exa mple.test:443",
        "example.test:0",
        "example.test:99999",
        "example.test:",
        "127.1:443",
        "0x7f.0.0.1:443",
        "::1",
        "[::1",
        "example.test/path:443",
        "-a.test:443",
        "",
    ] {
        assert!(parse_authority(bad, 443).is_err(), "{bad}");
    }
    assert_eq!(
        parse_authority("[::1]:8443", 443).unwrap().host,
        Host::Ip("::1".parse().unwrap())
    );
    // Wildcards never enter the allowlist.
    let list = Allowlist::from_entries(["*.crates.io", "a.test", "b.test:8443"]);
    assert_eq!((list.len(), list.rejected), (2, 1));
    assert!(list.allows(&parse_authority("A.test.:443", 443).unwrap()));
    assert!(!list.allows(&parse_authority("a.test:8443", 443).unwrap()));
    assert!(!list.allows(&parse_authority("sub.a.test:443", 443).unwrap()));
}

#[tokio::test]
async fn allowlist_allows_and_denies_over_the_wire() {
    let echo = echo_server().await;
    let (p, _) = proxy_with(&["example.test"], Some(echo), cfg(Limits::default(), false)).await;
    let (_, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    for denied in [
        "other.test:443",
        "example.test:8443",
        "sub.example.test:443",
        "127.0.0.1:443",
        "[::1]:443",
        "user@example.test:443",
        "b\u{fc}cher.test:443",
    ] {
        let (_, h) = request(&p, &connect(denied, TOKEN)).await;
        assert!(h.starts_with("HTTP/1.1 403"), "{denied}: {h}");
        assert!(h.contains("X-Werk-Proxy-Error: proxy_host_denied"));
    }
    let t = p.totals();
    assert_eq!(t.connections_allowed, 1);
    assert_eq!(t.connections_denied["not_allowed"], 7);
    let r = p.receipt();
    assert!(r.denied_hosts.iter().any(|d| d.host == "other.test:443"));
    // Malformed targets are counted but their raw text is not stored.
    assert!(
        r.denied_hosts
            .iter()
            .all(|d| !d.host.contains('@') && d.host.is_ascii())
    );
}

#[tokio::test]
async fn explicitly_listed_ip_literal_works() {
    let echo = echo_server().await;
    let entry = format!("127.0.0.1:{}", echo.port());
    let (p, _) = proxy_with(&[&entry], None, cfg(Limits::default(), true)).await;
    let (mut s, h) = request(&p, &connect(&entry, TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
}

#[tokio::test]
async fn private_addresses_are_rejected_with_default_policy() {
    let echo = echo_server().await;
    let mut c = cfg(Limits::default(), false);
    c.address_ok = crate::runtime::public_ip;
    let entry = format!("127.0.0.1:{}", echo.port());
    let (p, _) = proxy_with(&["example.test", &entry], Some(echo), c).await;
    let (_, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 403"), "{h}");
    assert!(h.contains("proxy_private_address"));
    let (_, h) = request(&p, &connect(&entry, TOKEN)).await;
    assert!(h.contains("proxy_private_address"), "{h}");
    assert_eq!(p.totals().connections_denied["private_address"], 2);
    assert_eq!(p.totals().connections_allowed, 0);
}

#[tokio::test]
async fn any_non_public_address_in_the_answer_denies() {
    struct Mixed;
    #[async_trait]
    impl Resolver for Mixed {
        async fn resolve(&self, _: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
            Ok(vec![
                SocketAddr::from(([93, 184, 216, 34], port)),
                SocketAddr::from(([10, 0, 0, 1], port)),
            ])
        }
    }
    let mut c = cfg(Limits::default(), false);
    c.address_ok = crate::runtime::public_ip;
    let p = start(
        c,
        Allowlist::from_entries(["example.test"]),
        Arc::new(Mixed),
    )
    .await
    .unwrap();
    let (_, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.contains("proxy_private_address"), "{h}");
}

#[tokio::test]
async fn connects_to_the_resolved_address_once() {
    let echo = echo_server().await;
    let (p, resolver) =
        proxy_with(&["example.test"], Some(echo), cfg(Limits::default(), false)).await;
    let (mut s, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 200 Connection established"), "{h}");
    s.write_all(b"hello").await.unwrap();
    let mut b = [0u8; 5];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"hello");
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    let t = p.totals();
    assert_eq!((t.connections_allowed, t.bytes_up, t.bytes_down), (1, 5, 5));
    assert_eq!(
        p.receipt().allowed_hosts,
        vec!["example.test:443".to_string()]
    );
}

#[tokio::test]
async fn sni_must_match_the_connect_host() {
    let echo = echo_server().await;
    let (p, _) = proxy_with(&["example.test"], Some(echo), cfg(Limits::default(), true)).await;
    // Matching SNI (case/trailing dot normalised): the hello is forwarded and echoed.
    let (mut s, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 200"));
    let hello = build_client_hello(Some("EXAMPLE.test."));
    s.write_all(&hello).await.unwrap();
    let mut back = vec![0u8; hello.len()];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(back, hello);
    // Mismatching, missing and non-TLS payloads close the tunnel.
    for payload in [
        build_client_hello(Some("other.test")),
        build_client_hello(None),
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
    ] {
        let (mut s, h) = request(&p, &connect("example.test:443", TOKEN)).await;
        assert!(h.starts_with("HTTP/1.1 200"));
        s.write_all(&payload).await.unwrap();
        assert!(closed(&mut s).await);
    }
    let t = p.totals();
    assert_eq!(t.connections_allowed, 1);
    assert_eq!(t.connections_denied["sni_mismatch"], 3);
}

#[tokio::test]
async fn connection_limit_returns_503() {
    let echo = echo_server().await;
    let limits = Limits {
        max_connections: 1,
        ..Limits::default()
    };
    let (p, _) = proxy_with(&["example.test"], Some(echo), cfg(limits, false)).await;
    let (_held, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 200"));
    let (_, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 503"), "{h}");
    assert!(h.contains("proxy_limit"));
    assert_eq!(p.totals().connections_denied["limit"], 1);
}

#[tokio::test]
async fn byte_budget_and_idle_timeout_close_tunnels() {
    let echo = echo_server().await;
    let limits = Limits {
        max_total_bytes: 10,
        ..Limits::default()
    };
    let (p, _) = proxy_with(&["example.test"], Some(echo), cfg(limits, false)).await;
    let (mut s, _) = request(&p, &connect("example.test:443", TOKEN)).await;
    s.write_all(&[1u8; 64]).await.unwrap();
    assert!(closed(&mut s).await);
    assert_eq!(p.totals().byte_limit_hits, 1);
    // The budget is spent: new tunnels are refused.
    let (_, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 503"), "{h}");

    let limits = Limits {
        idle_timeout: Duration::from_millis(200),
        ..Limits::default()
    };
    let (p, _) = proxy_with(&["example.test"], Some(echo), cfg(limits, false)).await;
    let (mut s, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 200"));
    assert!(closed(&mut s).await);
}

#[tokio::test]
async fn telemetry_is_content_free_and_receipt_is_bounded() {
    let (p, _) = proxy_with(&["example.test"], None, cfg(Limits::default(), false)).await;
    for i in 0..40 {
        let _ = request(&p, &connect(&format!("secret-host-{i}.test:443"), TOKEN)).await;
    }
    let _ = request(&p, &connect("secret-host-0.test:443", TOKEN)).await;
    let json = serde_json::to_string(&p.totals()).unwrap();
    assert!(
        !json.contains("secret-host") && !json.contains("test"),
        "{json}"
    );
    assert!(!json.contains(TOKEN));
    let r = p.receipt();
    assert_eq!(r.denied_hosts.len(), MAX_RECEIPT_HOSTS);
    assert_eq!(r.denied_total, 41);
    assert_eq!(p.totals().connections_denied["not_allowed"], 41);
}

/// The first port of 21 consecutive loopback ports (both families) that are free right now,
/// from a band below the default ephemeral ranges (Linux 32768+, Windows 49152+) and below the
/// band of the proxy tests in `runtime::windows_net_run` (30000+). Ports handed out by
/// `bind(:0)` or taken by outgoing connections of the tests running in parallel therefore do
/// not normally land inside a range chosen here (a machine can configure other ephemeral
/// ranges); every port is bound for real, so one that is excluded or busy (for example a
/// Windows excluded port range) fails the bind and that start is skipped. The counter keeps
/// two tests of this file apart.
fn free_range_start() -> u16 {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let v6 = std::net::TcpListener::bind("[::1]:0").is_ok();
    for _ in 0..2000 {
        // The process id spreads concurrent test processes over the band.
        let step = NEXT.fetch_add(32, Ordering::SeqCst) + std::process::id() as usize * 32 * 37;
        let start = 20_000 + (step % 9_000) as u16;
        let free = (start..=start + 20).all(|port| {
            std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
                && (!v6 || std::net::TcpListener::bind(("::1", port)).is_ok())
        });
        if free {
            return start;
        }
    }
    panic!("no free test port range");
}

#[tokio::test]
async fn binds_loopback_in_range_and_on_ipv6() {
    let base = free_range_start();
    let _probe = TcpListener::bind(("127.0.0.1", base)).await.unwrap();
    // The probe port is busy, so the range must skip to a later free port.
    let hi = base + 20;
    let c = ProxyConfig {
        bind: Bind::Range(base, hi),
        ..cfg(Limits::default(), false)
    };
    let (p, _) = proxy_with(&[], None, c).await;
    assert!(p.addrs.iter().all(|a| a.ip().is_loopback()));
    assert!(p.addrs[0].is_ipv4());
    assert!((base + 1..=hi).contains(&p.addrs[0].port()));
    for a in &p.addrs {
        let mut s = TcpStream::connect(a).await.unwrap();
        s.write_all(b"CONNECT a.test:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert!(read_head(&mut s).await.starts_with("HTTP/1.1 407"));
    }
    let bad = ProxyConfig {
        bind: Bind::Range(5, 1),
        ..cfg(Limits::default(), false)
    };
    let r = start(
        bad,
        Allowlist::default(),
        Arc::new(super::server::SystemResolver),
    )
    .await;
    assert!(r.is_err());
    p.shutdown();
}

#[tokio::test]
async fn range_moves_on_when_only_the_ipv6_port_is_busy() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        eprintln!("SKIPPED: no IPv6 loopback");
        return;
    }
    let base = free_range_start();
    // Only ::1 is occupied; 127.0.0.1:base is free, but a proxy needs both families on the
    // same port, so the range must move both on to the next port.
    let _v6_only = std::net::TcpListener::bind(("::1", base)).unwrap();
    let c = ProxyConfig {
        bind: Bind::Range(base, base + 20),
        ..cfg(Limits::default(), false)
    };
    let (p, _) = proxy_with(&[], None, c).await;
    assert_eq!(p.addrs.len(), 2);
    assert!(p.addrs[0].is_ipv4() && p.addrs[1].is_ipv6());
    assert_eq!(p.addrs[0].port(), p.addrs[1].port());
    assert!((base + 1..=base + 20).contains(&p.addrs[0].port()));
    p.shutdown();
}

#[test]
fn tokens_are_random_and_long() {
    let (a, b) = (
        super::server::generate_token(),
        super::server::generate_token(),
    );
    assert_ne!(a, b);
    assert!(a.len() >= 64);
}

#[test]
fn grants_become_the_allowlist() {
    let mut policy = HostPolicy::default();
    // Presets are suggestions: nothing is active without a grant.
    assert!(Allowlist::from_policy(&policy, 1).is_empty());
    assert_eq!(
        allowlist::preset("rust").unwrap().hosts,
        ["index.crates.io", "static.crates.io", "crates.io"]
    );
    assert_eq!(
        allowlist::preset_grants(allowlist::preset("python").unwrap())[0].resource,
        "pypi.org:443"
    );
    assert_eq!(PRESETS.len(), 3);

    policy.grants.push(grant_for("github.com"));
    policy.grants.push(grant_for("registry.test:8443"));
    let mut expired = grant_for("old.test");
    expired.expires_at_ms = Some(5);
    policy.grants.push(expired);
    let mut other_tool = grant_for("tool.test");
    other_tool.tool = "http.fetch".into();
    policy.grants.push(other_tool);
    policy.grants.push(grant_for("*.evil.test"));
    policy.remembered_grants.push(grant_for("pypi.org"));
    let list = Allowlist::from_policy(&policy, 100);
    assert_eq!((list.len(), list.rejected), (3, 1));
    for (h, p, want) in [
        ("github.com", 443, true),
        ("registry.test", 8443, true),
        ("registry.test", 443, false),
        ("pypi.org", 443, true),
        ("old.test", 443, false),
        ("tool.test", 443, false),
    ] {
        let t = parse_authority(&format!("{h}:{p}"), 443).unwrap();
        assert_eq!(list.allows(&t), want, "{h}:{p}");
    }
    let mut denied = policy.clone();
    denied
        .tool_permissions
        .insert(TOOL.into(), ToolPermission::Deny);
    assert!(Allowlist::from_policy(&denied, 100).is_empty());
    policy.hard_denied_tools.push(TOOL.into());
    assert!(Allowlist::from_policy(&policy, 100).is_empty());
}

#[test]
fn error_codes_map_from_reasons() {
    let codes: Vec<_> = DenyReason::ALL.iter().map(|r| r.error_code()).collect();
    assert_eq!(
        codes,
        [
            "proxy_host_denied",
            "proxy_private_address",
            "proxy_auth_failed",
            "proxy_limit",
            "proxy_host_denied"
        ]
    );
}

#[tokio::test]
async fn ech_hellos_are_refused() {
    let echo = echo_server().await;
    let (p, _) = proxy_with(&["example.test"], Some(echo), cfg(Limits::default(), true)).await;
    let (mut s, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 200"));
    s.write_all(&build_hello(Some("example.test"), true))
        .await
        .unwrap();
    assert!(closed(&mut s).await);
    assert_eq!(p.totals().connections_denied["sni_mismatch"], 1);
}

#[tokio::test]
async fn unauthenticated_peers_cannot_exhaust_connection_slots() {
    let echo = echo_server().await;
    let limits = Limits {
        max_connections: 2,
        max_pre_auth: 3,
        pre_auth_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let (p, _) = proxy_with(&["example.test"], Some(echo), cfg(limits, false)).await;
    // Silent tokenless peers fill the pre-auth slots only.
    let mut idle = Vec::new();
    for _ in 0..3 {
        idle.push(TcpStream::connect(p.addrs[0]).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 503"), "{h}");
    // They are dropped at the short deadline, and authenticated clients get in again.
    for s in &mut idle {
        assert!(read_head(s).await.starts_with("HTTP/1.1 408"));
    }
    tokio::time::sleep(Duration::from_millis(200)).await; // let the 408 drains finish
    let (_s1, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    let (_s2, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    let (_, h) = request(&p, &connect("example.test:443", TOKEN)).await;
    assert!(h.starts_with("HTTP/1.1 503"), "{h}");
}

#[tokio::test]
async fn reserved_range_blocks_squatting() {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = probe.local_addr().unwrap().port();
    let c = ProxyConfig {
        bind: Bind::Range(base, base.saturating_add(2)),
        reserve_range: true,
        ..cfg(Limits::default(), false)
    };
    // The probe holds the first range port; our listener takes a later one and
    // reserving the rest must fail because the probe port is foreign.
    let r = start(
        c,
        Allowlist::default(),
        Arc::new(super::server::SystemResolver),
    )
    .await;
    assert!(r.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.sock");
    let c = ProxyConfig {
        bind: Bind::Unix(path.clone()),
        ..cfg(Limits::default(), false)
    };
    let (p, _) = proxy_with(&[], None, c).await;
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
    // The socket works through its final path (it was renamed out of the staging directory).
    let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
    s.write_all(connect("example.test:443", "wrong").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut b = [0u8; 1];
        while !out.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).await.unwrap_or(0) == 0 {
                break;
            }
            out.push(b[0]);
        }
    })
    .await
    .unwrap();
    let head = String::from_utf8_lossy(&out).to_string();
    assert!(head.starts_with("HTTP/1.1 407"), "{head}");
    // The staging directory is gone: only the socket remains.
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("p.sock")]);
    drop(p);
}

/// Binding a private socket must not change the process umask: another thread creating a
/// directory and a file inside it at the same time must never get a restricted mask (EACCES).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_bind_does_not_affect_other_threads() {
    let dir = tempfile::tempdir().unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let probe_root = dir.path().to_path_buf();
    let flag = stop.clone();
    let probe = std::thread::spawn(move || {
        let mut n = 0u32;
        while !flag.load(Ordering::Relaxed) {
            let d = probe_root.join(format!("probe-{n}"));
            std::fs::create_dir(&d).expect("create_dir");
            std::fs::write(d.join("f"), b"x").expect("create file in new directory");
            std::fs::remove_dir_all(&d).unwrap();
            n += 1;
        }
        n
    });
    let started = std::time::Instant::now();
    let mut binds = 0;
    while binds < 100 && started.elapsed() < Duration::from_millis(1200) {
        let c = ProxyConfig {
            bind: Bind::Unix(dir.path().join(format!("s{binds}.sock"))),
            ..cfg(Limits::default(), false)
        };
        let (p, _) = proxy_with(&[], None, c).await;
        drop(p);
        binds += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let probes = probe
        .join()
        .expect("probe thread hit an error during the binds");
    assert!(binds > 0 && probes > 0);
}

async fn start_on_loopback(echo: SocketAddr) -> (ProxyHandle, SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut map = HashMap::new();
    map.insert("example.test".to_string(), echo);
    let resolver = Arc::new(MapResolver {
        map,
        calls: AtomicUsize::new(0),
    });
    // bind and reserve_range are ignored by start_on.
    let mut c = cfg(Limits::default(), false);
    c.token = None;
    c.bind = Bind::Range(1, 2);
    c.reserve_range = true;
    let h = start_on(
        listener,
        c,
        Allowlist::from_entries(["example.test"]),
        resolver,
    )
    .await
    .unwrap();
    (h, addr)
}

#[tokio::test]
async fn start_on_serves_the_given_listener() {
    let echo = echo_server().await;
    let (p, addr) = start_on_loopback(echo).await;
    assert_eq!(p.port(), Some(addr.port()));
    let raw = "CONNECT example.test:443 HTTP/1.1\r\n\r\n";
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    assert!(read_head(&mut s).await.starts_with("HTTP/1.1 407"));
    let req = format!(
        "CONNECT example.test:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n",
        p.auth_header()
    );
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let h = read_head(&mut s).await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&b, b"ping");
    // Unapproved host: the proxy answers 403 (see `deny`).
    let req = format!(
        "CONNECT other.test:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n",
        p.auth_header()
    );
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    assert!(read_head(&mut s).await.starts_with("HTTP/1.1 403"));
}

#[tokio::test]
async fn start_on_stops_accepting_after_shutdown() {
    let echo = echo_server().await;
    let (p, addr) = start_on_loopback(echo).await;
    p.shutdown();
    tokio::time::sleep(Duration::from_millis(300)).await;
    match TcpStream::connect(addr).await {
        Err(_) => {}
        Ok(mut s) => {
            let _ = s
                .write_all(b"CONNECT example.test:443 HTTP/1.1\r\n\r\n")
                .await;
            let mut b = [0u8; 64];
            let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await;
            assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "{r:?}");
        }
    }
}
