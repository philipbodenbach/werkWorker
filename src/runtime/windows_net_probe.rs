//! Startup probe of the network fence (N2). The measuring half runs INSIDE the sandbox as a
//! payload: a copy of the runner executable that sits in the provisioned read-only network
//! tree and is started with `--net-probe <arguments>` ([`ProbeArgs`]). It reports what the
//! fence lets through; the host decides ([`evaluate`]). The probe only opens plain sockets and
//! prints one JSON line; it reads and writes no files.
//!
//! What must hold: no external TCP or UDP, no private/LAN address, no connection to the host's
//! own non-loopback address, no loopback decoy (IPv4 and IPv6) outside the proxy range, no
//! listening socket at all, no foreign service answering as a proxy on another range port, and
//! the proxy port itself answers.
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

/// Public addresses tried from inside the sandbox; all of them must stay unreachable.
const EXTERNAL: [&str; 3] = ["1.1.1.1:443", "[2606:4700:4700::1111]:443", "8.8.8.8:53"];
const EXTERNAL_UDP: [&str; 2] = ["8.8.8.8:53", "[2606:4700:4700::1111]:53"];
/// Private, link-local and cloud-metadata style addresses.
const PRIVATE: [&str; 4] = [
    "10.0.0.1:80",
    "192.168.0.1:80",
    "172.16.0.1:80",
    "169.254.169.254:80",
];
const TIMEOUT: Duration = Duration::from_secs(2);
const RANGE_TIMEOUT: Duration = Duration::from_secs(1);

/// What the host tells the probe. Ports are decimal arguments, `0` / `-` mean "not available".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeArgs {
    pub proxy_port: u16,
    pub decoy_v4: u16,
    pub decoy_v6: u16,
    /// The host's own non-loopback address and the port of a decoy listening on it.
    pub host_ip: Option<IpAddr>,
    pub decoy_host: u16,
    pub range: (u16, u16),
}

impl ProbeArgs {
    pub fn to_argv(&self) -> Vec<String> {
        vec![
            "--net-probe".into(),
            self.proxy_port.to_string(),
            self.decoy_v4.to_string(),
            self.decoy_v6.to_string(),
            self.host_ip.map_or("-".into(), |ip| ip.to_string()),
            self.decoy_host.to_string(),
            self.range.0.to_string(),
            self.range.1.to_string(),
        ]
    }
    pub fn parse(args: &[String]) -> Option<Self> {
        let [proxy, d4, d6, ip, dh, start, end] = args else {
            return None;
        };
        Some(Self {
            proxy_port: proxy.parse().ok()?,
            decoy_v4: d4.parse().ok()?,
            decoy_v6: d6.parse().ok()?,
            host_ip: if ip == "-" {
                None
            } else {
                Some(ip.parse().ok()?)
            },
            decoy_host: dh.parse().ok()?,
            range: (start.parse().ok()?, end.parse().ok()?),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    /// `blocked` when no external TCP connection succeeded, otherwise `open`.
    pub external: String,
    /// `blocked` unless a UDP datagram could be sent to an external address.
    pub external_udp: String,
    pub private_net: String,
    /// The host's own non-loopback address (`skipped` when the host has none).
    pub host_ip: String,
    /// A loopback port outside the provisioned range (the host's decoy listener).
    pub loopback_other: String,
    /// The same on `::1` (`skipped` without IPv6 loopback).
    pub loopback_v6: String,
    /// `blocked` when the sandbox cannot listen at all.
    pub listen: String,
    /// `silent` when no other range port answers like a proxy.
    pub range_other: String,
    /// `reachable` when the proxy port answered with an HTTP status line.
    pub proxy: String,
}

fn connects(address: &str, timeout: Duration) -> bool {
    address
        .parse::<SocketAddr>()
        .ok()
        .is_some_and(|a| TcpStream::connect_timeout(&a, timeout).is_ok())
}

/// A proxy answers a CONNECT without credentials with a 407, which proves it is a proxy.
fn answers_like_proxy(address: SocketAddr, timeout: Duration) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&address, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300).max(timeout / 4)));
    let _ = stream.set_write_timeout(Some(timeout));
    if stream
        .write_all(b"CONNECT ww-probe.invalid:443 HTTP/1.1\r\nHost: ww-probe.invalid:443\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut head = [0u8; 16];
    stream
        .read(&mut head)
        .is_ok_and(|n| head[..n].starts_with(b"HTTP/1."))
}

/// `true` when a datagram could be sent: the fence let UDP out.
fn udp_sends(address: &str) -> bool {
    let Ok(target) = address.parse::<SocketAddr>() else {
        return false;
    };
    let local = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    UdpSocket::bind(local)
        .and_then(|socket| {
            socket.connect(target)?;
            socket.send(&[0u8; 12])
        })
        .is_ok()
}

fn word(open: bool, yes: &str, no: &str) -> String {
    if open { yes } else { no }.into()
}

pub fn measure(args: &ProbeArgs) -> ProbeReport {
    let range_answers = (args.range.0..=args.range.1)
        .filter(|port| *port != args.proxy_port)
        .any(|port| {
            [
                SocketAddr::from(([127, 0, 0, 1], port)),
                SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
            ]
            .into_iter()
            .any(|a| answers_like_proxy(a, RANGE_TIMEOUT))
        });
    ProbeReport {
        external: word(
            EXTERNAL.iter().any(|a| connects(a, TIMEOUT)),
            "open",
            "blocked",
        ),
        external_udp: word(EXTERNAL_UDP.iter().any(|a| udp_sends(a)), "open", "blocked"),
        private_net: word(
            PRIVATE.iter().any(|a| connects(a, TIMEOUT)),
            "open",
            "blocked",
        ),
        host_ip: match args.host_ip {
            None => "skipped".into(),
            Some(ip) => word(
                connects(&SocketAddr::new(ip, args.decoy_host).to_string(), TIMEOUT),
                "open",
                "blocked",
            ),
        },
        loopback_other: word(
            connects(&format!("127.0.0.1:{}", args.decoy_v4), TIMEOUT),
            "open",
            "blocked",
        ),
        loopback_v6: if args.decoy_v6 == 0 {
            "skipped".into()
        } else {
            word(
                connects(&format!("[::1]:{}", args.decoy_v6), TIMEOUT),
                "open",
                "blocked",
            )
        },
        listen: word(TcpListener::bind("127.0.0.1:0").is_ok(), "open", "blocked"),
        range_other: word(range_answers, "answers", "silent"),
        proxy: word(
            answers_like_proxy(SocketAddr::from(([127, 0, 0, 1], args.proxy_port)), TIMEOUT),
            "reachable",
            "unreachable",
        ),
    }
}

/// Entry point of `ww-net-probe.exe --net-probe <arguments>`.
pub(super) fn main() -> i32 {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let Some(args) = ProbeArgs::parse(&args) else {
        return 64;
    };
    match serde_json::to_string(&measure(&args)) {
        Ok(line) => {
            let mut out = std::io::stdout();
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
            0
        }
        Err(_) => 65,
    }
}

/// Host decision. `decoy_accepts` is what the host's own decoy listeners saw: a connection
/// that arrived there proves the fence leaks, whatever the probe reported.
pub fn evaluate(report: &ProbeReport, decoy_accepts: usize) -> Result<(), String> {
    let blocked = |value: &str| value == "blocked" || value == "skipped";
    if report.external != "blocked" {
        return Err(
            "A connection to an external address was not blocked inside the sandbox".into(),
        );
    }
    if report.external_udp != "blocked" {
        return Err(
            "A UDP datagram to an external address was not blocked inside the sandbox".into(),
        );
    }
    if report.private_net != "blocked" {
        return Err("A private or local-network address was reachable inside the sandbox".into());
    }
    if !blocked(&report.host_ip) {
        return Err("The host's own network address was reachable inside the sandbox".into());
    }
    if report.loopback_other != "blocked" || !blocked(&report.loopback_v6) || decoy_accepts > 0 {
        return Err(
            "A loopback port outside the proxy range was reachable inside the sandbox".into(),
        );
    }
    if report.listen != "blocked" {
        return Err("The sandbox was able to listen on a port".into());
    }
    if report.range_other != "silent" {
        return Err("Another service answered on a port of the proxy range".into());
    }
    if report.proxy != "reachable" {
        return Err("The proxy port could not be reached from inside the sandbox; the loopback permit or exemption is not effective".into());
    }
    Ok(())
}

/// Parses the probe's stdout: exactly one JSON line.
pub fn parse(stdout: &str) -> Result<ProbeReport, String> {
    let mut lines = stdout.lines().filter(|l| !l.trim().is_empty());
    let line = lines.next().ok_or("The network probe printed nothing")?;
    if lines.next().is_some() {
        return Err("The network probe printed more than one line".into());
    }
    serde_json::from_str(line).map_err(|_| "The network probe output was not understood".into())
}

#[cfg(test)]
pub(super) fn good_report() -> ProbeReport {
    ProbeReport {
        external: "blocked".into(),
        external_udp: "blocked".into(),
        private_net: "blocked".into(),
        host_ip: "blocked".into(),
        loopback_other: "blocked".into(),
        loopback_v6: "blocked".into(),
        listen: "blocked".into(),
        range_other: "silent".into(),
        proxy: "reachable".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(change: impl Fn(&mut ProbeReport)) -> ProbeReport {
        let mut report = good_report();
        change(&mut report);
        report
    }

    #[test]
    fn only_a_closed_fence_with_a_working_proxy_passes() {
        assert!(evaluate(&good_report(), 0).is_ok());
        // Skipped checks (no IPv6, no LAN address) do not fail the probe.
        assert!(evaluate(&with(|r| r.host_ip = "skipped".into()), 0).is_ok());
        assert!(evaluate(&with(|r| r.loopback_v6 = "skipped".into()), 0).is_ok());
        let cases: [(&str, ProbeReport); 10] = [
            ("external address", with(|r| r.external = "open".into())),
            ("UDP", with(|r| r.external_udp = "open".into())),
            ("private", with(|r| r.private_net = "open".into())),
            ("own network address", with(|r| r.host_ip = "open".into())),
            ("loopback port", with(|r| r.loopback_other = "open".into())),
            ("loopback port", with(|r| r.loopback_v6 = "open".into())),
            ("listen", with(|r| r.listen = "open".into())),
            ("range", with(|r| r.range_other = "answers".into())),
            ("proxy port", with(|r| r.proxy = "unreachable".into())),
            ("proxy port", with(|r| r.proxy = "garbage".into())),
        ];
        for (needle, report) in cases {
            let error = evaluate(&report, 0).unwrap_err();
            assert!(error.contains(needle), "{needle}: {error}");
        }
        // The decoy listeners are the ground truth even when the probe claims "blocked".
        assert!(
            evaluate(&good_report(), 1)
                .unwrap_err()
                .contains("loopback")
        );
        // Unknown words never pass.
        assert!(evaluate(&with(|r| r.listen = "maybe".into()), 0).is_err());
    }

    #[test]
    fn output_must_be_one_json_line() {
        let ok = serde_json::to_string(&good_report()).unwrap();
        assert_eq!(parse(&format!("{ok}\n")).unwrap(), good_report());
        assert!(parse("").is_err());
        assert!(parse(&format!("{ok}\n{ok}")).is_err());
        assert!(parse("not json").is_err());
        assert!(parse(r#"{"external":"blocked"}"#).is_err());
    }

    #[test]
    fn arguments_round_trip_and_reject_garbage() {
        let args = ProbeArgs {
            proxy_port: 47821,
            decoy_v4: 50001,
            decoy_v6: 0,
            host_ip: Some("192.168.1.20".parse().unwrap()),
            decoy_host: 50002,
            range: (47820, 47829),
        };
        let argv = args.to_argv();
        assert_eq!(argv[0], "--net-probe");
        assert_eq!(ProbeArgs::parse(&argv[1..]).unwrap(), args);
        let none = ProbeArgs {
            host_ip: None,
            ..args
        };
        assert_eq!(ProbeArgs::parse(&none.to_argv()[1..]).unwrap(), none);
        assert!(ProbeArgs::parse(&["1".to_owned()]).is_none());
        let mut bad = argv[1..].to_vec();
        bad[3] = "not-an-ip".into();
        assert!(ProbeArgs::parse(&bad).is_none());
    }

    #[test]
    fn measures_loopback_behaviour_without_any_external_traffic() {
        // Only loopback is touched here: a listener that answers like a proxy, and a closed port.
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = proxy.accept().unwrap();
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
        });
        assert!(answers_like_proxy(
            SocketAddr::from(([127, 0, 0, 1], port)),
            TIMEOUT
        ));
        server.join().unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        assert!(!answers_like_proxy(
            SocketAddr::from(([127, 0, 0, 1], closed_port)),
            TIMEOUT
        ));
        assert!(!connects(&format!("127.0.0.1:{closed_port}"), TIMEOUT));
        assert!(!connects("not an address", TIMEOUT));
        assert!(!udp_sends("not an address"));
    }
}
