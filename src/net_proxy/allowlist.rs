//! Exact-host allowlist built from `net.proxy` grants. No wildcards, no suffix matching.
use crate::policy::{CapabilityGrant, HostPolicy};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Tool name of proxy grants; the resource is `host` or `host:port` (default port 443).
pub const TOOL: &str = "net.proxy";
pub const DEFAULT_PORT: u16 = 443;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Name(String),
    Ip(IpAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    Empty,
    Userinfo,
    NonAscii,
    Invalid,
}

impl Host {
    /// Canonical text: lowercase name, or the IP in canonical form.
    pub fn canonical(&self) -> String {
        match self {
            Host::Name(n) => n.clone(),
            Host::Ip(ip) => ip.to_string(),
        }
    }
}

/// Normalise a DNS name: lowercase, one trailing dot stripped, ASCII only
/// (punycode `xn--` labels pass as ASCII; Unicode names are rejected, not converted).
pub fn normalize_name(raw: &str) -> Result<String, TargetError> {
    if raw.is_empty() {
        return Err(TargetError::Empty);
    }
    if !raw.is_ascii() {
        return Err(TargetError::NonAscii);
    }
    let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return Err(TargetError::Invalid);
    }
    let labels: Vec<&str> = name.split('.').collect();
    for label in &labels {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(TargetError::Invalid);
        }
    }
    // Ambiguous numeric forms such as `127.1` or `0x7f.0.0.1` are never names.
    if labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(TargetError::Invalid);
    }
    Ok(name)
}

/// Parse `host`, `host:port`, `[v6]` or `[v6]:port`. Userinfo, paths and wildcards are rejected.
pub fn parse_authority(raw: &str, default_port: u16) -> Result<Target, TargetError> {
    if raw.is_empty() {
        return Err(TargetError::Empty);
    }
    if raw.contains('@') {
        return Err(TargetError::Userinfo);
    }
    let bracketed = raw.starts_with('[');
    let (host_part, port_part) = if let Some(rest) = raw.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or(TargetError::Invalid)?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(TargetError::Invalid)?),
        };
        (inside, port)
    } else {
        match raw.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (raw, None),
        }
    };
    let port = match port_part {
        None => default_port,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(TargetError::Invalid);
            }
            match p.parse::<u16>() {
                Ok(v) if v != 0 => v,
                _ => return Err(TargetError::Invalid),
            }
        }
    };
    let host = if bracketed {
        Host::Ip(IpAddr::V6(
            host_part
                .parse::<Ipv6Addr>()
                .map_err(|_| TargetError::Invalid)?,
        ))
    } else if let Ok(v4) = host_part.parse::<Ipv4Addr>() {
        Host::Ip(IpAddr::V4(v4))
    } else {
        Host::Name(normalize_name(host_part)?)
    };
    Ok(Target { host, port })
}

/// Domain separation of [`Allowlist::digest`]; the version changes only with the format.
const DIGEST_PREFIX: &str = "werkworker/net-proxy-hosts/v1\n";

/// `host:port` text of a canonical host (an IPv6 address gets brackets; names never hold ':').
fn canonical_text(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The one parser of an allowlist entry (what [`Allowlist::add_entry`] accepts): canonical host,
/// port and the canonical `host:port` text; `None` when the entry is not a valid exact
/// `host[:port]`.
fn parse_entry(entry: &str) -> Option<(String, u16, String)> {
    let target = parse_authority(entry.trim(), DEFAULT_PORT).ok()?;
    let host = target.host.canonical();
    let text = canonical_text(&host, target.port);
    Some((host, target.port, text))
}

/// True when `text` is exactly an entry of [`Allowlist::canonical_entries`]: parsing it the way
/// [`Allowlist::add_entry`] does and rendering it again gives the same string (lower-case,
/// canonical IP, brackets for IPv6, explicit port, no surrounding space or control characters).
/// A display path uses it to list only real host entries.
pub fn is_canonical_entry(text: &str) -> bool {
    parse_entry(text).is_some_and(|(_, _, canonical)| canonical == text)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowlist {
    entries: BTreeSet<(String, u16)>,
    /// Grant resources that were not valid exact `host[:port]` entries.
    pub rejected: usize,
}

impl Allowlist {
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = &'a str>) -> Self {
        let mut list = Self::default();
        for entry in entries {
            list.add(entry);
        }
        list
    }

    /// Add one exact entry; returns false (and counts it) when invalid.
    pub fn add(&mut self, entry: &str) -> bool {
        self.add_entry(entry).is_some()
    }

    /// Like [`Self::add`], and returns the canonical `host:port` text of the entry (the form of
    /// [`Self::canonical_entries`]); `None` (and counted) when invalid.
    pub fn add_entry(&mut self, entry: &str) -> Option<String> {
        match parse_entry(entry) {
            Some((host, port, text)) => {
                self.entries.insert((host, port));
                Some(text)
            }
            None => {
                self.rejected += 1;
                None
            }
        }
    }

    /// Allowlist from `net.proxy` grants of a host policy, including remembered grants.
    /// A hard-denied or denied `net.proxy` tool yields an empty list. Expired grants are skipped.
    pub fn from_policy(policy: &HostPolicy, now_ms: u64) -> Self {
        Self::from_policy_with_entries(policy, now_ms).0
    }

    /// [`Self::from_policy`], and the canonical text of every entry that grants contributed
    /// (in grant order, duplicates included), so a caller can say where each host came from.
    pub fn from_policy_with_entries(policy: &HostPolicy, now_ms: u64) -> (Self, Vec<String>) {
        let mut list = Self::default();
        if network_denied(policy) {
            return (list, Vec::new());
        }
        let added = list.extend_active(
            policy.grants.iter().chain(&policy.remembered_grants),
            now_ms,
        );
        (list, added)
    }

    /// Adds the active `net.proxy` grants of `grants` (other tools and expired ones are skipped)
    /// and returns the canonical text of every entry added (duplicates included).
    pub fn extend_active<'a>(
        &mut self,
        grants: impl IntoIterator<Item = &'a CapabilityGrant>,
        now_ms: u64,
    ) -> Vec<String> {
        let mut added = Vec::new();
        for g in grants {
            if g.tool == TOOL && g.expires_at_ms.is_none_or(|t| t > now_ms) {
                added.extend(self.add_entry(&g.resource));
            }
        }
        added
    }

    /// Every entry as canonical `host:port` text, sorted by that text (byte order): lower-case
    /// name or canonical IP (IPv6 in brackets), always with the port. The same form as
    /// `user_hosts::canonical_resource`, and the order of the origins map keys.
    pub fn canonical_entries(&self) -> Vec<String> {
        let mut entries: Vec<String> = self
            .entries
            .iter()
            .map(|(host, port)| canonical_text(host, *port))
            .collect();
        entries.sort();
        entries
    }

    /// The digest that binds an approval to exactly this set of hosts (design 3.5): SHA-256
    /// (lower-case hex) over `werkworker/net-proxy-hosts/v1\n` and then every canonical entry
    /// plus `\n`, sorted by the canonical text (byte order). It binds only; it hides nothing (a
    /// dictionary reverses it).
    pub fn digest(&self) -> String {
        let mut bytes = DIGEST_PREFIX.as_bytes().to_vec();
        for entry in self.canonical_entries() {
            bytes.extend_from_slice(entry.as_bytes());
            bytes.push(b'\n');
        }
        crate::core::hash(bytes)
    }

    pub fn allows(&self, target: &Target) -> bool {
        self.entries
            .contains(&(target.host.canonical(), target.port))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Whether the host switched the network off: `net.proxy` is hard-denied or denied.
pub fn network_denied(policy: &HostPolicy) -> bool {
    policy.hard_denied_tools.iter().any(|t| t == TOOL)
        || policy.tool_permissions.get(TOOL) == Some(&crate::policy::ToolPermission::Deny)
}

/// Whether the merge of the network view takes the same from `a` and from `b` at `now_ms`:
/// the same [`network_denied`] answer and the same canonical entries from the active `net.proxy`
/// grants (including remembered ones). Grants of other tools, and expired grants, do not count.
/// The engine compares the policy its pre-dispatch refresh merged with against the current one
/// under the session lock (design 3.8).
pub fn same_network_policy(a: &HostPolicy, b: &HostPolicy, now_ms: u64) -> bool {
    network_denied(a) == network_denied(b)
        && Allowlist::from_policy_with_entries(a, now_ms)
            .0
            .canonical_entries()
            == Allowlist::from_policy_with_entries(b, now_ms)
                .0
                .canonical_entries()
}

/// The one rule "`net.proxy` grants are never restored from storage" (design 3.1): removes every
/// `net.proxy` entry from `grants` and `remembered_grants` of `policy` and returns the removed
/// ones (grants first, then remembered grants, in their order). Everything else stays: grants
/// of other tools, `tool_permissions` and `hard_denied_tools`, so a stored `net.proxy` deny or
/// hard-deny still switches the network off.
///
/// Callers that only want the entries gone ignore the result (`open_session`, `SavedPolicy`);
/// the `--grants` split in `ww` moves them into the process session hosts instead.
pub fn strip_net_proxy_grants(policy: &mut HostPolicy) -> Vec<CapabilityGrant> {
    let mut removed = Vec::new();
    for list in [&mut policy.grants, &mut policy.remembered_grants] {
        let (proxy, rest): (Vec<_>, Vec<_>) = std::mem::take(list)
            .into_iter()
            .partition(|grant| grant.tool == TOOL);
        *list = rest;
        removed.extend(proxy);
    }
    removed
}

/// A suggested set of hosts. Presets are never active until the user grants them. This table is
/// the only definition: `ww sandbox net presets`, `allow --global --preset` and `--net-preset`
/// read it, and so does [`cargo_online`].
#[derive(Debug, Clone, Copy)]
pub struct Preset {
    pub id: &'static str,
    pub label: &'static str,
    /// One line for a listing.
    pub summary: &'static str,
    /// Every entry is one exact host on port 443.
    pub hosts: &'static [&'static str],
    /// Plain-text limits of what the group allows. Shown in the confirmation of
    /// `allow --global --preset` and in `ww sandbox net presets`.
    pub note: &'static str,
}

pub const PRESETS: &[Preset] = &[
    Preset {
        id: "rust",
        label: "Rust (crates.io)",
        summary: "crates.io index and downloads",
        hosts: &["index.crates.io", "static.crates.io"],
        note: "Only the two download hosts cargo needs. `crates.io` itself is the API host of `cargo publish`, so code in the sandbox that holds a token could upload there; it is not part of this group (approve it on its own if you need it). In the macOS and Linux process-tree profiles cargo downloads go through the run's proxy while both hosts are approved (a run whose approved hosts cannot be served, for example without a trusted CA bundle on the host, fails before it starts); on Windows cargo stays offline in the sandbox (load dependencies with `ww sandbox fetch`). Other tools with their own TLS (for example git or pip) can use these hosts too.",
    },
    Preset {
        id: "python",
        label: "Python (PyPI)",
        summary: "PyPI index and package files",
        hosts: &["pypi.org", "files.pythonhosted.org"],
        note: "For pip and other tools with their own TLS.",
    },
    Preset {
        id: "github",
        label: "GitHub",
        summary: "GitHub git, source archives and release files",
        hosts: &[
            "github.com",
            "codeload.github.com",
            "objects.githubusercontent.com",
        ],
        note: "`github.com` accepts pushes, so code in the sandbox that holds a token could upload data to a repository there. For git (OpenSSL backend) and other tools with their own TLS.",
    },
];

pub fn preset(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.id == id)
}

/// The one cargo rule: cargo downloads go through the run's proxy only when every host of the
/// `rust` preset is approved (on port 443). The macOS and Linux process-tree profiles call it;
/// Windows keeps cargo offline whatever is approved.
pub fn cargo_online(allow: &Allowlist) -> bool {
    let Some(rust) = preset("rust") else {
        return false;
    };
    !rust.hosts.is_empty()
        && rust.hosts.iter().all(|host| {
            parse_authority(host, DEFAULT_PORT).is_ok_and(|target| allow.allows(&target))
        })
}

/// The grant a user could approve for a host or host:port (default 443). Nothing is applied here.
pub fn grant_for(host_port: &str) -> CapabilityGrant {
    CapabilityGrant {
        tool: TOOL.into(),
        version: "1".into(),
        resource: if host_port.contains(':') {
            host_port.into()
        } else {
            format!("{host_port}:{DEFAULT_PORT}")
        },
        arguments_hash: None,
        expires_at_ms: None,
        preapproved: false,
    }
}

/// Suggested (not active) grants of a preset.
pub fn preset_grants(preset: &Preset) -> Vec<CapabilityGrant> {
    preset.hosts.iter().map(|h| grant_for(h)).collect()
}

#[cfg(test)]
mod strip_tests {
    use super::*;
    use crate::policy::ToolPermission;

    fn other(tool: &str, resource: &str) -> CapabilityGrant {
        CapabilityGrant {
            tool: tool.into(),
            resource: resource.into(),
            ..grant_for("x.example.com")
        }
    }

    fn resources(grants: &[CapabilityGrant]) -> Vec<&str> {
        grants.iter().map(|g| g.resource.as_str()).collect()
    }

    #[test]
    fn it_removes_net_proxy_entries_from_both_lists_and_returns_them_in_order() {
        let mut policy = HostPolicy {
            grants: vec![
                grant_for("a.example.com"),
                other("files.write", "src"),
                grant_for("b.example.com:8443"),
            ],
            remembered_grants: vec![
                other("process.run", "workspace"),
                grant_for("c.example.com"),
            ],
            ..Default::default()
        };
        let removed = strip_net_proxy_grants(&mut policy);
        assert_eq!(
            resources(&removed),
            [
                "a.example.com:443",
                "b.example.com:8443",
                "c.example.com:443"
            ]
        );
        assert_eq!(resources(&policy.grants), ["src"]);
        assert_eq!(resources(&policy.remembered_grants), ["workspace"]);
    }

    #[test]
    fn denies_and_other_settings_stay() {
        let mut policy = HostPolicy {
            grants: vec![grant_for("a.example.com")],
            hard_denied_tools: vec![TOOL.into(), "files.write".into()],
            workspace_writable: true,
            request_approvals: true,
            ..Default::default()
        };
        policy
            .tool_permissions
            .insert(TOOL.into(), ToolPermission::Deny);
        policy
            .tool_permissions
            .insert("files.read".into(), ToolPermission::Allow);
        strip_net_proxy_grants(&mut policy);
        assert!(policy.grants.is_empty());
        assert_eq!(policy.hard_denied_tools, [TOOL, "files.write"]);
        assert_eq!(
            policy.tool_permissions.get(TOOL),
            Some(&ToolPermission::Deny)
        );
        assert_eq!(policy.tool_permissions.len(), 2);
        assert!(policy.workspace_writable && policy.request_approvals);
        // The deny still empties the list.
        assert!(network_denied(&policy));
    }

    #[test]
    fn same_network_policy_compares_only_what_the_merge_takes() {
        let now = 1_000;
        let base = HostPolicy {
            grants: vec![grant_for("a.example.com")],
            ..Default::default()
        };
        assert!(same_network_policy(&base, &base.clone(), now));

        // A net.proxy grant added or removed.
        let mut more = base.clone();
        more.grants.push(grant_for("b.example.com"));
        assert!(!same_network_policy(&base, &more, now));
        assert!(!same_network_policy(&more, &base, now));
        let mut remembered = base.clone();
        remembered
            .remembered_grants
            .push(grant_for("c.example.com"));
        assert!(!same_network_policy(&base, &remembered, now));

        // A deny or a hard deny of net.proxy.
        let mut denied = base.clone();
        denied
            .tool_permissions
            .insert(TOOL.into(), ToolPermission::Deny);
        assert!(!same_network_policy(&base, &denied, now));
        let mut hard = base.clone();
        hard.hard_denied_tools.push(TOOL.into());
        assert!(!same_network_policy(&base, &hard, now));

        // Grants of other tools, remembered or not, and an expired net.proxy grant do not count.
        let mut others = base.clone();
        others.grants.push(other("files.write", "src"));
        assert!(same_network_policy(&base, &others, now));
        others.remembered_grants.push(other("files.write", "lib"));
        assert!(same_network_policy(&base, &others, now));
        let mut expired = base.clone();
        let mut old = grant_for("old.example.com");
        old.expires_at_ms = Some(now);
        expired.grants.push(old);
        assert!(same_network_policy(&base, &expired, now));
        // The same grant is not expired at an earlier time.
        assert!(!same_network_policy(&base, &expired, now - 1));
    }

    #[test]
    fn it_is_idempotent_and_changes_nothing_without_proxy_entries() {
        let mut policy = HostPolicy {
            grants: vec![other("files.write", "src")],
            ..Default::default()
        };
        assert!(strip_net_proxy_grants(&mut policy).is_empty());
        assert!(strip_net_proxy_grants(&mut policy).is_empty());
        assert_eq!(resources(&policy.grants), ["src"]);
    }
}

#[cfg(test)]
mod digest_tests {
    use super::*;

    #[test]
    fn the_digest_does_not_depend_on_insertion_order_or_spelling() {
        let one = Allowlist::from_entries(["b.example.com:8443", "a.example.com", "[::1]:443"]);
        let two = Allowlist::from_entries(["[::1]", "A.Example.COM:443", "b.example.com:8443"]);
        assert_eq!(one.digest(), two.digest());
    }

    #[test]
    fn two_sets_of_the_same_size_differ() {
        let a = Allowlist::from_entries(["a.example.com"]);
        let b = Allowlist::from_entries(["b.example.com"]);
        let c = Allowlist::from_entries(["a.example.com:8443"]);
        assert_eq!(a.len(), b.len());
        assert_ne!(a.digest(), b.digest());
        assert_ne!(a.digest(), c.digest());
    }

    #[test]
    fn entries_are_canonical_with_brackets_for_ipv6_and_always_a_port() {
        let list = Allowlist::from_entries(["B.example.com", "[::1]:8443", "10.0.0.1:80"]);
        assert_eq!(
            list.canonical_entries(),
            ["10.0.0.1:80", "[::1]:8443", "b.example.com:443"]
        );
    }

    /// Byte order of the canonical text, not the (host, port) tuple order: `a.com:443` before
    /// `a.com:80` ('4' < '8') and `a.example-x:443` before `a.example:443` ('-' < ':').
    #[test]
    fn entries_and_the_digest_use_the_byte_order_of_the_canonical_text() {
        let ports = Allowlist::from_entries(["a.com:80", "a.com:443"]);
        assert_eq!(ports.canonical_entries(), ["a.com:443", "a.com:80"]);
        // sha256("werkworker/net-proxy-hosts/v1\na.com:443\na.com:80\n"), computed outside this
        // code base with `printf ... | shasum -a 256`.
        assert_eq!(
            ports.digest(),
            "efebfae03e7a336016592cc3fdc332c9972a58a4888b2814969bda5aca24fa98"
        );
        let prefix = Allowlist::from_entries(["a.example:443", "a.example-x:443"]);
        assert_eq!(
            prefix.canonical_entries(),
            ["a.example-x:443", "a.example:443"]
        );
        // sha256("werkworker/net-proxy-hosts/v1\na.example-x:443\na.example:443\n").
        assert_eq!(
            prefix.digest(),
            "56f96b7d308e1b397552be07799517abb7d2c04b61ea479c1aeb0cb2ec6d6370"
        );
        let sorted = |list: &Allowlist| {
            let mut entries = list.canonical_entries();
            entries.sort();
            entries
        };
        assert_eq!(ports.canonical_entries(), sorted(&ports));
        assert_eq!(prefix.canonical_entries(), sorted(&prefix));
    }

    #[test]
    fn a_canonical_entry_is_what_the_allowlist_renders() {
        for text in [
            "a.example:443",
            "[::1]:443",
            "10.0.0.1:80",
            "a.example-x:8443",
        ] {
            assert!(is_canonical_entry(text), "{text}");
            assert_eq!(Allowlist::from_entries([text]).canonical_entries(), [text]);
        }
        for text in [
            "",
            "A.example:443",
            "a.example",
            "::1",
            "[::1]",
            "a.example:0443",
            "a.example:443\u{202e}",
            "a\u{7}.example:443",
            " a.example:443",
            "a.example:443 ",
            "*.example:443",
        ] {
            assert!(!is_canonical_entry(text), "{text:?}");
        }
    }

    #[test]
    fn the_digest_is_domain_separated() {
        let list = Allowlist::from_entries(["a.example.com"]);
        assert_ne!(list.digest(), crate::core::hash("a.example.com:443\n"));
    }

    #[test]
    fn the_digest_format_is_fixed() {
        // sha256("werkworker/net-proxy-hosts/v1\na.example.com:443\nb.example.com:8443\n"),
        // computed outside this code base with `shasum -a 256`.
        let list = Allowlist::from_entries(["b.example.com:8443", "a.example.com"]);
        assert_eq!(
            list.digest(),
            "bcf8f23732bc97c4862c993751ae4a64043c38e8f7f8056251154eace7faa426"
        );
    }
}

#[cfg(test)]
mod preset_tests {
    use super::*;

    fn allow(entries: &[&str]) -> Allowlist {
        Allowlist::from_entries(entries.iter().copied())
    }

    /// D9: cargo needs exactly the index and the download host. `crates.io` is the API host of
    /// `cargo publish`, so it is not part of the preset.
    #[test]
    fn the_rust_preset_is_the_two_download_hosts_only() {
        let rust = preset("rust").unwrap();
        assert_eq!(rust.hosts, ["index.crates.io", "static.crates.io"]);
        assert!(!rust.hosts.contains(&"crates.io"));
        assert!(
            rust.note.contains("`crates.io`") && rust.note.contains("cargo publish"),
            "{}",
            rust.note
        );
        assert!(rust.note.contains("approve it on its own"), "{}", rust.note);
    }

    /// The note says per platform what cargo does with the two hosts (see `cargo_online` and
    /// the three backends): macOS and Linux route it through the proxy, Windows keeps it offline.
    #[test]
    fn the_rust_note_says_what_cargo_does_on_each_platform() {
        let note = preset("rust").unwrap().note;
        assert!(note.contains("macOS and Linux"), "{note}");
        assert!(note.contains("through the run's proxy"), "{note}");
        assert!(
            note.contains("on Windows cargo stays offline in the sandbox")
                && note.contains("ww sandbox fetch"),
            "{note}"
        );
        assert!(note.contains("own TLS"), "{note}");
        // The failure rule (design 3.8): no CA bundle fails the start, it is no offline run.
        assert!(
            note.contains("fails before it starts")
                && note.contains("approved hosts cannot be served"),
            "{note}"
        );
        assert!(!note.contains("has no network at all"), "{note}");
    }

    #[test]
    fn the_github_note_names_pushes() {
        let github = preset("github").unwrap();
        assert!(github.hosts.contains(&"github.com"));
        assert!(github.note.contains("accepts pushes"), "{}", github.note);
        assert!(github.note.contains("token"), "{}", github.note);
    }

    #[test]
    fn every_preset_has_a_summary_a_note_and_a_few_exact_hosts() {
        assert_eq!(PRESETS.len(), 3);
        for p in PRESETS {
            assert!(!p.summary.is_empty() && !p.note.is_empty(), "{}", p.id);
            assert!(
                !p.hosts.is_empty() && p.hosts.len() <= 3,
                "{}: presets stay small",
                p.id
            );
            assert!(p.hosts.iter().all(|h| !h.contains(['*', ':'])), "{}", p.id);
        }
    }

    /// The one cargo rule (moved from `linux_net_env`): both hosts of the `rust` preset, on port
    /// 443, and nothing else, decide.
    #[test]
    fn cargo_needs_both_crates_hosts() {
        assert!(!cargo_online(&allow(&[])));
        assert!(!cargo_online(&allow(&["index.crates.io"])));
        assert!(!cargo_online(&allow(&["static.crates.io"])));
        assert!(!cargo_online(&allow(&[
            "index.crates.io:80",
            "static.crates.io"
        ])));
        assert!(!cargo_online(&allow(&["crates.io", "index.crates.io"])));
        assert!(cargo_online(&allow(&[
            "index.crates.io",
            "static.crates.io"
        ])));
        assert!(cargo_online(&allow(&[
            "static.crates.io:443",
            "index.crates.io:443"
        ])));
        assert!(cargo_online(&allow(preset("rust").unwrap().hosts)));
        // The API host alone, or with one download host, does not switch cargo on.
        assert!(!cargo_online(&allow(&["crates.io", "static.crates.io"])));
    }

    /// There is no third list of the two names: the two backends call the one function.
    #[test]
    fn the_backends_do_not_spell_the_cargo_hosts_themselves() {
        for (name, source) in [
            ("macos_tree.rs", include_str!("../runtime/macos_tree.rs")),
            (
                "linux_net_env.rs",
                include_str!("../runtime/linux_net_env.rs"),
            ),
            // The Linux call sites of `cargo_online` are in here (its test module spells the
            // hosts as test data and is cut off below).
            ("linux_tree.rs", include_str!("../runtime/linux_tree.rs")),
        ] {
            // A Windows checkout can have CRLF line ends (core.autocrlf): cut at the test module
            // either way.
            let normalized = source.replace("\r\n", "\n");
            let production = normalized
                .split("\n#[cfg(test)]\n")
                .next()
                .unwrap_or(&normalized);
            assert!(!production.contains("index.crates.io"), "{name}");
            assert!(!production.contains("static.crates.io"), "{name}");
            assert!(!production.contains("fn cargo_online"), "{name}");
        }
    }
}
