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
        match parse_authority(entry.trim(), DEFAULT_PORT) {
            Ok(t) => {
                self.entries.insert((t.host.canonical(), t.port));
                true
            }
            Err(_) => {
                self.rejected += 1;
                false
            }
        }
    }

    /// Allowlist from `net.proxy` grants of a host policy, including remembered grants.
    /// A hard-denied or denied `net.proxy` tool yields an empty list. Expired grants are skipped.
    pub fn from_policy(policy: &HostPolicy, now_ms: u64) -> Self {
        let mut list = Self::default();
        if policy.hard_denied_tools.iter().any(|t| t == TOOL)
            || policy.tool_permissions.get(TOOL) == Some(&crate::policy::ToolPermission::Deny)
        {
            return list;
        }
        for g in policy.grants.iter().chain(&policy.remembered_grants) {
            if g.tool == TOOL && g.expires_at_ms.is_none_or(|t| t > now_ms) {
                list.add(&g.resource);
            }
        }
        list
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

/// A suggested set of hosts. Presets are never active until the user grants them.
#[derive(Debug, Clone, Copy)]
pub struct Preset {
    pub id: &'static str,
    pub label: &'static str,
    pub hosts: &'static [&'static str],
}

pub const PRESETS: &[Preset] = &[
    Preset {
        id: "rust",
        label: "Rust (crates.io)",
        hosts: &["index.crates.io", "static.crates.io", "crates.io"],
    },
    Preset {
        id: "python",
        label: "Python (PyPI)",
        hosts: &["pypi.org", "files.pythonhosted.org"],
    },
    Preset {
        id: "github",
        label: "GitHub",
        hosts: &[
            "github.com",
            "codeload.github.com",
            "objects.githubusercontent.com",
        ],
    },
];

pub fn preset(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.id == id)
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
