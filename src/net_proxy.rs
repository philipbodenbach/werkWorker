//! Host-side CONNECT-only allowlist proxy (N1). The process-tree runtimes of every platform start it
//! per networked run (`runtime::macos_tree`, `runtime::linux_tree`, `runtime::windows_net_run`).
//!
//! Guarantees: no TLS interception, exact hosts only, the host resolves a name once and pins
//! the connection to that address, every address must be public, unknown hosts are denied
//! immediately, and metrics are counters only (hostnames stay in the local [`RunReceipt`]).
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub mod allowlist;
pub mod effective;
pub mod grants;
pub mod server;
pub mod sni;
#[cfg(test)]
mod tests;
pub mod user_hosts;

pub use allowlist::{
    Allowlist, PRESETS, Preset, TOOL, cargo_online, is_canonical_entry, preset, preset_grants,
    strip_net_proxy_grants,
};
pub use effective::{
    EffectiveHosts, NetHostOrigin, NetHostOrigins, effective_hosts, effective_hosts_for_process,
    effective_hosts_from_files, effective_network, effective_network_from_files,
};
pub use server::{
    Bind, Limits, ProxyConfig, ProxyHandle, RangeBusy, RangeHold, Resolver, SystemResolver,
    hold_range, start, start_on, start_on_many,
};

/// Bounded number of hosts kept per list in a receipt.
pub const MAX_RECEIPT_HOSTS: usize = 32;

/// Why a connection was refused. The labels are the only values used in metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DenyReason {
    NotAllowed,
    PrivateAddress,
    BadAuth,
    Limit,
    SniMismatch,
}

impl DenyReason {
    pub const ALL: [DenyReason; 5] = [
        Self::NotAllowed,
        Self::PrivateAddress,
        Self::BadAuth,
        Self::Limit,
        Self::SniMismatch,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::NotAllowed => "not_allowed",
            Self::PrivateAddress => "private_address",
            Self::BadAuth => "bad_auth",
            Self::Limit => "limit",
            Self::SniMismatch => "sni_mismatch",
        }
    }
    /// Catalog error code (see `error_guide`, category `sandbox_denied_network`).
    pub fn error_code(self) -> &'static str {
        match self {
            Self::NotAllowed | Self::SniMismatch => "proxy_host_denied",
            Self::PrivateAddress => "proxy_private_address",
            Self::BadAuth => "proxy_auth_failed",
            Self::Limit => "proxy_limit",
        }
    }
    fn index(self) -> usize {
        self as usize
    }
}

/// Content-free totals. Serialises to counters only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyTotals {
    pub connections_allowed: u64,
    /// reason label -> count
    pub connections_denied: BTreeMap<String, u64>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub byte_limit_hits: u64,
}

#[derive(Default)]
pub struct ProxyCounters {
    allowed: AtomicU64,
    denied: [AtomicU64; 5],
    up: AtomicU64,
    down: AtomicU64,
    byte_limit_hits: AtomicU64,
}

impl ProxyCounters {
    pub(crate) fn allow(&self) {
        self.allowed.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn deny(&self, reason: DenyReason) {
        self.denied[reason.index()].fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn bytes(&self, up: u64, down: u64) {
        self.up.fetch_add(up, Ordering::Relaxed);
        self.down.fetch_add(down, Ordering::Relaxed);
    }
    pub(crate) fn byte_limit(&self) {
        self.byte_limit_hits.fetch_add(1, Ordering::Relaxed);
    }
    pub fn snapshot(&self) -> ProxyTotals {
        ProxyTotals {
            connections_allowed: self.allowed.load(Ordering::Relaxed),
            connections_denied: DenyReason::ALL
                .iter()
                .map(|r| {
                    (
                        r.label().to_owned(),
                        self.denied[r.index()].load(Ordering::Relaxed),
                    )
                })
                .collect(),
            bytes_up: self.up.load(Ordering::Relaxed),
            bytes_down: self.down.load(Ordering::Relaxed),
            byte_limit_hits: self.byte_limit_hits.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// UNTRUSTED DATA: `host` is text a sandboxed process sent to the proxy. Keep it local; never
/// pass it to a model, and never export or render it unescaped.
pub struct DeniedHost {
    pub host: String,
    pub reason: String,
}

/// Local-only per-run data (never exported as metrics): which hosts were denied and used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunReceipt {
    /// Distinct denied `host:port` targets, at most [`MAX_RECEIPT_HOSTS`].
    pub denied_hosts: Vec<DeniedHost>,
    /// Number of denials including repeats and hosts beyond the cap.
    pub denied_total: u64,
    /// Distinct allowed `host:port` targets that were used, at most [`MAX_RECEIPT_HOSTS`].
    pub allowed_hosts: Vec<String>,
}

#[derive(Default)]
pub(crate) struct ReceiptLog(Mutex<RunReceipt>);

impl ReceiptLog {
    pub(crate) fn denied(&self, target: Option<&str>, reason: DenyReason) {
        let mut r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        r.denied_total = r.denied_total.saturating_add(1);
        if let Some(t) = target
            && r.denied_hosts.len() < MAX_RECEIPT_HOSTS
            && !r.denied_hosts.iter().any(|d| d.host == t)
        {
            r.denied_hosts.push(DeniedHost {
                host: t.to_owned(),
                reason: reason.label().to_owned(),
            });
        }
    }
    pub(crate) fn allowed(&self, target: &str) {
        let mut r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if r.allowed_hosts.len() < MAX_RECEIPT_HOSTS && !r.allowed_hosts.iter().any(|h| h == target)
        {
            r.allowed_hosts.push(target.to_owned());
        }
    }
    pub(crate) fn snapshot(&self) -> RunReceipt {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}
