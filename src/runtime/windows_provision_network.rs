//! Optional loopback-proxy network policy of a provisioning (N2).
//!
//! A provisioning without this option keeps its seven account-scoped block filters and no
//! network at all. With it, the same sublayer additionally carries PERMIT filters for the
//! sandbox account only, matching remote address 127.0.0.1 / ::1 and a remote port inside a
//! fixed range (at most 16 ports), plus a loopback exemption for the account's AppContainer
//! package SID. Everything is described as plain data ([`FilterView`]) so installation,
//! launch verification and removal share one definition and can be tested against fakes
//! ([`FilterStore`], [`LoopbackExemptions`]); only [`WfpStore`] and [`SystemExemptions`]
//! touch the operating system.
//!
//! Why these layers (research notes; only what is marked "confirmed live" was observed):
//! - `ALE_AUTH_CONNECT_V4/V6`: the outbound connect to the proxy. Remote address and port are
//!   known here, so the permit is as narrow as possible. Confirmed live (schema 15, 2026-11-26): TCP
//!   passes this permit (git and pip reached the proxy from inside the sandbox).
//! - There is deliberately no `ALE_AUTH_RECV_ACCEPT` permit (an earlier design had one): the
//!   replies of an outbound TCP connection belong to its ALE flow, and the proxy's accept is
//!   the host's, not the account's. Confirmed live (schema 15): the replies need no permit,
//!   the proxied connections complete without one.
//! - `ALE_RESOURCE_ASSIGNMENT_V4/V6`: connecting implicitly binds a local port, and the existing
//!   block at this layer matches on the account only. Remote conditions do not exist at this
//!   layer, so this permit matches the account alone (schema 10). Confirmed live (schema 9):
//!   the earlier permit with `IP_PROTOCOL == 6` and `IP_LOCAL_PORT == 0` never matched, so every
//!   bind and therefore every connect was denied (WSAEACCES 10013), while the account blocks,
//!   the payload token and the condition descriptors did match. The likely reason is that the
//!   bind is classified with the already chosen local port (a hypothesis; the fix does not
//!   depend on it). Confirmed live (schema 15): the account-only permit matches in a
//!   real WFP engine. The old-shape filters are only still recognised, by exact match for every
//!   networked schema below 10, so `ww sandbox remove` can delete them.
//!   Accepted residual: during a run the payload may bind TCP/UDP sockets to local ports; it
//!   still cannot listen, accept inbound or connect anywhere but the proxy range (held by the
//!   run before launch), so the worst effect is occupying a free host port for the run's
//!   lifetime. The permit opens nothing else: connect and receive stay blocked outside the proxy
//!   range, and the zero-capability AppContainer still has no network capability.
//! - Not permitted: the RPC layer (mediated DNS stays blocked; the host resolves names).
//!
//! The network probe copy that lives in the network tree (`PROBE_FILE`) is part of schema 14 to 18 (and 11 and 13 before them):
//! it sends token datagrams to host UDP decoys and counts external UDP as open only on a DNS
//! answer (see `windows_net_probe`). Schema 10 had identical filters but a probe that read
//! blocked UDP as a leak, so it is refused at launch; its filters stay removable.
//!
//! Weight: the block filters use the weight range 15 (`FWP_UINT8`). A PERMIT with an explicit
//! 64-bit weight in the top of that range is evaluated first inside the same sublayer.
use super::*;
use std::collections::BTreeSet;

/// Number of ports the range may span.
pub const MAX_PROXY_PORTS: u32 = 16;
/// Name of the read-only tree (inside the provisioning root) that holds the CA bundle and the
/// network probe. It is also one of `toolchain_roots`, so it is pinned and verified like one.
pub const NET_TREE: &str = "net";
pub const CA_BUNDLE_FILE: &str = "ca-bundle.crt";
pub const PROBE_FILE: &str = "ww-net-probe.exe";
/// Largest CA bundle accepted (Git for Windows ships about 220 KiB).
const MAX_CA_BYTES: usize = 1024 * 1024;
/// Explicit weight of every permit filter: inside weight range 15, above what the engine
/// assigns to the `FWP_UINT8` 15 block filters.
pub const PERMIT_WEIGHT: u64 = 0xFFFF_FFFF_FFFF_FF00;

/// Inclusive loopback port range reserved for the host's allowlist proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyPorts {
    pub start: u16,
    pub end: u16,
}

impl ProxyPorts {
    pub fn validate(&self) -> Result<()> {
        if self.start < 1024 || self.end < self.start {
            return Err(fail(
                "Proxy port range must lie inside 1024-65535 with start <= end",
            ));
        }
        if u32::from(self.end) - u32::from(self.start) + 1 > MAX_PROXY_PORTS {
            return Err(fail(format!(
                "Proxy port range may span at most {MAX_PROXY_PORTS} ports"
            )));
        }
        Ok(())
    }
    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

/// Recorded in the manifest (schema 18; 16, 15, 13, 11, 10, 9 before). Every member is re-verified at launch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkProxyManifest {
    pub ports: ProxyPorts,
    /// One key per [`PermitLayer`], in `PermitLayer::ALL` order.
    pub permit_filter_keys: Vec<String>,
    /// The package SID of the manifest is in the system loopback exemption list.
    pub loopback_exempt: bool,
    /// Read-only tree with `ca-bundle.crt` and `ww-net-probe.exe` (a copy of the runner).
    pub tree: PathBuf,
    pub ca_bundle_sha256: String,
}

/// What a launch may do with the network after verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkAccess {
    /// Not provisioned for it: no network at all.
    Off,
    Proxy {
        ports: ProxyPorts,
        ca_bundle: PathBuf,
        probe_exe: PathBuf,
    },
    /// Provisioned, but verification failed. A run with approved hosts fails before the payload
    /// with this code (`sandbox_network_ca_missing` for the CA copy, `network_unavailable` for
    /// everything else) and the message (design 3.8); a run without hosts is unaffected. A
    /// struct (not `WorkerError`) because this type derives `Eq`.
    Unavailable { code: &'static str, message: String },
}

/// The code of a launch problem with the CA copy of the provisioning.
const CA_MISSING: &str = "sandbox_network_ca_missing";
/// The code of every other launch problem with the proxy option.
const NET_UNAVAILABLE: &str = "network_unavailable";

/// Tags a launch problem with the CA copy, so that the failure rule reports it with its own
/// code on every platform. The error is built by the failure rule (the code of the CA problem
/// is built in `net_failure` only); the text of the lower error is not kept.
fn ca_problem(_error: WorkerError) -> WorkerError {
    crate::runtime::net_failure::ca_missing(crate::runtime::net_failure::Detail::Fixed(
        "the copy of the CA bundle made at setup failed its launch check",
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermitLayer {
    ConnectV4,
    ConnectV6,
    AssignV4,
    AssignV6,
    /// BLOCK, not a permit: the account may never listen (there is no other listen filter).
    ListenV4,
    ListenV6,
}

impl PermitLayer {
    /// One filter per entry; `NetworkProxyManifest::permit_filter_keys` follows this order.
    /// There is deliberately no RECV_ACCEPT permit: the replies of an outbound TCP connection
    /// belong to its ALE flow, and the proxy's accept is the host's, not the account's.
    pub const ALL: [PermitLayer; 6] = [
        Self::ConnectV4,
        Self::ConnectV6,
        Self::AssignV4,
        Self::AssignV6,
        Self::ListenV4,
        Self::ListenV6,
    ];
    fn layer(self) -> GUID {
        match self {
            Self::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Self::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Self::AssignV4 => FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
            Self::AssignV6 => FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
            Self::ListenV4 => FWPM_LAYER_ALE_AUTH_LISTEN_V4,
            Self::ListenV6 => FWPM_LAYER_ALE_AUTH_LISTEN_V6,
        }
    }
    fn v6(self) -> bool {
        matches!(self, Self::ConnectV6 | Self::AssignV6 | Self::ListenV6)
    }
    fn is_block(self) -> bool {
        matches!(self, Self::ListenV4 | Self::ListenV6)
    }
    fn is_connect(self) -> bool {
        matches!(self, Self::ConnectV4 | Self::ConnectV6)
    }
}

pub fn guid_u128(value: GUID) -> u128 {
    (u128::from(value.data1) << 96)
        | (u128::from(value.data2) << 80)
        | (u128::from(value.data3) << 64)
        | u128::from(u64::from_be_bytes(value.data4))
}

/// Display name shared by the permit filters of one account.
pub fn permit_object_name(username: &str) -> String {
    format!("werkWorker {username} network proxy permit")
}

// ------------------------------------------------------------------ plain-data model

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CondValue {
    Descriptor(Vec<u8>),
    V4(u32),
    V6([u8; 16]),
    PortRange(u16, u16),
    U8(u8),
    U16(u16),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cond {
    pub field: u128,
    pub range: bool,
    pub value: CondValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeightView {
    U8(u8),
    U64(u64),
    Other,
}

/// Everything about one filter that matters for its identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterView {
    pub key: u128,
    pub layer: u128,
    pub sublayer: u128,
    pub flags: u32,
    pub weight: WeightView,
    pub permit: bool,
    pub name: String,
    pub conditions: Vec<Cond>,
}

impl FilterView {
    fn normalized(&self) -> Vec<Cond> {
        let mut conditions = self.conditions.clone();
        conditions.sort();
        conditions
    }
}

/// The two condition descriptors of one provisioning: `deny` for the block filters (including the
/// listen blocks), `permit` for the proxy permits. Compared as exact bytes.
#[derive(Clone, Copy, Debug)]
pub struct Conditions<'a> {
    pub deny: &'a [u8],
    pub permit: &'a [u8],
}

/// The filters a provisioning with this option must contain, for one account.
pub fn expected_filters(
    manifest: &ProvisionManifest,
    proxy: &NetworkProxyManifest,
    conditions: &Conditions,
) -> Result<Vec<FilterView>> {
    proxy.ports.validate()?;
    if proxy.permit_filter_keys.len() != PermitLayer::ALL.len() {
        return Err(fail("Incomplete network permit filter receipt"));
    }
    let sublayer = guid_u128(guid(&manifest.network_sublayer_key)?);
    // Every networked provisioning below schema 10 (5-7 before LT2, 9) carries the
    // old assign-permit shape; its SD bytes are chosen per schema by the caller.
    let legacy = manifest.schema_version < ACCOUNT_ONLY_ASSIGN_SCHEMA;
    let permit_name = permit_object_name(&manifest.username);
    let block_name = network_object_name(&manifest.username);
    let mut views = Vec::new();
    for (text, layer) in proxy.permit_filter_keys.iter().zip(PermitLayer::ALL) {
        let mut conditions = vec![Cond {
            field: guid_u128(FWPM_CONDITION_ALE_USER_ID),
            range: false,
            value: CondValue::Descriptor(if layer.is_block() {
                conditions.deny.to_vec()
            } else {
                conditions.permit.to_vec()
            }),
        }];
        if layer.is_connect() || (legacy && !layer.is_block()) {
            // TCP only: no UDP or raw traffic is permitted to connect.
            conditions.push(Cond {
                field: guid_u128(FWPM_CONDITION_IP_PROTOCOL),
                range: false,
                value: CondValue::U8(6),
            });
        }
        if layer.is_connect() {
            conditions.push(Cond {
                field: guid_u128(FWPM_CONDITION_IP_REMOTE_ADDRESS),
                range: false,
                value: if layer.v6() {
                    let mut loopback = [0u8; 16];
                    loopback[15] = 1;
                    CondValue::V6(loopback)
                } else {
                    CondValue::V4(0x7F00_0001)
                },
            });
            conditions.push(Cond {
                field: guid_u128(FWPM_CONDITION_IP_REMOTE_PORT),
                range: true,
                value: CondValue::PortRange(proxy.ports.start, proxy.ports.end),
            });
        } else if legacy && !layer.is_block() {
            // Every networked schema below 10: the old assign permit (never matched, see the module
            // header); kept only so such filters can still be recognised and removed.
            conditions.push(Cond {
                field: guid_u128(FWPM_CONDITION_IP_LOCAL_PORT),
                range: false,
                value: CondValue::U16(0),
            });
        }
        let (weight, permit, name) = if layer.is_block() {
            (WeightView::U8(15), false, block_name.clone())
        } else {
            (WeightView::U64(PERMIT_WEIGHT), true, permit_name.clone())
        };
        views.push(FilterView {
            key: guid_u128(guid(text)?),
            layer: guid_u128(layer.layer()),
            sublayer,
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            weight,
            permit,
            name,
            conditions,
        });
    }
    let keys: BTreeSet<_> = views.iter().map(|v| v.key).collect();
    if keys.len() != views.len() {
        return Err(fail("Duplicate network permit filter keys"));
    }
    Ok(views)
}

/// Error code of a recorded permit filter that exists but differs from its definition.
const PERMIT_CHANGED: &str = "network_permit_changed";

/// Exact identity check, shared by launch verification and by `--deprovision` before any
/// deletion. The message names the first difference.
pub fn check_permit(actual: &FilterView, expected: &FilterView) -> Result<()> {
    let differs = |what: &str| {
        WorkerError::new(
            PERMIT_CHANGED,
            format!("Required WFP proxy permit filter changed: {what}"),
        )
    };
    if actual.key != expected.key {
        return Err(differs("key"));
    }
    if actual.layer != expected.layer {
        return Err(differs("layer"));
    }
    if actual.sublayer != expected.sublayer {
        return Err(differs("sublayer"));
    }
    if actual.flags != expected.flags {
        return Err(differs("persistence flags"));
    }
    if actual.weight != expected.weight {
        return Err(differs("weight"));
    }
    if actual.permit != expected.permit {
        return Err(differs("action"));
    }
    if actual.name != expected.name {
        return Err(differs("name"));
    }
    if actual.conditions.len() != expected.conditions.len() {
        return Err(differs("condition count"));
    }
    let (a, e) = (actual.normalized(), expected.normalized());
    for (a, e) in a.iter().zip(&e) {
        if a.field != e.field || a.range != e.range {
            return Err(differs("condition field or match type"));
        }
        match (&a.value, &e.value) {
            (CondValue::Descriptor(x), CondValue::Descriptor(y)) if x != y => {
                return Err(differs("account identity"));
            }
            (CondValue::V4(_) | CondValue::V6(_), _) if a.value != e.value => {
                return Err(differs("remote address"));
            }
            (CondValue::PortRange(..), _) if a.value != e.value => {
                return Err(differs("remote port range"));
            }
            _ if a.value != e.value => return Err(differs("condition value")),
            _ => {}
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ injectable backends

/// Access to the filter engine. `add` runs inside the caller's transaction.
pub trait FilterStore {
    fn add(&mut self, filters: &[FilterView], host_sid: &str) -> Result<()>;
    fn get(&mut self, key: u128) -> Result<Option<FilterView>>;
    fn delete(&mut self, key: u128) -> Result<bool>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExemptEntry {
    pub sid: String,
    pub attributes: u32,
}

/// The system-wide AppContainer loopback exemption list. `replace` writes the complete list
/// (the operating system API has no add/remove), so callers only ever change one SID.
pub trait LoopbackExemptions {
    fn entries(&mut self) -> Result<Vec<ExemptEntry>>;
    fn replace(&mut self, entries: &[ExemptEntry]) -> Result<()>;
}

/// Adds the permit filters. Run inside the transaction that installs the sublayer.
pub fn add_permits(
    store: &mut dyn FilterStore,
    manifest: &ProvisionManifest,
    proxy: &NetworkProxyManifest,
    conditions: &Conditions,
) -> Result<()> {
    let views = expected_filters(manifest, proxy, conditions)?;
    store.add(&views, &manifest.host_sid)
}

/// Adds only `sid`; every other entry is written back unchanged and re-read to confirm it.
/// Returns whether the list changed.
pub fn add_exemption(ex: &mut dyn LoopbackExemptions, sid: &str) -> Result<bool> {
    let before = ex.entries()?;
    if before.iter().any(|e| e.sid == sid) {
        return Ok(false);
    }
    let mut after = before.clone();
    after.push(ExemptEntry {
        sid: sid.to_owned(),
        attributes: 0,
    });
    ex.replace(&after)?;
    confirm_entries(ex, &after)?;
    Ok(true)
}

/// Removes only `sid`. Returns whether it was present.
pub fn remove_exemption(ex: &mut dyn LoopbackExemptions, sid: &str) -> Result<bool> {
    let before = ex.entries()?;
    if !before.iter().any(|e| e.sid == sid) {
        return Ok(false);
    }
    let after: Vec<_> = before.into_iter().filter(|e| e.sid != sid).collect();
    ex.replace(&after)?;
    confirm_entries(ex, &after)?;
    Ok(true)
}

fn confirm_entries(ex: &mut dyn LoopbackExemptions, expected: &[ExemptEntry]) -> Result<()> {
    let mut actual = ex.entries()?;
    let mut expected = expected.to_vec();
    actual.sort_by(|a, b| a.sid.cmp(&b.sid));
    expected.sort_by(|a, b| a.sid.cmp(&b.sid));
    if actual != expected {
        return Err(fail(
            "The loopback exemption list changed while it was being updated; nothing further was changed",
        ));
    }
    Ok(())
}

/// Launch check: every permit filter exactly as recorded, and the package exempt.
pub fn verify_policy(
    store: &mut dyn FilterStore,
    ex: &mut dyn LoopbackExemptions,
    manifest: &ProvisionManifest,
    proxy: &NetworkProxyManifest,
    conditions: &Conditions,
) -> Result<()> {
    // Every recorded key is examined: a present-but-differing filter (it stays active) must not
    // be hidden by an earlier missing one.
    let (mut changed, mut other) = (None, None);
    for expected in expected_filters(manifest, proxy, conditions)? {
        match store.get(expected.key) {
            Ok(None) => {
                other.get_or_insert_with(|| fail("Required WFP proxy permit filter is missing"));
            }
            Ok(Some(actual)) => {
                if let Err(error) = check_permit(&actual, &expected) {
                    changed.get_or_insert(error);
                }
            }
            Err(error) if error.code == PERMIT_CHANGED => {
                changed.get_or_insert(error);
            }
            Err(error) => {
                other.get_or_insert(error);
            }
        }
    }
    if let Some(error) = changed.or(other) {
        return Err(error);
    }
    if !proxy.loopback_exempt {
        return Err(fail("The provisioning records no loopback exemption"));
    }
    if !ex
        .entries()?
        .iter()
        .any(|e| e.sid == manifest.appcontainer_sid)
    {
        return Err(fail("The AppContainer loopback exemption is missing"));
    }
    Ok(())
}

/// What `--deprovision` would remove for the proxy option.
#[derive(Debug, PartialEq, Eq)]
pub struct RemovalPlan {
    pub filters: Vec<u128>,
    pub exemption_present: bool,
}

/// Verifies every present object; absent ones are skipped, any foreign one fails the plan so
/// nothing is deleted. The exemption is planned only when the recorded SID is listed.
pub fn plan_removal(
    store: &mut dyn FilterStore,
    ex: &mut dyn LoopbackExemptions,
    manifest: &ProvisionManifest,
    proxy: &NetworkProxyManifest,
    conditions: &Conditions,
) -> Result<RemovalPlan> {
    let mut filters = Vec::new();
    for expected in expected_filters(manifest, proxy, conditions)? {
        if let Some(actual) = store.get(expected.key)? {
            check_permit(&actual, &expected).map_err(|e| {
                fail(format!(
                    "A proxy permit filter is not ours ({e}); nothing removed"
                ))
            })?;
            filters.push(expected.key);
        }
    }
    let exemption_present = ex
        .entries()?
        .iter()
        .any(|e| e.sid == manifest.appcontainer_sid);
    Ok(RemovalPlan {
        filters,
        exemption_present,
    })
}

/// Deletes the planned filters (inside the caller's transaction).
pub fn remove_permits(store: &mut dyn FilterStore, plan: &RemovalPlan) -> Result<usize> {
    let mut removed = 0;
    for key in &plan.filters {
        if store.delete(*key)? {
            removed += 1;
        }
    }
    Ok(removed)
}

// ------------------------------------------------------------------ CA bundle

/// A CA bundle is a trust anchor for everything the sandbox fetches: only plain PEM
/// certificate blocks are accepted. Returns the bytes and their SHA-256.
pub fn read_ca_bundle(path: &Path) -> Result<(Vec<u8>, String)> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|e| fail(format!("Cannot read CA bundle {}: {e}", path.display())))?;
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_CA_BYTES as u64
    {
        return Err(fail("The CA bundle must be one ordinary file up to 1 MiB"));
    }
    let bytes = std::fs::read(path)?;
    validate_ca_bundle(&bytes)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    Ok((bytes, digest))
}

/// Accepts comment lines and `-----BEGIN CERTIFICATE-----` blocks of base64 that start like
/// an X.509 DER sequence; nothing else (no keys, no CRLs, no stray text).
pub fn validate_ca_bundle(bytes: &[u8]) -> Result<()> {
    use base64::Engine as _;
    let text = std::str::from_utf8(bytes).map_err(|_| fail("The CA bundle is not text"))?;
    let (mut inside, mut body, mut count) = (false, String::new(), 0usize);
    for line in text.lines() {
        let line = line.trim();
        if inside {
            if line == "-----END CERTIFICATE-----" {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(&body)
                    .map_err(|_| fail("The CA bundle holds an undecodable certificate"))?;
                if der.len() < 64 || der[0] != 0x30 {
                    return Err(fail("The CA bundle holds a malformed certificate"));
                }
                count += 1;
                inside = false;
                body.clear();
            } else if line.starts_with("-----") || line.is_empty() {
                return Err(fail("The CA bundle holds an unexpected PEM block"));
            } else {
                body.push_str(line);
            }
        } else if line == "-----BEGIN CERTIFICATE-----" {
            inside = true;
        } else if !(line.is_empty() || line.starts_with('#')) {
            // Git's bundle uses '#' comments and blank lines between blocks.
            if line.starts_with("-----") || !line.is_ascii() {
                return Err(fail("The CA bundle holds an unexpected PEM block"));
            }
        }
    }
    if inside || count == 0 {
        return Err(fail("The CA bundle holds no complete certificate"));
    }
    Ok(())
}

// ------------------------------------------------------------------ real backends

fn weight_of(view: &FilterView) -> Box<u64> {
    Box::new(match view.weight {
        WeightView::U64(value) => value,
        _ => 0,
    })
}

/// Raw filter plus the heap objects its pointers refer to. The boxes keep their addresses when
/// more elements are added, which a plain `Vec` would not.
#[allow(clippy::vec_box)]
struct Built {
    filter: FWPM_FILTER0,
    _name: Vec<u16>,
    _conditions: Vec<FWPM_FILTER_CONDITION0>,
    _blobs: Vec<Box<FWP_BYTE_BLOB>>,
    _bytes: Vec<Vec<u8>>,
    _ranges: Vec<Box<FWP_RANGE0>>,
    _arrays: Vec<Box<FWP_BYTE_ARRAY16>>,
    _weight: Box<u64>,
}

fn build(view: &FilterView) -> Result<Built> {
    let name = wide(&view.name)?;
    let mut weight = weight_of(view);
    let (mut blobs, mut bytes, mut ranges, mut arrays) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut conditions = Vec::new();
    for cond in &view.conditions {
        let mut value: FWP_CONDITION_VALUE0 = unsafe { zeroed() };
        match &cond.value {
            CondValue::Descriptor(data) => {
                let data: Vec<u8> = data.clone();
                let mut blob = Box::new(FWP_BYTE_BLOB {
                    size: data.len() as u32,
                    data: data.as_ptr().cast_mut(),
                });
                value.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                value.Anonymous.sd = &mut *blob;
                bytes.push(data);
                blobs.push(blob);
            }
            CondValue::V4(address) => {
                value.r#type = FWP_UINT32;
                value.Anonymous.uint32 = *address;
            }
            CondValue::V6(address) => {
                let mut array = Box::new(FWP_BYTE_ARRAY16 {
                    byteArray16: *address,
                });
                value.r#type = FWP_BYTE_ARRAY16_TYPE;
                value.Anonymous.byteArray16 = &mut *array;
                arrays.push(array);
            }
            CondValue::U8(value_u8) => {
                value.r#type = FWP_UINT8;
                value.Anonymous.uint8 = *value_u8;
            }
            CondValue::U16(value_u16) => {
                value.r#type = FWP_UINT16;
                value.Anonymous.uint16 = *value_u16;
            }
            CondValue::PortRange(low, high) => {
                let mut range: Box<FWP_RANGE0> = Box::new(unsafe { zeroed() });
                range.valueLow.r#type = FWP_UINT16;
                range.valueLow.Anonymous.uint16 = *low;
                range.valueHigh.r#type = FWP_UINT16;
                range.valueHigh.Anonymous.uint16 = *high;
                value.r#type = FWP_RANGE_TYPE;
                value.Anonymous.rangeValue = &mut *range;
                ranges.push(range);
            }
        }
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: GUID::from_u128(cond.field),
            matchType: if cond.range {
                FWP_MATCH_RANGE
            } else {
                FWP_MATCH_EQUAL
            },
            conditionValue: value,
        });
    }
    let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
    filter.filterKey = GUID::from_u128(view.key);
    filter.displayData.name = name.as_ptr().cast_mut();
    filter.flags = view.flags;
    filter.layerKey = GUID::from_u128(view.layer);
    filter.subLayerKey = GUID::from_u128(view.sublayer);
    match view.weight {
        WeightView::U64(_) => {
            filter.weight.r#type = FWP_UINT64;
            filter.weight.Anonymous.uint64 = &mut *weight;
        }
        WeightView::U8(value) => {
            filter.weight.r#type = FWP_UINT8;
            filter.weight.Anonymous.uint8 = value;
        }
        WeightView::Other => return Err(fail("Unsupported filter weight")),
    }
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = conditions.as_mut_ptr();
    filter.action.r#type = if view.permit {
        FWP_ACTION_PERMIT
    } else {
        FWP_ACTION_BLOCK
    };
    Ok(Built {
        filter,
        _name: name,
        _conditions: conditions,
        _blobs: blobs,
        _bytes: bytes,
        _ranges: ranges,
        _arrays: arrays,
        _weight: weight,
    })
}

fn read_wide(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut len = 0;
    while len < 4096 && unsafe { *pointer.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(pointer, len) })
}

/// Reads a filter that EXISTS at one of our recorded keys. Whatever cannot be read as one of
/// ours (changed match type, condition type, descriptor, ...) is a changed permit, not a
/// generic failure: it stays active in the system.
fn decode_present(f: &FWPM_FILTER0) -> Result<FilterView> {
    view_of(f).map_err(|e| WorkerError::new(PERMIT_CHANGED, e.message))
}

/// Reads a filter reported by the engine (or built by [`build`]) into plain data.
pub fn view_of(f: &FWPM_FILTER0) -> Result<FilterView> {
    let weight = match f.weight.r#type {
        FWP_UINT8 => WeightView::U8(unsafe { f.weight.Anonymous.uint8 }),
        FWP_UINT64 => {
            let pointer = unsafe { f.weight.Anonymous.uint64 };
            if pointer.is_null() {
                return Err(fail("Empty filter weight"));
            }
            WeightView::U64(unsafe { *pointer })
        }
        _ => WeightView::Other,
    };
    if f.numFilterConditions > 16 || (f.numFilterConditions > 0 && f.filterCondition.is_null()) {
        return Err(fail("Unexpected filter condition list"));
    }
    let mut conditions = Vec::new();
    for index in 0..f.numFilterConditions as usize {
        let c = unsafe { &*f.filterCondition.add(index) };
        let range = match c.matchType {
            FWP_MATCH_EQUAL => false,
            FWP_MATCH_RANGE => true,
            _ => return Err(fail("Unexpected filter match type")),
        };
        let v = &c.conditionValue;
        let value = match v.r#type {
            FWP_SECURITY_DESCRIPTOR_TYPE => {
                let blob = unsafe { v.Anonymous.sd };
                if blob.is_null()
                    || unsafe { (*blob).data }.is_null()
                    || unsafe { (*blob).size } > 4096
                {
                    return Err(fail("Network account descriptor changed"));
                }
                CondValue::Descriptor(
                    unsafe { std::slice::from_raw_parts((*blob).data, (*blob).size as usize) }
                        .to_vec(),
                )
            }
            FWP_UINT32 => CondValue::V4(unsafe { v.Anonymous.uint32 }),
            FWP_UINT8 => CondValue::U8(unsafe { v.Anonymous.uint8 }),
            FWP_UINT16 => CondValue::U16(unsafe { v.Anonymous.uint16 }),
            FWP_BYTE_ARRAY16_TYPE => {
                let pointer = unsafe { v.Anonymous.byteArray16 };
                if pointer.is_null() {
                    return Err(fail("Empty remote address"));
                }
                CondValue::V6(unsafe { (*pointer).byteArray16 })
            }
            FWP_RANGE_TYPE => {
                let pointer = unsafe { v.Anonymous.rangeValue };
                if pointer.is_null() {
                    return Err(fail("Empty remote port range"));
                }
                let r = unsafe { &*pointer };
                if r.valueLow.r#type != FWP_UINT16 || r.valueHigh.r#type != FWP_UINT16 {
                    return Err(fail("Unexpected remote port range type"));
                }
                CondValue::PortRange(unsafe { r.valueLow.Anonymous.uint16 }, unsafe {
                    r.valueHigh.Anonymous.uint16
                })
            }
            _ => return Err(fail("Unexpected filter condition type")),
        };
        conditions.push(Cond {
            field: guid_u128(c.fieldKey),
            range,
            value,
        });
    }
    Ok(FilterView {
        key: guid_u128(f.filterKey),
        layer: guid_u128(f.layerKey),
        sublayer: guid_u128(f.subLayerKey),
        flags: f.flags,
        weight,
        permit: f.action.r#type == FWP_ACTION_PERMIT,
        name: read_wide(f.displayData.name),
        conditions,
    })
}

/// The real filter engine. Callers own the transaction.
pub struct WfpStore<'a>(pub(super) &'a Engine);

impl FilterStore for WfpStore<'_> {
    fn add(&mut self, filters: &[FilterView], host_sid: &str) -> Result<()> {
        let sd = descriptor(&format!(
            "O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;{host_sid})"
        ))?;
        for view in filters {
            let built = build(view)?;
            status("Install persistent proxy permit filter", unsafe {
                FwpmFilterAdd0(self.0.0, &built.filter, sd.0, null_mut())
            })?;
        }
        Ok(())
    }
    fn get(&mut self, key: u128) -> Result<Option<FilterView>> {
        let key = GUID::from_u128(key);
        let mut filter = null_mut();
        match unsafe { FwpmFilterGetByKey0(self.0.0, &key, &mut filter) } {
            0 => {}
            code if code == FWP_E_FILTER_NOT_FOUND as u32 => return Ok(None),
            code => status("Read proxy permit filter", code)?,
        }
        let result = match unsafe { filter.as_ref() } {
            None => Err(WorkerError::new(PERMIT_CHANGED, "Empty WFP filter")),
            Some(f) => decode_present(f).map(Some),
        };
        unsafe {
            FwpmFreeMemory0((&mut filter as *mut *mut FWPM_FILTER0).cast());
        }
        result
    }
    fn delete(&mut self, key: u128) -> Result<bool> {
        let key = GUID::from_u128(key);
        match unsafe { FwpmFilterDeleteByKey0(self.0.0, &key) } {
            0 => Ok(true),
            code if code == FWP_E_FILTER_NOT_FOUND as u32 => Ok(false),
            code => status("Remove proxy permit filter", code).map(|_| false),
        }
    }
}

/// The system loopback exemption list (`NetworkIsolation*AppContainerConfig`).
pub struct SystemExemptions;

impl LoopbackExemptions for SystemExemptions {
    fn entries(&mut self) -> Result<Vec<ExemptEntry>> {
        use windows_sys::Win32::NetworkManagement::WindowsFirewall::NetworkIsolationGetAppContainerConfig;
        let mut count = 0u32;
        let mut list: *mut SID_AND_ATTRIBUTES = null_mut();
        status("Read the loopback exemption list", unsafe {
            NetworkIsolationGetAppContainerConfig(&mut count, &mut list)
        })?;
        if count > 4096 || (count > 0 && list.is_null()) {
            return Err(fail("Implausible loopback exemption list"));
        }
        // The returned block is deliberately not freed: its allocator is not documented
        // precisely and the list is small and read a handful of times per process.
        (0..count as usize)
            .map(|index| {
                let entry = unsafe { &*list.add(index) };
                Ok(ExemptEntry {
                    sid: sid_text(entry.Sid)?,
                    attributes: entry.Attributes,
                })
            })
            .collect()
    }
    fn replace(&mut self, entries: &[ExemptEntry]) -> Result<()> {
        use windows_sys::Win32::NetworkManagement::WindowsFirewall::NetworkIsolationSetAppContainerConfig;
        let mut owned = Vec::new();
        let mut list = Vec::new();
        for entry in entries {
            let sid = parse_sid(&entry.sid)?;
            let length = unsafe { GetLengthSid(sid.0) } as usize;
            let copy = unsafe { std::slice::from_raw_parts(sid.0.cast::<u8>(), length) }.to_vec();
            owned.push(copy);
            list.push(SID_AND_ATTRIBUTES {
                Sid: owned.last().unwrap().as_ptr().cast_mut().cast(),
                Attributes: entry.attributes,
            });
        }
        status("Write the loopback exemption list", unsafe {
            NetworkIsolationSetAppContainerConfig(
                list.len() as u32,
                if list.is_empty() {
                    null()
                } else {
                    list.as_ptr()
                },
            )
        })
    }
}

// ------------------------------------------------------------------ launch verification

fn open_pinned(path: &Path, guards: &mut Vec<File>) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .access_mode(GENERIC_READ | READ_CONTROL)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() > 256 * 1024 * 1024
    {
        return Err(fail("Network tree file is not an ordinary file"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    guards.push(file);
    Ok(bytes)
}

/// Independent launch check of the proxy option. A problem with the option downgrades to
/// [`NetworkAccess::Unavailable`] (a code and a plain message: a run with approved hosts fails
/// with them before the payload, a run without hosts is unaffected); a permit filter that was
/// changed since setup refuses the launch (`network_permit_changed`).
pub fn verify_launch(
    manifest: &ProvisionManifest,
    guards: &mut Vec<File>,
) -> Result<NetworkAccess> {
    let Some(proxy) = &manifest.network_proxy else {
        return Ok(NetworkAccess::Off);
    };
    launch_outcome(verify_launch_inner(manifest, proxy, guards))
}

/// A problem with the proxy option becomes `Unavailable` (with its code), except a recorded
/// permit filter that exists but differs from its definition: that filter stays active in the
/// system and cannot be trusted, so the launch is refused.
fn launch_outcome(checked: Result<NetworkAccess>) -> Result<NetworkAccess> {
    match checked {
        Ok(access) => Ok(access),
        Err(error) if error.code == PERMIT_CHANGED => Err(error),
        Err(error) => Ok(NetworkAccess::Unavailable {
            code: if error.code == CA_MISSING {
                CA_MISSING
            } else {
                NET_UNAVAILABLE
            },
            message: error.message,
        }),
    }
}

fn verify_launch_inner(
    manifest: &ProvisionManifest,
    proxy: &NetworkProxyManifest,
    guards: &mut Vec<File>,
) -> Result<NetworkAccess> {
    if manifest.schema_version < NETWORK_SCHEMA {
        return Err(fail("The proxy option needs manifest schema 18"));
    }
    // The permit filters come first and win over every other finding: a changed filter stays
    // active in the system, whatever else is wrong.
    let policy = verify_permits(manifest, proxy);
    let access = if matches!(&policy, Err(e) if e.code == PERMIT_CHANGED) {
        Err(fail("skipped"))
    } else {
        verify_launch_files(manifest, proxy, guards)
    };
    prefer_changed(policy, access)
}

/// A changed permit refuses the launch whatever else failed; otherwise the first problem of
/// `rest`, then of `policy`, downgrades.
fn prefer_changed<T>(policy: Result<()>, rest: Result<T>) -> Result<T> {
    if let Err(error) = &policy
        && error.code == PERMIT_CHANGED
    {
        return Err(error.clone());
    }
    let value = rest?;
    policy?;
    Ok(value)
}

fn verify_permits(manifest: &ProvisionManifest, proxy: &NetworkProxyManifest) -> Result<()> {
    let engine = Engine::open()?;
    let deny = expected_condition_bytes(manifest, ConditionKind::Deny)?;
    let permit = expected_condition_bytes(manifest, ConditionKind::Permit)?;
    verify_policy(
        &mut WfpStore(&engine),
        &mut SystemExemptions,
        manifest,
        proxy,
        &Conditions {
            deny: &deny,
            permit: &permit,
        },
    )
}

fn verify_launch_files(
    manifest: &ProvisionManifest,
    proxy: &NetworkProxyManifest,
    guards: &mut Vec<File>,
) -> Result<NetworkAccess> {
    if !manifest.toolchain_roots.contains(&proxy.tree)
        || proxy.tree.file_name().is_none_or(|n| n != NET_TREE)
    {
        return Err(fail("The network tree is not one of the provisioned roots"));
    }
    let ca = proxy.tree.join(CA_BUNDLE_FILE);
    let probe = proxy.tree.join(PROBE_FILE);
    let ca_bytes = open_pinned(&ca, guards).map_err(ca_problem)?;
    if format!("{:x}", Sha256::digest(&ca_bytes)) != proxy.ca_bundle_sha256 {
        return Err(ca_problem(fail("The provisioned CA bundle changed")));
    }
    validate_ca_bundle(&ca_bytes).map_err(ca_problem)?;
    if format!("{:x}", Sha256::digest(open_pinned(&probe, guards)?)) != manifest.runner_sha256 {
        return Err(fail("The provisioned network probe changed"));
    }
    Ok(NetworkAccess::Proxy {
        ports: proxy.ports,
        ca_bundle: ca,
        probe_exe: probe,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const PACKAGE: &str = "S-1-15-2-1-2-3-4-5-6-7";
    const OTHER_PACKAGE: &str = "S-1-15-2-9-9-9-9-9-9-9";

    fn manifest() -> ProvisionManifest {
        ProvisionManifest {
            schema_version: NETWORK_SCHEMA,
            host_sid: "S-1-5-21-1-2-3-1000".into(),
            username: "wwbox_0123456789ab".into(),
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            appcontainer_sid: PACKAGE.into(),
            writer_sid: "S-1-5-21-1-2-3-1002".into(),
            workspace: PathBuf::new(),
            private_temp: PathBuf::new(),
            runner: PathBuf::new(),
            runner_sha256: String::new(),
            toolchain_roots: Vec::new(),
            installed_toolchain_hashes: BTreeMap::new(),
            toolchain_environment: BTreeMap::new(),
            network_sublayer_key: uuid::Uuid::new_v4().to_string(),
            network_sublayer_weight: u16::MAX,
            network_filter_keys: Vec::new(),
            session_id: 1,
            credential_file: SECRET_FILE.into(),
            attachments: Vec::new(),
            network_proxy: None,
        }
    }

    fn proxy() -> NetworkProxyManifest {
        NetworkProxyManifest {
            ports: ProxyPorts {
                start: 60080,
                end: 60089,
            },
            permit_filter_keys: PermitLayer::ALL
                .iter()
                .map(|_| uuid::Uuid::new_v4().to_string())
                .collect(),
            loopback_exempt: true,
            tree: PathBuf::from(r"C:\root\toolchains\net"),
            ca_bundle_sha256: "00".into(),
        }
    }

    // Weight is above the whole weight range 15 the block filters use.
    const _: () = assert!(PERMIT_WEIGHT > (15u64 << 60));

    type Mutation = Box<dyn Fn(&mut FilterView)>;

    const SD: &Conditions = &Conditions {
        deny: b"synthetic deny descriptor",
        permit: b"synthetic permit descriptor",
    };

    #[derive(Default)]
    struct FakeStore {
        filters: BTreeMap<u128, FilterView>,
        adds: usize,
        deletes: Vec<u128>,
        fail_add: bool,
    }
    impl FilterStore for FakeStore {
        fn add(&mut self, filters: &[FilterView], _host: &str) -> Result<()> {
            if self.fail_add {
                return Err(fail("add refused"));
            }
            self.adds += 1;
            for f in filters {
                self.filters.insert(f.key, f.clone());
            }
            Ok(())
        }
        fn get(&mut self, key: u128) -> Result<Option<FilterView>> {
            Ok(self.filters.get(&key).cloned())
        }
        fn delete(&mut self, key: u128) -> Result<bool> {
            self.deletes.push(key);
            Ok(self.filters.remove(&key).is_some())
        }
    }

    struct FakeExemptions {
        list: Vec<ExemptEntry>,
        writes: usize,
        /// Drops the written list, as a concurrent writer would.
        lose_writes: bool,
    }
    impl FakeExemptions {
        fn with(sids: &[&str]) -> Self {
            Self {
                list: sids
                    .iter()
                    .map(|s| ExemptEntry {
                        sid: (*s).into(),
                        attributes: 7,
                    })
                    .collect(),
                writes: 0,
                lose_writes: false,
            }
        }
    }
    impl LoopbackExemptions for FakeExemptions {
        fn entries(&mut self) -> Result<Vec<ExemptEntry>> {
            Ok(self.list.clone())
        }
        fn replace(&mut self, entries: &[ExemptEntry]) -> Result<()> {
            self.writes += 1;
            if !self.lose_writes {
                self.list = entries.to_vec();
            }
            Ok(())
        }
    }

    fn installed() -> (FakeStore, ProvisionManifest, NetworkProxyManifest) {
        let (m, p) = (manifest(), proxy());
        let mut store = FakeStore::default();
        add_permits(&mut store, &m, &p, SD).unwrap();
        (store, m, p)
    }

    #[test]
    fn port_range_is_small_and_unprivileged() {
        let ok = |start, end| ProxyPorts { start, end }.validate().is_ok();
        assert!(ok(60080, 60089));
        assert!(ok(1024, 1024));
        assert!(ok(60000, 60015));
        assert!(!ok(60000, 60016)); // 17 ports
        assert!(!ok(1023, 1030));
        assert!(!ok(80, 80));
        assert!(!ok(60089, 60080));
        assert!(ok(65520, 65535));
        assert!(
            ProxyPorts {
                start: 5000,
                end: 5001
            }
            .contains(5001)
        );
        assert!(
            !ProxyPorts {
                start: 5000,
                end: 5001
            }
            .contains(5002)
        );
    }

    #[test]
    fn installs_four_tcp_permits_and_two_listen_blocks() {
        let (store, _, p) = installed();
        assert_eq!(store.adds, 1);
        assert_eq!(store.filters.len(), 6);
        let remote = guid_u128(FWPM_CONDITION_IP_REMOTE_ADDRESS);
        let port = guid_u128(FWPM_CONDITION_IP_REMOTE_PORT);
        let protocol = guid_u128(FWPM_CONDITION_IP_PROTOCOL);
        let local = guid_u128(FWPM_CONDITION_IP_LOCAL_PORT);
        let user = guid_u128(FWPM_CONDITION_ALE_USER_ID);
        let layers: Vec<_> = PermitLayer::ALL.iter().map(|l| l.layer()).collect();
        // No receive/accept permit exists anywhere.
        assert!(!layers.iter().any(|l| guid_u128(*l)
            == guid_u128(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
            || guid_u128(*l) == guid_u128(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)));
        for (key, layer) in p.permit_filter_keys.iter().zip(PermitLayer::ALL) {
            let f = &store.filters[&guid_u128(guid(key).unwrap())];
            assert_eq!(f.flags, FWPM_FILTER_FLAG_PERSISTENT);
            assert_eq!(f.layer, guid_u128(layer.layer()));
            let has = |field| f.conditions.iter().find(|c| c.field == field);
            assert!(has(user).is_some(), "every filter is account scoped");
            if layer.is_block() {
                // Listening is blocked outright, with the weight and name of the other blocks.
                assert!(!f.permit);
                assert_eq!(f.weight, WeightView::U8(15));
                assert_eq!(f.conditions.len(), 1);
                assert_eq!(f.name, "werkWorker wwbox_0123456789ab network deny");
                continue;
            }
            assert!(f.permit);
            assert_eq!(f.weight, WeightView::U64(PERMIT_WEIGHT));
            assert_eq!(f.name, "werkWorker wwbox_0123456789ab network proxy permit");
            if layer.is_connect() {
                // The connect permits are TCP only.
                assert_eq!(has(protocol).unwrap().value, CondValue::U8(6));
                assert_eq!(f.conditions.len(), 4);
                assert_eq!(has(port).unwrap().value, CondValue::PortRange(60080, 60089));
                assert!(has(port).unwrap().range);
                match (&has(remote).unwrap().value, layer.v6()) {
                    (CondValue::V4(0x7F00_0001), false) => {}
                    (CondValue::V6(a), true) => assert_eq!(a[15], 1),
                    other => panic!("{other:?}"),
                }
            } else {
                // Resource assignment matches the account alone: the bind is classified with the
                // already chosen local port, so no protocol or port condition can be added.
                assert_eq!(f.conditions.len(), 1, "{layer:?}");
                assert!(has(protocol).is_none() && has(local).is_none());
            }
        }
    }

    #[test]
    fn schema_10_assign_permits_are_account_only_and_schema_9_keeps_its_old_definition() {
        let (mut m, p) = (manifest(), proxy());
        m.network_proxy = Some(p.clone());
        let mut assign = |schema: u32| {
            m.schema_version = schema;
            expected_filters(&m, &p, SD)
                .unwrap()
                .into_iter()
                .zip(PermitLayer::ALL)
                .filter(|(_, l)| matches!(l, PermitLayer::AssignV4 | PermitLayer::AssignV6))
                .map(|(v, _)| v)
                .collect::<Vec<_>>()
        };
        let (new, old) = (assign(10), assign(LEGACY_NETWORK_SCHEMA));
        // Schemas 11 and 13 have the very same filter definitions as schema 10.
        assert_eq!(assign(NETWORK_SCHEMA), new);
        assert_eq!(assign(GIT_OLD_NETWORK_SCHEMA), new);
        assert_eq!(assign(CRASH_OLD_NETWORK_SCHEMA), new);
        assert_eq!(assign(PROXY_AUTH_OLD_NETWORK_SCHEMA), new);
        assert_eq!(assign(CONSOLE_POLICY_OLD_NETWORK_SCHEMA), new);
        assert_eq!((new.len(), old.len()), (2, 2));
        let user = Cond {
            field: guid_u128(FWPM_CONDITION_ALE_USER_ID),
            range: false,
            value: CondValue::Descriptor(SD.permit.to_vec()),
        };
        let protocol = Cond {
            field: guid_u128(FWPM_CONDITION_IP_PROTOCOL),
            range: false,
            value: CondValue::U8(6),
        };
        let local_port = Cond {
            field: guid_u128(FWPM_CONDITION_IP_LOCAL_PORT),
            range: false,
            value: CondValue::U16(0),
        };
        for v in &new {
            assert_eq!(v.conditions, vec![user.clone()]);
        }
        let mut legacy_shape = vec![user, protocol, local_port];
        legacy_shape.sort();
        for v in &old {
            assert_eq!(v.normalized(), legacy_shape);
        }
        // Connect permits and listen blocks are identical in both schemas.
        m.schema_version = NETWORK_SCHEMA;
        let a = expected_filters(&m, &p, SD).unwrap();
        m.schema_version = 10;
        assert_eq!(expected_filters(&m, &p, SD).unwrap(), a);
        let a = expected_filters(&m, &p, SD).unwrap();
        m.schema_version = LEGACY_NETWORK_SCHEMA;
        let b = expected_filters(&m, &p, SD).unwrap();
        for (i, layer) in PermitLayer::ALL.iter().enumerate() {
            if !matches!(layer, PermitLayer::AssignV4 | PermitLayer::AssignV6) {
                assert_eq!(a[i], b[i], "{layer:?}");
            }
        }
    }

    #[test]
    fn removal_accepts_the_assign_permit_of_its_own_schema_only() {
        let (mut m, p) = (manifest(), proxy());
        m.network_proxy = Some(p.clone());
        // Old shape (protocol + local port) for every networked schema below 10 (7 is the
        // pre-LT2 network schema, 9 the one of the first LT2 build); account-only for 10.
        let pairs = [
            (5, 10),
            (6, 10),
            (7, 10),
            (LEGACY_NETWORK_SCHEMA, 10),
            (LEGACY_NETWORK_SCHEMA, NETWORK_SCHEMA),
            (LEGACY_NETWORK_SCHEMA, CRASH_OLD_NETWORK_SCHEMA),
            (CRASH_OLD_NETWORK_SCHEMA, LEGACY_NETWORK_SCHEMA),
            (CRASH_OLD_NETWORK_SCHEMA, 7),
            (10, 7),
            (10, LEGACY_NETWORK_SCHEMA),
            (NETWORK_SCHEMA, 7),
            (NETWORK_SCHEMA, LEGACY_NETWORK_SCHEMA),
        ];
        // Schemas 10, 11, 13, 15 and 16 share the account-only definition: each removes the others'.
        for (installed, other) in [
            (10, NETWORK_SCHEMA),
            (NETWORK_SCHEMA, 10),
            (GIT_OLD_NETWORK_SCHEMA, NETWORK_SCHEMA),
            (NETWORK_SCHEMA, GIT_OLD_NETWORK_SCHEMA),
            (10, GIT_OLD_NETWORK_SCHEMA),
            (CRASH_OLD_NETWORK_SCHEMA, NETWORK_SCHEMA),
            (NETWORK_SCHEMA, CRASH_OLD_NETWORK_SCHEMA),
            (CRASH_OLD_NETWORK_SCHEMA, GIT_OLD_NETWORK_SCHEMA),
            (PROXY_AUTH_OLD_NETWORK_SCHEMA, NETWORK_SCHEMA),
            (NETWORK_SCHEMA, PROXY_AUTH_OLD_NETWORK_SCHEMA),
            (CONSOLE_POLICY_OLD_NETWORK_SCHEMA, NETWORK_SCHEMA),
            (NETWORK_SCHEMA, CONSOLE_POLICY_OLD_NETWORK_SCHEMA),
            (
                CONSOLE_POLICY_OLD_NETWORK_SCHEMA,
                PROXY_AUTH_OLD_NETWORK_SCHEMA,
            ),
        ] {
            m.schema_version = installed;
            let mut store = FakeStore::default();
            add_permits(&mut store, &m, &p, SD).unwrap();
            let mut ex = FakeExemptions::with(&[PACKAGE]);
            m.schema_version = other;
            let plan = plan_removal(&mut store, &mut ex, &m, &p, SD).unwrap();
            assert_eq!(plan.filters.len(), 6, "{installed} as {other}");
        }
        for (installed, other) in pairs {
            m.schema_version = installed;
            let mut store = FakeStore::default();
            add_permits(&mut store, &m, &p, SD).unwrap();
            let mut ex = FakeExemptions::with(&[PACKAGE]);
            let plan = plan_removal(&mut store, &mut ex, &m, &p, SD).unwrap();
            assert_eq!(plan.filters.len(), 6, "schema {installed}");
            let before = store.filters.clone();
            m.schema_version = other;
            let error = plan_removal(&mut store, &mut ex, &m, &p, SD).unwrap_err();
            assert!(
                error.message.contains("nothing removed"),
                "{installed} under {other}: {}",
                error.message
            );
            assert_eq!(store.filters, before);
            assert!(store.deletes.is_empty());
        }
    }

    #[test]
    fn launch_verification_accepts_the_exact_policy_and_exemption() {
        let (mut store, m, p) = installed();
        let mut ex = FakeExemptions::with(&[PACKAGE, OTHER_PACKAGE]);
        verify_policy(&mut store, &mut ex, &m, &p, SD).unwrap();
    }

    #[test]
    fn launch_verification_rejects_every_kind_of_drift() {
        let (store, m, p) = installed();
        let first = guid_u128(guid(&p.permit_filter_keys[0]).unwrap());
        let assign = guid_u128(guid(&p.permit_filter_keys[2]).unwrap());
        let mutate = |key: u128, change: &dyn Fn(&mut FilterView)| {
            let mut s = FakeStore {
                filters: store.filters.clone(),
                ..Default::default()
            };
            change(s.filters.get_mut(&key).unwrap());
            let mut ex = FakeExemptions::with(&[PACKAGE]);
            verify_policy(&mut s, &mut ex, &m, &p, SD)
                .err()
                .map(|e| e.message)
        };
        let cases: Vec<(&str, Mutation)> = vec![
            ("action", Box::new(|f| f.permit = false)),
            ("weight", Box::new(|f| f.weight = WeightView::U8(15))),
            ("weight", Box::new(|f| f.weight = WeightView::U64(1))),
            ("persistence", Box::new(|f| f.flags = 0)),
            ("layer", Box::new(|f| f.layer ^= 1)),
            ("sublayer", Box::new(|f| f.sublayer ^= 1)),
            ("name", Box::new(|f| f.name.push('x'))),
            ("condition count", Box::new(|f| drop(f.conditions.pop()))),
            (
                "remote port range",
                Box::new(|f| {
                    for c in &mut f.conditions {
                        if let CondValue::PortRange(_, high) = &mut c.value {
                            *high = 65535; // widened range
                        }
                    }
                }),
            ),
            (
                "remote address",
                Box::new(|f| {
                    for c in &mut f.conditions {
                        if let CondValue::V4(a) = &mut c.value {
                            *a = 0; // any address
                        }
                    }
                }),
            ),
            (
                "account identity",
                Box::new(|f| {
                    for c in &mut f.conditions {
                        if let CondValue::Descriptor(d) = &mut c.value {
                            d[0] ^= 1;
                        }
                    }
                }),
            ),
        ];
        for (what, change) in &cases {
            let error = mutate(first, change.as_ref()).unwrap_or_else(|| panic!("{what} accepted"));
            assert!(error.contains(what), "{what}: {error}");
        }
        // Resource assignment matches the account alone: adding the old TCP or local-port
        // narrowing back, or dropping the account condition, is drift (and the permit would
        // never match again).
        for change in [
            (&|f: &mut FilterView| {
                f.conditions.push(Cond {
                    field: guid_u128(FWPM_CONDITION_IP_PROTOCOL),
                    range: false,
                    value: CondValue::U8(6),
                })
            }) as &dyn Fn(&mut FilterView),
            &|f: &mut FilterView| {
                f.conditions.push(Cond {
                    field: guid_u128(FWPM_CONDITION_IP_LOCAL_PORT),
                    range: false,
                    value: CondValue::U16(0),
                })
            },
            &|f: &mut FilterView| f.conditions.clear(),
        ] {
            assert!(mutate(assign, change).is_some());
        }
        let listen = guid_u128(guid(&p.permit_filter_keys[4]).unwrap());
        assert!(mutate(listen, &|f| f.permit = true).is_some());
        assert!(mutate(listen, &|f| f.weight = WeightView::U8(14)).is_some());
        let listen6 = guid_u128(guid(&p.permit_filter_keys[5]).unwrap());
        assert!(mutate(listen6, &|f| f.layer ^= 1).is_some());
        // Missing filter, missing exemption, exemption not recorded.
        let mut s = FakeStore {
            filters: store.filters.clone(),
            ..Default::default()
        };
        s.filters.remove(&first);
        let mut ex = FakeExemptions::with(&[PACKAGE]);
        assert!(
            verify_policy(&mut s, &mut ex, &m, &p, SD)
                .unwrap_err()
                .message
                .contains("missing")
        );
        let mut s = FakeStore {
            filters: store.filters.clone(),
            ..Default::default()
        };
        let mut empty = FakeExemptions::with(&[OTHER_PACKAGE]);
        assert!(
            verify_policy(&mut s, &mut empty, &m, &p, SD)
                .unwrap_err()
                .message
                .contains("exemption is missing")
        );
        let mut unrecorded = p.clone();
        unrecorded.loopback_exempt = false;
        let mut ex = FakeExemptions::with(&[PACKAGE]);
        assert!(verify_policy(&mut s, &mut ex, &m, &unrecorded, SD).is_err());
        // Wrong account descriptor expectation.
        let mut ex = FakeExemptions::with(&[PACKAGE]);
        assert!(
            verify_policy(
                &mut s,
                &mut ex,
                &m,
                &p,
                &Conditions {
                    deny: b"another account",
                    permit: b"another account"
                }
            )
            .is_err()
        );
    }

    #[test]
    fn a_changed_permit_refuses_the_launch_but_an_absent_one_only_downgrades() {
        let (store, m, p) = installed();
        let first = guid_u128(guid(&p.permit_filter_keys[0]).unwrap());
        let check = |mut s: FakeStore| {
            let mut ex = FakeExemptions::with(&[PACKAGE]);
            launch_outcome(verify_policy(&mut s, &mut ex, &m, &p, SD).map(|_| NetworkAccess::Off))
        };
        let copy = || FakeStore {
            filters: store.filters.clone(),
            ..Default::default()
        };
        // Exists but differs (action, weight, ...): refused, next step named by the guide entry.
        for change in [
            Box::new(|f: &mut FilterView| f.permit = false) as Box<dyn Fn(&mut FilterView)>,
            Box::new(|f| f.weight = WeightView::U64(1)),
            Box::new(|f| f.flags = 0),
        ] {
            let mut s = copy();
            change(s.filters.get_mut(&first).unwrap());
            let refused = check(s).expect_err("a differing permit must refuse the launch");
            assert_eq!(refused.code, "network_permit_changed");
        }
        // Simply absent: `Unavailable`, so a run with hosts fails (the caller holds the range).
        let mut s = copy();
        s.filters.remove(&first);
        match check(s).unwrap() {
            NetworkAccess::Unavailable { code, message } => {
                assert_eq!(code, "network_unavailable");
                assert!(message.contains("missing"));
            }
            other => panic!("{other:?}"),
        }
        // The loopback exemption missing is not a differing permit either.
        let mut empty = FakeExemptions::with(&[OTHER_PACKAGE]);
        let mut s = copy();
        let outcome = verify_policy(&mut s, &mut empty, &m, &p, SD);
        assert!(matches!(
            launch_outcome(outcome.map(|_| NetworkAccess::Off)),
            Ok(NetworkAccess::Unavailable {
                code: "network_unavailable",
                ..
            })
        ));
    }

    #[test]
    fn a_changed_permit_is_found_behind_a_missing_one_and_behind_other_findings() {
        let (store, m, p) = installed();
        let key = |i: usize| guid_u128(guid(&p.permit_filter_keys[i]).unwrap());
        let mut s = FakeStore {
            filters: store.filters.clone(),
            ..Default::default()
        };
        s.filters.remove(&key(0)); // missing first ...
        s.filters.get_mut(&key(1)).unwrap().permit = false; // ... changed later
        let mut ex = FakeExemptions::with(&[PACKAGE]);
        let error = verify_policy(&mut s, &mut ex, &m, &p, SD).unwrap_err();
        assert_eq!(error.code, PERMIT_CHANGED);
        // The same with the exemption also gone.
        let mut none = FakeExemptions::with(&[OTHER_PACKAGE]);
        let error = verify_policy(&mut s, &mut none, &m, &p, SD).unwrap_err();
        assert_eq!(error.code, PERMIT_CHANGED);

        // A changed CA bundle or probe (other finding) never hides a changed permit.
        let changed = Err(WorkerError::new(PERMIT_CHANGED, "permit differs"));
        let ca: Result<NetworkAccess> = Err(fail("The provisioned CA bundle changed"));
        assert_eq!(
            prefer_changed(changed, ca).unwrap_err().code,
            PERMIT_CHANGED
        );
        let missing = Err(fail("Required WFP proxy permit filter is missing"));
        let ok: Result<NetworkAccess> = Ok(NetworkAccess::Off);
        let error = prefer_changed(missing, ok).unwrap_err();
        assert_ne!(error.code, PERMIT_CHANGED);
        let ca: Result<NetworkAccess> = Err(fail("The provisioned CA bundle changed"));
        assert!(
            prefer_changed(Ok(()), ca)
                .unwrap_err()
                .message
                .contains("CA bundle")
        );
        assert!(prefer_changed(Ok(()), Ok(1)).is_ok());
    }

    #[test]
    fn an_unreadable_present_filter_is_a_changed_permit() {
        let (store, _, p) = installed();
        let first = guid_u128(guid(&p.permit_filter_keys[0]).unwrap());
        let view = store.filters.get(&first).unwrap().clone();
        // Unexpected match type.
        let mut built = build(&view).unwrap();
        built._conditions[0].matchType = FWP_MATCH_GREATER;
        built.filter.filterCondition = built._conditions.as_mut_ptr();
        let error = decode_present(&built.filter).unwrap_err();
        assert_eq!(error.code, PERMIT_CHANGED, "{}", error.message);
        // Unexpected condition value type.
        let mut built = build(&view).unwrap();
        built._conditions[0].conditionValue.r#type = FWP_UINT64;
        built.filter.filterCondition = built._conditions.as_mut_ptr();
        assert_eq!(
            decode_present(&built.filter).unwrap_err().code,
            PERMIT_CHANGED
        );
        // Too many conditions.
        let mut built = build(&view).unwrap();
        built.filter.numFilterConditions = 17;
        assert_eq!(
            decode_present(&built.filter).unwrap_err().code,
            PERMIT_CHANGED
        );
        // An untouched one still decodes.
        let built = build(&view).unwrap();
        assert_eq!(decode_present(&built.filter).unwrap(), view);
    }

    #[test]
    fn exemption_changes_only_its_own_sid_and_is_idempotent() {
        let mut ex = FakeExemptions::with(&[OTHER_PACKAGE]);
        assert!(add_exemption(&mut ex, PACKAGE).unwrap());
        assert_eq!(ex.list.len(), 2);
        // Existing entries keep their attributes untouched.
        assert_eq!(ex.list[0].attributes, 7);
        assert!(!add_exemption(&mut ex, PACKAGE).unwrap());
        assert_eq!(ex.writes, 1);
        assert!(remove_exemption(&mut ex, PACKAGE).unwrap());
        assert_eq!(
            ex.list,
            vec![ExemptEntry {
                sid: OTHER_PACKAGE.into(),
                attributes: 7
            }]
        );
        assert!(!remove_exemption(&mut ex, PACKAGE).unwrap());
        assert_eq!(ex.writes, 2); // a missing SID writes nothing
        // A write that does not stick is reported, not assumed.
        let mut lossy = FakeExemptions::with(&[]);
        lossy.lose_writes = true;
        assert!(add_exemption(&mut lossy, PACKAGE).is_err());
    }

    #[test]
    fn removal_plan_verifies_first_and_tolerates_absent_objects() {
        let (mut store, m, p) = installed();
        let mut ex = FakeExemptions::with(&[PACKAGE, OTHER_PACKAGE]);
        let plan = plan_removal(&mut store, &mut ex, &m, &p, SD).unwrap();
        assert_eq!(plan.filters.len(), 6);
        assert!(plan.exemption_present);
        // Dry-run semantics: planning deletes nothing.
        assert!(store.deletes.is_empty() && store.filters.len() == 6);
        assert_eq!(remove_permits(&mut store, &plan).unwrap(), 6);
        assert!(store.filters.is_empty());
        assert!(remove_exemption(&mut ex, PACKAGE).unwrap());
        assert_eq!(ex.list.len(), 1);
        // Repeating finds nothing left and still succeeds.
        let again = plan_removal(&mut store, &mut ex, &m, &p, SD).unwrap();
        assert_eq!(
            again,
            RemovalPlan {
                filters: vec![],
                exemption_present: false
            }
        );
        assert_eq!(remove_permits(&mut store, &again).unwrap(), 0);
    }

    #[test]
    fn removal_refuses_a_filter_that_is_not_ours() {
        let (mut store, m, p) = installed();
        let key = guid_u128(guid(&p.permit_filter_keys[3]).unwrap());
        store.filters.get_mut(&key).unwrap().name = "somebody else's filter".into();
        let mut ex = FakeExemptions::with(&[PACKAGE]);
        let error = plan_removal(&mut store, &mut ex, &m, &p, SD).unwrap_err();
        assert!(
            error.message.contains("nothing removed"),
            "{}",
            error.message
        );
        assert!(store.deletes.is_empty());
    }

    #[test]
    fn listen_blocks_carry_the_deny_descriptor_and_permits_the_permit_descriptor() {
        let (mut m, p) = (manifest(), proxy());
        m.network_proxy = Some(p.clone());
        let views = expected_filters(&m, &p, SD).unwrap();
        assert_eq!(views.len(), PermitLayer::ALL.len());
        for (view, layer) in views.iter().zip(PermitLayer::ALL) {
            let descriptor = view
                .conditions
                .iter()
                .find_map(|c| match &c.value {
                    CondValue::Descriptor(bytes) => Some(bytes.as_slice()),
                    _ => None,
                })
                .unwrap();
            let want = if layer.is_block() { SD.deny } else { SD.permit };
            assert_eq!(descriptor, want, "{layer:?}");
            assert_eq!(view.permit, !layer.is_block());
        }
    }

    #[test]
    fn manifest_stays_backward_compatible() {
        // A plain-schema manifest has no `network_proxy`; serialising one without the option
        // writes no such key either, so older and newer files read each other.
        let mut m = manifest();
        m.schema_version = SCHEMA;
        let json = serde_json::to_value(&m).unwrap();
        assert!(json.get("network_proxy").is_none());
        let back: ProvisionManifest = serde_json::from_value(json).unwrap();
        assert!(back.network_proxy.is_none());
        m.network_proxy = Some(proxy());
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains("permit_filter_keys") && json.contains("\"start\":60080"));
        let back: ProvisionManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.network_proxy, m.network_proxy);
        // Unknown members are still rejected.
        let mut value = serde_json::to_value(&m).unwrap();
        value["network_proxy"]["extra"] = 1.into();
        assert!(serde_json::from_value::<ProvisionManifest>(value).is_err());
    }

    #[test]
    fn manifest_without_proxy_is_off_and_the_plain_schema_cannot_carry_it() {
        let mut guards = Vec::new();
        assert_eq!(
            verify_launch(&manifest(), &mut guards).unwrap(),
            NetworkAccess::Off
        );
        let mut m = manifest();
        m.schema_version = SCHEMA;
        m.network_proxy = Some(proxy());
        match verify_launch(&m, &mut guards).unwrap() {
            NetworkAccess::Unavailable { code, message } => {
                assert_eq!(code, "network_unavailable");
                assert!(message.contains("schema 18"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_ca_problem_keeps_its_code_through_the_launch_outcome() {
        // The CA copy problems of `verify_launch_files` are tagged by `ca_problem`; everything
        // else is `network_unavailable` (design 3.8, D7-8).
        let tagged = ca_problem(fail("The provisioned CA bundle changed"));
        assert_eq!(tagged.code, "sandbox_network_ca_missing");
        match launch_outcome(Err(tagged)).unwrap() {
            NetworkAccess::Unavailable { code, message } => {
                assert_eq!(code, "sandbox_network_ca_missing");
                assert!(message.contains("CA bundle"));
            }
            other => panic!("{other:?}"),
        }
        match launch_outcome(Err(fail("The provisioned network probe changed"))).unwrap() {
            NetworkAccess::Unavailable { code, .. } => assert_eq!(code, "network_unavailable"),
            other => panic!("{other:?}"),
        }
        // A changed permit still refuses the launch.
        let changed = launch_outcome(Err(WorkerError::new(PERMIT_CHANGED, "x"))).unwrap_err();
        assert_eq!(changed.code, PERMIT_CHANGED);
    }

    #[test]
    fn filters_round_trip_through_the_raw_structures_without_touching_the_system() {
        let (store, _, _) = installed();
        for view in store.filters.values() {
            let built = build(view).unwrap();
            let back = view_of(&built.filter).unwrap();
            assert_eq!(&back, view);
            check_permit(&back, view).unwrap();
        }
    }

    #[test]
    fn guid_conversion_matches_the_text_form() {
        let text = "b235ae9a-1d64-49b8-a44c-5ff3d9095045";
        assert_eq!(
            guid_u128(FWPM_CONDITION_IP_REMOTE_ADDRESS),
            uuid::Uuid::parse_str(text).unwrap().as_u128()
        );
        assert_eq!(
            GUID::from_u128(guid_u128(FWPM_LAYER_ALE_AUTH_CONNECT_V4)).data1,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4.data1
        );
    }

    #[test]
    fn ca_bundle_must_be_plain_certificates() {
        use base64::Engine as _;
        let der: Vec<u8> = std::iter::once(0x30)
            .chain((0..120).map(|i| i as u8))
            .collect();
        let block = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        let bundle = format!("# Comment\n\n{block}\n{block}");
        validate_ca_bundle(bundle.as_bytes()).unwrap();
        for bad in [
            String::new(),
            "no certificate here".into(),
            format!("{block}-----BEGIN PRIVATE KEY-----\nabcd\n-----END PRIVATE KEY-----\n"),
            "-----BEGIN CERTIFICATE-----\nAAAA\n".into(),
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".into(),
            block.replace("-----END CERTIFICATE-----", "-----END X-----"),
            format!("{block}stray text\n-----BEGIN X509 CRL-----\n"),
        ] {
            assert!(validate_ca_bundle(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(validate_ca_bundle(&[0xff, 0xfe]).is_err());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.crt");
        std::fs::write(&path, bundle.as_bytes()).unwrap();
        let (bytes, digest) = read_ca_bundle(&path).unwrap();
        assert_eq!(bytes, bundle.as_bytes());
        assert_eq!(digest, format!("{:x}", Sha256::digest(bundle.as_bytes())));
        assert!(read_ca_bundle(&dir.path().join("missing")).is_err());
        assert!(read_ca_bundle(dir.path()).is_err());
    }
}
