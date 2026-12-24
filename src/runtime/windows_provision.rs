//! Explicit administrator provisioning for the dedicated-account process tree.
//! Loading is read-only and fails closed: a JSON receipt is not proof of WFP policy.
#[path = "windows_appcontainer_storage.rs"]
mod appcontainer;
#[path = "windows_attach.rs"]
mod attach;
#[path = "windows_deprovision.rs"]
mod deprovision;
#[path = "windows_installed_toolchain.rs"]
mod installed_toolchain;
#[cfg(test)]
#[path = "windows_test_cleanup.rs"]
pub(crate) mod test_cleanup;
// Optional loopback-proxy network policy (N2); absent from a provisioning without the option.
#[path = "windows_provision_network.rs"]
pub mod network;
/// Optional sink for short progress lines (`ww-windows-provision` forwards them to the
/// terminal and to the report pipe). Output only; it never influences provisioning.
static PROGRESS: std::sync::OnceLock<fn(&str)> = std::sync::OnceLock::new();
pub fn set_progress_reporter(reporter: fn(&str)) {
    let _ = PROGRESS.set(reporter);
}
fn progress(message: impl AsRef<str>) {
    if let Some(report) = PROGRESS.get() {
        report(message.as_ref());
    }
}
pub use attach::{
    AttachPlan, AttachReport, Attachment, AttachmentHealth, AttachmentInfo, AttachmentState,
    CONFIRM_OBJECTS, DenyList, DenyTarget, DetachReport, FindingInfo, HARD_LIMIT_OBJECTS,
    JournalLess, Preflight, RemovalRoutes, accept_finding, accept_finding_id, attach,
    attachment_admits, check_invocation_lock_for_removal, deny_file_refusal, detach,
    journal_less_reason, list_attachments, list_findings, plan_attachment,
    project_metadata_trusted, removal_routes, run_active, sandbox_owned_metadata,
};
pub use deprovision::{
    DeprovisionPlan, DeprovisionReport, ListedAccount, deprovision, deprovision_dry_run,
    list_provisioned_accounts,
};

use crate::core::{Result, WorkerError};
pub(super) use appcontainer::verified_runner_local_app_data;
pub use appcontainer::{setup_account_package, verify_appcontainer_storage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::c_void,
    fs::{File, OpenOptions},
    io::{Read, Write},
    mem::{size_of, zeroed},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        NetworkManagement::{NetManagement::*, WindowsFilteringPlatform::*},
        Security::{Authorization::*, Cryptography::*, *},
        Storage::FileSystem::*,
        System::{Rpc::RPC_C_AUTHN_DEFAULT, Threading::*},
    },
    core::GUID,
};

/// Schema 6 added `attachments`; manifests of schema 5 (no attachments) stay readable.
const ATTACHMENT_SCHEMA: u32 = 6;
const MIN_SCHEMA: u32 = 5;
/// Schema 17: the filters of schema 8 (the account network conditions also grant the
/// AppContainer package SID, see [`condition_sddl`]); the bump only makes a provisioning carry
/// the sandbox runner that sets the silent error mode every payload process inherits (a crash
/// opens no dialog on the user's desktop), gives the payload tree its own hidden console on the
/// private desktop (console programs started without redirection work; the console host is a
/// Job member outside the process limit's gate) and, at the single-process limit 3, no longer sets
/// the child-process restriction (it blocked the payload's own console host; the one-process leaf
/// Job the host binds refuses every further program). Every older manifest is refused at
/// launch (`sandbox_reprovision_required`); only the removal tools still read it, comparing the
/// condition bytes of its own schema exactly.
const SCHEMA: u32 = 17;
/// Schema 18 adds `network_proxy` to schema 17 and is written only when the provisioning has that
/// option; every other provisioning writes schema 17. Its filters are those of schemas 10 and 11
/// (resource-assignment permits match the account alone). Its runner also accepts the payload git
/// setting `http.proxyAuthMethod=basic` that the network option passes (LT10).
pub(crate) const NETWORK_SCHEMA: u32 = 18;
/// The schemas written before the runner dropped the child-process restriction at the
/// single-process limit (14 without and 16 with the network option): that restriction also blocked
/// the start of the payload's own console host, so no program could start with the limit 3.
/// Their filters equal those of 17 and 18; a launch, attach, doctor, status or audit refuses them
/// (`sandbox_reprovision_required`); only the removal tools read them.
pub(crate) const CONSOLE_POLICY_OLD_SCHEMA: u32 = 14;
pub(crate) const CONSOLE_POLICY_OLD_NETWORK_SCHEMA: u32 = 16;
/// The network schema written before the runner accepted `http.proxyAuthMethod=basic`: its runner
/// rejects the git list the host now sends, so every run with the network option would fail.
/// Never written any more and refused at launch; its filters equal those of 18 and are removable.
pub(crate) const PROXY_AUTH_OLD_NETWORK_SCHEMA: u32 = 15;
/// The network schema whose resource-assignment permits (protocol and local-port conditions)
/// never matched the payload's bind. Never written any more and refused at launch, but its
/// filters are still recognised by exact match so they can be removed.
pub(crate) const LEGACY_NETWORK_SCHEMA: u32 = 9;
/// First network schema whose resource-assignment permits match the account alone.
pub(crate) const ACCOUNT_ONLY_ASSIGN_SCHEMA: u32 = 10;
/// The network schema whose filters equal the current ones but whose network self-check treated
/// a UDP datagram that merely left the socket as a leak, so its network option never connected.
/// Never written any more and refused at launch; its filters are still removable.
pub(crate) const UDP_PROBE_OLD_SCHEMA: u32 = 10;
/// The schemas written before the sandbox runner learned to pass git settings (the payload's
/// `GIT_CONFIG_*` list): 8 without and 11 with the network option. Their filters equal those of
/// 12 and 13 (and so 14 to 18), but a runner of theirs rejects the new keys, so a launch, attach, doctor, status
/// or audit refuses them (`sandbox_reprovision_required`); only the removal tools read them.
pub(crate) const GIT_OLD_SCHEMA: u32 = 8;
pub(crate) const GIT_OLD_NETWORK_SCHEMA: u32 = 11;
/// The schemas written before the sandbox runner set `SEM_NOGPFAULTERRORBOX` for its payload
/// (12 without and 13 with the network option): a crash in their sandbox opens an error dialog
/// on the user's desktop, and their payload has no console (git via cmd crashes, child output is lost). Their filters equal those of 14 to 18; a launch, attach, doctor,
/// status or audit refuses them (`sandbox_reprovision_required`); only the removal tools read them.
pub(crate) const CRASH_OLD_SCHEMA: u32 = 12;
pub(crate) const CRASH_OLD_NETWORK_SCHEMA: u32 = 13;
/// First schema whose account network conditions also grant the AppContainer package SID.
const PACKAGE_CONDITION_SCHEMA: u32 = 8;
pub use network::{NetworkAccess, NetworkProxyManifest, ProxyPorts};
/// Lets Cargo find the provisioned MSVC linker without a project `.cargo/config.toml`.
/// The value must be one `link.exe` inside the read-only toolchain roots.
pub const LINKER_ENVIRONMENT_KEY: &str = "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER";
// ACCESS_ALLOWED_ACE_TYPE from winnt.h; no object/callback ACE is accepted.
const ALLOW_ACE: u8 = 0;
const ADMIN: &str = "S-1-5-32-544";
const SYSTEM: &str = "S-1-5-18";
const USERS: &str = "S-1-5-32-545";
const SECRET_FILE: &str = "credential.dpapi";
const SANDBOX_RX: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
const SANDBOX_MODIFY: u32 = 0x1301bf;
// Socket attribution does not cover service-brokered DNS: native DnsQueryEx
// reached the controlled server despite all six ALE account blocks. Deny RPC
// calls by the same dedicated account as well, without changing other users'
// networking or relying on a private DNS interface UUID.
const DENY_FILTERS: [(GUID, GUID); 7] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_CONDITION_ALE_USER_ID),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_CONDITION_ALE_USER_ID),
    (
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_CONDITION_ALE_USER_ID,
    ),
    (
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_CONDITION_ALE_USER_ID,
    ),
    (
        FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
        FWPM_CONDITION_ALE_USER_ID,
    ),
    (
        FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
        FWPM_CONDITION_ALE_USER_ID,
    ),
    (FWPM_LAYER_RPC_UM, FWPM_CONDITION_REMOTE_USER_TOKEN),
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionRequest {
    pub provisioning_root: PathBuf,
    pub workspace: PathBuf,
    pub runner_source: PathBuf,
    pub host_sid: String,
    /// Explicit runtime trees copied into the new protected installation.
    pub toolchain_sources: Vec<PathBuf>,
    /// Indices of machine-installed source trees to verify and reuse in place.
    /// All other source trees retain their private-copy behavior.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed_toolchain_indices: Vec<usize>,
    /// Toolchain lookup paths belong below `{toolchainN}`. An explicit
    /// `CARGO_HOME` must select `{temp}\cargo`, inside the private profile.
    pub toolchain_environment: BTreeMap<String, String>,
    /// Per source index: relative paths (or `*.ext` suffixes) that are NOT copied. This only
    /// ever copies less; the host environment checks still require every input to exist.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub toolchain_excludes: BTreeMap<usize, Vec<String>>,
    /// Opt-in: loopback ports (at most 16, inside 1024-65535) on which the sandbox account may
    /// reach the host's allowlist proxy, plus a loopback exemption for the AppContainer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_proxy_ports: Option<ProxyPorts>,
    /// Required with `network_proxy_ports`: PEM bundle copied into the read-only network tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_ca_bundle: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionManifest {
    pub schema_version: u32,
    pub host_sid: String,
    pub username: String,
    pub user_sid: String,
    pub appcontainer_sid: String,
    pub writer_sid: String,
    pub workspace: PathBuf,
    pub private_temp: PathBuf,
    pub runner: PathBuf,
    pub runner_sha256: String,
    pub toolchain_roots: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub installed_toolchain_hashes: BTreeMap<usize, String>,
    pub toolchain_environment: BTreeMap<String, String>,
    pub network_sublayer_key: String,
    /// BFE may assign the closest available weight instead of the requested one.
    /// Bind that effective priority to the protected receipt and recheck it.
    pub network_sublayer_weight: u16,
    pub network_filter_keys: Vec<String>,
    pub session_id: u32,
    pub credential_file: String,
    /// Attached existing project folders (informational: every one is re-verified against the
    /// real folder and its journal at launch).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    /// Schema 18 (16, 15, 13, 11, 10, 9 before): the optional loopback-proxy network policy. Absent means no network at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_proxy: Option<NetworkProxyManifest>,
}

pub struct Provisioning {
    pub manifest: ProvisionManifest,
    /// Result of the independent launch check of the proxy option (never fails the launch).
    pub network: NetworkAccess,
    /// The workspace this launch was admitted for: the primary one or a verified attachment.
    pub workspace: PathBuf,
    /// Deny targets of the verified attachment; `None` for the primary workspace.
    pub attachment_denied: Option<Vec<DenyTarget>>,
    /// Receipt lines of the launch scan of an attached folder (see `scan_attachment`).
    attachment_notes: std::sync::Mutex<Vec<String>>,
    /// The secret file lines of the same scan (design 19.9), capped. The receipt shows them
    /// after every other line (`ScanLines::receipt`), so they travel apart.
    attachment_secrets: std::sync::Mutex<Vec<String>>,
    /// The provisioning root (findings and the scan marker live there).
    provisioning_root: PathBuf,
    /// The attached folders the pre-run scan checked, with the identity of the candidates it
    /// saw in each (the post-run scan compares).
    attachment_scan: std::sync::Mutex<Vec<attach::ScannedFolder>>,
    pub manifest_digest: String,
    credential: File,
    invocation_lock: File,
    crash_barrier: CrashBarrier,
    // Deny delete/write sharing on trusted files and delete sharing on ancestors.
    _guards: Vec<File>,
}

/// A successful normal drain removes this receipt. Process termination cannot
/// silently make a crashed invocation reusable merely by releasing its OS lock.
struct CrashBarrier {
    path: PathBuf,
    marker: std::sync::Mutex<Option<File>>,
}
impl CrashBarrier {
    fn begin(&self) -> Result<()> {
        let mut owned = self.marker.lock().unwrap();
        if owned.is_some() {
            return Err(WorkerError::new(
                "cleanup_required",
                "Invocation already started",
            ));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&self.path)
            .map_err(|error| WorkerError::new(
                "cleanup_required",
                format!("Cannot establish cleanup receipt {}: {error}. A surviving receipt requires explicit trusted recovery after all processes of the provisioned account are confirmed stopped", self.path.display()),
            ))?;
        // No payload or account credential is included in the crash receipt.
        file.write_all(b"{\"version\":1,\"cleanup\":\"unconfirmed\"}\n")?;
        file.sync_all()?;
        *owned = Some(file);
        Ok(())
    }
    /// No receipt: fine. A receipt this very object wrote and still holds open is the live
    /// run of this session (a background process): `background_process_active`, which is
    /// no crash. Every other receipt, and any doubt (an unreadable path, a poisoned lock),
    /// is `cleanup_required`: a crashed run's receipt is never mistaken for a live one.
    fn require_confirmed(&self) -> Result<()> {
        match std::fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ if self.marker.lock().is_ok_and(|owned| owned.is_some()) => Err(WorkerError::new(
                "background_process_active",
                "A sandboxed process started by this session is still running (its cleanup receipt is open); no further sandboxed tool call is admitted until it has finished",
            )),
            _ => Err(WorkerError::new(
                "cleanup_required",
                "Workspace access is blocked by an unconfirmed cleanup receipt; explicit trusted recovery is required",
            )),
        }
    }
    fn confirm(&self) -> Result<()> {
        let mut owned = self.marker.lock().unwrap();
        if let Some(file) = owned.take() {
            drop(file);
            std::fs::remove_file(&self.path).map_err(|error| {
                WorkerError::new(
                    "cleanup_failed",
                    format!(
                        "Job ended, but cleanup receipt {} could not be removed: {error}",
                        self.path.display()
                    ),
                )
            })?;
        }
        Ok(())
    }
}

/// Contains a NUL-terminated password. Never Debug/Serialize/Clone this object.
pub struct SecretPassword(Vec<u16>);
impl SecretPassword {
    pub fn as_ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }
}
impl Drop for SecretPassword {
    fn drop(&mut self) {
        for item in &mut self.0 {
            unsafe {
                std::ptr::write_volatile(item, 0);
            }
        }
    }
}
fn fail(message: impl Into<String>) -> WorkerError {
    WorkerError::new("sandbox_unavailable", message.into())
}
fn status(operation: &str, code: u32) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(fail(format!("{operation}: Windows error {code:#x}")))
    }
}
fn last(operation: &str) -> WorkerError {
    fail(format!("{operation}: {}", std::io::Error::last_os_error()))
}
fn wide(value: impl AsRef<std::ffi::OsStr>) -> Result<Vec<u16>> {
    let mut v: Vec<u16> = value.as_ref().encode_wide().collect();
    if v.contains(&0) {
        return Err(fail("NUL in provisioning input"));
    }
    v.push(0);
    Ok(v)
}
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn descriptor(sddl: &str) -> Result<Local> {
    let mut value = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl)?.as_ptr(),
            1,
            &mut value,
            null_mut(),
        )
    } == 0
    {
        return Err(last("Parse provisioning ACL"));
    }
    Ok(Local(value))
}
fn sid_text(sid: PSID) -> Result<String> {
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(fail("Invalid account SID"));
    }
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(last("Format account SID"));
    }
    let _memory = Local(text.cast());
    let mut len = 0;
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
    }
    Ok(String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(text, len)
    }))
}
fn parse_sid(value: &str) -> Result<Local> {
    let mut sid = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(value)?.as_ptr(), &mut sid) } == 0 {
        return Err(last("Parse account SID"));
    }
    Ok(Local(sid))
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
}
pub(super) fn current_session() -> Result<u32> {
    let mut session = 0;
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0 || session == 0 {
        return Err(fail("Dedicated package requires an interactive session"));
    }
    Ok(session)
}
/// The sandbox belongs to the Windows user who set it up, not to one sign-in session: the
/// manifest's host SID must equal the launching user's SID and the launch must come from an
/// interactive (non-zero) session, because the payload's private window station and desktop are
/// created in the caller's session. The manifest's recorded session id plays no part.
pub(super) fn check_user_binding(
    manifest_host_sid: &str,
    current_host_sid: &str,
    current_session: u32,
) -> Result<()> {
    if manifest_host_sid != current_host_sid {
        return Err(user_mismatch());
    }
    if current_session == 0 {
        return Err(fail("Dedicated package requires an interactive session"));
    }
    Ok(())
}
/// Text of every refusal caused by the provisioning belonging to another Windows account.
/// `cli_sandbox::is_user_mismatch` recognises it to show the plain-language next step.
const USER_MISMATCH: &str = "Provisioning belongs to a different Windows user";
fn user_mismatch() -> WorkerError {
    fail(USER_MISMATCH)
}
/// A local or domain account SID (`S-1-5-21-...`), as opposed to a well-known principal.
fn is_account_user_sid(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-")
}
/// The first look at a provisioning directory or manifest is made as the launching user. When
/// Windows itself denies access, the object belongs to another account: say so. Only the
/// classification changes; the launch is refused either way.
fn denied_means_other_user(error: WorkerError) -> WorkerError {
    if error.code == "io_error" && error.message.contains("PermissionDenied") {
        user_mismatch()
    } else {
        error
    }
}
pub(super) fn current_sid() -> Result<String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last("Open host identity"));
    }
    let result = token_user_sid(token);
    unsafe {
        CloseHandle(token);
    }
    result
}
pub(super) fn token_user_sid(token: HANDLE) -> Result<String> {
    let mut bytes = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut bytes);
    }
    if bytes == 0 || bytes > 65536 {
        return Err(fail("Invalid host token information size"));
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    } == 0
    {
        return Err(last("Read host identity"));
    }
    sid_text(unsafe { (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid })
}
/// Checked before input reads or mutations by the setup helper.
pub fn require_administrator() -> Result<()> {
    let admin = parse_sid(ADMIN)?;
    let mut member = 0;
    if unsafe { CheckTokenMembership(null_mut(), admin.0, &mut member) } == 0 {
        return Err(last("Check administrator token"));
    }
    if member == 0 {
        return Err(WorkerError::new(
            "admin_required",
            "Explicit elevated administrator setup is required; no provisioning was performed",
        ));
    }
    Ok(())
}
fn account_sid(name: &str) -> Result<String> {
    let name = wide(name)?;
    let mut size = 0;
    let mut domain_size = 0;
    let mut usage = 0;
    unsafe {
        LookupAccountNameW(
            null(),
            name.as_ptr(),
            null_mut(),
            &mut size,
            null_mut(),
            &mut domain_size,
            &mut usage,
        );
    }
    if size == 0 || size > 65536 || domain_size > 65536 {
        return Err(last("Find provisioned account"));
    }
    let mut sid = vec![0u8; size as usize];
    let mut domain = vec![0u16; domain_size as usize];
    if unsafe {
        LookupAccountNameW(
            null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut usage,
        )
    } == 0
    {
        return Err(last("Resolve provisioned account"));
    }
    sid_text(sid.as_mut_ptr().cast())
}
/// The account name of a SID (`DOMAIN\name`) for messages; `None` when Windows cannot name it.
pub(super) fn account_label(sid: &str) -> Option<String> {
    let sid = parse_sid(sid).ok()?;
    let (mut name_size, mut domain_size, mut usage) = (0u32, 0u32, 0);
    unsafe {
        LookupAccountSidW(
            null(),
            sid.0,
            null_mut(),
            &mut name_size,
            null_mut(),
            &mut domain_size,
            &mut usage,
        );
    }
    if name_size == 0 || name_size > 65536 || domain_size > 65536 {
        return None;
    }
    let mut name = vec![0u16; name_size as usize];
    let mut domain = vec![0u16; domain_size.max(1) as usize];
    if unsafe {
        LookupAccountSidW(
            null(),
            sid.0,
            name.as_mut_ptr(),
            &mut name_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut usage,
        )
    } == 0
    {
        return None;
    }
    let name = String::from_utf16_lossy(&name[..name_size as usize]);
    let domain = String::from_utf16_lossy(&domain[..domain_size as usize]);
    Some(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

fn add_standard_user_membership(user_sid: &str) -> Result<()> {
    // NetUserAdd does not establish local Users membership. Resolve the built-in
    // group by SID because its name is localized (for example, "Benutzer").
    let users = parse_sid(USERS)?;
    let mut name_size = 0;
    let mut domain_size = 0;
    let mut usage = 0;
    unsafe {
        LookupAccountSidW(
            null(),
            users.0,
            null_mut(),
            &mut name_size,
            null_mut(),
            &mut domain_size,
            &mut usage,
        );
    }
    if name_size == 0 || name_size > 65536 || domain_size > 65536 {
        return Err(last("Find built-in Users group"));
    }
    let mut name = vec![0u16; name_size as usize];
    let mut domain = vec![0u16; domain_size as usize];
    if unsafe {
        LookupAccountSidW(
            null(),
            users.0,
            name.as_mut_ptr(),
            &mut name_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut usage,
        )
    } == 0
    {
        return Err(last("Resolve built-in Users group"));
    }
    if usage != SidTypeAlias {
        return Err(fail("Built-in Users SID is not a local group"));
    }
    let user = parse_sid(user_sid)?;
    let member = LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid: user.0 };
    let result = unsafe {
        NetLocalGroupAddMembers(
            null(),
            name.as_ptr(),
            0,
            (&member as *const LOCALGROUP_MEMBERS_INFO_0).cast(),
            1,
        )
    };
    if result != ERROR_MEMBER_IN_ALIAS {
        status("Add sandbox account to built-in Users", result)?;
    }
    Ok(())
}
fn validate_account(manifest: &ProvisionManifest) -> Result<()> {
    if !manifest.username.starts_with("wwbox_")
        || manifest.username.len() != 18
        || account_sid(&manifest.username)? != manifest.user_sid
    {
        return Err(fail("Provisioned account identity changed"));
    }
    let name = wide(&manifest.username)?;
    let mut info = null_mut();
    status("Inspect local sandbox account", unsafe {
        NetUserGetInfo(null(), name.as_ptr(), 1, &mut info)
    })?;
    if info.is_null() {
        return Err(fail("Empty local account record"));
    }
    let user = unsafe { &*info.cast::<USER_INFO_1>() };
    let privilege = user.usri1_priv;
    let flags = user.usri1_flags;
    let okay = privilege == USER_PRIV_USER
        && flags & (UF_ACCOUNTDISABLE | UF_PASSWD_NOTREQD) == 0
        && flags & UF_NORMAL_ACCOUNT != 0;
    unsafe {
        NetApiBufferFree(info.cast());
    }
    if !okay {
        return Err(fail(format!(
            "Sandbox account is not an enabled, password-required standard user: privilege {privilege}, flags {flags:#x}"
        )));
    }
    let mut groups = null_mut();
    let mut read = 0;
    let mut total = 0;
    status("Inspect sandbox group memberships", unsafe {
        NetUserGetLocalGroups(
            null(),
            name.as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &mut groups,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
        )
    })?;
    let result = (|| {
        if read != total || read > 1024 {
            return Err(fail("Incomplete sandbox group inspection"));
        }
        if read == 0 {
            return Ok(());
        }
        if groups.is_null() {
            return Err(fail("Empty group membership buffer"));
        }
        for group in unsafe {
            std::slice::from_raw_parts(groups.cast::<LOCALGROUP_USERS_INFO_0>(), read as usize)
        } {
            let mut len = 0;
            unsafe {
                while *group.lgrui0_name.add(len) != 0 {
                    len += 1;
                }
            }
            let name = String::from_utf16_lossy(unsafe {
                std::slice::from_raw_parts(group.lgrui0_name, len)
            });
            if account_sid(&name)? != USERS {
                return Err(fail("Sandbox account belongs to an unexpected local group"));
            }
        }
        Ok(())
    })();
    unsafe {
        NetApiBufferFree(groups.cast());
    }
    result
}
fn trusted_acl(handle: HANDLE, host_sid: &str, sandbox: &[(&str, u32)]) -> Result<()> {
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut sd = null_mut();
    status("Read trusted provisioning ACL", unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    })?;
    let _sd = Local(sd);
    let owner = sid_text(owner)?;
    if ![host_sid, ADMIN, SYSTEM].contains(&owner.as_str()) || dacl.is_null() {
        // An asset owned by another account is that account's sandbox, not ours.
        if is_account_user_sid(&owner) && owner != host_sid {
            return Err(user_mismatch());
        }
        return Err(fail("Provisioning owner/DACL is not trusted"));
    }
    if unsafe { (*dacl).AceCount } == 0 {
        return Err(fail("Provisioning ACL is empty"));
    }
    let mut granted = vec![0; sandbox.len()];
    for index in 0..unsafe { (*dacl).AceCount } as u32 {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(last("Read provisioning ACE"));
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if header.AceType != ALLOW_ACE {
            return Err(fail("Unexpected provisioning ACE type"));
        }
        let allow = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = std::ptr::addr_of!(allow.SidStart).cast_mut().cast();
        let principal = sid_text(sid)?;
        if ![host_sid, ADMIN, SYSTEM].contains(&principal.as_str()) {
            let (index, (_, allowed)) = sandbox
                .iter()
                .enumerate()
                .find(|(_, (sid, _))| *sid == principal)
                .ok_or_else(|| {
                    if is_account_user_sid(&principal) {
                        user_mismatch()
                    } else {
                        fail("Provisioning assets grant unexpected access")
                    }
                })?;
            if allow.Mask & !allowed != 0 {
                return Err(fail("Provisioning assets grant unexpected access"));
            }
            if header.AceFlags & INHERIT_ONLY_ACE as u8 == 0 {
                granted[index] |= allow.Mask;
            }
        }
    }
    if sandbox
        .iter()
        .zip(granted)
        .any(|((_, mask), actual)| *mask != actual)
    {
        return Err(fail(
            "Provisioned sandbox access grant is missing or incomplete",
        ));
    }
    Ok(())
}
fn pin_chain(path: &Path, guards: &mut Vec<File>) -> Result<PathBuf> {
    let text = path.as_os_str().to_string_lossy();
    let drive = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let bytes = drive.as_bytes();
    if !path.is_absolute()
        || bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
    {
        return Err(fail(
            "Provisioning requires an ordinary or extended local drive path",
        ));
    }
    let mut paths: Vec<_> = path.ancestors().collect();
    paths.reverse();
    for item in paths {
        let file = OpenOptions::new()
            .access_mode(
                FILE_READ_ATTRIBUTES | READ_CONTROL | if item != path { FILE_TRAVERSE } else { 0 },
            )
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(item)?;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(fail("Reparse points are forbidden in provisioning paths"));
        }
        guards.push(file);
    }
    Ok(std::fs::canonicalize(path)?)
}
fn trusted_file(
    path: &Path,
    host: &str,
    sandbox: &[(&str, u32)],
    guards: &mut Vec<File>,
) -> Result<File> {
    pin_chain(
        path.parent()
            .ok_or_else(|| fail("Missing provisioning parent"))?,
        guards,
    )?;
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ | READ_CONTROL)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !file.metadata()?.is_file()
        || file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(fail("Trusted provisioning asset is not an ordinary file"));
    }
    trusted_acl(file.as_raw_handle(), host, sandbox)?;
    Ok(file)
}
fn pin_directory(
    path: &Path,
    host: &str,
    sandbox: &[(&str, u32)],
    guards: &mut Vec<File>,
) -> Result<PathBuf> {
    let canonical = pin_chain(path, guards)?;
    // Open the actual directory with traversal access so its share mask participates
    // in the I/O manager's sharing checks throughout this provisioning lease.
    guards.push(
        OpenOptions::new()
            .access_mode(FILE_TRAVERSE | READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?,
    );
    let file = guards
        .last()
        .ok_or_else(|| fail("Missing pinned directory"))?;
    if !file.metadata()?.is_dir() {
        return Err(fail("Expected a provisioned directory"));
    }
    trusted_acl(file.as_raw_handle(), host, sandbox)?;
    if sandbox.iter().any(|(_, mask)| *mask == SANDBOX_MODIFY) {
        appcontainer::verify_low_directory(file.as_raw_handle())?;
    }
    Ok(canonical)
}
fn guid(text: &str) -> Result<GUID> {
    Ok(GUID::from_u128(
        uuid::Uuid::parse_str(text)
            .map_err(|_| fail("Invalid network policy GUID"))?
            .as_u128(),
    ))
}
fn same_guid(a: GUID, b: GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}
struct Engine(HANDLE);
impl Engine {
    fn open() -> Result<Self> {
        let mut handle = null_mut();
        let mut session: FWPM_SESSION0 = unsafe { zeroed() };
        session.txnWaitTimeoutInMSec = 5000;
        status("Open WFP engine (query permission required)", unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT as u32,
                null(),
                &session,
                &mut handle,
            )
        })?;
        Ok(Self(handle))
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}
/// Which filters a condition descriptor is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConditionKind {
    /// The seven blocks and the two listen blocks.
    Deny,
    /// The four proxy permits.
    Permit,
}
/// SDDL of the account condition of the network filters. WFP evaluates it with an access check
/// against the socket's token. The payload token is a lowbox (AppContainer) token, and such an
/// access check also needs a package SID granted, and the restricted-SID pass of a
/// write-restricted token needs the writer group (live test 2026-11-24: with the account SID
/// alone the filters never matched and loopback outside the proxy range was reachable).
/// The normal pass always needs the user ACE: the writer group has no members and only appears
/// as a restricting SID in sandbox tokens, so no other user's token matches either kind.
/// - Deny: the account plus ALL APPLICATION PACKAGES, ALL RESTRICTED APPLICATION PACKAGES and
///   the writer, so every token of the account matches the blocks (any package, LPAC).
/// - Permit: the account, exactly the manifest's package, and the writer.
///
/// Manifests of schema 7 or lower carry the account SID only (`None`), recognised for removal.
fn condition_sddl(
    user_sid: &str,
    writer_sid: &str,
    package_sid: Option<&str>,
    kind: ConditionKind,
) -> String {
    match (package_sid, kind) {
        (None, _) => format!("D:(A;;0x1;;;{user_sid})"),
        (Some(_), ConditionKind::Deny) => format!(
            "D:(A;;0x1;;;{user_sid})(A;;0x1;;;AC)(A;;0x1;;;S-1-15-2-2)(A;;0x1;;;{writer_sid})"
        ),
        (Some(package), ConditionKind::Permit) => {
            format!("D:(A;;0x1;;;{user_sid})(A;;0x1;;;{package})(A;;0x1;;;{writer_sid})")
        }
    }
}
/// The condition the manifest's schema defines (exact per schema, never "any of them").
fn user_condition(manifest: &ProvisionManifest, kind: ConditionKind) -> Result<Local> {
    descriptor(&condition_sddl(
        &manifest.user_sid,
        &manifest.writer_sid,
        (manifest.schema_version >= PACKAGE_CONDITION_SCHEMA)
            .then_some(manifest.appcontainer_sid.as_str()),
        kind,
    ))
}
fn network_sublayer_weight(engine: &Engine, sublayer: GUID) -> Result<u16> {
    let mut actual_sublayer = null_mut();
    status("Read required network sublayer", unsafe {
        FwpmSubLayerGetByKey0(engine.0, &sublayer, &mut actual_sublayer)
    })?;
    let actual = unsafe { actual_sublayer.as_ref() }.map(|value| {
        (
            same_guid(value.subLayerKey, sublayer),
            value.flags,
            value.weight,
        )
    });
    unsafe {
        FwpmFreeMemory0((&mut actual_sublayer as *mut *mut FWPM_SUBLAYER0).cast());
    }
    match actual {
        Some((true, FWPM_SUBLAYER_FLAG_PERSISTENT, weight)) => Ok(weight),
        Some((same_key, flags, weight)) => Err(fail(format!(
            "Required network sublayer changed: same key {same_key}, flags {flags:#x}, weight {weight}"
        ))),
        None => Err(fail("Required network sublayer is empty")),
    }
}
/// Display name shared by the sublayer and every filter of one account.
fn network_object_name(username: &str) -> String {
    format!("werkWorker {username} network deny")
}
/// Compares a NUL-terminated WFP display name without trusting its length.
fn wide_ptr_equals(ptr: *const u16, expected: &str) -> bool {
    if ptr.is_null() {
        return false;
    }
    let mut len = 0;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
            if len > 4096 {
                return false;
            }
        }
        std::slice::from_raw_parts(ptr, len)
            .iter()
            .copied()
            .eq(expected.encode_utf16())
    }
}
/// The security descriptor bytes every deny condition must carry for this manifest.
fn expected_condition_bytes(manifest: &ProvisionManifest, kind: ConditionKind) -> Result<Vec<u8>> {
    let sd = user_condition(manifest, kind)?;
    let size = unsafe { GetSecurityDescriptorLength(sd.0) } as usize;
    Ok(unsafe { std::slice::from_raw_parts(sd.0.cast::<u8>(), size) }.to_vec())
}
/// Both condition descriptors of a manifest, as the bytes the filters must carry.
struct ConditionBytes {
    deny: Vec<u8>,
    permit: Vec<u8>,
}
impl ConditionBytes {
    fn as_ref(&self) -> network::Conditions<'_> {
        network::Conditions {
            deny: &self.deny,
            permit: &self.permit,
        }
    }
}
fn expected_conditions(manifest: &ProvisionManifest) -> Result<ConditionBytes> {
    Ok(ConditionBytes {
        deny: expected_condition_bytes(manifest, ConditionKind::Deny)?,
        permit: expected_condition_bytes(manifest, ConditionKind::Permit)?,
    })
}
/// Exact identity of one deny filter: key, layer, sublayer, flags, weight,
/// action, display name and its single account condition (the exact bytes of the manifest's
/// schema; see [`condition_sddl`]).
/// Shared by launch verification and by `--deprovision` before any deletion.
fn check_deny_filter(
    f: &FWPM_FILTER0,
    key: GUID,
    layer: GUID,
    condition_key: GUID,
    sublayer: GUID,
    name: &str,
    expected_bytes: &[u8],
) -> Result<()> {
    if !same_guid(f.filterKey, key)
        || !same_guid(f.layerKey, layer)
        || !same_guid(f.subLayerKey, sublayer)
        || f.flags != FWPM_FILTER_FLAG_PERSISTENT
        || f.weight.r#type != FWP_UINT8
        || unsafe { f.weight.Anonymous.uint8 } != 15
        || f.action.r#type != FWP_ACTION_BLOCK
        || f.numFilterConditions != 1
        || f.filterCondition.is_null()
        || !wide_ptr_equals(f.displayData.name, name)
    {
        return Err(fail("Required WFP deny filter changed"));
    }
    let c = unsafe { &*f.filterCondition };
    if !same_guid(c.fieldKey, condition_key)
        || c.matchType != FWP_MATCH_EQUAL
        || c.conditionValue.r#type != FWP_SECURITY_DESCRIPTOR_TYPE
    {
        return Err(fail("Network deny is not an unconditional account match"));
    }
    let blob = unsafe { c.conditionValue.Anonymous.sd };
    if blob.is_null()
        || unsafe { (*blob).size as usize } != expected_bytes.len()
        || unsafe { (*blob).data }.is_null()
    {
        return Err(fail("Network account descriptor changed"));
    }
    if unsafe { std::slice::from_raw_parts((*blob).data, (*blob).size as usize) } != expected_bytes
    {
        return Err(fail("Network deny account identity changed"));
    }
    Ok(())
}
fn verify_network(manifest: &ProvisionManifest) -> Result<()> {
    if manifest.network_filter_keys.len() != DENY_FILTERS.len() {
        return Err(fail("Incomplete network filter receipt"));
    }
    let engine = Engine::open()?;
    let sublayer = guid(&manifest.network_sublayer_key)?;
    let weight = network_sublayer_weight(&engine, sublayer)?;
    if weight != manifest.network_sublayer_weight {
        return Err(fail(format!(
            "Required network sublayer weight changed: expected {}, observed {weight}",
            manifest.network_sublayer_weight
        )));
    }
    let expected_bytes = expected_condition_bytes(manifest, ConditionKind::Deny)?;
    let name = network_object_name(&manifest.username);
    for (text, (layer, condition_key)) in manifest.network_filter_keys.iter().zip(DENY_FILTERS) {
        let key = guid(text)?;
        let mut filter = null_mut();
        status("Read required account network deny", unsafe {
            FwpmFilterGetByKey0(engine.0, &key, &mut filter)
        })?;
        let result = match unsafe { filter.as_ref() } {
            None => Err(fail("Empty WFP filter")),
            Some(f) => check_deny_filter(
                f,
                key,
                layer,
                condition_key,
                sublayer,
                &name,
                &expected_bytes,
            ),
        };
        unsafe {
            FwpmFreeMemory0((&mut filter as *mut *mut FWPM_FILTER0).cast());
        }
        result?;
    }
    Ok(())
}
pub(super) fn is_toolchain_environment_key(name: &str) -> bool {
    matches!(
        name,
        "PATH"
            | "LIB"
            | "INCLUDE"
            | "LIBPATH"
            | "CARGO_HOME"
            | "RUSTUP_HOME"
            | "RUSTC"
            | LINKER_ENVIRONMENT_KEY
    )
}
/// Host-set, never user-controlled: makes cargo fail at once instead of trying the network.
pub(super) const OFFLINE_ENVIRONMENT_KEY: &str = "CARGO_NET_OFFLINE";
/// The only accepted value of [`OFFLINE_ENVIRONMENT_KEY`].
pub(super) const OFFLINE_ENVIRONMENT_VALUE: &str = "true";
/// Keys the runner accepts in the payload environment: toolchain keys plus the offline flag.
/// The offline flag is deliberately not a toolchain key, so a provisioning manifest cannot carry it.
pub(super) fn is_approved_payload_environment_key(name: &str) -> bool {
    is_toolchain_environment_key(name)
        || name == OFFLINE_ENVIRONMENT_KEY
        || super::windows_net_env::is_network_environment_key(name)
        || super::windows_git_env::is_git_config_key(name)
}
/// Environment keys whose value is exactly one file (not a directory list).
fn is_toolchain_file_key(name: &str) -> bool {
    matches!(name, "RUSTC" | LINKER_ENVIRONMENT_KEY)
}
fn validate_environment(
    environment: &BTreeMap<String, String>,
    toolchains: &[PathBuf],
    private_temp: &Path,
) -> Result<()> {
    for (name, value) in environment {
        if !is_toolchain_environment_key(name) || value.is_empty() || value.contains('\0') {
            return Err(fail("Unexpected toolchain environment entry"));
        }
        if name == "CARGO_HOME" {
            if Path::new(value) != private_temp.join("cargo") || value.contains(';') {
                return Err(fail("CARGO_HOME must use the private temp cargo directory"));
            }
            continue;
        }
        if (is_toolchain_file_key(name) || name == "RUSTUP_HOME") && value.contains(';') {
            return Err(fail(format!("Expected one path for {name}")));
        }
        if name == LINKER_ENVIRONMENT_KEY
            && !Path::new(value)
                .file_name()
                .is_some_and(|file| file.eq_ignore_ascii_case("link.exe"))
        {
            return Err(fail(format!("{name} must name link.exe")));
        }
        for part in value.split(';') {
            let path = Path::new(part);
            let suffix = toolchains
                .iter()
                .find_map(|root| path.strip_prefix(root).ok())
                .ok_or_else(|| fail(format!("Unapproved root for {name}")))?;
            if !path.is_absolute()
                || part.contains('"')
                || suffix.components().any(|component| {
                    let std::path::Component::Normal(name) = component else {
                        return true;
                    };
                    let name = name.to_string_lossy();
                    name.ends_with(['.', ' ']) || name.contains(':')
                })
            {
                return Err(fail(format!("Ambiguous path for {name}")));
            }
        }
    }
    Ok(())
}
/// The manifest must be of a schema this version launches: older ones fail closed.
fn check_schema(manifest: &ProvisionManifest) -> Result<()> {
    if !(MIN_SCHEMA..=NETWORK_SCHEMA).contains(&manifest.schema_version)
        || manifest.credential_file != SECRET_FILE
    {
        return Err(fail("Provisioning version/credential identity mismatch"));
    }
    if !schema_launches(manifest.schema_version) {
        return Err(reprovision_required(manifest));
    }
    Ok(())
}

/// Whether a provisioning of this schema may launch (or take an attachment): schemas below 8
/// never matched the payload's token, network schema 9 never let it reach the proxy, network
/// schema 10 carries a probe that cannot connect (its self-check reads blocked UDP as a leak),
/// schemas 8 and 11 carry a runner that cannot pass git settings, and schemas 12 and 13 carry a
/// runner whose payload crash opens an error dialog on the user's desktop, network schema 15
/// carries a runner that rejects the payload's `http.proxyAuthMethod` git setting, and schemas 14
/// and 16 carry a runner whose single-process mode blocks the payload's console host (every
/// schema below 17 is refused).
pub(crate) fn schema_launches(schema: u32) -> bool {
    schema >= SCHEMA
}

/// Refusal of a provisioning made by a version whose network filters did not cover the
/// AppContainer payload. Fails closed; the filters are still removable (`ww sandbox remove`).
pub(crate) fn reprovision_required(manifest: &ProvisionManifest) -> WorkerError {
    let what = if manifest.schema_version == LEGACY_NETWORK_SCHEMA {
        "whose proxy permit never allowed the connection, so its network option could not reach the proxy"
    } else if manifest.schema_version == UDP_PROBE_OLD_SCHEMA {
        "whose network self-check treated blocked UDP as a leak, so its network option never connected"
    } else if manifest.schema_version == GIT_OLD_SCHEMA
        || manifest.schema_version == GIT_OLD_NETWORK_SCHEMA
    {
        "whose sandbox runner cannot pass git settings, so git in attached folders fails"
    } else if manifest.schema_version == CRASH_OLD_SCHEMA
        || manifest.schema_version == CRASH_OLD_NETWORK_SCHEMA
    {
        "whose sandbox runner lets a crashing program open an error dialog on your desktop"
    } else if manifest.schema_version == PROXY_AUTH_OLD_NETWORK_SCHEMA {
        "whose sandbox runner rejects the git proxy setting the network option now passes, so every run with network access would fail"
    } else if manifest.schema_version == CONSOLE_POLICY_OLD_SCHEMA
        || manifest.schema_version == CONSOLE_POLICY_OLD_NETWORK_SCHEMA
    {
        "whose sandbox runner cannot start a program with the single-process limit (its child-process restriction blocked the program's console host)"
    } else {
        "whose network filters did not cover the app container"
    };
    WorkerError::new(
        "sandbox_reprovision_required",
        format!(
            "The sandbox was set up by an older version (provisioning schema {}) {what}. It is not used. Run `ww sandbox remove` (it detaches attached folders itself), then `ww sandbox setup{}` and attach the folders again.",
            manifest.schema_version,
            if manifest.network_proxy.is_some() {
                " --network"
            } else {
                ""
            }
        ),
    )
}

/// Pin and inspect the exact configured provisioning state before every launch.
pub fn load(path: &Path, workspace: &Path) -> Result<Provisioning> {
    load_checked(path, Some(workspace))
}

/// [`load`] for the read-only audit: every check of a launch (provisioning folder, manifest,
/// credential, account, user binding, toolchains, network) except pinning a workspace, which
/// the audit does not use, so it still works when the primary workspace folder is gone. The
/// result can audit the sandbox; it never launches anything (no workspace was verified).
pub fn load_for_audit(path: &Path) -> Result<Provisioning> {
    load_checked(path, None)
}

fn load_checked(path: &Path, workspace: Option<&Path>) -> Result<Provisioning> {
    // `provisioning.pending` is a recovery record for --deprovision, never a launch receipt.
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("pending"))
    {
        return Err(fail("An incomplete provisioning record cannot be loaded"));
    }
    let host = current_sid()?;
    let mut guards = Vec::new();
    let provisioning_root = path
        .parent()
        .ok_or_else(|| fail("Missing provisioning directory"))?;
    pin_directory(provisioning_root, &host, &[], &mut guards).map_err(denied_means_other_user)?;
    let mut manifest_file =
        trusted_file(path, &host, &[], &mut guards).map_err(denied_means_other_user)?;
    if manifest_file.metadata()?.len() > 1024 * 1024 {
        return Err(fail("Oversized provisioning manifest"));
    }
    let mut bytes = Vec::new();
    manifest_file.read_to_end(&mut bytes)?;
    let manifest: ProvisionManifest = serde_json::from_slice(&bytes)
        .map_err(|e| fail(format!("Invalid provisioning manifest: {e}")))?;
    if manifest.host_sid != host {
        return Err(user_mismatch());
    }
    check_schema(&manifest)?;
    if appcontainer::package_sid(&manifest.user_sid)? != manifest.appcontainer_sid {
        return Err(fail(
            "Provisioned package identity is not bound to its account",
        ));
    }
    appcontainer::verify_writer(&manifest.username, &manifest.writer_sid)?;
    let mut attachment_denied = None;
    let pinned_workspace = match workspace {
        Some(workspace) => pin_chain(workspace, &mut guards)?,
        // The audit: nothing is launched, no workspace is admitted.
        None => PathBuf::new(),
    };
    // The primary workspace always takes the strict path (protected DACL, Low label). Only a
    // different folder can be an attachment, and then the real folder and the journal decide.
    let is_primary = workspace.is_some()
        && std::fs::canonicalize(&manifest.workspace)
            .is_ok_and(|primary| primary == pinned_workspace);
    if workspace.is_none() {
        // The audit admits no workspace: neither the primary one nor an attachment is pinned.
    } else if is_primary {
        // A primary workspace that holds werkWorker's own folders (a configured `--store`, the
        // settings, data or state folders) is refused at every launch, as the attached folders
        // are (design 18.5, D-impl-132; code and text of macOS and Linux). This runs in the
        // launching process, the user's `ww`, which registered the `--store` of this run.
        crate::protected_paths::refuse_root_holding_hard_dirs(
            &pinned_workspace,
            &crate::protected_paths::user_hard_dirs(),
        )?;
        if pin_directory(
            &manifest.workspace,
            &host,
            &[
                (&manifest.user_sid, SANDBOX_MODIFY),
                (&manifest.appcontainer_sid, SANDBOX_MODIFY),
                (&manifest.writer_sid, SANDBOX_MODIFY),
            ],
            &mut guards,
        )? != pinned_workspace
        {
            return Err(fail("Provisioning belongs to a different workspace"));
        }
    } else {
        let entry = manifest
            .attachments
            .iter()
            .find(|a| std::fs::canonicalize(&a.path).is_ok_and(|p| p == pinned_workspace))
            .ok_or_else(|| fail("Provisioning belongs to a different workspace"))?;
        let (verified, denied) =
            attach::verify_attachment(provisioning_root, &manifest, entry, &host, &mut guards)?;
        if verified != pinned_workspace {
            return Err(fail("Provisioning belongs to a different workspace"));
        }
        attachment_denied = Some(denied);
    }
    pin_directory(
        &manifest.private_temp,
        &host,
        &[
            (&manifest.user_sid, SANDBOX_MODIFY),
            (&manifest.appcontainer_sid, SANDBOX_MODIFY),
            (&manifest.writer_sid, SANDBOX_MODIFY),
        ],
        &mut guards,
    )?;
    if manifest
        .installed_toolchain_hashes
        .keys()
        .any(|i| *i >= manifest.toolchain_roots.len())
    {
        return Err(fail("Invalid installed toolchain index"));
    }
    for (index, toolchain) in manifest.toolchain_roots.iter().enumerate() {
        if let Some(expected) = manifest.installed_toolchain_hashes.get(&index) {
            if installed_toolchain::pin(toolchain, &mut guards)? != *expected {
                return Err(fail(
                    "Installed toolchain content changed since provisioning",
                ));
            }
            continue;
        }
        pin_directory(
            toolchain,
            &host,
            &[
                (&manifest.user_sid, SANDBOX_RX),
                (&manifest.appcontainer_sid, SANDBOX_RX),
            ],
            &mut guards,
        )?;
    }
    validate_environment(
        &manifest.toolchain_environment,
        &manifest.toolchain_roots,
        &manifest.private_temp,
    )?;
    // Pin each named compiler and search directory for the lifetime of the
    // launch. A lexical prefix alone cannot identify a substituted executable
    // or a junction below a provisioned root.
    let read_only = [
        (manifest.user_sid.as_str(), SANDBOX_RX),
        (manifest.appcontainer_sid.as_str(), SANDBOX_RX),
    ];
    for (name, value) in &manifest.toolchain_environment {
        if name == "CARGO_HOME" {
            continue; // Cargo may create its private home on first use.
        }
        for part in value.split(';') {
            let path = Path::new(part);
            if manifest.installed_toolchain_hashes.keys().any(|&index| {
                manifest
                    .toolchain_roots
                    .get(index)
                    .is_some_and(|root| path.starts_with(root))
            }) {
                // The complete installed tree is already verified and pinned.
                let metadata = std::fs::metadata(path)?;
                if (is_toolchain_file_key(name) && !metadata.is_file())
                    || (!is_toolchain_file_key(name) && !metadata.is_dir())
                {
                    return Err(fail(format!("Wrong toolchain input type for {name}")));
                }
                continue;
            }
            if is_toolchain_file_key(name) {
                let compiler = trusted_file(path, &host, &read_only, &mut guards)?;
                guards.push(compiler);
            } else {
                pin_directory(path, &host, &read_only, &mut guards)?;
            }
        }
    }
    let mut runner = trusted_file(
        &manifest.runner,
        &host,
        &[(&manifest.user_sid, SANDBOX_RX)],
        &mut guards,
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = runner.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    if format!("{:x}", hash.finalize()) != manifest.runner_sha256 {
        return Err(fail("Provisioned runner content changed"));
    }
    guards.push(runner);
    guards.push(manifest_file);
    let credential = trusted_file(
        &path
            .parent()
            .ok_or_else(|| fail("Missing provisioning directory"))?
            .join(SECRET_FILE),
        &host,
        &[],
        &mut guards,
    )?;
    if credential.metadata()?.len() > 65536 {
        return Err(fail("Oversized credential blob"));
    }
    let invocation_lock = OpenOptions::new()
        .access_mode(GENERIC_READ | GENERIC_WRITE | READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(provisioning_root.join("invocation.lock"))?;
    if !invocation_lock.metadata()?.is_file()
        || invocation_lock.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(fail("Invocation lock is not an ordinary protected file"));
    }
    trusted_acl(invocation_lock.as_raw_handle(), &host, &[])?;
    validate_account(&manifest)?;
    verify_network(&manifest)?;
    // User binding: any interactive session of the provisioning user may launch; the recorded
    // `session_id` is informational only.
    check_user_binding(&manifest.host_sid, &host, current_session()?)?;
    // After every mandatory check above (the user binding included): the optional proxy
    // policy is verified on its own; a problem makes it `NetworkAccess::Unavailable` (a run with
    // approved hosts then fails before the payload, a run without hosts is unaffected), a
    // permit filter changed since setup refuses the launch.
    let network = network::verify_launch(&manifest, &mut guards)?;
    Ok(Provisioning {
        network,
        manifest,
        workspace: pinned_workspace,
        attachment_denied,
        attachment_notes: std::sync::Mutex::new(Vec::new()),
        attachment_secrets: std::sync::Mutex::new(Vec::new()),
        provisioning_root: provisioning_root.to_path_buf(),
        attachment_scan: std::sync::Mutex::new(Vec::new()),
        manifest_digest: format!("{:x}", Sha256::digest(&bytes)),
        credential,
        invocation_lock,
        crash_barrier: CrashBarrier {
            path: provisioning_root.join("incomplete-run.json"),
            marker: std::sync::Mutex::new(None),
        },
        _guards: guards,
    })
}
impl Provisioning {
    /// The owned lock remains held until this Provisioning is dropped after cleanup.
    pub fn try_lock_invocation(&self) -> Result<()> {
        fs2::FileExt::try_lock_exclusive(&self.invocation_lock).map_err(|error| {
            WorkerError::new(
                "sandbox_busy",
                format!("The sandbox is in use: a sandbox run or a sandboxed tool call of another werkWorker session is still running (or the lock cannot be taken): {error}"),
            )
        })
    }
    /// Every admission (each tool call): no walk. A marker a crash left open is compared
    /// first, then the admission waits while any attached folder has unreviewed findings.
    pub fn check_attachments(&self) -> Result<()> {
        attach::admission_check(
            &self.provisioning_root,
            &self.manifest,
            &self.manifest.host_sid,
        )
    }
    /// ONCE per payload, right before it can exist: for EVERY attached folder of the
    /// provisioning, whatever folder this launch is for (all launches share the three sandbox
    /// SIDs, so a run anywhere can write into any attached folder), refuses while findings are
    /// unreviewed, then protects what the user created since the last run: protected
    /// configuration (repository metadata, editor and tool settings) and secret files (see
    /// `windows_attach_scan.rs`; a secret file that cannot be protected, or a folder that
    /// could not be checked for them, is a receipt line, never a refusal), and opens the check
    /// the post-run scan closes. Call while holding the invocation lock with no tree of this
    /// provisioning alive.
    pub fn scan_attachment(&self) -> Result<()> {
        let pre = attach::pre_run_scan(
            &self.provisioning_root,
            &self.manifest,
            &self.manifest.host_sid,
            false,
        )?;
        *self.attachment_notes.lock().unwrap() = pre.notes;
        *self.attachment_secrets.lock().unwrap() = pre.secrets;
        *self.attachment_scan.lock().unwrap() = pre.folders;
        Ok(())
    }
    /// The payload of the last `scan_attachment` never started: the check it opened is closed.
    pub fn abandon_attachment_scan(&self) {
        self.attachment_scan.lock().unwrap().clear();
        if let Err(error) = attach::abandon_pre_run(&self.provisioning_root, &self.manifest) {
            self.attachment_notes.lock().unwrap().push(format!(
                "the check for repository metadata could not be closed: {}",
                error.message
            ));
        }
    }
    /// After the payload's job drained, still under the invocation lock: records what the run
    /// created that the user's own git or editor could run (blocks further launches until
    /// reviewed) and adds it to the receipt lines. Never fails the run: an error is itself
    /// reported as a note.
    pub fn scan_attachment_after_run(&self) {
        // Also with nothing scanned: folders that were away at the pre-run scan and are back
        // are checked, and the marker is closed.
        let folders = self.attachment_scan.lock().unwrap().clone();
        let post = attach::post_run_scan(&self.provisioning_root, &self.manifest, &folders)
        .unwrap_or_else(|error| attach::ScanLines {
            findings: vec![format!(
                "the check for repository metadata created by the sandbox could not be recorded: {}",
                error.message
            )],
            ..Default::default()
        });
        // The findings of both scans come before every note (design 19.3): the receipt keeps a
        // limited number of lines. The secret lines come last.
        let mut notes = self.attachment_notes.lock().unwrap();
        let pre_run = std::mem::take(&mut *notes);
        let secrets = std::mem::take(&mut *self.attachment_secrets.lock().unwrap());
        *notes = post.receipt(pre_run, secrets);
    }
    /// The receipt lines of the last `scan_attachment` (taken once). Secret lines that no
    /// post-run scan has merged yet still come last.
    pub fn take_attachment_notes(&self) -> Vec<String> {
        let mut lines = std::mem::take(&mut *self.attachment_notes.lock().unwrap());
        lines.extend(std::mem::take(
            &mut *self.attachment_secrets.lock().unwrap(),
        ));
        lines
    }
    /// Requires the owned invocation lock. Even a stopped tree remains blocked
    /// after host death until explicit trusted recovery confirms all cleanup.
    pub fn require_confirmed_cleanup(&self) -> Result<()> {
        self.crash_barrier.require_confirmed()
    }
    /// Call while holding the invocation lock, immediately before first spawn.
    pub fn begin_invocation(&self) -> Result<()> {
        self.crash_barrier.begin()
    }
    /// Only the trusted supervisor may call this after confirmed whole-Job drain.
    pub fn confirm_cleanup(&self) -> Result<()> {
        self.crash_barrier.confirm()
    }
    pub fn password(&self) -> Result<SecretPassword> {
        use std::os::windows::fs::FileExt;
        let mut bytes = vec![0u8; self.credential.metadata()?.len() as usize];
        let mut offset = 0;
        while offset < bytes.len() {
            let n = self
                .credential
                .seek_read(&mut bytes[offset..], offset as u64)?;
            if n == 0 {
                return Err(fail("Truncated credential blob"));
            }
            offset += n;
        }
        let input = CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_mut_ptr(),
        };
        let mut output: CRYPT_INTEGER_BLOB = unsafe { zeroed() };
        if unsafe {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } == 0
        {
            return Err(last("Decrypt protected sandbox credential"));
        }
        let memory = Local(output.pbData.cast());
        if output.pbData.is_null() {
            return Err(fail("Empty DPAPI output"));
        }
        let decrypted =
            unsafe { std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
        let result = if decrypted.is_empty() || decrypted.len() > 1024 || decrypted.len() % 2 != 0 {
            Err(fail("Invalid protected credential"))
        } else {
            let mut password: Vec<u16> = decrypted
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_le_bytes(*b))
                .collect();
            if password.contains(&0) {
                Err(fail("Invalid NUL in protected credential"))
            } else {
                password.push(0);
                Ok(SecretPassword(password))
            }
        };
        for byte in decrypted {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        drop(memory);
        result
    }
}
fn directory(path: &Path, sddl: &str) -> Result<()> {
    let sd = descriptor(sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    if unsafe { CreateDirectoryW(wide(path)?.as_ptr(), &attributes) } == 0 {
        return Err(last("Create fresh provisioning directory"));
    }
    Ok(())
}
fn set_acl(path: &Path, sddl: &str) -> Result<()> {
    let sd = descriptor(sddl)?;
    let mut dacl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    let mut owner = null_mut();
    if unsafe { GetSecurityDescriptorOwner(sd.0, &mut owner, &mut defaulted) } == 0 {
        return Err(last("Read setup ACL owner"));
    }
    if unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) } == 0
        || present == 0
    {
        return Err(fail("Invalid setup ACL"));
    }
    status("Set exact setup ACL", unsafe {
        SetNamedSecurityInfoW(
            wide(path)?.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION
                | OWNER_SECURITY_INFORMATION,
            owner,
            null_mut(),
            dacl,
            null(),
        )
    })
}
/// Size for the progress line only, of what the copy takes (without `excludes`); errors and
/// links count as zero.
fn dir_megabytes(root: &Path, excludes: &[String]) -> u64 {
    dir_bytes(root, excludes) >> 20
}

fn dir_bytes(root: &Path, excludes: &[String]) -> u64 {
    let (mut bytes, mut pending) = (0u64, vec![(root.to_path_buf(), PathBuf::new())]);
    while let Some((dir, relative)) = pending.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let below = relative.join(entry.file_name());
            if is_excluded_path(&below, excludes) {
                continue;
            }
            match entry.metadata() {
                Ok(m) if m.is_dir() => pending.push((entry.path(), below)),
                Ok(m) => bytes += m.len(),
                Err(_) => {}
            }
        }
    }
    bytes
}

/// Normalized exclusion pattern: `/` separators, lower case, no leading or trailing slash.
fn normalize_exclude(pattern: &str) -> String {
    pattern
        .replace('\\', "/")
        .trim_matches('/')
        .to_ascii_lowercase()
}

/// Whether `relative` (below the source root) is excluded: an exact relative path (which
/// also excludes everything below it) or a `*.ext` file-name suffix at any depth.
pub fn is_excluded_path(relative: &Path, patterns: &[String]) -> bool {
    let text = relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("/");
    let name = text.rsplit('/').next().unwrap_or_default();
    patterns.iter().any(|pattern| {
        let pattern = normalize_exclude(pattern);
        match pattern.strip_prefix('*') {
            Some(suffix) => !suffix.is_empty() && name.ends_with(suffix),
            None => pattern == text,
        }
    })
}

fn validate_excludes(request: &ProvisionRequest) -> Result<()> {
    for (index, patterns) in &request.toolchain_excludes {
        if *index >= request.toolchain_sources.len()
            || request.installed_toolchain_indices.contains(index)
        {
            return Err(fail(
                "Exclusions name an unknown or in-place toolchain source",
            ));
        }
        for pattern in patterns {
            let normalized = normalize_exclude(pattern);
            let wildcard = normalized.strip_prefix('*');
            let bad = normalized.is_empty()
                || normalized.len() > 260
                || normalized.contains([':', '\0', '"', '?'])
                || normalized
                    .split('/')
                    .any(|part| part == ".." || part == ".")
                || wildcard.is_some_and(|rest| rest.is_empty() || rest.contains(['*', '/']))
                || (wildcard.is_none() && normalized.contains('*'));
            if bad {
                return Err(fail(format!("Invalid toolchain exclusion: {pattern}")));
            }
        }
    }
    Ok(())
}

fn copy_tree(source: &Path, target: &Path) -> Result<()> {
    copy_tree_filtered(source, target, Path::new(""), &[])
}

fn copy_tree_filtered(
    source: &Path,
    target: &Path,
    relative: &Path,
    excludes: &[String],
) -> Result<()> {
    // Open first without following reparse points, and prohibit source writes or
    // replacement while copying. Directory handles stay live throughout recursion.
    let mut input = OpenOptions::new()
        .access_mode(GENERIC_READ | READ_CONTROL)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(source)?;
    let metadata = input.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(fail("Toolchain copies may not contain reparse points"));
    }
    if metadata.is_dir() {
        std::fs::create_dir(target)?;
        for entry in std::fs::read_dir(source)? {
            let entry = entry?;
            let below = relative.join(entry.file_name());
            if is_excluded_path(&below, excludes) {
                continue;
            }
            copy_tree_filtered(
                &entry.path(),
                &target.join(entry.file_name()),
                &below,
                excludes,
            )?;
        }
    } else if metadata.is_file() {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target)?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
    } else {
        return Err(fail("Unsupported toolchain entry"));
    }
    Ok(())
}
fn install_network(manifest: &mut ProvisionManifest) -> Result<()> {
    let engine = Engine::open()?;
    status("Begin network policy transaction", unsafe {
        FwpmTransactionBegin0(engine.0, 0)
    })?;
    let result = (|| {
        let name = wide(network_object_name(&manifest.username))?;
        let key = guid(&manifest.network_sublayer_key)?;
        let sd = descriptor(&format!(
            "O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;{})",
            manifest.host_sid
        ))?;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_ptr().cast_mut(),
                description: null_mut(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: null_mut(),
            providerData: FWP_BYTE_BLOB {
                size: 0,
                data: null_mut(),
            },
            weight: u16::MAX,
        };
        status("Install persistent network sublayer", unsafe {
            FwpmSubLayerAdd0(engine.0, &sublayer, sd.0)
        })?;
        let user = user_condition(manifest, ConditionKind::Deny)?;
        let mut blob = FWP_BYTE_BLOB {
            size: unsafe { GetSecurityDescriptorLength(user.0) },
            data: user.0.cast(),
        };
        let mut condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_USER_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { sd: &mut blob },
            },
        };
        for (filter_key, (layer, condition_key)) in
            manifest.network_filter_keys.iter().zip(DENY_FILTERS)
        {
            condition.fieldKey = condition_key;
            let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
            filter.filterKey = guid(filter_key)?;
            filter.displayData.name = name.as_ptr().cast_mut();
            filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
            filter.layerKey = layer;
            filter.subLayerKey = key;
            filter.weight.r#type = FWP_UINT8;
            filter.weight.Anonymous.uint8 = 15;
            filter.numFilterConditions = 1;
            filter.filterCondition = &mut condition;
            filter.action.r#type = FWP_ACTION_BLOCK;
            status("Install persistent account network deny", unsafe {
                FwpmFilterAdd0(engine.0, &filter, sd.0, null_mut())
            })?;
        }
        // Optional proxy permits: same sublayer and transaction, so a failure leaves neither.
        if let Some(proxy) = &manifest.network_proxy {
            network::add_permits(
                &mut network::WfpStore(&engine),
                manifest,
                proxy,
                &expected_conditions(manifest)?.as_ref(),
            )?;
        }
        status("Commit account network deny", unsafe {
            FwpmTransactionCommit0(engine.0)
        })
    })();
    if result.is_err() {
        unsafe {
            FwpmTransactionAbort0(engine.0);
        }
    }
    result?;
    // The requested weight is a preference, not an Add/Get invariant. Capture
    // BFE's effective assignment only during explicit administrator setup;
    // ordinary launch must match this exact protected receipt without repair.
    // https://learn.microsoft.com/en-us/windows/win32/fwp/installing-a-provider
    manifest.network_sublayer_weight =
        network_sublayer_weight(&engine, guid(&manifest.network_sublayer_key)?)?;
    verify_network(manifest)?;
    if let Some(proxy) = &manifest.network_proxy {
        // The exemption is a separate system list, so it follows the committed filters. A
        // failure here is recoverable: the recovery record already names the filters and
        // `--deprovision` removes the exemption only if it is present.
        progress("Adding the loopback exemption for the sandbox package...");
        network::add_exemption(&mut network::SystemExemptions, &manifest.appcontainer_sid)?;
        network::verify_policy(
            &mut network::WfpStore(&engine),
            &mut network::SystemExemptions,
            manifest,
            proxy,
            &expected_conditions(manifest)?.as_ref(),
        )?;
    }
    Ok(())
}
fn enable_account(username: &str, enabled: bool) -> Result<()> {
    let flags = USER_INFO_1008 {
        usri1008_flags: UF_NORMAL_ACCOUNT
            | UF_SCRIPT
            | UF_DONT_EXPIRE_PASSWD
            | if enabled { 0 } else { UF_ACCOUNTDISABLE },
    };
    status("Set sandbox account enabled state", unsafe {
        NetUserSetInfo(
            null(),
            wide(username)?.as_ptr(),
            1008,
            (&flags as *const USER_INFO_1008).cast(),
            null_mut(),
        )
    })
}
/// Read-only preflight for a proposed machine-installed toolchain. Provisioning
/// and each runtime admission repeat this inspection while holding the handles.
pub fn inspect_installed_toolchain(path: &Path) -> Result<String> {
    installed_toolchain::pin(path, &mut Vec::new())
}

/// Writes or replaces the recovery record `provisioning.pending`. It is written
/// as soon as the account and writer group exist (placeholders for what is not
/// yet known) so `--deprovision` can always find every object; `load` never
/// reads it. The final rename to `provisioning.json` stays the only receipt.
fn write_pending(root: &Path, manifest: &ProvisionManifest, trusted: &str) -> Result<PathBuf> {
    let pending = root.join("provisioning.pending");
    let bytes = serde_json::to_vec_pretty(manifest).map_err(|e| fail(e.to_string()))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&pending)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    set_acl(&pending, trusted)?;
    Ok(pending)
}

/// Explicit administrator operation. The account stays disabled until all assets
/// and persistent network denies are ready. A failed setup retains a disabled
/// account and protected diagnostics; no failed receipt can pass `load`.
pub fn provision(request: ProvisionRequest) -> Result<PathBuf> {
    require_administrator()?;
    let session_id = current_session()?;
    let host = parse_sid(&request.host_sid)?;
    drop(host);
    if request.host_sid == ADMIN || request.host_sid == SYSTEM {
        return Err(fail(
            "Setup requires the individual unelevated host user's SID",
        ));
    }
    if request.provisioning_root.exists() || request.workspace.exists() {
        return Err(fail("Provisioning root and workspace must both be new"));
    }
    let mut guards = Vec::new();
    for path in [&request.provisioning_root, &request.workspace] {
        pin_chain(
            path.parent()
                .ok_or_else(|| fail("Setup path has no parent"))?,
            &mut guards,
        )?;
    }
    let source_runner = pin_chain(&request.runner_source, &mut guards)?;
    if !source_runner.is_file() {
        return Err(fail("Runner source must be a native executable file"));
    }
    for source in &request.toolchain_sources {
        pin_chain(source, &mut guards)?;
    }
    validate_excludes(&request)?;
    // Optional proxy network: validated before anything is created.
    let network_ca = match (&request.network_proxy_ports, &request.network_ca_bundle) {
        (None, None) => None,
        (Some(ports), Some(bundle)) => {
            ports.validate()?;
            Some(network::read_ca_bundle(bundle)?)
        }
        _ => {
            return Err(fail(
                "Network option needs both a port range and a CA bundle, or neither",
            ));
        }
    };
    let mut installed_toolchain_hashes = BTreeMap::new();
    for &index in &request.installed_toolchain_indices {
        let root = request
            .toolchain_sources
            .get(index)
            .ok_or_else(|| fail("Invalid installed toolchain index"))?;
        if installed_toolchain_hashes.contains_key(&index) {
            return Err(fail("Duplicate installed toolchain index"));
        }
        installed_toolchain_hashes.insert(index, installed_toolchain::pin(root, &mut guards)?);
    }
    let trusted = format!(
        "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})",
        request.host_sid
    );
    directory(&request.provisioning_root, &trusted)?;
    let username = format!("wwbox_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let mut random = [0u8; 48];
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            random.as_mut_ptr(),
            random.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } < 0
    {
        return Err(last("Generate sandbox password"));
    }
    let mut password = SecretPassword(
        "Ww!9"
            .encode_utf16()
            .chain(random.iter().map(|b| b'a' as u16 + (b % 26) as u16))
            .chain([0])
            .collect(),
    );
    random.fill(0);
    let name = wide(&username)?;
    let comment = wide(
        "werkWorker dedicated offline sandbox account; managed by explicit administrator setup",
    )?;
    let info = USER_INFO_1 {
        usri1_name: name.as_ptr().cast_mut(),
        usri1_password: password.0.as_mut_ptr(),
        usri1_priv: USER_PRIV_USER,
        usri1_flags: UF_NORMAL_ACCOUNT | UF_SCRIPT | UF_ACCOUNTDISABLE | UF_DONT_EXPIRE_PASSWD,
        usri1_comment: comment.as_ptr().cast_mut(),
        ..unsafe { zeroed() }
    };
    progress("Creating the sandbox account...");
    status("Create disabled sandbox account", unsafe {
        NetUserAdd(null(), 1, (&info as *const USER_INFO_1).cast(), null_mut())
    })?;
    let mut writer_created = None;
    let mut profile_created = None;
    let result = (|| {
        let user_sid = account_sid(&username)?;
        let appcontainer_sid = appcontainer::package_sid(&user_sid)?;
        let writer = appcontainer::WriterGroup::create(&username)?;
        let writer_sid = writer.sid.clone();
        writer_created = Some(writer);
        add_standard_user_membership(&user_sid)?;
        // Recovery record first: everything created so far (and the network
        // policy keys installed later) is findable by `--deprovision` even if the
        // profile, toolchain copy or WFP install below fails or the process dies.
        let mut manifest = ProvisionManifest {
            schema_version: if request.network_proxy_ports.is_some() {
                NETWORK_SCHEMA
            } else {
                SCHEMA
            },
            host_sid: request.host_sid.clone(),
            username: username.clone(),
            user_sid: user_sid.clone(),
            appcontainer_sid: appcontainer_sid.clone(),
            writer_sid: writer_sid.clone(),
            workspace: request.workspace.clone(),
            private_temp: PathBuf::new(),
            runner: PathBuf::new(),
            runner_sha256: String::new(),
            toolchain_roots: Vec::new(),
            installed_toolchain_hashes: BTreeMap::new(),
            toolchain_environment: BTreeMap::new(),
            network_sublayer_key: uuid::Uuid::new_v4().to_string(),
            network_sublayer_weight: u16::MAX,
            network_filter_keys: (0..DENY_FILTERS.len())
                .map(|_| uuid::Uuid::new_v4().to_string())
                .collect(),
            session_id,
            credential_file: SECRET_FILE.into(),
            attachments: Vec::new(),
            network_proxy: request
                .network_proxy_ports
                .map(|ports| NetworkProxyManifest {
                    ports,
                    permit_filter_keys: network::PermitLayer::ALL
                        .iter()
                        .map(|_| uuid::Uuid::new_v4().to_string())
                        .collect(),
                    loopback_exempt: true,
                    tree: PathBuf::new(),
                    ca_bundle_sha256: String::new(),
                }),
        };
        let pending = write_pending(&request.provisioning_root, &manifest, &trusted)?;
        let profile = appcontainer::FreshProfile::create(&username, &user_sid)?;
        let private_temp = profile.private_temp(&user_sid)?;
        profile_created = Some(profile);
        let writable = format!(
            "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})(A;OICI;0x1301bf;;;{user_sid})(A;OICI;0x1301bf;;;{appcontainer_sid})(A;OICI;0x1301bf;;;{writer_sid})S:(ML;OICI;NW;;;LW)",
            request.host_sid
        );
        directory(&request.workspace, &writable)?;

        let runner = request.provisioning_root.join("ww-windows-runner.exe");
        copy_tree(&source_runner, &runner)?;
        let runner_sha256 = format!("{:x}", Sha256::digest(std::fs::read(&runner)?));
        // The trusted runner must be executable by the account; separate file ACL
        // keeps credential/manifest inaccessible and blocks runner modification.
        let executable = format!(
            "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})(A;OICI;FRFX;;;{user_sid})",
            request.host_sid
        );
        set_acl(&runner, &executable)?;
        let toolchain_dir = request.provisioning_root.join("toolchains");
        directory(&toolchain_dir, &trusted)?;
        let mut toolchain_roots = Vec::new();
        for (index, source) in request.toolchain_sources.iter().enumerate() {
            if installed_toolchain_hashes.contains_key(&index) {
                toolchain_roots.push(source.clone());
                continue;
            }
            let target = toolchain_dir.join(index.to_string());
            progress(format!(
                "Copying toolchain {}/{} ({}, {} MB)...",
                index + 1,
                request.toolchain_sources.len(),
                source.file_name().unwrap_or_default().to_string_lossy(),
                dir_megabytes(
                    source,
                    request
                        .toolchain_excludes
                        .get(&index)
                        .map_or(&[][..], Vec::as_slice)
                )
            ));
            copy_tree_filtered(
                source,
                &target,
                Path::new(""),
                request
                    .toolchain_excludes
                    .get(&index)
                    .map_or(&[][..], Vec::as_slice),
            )?;
            let package_rx = format!("{executable}(A;OICI;FRFX;;;{appcontainer_sid})");
            set_acl(&target, &package_rx)?;
            toolchain_roots.push(target);
        }
        let mut environment = request.toolchain_environment.clone();
        for value in environment.values_mut() {
            *value = value
                .replace("{workspace}", &request.workspace.to_string_lossy())
                .replace("{temp}", &private_temp.to_string_lossy());
            for (index, root) in toolchain_roots.iter().enumerate() {
                *value = value.replace(&format!("{{toolchain{index}}}"), &root.to_string_lossy());
            }
        }
        // Optional network tree: the CA bundle and a copy of the runner that serves as the
        // network probe. Read-only for the account and the package like any toolchain, and
        // listed as the last toolchain root so launch pins and verifies it the same way.
        if let (Some((ca_bytes, ca_sha)), Some(proxy)) =
            (&network_ca, manifest.network_proxy.as_mut())
        {
            let tree = toolchain_dir.join(network::NET_TREE);
            directory(&tree, &trusted)?;
            std::fs::write(tree.join(network::CA_BUNDLE_FILE), ca_bytes)?;
            copy_tree(&source_runner, &tree.join(network::PROBE_FILE))?;
            set_acl(
                &tree,
                &format!("{executable}(A;OICI;FRFX;;;{appcontainer_sid})"),
            )?;
            toolchain_roots.push(tree.clone());
            proxy.tree = tree;
            proxy.ca_bundle_sha256 = ca_sha.clone();
        }
        manifest.private_temp = private_temp;
        manifest.runner = runner;
        manifest.runner_sha256 = runner_sha256;
        manifest.toolchain_roots = toolchain_roots;
        manifest.installed_toolchain_hashes = installed_toolchain_hashes.clone();
        manifest.toolchain_environment = environment;
        validate_environment(
            &manifest.toolchain_environment,
            &manifest.toolchain_roots,
            &manifest.private_temp,
        )?;
        let mut plaintext: Vec<u8> = password.0[..password.0.len() - 1]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let input = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_mut_ptr(),
        };
        let mut output: CRYPT_INTEGER_BLOB = unsafe { zeroed() };
        let encrypted = unsafe {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        for byte in &mut plaintext {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        if encrypted == 0 {
            return Err(last("Protect sandbox credential"));
        }
        let memory = Local(output.pbData.cast());
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(request.provisioning_root.join(SECRET_FILE))?
            .write_all(unsafe {
                std::slice::from_raw_parts(output.pbData, output.cbData as usize)
            })?;
        drop(memory);
        progress("Installing network filters...");
        install_network(&mut manifest)?;
        let lock_path = request.provisioning_root.join("invocation.lock");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)?
            .sync_all()?;
        set_acl(&lock_path, &trusted)?;
        let path = request.provisioning_root.join("provisioning.json");
        // Complete the early recovery record (weight and paths are known now).
        write_pending(&request.provisioning_root, &manifest, &trusted)?;
        set_acl(&request.provisioning_root.join(SECRET_FILE), &trusted)?;
        enable_account(&username, true)?;
        validate_account(&manifest)?;
        appcontainer::verify_writer(&username, &manifest.writer_sid)?;
        appcontainer::run_setup(&manifest, &password)?;
        let profile = profile_created
            .as_ref()
            .ok_or_else(|| fail("Missing newly created profile"))?;
        profile.bind_private_temp(&manifest, &writable)?;
        progress("Verifying and finishing...");
        std::fs::rename(&pending, &path)?;
        Ok(path)
    })();
    if let Err(error) = result {
        let disabled = enable_account(&username, false);
        let profile_cleanup = if disabled.is_ok() {
            profile_created
                .as_ref()
                .map(|profile| profile.rollback())
                .transpose()
        } else {
            Err(fail(
                "Retained new profile because account disable was not confirmed",
            ))
        };
        let writer_cleanup = writer_created
            .as_ref()
            .map(|writer| writer.rollback())
            .transpose();
        return Err(fail(format!(
            "Provisioning incomplete for {username}; retained root {} with its recovery record provisioning.pending. Run `ww-windows-provision --deprovision {}` (elevated) to remove whatever remains: account, write group, profile, network policy and the root. Account disable result: {}. New profile cleanup: {profile_cleanup:?}. Writer group cleanup: {writer_cleanup:?}. {error}",
            request.provisioning_root.display(),
            request.provisioning_root.display(),
            if disabled.is_ok() {
                "confirmed"
            } else {
                "FAILED; administrator cleanup required"
            }
        )));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKAGE: &str = "S-1-15-2-1-2-3-4-5-6-7";

    #[test]
    fn copy_progress_size_leaves_out_the_excludes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("Lib/site-packages")).unwrap();
        std::fs::write(dir.path().join("python.exe"), vec![0u8; 100]).unwrap();
        std::fs::write(
            dir.path().join("Lib/site-packages/big.bin"),
            vec![0u8; 5000],
        )
        .unwrap();
        std::fs::write(dir.path().join("Lib/x.pyc"), vec![0u8; 700]).unwrap();
        assert_eq!(dir_bytes(dir.path(), &[]), 5800);
        let excludes = vec!["Lib/site-packages".to_owned(), "*.pyc".to_owned()];
        assert_eq!(dir_bytes(dir.path(), &excludes), 100);
    }

    fn schema_manifest(schema: u32) -> ProvisionManifest {
        ProvisionManifest {
            schema_version: schema,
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

    #[test]
    fn condition_bytes_follow_the_manifest_schema_and_kind_exactly() {
        let user = "S-1-5-21-1-2-3-1001";
        let writer = "S-1-5-21-1-2-3-1002";
        let bytes = |sddl: String| {
            let sd = descriptor(&sddl).unwrap();
            let size = unsafe { GetSecurityDescriptorLength(sd.0) } as usize;
            unsafe { std::slice::from_raw_parts(sd.0.cast::<u8>(), size) }.to_vec()
        };
        let old = bytes(format!("D:(A;;0x1;;;{user})"));
        let deny = bytes(format!(
            "D:(A;;0x1;;;{user})(A;;0x1;;;AC)(A;;0x1;;;S-1-15-2-2)(A;;0x1;;;{writer})"
        ));
        let permit = bytes(format!(
            "D:(A;;0x1;;;{user})(A;;0x1;;;{PACKAGE})(A;;0x1;;;{writer})"
        ));
        assert!(old != deny && old != permit && deny != permit);
        for schema in [5, 6, 7] {
            let m = schema_manifest(schema);
            for kind in [ConditionKind::Deny, ConditionKind::Permit] {
                assert_eq!(expected_condition_bytes(&m, kind).unwrap(), old, "{schema}");
            }
        }
        for schema in [
            GIT_OLD_SCHEMA,
            CRASH_OLD_SCHEMA,
            CONSOLE_POLICY_OLD_SCHEMA,
            SCHEMA,
            GIT_OLD_NETWORK_SCHEMA,
            CRASH_OLD_NETWORK_SCHEMA,
            PROXY_AUTH_OLD_NETWORK_SCHEMA,
            CONSOLE_POLICY_OLD_NETWORK_SCHEMA,
            NETWORK_SCHEMA,
        ] {
            let m = schema_manifest(schema);
            let kind = |k| expected_condition_bytes(&m, k).unwrap();
            assert_eq!(kind(ConditionKind::Deny), deny, "schema {schema}");
            assert_eq!(kind(ConditionKind::Permit), permit, "schema {schema}");
            // The permit is bound to exactly this package; the deny is not (any package).
            let mut other = m.clone();
            other.appcontainer_sid = "S-1-15-2-9-9-9-9-9-9-9".into();
            assert_eq!(
                expected_condition_bytes(&other, ConditionKind::Deny).unwrap(),
                deny
            );
            assert_ne!(
                expected_condition_bytes(&other, ConditionKind::Permit).unwrap(),
                permit
            );
            // Another account never yields the same bytes.
            let mut stranger = m.clone();
            stranger.user_sid = "S-1-5-21-1-2-3-4001".into();
            assert_ne!(
                expected_condition_bytes(&stranger, ConditionKind::Deny).unwrap(),
                deny
            );
        }
        assert_eq!(
            (
                SCHEMA,
                NETWORK_SCHEMA,
                LEGACY_NETWORK_SCHEMA,
                UDP_PROBE_OLD_SCHEMA
            ),
            (17, 18, 9, 10)
        );
        assert_eq!((GIT_OLD_SCHEMA, GIT_OLD_NETWORK_SCHEMA), (8, 11));
        assert_eq!((CRASH_OLD_SCHEMA, CRASH_OLD_NETWORK_SCHEMA), (12, 13));
        assert_eq!(PROXY_AUTH_OLD_NETWORK_SCHEMA, 15);
        assert_eq!(
            (CONSOLE_POLICY_OLD_SCHEMA, CONSOLE_POLICY_OLD_NETWORK_SCHEMA),
            (14, 16)
        );
    }

    #[test]
    fn schemas_14_and_16_are_refused_with_the_console_reason_and_17_and_18_launch() {
        for (schema, networked) in [
            (CONSOLE_POLICY_OLD_SCHEMA, false),
            (CONSOLE_POLICY_OLD_NETWORK_SCHEMA, true),
        ] {
            let mut old = schema_manifest(schema);
            if networked {
                old.network_proxy = Some(NetworkProxyManifest {
                    ports: ProxyPorts {
                        start: 60080,
                        end: 60089,
                    },
                    permit_filter_keys: Vec::new(),
                    loopback_exempt: true,
                    tree: PathBuf::new(),
                    ca_bundle_sha256: String::new(),
                });
            }
            let error = check_schema(&old).unwrap_err();
            assert_eq!(error.code, "sandbox_reprovision_required");
            assert!(
                error.message.contains(&format!("schema {schema}")),
                "{}",
                error.message
            );
            assert!(
                error.message.contains("single-process limit"),
                "{}",
                error.message
            );
            assert!(error.message.contains("ww sandbox remove"));
            assert_eq!(
                error.message.contains("ww sandbox setup --network"),
                networked
            );
            assert!(!schema_launches(schema));
        }
        assert!(schema_launches(17) && schema_launches(18));
        check_schema(&schema_manifest(SCHEMA)).unwrap();
        check_schema(&schema_manifest(NETWORK_SCHEMA)).unwrap();
    }

    #[test]
    fn network_schema_15_is_refused_with_its_own_reason_and_18_launches() {
        let mut old = schema_manifest(PROXY_AUTH_OLD_NETWORK_SCHEMA);
        old.network_proxy = Some(NetworkProxyManifest {
            ports: ProxyPorts {
                start: 60080,
                end: 60089,
            },
            permit_filter_keys: Vec::new(),
            loopback_exempt: true,
            tree: PathBuf::new(),
            ca_bundle_sha256: String::new(),
        });
        let error = check_schema(&old).unwrap_err();
        assert_eq!(error.code, "sandbox_reprovision_required");
        assert!(error.message.contains("schema 15"), "{}", error.message);
        assert!(
            error.message.contains("git proxy setting"),
            "{}",
            error.message
        );
        assert!(error.message.contains("ww sandbox remove"));
        assert!(error.message.contains("ww sandbox setup --network"));
        assert!(!schema_launches(PROXY_AUTH_OLD_NETWORK_SCHEMA));
        assert!(schema_launches(SCHEMA) && schema_launches(NETWORK_SCHEMA));
        check_schema(&schema_manifest(NETWORK_SCHEMA)).unwrap();
        check_schema(&schema_manifest(SCHEMA)).unwrap();
    }

    #[test]
    fn older_schemas_are_refused_at_launch_with_the_reprovision_code() {
        for schema in [5, 6, 7] {
            let error = check_schema(&schema_manifest(schema)).unwrap_err();
            assert_eq!(
                error.code, "sandbox_reprovision_required",
                "schema {schema}"
            );
            assert!(
                error.message.contains("ww sandbox remove"),
                "{}",
                error.message
            );
            assert!(
                error.message.contains("ww sandbox setup"),
                "{}",
                error.message
            );
            assert!(!error.message.contains("--network"));
        }
        let mut networked = schema_manifest(7);
        networked.network_proxy = Some(NetworkProxyManifest {
            ports: ProxyPorts {
                start: 60080,
                end: 60089,
            },
            permit_filter_keys: Vec::new(),
            loopback_exempt: true,
            tree: PathBuf::new(),
            ca_bundle_sha256: String::new(),
        });
        let networked_proxy = networked.network_proxy.clone().unwrap();
        let error = check_schema(&networked).unwrap_err();
        assert_eq!(error.code, "sandbox_reprovision_required");
        assert!(
            error.message.contains("setup --network"),
            "{}",
            error.message
        );
        // Current schemas pass; unknown ones keep failing with the plain identity error.
        check_schema(&schema_manifest(SCHEMA)).unwrap();
        check_schema(&schema_manifest(NETWORK_SCHEMA)).unwrap();
        // Network schema 9: its proxy permit never matched, so it is refused with its own text.
        let mut legacy = schema_manifest(LEGACY_NETWORK_SCHEMA);
        legacy.network_proxy = networked.network_proxy.clone();
        let error = check_schema(&legacy).unwrap_err();
        assert_eq!(error.code, "sandbox_reprovision_required");
        for needle in [
            "schema 9",
            "proxy permit never allowed the connection",
            "ww sandbox remove",
            "ww sandbox setup --network",
        ] {
            assert!(
                error.message.contains(needle),
                "{needle}: {}",
                error.message
            );
        }
        assert!(
            !error.message.contains("app container"),
            "{}",
            error.message
        );
        // The guide's cause is schema-neutral, so it never contradicts the schema-9 details.
        let rendered = crate::error_guide::render_error(&error);
        assert!(!rendered.contains("did not cover"), "{rendered}");
        assert!(
            rendered.contains("proxy permit never allowed"),
            "{rendered}"
        );
        // Network schema 10: same filters as 11, but its network self-check treated blocked UDP
        // as a leak, so it is refused with its own text.
        let mut old_probe = schema_manifest(UDP_PROBE_OLD_SCHEMA);
        old_probe.network_proxy = networked.network_proxy.clone();
        let error = check_schema(&old_probe).unwrap_err();
        assert_eq!(error.code, "sandbox_reprovision_required");
        for needle in [
            "schema 10",
            "network self-check treated blocked UDP as a leak",
            "its network option never connected",
            "ww sandbox remove",
            "it detaches attached folders itself",
            "ww sandbox setup --network",
        ] {
            assert!(
                error.message.contains(needle),
                "{needle}: {}",
                error.message
            );
        }
        assert!(
            !error.message.contains("app container"),
            "{}",
            error.message
        );
        assert!(!error.message.contains("proxy permit"), "{}", error.message);
        let rendered = crate::error_guide::render_error(&error);
        assert!(rendered.contains("treated blocked UDP"), "{rendered}");
        assert!(!rendered.contains("did not cover"), "{rendered}");
        // Schema 9 keeps its own text, not the schema-10 one.
        assert!(!error.message.contains("never allowed"));
        // Schemas 8 and 11 carry a runner that cannot pass git settings: their own text, and the
        // `--network` hint only when the provisioning has the network option.
        for (schema, networked) in [(GIT_OLD_SCHEMA, false), (GIT_OLD_NETWORK_SCHEMA, true)] {
            let mut old = schema_manifest(schema);
            old.network_proxy = networked.then(|| networked_proxy.clone());
            let error = check_schema(&old).unwrap_err();
            assert_eq!(error.code, "sandbox_reprovision_required", "{schema}");
            for needle in [
                format!("schema {schema}"),
                "runner cannot pass git settings".to_string(),
                "git in attached folders fails".to_string(),
                "ww sandbox remove".to_string(),
                "it detaches attached folders itself".to_string(),
                "ww sandbox setup".to_string(),
            ] {
                assert!(
                    error.message.contains(&needle),
                    "{needle}: {}",
                    error.message
                );
            }
            assert_eq!(error.message.contains("--network"), networked, "{schema}");
            assert!(!error.message.contains("Unapproved"), "{}", error.message);
            assert!(!error.message.contains("app container"));
            assert!(!error.message.contains("UDP"));
            let rendered = crate::error_guide::render_error(&error);
            assert!(!rendered.contains("did not cover"), "{rendered}");
            assert!(!schema_launches(schema));
        }
        // Schemas 12 and 13 carry a runner whose payload crash opens an error dialog.
        for (schema, networked) in [(CRASH_OLD_SCHEMA, false), (CRASH_OLD_NETWORK_SCHEMA, true)] {
            let mut old = schema_manifest(schema);
            old.network_proxy = networked.then(|| networked_proxy.clone());
            let error = check_schema(&old).unwrap_err();
            assert_eq!(error.code, "sandbox_reprovision_required", "{schema}");
            for needle in [
                format!("schema {schema}"),
                "lets a crashing program open an error dialog on your desktop".to_string(),
                "ww sandbox remove".to_string(),
                "it detaches attached folders itself".to_string(),
                "ww sandbox setup".to_string(),
            ] {
                assert!(
                    error.message.contains(&needle),
                    "{needle}: {}",
                    error.message
                );
            }
            assert_eq!(error.message.contains("--network"), networked, "{schema}");
            assert!(!error.message.contains("git settings"), "{}", error.message);
            assert!(!error.message.contains("UDP"));
            assert!(!schema_launches(schema));
        }
        assert!(schema_launches(SCHEMA) && schema_launches(NETWORK_SCHEMA));
        for schema in [0, 4, NETWORK_SCHEMA + 1] {
            let error = check_schema(&schema_manifest(schema)).unwrap_err();
            assert_eq!(error.code, "sandbox_unavailable");
        }
        assert!(crate::error_guide::known_codes().any(|c| c == "sandbox_reprovision_required"));
    }

    #[test]
    fn user_binding_accepts_the_same_user_from_any_interactive_session() {
        let me = "S-1-5-21-1-2-3-1001";
        for session in [1, 2, 7, 65] {
            check_user_binding(me, me, session).unwrap();
        }
    }

    #[test]
    fn user_binding_refuses_another_user_and_session_zero() {
        let me = "S-1-5-21-1-2-3-1001";
        for other in ["S-1-5-21-1-2-3-1002", "S-1-5-18", "S-1-5-32-544", ""] {
            let error = check_user_binding(other, me, 1).unwrap_err().to_string();
            assert!(error.contains("different Windows user"), "{error}");
        }
        let error = check_user_binding(me, me, 0).unwrap_err().to_string();
        assert!(error.contains("interactive session"), "{error}");
    }

    #[test]
    fn toolchain_inputs_and_cargo_home_use_separate_roots() {
        let toolchains = [
            PathBuf::from(r"C:\runtime\rust"),
            PathBuf::from(r"C:\runtime\vc"),
        ];
        let temp = Path::new(r"C:\profiles\run\temp");
        let check = |name: &str, value: &str| {
            validate_environment(
                &BTreeMap::from([(name.to_owned(), value.to_owned())]),
                &toolchains,
                temp,
            )
        };
        assert!(check("PATH", r"C:\runtime\rust\bin;C:\runtime\vc\bin").is_ok());
        assert!(check("RUSTC", r"C:\runtime\rust\bin\rustc.exe").is_ok());
        // The offline flag is set by the host at launch, never provisioned or user supplied.
        assert!(check("CARGO_NET_OFFLINE", "true").is_err());
        assert!(is_approved_payload_environment_key("CARGO_NET_OFFLINE"));
        assert!(!is_toolchain_environment_key("CARGO_NET_OFFLINE"));
        let linker = |value: &str| check(LINKER_ENVIRONMENT_KEY, value);
        assert!(linker(r"C:\runtime\vc\link.exe").is_ok());
        assert!(linker(r"C:\runtime\vc\LINK.EXE").is_ok());
        for value in [
            r"C:\workspace\link.exe",
            r"C:\runtime\vc\cl.exe",
            r"C:\runtime\vc\link.exe.bak",
            r"link.exe",
            r"runtime\vc\link.exe",
            r"C:\runtime\vc\..\link.exe",
            r"C:\runtime\vc\link.exe;C:\runtime\rust\link.exe",
            r"C:\runtime\vc2\link.exe",
        ] {
            assert!(linker(value).is_err(), "{value}");
        }
        assert!(check("CARGO_HOME", r"C:\profiles\run\temp\cargo").is_ok());
        for (name, value) in [
            ("PATH", r"C:\workspace\bin"),
            ("PATH", r"C:\runtime\vc\bin;C:\profiles\run\temp"),
            ("PATH", r"C:\runtime\vc\bin;"),
            ("LIB", r"C:\runtime\vc2\lib"),
            ("LIBPATH", r"C:\runtime\vc\..\lib"),
            ("INCLUDE", r"C:\runtime\vc\.. \include"),
            ("RUSTUP_HOME", r"C:\profiles\run\temp\rustup"),
            ("RUSTC", r"C:\runtime\vc\rustc.exe:other"),
            (
                "RUSTC",
                r"C:\runtime\rust\rustc.exe;C:\runtime\vc\other.exe",
            ),
            ("CARGO_HOME", r"C:\runtime\rust\cargo"),
            ("CARGO_HOME", r"C:\workspace\cargo"),
            ("CARGO_HOME", r"C:\profiles\run\temp\other"),
            (
                "CARGO_HOME",
                r"C:\profiles\run\temp\cargo;C:\profiles\run\temp\other",
            ),
        ] {
            assert!(check(name, value).is_err(), "{name}={value}");
        }
    }

    #[test]
    fn pending_record_is_written_early_and_never_loadable() {
        let directory = tempfile::tempdir().unwrap();
        let host = current_sid().unwrap();
        let manifest = ProvisionManifest {
            schema_version: SCHEMA,
            host_sid: host.clone(),
            username: "wwbox_0123456789ab".into(),
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            writer_sid: "S-1-5-21-1-2-3-1002".into(),
            appcontainer_sid: "S-1-15-2-1".into(),
            workspace: directory.path().join("ws"),
            private_temp: PathBuf::new(),
            runner: PathBuf::new(),
            runner_sha256: String::new(),
            toolchain_roots: Vec::new(),
            installed_toolchain_hashes: BTreeMap::new(),
            toolchain_environment: BTreeMap::new(),
            network_sublayer_key: uuid::Uuid::new_v4().to_string(),
            network_sublayer_weight: u16::MAX,
            network_filter_keys: DENY_FILTERS
                .iter()
                .map(|_| uuid::Uuid::new_v4().to_string())
                .collect(),
            session_id: 1,
            credential_file: SECRET_FILE.into(),
            attachments: Vec::new(),
            network_proxy: None,
        };
        let sddl = format!("O:{host}D:P(A;OICI;FA;;;{host})");
        // Written before any toolchain copy or network install; rewritten later.
        let pending = write_pending(directory.path(), &manifest, &sddl).unwrap();
        assert_eq!(pending.file_name().unwrap(), "provisioning.pending");
        let mut later = manifest.clone();
        later.network_sublayer_weight = 7;
        later.runner_sha256 = "abc".into();
        write_pending(directory.path(), &later, &sddl).unwrap();
        let read: ProvisionManifest =
            serde_json::from_slice(&std::fs::read(&pending).unwrap()).unwrap();
        assert_eq!(read.network_sublayer_weight, 7);
        assert_eq!(read.network_filter_keys, manifest.network_filter_keys);
        assert!(!directory.path().join("provisioning.json").exists());
        let error = load(&pending, &manifest.workspace).err().unwrap();
        assert!(error.to_string().contains("incomplete"), "{error}");
    }

    #[test]
    fn exclusions_match_exact_paths_and_suffixes_and_reject_escapes() {
        let patterns = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let rules = patterns(&["share", "Lib\\rustlib\\src", "*.PDB"]);
        for (path, expected) in [
            ("share", true),
            ("SHARE", true),
            ("lib/rustlib/src", true),
            ("bin/rustc.pdb", true),
            ("share/doc", false), // children are skipped with their parent, never visited
            ("lib/rustlib/x86_64-pc-windows-msvc", false),
            ("bin/rustc.exe", false),
            ("lib/rustlib/srcx", false),
        ] {
            assert_eq!(
                is_excluded_path(Path::new(path), &rules),
                expected,
                "{path}"
            );
        }
        let request = |excludes: BTreeMap<usize, Vec<String>>| ProvisionRequest {
            provisioning_root: PathBuf::new(),
            workspace: PathBuf::new(),
            runner_source: PathBuf::new(),
            host_sid: String::new(),
            toolchain_sources: vec![PathBuf::from("a")],
            installed_toolchain_indices: Vec::new(),
            toolchain_environment: BTreeMap::new(),
            toolchain_excludes: excludes,
            network_proxy_ports: None,
            network_ca_bundle: None,
        };
        assert!(validate_excludes(&request(BTreeMap::from([(0, rules)]))).is_ok());
        for bad in [
            "", "..\\x", "a/../b", "C:\\x", "*", "*.a*", "a*b", "x:y", ".",
        ] {
            let excludes = BTreeMap::from([(0, vec![bad.to_owned()])]);
            assert!(validate_excludes(&request(excludes)).is_err(), "{bad}");
        }
        // An index without a source is refused.
        assert!(validate_excludes(&request(BTreeMap::from([(1, vec!["x".into()])]))).is_err());
    }

    #[test]
    fn filtered_copy_leaves_out_exactly_the_excluded_entries() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        for file in [
            "bin/rustc.exe",
            "bin/rustc.pdb",
            "share/doc/readme",
            "lib/rustlib/keep/f",
            "lib/rustlib/drop/f",
        ] {
            let path = source.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }
        let excludes = vec![
            "share".to_owned(),
            "lib/rustlib/drop".to_owned(),
            "*.pdb".to_owned(),
        ];
        let out = target.path().join("0");
        copy_tree_filtered(source.path(), &out, Path::new(""), &excludes).unwrap();
        assert!(out.join("bin/rustc.exe").is_file());
        assert!(out.join("lib/rustlib/keep/f").is_file());
        assert!(!out.join("bin/rustc.pdb").exists());
        assert!(!out.join("share").exists());
        assert!(!out.join("lib/rustlib/drop").exists());
        // Without exclusions everything is copied (the previous behaviour).
        let all = target.path().join("all");
        copy_tree(source.path(), &all).unwrap();
        assert!(all.join("share/doc/readme").is_file() && all.join("bin/rustc.pdb").is_file());
    }

    #[test]
    fn native_missing_wfp_policy_fails_closed() {
        // Read-only: no filters, accounts, firewall rules, or ACLs are created.
        let engine = Engine::open().unwrap();
        let key = guid(&uuid::Uuid::new_v4().to_string()).unwrap();
        let mut filter = null_mut();
        assert_eq!(
            unsafe { FwpmFilterGetByKey0(engine.0, &key, &mut filter) },
            FWP_E_FILTER_NOT_FOUND as u32
        );
        assert!(filter.is_null());
        let manifest = ProvisionManifest {
            schema_version: SCHEMA,
            host_sid: current_sid().unwrap(),
            username: String::new(),
            user_sid: "S-1-1-0".into(),
            writer_sid: String::new(),
            appcontainer_sid: String::new(),
            workspace: PathBuf::new(),
            private_temp: PathBuf::new(),
            runner: PathBuf::new(),
            runner_sha256: String::new(),
            toolchain_roots: Vec::new(),
            installed_toolchain_hashes: BTreeMap::new(),
            toolchain_environment: BTreeMap::new(),
            network_sublayer_key: uuid::Uuid::new_v4().to_string(),
            network_sublayer_weight: u16::MAX,
            network_filter_keys: DENY_FILTERS
                .iter()
                .map(|_| uuid::Uuid::new_v4().to_string())
                .collect(),
            session_id: 1,
            credential_file: String::new(),
            attachments: Vec::new(),
            network_proxy: None,
        };
        let error = verify_network(&manifest).unwrap_err();
        assert!(
            error.to_string().contains("Read required network sublayer"),
            "{error}"
        );
    }

    #[test]
    fn crash_receipt_survives_owner_drop_and_requires_confirmed_cleanup() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("incomplete-run.json");
        let barrier = || CrashBarrier {
            path: path.clone(),
            marker: std::sync::Mutex::new(None),
        };
        let first = barrier();
        first.begin().unwrap();
        assert_eq!(barrier().begin().unwrap_err().code, "cleanup_required");
        first.confirm().unwrap();
        assert!(!path.exists());
        let interrupted = barrier();
        interrupted.begin().unwrap();
        drop(interrupted);
        assert!(path.exists());
        assert_eq!(barrier().begin().unwrap_err().code, "cleanup_required");
    }

    #[test]
    fn a_live_own_receipt_is_a_busy_session_and_any_other_receipt_is_a_crash() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("incomplete-run.json");
        let barrier = || CrashBarrier {
            path: path.clone(),
            marker: std::sync::Mutex::new(None),
        };
        let own = barrier();
        own.require_confirmed().unwrap();
        own.begin().unwrap();
        // The session's own open receipt: its background process is running.
        assert_eq!(
            own.require_confirmed().unwrap_err().code,
            "background_process_active"
        );
        // Another object (a new host after a crash, a status read) cannot claim it.
        assert_eq!(
            barrier().require_confirmed().unwrap_err().code,
            "cleanup_required"
        );
        own.confirm().unwrap();
        own.require_confirmed().unwrap();
        // A receipt the object does not hold (it was dropped, or confirm could not remove
        // it) stays a crash.
        let crashed = barrier();
        crashed.begin().unwrap();
        drop(crashed);
        assert_eq!(
            own.require_confirmed().unwrap_err().code,
            "cleanup_required"
        );
        // A receipt that is not even readable as a file is a crash too.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(
            own.require_confirmed().unwrap_err().code,
            "cleanup_required"
        );
        // Both codes have a catalog entry; only the real crash advises remove and setup.
        let busy = crate::error_guide::guide("background_process_active");
        assert!(busy.known && !busy.next_step.contains("`ww sandbox setup`"));
        assert!(crate::error_guide::guide("cleanup_required").known);
    }

    #[test]
    fn pins_extended_local_paths_and_rejects_devices() {
        let directory = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(directory.path()).unwrap();
        let mut guards = Vec::new();
        assert_eq!(pin_chain(&canonical, &mut guards).unwrap(), canonical);
        assert!(pin_chain(Path::new(r"\\.\NUL"), &mut Vec::new()).is_err());
        assert!(pin_chain(Path::new(r"\\?\UNC\localhost\share"), &mut Vec::new()).is_err());
        assert!(pin_chain(Path::new(r"relative\path"), &mut Vec::new()).is_err());
    }

    #[test]
    fn native_acl_rejects_sandbox_write_to_trusted_assets() {
        let directory = tempfile::tempdir().unwrap();
        let host = current_sid().unwrap();
        for (name, grant, expected) in [("reader", "FRFX", true), ("writer", "FRFXFW", false)] {
            let path = directory.path().join(name);
            std::fs::write(&path, b"synthetic ACL fixture").unwrap();
            set_acl(
                &path,
                &format!("O:{host}D:P(A;;FA;;;{host})(A;;{grant};;;WD)"),
            )
            .unwrap();
            let file = OpenOptions::new()
                .access_mode(READ_CONTROL | GENERIC_READ)
                .share_mode(FILE_SHARE_READ)
                .open(&path)
                .unwrap();
            assert_eq!(
                trusted_acl(file.as_raw_handle(), &host, &[("S-1-1-0", SANDBOX_RX)]).is_ok(),
                expected
            );
            assert!(trusted_acl(file.as_raw_handle(), &host, &[]).is_err());
        }
    }

    fn open_for_acl(path: &Path) -> File {
        OpenOptions::new()
            .access_mode(READ_CONTROL | GENERIC_READ)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .unwrap()
    }

    #[test]
    fn assets_owned_or_writable_by_another_user_are_refused() {
        let directory = tempfile::tempdir().unwrap();
        let host = current_sid().unwrap();
        let other = "S-1-5-21-111-222-333-1002";
        // Owned by the real user: trusted only when the launching user is that user. Seen from
        // another account the real trusted_acl failure is the user-mismatch refusal.
        let own = directory.path().join("own");
        std::fs::write(&own, b"x").unwrap();
        set_acl(&own, &format!("O:{host}D:P(A;;FA;;;{host})")).unwrap();
        assert!(trusted_acl(open_for_acl(&own).as_raw_handle(), &host, &[]).is_ok());
        let error = trusted_acl(open_for_acl(&own).as_raw_handle(), other, &[]).unwrap_err();
        assert_eq!(error.message, USER_MISMATCH, "{error}");
        // `cli_sandbox::is_user_mismatch` keys on this phrase to show the next step.
        assert!(error.to_string().contains("different Windows user"));
        // Another user's write access is refused even when the owner is the launching user.
        let shared = directory.path().join("shared");
        std::fs::write(&shared, b"x").unwrap();
        set_acl(
            &shared,
            &format!("O:{host}D:P(A;;FA;;;{host})(A;;FW;;;{other})"),
        )
        .unwrap();
        let error = trusted_acl(open_for_acl(&shared).as_raw_handle(), &host, &[]).unwrap_err();
        assert_eq!(error.message, USER_MISMATCH, "{error}");
        // A well-known principal that is not trusted stays an ordinary "unexpected access".
        let everyone = directory.path().join("everyone");
        std::fs::write(&everyone, b"x").unwrap();
        set_acl(
            &everyone,
            &format!("O:{host}D:P(A;;FA;;;{host})(A;;FR;;;WD)"),
        )
        .unwrap();
        let error = trusted_acl(open_for_acl(&everyone).as_raw_handle(), &host, &[]).unwrap_err();
        assert!(error.message.contains("unexpected access"), "{error}");
        // A directory pinned for another user is refused through the full pin path as well.
        let mut guards = Vec::new();
        let error = pin_directory(directory.path(), other, &[], &mut guards).unwrap_err();
        assert_eq!(error.message, USER_MISMATCH, "{error}");
        let error = trusted_file(&own, other, &[], &mut guards).unwrap_err();
        assert_eq!(error.message, USER_MISMATCH, "{error}");
    }

    #[test]
    fn production_descriptor_is_trusted_for_its_user_and_refused_for_any_other() {
        let directory = tempfile::tempdir().unwrap();
        let host = current_sid().unwrap();
        let other = "S-1-5-21-111-222-333-1002";
        let path = directory.path().join("production");
        std::fs::write(&path, b"x").unwrap();
        // The shape setup writes: owner Administrators, SYSTEM, Administrators and the user.
        let sddl = format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{host})");
        if set_acl(&path, &sddl).is_err() {
            // Setting Administrators as owner needs an elevated token; fall back to the
            // same DACL owned by the user, which differs only in the owner.
            set_acl(
                &path,
                &format!("O:{host}D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{host})"),
            )
            .unwrap();
        }
        let file = open_for_acl(&path);
        trusted_acl(file.as_raw_handle(), &host, &[]).unwrap();
        let error = trusted_acl(file.as_raw_handle(), other, &[]).unwrap_err();
        // The host's own ACE is an account SID that is not the launching user for `other`.
        assert_eq!(error.message, USER_MISMATCH, "{error}");
        assert_eq!(error.code, "sandbox_unavailable");
    }

    #[test]
    fn load_reports_a_manifest_of_another_user_as_a_user_mismatch() {
        let directory = tempfile::tempdir().unwrap();
        let host = current_sid().unwrap();
        let other = "S-1-5-21-111-222-333-1002";
        let manifest = ProvisionManifest {
            schema_version: SCHEMA,
            host_sid: other.into(),
            username: "wwbox_0123456789ab".into(),
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            writer_sid: "S-1-5-21-1-2-3-1003".into(),
            appcontainer_sid: "S-1-15-2-1".into(),
            workspace: directory.path().join("ws"),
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
        };
        let path = directory.path().join("provisioning.json");
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let sddl = format!("O:{host}D:P(A;OICI;FA;;;{host})");
        set_acl(&path, &sddl).unwrap();
        set_acl(directory.path(), &sddl).unwrap();
        let error = load(&path, &manifest.workspace).err().unwrap();
        assert_eq!(error.message, USER_MISMATCH, "{error}");
        // `cli_sandbox::is_user_mismatch` keys on this phrase to show the next step.
        assert!(error.to_string().contains("different Windows user"));
        // A manifest of this user with a bad credential name is a different failure.
        let mut own = manifest.clone();
        own.host_sid = host;
        own.credential_file = "other.bin".into();
        std::fs::write(&path, serde_json::to_vec(&own).unwrap()).unwrap();
        let error = load(&path, &own.workspace).err().unwrap();
        assert!(error.message.contains("credential identity"), "{error}");
        assert!(!error.to_string().contains("different Windows user"));
    }

    #[test]
    fn a_windows_access_denied_on_the_provisioning_root_means_another_user() {
        let denied = WorkerError::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(denied_means_other_user(denied).message, USER_MISMATCH);
        let missing = WorkerError::from(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(denied_means_other_user(missing).code, "io_error");
    }
}
