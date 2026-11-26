//! Explicit administrator removal of one process-tree provisioning.
//!
//! The manifest and the provisioning root are writable by the unelevated host
//! user, so nothing in them is trusted by itself (confused deputy). Every object
//! is verified independently first (OS-reported account SID, WFP filter name,
//! sublayer, condition descriptor, directory owner/ACL, no reparse points) and
//! only then removed; the manifest is deleted last so an interrupted run can be
//! repeated. The workspace is user data and is retained unless explicitly requested.
use super::*;
use windows_sys::Win32::System::{
    Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    },
    Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW},
};

const NERR_GROUP_NOT_FOUND: u32 = 2220;
const NERR_USER_NOT_FOUND: u32 = 2221;
const MANIFESTS: [&str; 2] = ["provisioning.json", "provisioning.pending"];
const PROFILE_ATTEMPTS: u32 = 5;

/// Outcome of each removal step, printed by `ww-windows-provision --deprovision`.
#[derive(Debug, Serialize)]
pub struct DeprovisionReport {
    pub username: String,
    pub user_sid: String,
    pub network_filters_removed: usize,
    /// Proxy permit filters of the optional network option (0 without the option).
    pub network_permit_filters_removed: usize,
    /// The package SID was taken out of the loopback exemption list (other entries untouched).
    pub loopback_exemption_removed: bool,
    pub network_sublayer_removed: bool,
    pub profile_removed: bool,
    pub account_removed: bool,
    pub writer_group_removed: bool,
    pub provisioning_root_removed: bool,
    pub workspace: PathBuf,
    pub workspace_removed: bool,
    /// A kept workspace got its normal user permissions back (provisioning ACEs, owner and
    /// integrity label removed, inheritance re-enabled).
    pub workspace_permissions_restored: bool,
    /// Attached project folders that were detached (permissions restored) first.
    pub attachments_detached: Vec<PathBuf>,
    /// Objects deliberately left alone because they could not be verified.
    pub warnings: Vec<String>,
}

/// Reads the manifest from an already verified root; a symlinked or otherwise
/// non-regular manifest is refused rather than followed.
pub(super) fn read_manifest(root: &Path) -> Result<(ProvisionManifest, &'static str)> {
    // A failed setup leaves `provisioning.pending`; a complete one is renamed.
    for name in MANIFESTS {
        let path = root.join(name);
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.file_type().is_file() {
            return Err(fail(format!("{} is not an ordinary file", path.display())));
        }
        // Attachments grow the manifest; `load` allows 1 MiB as well.
        if metadata.len() > 1024 * 1024 {
            return Err(fail("Provisioning manifest exceeds 1 MiB"));
        }
        let bytes = std::fs::read(&path)?;
        return serde_json::from_slice(&bytes)
            .map(|manifest| (manifest, name))
            .map_err(|e| {
                fail(format!(
                    "Invalid provisioning manifest {}: {e}",
                    path.display()
                ))
            });
    }
    Err(fail(format!(
        "No provisioning.json or provisioning.pending in {}",
        root.display()
    )))
}

/// Everything removed is derived from the manifest, so its identity fields must
/// have exactly the shape this tool produced: a `wwbox_` account, a local
/// domain-account SID (never a well-known or built-in one) and parseable keys.
/// Returns whether the package SID was verified; only an incomplete
/// `provisioning.pending` may carry an empty placeholder (never verified, so it
/// can never authorize workspace removal).
pub(super) fn validate_manifest(manifest: &ProvisionManifest, pending: bool) -> Result<bool> {
    appcontainer::writer_name(&manifest.username)?;
    for (what, sid) in [
        ("account", &manifest.user_sid),
        ("writer", &manifest.writer_sid),
    ] {
        let canonical = sid_text(parse_sid(sid)?.0)?;
        if canonical != *sid || !sid.starts_with("S-1-5-21-") {
            return Err(fail(format!(
                "Manifest {what} SID is not a local account SID"
            )));
        }
    }
    guid(&manifest.network_sublayer_key)?;
    if manifest.network_filter_keys.len() != DENY_FILTERS.len() {
        return Err(fail("Incomplete network filter list in manifest"));
    }
    for key in &manifest.network_filter_keys {
        guid(key)?;
    }
    if let Some(proxy) = &manifest.network_proxy {
        proxy.ports.validate()?;
        if proxy.permit_filter_keys.len() != network::PermitLayer::ALL.len() {
            return Err(fail("Incomplete network permit filter list in manifest"));
        }
        for key in &proxy.permit_filter_keys {
            guid(key)?;
        }
    }
    if pending && manifest.appcontainer_sid.is_empty() {
        return Ok(false);
    }
    if appcontainer::package_sid(&manifest.user_sid)? != manifest.appcontainer_sid {
        return Err(fail("Manifest package SID is not derived from its account"));
    }
    Ok(true)
}

/// Why workspace removal must be skipped, if it must. With neither the account
/// nor the writer group left to anchor the manifest SIDs in the OS, the
/// workspace ACL check would rest on host-chosen values.
fn workspace_refusal(package_verified: bool, account: bool, writer: bool) -> Option<&'static str> {
    if !package_verified {
        Some("the manifest is an incomplete record without a verified package SID")
    } else if !account && !writer {
        Some("neither the account nor the writer group exists to verify the manifest SIDs")
    } else {
        None
    }
}

/// Only "no such account" means absent; any other lookup failure is unknown and
/// must not be read as permission to skip identity checks.
fn is_absent_account_error(code: u32) -> bool {
    code == ERROR_NONE_MAPPED
}

/// SID of a local account/group, `None` only when the OS says it is not mapped.
fn lookup_account(name: &str) -> Result<Option<String>> {
    let wide_name = wide(name)?;
    let (mut size, mut domain_size, mut usage) = (0, 0, 0);
    let classify = |code: u32| {
        if is_absent_account_error(code) {
            Ok(None)
        } else {
            Err(fail(format!(
                "Look up account {name}: Windows error {code}"
            )))
        }
    };
    if unsafe {
        LookupAccountNameW(
            null(),
            wide_name.as_ptr(),
            null_mut(),
            &mut size,
            null_mut(),
            &mut domain_size,
            &mut usage,
        )
    } == 0
    {
        let code = unsafe { GetLastError() };
        if code != ERROR_INSUFFICIENT_BUFFER {
            return classify(code);
        }
    }
    if size == 0 || size > 65536 || domain_size > 65536 {
        return Err(fail(format!("Look up account {name}: invalid buffer size")));
    }
    let mut sid = vec![0u8; size as usize];
    let mut domain = vec![0u16; domain_size as usize];
    if unsafe {
        LookupAccountNameW(
            null(),
            wide_name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut usage,
        )
    } == 0
    {
        return classify(unsafe { GetLastError() });
    }
    sid_text(sid.as_mut_ptr().cast()).map(Some)
}

/// Same account must still own the name; a different SID belongs to someone else.
pub(super) fn verified_account(name: &str, expected_sid: &str, what: &str) -> Result<bool> {
    match lookup_account(name)? {
        Some(sid) if sid == expected_sid => Ok(true),
        Some(sid) => Err(fail(format!(
            "{what} {name} now has SID {sid}, not the provisioned {expected_sid}; nothing removed"
        ))),
        None => Ok(false),
    }
}

/// Owner and the principals of non-inherit-only allow ACEs of an open handle.
fn directory_security(handle: HANDLE) -> Result<(String, Vec<String>)> {
    let (mut owner, mut dacl, mut sd) = (null_mut(), null_mut(), null_mut());
    status("Read directory security", unsafe {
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
    let mut allowed = Vec::new();
    if !dacl.is_null() {
        for index in 0..unsafe { (*dacl).AceCount } as u32 {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(last("Read directory ACE"));
            }
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            if header.AceType == ALLOW_ACE && header.AceFlags & INHERIT_ONLY_ACE as u8 == 0 {
                let allow = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
                allowed.push(sid_text(
                    std::ptr::addr_of!(allow.SidStart).cast_mut().cast(),
                )?);
            }
        }
    }
    Ok((owner, allowed))
}

pub(super) fn trusted_owner(owner: &str) -> bool {
    owner == ADMIN || owner == SYSTEM
}

/// Locations an administrator token must never delete, and the profile roots
/// whose direct children (a user's home) are refused.
fn check_location(canonical: &Path, what: &str) -> Result<()> {
    let depth = canonical
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count();
    let system = super::super::windows_process_tree::system_directory()?;
    let windows = system.parent().map(Path::to_path_buf).unwrap_or_default();
    let windows = std::fs::canonicalize(&windows).unwrap_or(windows);
    let refuse = |why: &str| {
        Err(fail(format!(
            "Refusing to remove {what} {}: {why}",
            canonical.display()
        )))
    };
    if canonical.starts_with(&windows) {
        return refuse("it is inside the Windows directory");
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let normalize = |p: PathBuf| std::fs::canonicalize(&p).unwrap_or(p);
    let mut profile_roots = vec![normalize(PathBuf::from(format!("{drive}\\Users")))];
    if let Some(parent) = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .and_then(|p| p.parent().map(Path::to_path_buf))
    {
        profile_roots.push(normalize(parent));
    }
    let mut protected = vec![windows];
    for variable in ["ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
        if let Some(path) = std::env::var_os(variable) {
            protected.push(PathBuf::from(path));
        }
    }
    protected.extend(profile_roots.iter().cloned());
    if depth < 2
        || protected.iter().any(|p| {
            let p = normalize(p.clone());
            p == canonical || p.starts_with(canonical)
        })
    {
        return refuse("too close to a system location");
    }
    if profile_roots.iter().any(|r| canonical.parent() == Some(r)) {
        return refuse("it is a user profile directory");
    }
    Ok(())
}

/// A directory opened without following reparse points, with every ancestor
/// pinned (no rename/delete while held). Checks run against the held handle.
pub(super) struct Pinned {
    pub(super) path: PathBuf,
    what: String,
    dir: File,
    guards: Vec<File>,
}
impl Pinned {
    /// Reparse-point-free chain, a plain directory and an acceptable location.
    pub(super) fn open(path: &Path, what: &str) -> Result<Self> {
        if path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        }) {
            return Err(fail(format!(
                "Refusing {what} {}: path contains . or ..",
                path.display()
            )));
        }
        let mut guards = Vec::new();
        let canonical = pin_chain(path, &mut guards)
            .map_err(|e| fail(format!("Refusing {what} {}: {e}", path.display())))?;
        let dir = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&canonical)
            .map_err(|e| fail(format!("Open {what} {}: {e}", canonical.display())))?;
        let metadata = dir.metadata()?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !metadata.is_dir() {
            return Err(fail(format!(
                "Refusing {what} {}: not a plain directory",
                canonical.display()
            )));
        }
        check_location(&canonical, what)?;
        Ok(Self {
            path: canonical,
            what: what.into(),
            dir,
            guards,
        })
    }
    /// Created by this tool as Administrators-owned; a host-owned look-alike fails.
    pub(super) fn require_trusted_owner(&self) -> Result<()> {
        let (owner, _) = directory_security(self.dir.as_raw_handle())?;
        if !trusted_owner(&owner) {
            return Err(fail(format!(
                "Refusing {} {}: owner {owner} is not Administrators or SYSTEM",
                self.what,
                self.path.display()
            )));
        }
        Ok(())
    }
    fn require_ace(&self, sid: &str) -> Result<()> {
        let (_, allowed) = directory_security(self.dir.as_raw_handle())?;
        if !allowed.iter().any(|s| s == sid) {
            return Err(fail(format!(
                "Refusing {} {}: its ACL has no entry for the provisioned account",
                self.what,
                self.path.display()
            )));
        }
        Ok(())
    }
    fn require_aces(&self, sids: &[&str]) -> Result<()> {
        sids.iter().try_for_each(|sid| self.require_ace(sid))
    }
    fn require_file(&self, name: &str) -> Result<()> {
        match std::fs::symlink_metadata(self.path.join(name)) {
            Ok(m) if m.file_type().is_file() => Ok(()),
            _ => Err(fail(format!(
                "Refusing {} {}: it does not contain {name}",
                self.what,
                self.path.display()
            ))),
        }
    }
    /// Removes every entry except the `keep` files. Links are unlinked, never followed.
    fn clear(&self, keep: &[&str]) -> Result<()> {
        for entry in std::fs::read_dir(&self.path)? {
            let entry = entry?;
            if keep
                .iter()
                .any(|k| entry.file_name().to_string_lossy().eq_ignore_ascii_case(k))
            {
                continue;
            }
            let kind = entry.file_type()?;
            let path = entry.path();
            let removed = if kind.is_symlink() {
                std::fs::remove_file(&path).or_else(|_| std::fs::remove_dir(&path))
            } else if kind.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
            removed.map_err(|e| fail(format!("Remove {}: {e}", path.display())))?;
        }
        Ok(())
    }
    /// Deletes the `last_files`, then the directory itself (handles released first).
    fn finish(mut self, last_files: &[&str]) -> Result<()> {
        for name in last_files {
            match std::fs::remove_file(self.path.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(fail(format!("Remove {name}: {e}"))),
            }
        }
        drop(self.dir);
        self.guards.pop(); // the target itself; ancestors stay pinned
        std::fs::remove_dir(&self.path)
            .map_err(|e| fail(format!("Remove {} {}: {e}", self.what, self.path.display())))
    }
}

fn token_user(process: HANDLE) -> Option<String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let sid = token_user_sid(token).ok();
    unsafe {
        CloseHandle(token);
    }
    sid
}

/// Process IDs still running under the dedicated account.
fn account_processes(user_sid: &str) -> Result<Vec<u32>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(last("Enumerate processes"));
    }
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut found = Vec::new();
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        let process =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID) };
        if !process.is_null() {
            if token_user(process).as_deref() == Some(user_sid) {
                found.push(entry.th32ProcessID);
            }
            unsafe {
                CloseHandle(process);
            }
        }
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe {
        CloseHandle(snapshot);
    }
    Ok(found)
}

/// A sublayer is ours only with the provisioned key, name and persistence.
fn check_sublayer(s: &FWPM_SUBLAYER0, key: GUID, name: &str) -> Result<()> {
    if !same_guid(s.subLayerKey, key)
        || s.flags != FWPM_SUBLAYER_FLAG_PERSISTENT
        || !wide_ptr_equals(s.displayData.name, name)
    {
        return Err(fail(
            "Network sublayer does not match the provisioned identity; nothing removed",
        ));
    }
    Ok(())
}

struct NetworkPlan {
    filters: Vec<GUID>,
    sublayer: Option<GUID>,
    /// Verified proxy permit filters and whether the package SID is in the exemption list.
    permits: network::RemovalPlan,
}

/// Fetches every manifest object and verifies it; absent ones are skipped and
/// any mismatch fails the whole plan so nothing is deleted.
fn plan_network(engine: &Engine, manifest: &ProvisionManifest) -> Result<NetworkPlan> {
    let sublayer = guid(&manifest.network_sublayer_key)?;
    let name = network_object_name(&manifest.username);
    let conditions = expected_conditions(manifest)?;
    let expected = &conditions.deny;
    let mut plan = NetworkPlan {
        filters: Vec::new(),
        sublayer: None,
        permits: network::RemovalPlan {
            filters: Vec::new(),
            exemption_present: false,
        },
    };
    for (text, (layer, condition_key)) in manifest.network_filter_keys.iter().zip(DENY_FILTERS) {
        let key = guid(text)?;
        let mut filter = null_mut();
        match unsafe { FwpmFilterGetByKey0(engine.0, &key, &mut filter) } {
            0 => {}
            code if code == FWP_E_FILTER_NOT_FOUND as u32 => continue,
            code => status("Read account network deny filter", code)?,
        }
        let result = match unsafe { filter.as_ref() } {
            None => Err(fail("Empty WFP filter")),
            Some(f) => check_deny_filter(f, key, layer, condition_key, sublayer, &name, expected),
        };
        unsafe {
            FwpmFreeMemory0((&mut filter as *mut *mut FWPM_FILTER0).cast());
        }
        result.map_err(|e| fail(format!("Filter {text} is not ours ({e}); nothing removed")))?;
        plan.filters.push(key);
    }
    // Optional proxy option: every permit filter is verified like the deny filters, and the
    // exemption is only planned when exactly this package SID is listed. A manifest without
    // the option plans nothing here (and so removes nothing it never installed).
    if let Some(proxy) = &manifest.network_proxy {
        plan.permits = network::plan_removal(
            &mut network::WfpStore(engine),
            &mut network::SystemExemptions,
            manifest,
            proxy,
            &conditions.as_ref(),
        )?;
    }
    let mut found = null_mut();
    match unsafe { FwpmSubLayerGetByKey0(engine.0, &sublayer, &mut found) } {
        0 => {
            let result = match unsafe { found.as_ref() } {
                None => Err(fail("Empty WFP sublayer")),
                Some(s) => check_sublayer(s, sublayer, &name),
            };
            unsafe {
                FwpmFreeMemory0((&mut found as *mut *mut FWPM_SUBLAYER0).cast());
            }
            result?;
            plan.sublayer = Some(sublayer);
        }
        code if code == FWP_E_SUBLAYER_NOT_FOUND as u32 => {}
        code => status("Read account network sublayer", code)?,
    }
    Ok(plan)
}

/// Read-only verification before anything is changed.
fn verify_network_removal(manifest: &ProvisionManifest) -> Result<()> {
    plan_network(&Engine::open()?, manifest).map(drop)
}

/// Re-verifies inside the transaction, so only verified objects are deleted.
fn remove_network(manifest: &ProvisionManifest) -> Result<(usize, usize, bool, bool)> {
    let engine = Engine::open()?;
    status("Begin network policy removal", unsafe {
        FwpmTransactionBegin0(engine.0, 0)
    })?;
    let result: Result<(usize, usize, bool, bool)> = (|| {
        let plan = plan_network(&engine, manifest)?;
        let mut filters = 0;
        for key in &plan.filters {
            match unsafe { FwpmFilterDeleteByKey0(engine.0, key) } {
                0 => filters += 1,
                code if code == FWP_E_FILTER_NOT_FOUND as u32 => {}
                code => status("Remove account network deny filter", code)?,
            }
        }
        let permits = network::remove_permits(&mut network::WfpStore(&engine), &plan.permits)?;
        let mut sublayer = false;
        if let Some(key) = &plan.sublayer {
            match unsafe { FwpmSubLayerDeleteByKey0(engine.0, key) } {
                0 => sublayer = true,
                code if code == FWP_E_SUBLAYER_NOT_FOUND as u32 => {}
                code => status("Remove account network sublayer", code)?,
            }
        }
        status("Commit network policy removal", unsafe {
            FwpmTransactionCommit0(engine.0)
        })?;
        Ok((filters, permits, sublayer, plan.permits.exemption_present))
    })();
    if result.is_err() {
        unsafe {
            FwpmTransactionAbort0(engine.0);
        }
    }
    // The loopback exemption is a separate system list and goes after the committed
    // removal. Only the manifest's (verified) package SID leaves it; if this step fails the
    // run can be repeated, because the plan re-reads the list.
    let (filters, permits, sublayer, exemption) = result?;
    let exemption_removed = exemption
        && network::remove_exemption(&mut network::SystemExemptions, &manifest.appcontainer_sid)?;
    Ok((filters, permits, sublayer, exemption_removed))
}

#[derive(Debug, PartialEq)]
enum ProfileFailure {
    Absent,
    Transient,
    Fatal,
}
/// ERROR_INVALID_PARAMETER is deliberately fatal: it is not proof of absence.
fn classify_profile_error(code: u32) -> ProfileFailure {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => ProfileFailure::Absent,
        ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED | ERROR_LOCK_VIOLATION => {
            ProfileFailure::Transient
        }
        _ => ProfileFailure::Fatal,
    }
}

/// Profile unload/deletion can briefly race with registry hive release.
fn delete_profile(user_sid: &str) -> Result<bool> {
    let sid = wide(user_sid)?;
    for attempt in 1..=PROFILE_ATTEMPTS {
        if unsafe { windows_sys::Win32::UI::Shell::DeleteProfileW(sid.as_ptr(), null(), null()) }
            != 0
        {
            return Ok(true);
        }
        let code = unsafe { GetLastError() };
        match classify_profile_error(code) {
            ProfileFailure::Absent => return Ok(false),
            ProfileFailure::Transient if attempt < PROFILE_ATTEMPTS => {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            _ => {
                return Err(fail(format!(
                    "Remove dedicated user profile: Windows error {code} after {attempt} attempt(s)"
                )));
            }
        }
    }
    unreachable!("the final attempt returns")
}

/// `ProfileImagePath` registered for a SID, if any.
pub(super) fn profile_image_path(user_sid: &str) -> Result<Option<PathBuf>> {
    let key = wide(format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{user_sid}"
    ))?;
    let value = wide("ProfileImagePath")?;
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ;
    let mut size = 0u32;
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            flags,
            null_mut(),
            null_mut(),
            &mut size,
        )
    };
    if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    status("Read profile list", code)?;
    if size == 0 || size > 65536 {
        return Err(fail("Invalid ProfileImagePath size"));
    }
    let mut data = vec![0u16; size as usize / 2 + 1];
    status("Read profile path", unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            flags,
            null_mut(),
            data.as_mut_ptr().cast(),
            &mut size,
        )
    })?;
    let len = data.iter().position(|c| *c == 0).unwrap_or(data.len());
    Ok(Some(PathBuf::from(String::from_utf16_lossy(&data[..len]))))
}

fn profile_leaf_matches(path: &Path, username: &str) -> bool {
    path.file_name()
        .is_some_and(|leaf| leaf.to_string_lossy().eq_ignore_ascii_case(username))
}

/// With the account present its SID was already matched, so the profile of that
/// SID is ours. Without it only a ProfileList entry whose folder is named after
/// the account is trusted; anything else is reported and left alone.
fn remove_profile(
    manifest: &ProvisionManifest,
    account_present: bool,
    warnings: &mut Vec<String>,
) -> Result<bool> {
    if !account_present {
        match profile_image_path(&manifest.user_sid)? {
            None => return Ok(false),
            Some(path) if !profile_leaf_matches(&path, &manifest.username) => {
                warnings.push(format!(
                    "Profile of {} left in place: registered folder {} is not named {}",
                    manifest.user_sid,
                    path.display(),
                    manifest.username
                ));
                return Ok(false);
            }
            Some(_) => {}
        }
    }
    delete_profile(&manifest.user_sid)
}

/// What `--deprovision --dry-run` found. Nothing was changed.
#[derive(Debug, Serialize)]
pub struct DeprovisionPlan {
    pub dry_run: bool,
    pub username: String,
    pub user_sid: String,
    pub account_present: bool,
    pub writer_group_present: bool,
    pub network_filters: usize,
    /// Proxy permit filters a real run would remove (0 without the network option).
    pub network_permit_filters: usize,
    /// The package SID is in the loopback exemption list and would be removed from it.
    pub loopback_exemption_present: bool,
    pub network_sublayer_present: bool,
    pub profile_path: Option<PathBuf>,
    /// Running processes of the account; a real removal would stop with `cleanup_required`.
    pub running_processes: Vec<u32>,
    pub provisioning_root: PathBuf,
    pub workspace: PathBuf,
    pub workspace_exists: bool,
    pub workspace_would_be_removed: bool,
    /// A kept workspace passed verification and would get its normal permissions back.
    pub workspace_permissions_would_be_restored: bool,
    /// Attached project folders a real run would detach first.
    pub attachments: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

/// One local account that looks like a werkWorker sandbox account.
#[derive(Debug, Serialize)]
pub struct ListedAccount {
    pub username: String,
    pub sid: Option<String>,
    pub disabled: bool,
    pub writer_group_present: bool,
    pub profile_path: Option<PathBuf>,
    /// The root is recorded only in the manifest, not in the account.
    pub provisioning_root: Option<PathBuf>,
    pub note: String,
}

fn is_sandbox_account_name(name: &str) -> bool {
    name.strip_prefix("wwbox_").is_some_and(|hex| {
        hex.len() == 12 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn wide_to_string(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut len = 0;
    while len < 4096 && unsafe { *pointer.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(pointer, len) })
}

/// Enumerate local accounts named `wwbox_<12 hex>` with the werkWorker comment.
/// Read-only; requires an elevated administrator token like the other commands.
pub fn list_provisioned_accounts() -> Result<Vec<ListedAccount>> {
    require_administrator()?;
    let mut found = Vec::new();
    let mut resume = 0u32;
    loop {
        let (mut buffer, mut read, mut total) = (null_mut(), 0u32, 0u32);
        let code = unsafe {
            NetUserEnum(
                null(),
                1,
                FILTER_NORMAL_ACCOUNT,
                &mut buffer,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if code != 0 && code != ERROR_MORE_DATA {
            return Err(fail(format!(
                "Enumerate local accounts: Windows error {code}"
            )));
        }
        if !buffer.is_null() {
            let users =
                unsafe { std::slice::from_raw_parts(buffer.cast::<USER_INFO_1>(), read as usize) };
            for user in users {
                let name = wide_to_string(user.usri1_name);
                if is_sandbox_account_name(&name)
                    && wide_to_string(user.usri1_comment).contains("werkWorker")
                {
                    found.push((name, user.usri1_flags & UF_ACCOUNTDISABLE != 0));
                }
            }
            unsafe {
                NetApiBufferFree(buffer.cast());
            }
        }
        if code != ERROR_MORE_DATA {
            break;
        }
    }
    let mut accounts = Vec::new();
    for (username, disabled) in found {
        let sid = lookup_account(&username).ok().flatten();
        let writer = appcontainer::writer_name(&username)?;
        let writer_group_present = lookup_account(&writer).ok().flatten().is_some();
        let profile_path = sid
            .as_deref()
            .and_then(|sid| profile_image_path(sid).ok().flatten());
        accounts.push(ListedAccount {
            username,
            sid,
            disabled,
            writer_group_present,
            profile_path,
            provisioning_root: None,
            note: "Provisioning root unknown (only the manifest records it). Use the path from `ww sandbox status` with --deprovision."
                .into(),
        });
    }
    Ok(accounts)
}

/// Everything proven about a provisioning before the first change.
struct Verified {
    root: Pinned,
    manifest: ProvisionManifest,
    account_exists: bool,
    writer: String,
    writer_exists: bool,
    warnings: Vec<String>,
    workspace: Option<Pinned>,
    /// Kept workspace that passed the same checks as a removable one.
    kept_workspace: Option<Pinned>,
}

/// Verification phase shared by the real removal and `--dry-run`; changes nothing.
fn verify_provisioning(provisioning_root: &Path, remove_workspace: bool) -> Result<Verified> {
    let root = Pinned::open(provisioning_root, "provisioning root")?;
    root.require_trusted_owner()?;
    let (manifest, manifest_name) = read_manifest(&root.path)?;
    root.require_file(manifest_name)?;
    let package_verified = validate_manifest(&manifest, manifest_name == "provisioning.pending")?;
    let writer = appcontainer::writer_name(&manifest.username)?;
    let account_exists = verified_account(&manifest.username, &manifest.user_sid, "Account")?;
    let writer_exists = verified_account(&writer, &manifest.writer_sid, "Group")?;
    let mut warnings = Vec::new();
    let refusal = workspace_refusal(package_verified, account_exists, writer_exists);
    if let (true, Some(why)) = (remove_workspace && manifest.workspace.exists(), refusal) {
        warnings.push(format!(
            "Workspace {} kept: {why}",
            manifest.workspace.display()
        ));
    }
    let workspace = if remove_workspace && manifest.workspace.exists() && refusal.is_none() {
        let pinned = Pinned::open(&manifest.workspace, "workspace")?;
        pinned.require_trusted_owner()?;
        // Provisioning grants all three principals on the workspace.
        pinned.require_aces(&[
            &manifest.user_sid,
            &manifest.appcontainer_sid,
            &manifest.writer_sid,
        ])?;
        if pinned.path.starts_with(&root.path) || root.path.starts_with(&pinned.path) {
            return Err(fail("Workspace and provisioning root must not be nested"));
        }
        Some(pinned)
    } else {
        None
    };
    // A kept workspace is verified like a removable one; failure only skips the restore.
    let kept_workspace = if !remove_workspace && manifest.workspace.exists() {
        match refusal {
            Some(why) => {
                warnings.push(format!(
                    "Workspace {} permissions left as they are: {why}",
                    manifest.workspace.display()
                ));
                None
            }
            None => match verify_workspace(&manifest, &root) {
                Ok(pinned) => Some(pinned),
                Err(error) => {
                    warnings.push(format!(
                        "Workspace {} permissions left as they are: {}",
                        manifest.workspace.display(),
                        error.message
                    ));
                    None
                }
            },
        }
    } else {
        None
    };
    verify_network_removal(&manifest)?;
    Ok(Verified {
        root,
        manifest,
        account_exists,
        writer,
        writer_exists,
        warnings,
        workspace,
        kept_workspace,
    })
}

/// Full verification phase of `--deprovision`, then a report of what a real run
/// would remove. Still requires an elevated token (WFP is queried); changes nothing.
pub fn deprovision_dry_run(
    provisioning_root: &Path,
    remove_workspace: bool,
) -> Result<DeprovisionPlan> {
    require_administrator()?;
    let verified = verify_provisioning(provisioning_root, remove_workspace)?;
    let manifest = &verified.manifest;
    let plan = plan_network(&Engine::open()?, manifest)?;
    let running_processes = account_processes(&manifest.user_sid)?;
    Ok(DeprovisionPlan {
        dry_run: true,
        username: manifest.username.clone(),
        user_sid: manifest.user_sid.clone(),
        account_present: verified.account_exists,
        writer_group_present: verified.writer_exists,
        network_filters: plan.filters.len(),
        network_permit_filters: plan.permits.filters.len(),
        loopback_exemption_present: plan.permits.exemption_present,
        network_sublayer_present: plan.sublayer.is_some(),
        profile_path: profile_image_path(&manifest.user_sid).ok().flatten(),
        running_processes,
        provisioning_root: verified.root.path.clone(),
        workspace: manifest.workspace.clone(),
        workspace_exists: manifest.workspace.exists(),
        workspace_would_be_removed: verified.workspace.is_some(),
        workspace_permissions_would_be_restored: verified.kept_workspace.is_some(),
        attachments: attach::journal_paths(&verified.root.path),
        warnings: verified.warnings,
    })
}

/// Remove the provisioning rooted at `provisioning_root`. Requires an elevated
/// administrator token and refuses while the dedicated account still runs code.
///
/// Attached project folders are detached first (verified, permissions restored). If one cannot
/// be detached the removal is refused, unless `keep_unrestorable_attachments` is set: that
/// folder then keeps its sandbox entries and the warning names it with its original SDDL.
pub fn deprovision(
    provisioning_root: &Path,
    remove_workspace: bool,
    keep_unrestorable_attachments: bool,
) -> Result<DeprovisionReport> {
    require_administrator()?;
    progress("Verifying provisioning...");
    // 1. Verify everything, changing nothing.
    let Verified {
        root,
        manifest,
        account_exists,
        writer,
        writer_exists,
        mut warnings,
        workspace,
        kept_workspace,
        ..
    } = verify_provisioning(provisioning_root, remove_workspace)?;
    // 2. Disable first so no new process can start, then look for survivors.
    progress("Disabling account...");
    if account_exists {
        enable_account(&manifest.username, false)?;
    }
    let running = account_processes(&manifest.user_sid)?;
    if !running.is_empty() {
        return Err(WorkerError::new(
            "cleanup_required",
            format!(
                "Processes of {} are still running (PIDs {running:?}); stop all werkWorker hosts using this provision first. The account is now disabled; nothing else was removed.",
                manifest.username
            ),
        ));
    }
    // 2b. Attached project folders get their permissions back before the account goes away.
    let mut attachments_detached = Vec::new();
    {
        progress("Detaching attached folders...");
        let context = attach::Context::from_verified_for_removal(&root, &manifest)?;
        let mut stuck = Vec::new();
        for (path, outcome) in attach::detach_all(&context) {
            match outcome {
                Ok(report) => {
                    warnings.extend(
                        report
                            .problems
                            .iter()
                            .map(|p| format!("{}: {p}", path.display())),
                    );
                    attachments_detached.push(path);
                }
                Err(error) => stuck.push((path, error)),
            }
        }
        if !stuck.is_empty() {
            let text = stuck
                .iter()
                .map(|(path, error)| format!("{}: {}", path.display(), error.message))
                .collect::<Vec<_>>()
                .join("; ");
            if !keep_unrestorable_attachments {
                return Err(WorkerError::new(
                    "detach_failed",
                    format!(
                        "Attached folders could not be detached, so nothing was removed: {text}. Fix the cause and repeat, or pass --keep-unrestorable-attachments to remove the sandbox anyway and leave those folders with their sandbox entries."
                    ),
                ));
            }
            warnings.extend(stuck.iter().map(|(path, error)| {
                let parents = attach::ancestors::ancestor_dirs(path)
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>();
                let parents = if parents.is_empty() {
                    String::new()
                } else {
                    format!(
                        ". Parent-folder entries for the sandbox SIDs may also stay on: {}",
                        parents.join(", ")
                    )
                };
                format!(
                    "KEPT with sandbox permissions: {} ({}). The sandbox SIDs' entries stay as orphaned entries; the original permissions were saved in its journal, which is deleted with the runtime folder{parents}",
                    path.display(),
                    error.message
                )
            }));
        }
    }
    // 3. Remove in dependency order; every step tolerates already absent objects.
    progress("Removing network filters...");
    let (
        network_filters_removed,
        network_permit_filters_removed,
        network_sublayer_removed,
        loopback_exemption_removed,
    ) = remove_network(&manifest)?;
    progress("Removing profile...");
    let profile_removed = remove_profile(&manifest, account_exists, &mut warnings)?;
    progress("Removing account and group...");
    let account_removed = account_exists && {
        match unsafe { NetUserDel(null(), wide(&manifest.username)?.as_ptr()) } {
            NERR_USER_NOT_FOUND => false,
            code => {
                status("Remove dedicated sandbox account", code)?;
                true
            }
        }
    };
    let writer_group_removed = writer_exists && {
        match unsafe { NetLocalGroupDel(null(), wide(&writer)?.as_ptr()) } {
            NERR_GROUP_NOT_FOUND | ERROR_NO_SUCH_ALIAS => false,
            code => {
                status("Remove sandbox write group", code)?;
                true
            }
        }
    };
    let workspace_removed = match workspace {
        Some(pinned) => {
            progress("Removing workspace...");
            pinned.clear(&[])?;
            pinned.finish(&[])?;
            true
        }
        None => false,
    };
    // A kept workspace becomes a normal user folder again (verified above, before any change).
    let workspace_permissions_restored = match kept_workspace {
        Some(pinned) => {
            progress("Restoring workspace permissions...");
            let targets = [
                manifest.user_sid.as_str(),
                manifest.appcontainer_sid.as_str(),
                manifest.writer_sid.as_str(),
            ];
            match restore_workspace_permissions(&pinned.path, &manifest.host_sid, &targets) {
                Ok(0) => true,
                Ok(skipped) => {
                    warnings.push(format!(
                        "Workspace permissions restored, but {skipped} entries below it could not be changed"
                    ));
                    true
                }
                Err(error) => {
                    warnings.push(format!(
                        "Workspace permissions could not be restored: {}",
                        error.message
                    ));
                    false
                }
            }
        }
        None => false,
    };
    // Manifest(s) last: until then `--deprovision` can be repeated.
    progress("Removing runtime folder...");
    root.clear(&MANIFESTS)?;
    root.finish(&MANIFESTS)?;
    Ok(DeprovisionReport {
        username: manifest.username,
        user_sid: manifest.user_sid,
        network_filters_removed,
        network_permit_filters_removed,
        loopback_exemption_removed,
        network_sublayer_removed,
        profile_removed,
        account_removed,
        writer_group_removed,
        provisioning_root_removed: true,
        workspace: manifest.workspace,
        workspace_removed,
        workspace_permissions_restored,
        attachments_detached,
        warnings,
    })
}
/// The checks a removable workspace passes, reused for a kept one.
fn verify_workspace(manifest: &ProvisionManifest, root: &Pinned) -> Result<Pinned> {
    let pinned = Pinned::open(&manifest.workspace, "workspace")?;
    pinned.require_trusted_owner()?;
    pinned.require_aces(&[
        &manifest.user_sid,
        &manifest.appcontainer_sid,
        &manifest.writer_sid,
    ])?;
    if pinned.path.starts_with(&root.path) || root.path.starts_with(&pinned.path) {
        return Err(fail("Workspace and provisioning root must not be nested"));
    }
    Ok(pinned)
}

/// One DACL entry copied out of a security descriptor.
struct AceCopy {
    bytes: Vec<u8>,
    /// Principal of allow/deny entries; empty for other entry kinds.
    sid: String,
    inherited: bool,
}

fn read_workspace_security(path: &Path) -> Result<(String, Vec<AceCopy>)> {
    let (mut owner, mut dacl, mut sd) = (null_mut(), null_mut(), null_mut());
    status("Read workspace security", unsafe {
        GetNamedSecurityInfoW(
            wide(path)?.as_ptr(),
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
    let mut entries = Vec::new();
    if !dacl.is_null() {
        for index in 0..unsafe { (*dacl).AceCount } as u32 {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(last("Read workspace ACE"));
            }
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            let bytes =
                unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), header.AceSize as usize) }
                    .to_vec();
            // Types 0 (allow) and 1 (deny) share one layout; anything else is kept verbatim.
            let sid = if header.AceType <= 1 {
                let entry = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
                sid_text(std::ptr::addr_of!(entry.SidStart).cast_mut().cast())?
            } else {
                String::new()
            };
            entries.push(AceCopy {
                bytes,
                sid,
                inherited: header.AceFlags & INHERITED_ACE as u8 != 0,
            });
        }
    }
    Ok((owner, entries))
}

/// ACL holding exactly `entries` (in order), as aligned bytes.
fn build_acl(entries: &[&AceCopy]) -> Result<Vec<u32>> {
    let size = 8 + entries.iter().map(|e| e.bytes.len()).sum::<usize>();
    let mut buffer = vec![0u32; size.div_ceil(4) + 1];
    let acl = buffer.as_mut_ptr().cast::<ACL>();
    if unsafe { InitializeAcl(acl, (buffer.len() * 4) as u32, ACL_REVISION) } == 0 {
        return Err(last("Build workspace ACL"));
    }
    for entry in entries {
        if unsafe {
            AddAce(
                acl,
                ACL_REVISION,
                u32::MAX,
                entry.bytes.as_ptr().cast(),
                entry.bytes.len() as u32,
            )
        } == 0
        {
            return Err(last("Add workspace ACE"));
        }
    }
    Ok(buffer)
}

/// Best effort: lets an elevated token assign the host as owner.
fn enable_restore_privilege() {
    let mut token = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return;
    }
    if let Ok(name) = wide("SeRestorePrivilege") {
        let mut privileges: TOKEN_PRIVILEGES = unsafe { zeroed() };
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if unsafe {
            LookupPrivilegeValueW(null(), name.as_ptr(), &mut privileges.Privileges[0].Luid)
        } != 0
        {
            unsafe {
                AdjustTokenPrivileges(token, 0, &privileges, 0, null_mut(), null_mut());
            }
        }
    }
    unsafe {
        CloseHandle(token);
    }
}

/// Drops the explicit entries of `targets` from one object and re-enables inheritance. The
/// owner becomes `owner` when given. Returns whether anything was changed.
fn strip_provisioning_acl(
    path: &Path,
    targets: &[&str],
    owner: Option<&str>,
    drop_label: bool,
) -> Result<bool> {
    let (current_owner, entries) = read_workspace_security(path)?;
    let hit = entries
        .iter()
        .any(|e| !e.inherited && targets.contains(&e.sid.as_str()));
    if !hit && !drop_label {
        return Ok(false);
    }
    // Explicit entries of other principals stay; inherited ones are recomputed by Windows.
    let kept: Vec<&AceCopy> = entries
        .iter()
        .filter(|e| !e.inherited && !targets.contains(&e.sid.as_str()))
        .collect();
    let acl = build_acl(&kept)?;
    let new_owner = match owner {
        Some(sid) if sid != current_owner => Some(parse_sid(sid)?),
        _ => None,
    };
    status("Restore workspace permissions", unsafe {
        SetNamedSecurityInfoW(
            wide(path)?.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION
                | UNPROTECTED_DACL_SECURITY_INFORMATION
                | if new_owner.is_some() {
                    OWNER_SECURITY_INFORMATION
                } else {
                    0
                },
            new_owner.as_ref().map_or(null_mut(), |o| o.0),
            null_mut(),
            acl.as_ptr().cast(),
            null(),
        )
    })?;
    if drop_label {
        // An ACL without a label entry removes the Low label set by provisioning.
        let empty = build_acl(&[])?;
        status("Remove workspace integrity label", unsafe {
            SetNamedSecurityInfoW(
                wide(path)?.as_ptr(),
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null(),
                empty.as_ptr().cast(),
            )
        })?;
    }
    Ok(true)
}

/// Turns a kept workspace back into a normal user folder: owner is the host, the entries for
/// the account, package and writer group and the provisioning label are gone, and inheritance
/// from the parent is on again. Children that carry exactly such explicit entries are
/// restored too; inherited entries follow automatically. Returns the number of children that
/// could not be read or changed.
fn restore_workspace_permissions(
    workspace: &Path,
    host_sid: &str,
    targets: &[&str],
) -> Result<usize> {
    enable_restore_privilege();
    strip_provisioning_acl(workspace, targets, Some(host_sid), true)?;
    let mut skipped = 0;
    let mut pending = vec![workspace.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            skipped += 1;
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            // Links are never followed or modified.
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                continue;
            }
            if metadata.is_dir() {
                pending.push(entry.path());
            }
            let owner = read_workspace_security(&entry.path())
                .ok()
                .map(|(owner, _)| owner)
                .filter(|owner| targets.contains(&owner.as_str()) || trusted_owner(owner));
            if strip_provisioning_acl(
                &entry.path(),
                targets,
                owner.as_deref().map(|_| host_sid),
                false,
            )
            .is_err()
            {
                skipped += 1;
            }
        }
    }
    Ok(skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_turns_a_provisioned_workspace_back_into_a_user_folder() {
        let outer = tempfile::tempdir().unwrap();
        let workspace = outer.path().join("ws");
        let host = current_sid().unwrap();
        let (user, package, writer) = (
            "S-1-5-21-1-2-3-1001",
            "S-1-15-2-1-2-3-4-5-6-7",
            "S-1-5-21-1-2-3-1003",
        );
        let sddl = format!(
            "O:{host}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{host})(A;OICI;0x1301bf;;;{user})(A;OICI;0x1301bf;;;{package})(A;OICI;0x1301bf;;;{writer})S:(ML;OICI;NW;;;LW)"
        );
        if let Err(error) = directory(&workspace, &sddl) {
            eprintln!("skipped: cannot create the provisioned-looking directory ({error})");
            return;
        }
        std::fs::write(workspace.join("child.txt"), b"x").unwrap();
        let targets = [user, package, writer];
        let (_, before) = read_workspace_security(&workspace).unwrap();
        assert!(before.iter().any(|e| e.sid == user && !e.inherited));
        match restore_workspace_permissions(&workspace, &host, &targets) {
            Ok(skipped) => assert_eq!(skipped, 0),
            Err(error) => {
                eprintln!("skipped: changing this ACL needs more rights here ({error})");
                return;
            }
        }
        let (owner, after) = read_workspace_security(&workspace).unwrap();
        assert_eq!(owner, host);
        assert!(after.iter().all(|e| !targets.contains(&e.sid.as_str())));
        assert!(after.iter().any(|e| e.sid == host), "other principals stay");
        // Inherited entries of the child follow automatically.
        let (_, child) = read_workspace_security(&workspace.join("child.txt")).unwrap();
        assert!(child.iter().all(|e| !targets.contains(&e.sid.as_str())));
        // The Low label is gone.
        let (mut sacl, mut sd) = (null_mut(), null_mut());
        assert_eq!(
            unsafe {
                GetNamedSecurityInfoW(
                    wide(&workspace).unwrap().as_ptr(),
                    SE_FILE_OBJECT,
                    LABEL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut sacl,
                    &mut sd,
                )
            },
            0
        );
        let _sd = Local(sd);
        assert!(
            sacl.is_null() || unsafe { (*sacl).AceCount } == 0,
            "label removed"
        );
        // Running it again changes nothing and still succeeds.
        assert_eq!(
            restore_workspace_permissions(&workspace, &host, &targets).unwrap(),
            0
        );
    }

    #[test]
    fn list_recognizes_only_generated_sandbox_account_names() {
        assert!(is_sandbox_account_name("wwbox_0123456789ab"));
        for name in [
            "wwbox_0123456789AB",
            "wwbox_0123456789a",
            "wwbox_0123456789abc",
            "wwbox_0123456789ag",
            "xwbox_0123456789ab",
            "wwrite_0123456789ab",
        ] {
            assert!(!is_sandbox_account_name(name), "{name}");
        }
    }

    #[test]
    fn dry_run_and_list_require_an_administrator_before_any_work() {
        // Unelevated test runs must fail closed without touching the system.
        if require_administrator().is_err() {
            assert!(deprovision_dry_run(Path::new(r"C:\nonexistent-ww-root"), true).is_err());
            assert!(list_provisioned_accounts().is_err());
        }
    }

    const USER: &str = "S-1-5-21-1-2-3-1001";
    const WRITER: &str = "S-1-5-21-1-2-3-1002";
    const NAME: &str = "wwbox_0123456789ab";

    fn manifest() -> ProvisionManifest {
        ProvisionManifest {
            schema_version: SCHEMA,
            host_sid: USER.into(),
            username: NAME.into(),
            user_sid: USER.into(),
            appcontainer_sid: String::new(),
            writer_sid: WRITER.into(),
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
            credential_file: SECRET_FILE.into(),
            attachments: Vec::new(),
            network_proxy: None,
        }
    }

    /// Runs `check` on a deny filter that carries exactly `bytes` as its account condition.
    fn deny_filter_check(manifest: &ProvisionManifest, bytes: &[u8]) -> Result<()> {
        let name = network_object_name(NAME);
        let wide_name = wide(&name).unwrap();
        let (layer, condition_key) = DENY_FILTERS[0];
        let key = guid(&uuid::Uuid::new_v4().to_string()).unwrap();
        let sublayer = guid(&uuid::Uuid::new_v4().to_string()).unwrap();
        let mut blob = FWP_BYTE_BLOB {
            size: bytes.len() as u32,
            data: bytes.as_ptr().cast_mut(),
        };
        let mut condition = FWPM_FILTER_CONDITION0 {
            fieldKey: condition_key,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { sd: &mut blob },
            },
        };
        let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
        filter.filterKey = key;
        filter.displayData.name = wide_name.as_ptr().cast_mut();
        filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
        filter.layerKey = layer;
        filter.subLayerKey = sublayer;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = 15;
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut condition;
        filter.action.r#type = FWP_ACTION_BLOCK;
        let expected = expected_condition_bytes(manifest, ConditionKind::Deny)?;
        check_deny_filter(
            &filter,
            key,
            layer,
            condition_key,
            sublayer,
            &name,
            &expected,
        )
    }

    #[test]
    fn removal_accepts_the_condition_of_the_manifest_schema_only() {
        const PACKAGE: &str = "S-1-15-2-1-2-3-4-5-6-7";
        let mut old = manifest();
        old.schema_version = 7;
        old.appcontainer_sid = PACKAGE.into();
        let mut new = old.clone();
        new.schema_version = SCHEMA;
        let old_bytes = expected_condition_bytes(&old, ConditionKind::Deny).unwrap();
        let new_bytes = expected_condition_bytes(&new, ConditionKind::Deny).unwrap();
        assert_ne!(old_bytes, new_bytes);
        // Old filters under an old manifest, new filters under a new one: removable.
        assert!(deny_filter_check(&old, &old_bytes).is_ok());
        assert!(deny_filter_check(&new, &new_bytes).is_ok());
        // The other combination is never accepted (not "any of the two").
        assert!(deny_filter_check(&old, &new_bytes).is_err());
        assert!(deny_filter_check(&new, &old_bytes).is_err());
        // A manifest of every older schema reads the old condition.
        for schema in [5, 6, 7] {
            old.schema_version = schema;
            assert_eq!(
                expected_condition_bytes(&old, ConditionKind::Deny).unwrap(),
                old_bytes
            );
        }
        new.schema_version = NETWORK_SCHEMA;
        assert_eq!(
            expected_condition_bytes(&new, ConditionKind::Deny).unwrap(),
            new_bytes
        );
        // Schemas 8 and 11 (runner without git settings), 12 and 13 (runner without crash mode) and 14 and 15 share the condition of
        // schema 8; every one of them is removable, none accepts the pre-8 condition.
        for schema in [
            GIT_OLD_SCHEMA,
            GIT_OLD_NETWORK_SCHEMA,
            CRASH_OLD_SCHEMA,
            CRASH_OLD_NETWORK_SCHEMA,
            SCHEMA,
            NETWORK_SCHEMA,
        ] {
            new.schema_version = schema;
            assert_eq!(
                expected_condition_bytes(&new, ConditionKind::Deny).unwrap(),
                new_bytes,
                "schema {schema}"
            );
            assert!(
                deny_filter_check(&new, &new_bytes).is_ok(),
                "schema {schema}"
            );
            assert!(
                deny_filter_check(&new, &old_bytes).is_err(),
                "schema {schema}"
            );
        }
    }

    fn junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd.exe")
            .arg("/d")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(status.status.success(), "mklink /J failed");
    }

    #[test]
    fn refuses_system_locations_and_shallow_paths() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let mut paths = vec![
            format!("{drive}\\"),
            format!("{drive}\\Windows"),
            format!("{drive}\\Users"),
        ];
        paths.extend(
            ["ProgramFiles", "ProgramData", "USERPROFILE"]
                .iter()
                .filter_map(|v| std::env::var(v).ok()),
        );
        for path in paths {
            assert!(Pinned::open(Path::new(&path), "test").is_err(), "{path}");
        }
        let directory = tempfile::tempdir().unwrap();
        let nested = directory.path().join("provision");
        std::fs::create_dir(&nested).unwrap();
        assert!(Pinned::open(&nested, "test").is_ok());
        assert!(
            Pinned::open(&nested.join("..").join("provision"), "test")
                .err()
                .unwrap()
                .to_string()
                .contains("..")
        );
        assert!(Pinned::open(Path::new("relative"), "test").is_err());
    }

    #[test]
    fn refuses_a_user_profile_directory() {
        let profile = std::fs::canonicalize(std::env::var_os("USERPROFILE").unwrap()).unwrap();
        let error = check_location(&profile, "test").unwrap_err().to_string();
        assert!(error.contains("user profile directory"), "{error}");
        // Any other direct child of the Users root is a home folder as well.
        let sibling = profile.parent().unwrap().join("someone-else");
        assert!(check_location(&sibling, "test").is_err());
    }

    #[test]
    fn rejects_junctions_in_the_path_or_as_the_target() {
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("real");
        std::fs::create_dir_all(real.join("child")).unwrap();
        let link = directory.path().join("link");
        junction(&link, &real);
        let error = Pinned::open(&link, "test").err().unwrap().to_string();
        assert!(error.contains("Reparse"), "{error}");
        let through = Pinned::open(&link.join("child"), "test")
            .err()
            .unwrap()
            .to_string();
        assert!(through.contains("Reparse"), "{through}");
        assert!(Pinned::open(&real.join("child"), "test").is_ok());
    }

    #[test]
    fn owner_must_be_administrators_or_system() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("owned");
        std::fs::create_dir(&path).unwrap();
        let pinned = Pinned::open(&path, "test").unwrap();
        let (owner, _) = directory_security(pinned.dir.as_raw_handle()).unwrap();
        // An unelevated test run owns the directory itself: must be refused.
        // An elevated one gets Administrators as default owner: accepted.
        let result = pinned.require_trusted_owner();
        assert_eq!(result.is_ok(), trusted_owner(&owner), "{owner}");
        if !trusted_owner(&owner) {
            assert!(result.unwrap_err().to_string().contains("owner"));
            assert_eq!(owner, current_sid().unwrap());
        }
        assert!(trusted_owner(ADMIN) && trusted_owner(SYSTEM));
        assert!(!trusted_owner(USERS) && !trusted_owner("S-1-1-0"));
    }

    #[test]
    fn acl_and_marker_requirements() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ws");
        std::fs::create_dir(&path).unwrap();
        let host = current_sid().unwrap();
        // Make the ACL deterministic: only the host (plus SYSTEM) has an entry.
        set_acl(
            &path,
            &format!("O:{host}D:P(A;OICI;FA;;;{host})(A;OICI;FA;;;SY)"),
        )
        .unwrap();
        let pinned = Pinned::open(&path, "workspace").unwrap();
        assert!(pinned.require_ace(&host).is_ok());
        assert!(pinned.require_ace(USER).is_err());
        assert!(pinned.require_file("provisioning.json").is_err());
        std::fs::write(path.join("provisioning.json"), b"{}").unwrap();
        assert!(pinned.require_file("provisioning.json").is_ok());
        // A directory with that name is not a manifest.
        std::fs::create_dir(path.join("provisioning.pending")).unwrap();
        assert!(pinned.require_file("provisioning.pending").is_err());
    }

    #[test]
    fn removal_unlinks_junctions_and_deletes_the_manifest_last() {
        let directory = tempfile::tempdir().unwrap();
        let outside = directory.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep.txt"), b"not ours").unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub").join("x"), b"x").unwrap();
        std::fs::write(root.join("a.txt"), b"a").unwrap();
        std::fs::write(root.join("provisioning.pending"), b"{}").unwrap();
        junction(&root.join("link"), &outside);
        let pinned = Pinned::open(&root, "root").unwrap();
        pinned.clear(&MANIFESTS).unwrap();
        let left: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["provisioning.pending"]);
        assert!(outside.join("keep.txt").exists(), "junction was followed");
        pinned.finish(&MANIFESTS).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn missing_manifest_is_reported_and_non_files_refused() {
        let directory = tempfile::tempdir().unwrap();
        let error = read_manifest(directory.path()).unwrap_err();
        assert!(
            error.to_string().contains("No provisioning.json"),
            "{error}"
        );
        std::fs::create_dir(directory.path().join("provisioning.json")).unwrap();
        assert!(read_manifest(directory.path()).is_err());
    }

    #[test]
    fn pending_manifest_is_readable_for_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = serde_json::to_vec(&manifest()).unwrap();
        std::fs::write(directory.path().join("provisioning.pending"), bytes).unwrap();
        let (read, name) = read_manifest(directory.path()).unwrap();
        assert_eq!(
            (read.username.as_str(), name),
            (NAME, "provisioning.pending")
        );
        // The test manifest has an empty package SID: allowed only as pending.
        assert!(!validate_manifest(&read, true).unwrap());
        assert!(validate_manifest(&read, false).is_err());
    }

    #[test]
    fn manifest_identity_must_have_the_provisioned_shape() {
        let mut good = manifest();
        good.appcontainer_sid = appcontainer::package_sid(USER).unwrap();
        assert!(validate_manifest(&good, false).unwrap());
        assert!(validate_manifest(&good, true).unwrap());
        // Package SID of another account, or an empty one in a final manifest.
        let mut foreign = good.clone();
        foreign.appcontainer_sid = appcontainer::package_sid(WRITER).unwrap();
        assert!(validate_manifest(&foreign, true).is_err());
        let mut empty = good.clone();
        empty.appcontainer_sid.clear();
        assert!(validate_manifest(&empty, false).is_err());
        let tweaks: [fn(&mut ProvisionManifest); 8] = [
            |m| m.username = "Administrator".into(),
            |m| m.username = "wwbox_xyz".into(),
            |m| m.user_sid = ADMIN.into(),
            |m| m.user_sid = "S-1-5-18".into(),
            |m| m.user_sid = format!("{USER} "),
            |m| m.writer_sid = "not-a-sid".into(),
            |m| m.network_filter_keys.pop().map(drop).unwrap(),
            |m| m.network_filter_keys[0] = "not-a-guid".into(),
        ];
        for (index, tweak) in tweaks.iter().enumerate() {
            let mut m = good.clone();
            tweak(&mut m);
            assert!(validate_manifest(&m, false).is_err(), "case {index}");
        }
        // The optional proxy option is validated with the same strictness.
        let proxy = NetworkProxyManifest {
            ports: ProxyPorts {
                start: 60080,
                end: 60089,
            },
            permit_filter_keys: network::PermitLayer::ALL
                .iter()
                .map(|_| uuid::Uuid::new_v4().to_string())
                .collect(),
            loopback_exempt: true,
            tree: PathBuf::from("C:/root/toolchains/net"),
            ca_bundle_sha256: String::new(),
        };
        let mut with_proxy = good.clone();
        with_proxy.network_proxy = Some(proxy);
        assert!(validate_manifest(&with_proxy, false).unwrap());
        let proxy_tweaks: [fn(&mut NetworkProxyManifest); 5] = [
            |p| drop(p.permit_filter_keys.pop()),
            |p| p.permit_filter_keys[2] = "not-a-guid".into(),
            |p| p.ports.end = 60100, // 21 ports
            |p| p.ports.start = 80,
            |p| p.ports.end = 60000, // end before start
        ];
        for (index, tweak) in proxy_tweaks.iter().enumerate() {
            let mut m = with_proxy.clone();
            tweak(m.network_proxy.as_mut().unwrap());
            assert!(validate_manifest(&m, false).is_err(), "proxy case {index}");
        }
    }

    #[test]
    fn workspace_removal_needs_verified_anchors_and_all_three_aces() {
        assert!(workspace_refusal(false, true, true).is_some());
        assert!(workspace_refusal(true, false, false).is_some());
        assert!(workspace_refusal(true, true, false).is_none());
        assert!(workspace_refusal(true, false, true).is_none());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ws");
        std::fs::create_dir(&path).unwrap();
        let host = current_sid().unwrap();
        let sddl = |extra: &str| format!("O:{host}D:P(A;OICI;FA;;;{host}){extra}");
        set_acl(
            &path,
            &sddl(&format!(
                "(A;OICI;0x1301bf;;;{USER})(A;OICI;0x1301bf;;;{WRITER})"
            )),
        )
        .unwrap();
        let pinned = Pinned::open(&path, "workspace").unwrap();
        let package = appcontainer::package_sid(USER).unwrap();
        // Missing the package ACE: refused.
        assert!(pinned.require_aces(&[USER, &package, WRITER]).is_err());
        assert!(pinned.require_aces(&[USER, WRITER]).is_ok());
        drop(pinned);
        set_acl(
            &path,
            &sddl(&format!(
                "(A;OICI;0x1301bf;;;{USER})(A;OICI;0x1301bf;;;{package})(A;OICI;0x1301bf;;;{WRITER})"
            )),
        )
        .unwrap();
        let pinned = Pinned::open(&path, "workspace").unwrap();
        assert!(pinned.require_aces(&[USER, &package, WRITER]).is_ok());
    }

    #[test]
    fn only_none_mapped_means_absent_account() {
        assert!(is_absent_account_error(ERROR_NONE_MAPPED));
        for code in [
            ERROR_ACCESS_DENIED,
            ERROR_INSUFFICIENT_BUFFER,
            1722, // RPC server unavailable
            ERROR_FILE_NOT_FOUND,
            0,
        ] {
            assert!(!is_absent_account_error(code), "{code}");
        }
        // Read-only native lookup of a name that cannot exist.
        assert_eq!(lookup_account("wwbox_000000000000").unwrap(), None);
        assert!(lookup_account("wwbox_\0").is_err());
        let me = std::env::var("USERNAME").unwrap();
        assert_eq!(lookup_account(&me).unwrap(), Some(current_sid().unwrap()));
    }

    #[test]
    fn profile_errors_and_leaf_names_are_classified() {
        for code in [ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND] {
            assert_eq!(classify_profile_error(code), ProfileFailure::Absent);
        }
        for code in [
            ERROR_SHARING_VIOLATION,
            ERROR_ACCESS_DENIED,
            ERROR_LOCK_VIOLATION,
        ] {
            assert_eq!(classify_profile_error(code), ProfileFailure::Transient);
        }
        for code in [ERROR_INVALID_PARAMETER, ERROR_NONE_MAPPED, 1722] {
            assert_eq!(classify_profile_error(code), ProfileFailure::Fatal);
        }
        assert!(profile_leaf_matches(
            Path::new(r"C:\Users\wwbox_0123456789ab"),
            NAME
        ));
        assert!(profile_leaf_matches(
            Path::new(r"C:\Users\WWBOX_0123456789AB"),
            NAME
        ));
        assert!(!profile_leaf_matches(Path::new(r"C:\Users\Philip"), NAME));
        assert!(!profile_leaf_matches(
            Path::new(r"C:\Users\wwbox_0123456789ab\x"),
            NAME
        ));
        // No account and no ProfileList entry: nothing to delete, no error.
        assert_eq!(profile_image_path(USER).unwrap(), None);
    }

    #[test]
    fn wfp_objects_are_matched_by_name_key_and_account() {
        let name = network_object_name(NAME);
        assert_eq!(name, "werkWorker wwbox_0123456789ab network deny");
        let wide_name = wide(&name).unwrap();
        assert!(wide_ptr_equals(wide_name.as_ptr(), &name));
        assert!(!wide_ptr_equals(wide_name.as_ptr(), "other"));
        assert!(!wide_ptr_equals(null(), &name));

        let mut current = manifest();
        current.appcontainer_sid = "S-1-15-2-1-2-3-4-5-6-7".into();
        let expected = expected_condition_bytes(&current, ConditionKind::Deny).unwrap();
        let mut other_account = current.clone();
        other_account.user_sid = WRITER.into();
        let other = expected_condition_bytes(&other_account, ConditionKind::Deny).unwrap();
        let (layer, condition_key) = DENY_FILTERS[0];
        let key = guid(&uuid::Uuid::new_v4().to_string()).unwrap();
        let sublayer = guid(&uuid::Uuid::new_v4().to_string()).unwrap();
        let mut blob = FWP_BYTE_BLOB {
            size: expected.len() as u32,
            data: expected.as_ptr().cast_mut(),
        };
        let mut condition = FWPM_FILTER_CONDITION0 {
            fieldKey: condition_key,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { sd: &mut blob },
            },
        };
        let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
        filter.filterKey = key;
        filter.displayData.name = wide_name.as_ptr().cast_mut();
        filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
        filter.layerKey = layer;
        filter.subLayerKey = sublayer;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = 15;
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut condition;
        filter.action.r#type = FWP_ACTION_BLOCK;
        let check = |f: &FWPM_FILTER0, bytes: &[u8], name: &str| {
            check_deny_filter(f, key, layer, condition_key, sublayer, name, bytes)
        };
        assert!(check(&filter, &expected, &name).is_ok());
        // Same filter bound to another account's descriptor, or another name.
        assert!(check(&filter, &other, &name).is_err());
        assert!(
            check(
                &filter,
                &expected,
                "werkWorker wwbox_ffffffffffff network deny"
            )
            .is_err()
        );
        // Wrong sublayer, wrong layer, more than one condition.
        let mut moved = filter;
        moved.subLayerKey = guid(&uuid::Uuid::new_v4().to_string()).unwrap();
        assert!(check(&moved, &expected, &name).is_err());
        let mut moved = filter;
        moved.layerKey = DENY_FILTERS[1].0;
        assert!(check(&moved, &expected, &name).is_err());
        let mut extra = filter;
        extra.numFilterConditions = 2;
        assert!(check(&extra, &expected, &name).is_err());

        let sub = FWPM_SUBLAYER0 {
            subLayerKey: sublayer,
            displayData: FWPM_DISPLAY_DATA0 {
                name: wide_name.as_ptr().cast_mut(),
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
        assert!(check_sublayer(&sub, sublayer, &name).is_ok());
        assert!(check_sublayer(&sub, sublayer, "other").is_err());
        assert!(check_sublayer(&sub, key, &name).is_err());
    }
}
