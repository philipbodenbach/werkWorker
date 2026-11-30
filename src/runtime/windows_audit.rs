//! Read-only audit of what the sandbox payload could write on the host (`ww sandbox doctor
//! --audit`). No process is created and nothing is written.
//!
//! The payload runs with a write-restricted token (restricting SIDs: writer + Everyone) in a
//! zero-capability AppContainer. Windows applies the account, write-restriction, AppContainer and
//! mandatory-integrity rules to such a token in ways that cannot be reproduced by modelling (an
//! AppContainer token is not simply "a Low token plus an extra SID check"). So the verdict is
//! never modelled: it is `AccessCheck` against the real kind of token.
//!
//! * The host logs the dedicated account on and builds the payload token with the same function
//!   as the runner (`restricted_token_from`), then turns it into a lowbox (AppContainer) token for
//!   the manifest's package SID with `NtCreateLowBoxToken` (no capabilities, no handles). That
//!   needs no privilege, creates no process and, unlike `CreateAppContainerToken`, no named
//!   object directory. A duplicate impersonation copy is what `AccessCheck` uses.
//! * `sandbox_audit::evaluate` walks the DACL afterwards only to explain which entry granted the
//!   access. It never decides.
//!
//! Deviations from a launch, stated honestly: a launch decrypts the credential and logs on inside
//! the hash-pinned runner (`--host-launcher`, `CreateProcessWithLogonW`); the audit does both in
//! `ww.exe` with `LogonUserW`, because creating a process for an audit would be worse. The launch
//! token additionally carries the host's logon SID as a deny-only entry, which the audit
//! token lacks, so the audit may report slightly more than a launch could actually write, never
//! less. The password is dropped (and zeroed) right after the logon, and the logon token is closed
//! as soon as the lowbox token exists.
use super::{
    windows_provision, windows_tree_runner as runner,
    windows_tree_runner::{token_groups, token_information},
};
use crate::{
    core::{Result, WorkerError},
    sandbox_audit::{
        ALL_APP_PACKAGES, ALL_RESTRICTED_APP_PACKAGES, Ace, Acl, Budget, EVERYONE, Identity, Kind,
        Limits, Probe, Report, Stop, assess, cap_entries,
    },
};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, c_void},
    mem::{size_of, zeroed},
    os::windows::{
        ffi::OsStrExt,
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::Registry::*,
};

/// `OBJECT_ATTRIBUTES`; only `length` is set for the lowbox token.
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut c_void,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateLowBoxToken(
        token: *mut HANDLE,
        existing: HANDLE,
        access: u32,
        attributes: *const ObjectAttributes,
        package_sid: PSID,
        capability_count: u32,
        capabilities: *const SID_AND_ATTRIBUTES,
        handle_count: u32,
        handles: *const HANDLE,
    ) -> i32;
}

const MAXIMUM_ALLOWED_ACCESS: u32 = 0x0200_0000;
const LOW_INTEGRITY: &str = "S-1-16-4096";
const SE_GROUP_ENABLED: u32 = 0x4;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
const SE_GROUP_INTEGRITY: u32 = 0x20;
const REPARSE: u32 = FILE_ATTRIBUTE_REPARSE_POINT;
const INHERIT_ONLY_ACE: u8 = 0x08;
/// Named device objects the payload or its toolchain may meet. `\Device\KsecDD` is the known,
/// documented Everyone-writable device (see docs/security.md).
const DEVICES: &[&str] = &[
    "KsecDD",
    "CNG",
    "Null",
    "ConDrv",
    "DeviceApi",
    "NamedPipe",
    "Mailslot",
    "Afd",
];
const FILE_PROBES: &[(&str, u32)] = &[("write data", 0x2), ("append data", 0x4)];
const KEY_PROBES: &[(&str, u32)] = &[("set value", 0x2), ("create subkey", 0x4)];

fn failed(operation: &str) -> WorkerError {
    let code = unsafe { GetLastError() };
    WorkerError::new(
        "audit_failed",
        format!("{operation}: Windows error {code:#x}"),
    )
}
fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}
fn sid_text(sid: PSID) -> Option<String> {
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return None;
    }
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return None;
    }
    let _memory = Local(text.cast());
    let mut length = 0;
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(
            text, length,
        )))
    }
}
fn owned(handle: HANDLE) -> Option<OwnedHandle> {
    (!handle.is_null() && handle != INVALID_HANDLE_VALUE)
        .then(|| unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// The payload identity: the real token for `AccessCheck`, and the SID sets that only explain
/// which DACL entry granted an access.
struct Payload {
    /// Impersonation copy of the real payload token (restricted, lowbox, Low integrity).
    token: OwnedHandle,
    account: Vec<String>,
    restricting: Vec<String>,
    container: Vec<String>,
}

fn enabled_groups(token: HANDLE) -> Result<Vec<String>> {
    let mut sids = Vec::new();
    let user = token_information(token, TokenUser).map_err(|_| failed("Read token user"))?;
    if let Some(sid) = sid_text(unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid }) {
        sids.push(sid);
    }
    let groups = token_information(token, TokenGroups).map_err(|_| failed("Read token groups"))?;
    for entry in token_groups(&groups).map_err(|_| failed("Read token groups"))? {
        if entry.Attributes & SE_GROUP_ENABLED != 0
            && entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0
            && let Some(sid) = sid_text(entry.Sid)
        {
            sids.push(sid);
        }
    }
    Ok(sids)
}

fn integrity_sid(token: HANDLE) -> Option<String> {
    let label = token_information(token, TokenIntegrityLevel).ok()?;
    sid_text(unsafe { (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid })
}

/// Impersonation copy of the lowbox token for `package`, derived from `restricted`. Lowbox
/// tokens are Low integrity; the level is set (lowering needs no privilege) if it is not.
fn lowbox_token(restricted: HANDLE, package: &str) -> Result<OwnedHandle> {
    let mut package_sid = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(package).as_ptr(), &mut package_sid) } == 0 {
        return Err(failed("Parse the AppContainer package SID"));
    }
    let _package = Local(package_sid);
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: null_mut(),
        attributes: 0,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut lowbox = null_mut();
    let status = unsafe {
        NtCreateLowBoxToken(
            &mut lowbox,
            restricted,
            MAXIMUM_ALLOWED_ACCESS,
            &attributes,
            package_sid,
            0,
            null(),
            0,
            null(),
        )
    };
    let lowbox = owned(lowbox).filter(|_| status >= 0).ok_or_else(|| {
        WorkerError::new(
            "audit_failed",
            format!("Create the AppContainer token: NTSTATUS {status:#x}"),
        )
    })?;
    let mut copy = null_mut();
    if unsafe {
        DuplicateTokenEx(
            lowbox.as_raw_handle(),
            MAXIMUM_ALLOWED_ACCESS,
            null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut copy,
        )
    } == 0
    {
        return Err(failed("Duplicate the AppContainer token"));
    }
    let copy = owned(copy).ok_or_else(|| failed("Duplicate the AppContainer token"))?;
    if integrity_sid(copy.as_raw_handle()).as_deref() != Some(LOW_INTEGRITY) {
        let mut low = null_mut();
        if unsafe { ConvertStringSidToSidW(wide(LOW_INTEGRITY).as_ptr(), &mut low) } == 0 {
            return Err(failed("Parse Low integrity SID"));
        }
        let _low = Local(low);
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: low,
                Attributes: SE_GROUP_INTEGRITY,
            },
        };
        let length = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + unsafe { GetLengthSid(low) };
        if unsafe {
            SetTokenInformation(
                copy.as_raw_handle(),
                TokenIntegrityLevel,
                (&label as *const TOKEN_MANDATORY_LABEL).cast(),
                length,
            )
        } == 0
        {
            return Err(failed("Lower the audit token to Low integrity"));
        }
    }
    Ok(copy)
}

fn payload_from(restricted: HANDLE, package: &str, writer: &str) -> Result<Payload> {
    Ok(Payload {
        account: enabled_groups(restricted)?,
        restricting: vec![writer.to_string(), EVERYONE.to_string()],
        container: vec![
            package.to_string(),
            ALL_APP_PACKAGES.to_string(),
            ALL_RESTRICTED_APP_PACKAGES.to_string(),
        ],
        token: lowbox_token(restricted, package)?,
    })
}

/// Log the dedicated account on and build its real payload token (see the module comment for
/// how this differs from a launch).
fn sandbox_payload(provisioning: &windows_provision::Provisioning) -> Result<Payload> {
    let manifest = &provisioning.manifest;
    let username = wide(&manifest.username);
    let domain = wide(".");
    let mut login = null_mut();
    let logged_on = {
        let password = provisioning.password()?;
        let ok = unsafe {
            LogonUserW(
                username.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &mut login,
            )
        };
        let code = unsafe { GetLastError() };
        // The password is zeroed here, before anything else happens.
        drop(password);
        (ok, code)
    };
    if logged_on.0 == 0 {
        return Err(WorkerError::new(
            "audit_logon_failed",
            format!(
                "Log on the sandbox account: Windows error {:#x}",
                logged_on.1
            ),
        ));
    }
    let login = owned(login).ok_or_else(|| failed("Log on the sandbox account"))?;
    let restricted = runner::restricted_token_from(
        login.as_raw_handle(),
        &manifest.host_sid,
        &manifest.appcontainer_sid,
        &manifest.writer_sid,
    )
    .map_err(|error| {
        WorkerError::new("audit_failed", format!("Build the payload token: {error}"))
    })?;
    let payload = payload_from(
        restricted.as_raw_handle(),
        &manifest.appcontainer_sid,
        &manifest.writer_sid,
    );
    // The logon token is not needed once the lowbox token exists.
    drop(login);
    payload
}

/// A security descriptor read with READ_CONTROL only.
struct Descriptor {
    sd: Local,
    acl: Acl,
}
fn read_acl(dacl: *mut ACL) -> Acl {
    if dacl.is_null() {
        return Acl::Null;
    }
    let count = unsafe { (*dacl).AceCount };
    let mut aces = Vec::new();
    for index in 0..u32::from(count) {
        let mut ace: *mut c_void = null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
            continue;
        }
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        // 0/1: allow/deny, 9/10: conditional allow/deny. Only used to explain a grant.
        let allow = match header.AceType {
            0 | 9 => true,
            1 | 10 => false,
            _ => continue,
        };
        let mask = unsafe { *ace.cast::<u8>().add(4).cast::<u32>() };
        let sid = unsafe { ace.cast::<u8>().add(8) }.cast::<c_void>();
        if let Some(sid) = sid_text(sid) {
            aces.push(Ace {
                allow,
                sid,
                mask,
                inherit_only: header.AceFlags & INHERIT_ONLY_ACE != 0,
            });
        }
    }
    Acl::Aces(aces)
}
fn read_descriptor(handle: HANDLE, kind: SE_OBJECT_TYPE) -> Option<Descriptor> {
    let (mut owner, mut group, mut dacl, mut sacl, mut sd) =
        (null_mut(), null_mut(), null_mut(), null_mut(), null_mut());
    // Owner, group, DACL and the integrity label (LABEL_SECURITY_INFORMATION, 0x10): all
    // readable with READ_CONTROL.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            kind,
            OWNER_SECURITY_INFORMATION
                | GROUP_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | LABEL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if status != ERROR_SUCCESS || sd.is_null() {
        return None;
    }
    Some(Descriptor {
        sd: Local(sd),
        acl: read_acl(dacl),
    })
}

/// `AccessCheck` for every probed right; `Err` carries the Windows error of a failed call, so a
/// failure is never mistaken for "denied".
fn token_probes(
    token: HANDLE,
    descriptor: &Descriptor,
    mapping: &GENERIC_MAPPING,
    probes: &[(&'static str, u32)],
) -> std::result::Result<Vec<Probe>, u32> {
    let mut results = Vec::new();
    for &(right, mask) in probes {
        let mut set: PRIVILEGE_SET = unsafe { zeroed() };
        let mut set_length = size_of::<PRIVILEGE_SET>() as u32;
        let (mut granted, mut status) = (0u32, 0i32);
        let ok = unsafe {
            AccessCheck(
                descriptor.sd.0,
                token,
                mask,
                mapping,
                &mut set,
                &mut set_length,
                &mut granted,
                &mut status,
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        results.push(Probe {
            right,
            mask,
            token_granted: status != 0 && granted & mask == mask,
        });
    }
    Ok(results)
}

const FILE_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
    GenericRead: 0x0012_0089,
    GenericWrite: 0x0012_0116,
    GenericExecute: 0x0012_00a0,
    GenericAll: 0x001f_01ff,
};
const KEY_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
    GenericRead: 0x0002_0019,
    GenericWrite: 0x0002_0006,
    GenericExecute: 0x0002_0019,
    GenericAll: 0x000f_003f,
};

fn reason_for(code: u32) -> String {
    if code == ERROR_ACCESS_DENIED {
        "access denied".to_string()
    } else {
        format!("Windows error {code}")
    }
}

struct Auditor {
    payload: Payload,
    budget: Budget,
    report: Report,
    seen: BTreeSet<String>,
    stopped: bool,
}
impl Auditor {
    fn new(payload: Payload, limits: Limits) -> Self {
        Self {
            payload,
            report: Report::new(limits.clone()),
            budget: Budget::new(limits),
            seen: BTreeSet::new(),
            stopped: false,
        }
    }
    /// Count the object; false once a limit is hit (and then recorded in the report).
    fn admit(&mut self, display: &str) -> bool {
        if self.stopped || !self.seen.insert(display.to_lowercase()) {
            return false;
        }
        match self.budget.admit() {
            Ok(()) => true,
            Err(stop) => {
                self.stop(stop);
                false
            }
        }
    }
    fn stop(&mut self, stop: Stop) {
        if !self.stopped {
            self.stopped = true;
            self.report.truncated.push(stop.text().to_string());
        }
    }
    /// An open that failed: a missing object is no result, anything else is "not evaluated".
    fn open_failed(&mut self, display: &str, code: u32) {
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            return;
        }
        self.report.checked += 1;
        self.report
            .note_unevaluated(display, &format!("open failed: {}", reason_for(code)));
    }
    fn judge(
        &mut self,
        kind: Kind,
        display: &str,
        handle: HANDLE,
        object: SE_OBJECT_TYPE,
        mapping: &GENERIC_MAPPING,
        probes: &[(&'static str, u32)],
    ) {
        self.report.checked += 1;
        let Some(descriptor) = read_descriptor(handle, object) else {
            self.report
                .note_unevaluated(display, "security descriptor not readable");
            return;
        };
        let results = match token_probes(
            self.payload.token.as_raw_handle(),
            &descriptor,
            mapping,
            probes,
        ) {
            Ok(results) => results,
            Err(code) => {
                self.report.note_unevaluated(
                    display,
                    &format!("AccessCheck failed: {}", reason_for(code)),
                );
                return;
            }
        };
        let (account, restricting, container) = (
            as_refs(&self.payload.account),
            as_refs(&self.payload.restricting),
            as_refs(&self.payload.container),
        );
        let identity = Identity {
            account: &account,
            restricting: &restricting,
            app_container: &container,
        };
        if let Some(finding) = assess(kind, display, &descriptor.acl, &results, &identity) {
            self.report.findings.push(finding);
        }
    }
    fn file(&mut self, kind: Kind, path: &Path) {
        let display = path.display().to_string();
        if !self.admit(&display) {
            return;
        }
        let handle = unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        let Some(handle) = owned(handle) else {
            let code = unsafe { GetLastError() };
            self.open_failed(&display, code);
            return;
        };
        self.judge(
            kind,
            &display,
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            &FILE_MAPPING,
            FILE_PROBES,
        );
    }
    fn device(&mut self, name: &str) {
        let display = format!(r"\Device\{name}");
        if !self.admit(&display) {
            return;
        }
        let handle = unsafe {
            CreateFileW(
                wide(format!(r"\\.\GLOBALROOT\Device\{name}")).as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        let Some(handle) = owned(handle) else {
            let code = unsafe { GetLastError() };
            self.open_failed(&display, code);
            return;
        };
        self.judge(
            Kind::Device,
            &display,
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            &FILE_MAPPING,
            &FILE_PROBES[..1],
        );
    }
    /// Judge one key, opened with READ_CONTROL only (all the verdict needs).
    fn key(&mut self, root: HKEY, root_name: &str, sub: &str) -> bool {
        let display = if sub.is_empty() {
            root_name.to_string()
        } else {
            format!(r"{root_name}\{sub}")
        };
        if !self.admit(&display) {
            return false;
        }
        let mut key = null_mut();
        let status = unsafe { RegOpenKeyExW(root, wide(sub).as_ptr(), 0, READ_CONTROL, &mut key) };
        if status != ERROR_SUCCESS {
            self.open_failed(&display, status);
            return false;
        }
        self.judge(
            Kind::Registry,
            &display,
            key,
            SE_REGISTRY_KEY,
            &KEY_MAPPING,
            KEY_PROBES,
        );
        unsafe {
            RegCloseKey(key);
        }
        true
    }
    /// The names of the first-level subkeys of `sub`, enumerated with its own handle.
    fn subkey_names(&mut self, root: HKEY, root_name: &str, sub: &str) -> Vec<String> {
        let label = format!(r"{root_name}\{sub}");
        let mut key = null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                root,
                wide(sub).as_ptr(),
                0,
                KEY_ENUMERATE_SUB_KEYS,
                &mut key,
            )
        };
        if status != ERROR_SUCCESS {
            self.report.truncated.push(format!(
                "subkeys of {label} not listed: {}",
                reason_for(status)
            ));
            return Vec::new();
        }
        let max = self.budget.limits().max_per_root;
        let mut names = Vec::new();
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut length = name.len() as u32;
            let status = unsafe {
                RegEnumKeyExW(
                    key,
                    index,
                    name.as_mut_ptr(),
                    &mut length,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                self.report.truncated.push(format!(
                    "subkeys of {label} stopped early: {}",
                    reason_for(status)
                ));
                break;
            }
            if names.len() > max {
                break;
            }
            names.push(String::from_utf16_lossy(&name[..length as usize]));
        }
        unsafe {
            RegCloseKey(key);
        }
        names
    }
    /// A key and its first-level subkeys (no deeper).
    fn key_tree(&mut self, root: HKEY, root_name: &str, sub: &str) {
        if !self.key(root, root_name, sub) {
            return;
        }
        let mut names = self.subkey_names(root, root_name, sub);
        names.sort_by_key(|name| name.to_lowercase());
        let (names, dropped) = cap_entries(names, self.budget.limits().max_per_root);
        if dropped {
            self.report
                .truncated
                .push(format!("first-level keys of {root_name}\\{sub} capped"));
        }
        for name in names {
            let child = if sub.is_empty() {
                name
            } else {
                format!(r"{sub}\{name}")
            };
            self.key(root, root_name, &child);
            if self.stopped {
                break;
            }
        }
    }
    /// A directory and its first-level directories (no deeper, links are not followed). At most
    /// `max_per_root` entries of any kind are looked at.
    fn directory_tree(&mut self, kind: Kind, root: &Path) {
        self.file(kind, root);
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) => {
                if error.kind() != std::io::ErrorKind::NotFound {
                    let code = error.raw_os_error().unwrap_or(0) as u32;
                    self.report.note_unevaluated(
                        &format!("{} (first-level listing)", root.display()),
                        &reason_for(code),
                    );
                }
                return;
            }
        };
        let max = self.budget.limits().max_per_root;
        let mut directories = Vec::new();
        let mut capped = false;
        for (looked_at, entry) in entries.enumerate() {
            if looked_at >= max {
                capped = true;
                break;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    let code = error.raw_os_error().unwrap_or(0) as u32;
                    self.report.note_unevaluated(
                        &format!("{} (a first-level entry)", root.display()),
                        &reason_for(code),
                    );
                    continue;
                }
            };
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(error) => {
                    let code = error.raw_os_error().unwrap_or(0) as u32;
                    self.report
                        .note_unevaluated(&entry.path().display().to_string(), &reason_for(code));
                    continue;
                }
            };
            if metadata.file_attributes() & REPARSE != 0 {
                self.report.links_skipped += 1;
            } else if metadata.is_dir() {
                directories.push(entry.path());
            }
        }
        directories.sort_by_key(|path| path.to_string_lossy().to_lowercase());
        if capped {
            self.report
                .truncated
                .push(format!("first-level entries of {} capped", root.display()));
        }
        for directory in directories {
            self.file(Kind::Directory, &directory);
            if self.stopped {
                break;
            }
        }
    }
}
fn as_refs(list: &[String]) -> Vec<&str> {
    list.iter().map(String::as_str).collect()
}

fn fixed_volume_roots() -> Vec<PathBuf> {
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|bit| mask & (1 << bit) != 0)
        .map(|bit| PathBuf::from(format!("{}:\\", (b'A' + bit) as char)))
        .filter(|root| unsafe { GetDriveTypeW(wide(root).as_ptr()) } == 3)
        .collect()
}

fn run_targets(auditor: &mut Auditor) {
    for root in fixed_volume_roots() {
        auditor.directory_tree(Kind::VolumeRoot, &root);
    }
    let system_root = std::env::var_os("SystemRoot").map(PathBuf::from);
    let mut singles: Vec<PathBuf> = Vec::new();
    for variable in ["ProgramData", "PUBLIC"] {
        singles.extend(std::env::var_os(variable).map(PathBuf::from));
    }
    if let Some(root) = system_root {
        singles.push(root.join("Temp"));
        singles.push(root.join("Tasks"));
    }
    for path in singles {
        auditor.file(Kind::Directory, &path);
    }
    auditor.key_tree(HKEY_LOCAL_MACHINE, "HKLM", "SOFTWARE");
    auditor.key_tree(HKEY_USERS, "HKU", ".DEFAULT");
    for name in DEVICES {
        auditor.device(name);
    }
}

/// Audit with an already built payload identity (the part the tests drive without provisioning).
fn audit_with(payload: Payload, limits: Limits) -> Report {
    let mut auditor = Auditor::new(payload, limits);
    run_targets(&mut auditor);
    auditor.report
}

/// The audit of the provisioned sandbox. Read-only; needs no elevation.
pub fn audit(provisioning: &Path, limits: Limits) -> Result<Report> {
    // Every check of a launch except pinning a workspace (the audit needs none, and works when
    // the primary workspace folder is gone); it also refuses a record of another user.
    let loaded = windows_provision::load_for_audit(provisioning)?;
    let payload = sandbox_payload(&loaded)?;
    Ok(audit_with(payload, limits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox_audit::Check;
    use windows_sys::Win32::System::Threading::*;

    const PACKAGE: &str = "S-1-15-2-1-2-3-4-5-6-7";

    const WRITER: &str = "S-1-5-21-1-2-3-4242";

    /// The payload token in its production shape (LUA_TOKEN, restricting SIDs [writer, Everyone],
    /// deny-only logon SID) built by the runner's own `restricted_token_from` from this process's
    /// token, then made a lowbox token, so the audit logic runs without a provisioning.
    fn own_payload() -> Payload {
        let mut base = null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY
                        | TOKEN_DUPLICATE
                        | TOKEN_ASSIGN_PRIMARY
                        | TOKEN_ADJUST_DEFAULT
                        | TOKEN_ADJUST_PRIVILEGES,
                    &mut base,
                )
            },
            0
        );
        let base = owned(base).unwrap();
        let user = token_information(base.as_raw_handle(), TokenUser).unwrap();
        let host = sid_text(unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid }).unwrap();
        let restricted =
            runner::restricted_token_from(base.as_raw_handle(), &host, PACKAGE, WRITER).unwrap();
        payload_from(restricted.as_raw_handle(), PACKAGE, WRITER).unwrap()
    }

    /// Impersonates the token for its lifetime; reverts even if an assertion unwinds.
    struct Impersonation;
    impl Impersonation {
        fn of(token: HANDLE) -> Self {
            assert_ne!(unsafe { ImpersonateLoggedOnUser(token) }, 0);
            Self
        }
    }
    impl Drop for Impersonation {
        fn drop(&mut self) {
            unsafe {
                RevertToSelf();
            }
        }
    }
    fn directory_with(parent: &Path, name: &str, sddl: &str) -> PathBuf {
        let path = parent.join(name);
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide(sddl).as_ptr(),
                    1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0,
            "SDDL {sddl}"
        );
        let _descriptor = Local(descriptor);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        assert_ne!(
            unsafe { CreateDirectoryW(wide(&path).as_ptr(), &attributes) },
            0,
            "create {}",
            path.display()
        );
        path
    }

    fn token_u32(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> u32 {
        let storage = token_information(token, class).unwrap();
        unsafe { *storage.as_ptr().cast::<u32>() }
    }

    #[test]
    fn the_audit_token_is_a_restricted_low_appcontainer_token() {
        let payload = own_payload();
        let token = payload.token.as_raw_handle();
        assert_eq!(token_u32(token, TokenIsAppContainer), 1);
        assert_eq!(integrity_sid(token).as_deref(), Some(LOW_INTEGRITY));
        assert_ne!(unsafe { IsTokenRestricted(token) }, 0);
        let restricted = token_information(token, TokenRestrictedSids).unwrap();
        let sids: Vec<_> = token_groups(&restricted)
            .unwrap()
            .iter()
            .map(|entry| sid_text(entry.Sid).unwrap())
            .collect();
        let mut expected = vec![WRITER.to_string(), EVERYONE.to_string()];
        expected.sort();
        let mut sids = sids;
        sids.sort();
        assert_eq!(sids, expected);
        let identity = token_information(token, TokenAppContainerSid).unwrap();
        let package = unsafe {
            (*identity.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>()).TokenAppContainer
        };
        assert_eq!(sid_text(package).as_deref(), Some(PACKAGE));
        let capabilities = token_information(token, TokenCapabilities).unwrap();
        assert!(token_groups(&capabilities).unwrap().is_empty());
    }

    /// Whether `AccessCheck` grants `mask` to `token` under the DACL `sddl` (owner and group are
    /// added because `AccessCheck` needs a complete descriptor; WFP evaluates the same way).
    fn grants(token: HANDLE, dacl: &str, mask: u32) -> bool {
        grants_mapped(token, dacl, mask, ZERO_MAPPING)
    }
    const ZERO_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
        GenericRead: 0,
        GenericWrite: 0,
        GenericExecute: 0,
        GenericAll: 0,
    };
    /// The WFP object generic mapping (fwpmu.h, SDK 10.0.26100.0): FWPM_GENERIC_WRITE contains FWPM_ACTRL_ADD
    /// (0x1), so a write-restricted token may be checked in its restricted pass as well.
    const FWPM_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
        GenericRead: 0x2_01D4,
        GenericWrite: 0x3_040B,
        GenericExecute: 0x2_0220,
        GenericAll: 0xF_07FF,
    };
    fn grants_mapped(token: HANDLE, dacl: &str, mask: u32, mapping: GENERIC_MAPPING) -> bool {
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide(format!("O:SYG:SY{dacl}")).as_ptr(),
                    1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0,
            "SDDL {dacl}"
        );
        let descriptor = Local(descriptor);
        let mut set: PRIVILEGE_SET = unsafe { zeroed() };
        let mut set_length = size_of::<PRIVILEGE_SET>() as u32;
        let (mut granted, mut status) = (0u32, 0i32);
        assert_ne!(
            unsafe {
                AccessCheck(
                    descriptor.0,
                    token,
                    mask,
                    &mapping,
                    &mut set,
                    &mut set_length,
                    &mut granted,
                    &mut status,
                )
            },
            0,
            "AccessCheck failed: {:#x}",
            unsafe { GetLastError() }
        );
        status != 0 && granted == mask
    }

    /// The evidence behind the network-filter condition: WFP matches an account condition with
    /// an access check against the socket's token. A lowbox (AppContainer) token passes such a
    /// check only when the package SID is granted as well, so a condition naming only the
    /// account never matches the payload.
    #[test]
    fn a_lowbox_token_needs_the_package_grant_in_the_wfp_condition() {
        let own = own_payload();
        let payload = own.token.as_raw_handle();
        // The payload's own account, as the sandbox account is for a real payload.
        let user = own.account[0].clone();
        let mut base = null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE,
                    &mut base,
                )
            },
            0
        );
        let base = owned(base).unwrap();
        let mut plain = null_mut();
        assert_ne!(
            unsafe {
                DuplicateTokenEx(
                    base.as_raw_handle(),
                    MAXIMUM_ALLOWED_ACCESS,
                    null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut plain,
                )
            },
            0
        );
        let plain = owned(plain).unwrap();
        let lowbox = lowbox_token(base.as_raw_handle(), PACKAGE).unwrap();
        let account_only = format!("D:(A;;0x1;;;{user})");
        let with_package = format!("D:(A;;0x1;;;{user})(A;;0x1;;;{PACKAGE})");
        let seen = [
            ("plain", plain.as_raw_handle()),
            ("lowbox", lowbox.as_raw_handle()),
            ("payload", payload),
        ]
        .map(|(name, token)| {
            (
                name,
                grants(token, &account_only, 1),
                grants(token, &with_package, 1),
            )
        });
        eprintln!("(token, account-only SD, account+package SD): {seen:?}");
        assert!(seen[0].1 && seen[0].2, "plain token: {seen:?}");
        assert!(!seen[1].1 && seen[1].2, "lowbox token: {seen:?}");
        assert!(!seen[2].1 && seen[2].2, "payload token: {seen:?}");
    }

    /// The full matrix behind the production conditions (old account-only SD, deny SD, permit SD)
    /// for every token kind this account can hold, under a zero mapping and the WFP generic
    /// mapping. Negative controls: another package's lowbox token matches the deny SD but not
    /// the permit SD; descriptors naming another user match no token of this user (the same
    /// property as a token of another user failing the descriptor of this account).
    /// An LPAC token cannot be built unelevated; it is covered by the S-1-15-2-2 ACE of the deny SD.
    #[test]
    fn production_conditions_match_exactly_the_intended_tokens() {
        const OTHER_PACKAGE: &str = "S-1-15-2-9-9-9-9-9-9-9";
        let mut base = null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY
                        | TOKEN_DUPLICATE
                        | TOKEN_ASSIGN_PRIMARY
                        | TOKEN_ADJUST_DEFAULT
                        | TOKEN_ADJUST_PRIVILEGES,
                    &mut base,
                )
            },
            0
        );
        let base = owned(base).unwrap();
        let user = enabled_groups(base.as_raw_handle()).unwrap()[0].clone();
        let restricted =
            runner::restricted_token_from(base.as_raw_handle(), &user, PACKAGE, WRITER).unwrap();
        let mut plain = null_mut();
        assert_ne!(
            unsafe {
                DuplicateTokenEx(
                    base.as_raw_handle(),
                    MAXIMUM_ALLOWED_ACCESS,
                    null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut plain,
                )
            },
            0
        );
        let plain = owned(plain).unwrap();
        let tokens = [
            ("plain", plain),
            (
                "lowbox",
                lowbox_token(base.as_raw_handle(), PACKAGE).unwrap(),
            ),
            (
                "other-package lowbox",
                lowbox_token(base.as_raw_handle(), OTHER_PACKAGE).unwrap(),
            ),
            (
                "payload",
                payload_from(restricted.as_raw_handle(), PACKAGE, WRITER)
                    .unwrap()
                    .token,
            ),
            (
                "other-package payload",
                payload_from(restricted.as_raw_handle(), OTHER_PACKAGE, WRITER)
                    .unwrap()
                    .token,
            ),
        ];
        let stranger = "S-1-5-21-1-2-3-4001";
        let descriptors = |user: &str| {
            [
                ("old", format!("D:(A;;0x1;;;{user})")),
                (
                    "deny",
                    format!(
                        "D:(A;;0x1;;;{user})(A;;0x1;;;AC)(A;;0x1;;;S-1-15-2-2)(A;;0x1;;;{WRITER})"
                    ),
                ),
                (
                    "permit",
                    format!("D:(A;;0x1;;;{user})(A;;0x1;;;{PACKAGE})(A;;0x1;;;{WRITER})"),
                ),
            ]
        };
        // Expected per token (rows) and descriptor (old, deny, permit).
        let expected = [
            [true, true, true],   // plain
            [false, true, true],  // lowbox of the manifest package
            [false, true, false], // lowbox of another package
            [false, true, true],  // production payload token
            [false, true, false], // payload shape in another package
        ];
        let mut matrix = Vec::new();
        for (mapping_name, mapping) in [("zero", ZERO_MAPPING), ("fwpm", FWPM_MAPPING)] {
            for (row, (name, token)) in tokens.iter().enumerate() {
                for (column, (kind, sddl)) in descriptors(&user).iter().enumerate() {
                    let granted = grants_mapped(token.as_raw_handle(), sddl, 1, mapping);
                    matrix.push(format!("{mapping_name:4} {name:22} {kind:7} -> {granted}"));
                    assert_eq!(
                        granted, expected[row][column],
                        "{mapping_name} {name} vs {kind}"
                    );
                }
                for (kind, sddl) in descriptors(stranger) {
                    let granted = grants_mapped(token.as_raw_handle(), &sddl, 1, mapping);
                    matrix.push(format!(
                        "{mapping_name:4} {name:22} {kind:7} (other user) -> {granted}"
                    ));
                    assert!(!granted, "{mapping_name} {name} vs other-user {kind}");
                }
            }
        }
        // The mapping matters: a write-restricted, non-AppContainer token (restricting SIDs like
        // the payload's) against a descriptor without the writer ACE. Under the WFP mapping 0x1
        // is a write right, so the restricted pass runs and fails; with the writer ACE it passes.
        let mut write_restricted = null_mut();
        assert_ne!(
            unsafe {
                DuplicateTokenEx(
                    restricted.as_raw_handle(),
                    MAXIMUM_ALLOWED_ACCESS,
                    null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut write_restricted,
                )
            },
            0
        );
        let write_restricted = owned(write_restricted).unwrap();
        let without_writer = format!("D:(A;;0x1;;;{user})");
        let with_writer = format!("D:(A;;0x1;;;{user})(A;;0x1;;;{WRITER})");
        for (mapping_name, mapping, without_expected) in
            [("zero", ZERO_MAPPING, true), ("fwpm", FWPM_MAPPING, false)]
        {
            let token = write_restricted.as_raw_handle();
            let without = grants_mapped(token, &without_writer, 1, mapping);
            let with = grants_mapped(token, &with_writer, 1, mapping);
            matrix.push(format!(
                "{mapping_name:4} write-restricted non-AC  no writer ACE -> {without}, with writer ACE -> {with}"
            ));
            assert_eq!(
                without, without_expected,
                "{mapping_name} without writer ACE"
            );
            assert!(with, "{mapping_name} with writer ACE");
        }
        eprintln!("ACCESS CHECK MATRIX\n{}", matrix.join("\n"));
    }

    /// The table a real lowbox + write-restricted token produces (verified against real writes):
    /// Windows applies the integrity rule differently to AppContainer tokens, so a model that
    /// treated it as "Low token + extra SID check" under-reported.
    #[test]
    fn effective_access_follows_what_windows_grants_a_lowbox_token() {
        let scratch = tempfile::tempdir().unwrap();
        let aap = "(A;;FA;;;WD)(A;;FA;;;AC)";
        let cases = [
            // (name, sddl, writable)
            ("aap-medium-label", format!("D:P{aap}S:(ML;;NW;;;ME)"), true),
            ("aap-no-label", format!("D:P{aap}"), true),
            ("aap-low-label", format!("D:P{aap}S:(ML;;NW;;;LW)"), true),
            (
                "everyone-only-low-label",
                "D:P(A;;FA;;;WD)S:(ML;;NW;;;LW)".to_string(),
                false,
            ),
            (
                "everyone-only-no-label",
                "D:P(A;;FA;;;WD)".to_string(),
                false,
            ),
            (
                "restricted-packages",
                "D:P(A;;FA;;;WD)(A;;FA;;;S-1-15-2-2)S:(ML;;NW;;;LW)".to_string(),
                true,
            ),
            (
                "package-sid",
                format!("D:P(A;;FA;;;WD)(A;;FA;;;{PACKAGE})S:(ML;;NW;;;LW)"),
                true,
            ),
        ];
        let mut auditor = Auditor::new(own_payload(), Limits::default());
        let mut expected = Vec::new();
        for (name, sddl, writable) in &cases {
            let path = directory_with(scratch.path(), name, sddl);
            auditor.file(Kind::Directory, &path);
            if *writable {
                expected.push(path.display().to_string());
            }
        }
        let report = auditor.report;
        assert_eq!(report.checked, cases.len(), "{report:?}");
        assert_eq!(report.unreadable, 0, "{report:?}");
        let mut writable: Vec<_> = report.findings.iter().map(|f| f.path.clone()).collect();
        writable.sort();
        expected.sort();
        assert_eq!(writable, expected);
        // The DACL only explains: the AppContainer entry is named where there is one.
        let medium = report
            .findings
            .iter()
            .find(|f| f.path.ends_with("aap-medium-label"))
            .unwrap();
        assert!(medium.grants.iter().any(|g| g.check == Check::AppContainer));
    }

    #[test]
    fn the_verdict_agrees_with_a_real_open_for_write() {
        // The reviewer's ground truth: impersonate the token and really open for write.
        let scratch = tempfile::tempdir().unwrap();
        let payload = own_payload();
        let open = directory_with(
            scratch.path(),
            "open",
            "D:P(A;;FA;;;WD)(A;;FA;;;AC)S:(ML;;NW;;;ME)",
        );
        let closed = directory_with(scratch.path(), "closed", "D:P(A;;FA;;;WD)S:(ML;;NW;;;LW)");
        let can_write = |path: &Path| -> bool {
            let _impersonation = Impersonation::of(payload.token.as_raw_handle());
            let handle = unsafe {
                CreateFileW(
                    wide(path).as_ptr(),
                    0x2,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    null_mut(),
                )
            };
            owned(handle).is_some()
        };
        assert!(can_write(&open));
        assert!(!can_write(&closed));
    }

    #[test]
    fn an_object_that_cannot_be_opened_is_listed_not_ignored() {
        let mut auditor = Auditor::new(own_payload(), Limits::default());
        // A sharing violation or any non-"not found" failure must not read as "not writable".
        auditor.open_failed(r"C:\Windows\Temp", ERROR_ACCESS_DENIED);
        auditor.open_failed(r"C:\gone", ERROR_FILE_NOT_FOUND);
        auditor.open_failed(r"C:\busy", ERROR_SHARING_VIOLATION);
        assert_eq!(auditor.report.unreadable, 2);
        assert_eq!(auditor.report.not_evaluated[0].path, r"C:\Windows\Temp");
        assert!(
            auditor.report.not_evaluated[1]
                .reason
                .contains("Windows error")
        );
    }

    #[test]
    fn the_audit_stops_at_its_object_limit_and_reports_it() {
        let scratch = tempfile::tempdir().unwrap();
        for index in 0..5 {
            std::fs::create_dir(scratch.path().join(format!("d{index}"))).unwrap();
        }
        let limits = Limits {
            max_objects: 3,
            max_per_root: 100,
            max_seconds: 60,
        };
        let mut auditor = Auditor::new(own_payload(), limits);
        auditor.directory_tree(Kind::Directory, scratch.path());
        assert_eq!(auditor.report.checked, 3);
        assert_eq!(auditor.report.truncated, vec!["object limit reached"]);
    }

    #[test]
    fn the_per_root_cap_counts_entries_of_every_kind_and_visits_nothing_below() {
        let scratch = tempfile::tempdir().unwrap();
        for index in 0..4 {
            let child = scratch.path().join(format!("d{index}"));
            std::fs::create_dir(&child).unwrap();
            std::fs::create_dir(child.join("deeper")).unwrap();
        }
        for index in 0..10 {
            std::fs::write(scratch.path().join(format!("f{index}.txt")), b"").unwrap();
        }
        let limits = Limits {
            max_objects: 100,
            max_per_root: 2,
            max_seconds: 60,
        };
        let mut auditor = Auditor::new(own_payload(), limits);
        auditor.directory_tree(Kind::Directory, scratch.path());
        // Only two entries (of any kind) are looked at, so at most two folders plus the root.
        assert!(auditor.report.checked <= 3, "{:?}", auditor.report);
        assert!(auditor.report.truncated[0].contains("capped"));
    }

    #[test]
    fn the_real_target_list_runs_read_only_within_its_limits() {
        let limits = Limits {
            max_objects: 150,
            max_per_root: 20,
            max_seconds: 30,
        };
        let report = audit_with(own_payload(), limits);
        assert!(report.checked > 5, "{report:?}");
        assert!(report.checked <= 150);
        // Json and text render for a real report.
        assert_eq!(report.to_json()["writable"], report.writable());
        assert!(report.render().contains("host objects checked"));
    }
}
