//! Persisted trusted host configuration for the native sandbox:
//! `%APPDATA%\werkworker\native-sandbox.json` on Windows and
//! `$XDG_CONFIG_HOME/werkworker/native-sandbox.json` (else `~/.config/werkworker/...`) on Linux
//! and macOS.
//!
//! The file selects the Windows process-tree provisioning, the Linux process-tree toolchain or
//! the macOS process-tree profile and the process limits when the host did not pass
//! `--native-sandbox-config` / `--process-limits`. It is host-owned trusted input and is never
//! read from a workspace. On Linux and macOS it is only accepted when it is a plain file
//! (never a symlink) owned by the current user or root and neither it nor its directory is
//! writable by group or others.
//! On Windows it is only accepted when
//!
//! - it is an ordinary file (no reparse point),
//! - it is owned by the current user, Administrators or SYSTEM, and
//! - neither the file nor its directory grants write, delete or ACL-change access to
//!   anyone except SYSTEM, Administrators and the current user.
//!
//! The file is written with a protected DACL (SYSTEM, Administrators, current user).
use crate::core::{Result, WorkerError};
use crate::runtime::{
    LinuxProcessTreeConfig, MacosProcessTreeConfig, NativeSandboxConfig, ProcessLimits,
    WindowsProcessTreeConfig,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 16_384;

/// Content of `native-sandbox.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_process_tree: Option<WindowsProcessTreeConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux_process_tree: Option<LinuxProcessTreeConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macos_process_tree: Option<MacosProcessTreeConfig>,
    /// The macOS acceptances of `docs/cross-platform-sandbox.md`, same names and meaning as in
    /// [`NativeSandboxConfig`]. Exactly one copy: these top-level keys (the tree profile
    /// requires both).
    #[serde(skip_serializing_if = "is_false")]
    pub macos_path_based_workspace: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub macos_system_task_access: bool,
    /// Opt-in read/exec directories of the macOS tree profile (`ww sandbox setup
    /// --toolchain-dir`). Validated and stored canonical; see `runtime::toolchain_dirs`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub macos_toolchain_dirs: Vec<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_limits: Option<ProcessLimits>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl HostConfig {
    pub fn is_empty(&self) -> bool {
        self.windows_process_tree.is_none()
            && self.linux_process_tree.is_none()
            && self.macos_process_tree.is_none()
            && !self.macos_path_based_workspace
            && !self.macos_system_task_access
            && self.macos_toolchain_dirs.is_empty()
            && self.process_limits.is_none()
    }

    /// What the host file contributes to the native sandbox configuration when the host passed
    /// no `--native-sandbox-config`. The macOS acceptances are copied as saved (design D8).
    pub fn native_sandbox(&self) -> NativeSandboxConfig {
        NativeSandboxConfig {
            windows_process_tree: self.windows_process_tree.clone(),
            linux_process_tree: self.linux_process_tree.clone(),
            macos_process_tree: self.macos_process_tree.clone(),
            macos_path_based_workspace: self.macos_path_based_workspace,
            macos_system_task_access: self.macos_system_task_access,
            macos_toolchain_dirs: self.macos_toolchain_dirs.clone(),
            ..Default::default()
        }
    }

    /// The saved `process_limits` that apply to a run. On macOS they apply only when the
    /// process-tree profile is selected (`tree_selected`); single-process runs keep
    /// `--process-limits` or the built-in defaults, so their descriptor does not change after
    /// setup (design D12). Everywhere else they apply as saved.
    pub fn limits_for(&self, tree_selected: bool) -> Option<ProcessLimits> {
        self.limits_on(cfg!(target_os = "macos"), tree_selected)
    }

    fn limits_on(&self, macos: bool, tree_selected: bool) -> Option<ProcessLimits> {
        if macos && !tree_selected {
            return None;
        }
        self.process_limits.clone()
    }
}

/// The native configuration and process limits a run uses: what the host passed explicitly
/// (`--native-sandbox-config`, `--process-limits`) wins; otherwise the host file contributes
/// ([`HostConfig::native_sandbox`], [`HostConfig::limits_for`] with the tree profile selected
/// by the resulting native configuration); otherwise the defaults. `main` and the tests use
/// this one function so they cannot drift apart.
pub fn sandbox_parts(
    host: Option<&HostConfig>,
    native_override: Option<NativeSandboxConfig>,
    limits_override: Option<ProcessLimits>,
) -> (NativeSandboxConfig, ProcessLimits) {
    let native = native_override
        .or_else(|| host.map(HostConfig::native_sandbox))
        .unwrap_or_default();
    let limits = limits_override
        .or_else(|| host.and_then(|c| c.limits_for(native.macos_process_tree.is_some())))
        .unwrap_or_default();
    (native, limits)
}

/// Workspace recorded in the provisioning manifest (read-only, informational parse).
pub fn provisioned_workspace(config: &HostConfig) -> Option<PathBuf> {
    let manifest = &config.windows_process_tree.as_ref()?.provisioning;
    let bytes = std::fs::read(manifest)
        .ok()
        .filter(|b| b.len() <= 1 << 20)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value["workspace"].as_str().map(PathBuf::from)
}

fn same_directory(a: &Path, b: &Path) -> bool {
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canonical(a) == canonical(b)
}

/// The saved process-tree profile belongs to exactly one workspace. Returns that workspace
/// when `workspace` is a different one, so the caller falls back to the default
/// single-process profile (never to anything weaker). An unreadable manifest counts as
/// "applies": the launch checks then fail closed instead of silently switching profiles.
///
/// Attached project folders count as part of the provisioning, but only when the real folder
/// and its journal verify (the manifest is host-writable and proves nothing by itself).
pub fn outside_provisioned_workspace(config: &HostConfig, workspace: &Path) -> Option<PathBuf> {
    provisioned_workspace(config)
        .filter(|provisioned| !same_directory(provisioned, workspace))
        .filter(|_| !is_verified_attachment(config, workspace))
}

#[cfg(windows)]
fn is_verified_attachment(config: &HostConfig, workspace: &Path) -> bool {
    config.windows_process_tree.as_ref().is_some_and(|tree| {
        crate::runtime::windows_provision::attachment_admits(&tree.provisioning, workspace)
    })
}
#[cfg(not(windows))]
fn is_verified_attachment(_: &HostConfig, _: &Path) -> bool {
    false
}

fn invalid(message: impl Into<String>) -> WorkerError {
    WorkerError::new("invalid_sandbox_config", message)
}

/// Per-user configuration root: `%APPDATA%` on Windows, else `$XDG_CONFIG_HOME` or
/// `$HOME/.config`. The `werkworker` folder below it holds `config.json` and the host file.
pub fn user_config_root() -> Option<PathBuf> {
    config_root_from(
        cfg!(windows),
        std::env::var_os("APPDATA"),
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

fn config_root_from(
    windows: bool,
    appdata: Option<std::ffi::OsString>,
    xdg: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if windows {
        appdata.map(PathBuf::from)
    } else {
        xdg.map(PathBuf::from)
            .or_else(|| home.map(|home| PathBuf::from(home).join(".config")))
    }
}

/// `%APPDATA%\werkworker\native-sandbox.json` on Windows and
/// `$XDG_CONFIG_HOME/werkworker/native-sandbox.json` (else `~/.config/...`) on Linux and
/// macOS; `None` on other systems.
pub fn default_path() -> Option<PathBuf> {
    if !cfg!(any(windows, target_os = "linux", target_os = "macos")) {
        return None;
    }
    let root = user_config_root().filter(|root| !root.as_os_str().is_empty())?;
    Some(root.join("werkworker").join("native-sandbox.json"))
}

/// Load the default file. `Ok(None)` when none exists (or on an unsupported system); an existing file that
/// fails any trust check is an error, never silently ignored.
pub fn load_default() -> Result<Option<HostConfig>> {
    match default_path() {
        Some(path) if path.symlink_metadata().is_ok() => load(&path).map(Some),
        _ => Ok(None),
    }
}

/// Load and verify `path`, then parse it. A non-empty `macos_toolchain_dirs` is validated
/// (design D31) and replaced by its canonical form; an invalid list makes the whole file
/// unusable (fail closed).
pub fn load(path: &Path) -> Result<HostConfig> {
    let mut config = load_unvalidated(path)?;
    if !config.macos_toolchain_dirs.is_empty() {
        config.macos_toolchain_dirs =
            crate::runtime::toolchain_dirs::validate(&config.macos_toolchain_dirs)
                .map_err(|error| invalid(format!("{}: {}", path.display(), error.message)))?;
    }
    Ok(config)
}

/// Like [`load`] (trust checks and parsing) but without validating `macos_toolchain_dirs`,
/// so the removal of a setup still works when a saved directory has vanished or become
/// invalid. Never used to build a sandbox.
pub fn load_unvalidated(path: &Path) -> Result<HostConfig> {
    let bytes = read_trusted(path)?;
    serde_json::from_slice(&bytes).map_err(|e| {
        invalid(format!(
            "{} is not a valid host sandbox configuration: {e}",
            path.display()
        ))
    })
}

/// Write `config` with a protected DACL, replacing an existing file atomically.
pub fn save(path: &Path, config: &HostConfig) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(config)?;
    write_protected(path, &bytes)
}

/// Remove the provisioning entry; the file is deleted when nothing else remains.
pub fn remove_provisioning(path: &Path) -> Result<()> {
    let mut config = load_unvalidated(path)?;
    config.windows_process_tree = None;
    config.process_limits = None;
    finish_removal(path, config).map(|_| ())
}

/// Whether two limit sets are identical (compared by their serialized form).
pub fn same_limits(a: &ProcessLimits, b: &ProcessLimits) -> bool {
    serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
}

/// Remove the Linux process-tree entry; the file and its then empty directory are deleted
/// when nothing else remains. Saved `process_limits` are removed only when they are exactly
/// `written_by_setup` (what `ww sandbox setup` wrote); limits the user chose stay.
pub fn remove_linux_process_tree(path: &Path, written_by_setup: &ProcessLimits) -> Result<()> {
    let mut config = load_unvalidated(path)?;
    config.linux_process_tree = None;
    if config
        .process_limits
        .as_ref()
        .is_some_and(|limits| same_limits(limits, written_by_setup))
    {
        config.process_limits = None;
    }
    finish_removal(path, config).map(|_| ())
}

/// Remove the macOS process-tree entry and the two acceptances next to it; the file and its
/// then empty directory are deleted when nothing else remains. The acceptances and the toolchain
/// directories go with the profile so a removed setup leaves no opt-in behind (the single-process mode then needs them
/// passed again, which fails closed). Saved `process_limits` are removed only when they are
/// exactly `written_by_setup`; limits the user chose stay.
/// Returns whether the file was deleted.
pub fn remove_macos_process_tree(path: &Path, written_by_setup: &ProcessLimits) -> Result<bool> {
    let mut config = load_unvalidated(path)?;
    config.macos_process_tree = None;
    config.macos_path_based_workspace = false;
    config.macos_system_task_access = false;
    config.macos_toolchain_dirs.clear();
    if config
        .process_limits
        .as_ref()
        .is_some_and(|limits| same_limits(limits, written_by_setup))
    {
        config.process_limits = None;
    }
    finish_removal(path, config)
}

/// `Ok(true)` when the file was deleted, `Ok(false)` when it was rewritten.
fn finish_removal(path: &Path, config: HostConfig) -> Result<bool> {
    if config.is_empty() {
        std::fs::remove_file(path)?;
        if let Some(parent) = path.parent() {
            // Only an empty directory goes away; `config.json` of the TUI keeps it alive.
            let _ = std::fs::remove_dir(parent);
        }
        Ok(true)
    } else {
        save(path, &config)?;
        Ok(false)
    }
}

/// Owner is the current user or root, and group and others cannot write.
#[cfg(unix)]
fn trusted_mode(owner: u32, mode: u32, euid: u32) -> bool {
    (owner == euid || owner == 0) && mode & 0o022 == 0
}

#[cfg(unix)]
fn read_trusted(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let untrusted = |what: &str| {
        invalid(format!(
            "{} {what}; it must be owned by this user or root and not writable by group or others",
            path.display()
        ))
    };
    // Never follow a link: the file is opened with O_NOFOLLOW and checked by descriptor, so
    // nothing can be swapped between the check and the read.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| {
            invalid(format!(
                "{} cannot be opened as a plain file (links are refused)",
                path.display()
            ))
        })?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err(invalid(
            "Host sandbox configuration must be a bounded plain file",
        ));
    }
    if !trusted_mode(metadata.uid(), metadata.mode(), euid) {
        return Err(untrusted("is not trusted"));
    }
    if let Some(parent) = path.parent() {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let directory = std::fs::metadata(parent)?;
        if !trusted_mode(directory.uid(), directory.mode(), euid) {
            return Err(untrusted("lies in a directory that is not trusted"));
        }
    }
    let mut bytes = Vec::new();
    file.by_ref().take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(invalid("Host sandbox configuration exceeds 16 KiB"));
    }
    Ok(bytes)
}

#[cfg(not(any(unix, windows)))]
fn read_trusted(path: &Path) -> Result<Vec<u8>> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err(invalid(
            "Host sandbox configuration must be a bounded plain file",
        ));
    }
    Ok(std::fs::read(path)?)
}

#[cfg(not(windows))]
fn write_protected(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(parent) = path.parent() {
        // A new folder is private, so the file passes the trust check on the next read even
        // under a group-writable umask.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let temp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4().simple()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    std::io::Write::write_all(&mut file, bytes)?;
    drop(file);
    std::fs::rename(&temp, path)?;
    Ok(())
}

#[cfg(windows)]
pub use acl::{create_protected_file, current_sid_string, verify_trusted_file};

#[cfg(windows)]
fn read_trusted(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut file = acl::open_verified(path)?;
    if file.metadata()?.len() > MAX_BYTES {
        return Err(invalid("Host sandbox configuration exceeds 16 KiB"));
    }
    let mut bytes = Vec::new();
    file.by_ref().take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(windows)]
fn write_protected(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Configuration path has no directory"))?;
    acl::ensure_protected_directory(parent)?;
    let temp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4().simple()));
    let result = (|| {
        let mut file = acl::create_protected_file(&temp, false)?;
        file.write_all(bytes)?;
        file.flush()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(windows)]
mod acl {
    use super::*;
    use std::{
        fs::{File, OpenOptions},
        os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::{AsRawHandle, FromRawHandle},
        },
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::*,
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    const ADMIN: &str = "S-1-5-32-544";
    const SYSTEM: &str = "S-1-5-18";
    const CREATOR_OWNER: &str = "S-1-3-0";
    const ALLOW_ACE: u8 = 0;
    // Anything that lets a principal change content, delete, or rewrite the ACL/owner.
    const WRITE_MASK: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL;

    fn wide(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    fn sid_to_string(sid: PSID) -> Result<String> {
        let mut text = null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(invalid("Cannot read a security identifier"));
        }
        let mut len = 0;
        while unsafe { *text.add(len) } != 0 {
            len += 1;
        }
        let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
        unsafe {
            LocalFree(text.cast());
        }
        Ok(value)
    }

    /// SID of the current process user.
    pub fn current_sid_string() -> Result<String> {
        let mut token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(invalid("Cannot open the current user token"));
        }
        let mut size = 0u32;
        unsafe {
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size);
        }
        let mut buffer = vec![0u8; size.max(1) as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        };
        unsafe {
            CloseHandle(token);
        }
        if ok == 0 {
            return Err(invalid("Cannot read the current user SID"));
        }
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        sid_to_string(user.User.Sid)
    }

    struct Descriptor(PSECURITY_DESCRIPTOR);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    /// Check owner (optional) and every allow ACE of an open handle.
    fn check_handle(handle: HANDLE, user: &str, what: &str, require_owner: bool) -> Result<()> {
        let (mut owner, mut dacl, mut sd) = (null_mut(), null_mut(), null_mut());
        let code = unsafe {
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
        };
        if code != 0 {
            return Err(invalid(format!("Cannot read the permissions of {what}")));
        }
        let _sd = Descriptor(sd);
        let trusted = |sid: &str| sid == user || sid == ADMIN || sid == SYSTEM;
        if require_owner && !trusted(&sid_to_string(owner)?) {
            return Err(invalid(format!(
                "{what} is owned by an untrusted account; only you, Administrators or SYSTEM may own it"
            )));
        }
        if dacl.is_null() {
            return Err(invalid(format!(
                "{what} has no access list (everyone can write)"
            )));
        }
        for index in 0..unsafe { (*dacl).AceCount } as u32 {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(invalid(format!("Cannot read the access list of {what}")));
            }
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            // Deny, audit and alarm entries cannot widen access.
            let is_allow_variant = matches!(header.AceType, 0 | 5 | 9 | 0x0d);
            if !is_allow_variant {
                continue;
            }
            if header.AceType != ALLOW_ACE {
                return Err(invalid(format!(
                    "{what} has an access entry of an unsupported kind"
                )));
            }
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
                continue;
            }
            let allow = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            let principal = sid_to_string(std::ptr::addr_of!(allow.SidStart).cast_mut().cast())?;
            if allow.Mask & WRITE_MASK != 0 && !trusted(&principal) && principal != CREATOR_OWNER {
                return Err(invalid(format!(
                    "{what} grants write access to {principal}; only you, Administrators and SYSTEM may write it"
                )));
            }
        }
        Ok(())
    }

    /// Verify an opened file and its directory against the trust rules.
    pub fn verify_trusted_file(file: &File, path: &Path) -> Result<()> {
        let user = current_sid_string()?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid(format!(
                "{} must be an ordinary file, not a link",
                path.display()
            )));
        }
        check_handle(
            file.as_raw_handle(),
            &user,
            "The host sandbox configuration",
            true,
        )?;
        let parent = path
            .parent()
            .ok_or_else(|| invalid("Configuration path has no directory"))?;
        let directory = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(parent)
            .map_err(|e| invalid(format!("Cannot open the configuration directory: {e}")))?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid(
                "The configuration directory must be an ordinary directory, not a link",
            ));
        }
        check_handle(
            directory.as_raw_handle(),
            &user,
            "The configuration directory",
            false,
        )
    }

    /// Open without following links and verify on the held handle.
    pub fn open_verified(path: &Path) -> Result<File> {
        let file = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | READ_CONTROL)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|e| invalid(format!("Cannot open {}: {e}", path.display())))?;
        verify_trusted_file(&file, path)?;
        Ok(file)
    }

    fn security_attributes(sddl: &str) -> Result<(SECURITY_ATTRIBUTES, Descriptor)> {
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(invalid("Cannot build the protected access list"));
        }
        Ok((
            SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
            Descriptor(descriptor),
        ))
    }

    pub(super) fn protected_sddl(inherit: bool) -> Result<String> {
        let user = current_sid_string()?;
        let flags = if inherit { "OICI" } else { "" };
        Ok(format!(
            "D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)(A;{flags};FA;;;{user})"
        ))
    }

    /// New file (never replaces) readable and writable by SYSTEM, Administrators and the
    /// current user only. Other processes cannot open it for writing while it is held.
    pub fn create_protected_file(path: &Path, share_read: bool) -> Result<File> {
        create_file_with_sddl(path, &protected_sddl(false)?, share_read)
    }

    pub fn create_file_with_sddl(path: &Path, sddl: &str, share_read: bool) -> Result<File> {
        let (attributes, _descriptor) = security_attributes(sddl)?;
        let handle = unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                if share_read { FILE_SHARE_READ } else { 0 },
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(invalid(format!(
                "Cannot create {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    pub fn create_directory_with_sddl(path: &Path, sddl: &str) -> Result<()> {
        let (attributes, _descriptor) = security_attributes(sddl)?;
        if unsafe { CreateDirectoryW(wide(path).as_ptr(), &attributes) } == 0 {
            return Err(invalid(format!(
                "Cannot create {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// Create the directory with a protected, inheritable DACL when it is missing;
    /// an existing directory keeps its permissions and is checked on every load.
    pub fn ensure_protected_directory(path: &Path) -> Result<()> {
        if path.symlink_metadata().is_ok() {
            return Ok(());
        }
        if let Some(parent) = path.parent().filter(|p| !p.exists()) {
            std::fs::create_dir_all(parent)?;
        }
        create_directory_with_sddl(path, &protected_sddl(true)?)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// The machine temp directory can carry extra ACEs (for example tool sandboxes), which the
    /// directory check rightly rejects; tests use a protected directory of their own.
    struct CleanDir {
        _outer: tempfile::TempDir,
        path: PathBuf,
    }
    impl CleanDir {
        fn path(&self) -> &Path {
            &self.path
        }
    }
    fn clean_dir() -> CleanDir {
        let outer = tempfile::tempdir().unwrap();
        let path = outer.path().join("protected");
        acl::create_directory_with_sddl(&path, &acl::protected_sddl(true).unwrap()).unwrap();
        CleanDir {
            _outer: outer,
            path,
        }
    }

    fn config() -> HostConfig {
        HostConfig {
            windows_process_tree: Some(WindowsProcessTreeConfig {
                provisioning: PathBuf::from(r"C:\x\provisioning.json"),
            }),
            process_limits: Some(ProcessLimits {
                processes: 64,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn saved_file_round_trips_and_passes_the_trust_check() {
        let dir = clean_dir();
        let path = dir.path().join("native-sandbox.json");
        save(&path, &config()).unwrap();
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.process_limits.unwrap().processes, 64);
        assert_eq!(
            loaded.windows_process_tree.unwrap().provisioning,
            PathBuf::from(r"C:\x\provisioning.json")
        );
    }

    #[test]
    fn saved_file_has_a_protected_dacl_without_other_principals() {
        let dir = clean_dir();
        let path = dir.path().join("native-sandbox.json");
        save(&path, &config()).unwrap();
        // Replacing keeps the protected descriptor of the new file.
        save(&path, &config()).unwrap();
        let output = std::process::Command::new("icacls")
            .arg(&path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        // Locale independent: exactly SYSTEM, Administrators and the user, nothing inherited.
        assert_eq!(text.matches(":(F)").count(), 3, "{text}");
        assert!(!text.contains("(I)"), "{text}");
    }

    #[test]
    fn file_writable_by_everyone_is_rejected() {
        let dir = clean_dir();
        let path = dir.path().join("native-sandbox.json");
        let user = current_sid_string().unwrap();
        let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user})(A;;FW;;;WD)");
        let mut file = acl::create_file_with_sddl(&path, &sddl, false).unwrap();
        std::io::Write::write_all(&mut file, br#"{"process_limits":{}}"#).unwrap();
        drop(file);
        let error = load(&path).unwrap_err();
        assert_eq!(error.code, "invalid_sandbox_config");
        assert!(error.message.contains("S-1-1-0"), "{}", error.message);
    }

    #[test]
    fn file_writable_by_users_group_is_rejected_but_read_only_grant_is_accepted() {
        let dir = clean_dir();
        let user = current_sid_string().unwrap();
        let base = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user})");
        let bad = dir.path().join("bad.json");
        drop(
            acl::create_file_with_sddl(&bad, &format!("{base}(A;;0x1301bf;;;BU)"), false).unwrap(),
        );
        assert!(load(&bad).is_err());
        // Read-only access for others does not weaken the trust.
        let read = dir.path().join("read.json");
        let mut file =
            acl::create_file_with_sddl(&read, &format!("{base}(A;;FR;;;BU)"), false).unwrap();
        std::io::Write::write_all(&mut file, b"{}").unwrap();
        drop(file);
        assert!(load(&read).unwrap().is_empty());
    }

    #[test]
    fn directory_writable_by_others_is_rejected() {
        let dir = clean_dir();
        let user = current_sid_string().unwrap();
        let shared = dir.path().join("shared");
        acl::create_directory_with_sddl(
            &shared,
            &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;FW;;;WD)"),
        )
        .unwrap();
        let path = shared.join("native-sandbox.json");
        let mut file = acl::create_protected_file(&path, false).unwrap();
        std::io::Write::write_all(&mut file, b"{}").unwrap();
        drop(file);
        let error = load(&path).unwrap_err();
        assert!(error.message.contains("directory"), "{}", error.message);
    }

    #[test]
    fn reparse_point_and_oversized_and_unknown_fields_are_rejected() {
        let dir = clean_dir();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let junction = dir.path().join("junction");
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(status.status.success());
        assert!(load(&junction).is_err());
        let path = dir.path().join("big.json");
        write_protected(&path, &vec![b' '; 20_000]).unwrap();
        assert!(load(&path).is_err());
        let path = dir.path().join("unknown.json");
        write_protected(&path, br#"{"surprise":1}"#).unwrap();
        assert!(load(&path).unwrap_err().message.contains("not a valid"));
    }

    #[test]
    fn remove_provisioning_deletes_a_file_that_becomes_empty() {
        let dir = clean_dir();
        let path = dir.path().join("nested").join("native-sandbox.json");
        save(&path, &config()).unwrap();
        remove_provisioning(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn tree_profile_applies_only_to_the_provisioned_workspace() {
        let dir = clean_dir();
        let workspace = dir.path().join("ws");
        let other = dir.path().join("other");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let manifest = dir.path().join("provisioning.json");
        std::fs::write(
            &manifest,
            serde_json::json!({ "workspace": workspace }).to_string(),
        )
        .unwrap();
        let config = HostConfig {
            windows_process_tree: Some(WindowsProcessTreeConfig {
                provisioning: manifest.clone(),
            }),
            process_limits: None,
            ..Default::default()
        };
        assert_eq!(outside_provisioned_workspace(&config, &workspace), None);
        // A relative spelling of the same directory is the same identity.
        let dotted = workspace.join(".").join("..").join("ws");
        assert_eq!(outside_provisioned_workspace(&config, &dotted), None);
        assert_eq!(
            outside_provisioned_workspace(&config, &other),
            Some(workspace.clone())
        );
        // Unreadable manifest: keep the profile so launch checks fail closed.
        std::fs::remove_file(&manifest).unwrap();
        assert_eq!(outside_provisioned_workspace(&config, &other), None);
    }

    #[test]
    fn missing_file_is_absent_not_an_error() {
        assert!(load(&std::env::temp_dir().join("ww-no-such-config.json")).is_err());
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn linux_config() -> HostConfig {
        HostConfig {
            linux_process_tree: Some(LinuxProcessTreeConfig {
                toolchain: PathBuf::from("/home/u/.rustup/toolchains/stable"),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn the_config_root_follows_xdg_then_home_and_appdata_on_windows() {
        let os = |text: &str| Some(std::ffi::OsString::from(text));
        assert_eq!(
            config_root_from(false, os("A"), os("/x"), os("/h")),
            Some(PathBuf::from("/x"))
        );
        assert_eq!(
            config_root_from(false, os("A"), None, os("/h")),
            Some(PathBuf::from("/h/.config"))
        );
        assert_eq!(config_root_from(false, None, None, None), None);
        assert_eq!(
            config_root_from(true, os("appdata"), os("/x"), os("/h")),
            Some(PathBuf::from("appdata"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_linux_default_path_sits_next_to_the_settings_file() {
        if let Some(path) = default_path() {
            assert!(path.ends_with("werkworker/native-sandbox.json"));
        }
    }

    #[test]
    fn a_saved_linux_profile_round_trips_and_is_trusted() {
        let dir = private_dir();
        let path = dir.path().join("werkworker").join("native-sandbox.json");
        save(&path, &linux_config()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let loaded = load(&path).unwrap();
        assert_eq!(
            loaded.linux_process_tree.unwrap().toolchain,
            Path::new("/home/u/.rustup/toolchains/stable")
        );
        assert!(loaded.windows_process_tree.is_none());
        // The created folder is private as well, whatever the umask.
        let folder = std::fs::metadata(path.parent().unwrap()).unwrap();
        assert_eq!(folder.permissions().mode() & 0o022, 0);
    }

    #[test]
    fn unknown_fields_and_the_test_hook_are_rejected() {
        let dir = private_dir();
        let path = dir.path().join("native-sandbox.json");
        for bad in [
            r#"{"linux_process_tree":{"toolchain":"/x","runtime_dir":"/tmp"}}"#,
            r#"{"linux_process_tree":{"toolchain":"/x"},"other":1}"#,
        ] {
            std::fs::write(&path, bad).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                load(&path).unwrap_err().code,
                "invalid_sandbox_config",
                "{bad}"
            );
        }
    }

    #[test]
    fn untrusted_files_are_refused() {
        let dir = private_dir();
        let path = dir.path().join("native-sandbox.json");
        save(&path, &linux_config()).unwrap();
        load(&path).unwrap();
        // Group or other write bit on the file.
        for mode in [0o620, 0o602] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(load(&path).unwrap_err().code, "invalid_sandbox_config");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Group or other write bit on the directory.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(load(&path).unwrap_err().code, "invalid_sandbox_config");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        // A symlink to a perfectly good file is refused (O_NOFOLLOW).
        let link = dir.path().join("link.json");
        symlink(&path, &link).unwrap();
        assert_eq!(load(&link).unwrap_err().code, "invalid_sandbox_config");
        // A directory is not a configuration file.
        assert!(load(dir.path()).is_err());
        // Too large.
        std::fs::write(&path, vec![b' '; (MAX_BYTES + 1) as usize]).unwrap();
        assert_eq!(load(&path).unwrap_err().code, "invalid_sandbox_config");
        // Gone.
        std::fs::remove_file(&path).unwrap();
        assert!(load(&path).is_err());
    }

    fn macos_config() -> HostConfig {
        HostConfig {
            macos_process_tree: Some(MacosProcessTreeConfig {
                toolchain: PathBuf::from("/Users/u/.rustup/toolchains/stable-aarch64-apple-darwin"),
                developer_dir: PathBuf::from("/Applications/Xcode.app/Contents/Developer"),
                supervisor: None,
            }),
            macos_path_based_workspace: true,
            macos_system_task_access: true,
            process_limits: Some(ProcessLimits {
                processes: 128,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_default_path_sits_next_to_the_settings_file() {
        let path = default_path().expect("macOS has a default host file");
        assert!(path.ends_with("werkworker/native-sandbox.json"), "{path:?}");
    }

    #[test]
    fn a_saved_macos_profile_round_trips_with_both_acceptances() {
        let dir = private_dir();
        let path = dir.path().join("werkworker").join("native-sandbox.json");
        save(&path, &macos_config()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let text = std::fs::read_to_string(&path).unwrap();
        // Exactly one copy of each acceptance: the top-level keys.
        assert_eq!(
            text.matches("macos_path_based_workspace").count(),
            1,
            "{text}"
        );
        assert_eq!(
            text.matches("macos_system_task_access").count(),
            1,
            "{text}"
        );
        let loaded = load(&path).unwrap();
        assert!(loaded.macos_path_based_workspace && loaded.macos_system_task_access);
        let tree = loaded.macos_process_tree.as_ref().unwrap();
        assert!(tree.toolchain.ends_with("stable-aarch64-apple-darwin"));
        assert!(tree.supervisor.is_none());
        let native = loaded.native_sandbox();
        assert!(native.macos_process_tree.is_some());
        assert!(native.macos_path_based_workspace && native.macos_system_task_access);
        assert!(!loaded.is_empty());
        // Acceptances alone are content too; absent ones are not written.
        let only = HostConfig {
            macos_system_task_access: true,
            ..Default::default()
        };
        assert!(!only.is_empty());
        assert_eq!(serde_json::to_string(&HostConfig::default()).unwrap(), "{}");
    }

    #[test]
    fn macos_entries_refuse_unknown_fields() {
        let dir = private_dir();
        let path = dir.path().join("native-sandbox.json");
        for bad in [
            r#"{"macos_process_tree":{"toolchain":"/x","developer_dir":"/d","extra":1}}"#,
            r#"{"macos_process_tree":{"toolchain":"/x"}}"#,
            r#"{"macos_path_based_workspace":"yes"}"#,
            r#"{"macos_acceptances":{"macos_system_task_access":true}}"#,
        ] {
            std::fs::write(&path, bad).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                load(&path).unwrap_err().code,
                "invalid_sandbox_config",
                "{bad}"
            );
        }
    }

    #[test]
    fn saved_limits_apply_on_macos_only_to_the_tree_profile() {
        let config = macos_config();
        assert!(config.limits_on(true, false).is_none());
        assert_eq!(config.limits_on(true, true).unwrap().processes, 128);
        // Other systems apply them as saved.
        assert_eq!(config.limits_on(false, false).unwrap().processes, 128);
        assert_eq!(config.limits_on(false, true).unwrap().processes, 128);
    }

    #[test]
    fn removing_the_macos_entry_clears_the_acceptances_and_setup_limits() {
        let dir = private_dir();
        let folder = dir.path().join("werkworker");
        let path = folder.join("native-sandbox.json");
        let setup_limits = ProcessLimits {
            processes: 128,
            ..Default::default()
        };
        save(&path, &macos_config()).unwrap();
        remove_macos_process_tree(&path, &setup_limits).unwrap();
        assert!(!path.exists() && !folder.exists());
        // Limits the user chose survive; the profile and the acceptances do not.
        let mut chosen = macos_config();
        chosen.process_limits = Some(ProcessLimits {
            processes: 77,
            ..Default::default()
        });
        save(&path, &chosen).unwrap();
        remove_macos_process_tree(&path, &setup_limits).unwrap();
        let kept = load(&path).unwrap();
        assert!(kept.macos_process_tree.is_none());
        assert!(!kept.macos_path_based_workspace && !kept.macos_system_task_access);
        assert_eq!(kept.process_limits.unwrap().processes, 77);
    }

    #[test]
    fn toolchain_dirs_are_validated_canonical_and_part_of_the_native_configuration() {
        let dir = private_dir();
        let tools = dir.path().join("tools");
        std::fs::create_dir(&tools).unwrap();
        crate::runtime::toolchain_dirs::allow_root_for_tests(dir.path());
        let canonical = std::fs::canonicalize(&tools).unwrap();
        let path = dir.path().join("werkworker").join("native-sandbox.json");
        let mut config = macos_config();
        config.macos_toolchain_dirs = vec![tools.join("../tools")];
        save(&path, &config).unwrap();
        // Loading stores the canonical path and hands it to the native configuration.
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.macos_toolchain_dirs, vec![canonical.clone()]);
        assert_eq!(
            loaded.native_sandbox().macos_toolchain_dirs,
            vec![canonical]
        );
        assert!(!loaded.is_empty());
        // The key is absent while the list is empty.
        assert!(
            !serde_json::to_string(&macos_config())
                .unwrap()
                .contains("macos_toolchain_dirs")
        );
        // An invalid list fails the whole load, the trusted-config way: closed.
        for bad in [
            r#"["relative"]"#,
            r#"["/"]"#,
            r#"["/definitely/not/here"]"#,
            r#"[1]"#,
        ] {
            let text = format!(r#"{{"macos_toolchain_dirs":{bad}}}"#);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                load(&path).unwrap_err().code,
                "invalid_sandbox_config",
                "{bad}"
            );
        }
        // ... but the removal can still read it, so a vanished directory never locks it in.
        let setup_limits = ProcessLimits::default();
        std::fs::write(
            &path,
            r#"{"macos_toolchain_dirs":["/definitely/not/here"]}"#,
        )
        .unwrap();
        assert_eq!(
            load_unvalidated(&path).unwrap().macos_toolchain_dirs.len(),
            1
        );
        remove_macos_process_tree(&path, &setup_limits).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn removing_the_linux_entry_deletes_the_file_and_the_empty_folder() {
        let dir = private_dir();
        let folder = dir.path().join("werkworker");
        let path = folder.join("native-sandbox.json");
        let setup_limits = ProcessLimits {
            processes: 512,
            ..Default::default()
        };
        save(&path, &linux_config()).unwrap();
        assert!(!load(&path).unwrap().is_empty());
        remove_linux_process_tree(&path, &setup_limits).unwrap();
        assert!(!path.exists());
        assert!(!folder.exists());
        // Other files in the folder keep it alive.
        save(&path, &linux_config()).unwrap();
        std::fs::write(folder.join("config.json"), "{}").unwrap();
        remove_linux_process_tree(&path, &setup_limits).unwrap();
        assert!(!path.exists());
        assert!(folder.join("config.json").exists());
        assert!(HostConfig::default().is_empty());
        // Limits the user chose survive the removal of the profile.
        let mut with_limits = linux_config();
        with_limits.process_limits = Some(ProcessLimits {
            processes: 77,
            ..Default::default()
        });
        save(&path, &with_limits).unwrap();
        remove_linux_process_tree(&path, &setup_limits).unwrap();
        let kept = load(&path).unwrap();
        assert!(kept.linux_process_tree.is_none());
        assert_eq!(kept.process_limits.unwrap().processes, 77);
        // Limits that are exactly what setup wrote go with the profile; the file with them.
        let mut written = linux_config();
        written.process_limits = Some(setup_limits.clone());
        save(&path, &written).unwrap();
        remove_linux_process_tree(&path, &setup_limits).unwrap();
        assert!(!path.exists());
        assert!(same_limits(&setup_limits, &setup_limits));
        assert!(!same_limits(
            &setup_limits,
            &ProcessLimits {
                processes: 513,
                ..setup_limits.clone()
            }
        ));
    }
}
