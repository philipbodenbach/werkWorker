//! Persisted trusted host configuration for the native sandbox:
//! `%APPDATA%\werkworker\native-sandbox.json` on Windows and
//! `$XDG_CONFIG_HOME/werkworker/native-sandbox.json` (else `~/.config/werkworker/...`) on Linux
//! and macOS.
//!
//! The file selects the Windows process-tree provisioning, the Linux process-tree toolchain or
//! the macOS process-tree profile and the process limits when the host did not pass
//! `--native-sandbox-config` / `--process-limits`. It is host-owned trusted input and is never
//! read from a workspace. It is read and written through `crate::trusted_file` with the anchor
//! `<config root>/werkworker` (its own folder), so the one folder rule of that module applies on
//! every platform: the file and the anchor are not links, are owned by the current user or root
//! (Windows: Administrators or SYSTEM), and cannot be written by anyone else (Windows: no other
//! principal in the DACL; macOS: no extended-ACL entry either).
//!
//! The file is written with mode 0600 or a protected DACL (SYSTEM, Administrators, current user).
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

/// `%APPDATA%\werkworker\native-sandbox.json` on Windows and
/// `$XDG_CONFIG_HOME/werkworker/native-sandbox.json` (else `~/.config/...`) on Linux and
/// macOS; `None` on other systems. The root comes from [`crate::user_dirs::config_root`].
pub fn default_path() -> Option<PathBuf> {
    if !cfg!(any(windows, target_os = "linux", target_os = "macos")) {
        return None;
    }
    crate::user_dirs::config_anchor().join("native-sandbox.json")
}

/// Load the default file. `Ok(None)` when none exists (or on an unsupported system); an existing file that
/// fails any trust check, or that cannot be inspected at all, is an error, never silently
/// ignored.
pub fn load_default() -> Result<Option<HostConfig>> {
    load_at(default_path())
}

/// [`load_default`] for a given default path (the tests inject one).
fn load_at(path: Option<PathBuf>) -> Result<Option<HostConfig>> {
    match path {
        Some(path) if exists(&path)? => load(&path).map(Some),
        _ => Ok(None),
    }
}

/// Whether something is at `path`: not found is `false`, a link counts as present, and any
/// other failure to inspect it is an error (`invalid_sandbox_config`), never "absent" (design
/// F-3). The one helper for every place that asks before it loads the host file.
pub fn exists(path: &Path) -> Result<bool> {
    crate::trusted_file::exists(path).map_err(host_error)
}

#[cfg(unix)]
pub use crate::trusted_file::{
    FileToCheck, FolderFix, TightenEntry, apply_folder_fix, fix_json, fix_text,
};

/// The plan of the folder fix of setup for the host file `host_file` in `anchor` (see
/// `trusted_file::plan_folder_fix`). A tree that cannot be inspected is an
/// `invalid_sandbox_config`, like every other failure to inspect the host file (`exists`).
#[cfg(unix)]
pub fn plan_folder_fix(anchor: &Path, host_file: &Path, euid: u32) -> Result<FolderFix> {
    crate::trusted_file::plan_folder_fix(anchor, host_file, euid).map_err(host_error)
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
    let bytes = read_trusted_with(&anchor(path), path)?;
    serde_json::from_slice(&bytes).map_err(|e| {
        invalid(format!(
            "{} is not a valid host sandbox configuration: {e}",
            path.display()
        ))
    })
}

/// Why `ww data` could not use the host file (design F-9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListingFailure {
    /// Nothing is at the path.
    Missing,
    /// The file fails the trust check or is too large. The reason is the message of
    /// `trusted_file`, with the fix. Nothing in the file is used.
    Untrusted(String),
    /// An I/O error while the content was read, after the trust checks passed. Nothing in the
    /// file is used. A refused open or a folder that cannot be searched (`EACCES`) is not this:
    /// the reader reports it as `trusted_file_untrusted`, so it is [`Untrusted`](Self::Untrusted).
    Unreadable(String),
    /// The file is trusted but is not a valid host configuration.
    Invalid(String),
}

impl ListingFailure {
    /// The text of a listing: `untrusted: <reason>`, `unreadable: <reason>` or
    /// `invalid: <reason>`.
    pub fn describe(&self) -> String {
        match self {
            ListingFailure::Missing => "unreadable: the file does not exist".into(),
            ListingFailure::Untrusted(reason) => format!("untrusted: {reason}"),
            ListingFailure::Unreadable(reason) => format!("unreadable: {reason}"),
            ListingFailure::Invalid(reason) => format!("invalid: {reason}"),
        }
    }

    /// The failure of a read by its code: a rule failure (`trusted_file_untrusted`,
    /// `trusted_file_too_large`) is `Untrusted`; any other failure (an I/O error while the
    /// content was read) is `Unreadable`.
    pub fn from_read_error(code: &str, message: String) -> Self {
        if code == crate::trusted_file::UNTRUSTED || code == crate::trusted_file::TOO_LARGE {
            ListingFailure::Untrusted(message)
        } else {
            ListingFailure::Unreadable(message)
        }
    }

    /// The bare reason, without the `untrusted:` or `unreadable:` label.
    pub fn reason(&self) -> &str {
        match self {
            ListingFailure::Missing => "the file does not exist",
            ListingFailure::Untrusted(reason)
            | ListingFailure::Unreadable(reason)
            | ListingFailure::Invalid(reason) => reason,
        }
    }
}

/// Reads the host file at `path` for `ww data`, through the same trusted reader as the start,
/// with the anchor of [`user_dirs::anchor_for`](crate::user_dirs::anchor_for) (design F-9). No
/// validation of `macos_toolchain_dirs` (a listing and a purge must work for a file whose saved
/// directory has vanished). A caller takes data only from an `Ok` result: a file that cannot be
/// used gives no purge target. A site that refuses something must refuse for every case but
/// `Missing`, because ww cannot tell what such a file points to.
pub fn read_for_listing(path: &Path) -> std::result::Result<HostConfig, ListingFailure> {
    let bytes = match crate::trusted_file::read_trusted_in(&anchor(path), path, MAX_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Err(ListingFailure::Missing),
        Err(error) => return Err(ListingFailure::from_read_error(&error.code, error.message)),
    };
    serde_json::from_slice(&bytes).map_err(|e| {
        ListingFailure::Invalid(format!(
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

/// The error codes of this file, as before the shared trusted-file model
/// (`crate::trusted_file`): a pure I/O failure (`io_error`) stays one; every trust failure,
/// an oversized or unopenable file and a missing file are `invalid_sandbox_config`.
fn host_error(error: WorkerError) -> WorkerError {
    if error.code == crate::trusted_file::IO {
        error
    } else {
        invalid(error.message)
    }
}

/// The anchor of the host file: `<config root>/werkworker` for the path of [`default_path`]
/// (`user_dirs::config_anchor`), else (a path that a test or an option gives) its own folder.
/// The file lies directly in the anchor, so its chain is that one folder.
fn anchor(path: &Path) -> PathBuf {
    crate::user_dirs::anchor_for(path)
}

/// Reads the host file with the trusted reader and the anchor the caller gives. A missing file is
/// an error here (callers check for existence first where it may be absent).
fn read_trusted_with(anchor: &Path, path: &Path) -> Result<Vec<u8>> {
    match crate::trusted_file::read_trusted_in(anchor, path, MAX_BYTES) {
        Ok(Some(bytes)) => Ok(bytes),
        Ok(None) => Err(invalid(format!("{} does not exist", path.display()))),
        Err(error) => Err(host_error(error)),
    }
}

fn write_protected(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::trusted_file::write_trusted_in(&anchor(path), path, bytes).map_err(host_error)
}

/// SID of the current process user.
#[cfg(windows)]
pub fn current_sid_string() -> Result<String> {
    crate::trusted_file::acl::current_sid_string().map_err(host_error)
}

/// New file (never replaces) readable and writable by SYSTEM, Administrators and the current
/// user only.
#[cfg(windows)]
pub fn create_protected_file(path: &Path, share_read: bool) -> Result<std::fs::File> {
    crate::trusted_file::acl::create_protected_file(path, share_read).map_err(host_error)
}

/// Verify an opened file and its directory against the trust rules.
#[cfg(windows)]
pub fn verify_trusted_file(file: &std::fs::File, path: &Path) -> Result<()> {
    crate::trusted_file::acl::verify_trusted_file(file, path).map_err(host_error)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::trusted_file::acl;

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

    /// F-3 and m-1: "not found" means no host file, and so does a path below a regular file
    /// (nothing can exist there; Windows says the same). A path that cannot be inspected
    /// (a folder without search permission) is an error at the start, never `Ok(None)`. Catches:
    /// `symlink_metadata().is_ok()` as the test for presence; `ENOTDIR` as an error.
    #[test]
    fn load_default_does_not_take_an_uninspectable_path_for_no_file() {
        let dir = private_dir();
        let path = dir.path().join("werkworker").join("native-sandbox.json");
        assert!(load_at(Some(path.clone())).unwrap().is_none());
        assert!(load_at(None).unwrap().is_none());
        save(&path, &linux_config()).unwrap();
        assert!(load_at(Some(path)).unwrap().is_some());
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        // A regular file in the place of a folder: missing, as on Windows.
        assert!(
            load_at(Some(blocker.join("werkworker").join("native-sandbox.json")))
                .unwrap()
                .is_none()
        );
        // A folder that cannot be searched: an error.
        let closed = dir.path().join("closed");
        std::fs::create_dir(&closed).unwrap();
        let file = closed.join("werkworker").join("native-sandbox.json");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = load_at(Some(file));
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.code, "invalid_sandbox_config");
        assert!(
            error.message.starts_with("cannot inspect "),
            "{}",
            error.message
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

    /// The codes are those of the release before the shared trusted-file model: trust
    /// failures, a bad size and an unopenable or missing file are `invalid_sandbox_config`;
    /// a pure I/O failure stays `io_error` (the error guide shows different advice for each).
    #[test]
    fn the_error_codes_are_those_of_the_old_reader_and_writer() {
        let dir = private_dir();
        let path = dir.path().join("native-sandbox.json");
        // A missing file.
        assert_eq!(load(&path).unwrap_err().code, "invalid_sandbox_config");
        // A file that cannot be opened (unless the tests run as root, which ignores the mode).
        save(&path, &linux_config()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(load(&path).unwrap_err().code, "invalid_sandbox_config");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // A symlink, an oversized file and a group-writable file.
        let link = dir.path().join("link.json");
        symlink(&path, &link).unwrap();
        assert_eq!(load(&link).unwrap_err().code, "invalid_sandbox_config");
        let big = dir.path().join("big.json");
        crate::trusted_file::write_trusted(&big, &vec![b' '; (MAX_BYTES + 1) as usize]).unwrap();
        assert_eq!(load(&big).unwrap_err().code, "invalid_sandbox_config");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert_eq!(load(&path).unwrap_err().code, "invalid_sandbox_config");
        // A folder that is not trusted, for reading and for writing.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(load(&path).unwrap_err().code, "invalid_sandbox_config");
        assert_eq!(
            save(&path, &linux_config()).unwrap_err().code,
            "invalid_sandbox_config"
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        // Pure I/O failures of the writer: the folder cannot be created (a file is in the
        // way), the final rename fails (a folder is in the way).
        let below_a_file = path.join("inside").join("native-sandbox.json");
        assert_eq!(
            save(&below_a_file, &linux_config()).unwrap_err().code,
            "io_error"
        );
        let in_the_way = dir.path().join("directory.json");
        std::fs::create_dir(&in_the_way).unwrap();
        assert_eq!(
            save(&in_the_way, &linux_config()).unwrap_err().code,
            "io_error"
        );
        // The wrappers leave no temporary file behind.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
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

/// `read_for_listing` (design F-9), on every platform with a folder of its own as the anchor.
#[cfg(test)]
mod listing_tests {
    use super::*;

    fn file_in(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("werkworker").join("native-sandbox.json")
    }

    #[test]
    fn a_missing_a_valid_and_an_invalid_file_are_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let path = file_in(&dir);
        assert_eq!(
            read_for_listing(&path).unwrap_err(),
            ListingFailure::Missing
        );
        crate::trusted_file::write_trusted(&path, br#"{"process_limits":null}"#).unwrap();
        assert!(read_for_listing(&path).is_ok());
        crate::trusted_file::write_trusted(&path, b"{ not json").unwrap();
        let failure = read_for_listing(&path).unwrap_err();
        assert!(matches!(failure, ListingFailure::Invalid(_)), "{failure:?}");
        assert!(failure.describe().starts_with("invalid: "));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_fails_the_rule_is_untrusted_and_nothing_in_it_is_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = file_in(&dir);
        crate::trusted_file::write_trusted(&path, br#"{"macos_toolchain_dirs":["/x"]}"#).unwrap();
        assert!(read_for_listing(&path).is_ok(), "baseline");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let failure = read_for_listing(&path).unwrap_err();
        assert!(
            matches!(failure, ListingFailure::Untrusted(_)),
            "{failure:?}"
        );
        assert!(failure.describe().starts_with("untrusted: "));
        assert!(failure.reason().contains("writable by group or others"));
    }

    /// N-5: only a rule failure is "untrusted"; any other read failure is "unreadable".
    #[test]
    fn a_plain_read_failure_is_unreadable_not_untrusted() {
        let io = ListingFailure::from_read_error("io_error", "denied".into());
        assert_eq!(io, ListingFailure::Unreadable("denied".into()));
        assert_eq!(io.describe(), "unreadable: denied");
        for code in [
            crate::trusted_file::UNTRUSTED,
            crate::trusted_file::TOO_LARGE,
        ] {
            let rule = ListingFailure::from_read_error(code, "r".into());
            assert_eq!(rule, ListingFailure::Untrusted("r".into()), "{code}");
        }
    }
}
