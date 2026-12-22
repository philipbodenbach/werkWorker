//! The user host list: `<config root>/werkworker/network-hosts.json`, the hosts the user
//! approved for every project (design 3.2).
//!
//! ```json
//! {"version": 1, "grants": [{"tool": "net.proxy", "version": "1", "resource": "host:443", ...}]}
//! ```
//!
//! - The file is host-owned trusted input and goes through [`crate::trusted_file`]: the final
//!   path component is never a link; the file is owned by this user, not writable by group
//!   or others, and lies in a folder that passes the same check. On Unix a link in a
//!   *parent* folder is followed and its target is checked; on Windows a folder that is a
//!   reparse point is refused. A file that fails a check is never read
//!   ([`UserHosts::Untrusted`]).
//! - It has at most 256 entries and 64 KiB; every resource must be an exact `host[:port]`
//!   that the allowlist parser accepts, and is stored canonical with the port (default 443).
//!   Anything else makes the whole file [`UserHosts::Invalid`]. The fields `version`,
//!   `arguments_hash` and `preapproved` mean nothing for `net.proxy`: [`add`] always writes
//!   `"1"`, `null` and `true`, and [`load`] accepts other values and normalizes them.
//! - [`add`] and [`remove`] read, modify and write under a separate `network-hosts.lock`
//!   (exclusive try-lock with a bounded timeout), so two writers never lose an update. They
//!   never rewrite a file that is untrusted or invalid. The folder rule is the same for the
//!   lock and the list, on every platform: missing folders are created private, a folder that
//!   fails the trust check is refused before anything (lock, temporary file, list) is
//!   created in it, and a link, folder or other non-file at the lock path is refused.
//! - [`load`], [`add`] and [`remove`] **block**: file I/O, a lock wait of up to
//!   [`LOCK_TIMEOUT`], and on Windows the short retries of [`crate::trusted_file`] (a rename
//!   retry of up to about 0.5 s). Async callers run them with `spawn_blocking`.
//!
//! Error codes (each is a literal where the error is built, and has an entry in the error
//! catalog): `network_hosts_untrusted`, `network_hosts_invalid`, `network_hosts_limit`,
//! `network_hosts_lock_timeout`, `net_grant_invalid`, and `io_error` for a failure to write or
//! to open the lock. A failure to read the list is `network_hosts_untrusted` on every path (a
//! run, `allow`, `revoke`): one file state, one code.
use super::TOOL;
use super::allowlist::{DEFAULT_PORT, Host, parse_authority};
use crate::core::{Result, WorkerError, now_ms};
use crate::policy::CapabilityGrant;
use crate::trusted_file;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// File name inside `<config root>/werkworker/`.
pub const FILE_NAME: &str = "network-hosts.json";
/// Lock file next to the list.
pub const LOCK_NAME: &str = "network-hosts.lock";
pub const VERSION: u32 = 1;
pub const MAX_ENTRIES: usize = 256;
pub const MAX_BYTES: u64 = 64 * 1024;
/// How long [`add`] and [`remove`] wait for another writer.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Maps a [`trusted_file`] failure of the **writer and the lock open** to this module's codes: a
/// pure I/O failure stays `io_error` (a refused stat, creation, write or rename), a size
/// violation is an invalid list, everything else is an untrusted one. Readers do not come here:
/// they go through [`classify`], which gives `Untrusted` for anything that cannot be inspected
/// (the reader returns `trusted_file_untrusted` for that, so an inspection failure of the list
/// or its folder is `network_hosts_untrusted`; it used to be `io_error`).
fn list_error(error: WorkerError) -> WorkerError {
    match error.code.as_str() {
        trusted_file::IO => error,
        trusted_file::TOO_LARGE => WorkerError::new("network_hosts_invalid", error.message),
        other => {
            debug_assert_eq!(
                other,
                trusted_file::UNTRUSTED,
                "an unknown trusted-file code"
            );
            WorkerError::new("network_hosts_untrusted", error.message)
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileFormat {
    version: u32,
    grants: Vec<CapabilityGrant>,
}

/// What the list file contains right now.
#[derive(Debug, Clone)]
pub enum UserHosts {
    /// No file (or no config root is the caller's business: see [`default_path`]).
    Missing,
    /// The active (unexpired) grants, canonical and without duplicates.
    Loaded(Vec<CapabilityGrant>),
    /// The file or its folder failed a trust check, could not be opened safely, or could not
    /// be read (the reason says which). The list is not used either way.
    Untrusted(String),
    /// The file does not parse, has an unknown version, or exceeds a limit.
    Invalid(String),
}

impl UserHosts {
    /// The grants that count; none for every state except `Loaded`.
    pub fn grants(&self) -> &[CapabilityGrant] {
        match self {
            UserHosts::Loaded(grants) => grants,
            _ => &[],
        }
    }

    /// The reason a list that exists cannot be used.
    pub fn problem(&self) -> Option<String> {
        match self {
            UserHosts::Untrusted(reason) | UserHosts::Invalid(reason) => Some(reason.clone()),
            _ => None,
        }
    }
}

/// `<root>/werkworker/network-hosts.json` where the root is the configuration root of
/// [`crate::user_dirs::config_root_from`]: `%APPDATA%` on Windows and `$XDG_CONFIG_HOME` else
/// `$HOME/.config` elsewhere. A value that is not absolute is not used (a relative root would
/// resolve against the current folder): `None` when no usable root is left, and the list is
/// unavailable.
pub fn path_from(
    windows: bool,
    appdata: Option<OsString>,
    xdg: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    crate::user_dirs::config_anchor_from(windows, appdata, xdg, home).join(FILE_NAME)
}

/// The list file of this machine; `None` on systems without a config root.
pub fn default_path() -> Option<PathBuf> {
    if !cfg!(any(windows, target_os = "linux", target_os = "macos")) {
        return None;
    }
    crate::user_dirs::config_anchor().join(FILE_NAME)
}

/// The lock file that belongs to a list file.
pub fn lock_path(path: &Path) -> PathBuf {
    path.with_file_name(LOCK_NAME)
}

/// The canonical resource text of an exact `host[:port]`: lower-case name or canonical IP
/// (IPv6 in brackets), always with the port.
pub fn canonical_resource(resource: &str) -> std::result::Result<String, String> {
    let target = parse_authority(resource, DEFAULT_PORT)
        .map_err(|_| format!("{resource:?} is not an exact host or host:port"))?;
    let host = match target.host {
        Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
        other => other.canonical(),
    };
    Ok(format!("{host}:{}", target.port))
}

/// Checks one grant and returns it in canonical form: the resource is canonical, and the
/// fields that mean nothing for `net.proxy` (`version`, `arguments_hash`, `preapproved`)
/// have their one fixed value, whatever the caller or an older file held.
fn canonical_grant(grant: &CapabilityGrant) -> std::result::Result<CapabilityGrant, String> {
    if grant.tool != TOOL {
        return Err(format!(
            "tool {:?} is not allowed; the list holds {TOOL} grants only",
            grant.tool
        ));
    }
    let mut grant = grant.clone();
    grant.resource = canonical_resource(&grant.resource)?;
    grant.version = "1".into();
    grant.arguments_hash = None;
    grant.preapproved = true;
    Ok(grant)
}

/// Parses and validates the file content. Expired entries stay (see [`prune`]).
fn parse(bytes: &[u8]) -> std::result::Result<Vec<CapabilityGrant>, String> {
    let file: FileFormat =
        serde_json::from_slice(bytes).map_err(|e| format!("it does not parse: {e}"))?;
    if file.version != VERSION {
        return Err(format!(
            "version {} is not supported (this program reads version {VERSION})",
            file.version
        ));
    }
    if file.grants.len() > MAX_ENTRIES {
        return Err(format!(
            "it has {} entries; at most {MAX_ENTRIES} are allowed",
            file.grants.len()
        ));
    }
    file.grants
        .iter()
        .enumerate()
        .map(|(index, grant)| {
            canonical_grant(grant).map_err(|reason| format!("entry {}: {reason}", index + 1))
        })
        .collect()
}

/// Drops expired grants and duplicates (the later expiry, or none, wins), in resource order.
fn prune(grants: Vec<CapabilityGrant>, now_ms: u64) -> Vec<CapabilityGrant> {
    let mut by_resource: BTreeMap<String, CapabilityGrant> = BTreeMap::new();
    for grant in grants {
        if grant.expires_at_ms.is_some_and(|t| t <= now_ms) {
            continue;
        }
        match by_resource.get(&grant.resource) {
            Some(kept)
                if kept.expires_at_ms.is_none()
                    || (grant.expires_at_ms.is_some()
                        && kept.expires_at_ms >= grant.expires_at_ms) => {}
            _ => {
                by_resource.insert(grant.resource.clone(), grant);
            }
        }
    }
    by_resource.into_values().collect()
}

/// Classifies what `trusted_file::read_trusted` returned. `Err` only for a pure I/O failure
/// (the code `io_error`); every trust failure is [`UserHosts::Untrusted`], a size violation
/// is [`UserHosts::Invalid`].
fn classify(
    read: Result<Option<Vec<u8>>>,
    path: &Path,
    now_ms: u64,
) -> std::result::Result<UserHosts, WorkerError> {
    let bytes = match read {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(UserHosts::Missing),
        Err(error) if error.code == trusted_file::TOO_LARGE => {
            return Ok(UserHosts::invalid(
                path,
                &format!("it is larger than {MAX_BYTES} bytes"),
            ));
        }
        Err(error) if error.code == trusted_file::IO => return Err(error),
        Err(error) => return Ok(UserHosts::untrusted(&error.message)),
    };
    Ok(match parse(&bytes) {
        Ok(grants) => UserHosts::Loaded(prune(grants, now_ms)),
        Err(reason) => UserHosts::invalid(path, &reason),
    })
}

/// The state of a list from what `trusted_file::read_trusted` returned. A pure I/O failure is
/// [`UserHosts::Untrusted`] (the list is not used, and the reason says why). It is the one
/// mapping of a read, so a run ([`load_at`]) and a change ([`check_usable`], [`add`],
/// [`remove`]) give the same code for the same file state (design D12).
fn list_state(read: Result<Option<Vec<u8>>>, path: &Path, now_ms: u64) -> UserHosts {
    classify(read, path, now_ms).unwrap_or_else(|error| UserHosts::untrusted(&error.message))
}

/// Reads the list at `path` as of `now_ms`. A list that cannot be read is
/// [`UserHosts::Untrusted`] here (it is not used, and the reason says why).
pub fn load_at(path: &Path, now_ms: u64) -> UserHosts {
    let read = trusted_file::read_trusted_in(&crate::user_dirs::anchor_for(path), path, MAX_BYTES);
    list_state(read, path, now_ms)
}

/// Reads the list at `path` now.
pub fn load(path: &Path) -> UserHosts {
    load_at(path, now_ms())
}

impl UserHosts {
    /// The one place an `Untrusted` list is made. Its reason is shown on a terminal, so control
    /// and bidi characters (a file can carry them, and serde repeats an unknown key as it is)
    /// become `?`.
    fn untrusted(reason: &str) -> Self {
        UserHosts::Untrusted(crate::runtime::attach_notes::sanitize_full(reason))
    }

    /// The one place an `Invalid` list is made: the reason, prefixed with the path, cleaned
    /// like [`UserHosts::untrusted`].
    fn invalid(path: &Path, reason: &str) -> Self {
        UserHosts::Invalid(crate::runtime::attach_notes::sanitize_full(&format!(
            "{}: {reason}",
            path.display()
        )))
    }
}

/// Adds `grants` (replacing entries of the same resource) under the lock.
pub fn add(path: &Path, grants: &[CapabilityGrant]) -> Result<()> {
    add_within(path, grants, LOCK_TIMEOUT)
}

/// [`add`] with an explicit lock timeout.
fn add_within(path: &Path, grants: &[CapabilityGrant], timeout: Duration) -> Result<()> {
    let mut new = Vec::new();
    for grant in grants {
        new.push(
            canonical_grant(grant)
                .map_err(|reason| WorkerError::new("net_grant_invalid", reason))?,
        );
    }
    update(path, timeout, |mut current| {
        current.retain(|old| new.iter().all(|grant| grant.resource != old.resource));
        current.extend(new);
        Ok(Some(current))
    })
    .map(|_| ())
}

/// Removes the entry for `resource` (a host or host:port) under the lock; `Ok(false)` when
/// it was not in the list (the file is then left as it is). When there is no list file, or no
/// folder for it, it returns `Ok(false)` at once and creates nothing (no folder, no lock file).
/// When no entry is left, the file is deleted (the lock file stays until
/// `ww data purge --kind network-hosts --orphaned` removes it).
pub fn remove(path: &Path, resource: &str) -> Result<bool> {
    remove_within(path, resource, LOCK_TIMEOUT)
}

/// [`remove`] with an explicit lock timeout.
fn remove_within(path: &Path, resource: &str, timeout: Duration) -> Result<bool> {
    let resource = canonical_resource(resource)
        .map_err(|reason| WorkerError::new("net_grant_invalid", reason))?;
    // No list (or no folder above it): nothing to revoke, and nothing is created, not even the
    // lock file. A concurrent add orders as "revoke before add", which is a valid outcome. Any
    // other result (a link at the path included) goes on to the trusted read under the lock.
    if matches!(
        std::fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(false);
    }
    update(path, timeout, |mut current| {
        let before = current.len();
        current.retain(|grant| grant.resource != resource);
        Ok((current.len() != before).then_some(current))
    })
}

/// The one mapping of a list that cannot be changed to its error, shared by [`update`] and
/// [`check_usable`] so the codes and texts cannot drift. A missing list is an empty one.
fn usable(state: UserHosts) -> Result<Vec<CapabilityGrant>> {
    match state {
        UserHosts::Missing => Ok(Vec::new()),
        UserHosts::Loaded(grants) => Ok(grants),
        UserHosts::Untrusted(reason) => Err(WorkerError::new(
            "network_hosts_untrusted",
            format!("{reason}; the host list is not changed"),
        )),
        UserHosts::Invalid(reason) => Err(WorkerError::new(
            "network_hosts_invalid",
            format!("{reason}; fix or delete the file; it is not rewritten"),
        )),
    }
}

/// Whether [`add`] or [`remove`] could change the list now: `Ok` for a missing or usable list,
/// otherwise exactly the error they would give. Read-only: no lock, nothing is created. The
/// authoritative check is the one under the lock in `add` and `remove`; this one lets a caller
/// refuse before it asks the user anything.
pub fn check_usable(path: &Path) -> Result<()> {
    usable(load(path)).map(|_| ())
}

/// Read-modify-write under the lock. `change` returns the new list, or `None` for "nothing
/// to write". The result says whether the file was written.
fn update(
    path: &Path,
    timeout: Duration,
    change: impl FnOnce(Vec<CapabilityGrant>) -> Result<Option<Vec<CapabilityGrant>>>,
) -> Result<bool> {
    let _lock = Lock::acquire(&lock_path(path), timeout)?;
    let current = usable(load(path))?;
    let Some(updated) = change(current)? else {
        return Ok(false);
    };
    let updated = prune(updated, now_ms());
    if updated.is_empty() {
        // Nothing left to approve: the file goes away (under the lock, so no concurrent
        // writer loses an entry). The lock file stays until
        // `ww data purge --kind network-hosts --orphaned` removes it.
        // Retried on Windows like the rename of a write (a scanner may hold the file).
        return trusted_file::remove_file_retrying(path).map(|()| true);
    }
    if updated.len() > MAX_ENTRIES {
        return Err(WorkerError::new(
            "network_hosts_limit",
            format!(
                "{} would have {} entries; at most {MAX_ENTRIES} are allowed",
                path.display(),
                updated.len()
            ),
        ));
    }
    let bytes = serde_json::to_vec_pretty(&FileFormat {
        version: VERSION,
        grants: updated,
    })?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(WorkerError::new(
            "network_hosts_limit",
            format!(
                "{} would be {} bytes; at most {MAX_BYTES} are allowed",
                path.display(),
                bytes.len()
            ),
        ));
    }
    trusted_file::write_trusted_in(&crate::user_dirs::anchor_for(path), path, &bytes)
        .map_err(list_error)?;
    Ok(true)
}

/// The exclusive lock on `network-hosts.lock`, released when dropped. The folder is checked
/// first (missing folders are created private; a folder that fails the trust check gets no
/// lock file). The lock file is created private (mode 0600, or a protected ACL on Windows)
/// and left in place; a link, folder or other non-file at its path is `network_hosts_untrusted`
/// and its target is never touched; any other failure to create or open it is `io_error`.
/// An open that meets a folder or file that a purge removed a moment ago (`NotFound`, and on
/// Windows or macOS the codes named in [`trusted_file::open_lock_file`]) is tried again, with the
/// folder ensured again, within the caller's lock timeout.
struct Lock {
    file: std::fs::File,
}

impl Lock {
    fn acquire(path: &Path, timeout: Duration) -> Result<Self> {
        let deadline = Instant::now() + timeout;
        let file = open_lock_file(path, deadline)?;
        Self::lock_opened(path, file, timeout, deadline)
    }

    /// Takes the lock on `file`, which was opened at `path` (the one loop of [`Lock::acquire`],
    /// separate so a test can hand it a file that was replaced meanwhile). On Unix the lock
    /// file can be deleted while a process holds or waits for it (`ww data purge`), so after
    /// the lock is taken the open file is compared with the path: when the path names another
    /// file now, or none, the lock is dropped and the file at the path is opened and locked
    /// instead, within the same deadline. Two processes can then never hold "the" lock on two
    /// different files. (On Windows the file cannot be deleted while it is open.)
    fn lock_opened(
        path: &Path,
        file: std::fs::File,
        timeout: Duration,
        deadline: Instant,
    ) -> Result<Self> {
        Self::lock_opened_with(path, file, timeout, deadline, names_the_locked_file)
    }

    /// [`Lock::lock_opened`] with the identity check injected (a test makes it fail for good).
    fn lock_opened_with(
        path: &Path,
        mut file: std::fs::File,
        timeout: Duration,
        deadline: Instant,
        names_the_file: impl Fn(&std::fs::File, &Path) -> bool,
    ) -> Result<Self> {
        use fs2::FileExt;
        // Whether the lock was ever held by someone else; when the deadline passes without it,
        // the lock file itself kept changing identity.
        let mut contended = false;
        loop {
            match file.try_lock_exclusive() {
                Ok(()) => {
                    if names_the_file(&file, path) {
                        return Ok(Self { file });
                    }
                    let _ = fs2::FileExt::unlock(&file);
                    if Instant::now() >= deadline {
                        return Err(timed_out(path, timeout, !contended));
                    }
                    // Brief pause, as for a contended lock, so a file system that never agrees
                    // does not make every writer spin.
                    std::thread::sleep(Duration::from_millis(20));
                    file = open_lock_file(path, deadline)?;
                }
                Err(e) if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                    contended = true;
                    if Instant::now() >= deadline {
                        return Err(timed_out(path, timeout, false));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    return Err(WorkerError::new(
                        "io_error",
                        format!("cannot lock {}: {e}", path.display()),
                    ));
                }
            }
        }
    }
}

/// The `network_hosts_lock_timeout` error. `changing_identity` names the case where nobody held
/// the lock but the lock file kept being replaced under the waiter.
fn timed_out(path: &Path, timeout: Duration, changing_identity: bool) -> WorkerError {
    let reason = if changing_identity {
        "the lock file kept changing identity (it was replaced again and again)"
    } else {
        "another process is changing the host list"
    };
    WorkerError::new(
        "network_hosts_lock_timeout",
        format!(
            "{reason} (lock {}); waited {} ms, try again",
            path.display(),
            timeout.as_millis()
        ),
    )
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// Deletes one file of the list's folder (the list, a temporary file) with the retry of the last
/// revoke: on Windows access denied (5) and a sharing violation (32) are retried for up to about
/// 0.5 s (a scanner may hold the file), on Unix it is one attempt. The raw error is returned
/// (also `NotFound`). The caller has done the link and owner checks.
pub fn remove_file_retrying(path: &Path) -> std::io::Result<()> {
    trusted_file::remove_file_retrying_io(path)
}

/// Why a lock file stays when a list exists: the one text of the real purge
/// ([`LockFileOutcome::Kept`]) and of the dry run of `ww data purge`.
pub const KEPT_WITH_LIST: &str =
    "the host list exists; the lock file stays as long as there is a list";

/// What happened to the lock file in [`PurgeLock::finish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockFileOutcome {
    /// The lock file is gone (it was deleted, or it was already gone).
    Removed,
    /// The lock file stays, for the reason given (a list exists, or the path names another
    /// file than the one that was locked).
    Kept(&'static str),
    /// Windows only: another process opened the lock file in the meantime (a sharing
    /// violation), so it cannot be deleted now. It is left as it is.
    InUse,
}

/// The list lock, taken by `ww data purge --kind network-hosts` before it deletes anything
/// (design 3.7): it is the same lock [`add`] and [`remove`] take, so a purge never deletes under a
/// writer. Taking it creates the lock file (and a missing folder) like any writer does, so the
/// caller takes it only when it has something to delete; [`PurgeLock::finish`] deletes the lock
/// file again when no list is left.
pub struct PurgeLock {
    /// Held for its `Drop`; read only on Unix (the path check before the unlink).
    _held: Lock,
    lock_path: PathBuf,
    list_path: PathBuf,
}

impl PurgeLock {
    /// Takes the lock of the list at `list_path`, waiting up to `timeout`. A lock that stays
    /// held is `network_hosts_lock_timeout`; a folder or lock file that fails the trust rule is
    /// `network_hosts_untrusted`.
    pub fn acquire(list_path: &Path, timeout: Duration) -> Result<Self> {
        let lock_path = lock_path(list_path);
        let lock = Lock::acquire(&lock_path, timeout)?;
        Ok(Self {
            _held: lock,
            lock_path,
            list_path: list_path.to_owned(),
        })
    }

    /// Whether something (a file, a link, anything) is at the list path now. Held under the
    /// lock, so no writer can change the answer.
    pub fn list_exists(&self) -> bool {
        !matches!(
            std::fs::symlink_metadata(&self.list_path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        )
    }

    /// Releases the lock; with `remove_lock_file` it deletes the lock file first when there is
    /// no list (never while a list exists: the lock file belongs to it).
    ///
    /// - **Unix:** the file is unlinked while the lock is held, then released. A process that
    ///   opened the old file meanwhile finds that the path no longer names it
    ///   ([`Lock::lock_opened`]) and moves to the new one.
    /// - **Windows:** the lock file is opened without `FILE_SHARE_DELETE`, so it is released
    ///   (closed) first and deleted after; a sharing violation means another process opened it
    ///   in between, and it is left ([`LockFileOutcome::InUse`]).
    pub fn finish(self, remove_lock_file: bool) -> Result<LockFileOutcome> {
        if !remove_lock_file {
            return Ok(LockFileOutcome::Kept("it was not selected"));
        }
        if self.list_exists() {
            return Ok(LockFileOutcome::Kept(KEPT_WITH_LIST));
        }
        let lock_path = self.lock_path.clone();
        #[cfg(unix)]
        {
            if !names_the_locked_file(&self._held.file, &lock_path) {
                return Ok(LockFileOutcome::Kept(
                    "the path names another file than the one that was locked",
                ));
            }
            let outcome = remove_lock_file_at(&lock_path);
            drop(self);
            outcome
        }
        #[cfg(not(unix))]
        {
            drop(self);
            remove_lock_file_at(&lock_path)
        }
    }
}

fn remove_lock_file_at(path: &Path) -> Result<LockFileOutcome> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(LockFileOutcome::Removed),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LockFileOutcome::Removed),
        // ERROR_SHARING_VIOLATION (32) and ERROR_ACCESS_DENIED (5): another process has the
        // file open without delete sharing, or its delete is pending.
        Err(e) if cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32)) => {
            Ok(LockFileOutcome::InUse)
        }
        Err(e) => Err(WorkerError::new(
            "io_error",
            format!("cannot delete the lock file {}: {e}", path.display()),
        )),
    }
}

/// Whether `path` still names the open (and locked) `file`: the same device and inode, and not a
/// link. False when the path is gone or names another file.
#[cfg(unix)]
fn names_the_locked_file(file: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (file.metadata(), std::fs::symlink_metadata(path)) {
        (Ok(open), Ok(named)) => {
            !named.file_type().is_symlink()
                && open.dev() == named.dev()
                && open.ino() == named.ino()
        }
        _ => false,
    }
}

/// On Windows a file cannot be deleted while it is open without `FILE_SHARE_DELETE`, and the
/// lock file is opened without it: the path always names the open file.
#[cfg(not(unix))]
fn names_the_locked_file(_file: &std::fs::File, _path: &Path) -> bool {
    true
}

/// The same folder rule and lock-open rules on Unix and Windows (see
/// [`trusted_file::open_lock_file`]); only the codes are mapped to this module's.
#[cfg(any(unix, windows))]
fn open_lock_file(path: &Path, deadline: Instant) -> Result<std::fs::File> {
    // The anchor is the folder of the list (`<config root>/werkworker`), which also holds the
    // lock file.
    trusted_file::open_lock_file_in(&crate::user_dirs::anchor_for(path), path, deadline)
        .map_err(list_error)
}

#[cfg(not(any(unix, windows)))]
fn open_lock_file(path: &Path, _deadline: Instant) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| {
            WorkerError::new(
                "io_error",
                format!("cannot open the lock file {}: {e}", path.display()),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(text: &str) -> Option<OsString> {
        Some(OsString::from(text))
    }

    fn abs(name: &str) -> PathBuf {
        std::env::temp_dir().join(name)
    }

    fn grant(resource: &str) -> CapabilityGrant {
        CapabilityGrant {
            tool: TOOL.into(),
            version: "1".into(),
            resource: resource.into(),
            arguments_hash: None,
            expires_at_ms: None,
            preapproved: true,
        }
    }

    /// A folder that passes the trust checks (private on Unix, protected ACL on Windows).
    struct Dir {
        _outer: tempfile::TempDir,
        path: PathBuf,
    }
    fn dir() -> Dir {
        let outer = tempfile::tempdir().unwrap();
        let path = outer.path().join("werkworker");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
        }
        #[cfg(windows)]
        {
            use crate::trusted_file::acl;
            acl::create_directory_with_sddl(&path, &acl::protected_sddl(true).unwrap()).unwrap();
        }
        Dir {
            _outer: outer,
            path,
        }
    }
    impl Dir {
        fn file(&self) -> PathBuf {
            self.path.join(FILE_NAME)
        }
    }

    fn write(dir: &Dir, text: &str) -> PathBuf {
        let path = dir.file();
        trusted_file::write_trusted(&path, text.as_bytes()).unwrap();
        path
    }

    fn resources(hosts: &UserHosts) -> Vec<String> {
        hosts.grants().iter().map(|g| g.resource.clone()).collect()
    }

    /// Opens the lock file with a generous deadline (the tests do not wait for it).
    fn open_lock_file(path: &Path) -> Result<std::fs::File> {
        super::open_lock_file(path, Instant::now() + Duration::from_secs(10))
    }

    /// Set when a test thread panics, so the other threads of the test stop and the test can
    /// join them all before it asserts (review net-5 M-2).
    struct StopOnPanic(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for StopOnPanic {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    /// Joins every thread first and only then raises the first failure, so the test's
    /// `TempDir` is still alive while the other threads run and nothing recreates a folder
    /// after it is deleted (review net-5 M-2: no leak into `$TMPDIR` from a failing test).
    fn join_all(threads: Vec<std::thread::JoinHandle<()>>) {
        let results: Vec<_> = threads.into_iter().map(|t| t.join()).collect();
        for result in results {
            result.unwrap();
        }
    }

    // ---- path ----

    #[test]
    fn an_absolute_xdg_root_wins_over_home() {
        let xdg = abs("xdg");
        assert_eq!(
            path_from(false, None, Some(xdg.clone().into()), os("/ignored")),
            Some(xdg.join("werkworker").join(FILE_NAME))
        );
    }

    #[test]
    fn an_empty_or_relative_xdg_root_falls_back_to_home() {
        let home = abs("home");
        for bad in ["", "relative/dir", "."] {
            assert_eq!(
                path_from(false, None, os(bad), Some(home.clone().into())),
                Some(home.join(".config").join("werkworker").join(FILE_NAME)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn no_usable_root_means_no_list() {
        assert_eq!(path_from(false, None, None, None), None);
        assert_eq!(path_from(false, None, os("relative"), None), None);
        assert_eq!(path_from(false, None, None, os("relative-home")), None);
        assert_eq!(path_from(false, None, os(""), None), None);
    }

    #[test]
    fn appdata_must_be_absolute_on_windows_and_is_the_only_root_there() {
        let appdata = abs("appdata");
        assert_eq!(
            path_from(true, Some(appdata.clone().into()), os("/x"), os("/h")),
            Some(appdata.join("werkworker").join(FILE_NAME))
        );
        assert_eq!(path_from(true, os("appdata"), None, None), None);
        assert_eq!(path_from(true, None, Some(abs("xdg").into()), None), None);
    }

    // ---- format ----

    fn file_text(version: u32, grants: &str) -> String {
        format!(r#"{{"version": {version}, "grants": [{grants}]}}"#)
    }

    fn entry(resource: &str) -> String {
        format!(
            r#"{{"tool":"net.proxy","version":"1","resource":"{resource}","arguments_hash":null,"expires_at_ms":null,"preapproved":true}}"#
        )
    }

    #[test]
    fn a_missing_file_is_missing() {
        let dir = dir();
        assert!(matches!(load(&dir.file()), UserHosts::Missing));
    }

    #[test]
    fn a_valid_file_loads_canonical_and_deduplicated() {
        let dir = dir();
        let text = file_text(
            1,
            &[
                entry("Example.COM"),
                entry("example.com:443"),
                entry("[::1]:8443"),
                entry("1.2.3.4"),
            ]
            .join(","),
        );
        let path = write(&dir, &text);
        let hosts = load(&path);
        assert_eq!(
            resources(&hosts),
            ["1.2.3.4:443", "[::1]:8443", "example.com:443"]
        );
    }

    fn assert_invalid(text: &str, needle: &str) {
        let dir = dir();
        let path = write(&dir, text);
        match load(&path) {
            UserHosts::Invalid(reason) => {
                assert!(reason.contains(needle), "{reason} should mention {needle}");
                assert!(reason.contains(FILE_NAME), "{reason}");
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn unknown_fields_a_wrong_version_and_junk_are_invalid() {
        assert_invalid(r#"{"version":1,"grants":[],"extra":1}"#, "extra");
        assert_invalid(&file_text(2, ""), "version 2");
        assert_invalid(&file_text(0, ""), "version 0");
        assert_invalid(r#"{"grants":[]}"#, "version");
        assert_invalid("not json", "does not parse");
        let unknown_in_grant = r#"{"version":1,"grants":[{"tool":"net.proxy","version":"1","resource":"a.com","arguments_hash":null,"expires_at_ms":null,"surprise":1}]}"#;
        assert_invalid(unknown_in_grant, "surprise");
    }

    #[test]
    fn the_entry_limit_is_256() {
        let many = |n: usize| {
            (0..n)
                .map(|i| entry(&format!("h{i}.example.com")))
                .collect::<Vec<_>>()
                .join(",")
        };
        let dir = dir();
        let path = write(&dir, &file_text(1, &many(256)));
        assert_eq!(load(&path).grants().len(), 256);
        assert_invalid(&file_text(1, &many(257)), "257 entries");
    }

    #[test]
    fn a_file_over_64_kib_is_invalid() {
        let dir = dir();
        let path = dir.file();
        let padding = " ".repeat(MAX_BYTES as usize);
        trusted_file::write_trusted(&path, format!("{}{padding}", file_text(1, "")).as_bytes())
            .unwrap();
        match load(&path) {
            UserHosts::Invalid(reason) => assert!(reason.contains("65536"), "{reason}"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_foreign_tool_is_invalid() {
        let foreign = entry("a.com").replace("net.proxy", "http.fetch");
        assert_invalid(&file_text(1, &foreign), "http.fetch");
    }

    #[test]
    fn a_resource_that_is_not_an_exact_host_is_invalid() {
        for bad in [
            "*.example.com",
            "https://example.com",
            "example.com/path",
            "user@example.com",
            "exa mple.com",
            "example.com:0",
            "example.com:99999",
            "",
            "127.1",
        ] {
            assert_invalid(&file_text(1, &entry(bad)), "entry 1");
        }
    }

    #[test]
    fn expired_entries_are_skipped_and_the_later_expiry_wins() {
        let dir = dir();
        let with = |resource: &str, expires: &str| {
            entry(resource).replace(
                r#""expires_at_ms":null"#,
                &format!(r#""expires_at_ms":{expires}"#),
            )
        };
        let text = file_text(
            1,
            &[
                with("old.example.com", "1000"),
                with("edge.example.com", "2000"),
                with("live.example.com", "3000"),
                with("twice.example.com", "2500"),
                with("twice.example.com", "9000"),
                entry("forever.example.com"),
                with("forever.example.com", "5"),
            ]
            .join(","),
        );
        let path = write(&dir, &text);
        let hosts = load_at(&path, 2000);
        assert_eq!(
            resources(&hosts),
            [
                "forever.example.com:443",
                "live.example.com:443",
                "twice.example.com:443"
            ]
        );
        let twice = hosts
            .grants()
            .iter()
            .find(|g| g.resource.starts_with("twice"))
            .unwrap();
        assert_eq!(twice.expires_at_ms, Some(9000));
    }

    #[cfg(unix)]
    #[test]
    fn an_untrusted_file_is_untrusted_not_invalid() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = dir();
        let path = write(&dir, &file_text(1, &entry("a.com")));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(matches!(load(&path), UserHosts::Untrusted(_)));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load(&path).grants().len(), 1);
        let link = dir.path.join("link.json");
        symlink(&path, &link).unwrap();
        match load(&link) {
            UserHosts::Untrusted(reason) => assert!(reason.contains("link"), "{reason}"),
            other => panic!("expected Untrusted, got {other:?}"),
        }
    }

    // ---- writes ----

    #[test]
    fn add_and_remove_round_trip() {
        let dir = dir();
        let path = dir.file();
        add(
            &path,
            &[grant("Index.Crates.io"), grant("static.crates.io:443")],
        )
        .unwrap();
        assert_eq!(
            resources(&load(&path)),
            ["index.crates.io:443", "static.crates.io:443"]
        );
        // The same resource again replaces, never duplicates.
        add(&path, &[grant("index.crates.io")]).unwrap();
        assert_eq!(load(&path).grants().len(), 2);
        assert!(remove(&path, "INDEX.crates.io").unwrap());
        assert_eq!(resources(&load(&path)), ["static.crates.io:443"]);
        assert!(!remove(&path, "not-there.example.com").unwrap());
        assert!(remove(&path, "static.crates.io:443").unwrap());
        // The last host takes the file with it ("missing", not "an empty list").
        assert!(matches!(load(&path), UserHosts::Missing));
        assert!(!path.exists());
        // The lock file stays (`ww data purge --kind network-hosts --orphaned` removes it), and
        // no temporary file is left.
        assert!(lock_path(&path).exists());
        let names: Vec<_> = std::fs::read_dir(&dir.path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
    }

    #[test]
    fn add_creates_the_folder_and_checks_the_grants() {
        let dir = dir();
        let path = dir.path.join("deeper").join(FILE_NAME);
        add(&path, &[grant("a.example.com")]).unwrap();
        assert_eq!(load(&path).grants().len(), 1);
        let mut foreign = grant("b.example.com");
        foreign.tool = "http.fetch".into();
        assert_eq!(
            add(&path, &[foreign]).unwrap_err().code,
            "net_grant_invalid"
        );
        assert_eq!(
            add(&path, &[grant("*.example.com")]).unwrap_err().code,
            "net_grant_invalid"
        );
        assert_eq!(remove(&path, "a b").unwrap_err().code, "net_grant_invalid");
        assert_eq!(load(&path).grants().len(), 1);
    }

    #[test]
    fn an_invalid_file_is_never_rewritten() {
        let dir = dir();
        let path = write(&dir, r#"{"version":7,"grants":[]}"#);
        let before = std::fs::read(&path).unwrap();
        let error = add(&path, &[grant("a.example.com")]).unwrap_err();
        assert_eq!(error.code, "network_hosts_invalid");
        assert!(error.message.contains("not rewritten"), "{}", error.message);
        assert_eq!(
            remove(&path, "a.example.com").unwrap_err().code,
            "network_hosts_invalid"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn an_untrusted_file_is_never_rewritten() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        let path = write(&dir, &file_text(1, &entry("keep.example.com")));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let before = std::fs::read(&path).unwrap();
        let error = add(&path, &[grant("a.example.com")]).unwrap_err();
        assert_eq!(error.code, "network_hosts_untrusted");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_list_that_would_pass_the_limits_is_refused() {
        let dir = dir();
        let path = dir.file();
        let batch: Vec<_> = (0..100)
            .map(|i| grant(&format!("a{i}.example.com")))
            .collect();
        add(&path, &batch).unwrap();
        let more: Vec<_> = (0..157)
            .map(|i| grant(&format!("b{i}.example.com")))
            .collect();
        let error = add(&path, &more).unwrap_err();
        assert_eq!(error.code, "network_hosts_limit");
        assert!(error.message.contains("257"), "{}", error.message);
        assert_eq!(load(&path).grants().len(), 100);
        // 256 entries in all: allowed by count, but long names push it over 64 KiB.
        let long: Vec<_> = (0..156)
            .map(|i| {
                let label = |c: &str| c.repeat(60);
                grant(&format!(
                    "{i:03}{}.{}.{}.com",
                    label("x"),
                    label("y"),
                    label("z")
                ))
            })
            .collect();
        let error = add(&path, &long).unwrap_err();
        assert_eq!(error.code, "network_hosts_limit", "{}", error.message);
        assert!(error.message.contains("bytes"), "{}", error.message);
        assert_eq!(load(&path).grants().len(), 100);
    }

    #[test]
    fn two_concurrent_writers_both_keep_their_changes() {
        let dir = dir();
        let path = dir.file();
        let threads: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|prefix| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..15 {
                        add(&path, &[grant(&format!("{prefix}{i}.example.com"))]).unwrap();
                    }
                })
            })
            .collect();
        join_all(threads);
        assert_eq!(load(&path).grants().len(), 30);
    }

    /// Review net-3 N-7: the delete of the last revoke runs under the lock, so a concurrent add
    /// is never lost. The end state does not depend on how the threads interleave.
    #[test]
    fn the_last_revoke_delete_never_loses_a_concurrent_add() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};
        let dir = dir();
        let path = dir.file();
        let barrier = Arc::new(Barrier::new(2));
        let stop = Arc::new(AtomicBool::new(false));
        let churn = {
            let (path, barrier, stop) = (path.clone(), barrier.clone(), stop.clone());
            std::thread::spawn(move || {
                let _guard = StopOnPanic(stop.clone());
                barrier.wait();
                for _ in 0..50 {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    add(&path, &[grant("x.example.com")]).unwrap();
                    // Only this thread touches `x`, so the entry is always there.
                    assert!(remove(&path, "x.example.com").unwrap());
                }
            })
        };
        let adder = {
            let (path, barrier, stop) = (path.clone(), barrier.clone(), stop.clone());
            std::thread::spawn(move || {
                let _guard = StopOnPanic(stop.clone());
                barrier.wait();
                for i in 1..=20 {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    add(&path, &[grant(&format!("y{i}.example.com"))]).unwrap();
                }
            })
        };
        join_all(vec![churn, adder]);
        let mut expected: Vec<String> = (1..=20).map(|i| format!("y{i}.example.com:443")).collect();
        expected.sort();
        assert_eq!(resources(&load(&path)), expected);
    }

    /// Review net-3 M-3: a revoke that changes nothing creates nothing (no folder, no lock).
    #[test]
    fn a_revoke_that_changes_nothing_creates_nothing() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("werkworker").join(FILE_NAME);
        assert!(!remove(&path, "a.example.com").unwrap());
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
        // The folder exists but the list does not: still no lock file.
        let dir = dir();
        assert!(!remove(&dir.file(), "a.example.com").unwrap());
        assert_eq!(std::fs::read_dir(&dir.path).unwrap().count(), 0);
        // Reading creates nothing either.
        assert!(matches!(load(&path), UserHosts::Missing));
        assert!(check_usable(&path).is_ok());
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    /// Review net-3 N-1: a reason is shown on a terminal, so it carries no control character
    /// even when the file does (serde prints an unknown key as it is).
    #[test]
    fn reasons_carry_no_control_characters() {
        let dir = dir();
        let path = write(
            &dir,
            r#"{"version":1,"grants":[],"\u001b[31mRED\u0007\n":1}"#,
        );
        let reason = match load(&path) {
            UserHosts::Invalid(reason) => reason,
            other => panic!("expected Invalid, got {other:?}"),
        };
        assert!(reason.contains("RED"), "{reason}");
        assert!(!reason.chars().any(char::is_control), "{reason:?}");
        // The same text reaches the errors of add, remove and the pre-check.
        for error in [
            add(&path, &[grant("a.example.com")]).unwrap_err(),
            remove(&path, "a.example.com").unwrap_err(),
            check_usable(&path).unwrap_err(),
        ] {
            assert_eq!(error.code, "network_hosts_invalid");
            assert!(
                !error.message.chars().any(char::is_control),
                "{:?}",
                error.message
            );
        }
    }

    /// Review net-3 N-4: the read-only check gives exactly the errors `add` and `remove` give.
    #[test]
    fn the_pre_check_gives_the_errors_of_the_update() {
        let dir = dir();
        let path = write(&dir, r#"{"version":7,"grants":[]}"#);
        let before = std::fs::read(&path).unwrap();
        let checked = check_usable(&path).unwrap_err();
        assert!(!lock_path(&path).exists(), "the check takes no lock");
        let added = add(&path, &[grant("a.example.com")]).unwrap_err();
        assert_eq!(checked.code, "network_hosts_invalid");
        assert_eq!((checked.code, checked.message), (added.code, added.message));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let good = write(&dir, &file_text(1, &entry("a.com")));
        check_usable(&good).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_pre_check_refuses_an_untrusted_list_like_the_update() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        let path = write(&dir, &file_text(1, &entry("keep.example.com")));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let checked = check_usable(&path).unwrap_err();
        let added = add(&path, &[grant("a.example.com")]).unwrap_err();
        assert_eq!(checked.code, "network_hosts_untrusted");
        assert_eq!((checked.code, checked.message), (added.code, added.message));
    }

    #[test]
    fn a_held_lock_times_out_with_a_clear_error() {
        let dir = dir();
        let path = dir.file();
        add(&path, &[grant("a.example.com")]).unwrap();
        let held = Lock::acquire(&lock_path(&path), Duration::from_secs(1)).unwrap();
        let started = Instant::now();
        let error =
            add_within(&path, &[grant("b.example.com")], Duration::from_millis(150)).unwrap_err();
        assert_eq!(error.code, "network_hosts_lock_timeout");
        assert!(
            error.message.contains("network-hosts.lock"),
            "{}",
            error.message
        );
        assert!(error.message.contains("try again"), "{}", error.message);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            remove_within(&path, "a.example.com", Duration::from_millis(50))
                .unwrap_err()
                .code,
            "network_hosts_lock_timeout"
        );
        drop(held);
        add_within(&path, &[grant("b.example.com")], Duration::from_millis(500)).unwrap();
        assert_eq!(load(&path).grants().len(), 2);
    }

    /// No test here changes the umask or any other process-global state; the modes are set
    /// explicitly at creation and checked afterwards.
    #[cfg(unix)]
    #[test]
    fn the_lock_file_the_list_and_new_folders_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        let path = dir.path.join("one").join("two").join(FILE_NAME);
        add(&path, &[grant("a.example.com")]).unwrap();
        for file in [&path, &lock_path(&path)] {
            let mode = std::fs::metadata(file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", file.display());
        }
        let inner = path.parent().unwrap();
        for folder in [inner, inner.parent().unwrap()] {
            let mode = std::fs::metadata(folder).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{}: {mode:o}", folder.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn taking_the_lock_alone_creates_a_private_folder_and_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        let lock = dir.path.join("fresh").join(LOCK_NAME);
        drop(Lock::acquire(&lock, Duration::from_secs(1)).unwrap());
        let mode = std::fs::metadata(&lock).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let mode = std::fs::metadata(lock.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }

    #[test]
    fn trusted_file_failures_map_to_the_user_facing_codes() {
        let code = |trusted: &str| list_error(WorkerError::new(trusted, "m")).code;
        assert_eq!(code("io_error"), "io_error");
        assert_eq!(code("trusted_file_too_large"), "network_hosts_invalid");
        assert_eq!(code("trusted_file_untrusted"), "network_hosts_untrusted");
        // A read failure keeps its code for add and remove, and is "unusable" for load_at.
        let path = Path::new("/x/network-hosts.json");
        let io = WorkerError::new("io_error", "/x/network-hosts.json cannot be read: boom");
        assert_eq!(classify(Err(io), path, 0).unwrap_err().code, "io_error");
        let untrusted = WorkerError::new("trusted_file_untrusted", "link");
        assert!(matches!(
            classify(Err(untrusted), path, 0),
            Ok(UserHosts::Untrusted(reason)) if reason == "link"
        ));
        let large = WorkerError::new("trusted_file_too_large", "big");
        assert!(matches!(
            classify(Err(large), path, 0),
            Ok(UserHosts::Invalid(reason)) if reason.contains("65536") && reason.contains("network-hosts.json")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn failures_around_the_lock_are_errors_not_timeouts() {
        let dir = dir();
        // The folder of the lock cannot be created: a file is an ancestor. That is an OS
        // failure, so `io_error`, with the path.
        let file = dir.path.join("a-file");
        std::fs::write(&file, b"x").unwrap();
        let error = Lock::acquire(&file.join("inner").join(LOCK_NAME), Duration::from_secs(1))
            .err()
            .unwrap();
        assert_eq!(error.code, "io_error", "{}", error.message);
        assert!(error.message.contains("inner"), "{}", error.message);
        // add passes it through.
        assert_eq!(
            add(
                &file.join("inner").join(FILE_NAME),
                &[grant("a.example.com")]
            )
            .unwrap_err()
            .code,
            "io_error"
        );
    }

    #[cfg(unix)]
    fn untrusted_code(error: WorkerError) -> String {
        assert_eq!(error.code, "network_hosts_untrusted", "{}", error.message);
        error.message
    }

    /// One file state, one code (design D12, F4): a read that fails with an I/O error (an
    /// inspection or a read that fails after the open) is an untrusted list on every path, so
    /// `allow` and `revoke` (`check_usable`, `update`) give the code a run is refused with.
    #[test]
    fn a_read_failure_is_an_untrusted_list_for_runs_and_for_changes_alike() {
        let path = abs("net-9-list.json");
        let failure = || {
            Err::<Option<Vec<u8>>, _>(WorkerError::new(
                trusted_file::IO,
                "the list cannot be read",
            ))
        };
        let state = list_state(failure(), &path, 1);
        assert!(
            matches!(&state, UserHosts::Untrusted(reason) if reason.contains("cannot be read")),
            "{state:?}"
        );
        let error = usable(state).unwrap_err();
        assert_eq!(error.code, "network_hosts_untrusted", "{}", error.message);
        assert!(
            error.message.contains("cannot be read"),
            "{}",
            error.message
        );
    }

    /// The folder that the user owns but that cannot be entered (mode 000): the open fails with
    /// EACCES. A run and a change report the same code (skipped when running as root).
    #[cfg(unix)]
    #[test]
    fn a_list_in_a_folder_that_cannot_be_entered_is_untrusted_for_every_path() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = dir();
        std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let run = load(&dir.file());
        let check = check_usable(&dir.file());
        std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(run, UserHosts::Untrusted(_)), "{run:?}");
        assert_eq!(check.unwrap_err().code, "network_hosts_untrusted");
    }

    #[cfg(unix)]
    #[test]
    fn a_plain_file_at_the_folder_path_is_untrusted() {
        let dir = dir();
        let file = dir.path.join("a-file");
        std::fs::write(&file, b"x").unwrap();
        let error = Lock::acquire(&file.join(LOCK_NAME), Duration::from_secs(1))
            .err()
            .unwrap();
        untrusted_code(error);
        untrusted_code(add(&file.join(FILE_NAME), &[grant("a.example.com")]).unwrap_err());
        untrusted_code(remove(&file.join(FILE_NAME), "a.example.com").unwrap_err());
    }

    #[cfg(unix)]
    #[test]
    fn an_untrusted_folder_gets_no_lock_file_from_add_or_remove() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o770)).unwrap();
        // A revoke with no list changes nothing and so touches nothing (review net-3 M-3); an
        // add still refuses the folder.
        assert!(!remove(&dir.file(), "a.example.com").unwrap());
        untrusted_code(add(&dir.file(), &[grant("a.example.com")]).unwrap_err());
        let names: Vec<_> = std::fs::read_dir(&dir.path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(names.is_empty(), "nothing may be created: {names:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_the_lock_path_is_untrusted_and_its_target_is_not_touched() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = dir();
        let lock = dir.path.join(LOCK_NAME);
        let outside = tempfile::tempdir().unwrap();

        // To a file: bytes and mode stay.
        let target = outside.path().join("target.txt");
        std::fs::write(&target, b"precious").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        symlink(&target, &lock).unwrap();
        let message = untrusted_code(Lock::acquire(&lock, Duration::from_secs(1)).err().unwrap());
        assert!(message.contains(LOCK_NAME), "{message}");
        untrusted_code(add(&dir.file(), &[grant("a.example.com")]).unwrap_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        std::fs::remove_file(&lock).unwrap();

        // To a folder: nothing is created in it.
        let folder = outside.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        symlink(&folder, &lock).unwrap();
        untrusted_code(Lock::acquire(&lock, Duration::from_secs(1)).err().unwrap());
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
        std::fs::remove_file(&lock).unwrap();

        // Dangling: the target is not created.
        let missing = outside.path().join("missing.txt");
        symlink(&missing, &lock).unwrap();
        untrusted_code(Lock::acquire(&lock, Duration::from_secs(1)).err().unwrap());
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_or_a_fifo_at_the_lock_path_is_untrusted_without_blocking() {
        use std::os::unix::ffi::OsStrExt;
        let dir = dir();
        let lock = dir.path.join(LOCK_NAME);
        std::fs::create_dir(&lock).unwrap();
        untrusted_code(Lock::acquire(&lock, Duration::from_secs(1)).err().unwrap());
        std::fs::remove_dir(&lock).unwrap();

        let name = std::ffi::CString::new(lock.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (sender, receiver) = std::sync::mpsc::channel();
        let path = lock.clone();
        std::thread::spawn(move || {
            let _ = sender.send(Lock::acquire(&path, Duration::from_secs(1)).err());
        });
        let result = receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("opening a FIFO as the lock must not block");
        untrusted_code(result.expect("a FIFO is not a lock file"));
    }

    /// `ww data purge` deletes the lock file while a process may have opened it already
    /// (task 5, B4). That process must not end up holding "the" lock on the unlinked file while
    /// another process creates and holds a new file at the path: two holders. It must end on
    /// the file at the path, or wait for its holder.
    #[cfg(unix)]
    #[test]
    fn a_lock_taken_on_an_unlinked_file_ends_on_the_replacement() {
        use std::os::unix::fs::MetadataExt;
        let dir = dir();
        let lock = dir.path.join(LOCK_NAME);

        // The old file was opened before the delete; a new file exists and is held.
        let old = open_lock_file(&lock).unwrap();
        let old_inode = old.metadata().unwrap().ino();
        std::fs::remove_file(&lock).unwrap();
        let holder = Lock::acquire(&lock, Duration::from_secs(1)).unwrap();
        assert_ne!(holder.file.metadata().unwrap().ino(), old_inode);
        let started = Instant::now();
        let waiting = Lock::lock_opened(
            &lock,
            old,
            Duration::from_millis(200),
            started + Duration::from_millis(200),
        );
        assert_eq!(
            waiting.err().expect("the new file is held").code,
            "network_hosts_lock_timeout",
            "two holders: the lock was taken on the unlinked file"
        );
        drop(holder);

        // Once the holder is gone, the lock is on the file at the path.
        let old = open_lock_file(&lock).unwrap();
        let old_inode = old.metadata().unwrap().ino();
        std::fs::remove_file(&lock).unwrap();
        let replacement = open_lock_file(&lock).unwrap();
        let replacement_inode = replacement.metadata().unwrap().ino();
        drop(replacement);
        let taken = Lock::lock_opened(
            &lock,
            old,
            Duration::from_secs(1),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        let ino = taken.file.metadata().unwrap().ino();
        assert_ne!(ino, old_inode);
        assert_eq!(ino, replacement_inode);
        assert_eq!(std::fs::symlink_metadata(&lock).unwrap().ino(), ino);
    }

    /// Review net-5 N-3: a lock file whose identity never matches (as on a file system where
    /// `fstat` and `lstat` disagree) does not spin, and the timeout says so instead of blaming
    /// another process. The reopen pauses between rounds.
    #[test]
    fn a_lock_file_that_never_matches_times_out_and_says_so_without_spinning() {
        let dir = dir();
        let lock = dir.path.join(LOCK_NAME);
        let file = open_lock_file(&lock).unwrap();
        let checks = std::cell::Cell::new(0);
        let started = Instant::now();
        let error = Lock::lock_opened_with(
            &lock,
            file,
            Duration::from_millis(300),
            started + Duration::from_millis(300),
            |_, _| {
                checks.set(checks.get() + 1);
                false
            },
        )
        .err()
        .expect("the identity never matches");
        assert_eq!(error.code, "network_hosts_lock_timeout");
        assert!(
            error.message.contains("kept changing identity"),
            "{}",
            error.message
        );
        assert!(
            !error.message.contains("another process"),
            "{}",
            error.message
        );
        // 300 ms with a pause of 20 ms per round: about 15 rounds, never thousands.
        assert!((2..=40).contains(&checks.get()), "rounds: {}", checks.get());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// The purge lock is the list lock: a held lock times out with the lock code, and the
    /// holder is not disturbed.
    #[test]
    fn the_purge_lock_waits_for_a_writer_and_times_out_while_it_is_held() {
        let dir = dir();
        let path = dir.file();
        add(&path, &[grant("a.example.com")]).unwrap();
        let held = Lock::acquire(&lock_path(&path), Duration::from_secs(1)).unwrap();
        let started = Instant::now();
        let error = PurgeLock::acquire(&path, Duration::from_millis(150))
            .err()
            .expect("the lock is held");
        assert_eq!(error.code, "network_hosts_lock_timeout");
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(held);
        // And a writer waits for the purge lock.
        let purge = PurgeLock::acquire(&path, Duration::from_secs(1)).unwrap();
        assert_eq!(
            add_within(&path, &[grant("b.example.com")], Duration::from_millis(100))
                .unwrap_err()
                .code,
            "network_hosts_lock_timeout"
        );
        assert!(purge.list_exists());
        drop(purge);
        assert_eq!(load(&path).grants().len(), 1);
    }

    /// The lock file is deleted only when no list is left; a list keeps it. Catches: a purge
    /// that deletes the lock file of a live list.
    #[test]
    fn the_purge_lock_deletes_the_lock_file_only_without_a_list() {
        let dir = dir();
        let path = dir.file();
        let lock = lock_path(&path);
        add(&path, &[grant("a.example.com")]).unwrap();
        let purge = PurgeLock::acquire(&path, Duration::from_secs(1)).unwrap();
        assert_eq!(
            purge.finish(true).unwrap(),
            LockFileOutcome::Kept(KEPT_WITH_LIST)
        );
        assert!(lock.exists());
        // Not selected: stays even without a list.
        assert!(remove(&path, "a.example.com").unwrap());
        assert!(!path.exists() && lock.exists());
        let purge = PurgeLock::acquire(&path, Duration::from_secs(1)).unwrap();
        assert!(!purge.list_exists());
        assert!(matches!(
            purge.finish(false).unwrap(),
            LockFileOutcome::Kept(_)
        ));
        assert!(lock.exists());
        // Without a list it goes.
        let purge = PurgeLock::acquire(&path, Duration::from_secs(1)).unwrap();
        assert_eq!(purge.finish(true).unwrap(), LockFileOutcome::Removed);
        assert!(!lock.exists());
        // The next writer simply creates it again.
        add(&path, &[grant("b.example.com")]).unwrap();
        assert!(lock.exists());
        assert_eq!(load(&path).grants().len(), 1);
    }

    /// Smoke test, not the proof of the lock-file re-check: one writer adds while a purger
    /// only ever deletes the lock file (and only while there is no list). The list and all its
    /// entries survive. With a single writer no read-modify-write can interleave, so this
    /// passes even without the re-check of [`Lock::lock_opened`]; the proof is the two
    /// deterministic tests above and below and
    /// `two_writers_a_purge_of_the_lock_file_and_a_folder_tidier_never_lose_an_update`.
    #[cfg(unix)]
    #[test]
    fn one_writer_and_a_purge_that_only_deletes_the_lock_file_keep_the_list_and_its_entries() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};
        let dir = dir();
        let path = dir.file();
        let barrier = Arc::new(Barrier::new(2));
        let stop = Arc::new(AtomicBool::new(false));
        let purger = {
            let (path, barrier, stop) = (path.clone(), barrier.clone(), stop.clone());
            std::thread::spawn(move || {
                let _guard = StopOnPanic(stop.clone());
                barrier.wait();
                for _ in 0..200 {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let purge = PurgeLock::acquire(&path, Duration::from_secs(10)).unwrap();
                    // Only the lock file is deleted, and only while there is no list.
                    purge.finish(true).unwrap();
                }
            })
        };
        let adder = {
            let (path, barrier, stop) = (path.clone(), barrier.clone(), stop.clone());
            std::thread::spawn(move || {
                let _guard = StopOnPanic(stop.clone());
                barrier.wait();
                for i in 1..=60 {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    add(&path, &[grant(&format!("y{i}.example.com"))]).unwrap();
                }
            })
        };
        join_all(vec![purger, adder]);
        let mut expected: Vec<String> = (1..=60).map(|i| format!("y{i}.example.com:443")).collect();
        expected.sort();
        assert_eq!(resources(&load(&path)), expected);
    }

    /// The race test that can fail (review net-5 M-1). Two writers each add and remove their
    /// own host in a loop, so the list keeps disappearing and the lock file is left without a
    /// list; a purger takes the purge lock and deletes the lock file again and again; on Unix a
    /// tidier also removes the folder whenever it is empty (`tidy_empty_dirs` of
    /// `ww data purge`), so a writer's open meets `NotFound`.
    ///
    /// - Without the re-check of [`Lock::lock_opened`], a writer that waited on the unlinked
    ///   file takes "the" lock beside a writer on the new file: two holders, a lost update, and
    ///   a `remove` that finds no entry (`Ok(false)`).
    /// - Without the retry of the lock open, a writer fails with `io_error` when the folder or
    ///   the file goes away between its folder check and its open.
    ///
    /// Only that thread touches its host, so every `remove` must be `Ok(true)`. The end state
    /// has no list file and no temporary file.
    #[test]
    fn two_writers_a_purge_of_the_lock_file_and_a_folder_tidier_never_lose_an_update() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};
        const ROUNDS: usize = 60;
        let dir = dir();
        let path = dir.file();
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(if cfg!(unix) { 4 } else { 3 }));
        let writers: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|name| {
                let (path, barrier, stop) = (path.clone(), barrier.clone(), stop.clone());
                std::thread::spawn(move || {
                    let _guard = StopOnPanic(stop.clone());
                    let host = format!("{name}.example.com");
                    barrier.wait();
                    for _ in 0..ROUNDS {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        add(&path, &[grant(&host)]).unwrap();
                        assert!(remove(&path, &host).unwrap(), "{host}: a lost update");
                    }
                })
            })
            .collect();
        #[cfg_attr(not(unix), allow(unused_mut))] // the tidier is added on Unix only
        let mut helpers = vec![{
            let (path, barrier, stop, done) =
                (path.clone(), barrier.clone(), stop.clone(), done.clone());
            std::thread::spawn(move || {
                let _guard = StopOnPanic(stop.clone());
                barrier.wait();
                while !done.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
                    let purge = PurgeLock::acquire(&path, Duration::from_secs(10)).unwrap();
                    // Deletes the lock file only while there is no list.
                    purge.finish(true).unwrap();
                    // The lock is not fair: a purger that never pauses can starve a writer
                    // past its timeout, which is not what this test is about.
                    std::thread::sleep(Duration::from_micros(300));
                }
            })
        }];
        #[cfg(unix)]
        helpers.push({
            let (folder, barrier, stop, done) = (
                dir.path.clone(),
                barrier.clone(),
                stop.clone(),
                done.clone(),
            );
            std::thread::spawn(move || {
                let _guard = StopOnPanic(stop.clone());
                barrier.wait();
                while !done.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
                    // Succeeds only when the folder is empty, as `tidy_empty_dirs` does.
                    let _ = std::fs::remove_dir(&folder);
                    std::thread::sleep(Duration::from_micros(50));
                }
            })
        });
        // The writers end first; then the helpers are told to end. Every thread is joined
        // before anything is asserted.
        let writer_results: Vec<_> = writers.into_iter().map(|t| t.join()).collect();
        done.store(true, Ordering::SeqCst);
        let helper_results: Vec<_> = helpers.into_iter().map(|t| t.join()).collect();
        for result in writer_results.into_iter().chain(helper_results) {
            result.unwrap();
        }
        assert!(
            !path.exists(),
            "the list must be gone: both writers removed their host"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&dir.path)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.ends_with(".tmp"))
                    .collect()
            })
            .unwrap_or_default();
        assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
    }

    /// Windows: the lock file is deleted after its handle is closed; another process that has it
    /// open without delete sharing makes the delete a sharing violation, reported as in use.
    #[cfg(windows)]
    #[test]
    fn a_lock_file_that_another_process_opened_is_in_use_on_windows() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = dir();
        let path = dir.file();
        let purge = PurgeLock::acquire(&path, Duration::from_secs(1)).unwrap();
        // FILE_SHARE_READ | FILE_SHARE_WRITE, no FILE_SHARE_DELETE.
        let other = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(lock_path(&path))
            .unwrap();
        assert_eq!(purge.finish(true).unwrap(), LockFileOutcome::InUse);
        assert!(lock_path(&path).exists());
        drop(other);
        let purge = PurgeLock::acquire(&path, Duration::from_secs(1)).unwrap();
        assert_eq!(purge.finish(true).unwrap(), LockFileOutcome::Removed);
        assert!(!lock_path(&path).exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_taken_on_a_file_whose_path_is_gone_creates_the_file_again() {
        use std::os::unix::fs::MetadataExt;
        let dir = dir();
        let lock = dir.path.join(LOCK_NAME);
        let old = open_lock_file(&lock).unwrap();
        let old_inode = old.metadata().unwrap().ino();
        std::fs::remove_file(&lock).unwrap();
        let taken = Lock::lock_opened(
            &lock,
            old,
            Duration::from_secs(1),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        let ino = taken.file.metadata().unwrap().ino();
        assert_ne!(ino, old_inode);
        assert_eq!(std::fs::symlink_metadata(&lock).unwrap().ino(), ino);
    }

    /// Catches: new folders, the lock or the list without a protected ACL on Windows (the
    /// counterpart of the Unix privacy test).
    #[cfg(windows)]
    #[test]
    fn the_lock_file_the_list_and_new_folders_are_protected() {
        use crate::trusted_file::test_support::{assert_protected_file, assert_protected_folder};
        let dir = dir();
        let path = dir.path.join("one").join("two").join(FILE_NAME);
        add(&path, &[grant("a.example.com")]).unwrap();
        for file in [&path, &lock_path(&path)] {
            assert_protected_file(file);
        }
        let inner = path.parent().unwrap();
        for folder in [inner, inner.parent().unwrap()] {
            assert_protected_folder(folder);
        }
    }

    /// Catches: a junction at the lock path being followed (the lock and its bytes would
    /// land in the target folder) or reported as an I/O error.
    #[cfg(windows)]
    #[test]
    fn a_junction_at_the_lock_path_is_untrusted_and_its_target_stays_empty() {
        let dir = dir();
        let outside = tempfile::tempdir().unwrap();
        let lock = dir.path.join(LOCK_NAME);
        crate::trusted_file::test_support::junction(&lock, outside.path());
        let error = Lock::acquire(&lock, Duration::from_secs(1)).err().unwrap();
        assert_eq!(error.code, "network_hosts_untrusted", "{}", error.message);
        // The lock-path rule refused it, not the folder check.
        assert!(error.message.contains("ordinary file"), "{}", error.message);
        assert_eq!(
            add(&dir.file(), &[grant("a.example.com")])
                .unwrap_err()
                .code,
            "network_hosts_untrusted"
        );
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    /// Catches: a file symlink at the lock path being followed or opened for writing.
    #[cfg(windows)]
    #[test]
    fn a_file_symlink_at_the_lock_path_is_untrusted_and_its_target_is_unchanged() {
        let dir = dir();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target.txt");
        std::fs::write(&target, b"precious").unwrap();
        let lock = dir.path.join(LOCK_NAME);
        if !crate::trusted_file::test_support::file_symlink(
            "a_file_symlink_at_the_lock_path_is_untrusted_and_its_target_is_unchanged",
            &target,
            &lock,
        ) {
            return;
        }
        let error = Lock::acquire(&lock, Duration::from_secs(1)).err().unwrap();
        assert_eq!(error.code, "network_hosts_untrusted", "{}", error.message);
        assert!(error.message.contains("ordinary file"), "{}", error.message);
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");
    }

    /// Catches: the folder check missing before the lock file is created (HEAD-style lock
    /// code created `network-hosts.lock` in a folder the reader refuses).
    #[cfg(windows)]
    #[test]
    fn a_folder_that_grants_write_to_everyone_gets_no_lock_file() {
        use crate::trusted_file::acl;
        let dir = dir();
        let user = acl::current_sid_string().unwrap();
        let shared = dir.path.join("shared");
        acl::create_directory_with_sddl(
            &shared,
            &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;FW;;;WD)"),
        )
        .unwrap();
        let list = shared.join(FILE_NAME);
        // A revoke with no list changes nothing and so touches nothing (review net-3 M-3); an
        // add still refuses the folder.
        assert!(!remove(&list, "a.example.com").unwrap());
        let error = add(&list, &[grant("a.example.com")]).unwrap_err();
        assert_eq!(error.code, "network_hosts_untrusted", "{}", error.message);
        let names: Vec<_> = std::fs::read_dir(&shared).unwrap().collect();
        assert!(names.is_empty(), "nothing may be created: {names:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_write_into_an_untrusted_folder_is_an_untrusted_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o770)).unwrap();
        let error = add(&dir.file(), &[grant("a.example.com")]).unwrap_err();
        assert_eq!(error.code, "network_hosts_untrusted", "{}", error.message);
        assert!(!dir.file().exists());
        std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn add_writes_the_canonical_shape_whatever_the_caller_passed() {
        let dir = dir();
        let path = dir.file();
        let odd = CapabilityGrant {
            version: "7".into(),
            arguments_hash: Some("abc".into()),
            preapproved: false,
            expires_at_ms: Some(now_ms() + 60_000),
            ..grant("odd.example.com")
        };
        add(&path, &[odd]).unwrap();
        let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let written = &value["grants"][0];
        assert_eq!(written["version"], "1", "{text}");
        assert_eq!(written["arguments_hash"], serde_json::Value::Null, "{text}");
        assert_eq!(written["preapproved"], true, "{text}");
        assert!(written["expires_at_ms"].is_u64(), "{text}");
        assert_eq!(value["version"], 1);
    }

    #[test]
    fn load_normalizes_the_fields_that_mean_nothing_for_net_proxy() {
        let dir = dir();
        let odd = r#"{"tool":"net.proxy","version":"9","resource":"odd.example.com","arguments_hash":"abc","expires_at_ms":null,"preapproved":false}"#;
        let path = write(&dir, &file_text(1, odd));
        let hosts = load(&path);
        let grants = hosts.grants();
        assert_eq!(grants.len(), 1, "{hosts:?}");
        assert_eq!(grants[0].version, "1");
        assert_eq!(grants[0].arguments_hash, None);
        assert!(grants[0].preapproved);
        assert_eq!(grants[0].resource, "odd.example.com:443");
    }
}
