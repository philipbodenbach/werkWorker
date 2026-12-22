//! Job membership of the macOS process-tree backend: the Seatbelt fingerprint.
//!
//! macOS has no unprivileged cgroup or Job Object, so a job is identified by its profile. Two
//! files in a host-only directory form the fingerprint: the profile may write `canary` (and
//! nothing else there), so a process of this job gets `0` for a write check on it and `1` on
//! `.ww-fence`. An unsandboxed process passes both; another sandbox that may write broadly
//! passes the fence; another job has a different canary path. `sandbox_check` is a private
//! libSystem routine, resolved at run time with `dlsym` so a system without it reports
//! `sandbox_unavailable` instead of failing to load; see the design document, section 6.2.
//!
//! Callers must check [`available`] first: without the symbol `members` returns an error of
//! kind `Unsupported`, `is_member` is `false` and `JobDir::create` fails with
//! `sandbox_unavailable`.
use super::{Result, WorkerError};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{CString, c_char, c_int, c_void},
    fs::{File, OpenOptions},
    io::{self, Read},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};

/// Private SPI of libsystem_sandbox: 0 = allowed, 1 = denied (also for a missing PID).
type SandboxCheckFn = unsafe extern "C" fn(libc::pid_t, *const c_char, c_int, ...) -> c_int;

static SANDBOX_CHECK: OnceLock<Option<SandboxCheckFn>> = OnceLock::new();

fn sandbox_check_fn() -> Option<SandboxCheckFn> {
    *SANDBOX_CHECK.get_or_init(|| {
        let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"sandbox_check".as_ptr()) };
        // SAFETY: the symbol has this C signature on every macOS that exports it.
        (!symbol.is_null())
            .then(|| unsafe { std::mem::transmute::<*mut c_void, SandboxCheckFn>(symbol) })
    })
}

/// Whether `sandbox_check` exists on this system; membership cannot be decided without it.
pub(super) fn available() -> bool {
    sandbox_check_fn().is_some()
}

/// `SANDBOX_FILTER_PATH`.
const FILTER_PATH: c_int = 1;
/// `SANDBOX_CHECK_NO_REPORT`: do not log a denial for the probe.
const NO_REPORT: c_int = 0x4000_0000;
/// `PROC_UID_ONLY` of `proc_listpids`.
const PROC_UID_ONLY: u32 = 4;
/// `PROC_PIDUNIQIDENTIFIERINFO` of `proc_pidinfo`.
const PROC_PIDUNIQIDENTIFIERINFO: c_int = 17;
/// `SZOMB`: exited, not yet reaped.
const SZOMB: u32 = 5;
/// `O_SHLOCK`: take a shared flock as part of `open`.
const O_SHLOCK: c_int = 0x10;
/// A job directory without `owner.lock` is an orphan only after this long, so a creator that
/// has made the directory but not yet the lock is never mistaken for a dead one.
const LOCKLESS_ORPHAN_AGE: Duration = Duration::from_secs(60);

#[repr(C)]
struct UniqIdentifierInfo {
    uuid: [u8; 16],
    unique_id: u64,
    parent_unique_id: u64,
    reserved: [u64; 3],
}

pub(super) const DIRECTORY: &str = "werk_tree";
const FENCE: &str = ".ww-fence";
const PRIVATE_SUFFIX: &str = ".private";
/// The host-only record of the workspace a job runs in (see [`WorkspaceId`]).
const WORKSPACE_FILE: &str = "workspace.id";
/// Largest accepted workspace record: a path plus two numbers.
const WORKSPACE_FILE_MAX: u64 = 16 * 1024;

fn denied(detail: impl std::fmt::Display) -> WorkerError {
    WorkerError::new(
        "sandbox_unavailable",
        format!("Job directory is unusable: {detail}"),
    )
}

pub(super) fn user_temp_dir() -> Result<PathBuf> {
    let mut buffer = vec![0u8; libc::PATH_MAX as usize];
    let len = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    if len == 0 || len > buffer.len() {
        return Err(denied("the user temporary directory is unavailable"));
    }
    buffer.truncate(len - 1);
    // Seatbelt matches real paths; /var is a link to /private/var.
    std::fs::canonicalize(PathBuf::from(
        <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(buffer),
    ))
    .map_err(denied)
}

/// `path` must be a real directory of this user with mode 0700 (no link).
fn check_directory(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| denied(format!("{}: {error}", path.display())))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(denied(format!("{} is not a directory", path.display())));
    }
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return Err(denied(format!(
            "{} must be owned by the user with mode 0700",
            path.display()
        )));
    }
    Ok(())
}

/// Create `path` with mode 0700 if missing; it must be a real directory of this user.
fn private_directory(path: &Path) -> Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(denied(format!("{}: {error}", path.display()))),
    }
    check_directory(path)
}

fn identity(path: &Path) -> Result<(u64, u64)> {
    let metadata = std::fs::symlink_metadata(path).map_err(denied)?;
    if metadata.file_type().is_symlink() {
        return Err(denied(format!("{} is a link", path.display())));
    }
    Ok((metadata.dev(), metadata.ino()))
}

fn empty_file(path: &Path) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map(drop)
        .map_err(|error| denied(format!("{}: {error}", path.display())))
}

/// The host-only fingerprint directory of one job and its private sibling.
pub(super) struct JobDir {
    pub(super) root: PathBuf,
    pub(super) private: PathBuf,
    pub(super) canary: PathBuf,
    pub(super) fence: PathBuf,
    lock: File,
    identities: [(u64, u64); 3],
}

/// What one `create` call has made so far, so a failure removes only that.
#[derive(Default)]
struct Created {
    root: bool,
    private: bool,
}

impl JobDir {
    /// Under `confstr(_CS_DARWIN_USER_TEMP_DIR)/werk_tree/`. The shared `werk_tree` parent is
    /// never removed (concurrent creators use it).
    pub(super) fn create() -> Result<Self> {
        Self::create_in(&user_temp_dir()?)
    }

    /// Under `<base>/werk_tree/`; `base` must be a real directory path.
    pub(super) fn create_in(base: &Path) -> Result<Self> {
        if !available() {
            return Err(denied("sandbox_check is not available on this system"));
        }
        let parent = base.join(DIRECTORY);
        private_directory(&parent)?;
        let id = uuid::Uuid::new_v4().simple().to_string();
        let root = parent.join(&id);
        let private = parent.join(format!("{id}{PRIVATE_SUFFIX}"));
        let mut created = Created::default();
        let result = Self::populate(root.clone(), private.clone(), &mut created);
        if result.is_err() {
            if created.private {
                let _ = std::fs::remove_dir_all(&private);
            }
            if created.root {
                let _ = std::fs::remove_dir_all(&root);
            }
        }
        result
    }

    fn populate(root: PathBuf, private: PathBuf, created: &mut Created) -> Result<Self> {
        new_directory_marked(&root, &mut created.root)?;
        // The lock is taken on a file nobody can name yet and only then renamed to
        // `owner.lock`, so a probe never finds the file unlocked. (`O_EXLOCK` on a creating
        // `open` is not atomic on macOS: the file is visible before it is locked.)
        let staging = root.join(".owner.lock.new");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&staging)
            .map_err(|error| denied(format!("owner.lock: {error}")))?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(denied("owner.lock cannot be locked"));
        }
        std::fs::rename(&staging, root.join("owner.lock"))
            .map_err(|error| denied(format!("owner.lock: {error}")))?;
        new_directory_marked(&private, &mut created.private)?;
        let canary = root.join("canary");
        let fence = root.join(FENCE);
        empty_file(&canary)?;
        empty_file(&fence)?;
        let identities = [identity(&root)?, identity(&canary)?, identity(&fence)?];
        Ok(Self {
            root,
            private,
            canary,
            fence,
            lock,
            identities,
        })
    }

    /// Re-check device and inode of the directory, canary and fence; a change means the
    /// fingerprint can no longer be trusted.
    pub(super) fn verify_identity(&self) -> Result<()> {
        let now = [
            identity(&self.root)?,
            identity(&self.canary)?,
            identity(&self.fence)?,
        ];
        if now == self.identities {
            Ok(())
        } else {
            Err(denied("the fingerprint files changed"))
        }
    }

    /// Let go of the owner lock, as a dying host does: the directory becomes an orphan while its
    /// processes stay. Only for the test driver.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn release_lock_for_test(&mut self) {
        if let Ok(null) = File::open("/dev/null") {
            self.lock = null;
        }
    }

    /// The held lock file, for the owner to record its PID.
    pub(super) fn lock_file(&self) -> &File {
        &self.lock
    }

    /// Delete exactly this job's two directories, by literal path. The private directory goes
    /// first so a stray `.private` never outlives its root in an orphan scan.
    pub(super) fn remove(self) -> io::Result<()> {
        // The helper may already have removed either directory after a confirmed teardown.
        let tolerate_missing = |result: io::Result<()>| match result {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        };
        let first = tolerate_missing(std::fs::remove_dir_all(&self.private));
        let second = tolerate_missing(std::fs::remove_dir_all(&self.root));
        drop(self.lock);
        first.and(second)
    }
}

/// The workspace a job directory belongs to: the canonical path and the device and inode of the
/// workspace root. Written into the host-only job directory before the helper starts, so that
/// after a double loss (host and helper dead, payload processes alive) a later run can tell
/// that the processes still touch the same workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkspaceId {
    pub(super) path: String,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

impl JobDir {
    /// Record the workspace identity in the job directory: a new file (never an existing one,
    /// never through a link), mode 0600. It is removed with the directory by `remove`.
    pub(super) fn record_workspace(&self, workspace: &WorkspaceId) -> Result<()> {
        let bytes = serde_json::to_vec(workspace).map_err(denied)?;
        let path = self.root.join(WORKSPACE_FILE);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|error| denied(format!("{}: {error}", path.display())))?;
        io::Write::write_all(&mut file, &bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| denied(format!("{}: {error}", path.display())))
    }
}

/// The workspace record of a job directory; `None` when there is none or it is not a plain,
/// small, valid file of this user (a job of an older version simply has no record).
pub(super) fn read_workspace(root: &Path) -> Option<WorkspaceId> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(WORKSPACE_FILE))
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(WORKSPACE_FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > WORKSPACE_FILE_MAX {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

/// A job directory (an orphan) that names `workspace` and still has live members.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct WorkspaceHolder {
    pub(super) root: PathBuf,
    /// Live members; `None` when the processes could not be searched (the answer is then
    /// "cannot tell", which blocks as well).
    pub(super) processes: Option<usize>,
}

/// The first orphan job directory under `<base>/werk_tree` that names the same workspace (same
/// device and inode) and whose fingerprint scan finds live members. Orphans without live
/// members, of another workspace or without a record do not count. A scan that fails counts as
/// blocking: nothing proves the workspace is free.
pub(super) fn workspace_holder_in(
    base: &Path,
    workspace: &WorkspaceId,
) -> Result<Option<WorkspaceHolder>> {
    for orphan in list_orphans_in(base)? {
        let is_private = orphan
            .file_name()
            .is_some_and(|name| name.to_string_lossy().ends_with(PRIVATE_SUFFIX));
        if is_private {
            continue;
        }
        let Some(recorded) = read_workspace(&orphan) else {
            continue;
        };
        if recorded.dev != workspace.dev || recorded.ino != workspace.ino {
            continue;
        }
        let (canary, fence) = (orphan.join("canary"), orphan.join(FENCE));
        let regular = |path: &Path| {
            std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
        };
        if !regular(&canary) || !regular(&fence) {
            // Without a fingerprint no process can be attributed to it.
            continue;
        }
        match members(&canary, &fence) {
            Ok(found) if found.is_empty() => {}
            Ok(found) => {
                return Ok(Some(WorkspaceHolder {
                    root: orphan,
                    processes: Some(found.len()),
                }));
            }
            Err(_) => {
                return Ok(Some(WorkspaceHolder {
                    root: orphan,
                    processes: None,
                }));
            }
        }
    }
    Ok(None)
}

/// Refuse to start a run in a workspace whose earlier run left live processes behind (host and
/// helper both died): `cleanup_required`, pointing to `ww sandbox status` and
/// `ww sandbox remove`.
pub(super) fn ensure_workspace_free_in(base: &Path, workspace: &WorkspaceId) -> Result<()> {
    match workspace_holder_in(base, workspace)? {
        None => Ok(()),
        Some(holder) => {
            let what = match holder.processes {
                Some(count) => format!("{count} process(es) of an earlier run are still alive"),
                None => "processes of an earlier run cannot be ruled out".to_owned(),
            };
            Err(WorkerError::new(
                "cleanup_required",
                format!(
                    "{what} in this workspace ({}); its host and supervisor are gone. Run \
                     `ww sandbox status` to see them and `ww sandbox remove` to end them and \
                     delete the job directory ({}).",
                    workspace.path,
                    holder.root.display()
                ),
            ))
        }
    }
}

/// [`ensure_workspace_free_in`] for the user temp directory.
pub(super) fn ensure_workspace_free(workspace: &WorkspaceId) -> Result<()> {
    ensure_workspace_free_in(&user_temp_dir()?, workspace)
}

/// `new_directory` that records the creation as soon as `mkdir` succeeded.
fn new_directory_marked(path: &Path, flag: &mut bool) -> Result<()> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| denied(format!("{}: {error}", path.display())))?;
    *flag = true;
    check_directory(path)
}

fn check_write(check: SandboxCheckFn, pid: libc::pid_t, path: &CString) -> c_int {
    let operation = c"file-write-data";
    unsafe {
        check(
            pid,
            operation.as_ptr(),
            FILTER_PATH | NO_REPORT,
            path.as_ptr(),
        )
    }
}

pub(super) fn bsd_info(pid: libc::pid_t) -> Option<libc::proc_bsdinfo> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as c_int;
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    (read == size).then_some(info)
}

/// Why `pid` is not a member, or `Ok` if it is (design 6.2). Names the failing check.
pub(super) fn probe(
    pid: libc::pid_t,
    canary: &Path,
    fence: &Path,
) -> std::result::Result<(), &'static str> {
    let check = sandbox_check_fn().ok_or("sandbox_check is unavailable")?;
    if pid <= 0 {
        return Err("invalid pid");
    }
    // A missing PID is "sandboxed" for sandbox_check, so existence is established first.
    let info = bsd_info(pid).ok_or("process does not exist")?;
    let uid = unsafe { libc::getuid() };
    if info.pbi_pid != pid as u32 || info.pbi_ruid != uid || info.pbi_uid != uid {
        return Err("process belongs to another user");
    }
    if info.pbi_status == SZOMB {
        return Err("process is a zombie");
    }
    let (Ok(canary), Ok(fence)) = (
        CString::new(canary.as_os_str().as_bytes()),
        CString::new(fence.as_os_str().as_bytes()),
    ) else {
        return Err("fingerprint path contains NUL");
    };
    if unsafe { check(pid, std::ptr::null(), 0) } != 1 {
        return Err("process is not sandboxed");
    }
    if check_write(check, pid, &canary) != 0 {
        return Err("canary is not writable");
    }
    if check_write(check, pid, &fence) != 1 {
        return Err("fence is writable");
    }
    Ok(())
}

/// Whether `pid` is a live (not zombie) process of this user under the profile of the job with
/// these fingerprint files. `false` for everything else, including an unavailable
/// `sandbox_check`: check [`available`] first. See [`probe`] for the reason.
pub(super) fn is_member(pid: libc::pid_t, canary: &Path, fence: &Path) -> bool {
    probe(pid, canary, fence).is_ok()
}

fn unique_id(pid: libc::pid_t) -> Option<u64> {
    let mut info: UniqIdentifierInfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<UniqIdentifierInfo>() as c_int;
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDUNIQIDENTIFIERINFO,
            0,
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    (read == size).then_some(info.unique_id)
}

/// PIDs of this user's processes.
fn user_pids() -> io::Result<Vec<libc::pid_t>> {
    let uid = unsafe { libc::geteuid() };
    let mut capacity = {
        let needed = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
        if needed < 0 {
            return Err(io::Error::last_os_error());
        }
        needed as usize / size_of::<libc::pid_t>() + 64
    };
    loop {
        let mut pids = vec![0 as libc::pid_t; capacity];
        let bytes = (pids.len() * size_of::<libc::pid_t>()) as c_int;
        let written =
            unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, pids.as_mut_ptr().cast(), bytes) };
        if written < 0 {
            return Err(io::Error::last_os_error());
        }
        // A full buffer may have been truncated: grow until there is spare room.
        if written >= bytes {
            capacity *= 2;
            continue;
        }
        pids.truncate(written as usize / size_of::<libc::pid_t>());
        pids.retain(|pid| *pid > 0);
        return Ok(pids);
    }
}

/// Members of the job as `(pid, p_uniqueid)`. The unique id is read before and after the
/// membership check and must agree, so a recycled PID is never attributed to the job. Errors
/// with `ErrorKind::Unsupported` when `sandbox_check` is unavailable.
pub(super) fn members(canary: &Path, fence: &Path) -> io::Result<Vec<(libc::pid_t, u64)>> {
    if !available() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "sandbox_check is unavailable",
        ));
    }
    Ok(user_pids()?
        .into_iter()
        .filter_map(|pid| {
            let before = unique_id(pid)?;
            if !is_member(pid, canary, fence) {
                return None;
            }
            (unique_id(pid) == Some(before)).then_some((pid, before))
        })
        .collect())
}

/// `<id>` of a job entry: 32 lowercase hex digits (the `simple` form of a v4 UUID).
pub(super) fn is_job_id(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A job entry name: `<id>` or `<id>.private`.
pub(super) fn is_job_entry_name(name: &str) -> bool {
    is_job_id(name.strip_suffix(PRIVATE_SUFFIX).unwrap_or(name))
}

/// Releases a lock taken only to probe `owner.lock`, for every duplicate of its descriptor.
///
/// A flock belongs to the open file description, so closing the descriptor does not release it
/// while a child forked by another thread still holds a duplicate (until that child execs or
/// exits). `LOCK_UN` releases it at once. Locks a live job holds on purpose are not released
/// here.
fn release_probe_lock(lock: File) {
    // SAFETY: `lock` is an open descriptor owned by this function.
    unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
    drop(lock);
}

/// Orphaned entries under `<base>/werk_tree`, sorted:
/// - job directories whose `owner.lock` can be locked (no live owner);
/// - job directories without `owner.lock` that are older than 60 s;
/// - stray `<id>.private` directories whose `<id>` root is gone (the entry returned is the
///   `.private` path itself).
///
/// The probe never creates a file. A `werk_tree` that is a link, not ours or not 0700 is an
/// error; a missing one means no orphans.
pub(super) fn list_orphans_in(base: &Path) -> Result<Vec<PathBuf>> {
    let parent = base.join(DIRECTORY);
    match std::fs::symlink_metadata(&parent) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(denied(format!("{}: {error}", parent.display()))),
        Ok(_) => {}
    }
    check_directory(&parent)?;
    let entries = std::fs::read_dir(&parent)
        .map_err(|error| denied(format!("{}: {error}", parent.display())))?;
    let uid = unsafe { libc::geteuid() };
    let ours = |path: &Path| {
        std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| m.is_dir() && !m.file_type().is_symlink() && m.uid() == uid)
    };
    let mut orphans = Vec::new();
    for path in entries.filter_map(|entry| entry.ok()).map(|e| e.path()) {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let Some(name) = name else { continue };
        // Only entries that follow the job naming are ever listed; anything else in the
        // area is foreign and is neither listed nor touched.
        if !is_job_entry_name(&name) {
            continue;
        }
        if let Some(id) = name.strip_suffix(PRIVATE_SUFFIX) {
            let root_gone = matches!(
                std::fs::symlink_metadata(parent.join(id)),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            );
            if root_gone && ours(&path).is_some() {
                orphans.push(path);
            }
            continue;
        }
        let Some(metadata) = ours(&path) else {
            continue;
        };
        // Shared lock at open, never O_CREAT: the probe cannot create the file or take it from
        // a live owner, and the lock is released by `release_probe_lock`.
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | O_SHLOCK)
            .open(path.join("owner.lock"))
        {
            Ok(lock) => {
                // Opening races with the owner deleting its directory: an `open` that
                // resolved the name just before the `unlink` can succeed on the dying file
                // with the lock reported free (reproduced: ~1 in 1000 removals). A lock that
                // is only free on an unlinked file proves nothing, so the file must still be
                // the one at the path.
                let linked = lock.metadata().ok().is_some_and(|opened| {
                    opened.nlink() > 0
                        && std::fs::symlink_metadata(path.join("owner.lock"))
                            .is_ok_and(|now| now.dev() == opened.dev() && now.ino() == opened.ino())
                });
                release_probe_lock(lock);
                if linked {
                    orphans.push(path);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let old = metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.elapsed().ok())
                    .is_some_and(|age| age > LOCKLESS_ORPHAN_AGE);
                if old {
                    orphans.push(path);
                }
            }
            // WouldBlock: a live owner holds it; anything else: not ours to judge.
            Err(_) => {}
        }
    }
    orphans.sort();
    Ok(orphans)
}

/// Orphaned job directories of this user (see [`list_orphans_in`]).
pub(super) fn list_orphans() -> Result<Vec<PathBuf>> {
    list_orphans_in(&user_temp_dir()?)
}

#[cfg(test)]
mod tests {
    use super::super::macos_tree_profile::ProfileParams;
    use super::super::macos_tree_profile::test_support::{cloexec_pipe, gate_on_fd3};
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn a_released_probe_lock_is_free_while_a_duplicate_descriptor_stays_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owner.lock");
        std::fs::write(&path, b"").unwrap();
        let probe = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | O_SHLOCK)
            .open(&path)
            .unwrap();
        // What a child forked at this moment inherits.
        let duplicate = probe.try_clone().unwrap();
        release_probe_lock(probe);
        let other = File::open(&path).unwrap();
        assert_eq!(
            unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0,
            "the duplicate descriptor still holds the probe lock"
        );
        drop(duplicate);
    }

    /// A running job: the child (process group leader) and its fingerprint directory.
    struct Job {
        child: Child,
        dir: Option<JobDir>,
        /// Receives the payload's stderr; named in timeout messages.
        stderr: PathBuf,
        _base: tempfile::TempDir,
        _workspace: tempfile::TempDir,
    }

    impl Job {
        fn start(payload: &[&str]) -> Self {
            let payload: Vec<String> = payload.iter().map(|s| (*s).to_owned()).collect();
            Self::start_with(|_| payload)
        }

        /// `payload` receives the job directory so it can name files in it.
        fn start_with(payload: impl FnOnce(&JobDir) -> Vec<String>) -> Self {
            let base = tempfile::tempdir().unwrap();
            let workspace = tempfile::tempdir().unwrap();
            let dir = JobDir::create_in(&base.path().canonicalize().unwrap()).unwrap();
            let params = ProfileParams {
                workspace: workspace.path().canonicalize().unwrap(),
                private_tmp: dir.private.clone(),
                toolchain: PathBuf::from("/Library/Developer/CommandLineTools/usr"),
                developer_root: PathBuf::from("/Library/Developer/CommandLineTools"),
                canary: dir.canary.clone(),
                toolchain_dirs: Vec::new(),
                writable: false,
                proxy_port: 0,
                plan: Default::default(),
            };
            let argv = params.sandbox_exec_argv(&payload(&dir)).unwrap();
            let stderr = base.path().join("stderr.txt");
            let (read_fd, write_fd) = cloexec_pipe();
            let mut command = Command::new(&argv[0]);
            command
                .args(&argv[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(&stderr).unwrap())
                .process_group(0);
            gate_on_fd3(&mut command, read_fd);
            let child = command.spawn().unwrap();
            unsafe {
                libc::write(write_fd, b"go\n".as_ptr().cast(), 3);
                libc::close(write_fd);
                libc::close(read_fd);
            }
            Self {
                child,
                dir: Some(dir),
                stderr,
                _base: base,
                _workspace: workspace,
            }
        }

        fn dir(&self) -> &JobDir {
            self.dir.as_ref().unwrap()
        }

        fn pid(&self) -> libc::pid_t {
            self.child.id() as libc::pid_t
        }

        fn members(&self) -> Vec<libc::pid_t> {
            members(&self.dir().canary, &self.dir().fence)
                .unwrap()
                .into_iter()
                .map(|(pid, _)| pid)
                .collect()
        }

        /// Waits until `pid` is a member; a timeout names the failing check, the child's
        /// state and its stderr.
        fn wait_member(&mut self, pid: libc::pid_t) {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let outcome = probe(pid, &self.dir().canary, &self.dir().fence);
                let Err(reason) = outcome else { return };
                if Instant::now() >= deadline {
                    let status = self.child.try_wait();
                    let stderr = std::fs::read_to_string(&self.stderr).unwrap_or_default();
                    panic!(
                        "pid {pid} is not a member after 10 s: {reason}; child status \
                         {status:?}; stderr: {stderr:?}"
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        /// Kills only this job's own processes (its group and its fingerprint members) and
        /// reaps the child. Returns the members still found after the deadline.
        fn kill_all(&mut self) -> Vec<libc::pid_t> {
            let Some(dir) = self.dir.as_ref() else {
                return Vec::new();
            };
            unsafe { libc::killpg(self.child.id() as libc::pid_t, libc::SIGKILL) };
            let _ = self.child.kill();
            let _ = self.child.wait();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let left = members(&dir.canary, &dir.fence).unwrap_or_default();
                if left.is_empty() {
                    return Vec::new();
                }
                if Instant::now() >= deadline {
                    return left.into_iter().map(|(pid, _)| pid).collect();
                }
                for (pid, _) in left {
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        /// Ends the job, asserts that no member remains and removes the directories.
        fn finish(mut self) {
            let left = self.kill_all();
            assert!(left.is_empty(), "members remain: {left:?}");
            self.dir.take().unwrap().remove().unwrap();
        }
    }

    impl Drop for Job {
        /// Cleanup when a test panics before `finish`.
        fn drop(&mut self) {
            self.kill_all();
            if let Some(dir) = self.dir.take() {
                let _ = dir.remove();
            }
        }
    }

    fn wait_until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(Instant::now() < deadline, "condition not reached");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn no_report_flag_matches_the_exported_symbol() {
        let symbol = unsafe {
            libc::dlsym(libc::RTLD_DEFAULT, c"SANDBOX_CHECK_NO_REPORT".as_ptr()) as *const c_int
        };
        assert!(!symbol.is_null(), "SANDBOX_CHECK_NO_REPORT is not exported");
        assert_eq!(unsafe { *symbol }, NO_REPORT);
    }

    #[test]
    fn job_member_found_host_and_missing_pid_are_not() {
        let mut job = Job::start(&["/bin/sleep", "30"]);
        job.wait_member(job.pid());
        assert!(job.members().contains(&job.pid()));
        let host = std::process::id() as libc::pid_t;
        assert!(!is_member(host, &job.dir().canary, &job.dir().fence));
        assert!(!job.members().contains(&host));
        let mut gone = Command::new("/usr/bin/true").spawn().unwrap();
        let gone_pid = gone.id() as libc::pid_t;
        gone.wait().unwrap();
        assert!(!is_member(gone_pid, &job.dir().canary, &job.dir().fence));
        assert!(!is_member(0, &job.dir().canary, &job.dir().fence));
        assert!(!is_member(-1, &job.dir().canary, &job.dir().fence));
        job.finish();
    }

    /// A host that died leaves its directory with a free lock and, here, a live member: the
    /// listing shows the process, and only the removal ends it (stop, re-check, kill) and
    /// then deletes the directories.
    #[test]
    fn an_orphan_with_a_live_member_is_listed_with_it_and_ended_by_the_removal() {
        use super::super::macos_tree_cli::{list_tree_orphans_in, remove_tree_orphan_in};
        let mut job = Job::start(&["/bin/sleep", "30"]);
        job.wait_member(job.pid());
        let base = job._base.path().canonicalize().unwrap();
        let root = job.dir().root.clone();
        let private = job.dir().private.clone();
        // While the host holds the lock the job is live and never listed.
        assert!(list_tree_orphans_in(&base).unwrap().is_empty());
        // The host dies: its lock goes, the directory and the process stay.
        job.dir.as_mut().unwrap().lock = File::open("/dev/null").unwrap();
        let listed = wait_for_orphans(&base, 1);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].path, root);
        assert!(
            listed[0].processes.iter().any(|p| p.pid == job.pid()),
            "{listed:?}"
        );
        // A listing ends nothing.
        assert!(job.members().contains(&job.pid()));
        let outcome = remove_tree_orphan_in(&base, &root).unwrap();
        assert!(outcome.removed, "{outcome:?}");
        assert!(outcome.ended.iter().any(|p| p.pid == job.pid()));
        assert!(!root.exists() && !private.exists());
        let _ = job.child.wait();
    }

    /// Lists the orphans under `base` once exactly `expected` show up. Other tests in this
    /// binary spawn children (pre_exec fork). A fork that happens while the lock fd is open
    /// inherits it, so a dropped lock can stay held for a moment until that child execs or
    /// exits, and an orphan is not listed before then. Waits at most 2 s in 20 ms steps.
    fn wait_for_orphans(
        base: &Path,
        expected: usize,
    ) -> Vec<super::super::macos_tree_cli::TreeOrphan> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let listed = super::super::macos_tree_cli::list_tree_orphans_in(base).unwrap();
            if listed.len() == expected {
                return listed;
            }
            assert!(
                Instant::now() < deadline,
                "expected {expected} orphan(s) but saw {}: a forked child still holds the \
                 dropped lock (fork race): {listed:?}",
                listed.len()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn id_of(dir: &Path) -> WorkspaceId {
        let meta = std::fs::metadata(dir).unwrap();
        WorkspaceId {
            path: dir.to_str().unwrap().to_owned(),
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    /// The host dies: its lock goes, the directory and the processes stay.
    fn orphan_it(job: &mut Job) {
        job.dir.as_mut().unwrap().lock = File::open("/dev/null").unwrap();
    }

    #[test]
    fn the_workspace_record_is_a_new_private_file_removed_with_the_directory() {
        let base = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let dir = JobDir::create_in(&base.path().canonicalize().unwrap()).unwrap();
        let id = id_of(&workspace.path().canonicalize().unwrap());
        assert_eq!(read_workspace(&dir.root), None);
        dir.record_workspace(&id).unwrap();
        assert_eq!(read_workspace(&dir.root), Some(id.clone()));
        let meta = std::fs::symlink_metadata(dir.root.join(WORKSPACE_FILE)).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        // Never over an existing file, never through a link.
        assert!(dir.record_workspace(&id).is_err());
        std::fs::remove_file(dir.root.join(WORKSPACE_FILE)).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", dir.root.join(WORKSPACE_FILE)).unwrap();
        assert!(dir.record_workspace(&id).is_err());
        assert_eq!(read_workspace(&dir.root), None);
        std::fs::remove_file(dir.root.join(WORKSPACE_FILE)).unwrap();
        // Oversized and malformed records are no record.
        std::fs::write(dir.root.join(WORKSPACE_FILE), vec![b'x'; 20_000]).unwrap();
        assert_eq!(read_workspace(&dir.root), None);
        std::fs::write(dir.root.join(WORKSPACE_FILE), b"{\"path\":\"/x\"}").unwrap();
        assert_eq!(read_workspace(&dir.root), None);
        std::fs::remove_file(dir.root.join(WORKSPACE_FILE)).unwrap();
        dir.record_workspace(&id).unwrap();
        let root = dir.root.clone();
        dir.remove().unwrap();
        assert!(!root.exists());
    }

    /// Host and helper died, the payload lives on: a run in the same workspace is refused with
    /// `cleanup_required`; another workspace, an orphan without live members and a live job (its
    /// lock held) do not block.
    #[test]
    fn an_orphan_with_a_live_member_in_the_same_workspace_blocks_a_new_run() {
        let mut job = Job::start(&["/bin/sleep", "30"]);
        job.wait_member(job.pid());
        let base = job._base.path().canonicalize().unwrap();
        let same = id_of(&job._workspace.path().canonicalize().unwrap());
        let other_dir = tempfile::tempdir().unwrap();
        let other = id_of(&other_dir.path().canonicalize().unwrap());
        job.dir().record_workspace(&same).unwrap();

        // Live job (lock held): nothing to clean up, nothing blocks.
        assert!(ensure_workspace_free_in(&base, &same).is_ok());

        orphan_it(&mut job);
        // The dropped lock may stay held for a moment by a forked child of another test.
        wait_for_orphans(&base, 1);
        let error = ensure_workspace_free_in(&base, &same).unwrap_err();
        assert_eq!(error.code, "cleanup_required");
        assert!(error.message.contains("ww sandbox status"), "{error:?}");
        assert!(error.message.contains("ww sandbox remove"), "{error:?}");
        assert!(
            error.message.contains(job.dir().root.to_str().unwrap()),
            "{error:?}"
        );
        // Another workspace is free, and so is the same path with another identity.
        assert!(ensure_workspace_free_in(&base, &other).is_ok());
        let mut moved = same.clone();
        moved.ino += 1;
        assert!(ensure_workspace_free_in(&base, &moved).is_ok());

        // Once the processes are gone the orphan no longer blocks (it stays removable).
        let left = job.kill_all();
        assert!(left.is_empty(), "{left:?}");
        assert!(ensure_workspace_free_in(&base, &same).is_ok());
        assert!(job.dir().root.exists());
    }

    #[test]
    fn an_orphan_without_a_record_or_with_a_dead_job_does_not_block() {
        let mut job = Job::start(&["/bin/sleep", "30"]);
        job.wait_member(job.pid());
        let base = job._base.path().canonicalize().unwrap();
        let same = id_of(&job._workspace.path().canonicalize().unwrap());
        orphan_it(&mut job);
        // A live member but no record (a job of an older version): not attributable.
        assert!(ensure_workspace_free_in(&base, &same).is_ok());
        job.finish();
    }

    #[test]
    fn a_workspace_check_without_the_area_has_nothing_to_refuse() {
        let base = tempfile::tempdir().unwrap();
        let id = id_of(base.path());
        assert!(ensure_workspace_free_in(&base.path().canonicalize().unwrap(), &id).is_ok());
    }

    #[test]
    fn a_second_job_is_not_a_member_of_the_first() {
        let mut first = Job::start(&["/bin/sleep", "30"]);
        let mut second = Job::start(&["/bin/sleep", "30"]);
        first.wait_member(first.pid());
        second.wait_member(second.pid());
        assert!(!is_member(
            second.pid(),
            &first.dir().canary,
            &first.dir().fence
        ));
        assert!(!is_member(
            first.pid(),
            &second.dir().canary,
            &second.dir().fence
        ));
        assert!(!first.members().contains(&second.pid()));
        assert!(!second.members().contains(&first.pid()));
        first.finish();
        second.finish();
    }

    #[test]
    fn a_double_forked_setsid_descendant_is_found() {
        let script = "use POSIX; exit if fork; POSIX::setsid(); exit if fork; \
                      open(F, '>', $ARGV[0]); print F $$; close F; sleep 60;";
        let mut job = Job::start_with(|dir| {
            vec![
                "/usr/bin/perl".into(),
                "-e".into(),
                script.into(),
                dir.private.join("daemon.pid").to_str().unwrap().into(),
            ]
        });
        let pid_file = job.dir().private.join("daemon.pid");
        let mut daemon: libc::pid_t = 0;
        wait_until(|| {
            daemon = std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|text| text.trim().parse().ok())
                .unwrap_or(0);
            daemon > 0
        });
        job.wait_member(daemon);
        assert!(job.members().contains(&daemon));
        assert_ne!(unsafe { libc::getpgid(daemon) }, job.pid());
        job.finish();
    }

    #[test]
    fn payload_cannot_remove_replace_or_link_the_fingerprint_files() {
        let mut job = Job::start_with(|dir| {
            let results = dir.private.join("results");
            let canary = dir.canary.to_str().unwrap().to_owned();
            let fence = dir.fence.to_str().unwrap().to_owned();
            let script = format!(
                "t() {{ if \"$@\" 2>/dev/null; then echo bad >> '{r}'; else echo ok >> '{r}'; fi; }}; \
                 t /bin/rm -f '{c}'; t /bin/mv '{c}' '{c}.x'; t /bin/ln -sf /etc/hosts '{c}'; \
                 t /bin/rm -f '{f}'; t /bin/mv '{f}' '{f}.x'; t /bin/ln -sf /etc/hosts '{f}'; \
                 t /bin/sh -c ': > \"$0\"' '{f}'; t /bin/sh -c ': > \"$0\"' '{d}/new'; \
                 : > '{p}/x'; t /bin/mv '{p}/x' '{c}'; : > '{p}/y'; t /bin/mv '{p}/y' '{f}'; \
                 exec /bin/sleep 30",
                r = results.display(),
                c = canary,
                f = fence,
                d = dir.root.display(),
                p = dir.private.display(),
            );
            vec!["/bin/sh".into(), "-c".into(), script]
        });
        let results = job.dir().private.join("results");
        wait_until(|| std::fs::read_to_string(&results).is_ok_and(|t| t.lines().count() >= 10));
        let text = std::fs::read_to_string(&results).unwrap();
        assert!(text.lines().all(|line| line == "ok"), "{text}");
        let dir = job.dir();
        assert!(dir.canary.exists() && dir.fence.exists());
        assert!(!dir.root.join("new").exists());
        dir.verify_identity().unwrap();
        let pid = job.pid();
        job.wait_member(pid);
        job.finish();
    }

    #[test]
    fn host_side_changes_to_the_fingerprint_are_detected() {
        let base = tempfile::tempdir().unwrap();
        let dir = JobDir::create_in(&base.path().canonicalize().unwrap()).unwrap();
        dir.verify_identity().unwrap();
        std::fs::remove_file(&dir.canary).unwrap();
        assert!(dir.verify_identity().is_err());
        std::fs::write(&dir.canary, b"").unwrap();
        // A new file has another inode (the old one is freed, but not necessarily reused).
        let before = dir.identities[1];
        let after = identity(&dir.canary).unwrap();
        assert_eq!(dir.verify_identity().is_ok(), before == after);
        dir.remove().unwrap();
    }

    #[test]
    fn job_dir_layout_and_removal() {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        let dir = JobDir::create_in(&base_path).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(mode(&dir.root), 0o700);
        assert_eq!(mode(&dir.private), 0o700);
        assert_eq!(mode(&dir.canary), 0o600);
        assert_eq!(mode(&dir.fence), 0o600);
        assert_eq!(std::fs::metadata(&dir.canary).unwrap().len(), 0);
        assert_eq!(std::fs::metadata(&dir.fence).unwrap().len(), 0);
        assert!(dir.root.join("owner.lock").exists());
        assert_eq!(dir.fence.file_name().unwrap(), ".ww-fence");
        assert!(dir.root.starts_with(base_path.join("werk_tree")));
        let (root, private) = (dir.root.clone(), dir.private.clone());
        let sibling = base_path.join("werk_tree").join("keep");
        std::fs::create_dir(&sibling).unwrap();
        dir.remove().unwrap();
        assert!(!root.exists() && !private.exists());
        assert!(sibling.exists());
    }

    #[test]
    fn remove_treats_directories_the_helper_already_deleted_as_success() {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        for (gone_private, gone_root) in [(true, true), (true, false), (false, true)] {
            let dir = JobDir::create_in(&base_path).unwrap();
            if gone_private {
                std::fs::remove_dir_all(&dir.private).unwrap();
            }
            if gone_root {
                std::fs::remove_dir_all(&dir.root).unwrap();
            }
            let (root, private) = (dir.root.clone(), dir.private.clone());
            dir.remove().unwrap();
            assert!(!root.exists() && !private.exists());
        }
    }

    /// An owner that already unlinked `owner.lock` while still holding it is not an orphan,
    /// even if a probe opened the dying file.
    #[test]
    fn a_dying_owner_lock_does_not_make_an_orphan() {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        let dir = JobDir::create_in(&base_path).unwrap();
        // A directory whose lock file is a different, unlocked file than the one it replaced
        // is a real orphan; one without the file is merely young.
        std::fs::remove_file(dir.root.join("owner.lock")).unwrap();
        assert!(list_orphans_in(&base_path).unwrap().is_empty());
        dir.remove().unwrap();
    }

    #[test]
    fn user_temp_job_dir_is_created_and_removed() {
        let dir = JobDir::create().unwrap();
        assert!(dir.root.is_absolute());
        assert!(dir.root.to_string_lossy().contains("/werk_tree/"));
        let parent = dir.root.parent().unwrap().to_owned();
        dir.remove().unwrap();
        // The shared `werk_tree` parent stays on purpose: concurrent creators (other tests
        // and other runs) use it, and removing it would race with their `create`. Production
        // must not remove it either.
        assert!(parent.is_dir());
    }

    #[test]
    fn sandbox_check_resolves_on_this_host() {
        assert!(available());
        assert!(sandbox_check_fn().is_some());
        // The host is not sandboxed, so the NULL-operation check does not answer "denied".
        assert_eq!(
            unsafe {
                sandbox_check_fn().unwrap()(std::process::id() as libc::pid_t, std::ptr::null(), 0)
            },
            0
        );
    }

    #[test]
    fn private_directory_rejects_links_files_and_loose_modes() {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();

        let fresh = base_path.join("fresh");
        private_directory(&fresh).unwrap();
        assert_eq!(std::fs::metadata(&fresh).unwrap().mode() & 0o777, 0o700);
        private_directory(&fresh).unwrap();

        let target = base_path.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let link = base_path.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(private_directory(&link).is_err());

        let loose = base_path.join("loose");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        assert!(private_directory(&loose).is_err());

        let file = base_path.join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(private_directory(&file).is_err());
    }

    #[test]
    fn create_refuses_a_linked_or_loose_werk_tree() {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        let real = base_path.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        std::os::unix::fs::symlink(&real, base_path.join(DIRECTORY)).unwrap();
        assert!(JobDir::create_in(&base_path).is_err());
        assert!(list_orphans_in(&base_path).is_err());
        assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
    }

    #[test]
    fn failed_create_removes_only_what_it_made() {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        let parent = base_path.join(DIRECTORY);
        private_directory(&parent).unwrap();
        let keep = parent.join("preexisting.private");
        std::fs::create_dir(&keep).unwrap();
        let root = parent.join("abc");
        let private = parent.join("abc.private");
        // A pre-existing `private` makes `populate` fail after it created `root`.
        std::fs::create_dir(&private).unwrap();
        let mut created = Created::default();
        let result = JobDir::populate(root.clone(), private.clone(), &mut created);
        assert!(result.is_err());
        assert!(created.root && !created.private);
        // The caller's cleanup rule: only what this call created.
        if created.root {
            std::fs::remove_dir_all(&root).unwrap();
        }
        assert!(!root.exists());
        assert!(private.exists() && keep.exists());
    }

    fn make_orphan_dir(parent: &Path, name: &str, with_lock: bool) -> PathBuf {
        let root = parent.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        if with_lock {
            std::fs::write(root.join("owner.lock"), b"").unwrap();
        }
        root
    }

    fn set_mtime(path: &Path, seconds_ago: i64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let time = libc::timeval {
            tv_sec: (now - seconds_ago) as _,
            tv_usec: 0,
        };
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe { libc::utimes(c_path.as_ptr(), [time, time].as_ptr()) },
            0
        );
    }

    #[test]
    fn orphans_include_old_lockless_dirs_and_stray_private_dirs() {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        let parent = base_path.join(DIRECTORY);
        private_directory(&parent).unwrap();
        let fresh = make_orphan_dir(&parent, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false);
        let old = make_orphan_dir(&parent, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", false);
        set_mtime(&old, 120);
        // A pair with its root present is not stray; one whose root is gone is.
        let paired = make_orphan_dir(&parent, "cccccccccccccccccccccccccccccccc", true);
        let paired_private = parent.join("cccccccccccccccccccccccccccccccc.private");
        std::fs::create_dir(&paired_private).unwrap();
        let stray = parent.join("dddddddddddddddddddddddddddddddd.private");
        std::fs::create_dir(&stray).unwrap();
        let orphans = list_orphans_in(&base_path).unwrap();
        assert!(orphans.contains(&old), "{orphans:?}");
        assert!(orphans.contains(&stray), "{orphans:?}");
        assert!(!orphans.contains(&fresh), "{orphans:?}");
        assert!(!orphans.contains(&paired_private), "{orphans:?}");
        // The probe never creates an owner.lock.
        assert!(!fresh.join("owner.lock").exists() && !old.join("owner.lock").exists());
        assert!(paired.join("owner.lock").exists());
    }

    #[test]
    fn orphans_distinguish_locked_and_unlocked_directories() {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        assert!(list_orphans_in(&base_path).unwrap().is_empty());
        let live = JobDir::create_in(&base_path).unwrap();
        let dead = JobDir::create_in(&base_path).unwrap();
        let (live_root, dead_root) = (live.root.clone(), dead.root.clone());
        // Dropping releases the lock without deleting the directories: an orphan.
        drop(dead);
        // A parallel test may briefly hold a forked copy of a lock descriptor until its child
        // has exec'd (close-on-exec), so poll instead of asserting once.
        wait_until(|| list_orphans_in(&base_path).unwrap() == vec![dead_root.clone()]);
        // The probe must not keep the live job locked or the orphan taken.
        assert_eq!(
            list_orphans_in(&base_path).unwrap(),
            vec![dead_root.clone()]
        );
        drop(live);
        let mut expected = vec![live_root, dead_root];
        expected.sort();
        wait_until(|| list_orphans_in(&base_path).unwrap() == expected);
        for root in expected {
            let private = PathBuf::from(format!("{}{PRIVATE_SUFFIX}", root.display()));
            std::fs::remove_dir_all(root).unwrap();
            std::fs::remove_dir_all(private).unwrap();
        }
    }

    #[test]
    fn a_live_job_dir_is_never_listed_as_an_orphan() {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        private_directory(&base_path.join(DIRECTORY)).unwrap();
        let creator_base = base_path.clone();
        let creator = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..200 {
                let dir = JobDir::create_in(&creator_base).unwrap();
                seen.push(dir.root.clone());
                seen.push(dir.private.clone());
                dir.remove().unwrap();
            }
            seen
        });
        let mut probes = 0;
        let mut found = Vec::new();
        while probes < 200 || !creator.is_finished() {
            found.extend(list_orphans_in(&base_path).unwrap());
            probes += 1;
        }
        let seen = creator.join().unwrap();
        assert_eq!(seen.len(), 400);
        let leaked: Vec<_> = found.iter().filter(|path| seen.contains(path)).collect();
        assert!(
            leaked.is_empty(),
            "live directories were listed: {leaked:?}"
        );
        assert!(list_orphans_in(&base_path).unwrap().is_empty());
    }

    #[test]
    fn a_zombie_is_not_a_member() {
        // The parent forks a child that exits at once and never waits for it.
        let script = "my $p = fork(); exit 0 if !$p; open(F, '>', $ARGV[0]); print F $p; \
                      close F; sleep 60;";
        let mut job = Job::start_with(|dir| {
            vec![
                "/usr/bin/perl".into(),
                "-e".into(),
                script.into(),
                dir.private.join("child.pid").to_str().unwrap().into(),
            ]
        });
        let pid_file = job.dir().private.join("child.pid");
        let mut zombie: libc::pid_t = 0;
        wait_until(|| {
            zombie = std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|text| text.trim().parse().ok())
                .unwrap_or(0);
            zombie > 0
        });
        // The child has exited once the kernel reports it as a zombie or no longer shows its
        // BSD info at all (this macOS hides zombies from PROC_PIDTBSDINFO; the SZOMB check in
        // `probe` guards the systems that report them). It stays unreaped, so `kill(pid, 0)`
        // still finds it.
        wait_until(|| bsd_info(zombie).is_none_or(|info| info.pbi_status == SZOMB));
        assert_eq!(unsafe { libc::kill(zombie, 0) }, 0, "child was reaped");
        let reason = probe(zombie, &job.dir().canary, &job.dir().fence).unwrap_err();
        assert!(
            reason == "process is a zombie" || reason == "process does not exist",
            "{reason}"
        );
        assert!(!job.members().contains(&zombie));
        let parent = job.pid();
        job.wait_member(parent);
        assert!(job.members().contains(&parent));
        job.finish();
    }
}
