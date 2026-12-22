//! Host-side tools of `ww sandbox setup | status | remove` and `ww tmp` for the macOS
//! process-tree profile (`seatbelt-tree`): validation of a saved configuration and the
//! orphaned job directories left by a host that died (design sections 6.5 and 12).
//!
//! An orphan is a job directory whose `owner.lock` can be taken (see
//! [`super::macos_tree_membership::list_orphans_in`]); a directory whose lock is held belongs to a
//! live job and is never touched here. Processes of an orphan are found by its fingerprint
//! (`canary` and `.ww-fence`) and ended only after a re-check: the process is stopped first,
//! the fingerprint and the unique process id are checked again, and only then killed (a
//! process that no longer matches is continued). Nothing here signals a process group.
use super::{
    MacosProcessTreeConfig, Result, Sandbox, WorkerError,
    macos_tree::validate,
    macos_tree_membership::{self as membership, DIRECTORY},
    macos_tree_supervisor::unique_id,
};
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const PRIVATE_SUFFIX: &str = ".private";
const FENCE: &str = ".ww-fence";
/// Ending the processes of one orphan gives up after this long.
const END_LIMIT: Duration = Duration::from_secs(5);
const END_STEP: Duration = Duration::from_millis(20);

/// What a successful validation of the saved profile found (all paths canonical).
#[derive(Debug, Clone, Serialize)]
pub struct TreeProfileCheck {
    pub toolchain: PathBuf,
    pub developer_dir: PathBuf,
    pub developer_root: PathBuf,
    pub sdk_root: PathBuf,
    pub helper: PathBuf,
}

/// Validate `config` exactly as every launch does (`macos_tree::validate`), with both
/// acceptances taken as given by `path_based_workspace` and `system_task_access`.
pub fn check_tree_profile(
    config: &MacosProcessTreeConfig,
    path_based_workspace: bool,
    system_task_access: bool,
    workspace: &Path,
) -> Result<TreeProfileCheck> {
    let sandbox = Sandbox {
        native: super::NativeSandboxConfig {
            macos_path_based_workspace: path_based_workspace,
            macos_system_task_access: system_task_access,
            macos_process_tree: Some(config.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let validated = validate(&sandbox, workspace)?;
    Ok(TreeProfileCheck {
        toolchain: validated.toolchain,
        developer_dir: validated.developer_dir,
        developer_root: validated.developer_root,
        sdk_root: validated.sdk_root,
        helper: validated.helper,
    })
}

/// A 0700 directory below the user temporary directory, removed (by its literal path) on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn create() -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let path =
            std::env::temp_dir().join(format!("ww-validate-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| {
                WorkerError::new(
                    "sandbox_unavailable",
                    format!(
                        "The scratch workspace {} for the check cannot be created: {error}",
                        path.display()
                    ),
                )
            })?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// [`check_tree_profile`] against a fresh private scratch workspace: a 0700 directory created
/// for the check and removed right after. The folder `ww` runs in is never used, because the
/// toolchain or developer directory may sit below it (for example `~/.rustup` when run from
/// `~`) and would be refused as an overlap with the workspace.
pub fn check_tree_profile_scratch(
    config: &MacosProcessTreeConfig,
    path_based_workspace: bool,
    system_task_access: bool,
) -> Result<TreeProfileCheck> {
    let scratch = Scratch::create()?;
    let workspace = std::fs::canonicalize(&scratch.0).map_err(|error| {
        WorkerError::new(
            "sandbox_unavailable",
            format!("The scratch workspace for the check cannot be resolved: {error}"),
        )
    })?;
    check_tree_profile(config, path_based_workspace, system_task_access, &workspace)
}

/// Whether `sandbox_check` (job membership) exists on this system.
pub fn membership_available() -> bool {
    membership::available()
}

/// One process that still matches an orphan's fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreeProcess {
    pub pid: i32,
    pub unique_id: u64,
}

/// An orphaned entry under `<user temp dir>/werk_tree`.
#[derive(Debug, Clone, Serialize)]
pub struct TreeOrphan {
    /// The job directory, or a stray `<id>.private` directory.
    pub path: PathBuf,
    /// A `<id>.private` directory whose job directory is already gone.
    pub stray_private: bool,
    /// Whether the fingerprint files exist, so processes can be matched at all.
    pub fingerprint: bool,
    /// Processes that still match the fingerprint.
    pub processes: Vec<TreeProcess>,
    /// Why processes could not be searched for (the list is then not authoritative).
    pub process_scan_error: Option<String>,
}

/// The directory that holds job directories: `<user temp dir>/werk_tree`.
pub fn tree_area() -> Result<PathBuf> {
    Ok(membership::user_temp_dir()?.join(DIRECTORY))
}

fn fingerprint_files(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let regular =
        |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file());
    let canary = root.join("canary");
    let fence = root.join(FENCE);
    (regular(&canary) && regular(&fence)).then_some((canary, fence))
}

fn processes_of(root: &Path) -> (bool, Vec<TreeProcess>, Option<String>) {
    let Some((canary, fence)) = fingerprint_files(root) else {
        return (false, Vec::new(), None);
    };
    match membership::members(&canary, &fence) {
        Ok(found) => (
            true,
            found
                .into_iter()
                .map(|(pid, unique_id)| TreeProcess { pid, unique_id })
                .collect(),
            None,
        ),
        Err(error) => (true, Vec::new(), Some(error.to_string())),
    }
}

fn describe(paths: Vec<PathBuf>) -> Vec<TreeOrphan> {
    paths
        .into_iter()
        .map(|path| {
            let stray_private = is_private(&path);
            let (fingerprint, processes, process_scan_error) = if stray_private {
                (false, Vec::new(), None)
            } else {
                processes_of(&path)
            };
            TreeOrphan {
                path,
                stray_private,
                fingerprint,
                processes,
                process_scan_error,
            }
        })
        .collect()
}

/// Orphans under `<base>/werk_tree` with the processes that still match each fingerprint.
/// `base` must be a real directory path.
pub fn list_tree_orphans_in(base: &Path) -> Result<Vec<TreeOrphan>> {
    Ok(describe(membership::list_orphans_in(base)?))
}

/// Orphans of this user (under the user temporary directory).
pub fn list_tree_orphans() -> Result<Vec<TreeOrphan>> {
    Ok(describe(membership::list_orphans()?))
}

fn is_private(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with(PRIVATE_SUFFIX))
}

/// What `remove_tree_orphan` did with one entry.
#[derive(Debug, Clone, Default, Serialize)]
pub struct OrphanOutcome {
    pub path: PathBuf,
    /// Processes that were still alive when the entry was examined and are now gone.
    pub ended: Vec<TreeProcess>,
    /// Processes that could not be ended (the directory is then kept).
    pub remaining: Vec<TreeProcess>,
    /// The directory (and its private sibling) was deleted.
    pub removed: bool,
    /// Why nothing was deleted, or a remark.
    pub note: Option<String>,
}

fn skipped(path: &Path, note: impl Into<String>) -> OrphanOutcome {
    OrphanOutcome {
        path: path.to_owned(),
        note: Some(note.into()),
        ..Default::default()
    }
}

fn real_directory_of_ours(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
            && meta.uid() == unsafe { libc::geteuid() }
    })
}

/// Stop, re-check, kill: the teardown's order. `false` when `pid` no longer matched.
fn end_process(pid: libc::pid_t, unique: u64, canary: &Path, fence: &Path) -> bool {
    // SAFETY: plain signals to one PID; never a group.
    unsafe { libc::kill(pid, libc::SIGSTOP) };
    if membership::is_member(pid, canary, fence) && unique_id(pid) == Some(unique) {
        unsafe { libc::kill(pid, libc::SIGKILL) };
        true
    } else {
        unsafe { libc::kill(pid, libc::SIGCONT) };
        false
    }
}

/// End every process that matches the fingerprint of `root`; `Ok` once two consecutive scans
/// find none. An unavailable or failing scan is an error: nothing may be deleted then.
fn end_processes(root: &Path, outcome: &mut OrphanOutcome) -> std::result::Result<(), String> {
    let Some((canary, fence)) = fingerprint_files(root) else {
        outcome.note = Some(
            "its fingerprint files are missing, so processes cannot be matched to it".to_owned(),
        );
        return Ok(());
    };
    let started = Instant::now();
    let mut empty = 0;
    while started.elapsed() < END_LIMIT {
        let found = membership::members(&canary, &fence)
            .map_err(|error| format!("processes cannot be searched: {error}"))?;
        if found.is_empty() {
            empty += 1;
            if empty >= 2 {
                return Ok(());
            }
        } else {
            empty = 0;
            for (pid, unique) in found {
                if end_process(pid, unique, &canary, &fence) {
                    let process = TreeProcess {
                        pid,
                        unique_id: unique,
                    };
                    if !outcome.ended.contains(&process) {
                        outcome.ended.push(process);
                    }
                }
            }
        }
        std::thread::sleep(END_STEP);
    }
    outcome.remaining = membership::members(&canary, &fence)
        .map(|found| {
            found
                .into_iter()
                .map(|(pid, unique_id)| TreeProcess { pid, unique_id })
                .collect()
        })
        .unwrap_or_default();
    Err("processes of this job did not end in time".to_owned())
}

/// End the processes of one orphan and delete its directories, by literal path.
///
/// `path` must be exactly `<base>/werk_tree/<id>` or `<base>/werk_tree/<id>.private` and must
/// still be an orphan at this moment (its lock is taken here and held while it is deleted, so
/// a directory whose lock is held is never touched). Its processes are ended first; if any
/// stays alive, or the search itself fails, nothing is deleted.
pub fn remove_tree_orphan_in(base: &Path, path: &Path) -> Result<OrphanOutcome> {
    remove_tree_orphan_with(base, path, membership::available())
}

/// [`remove_tree_orphan_in`] with the availability of the membership check given (so a test
/// can stand in for a system without `sandbox_check`).
fn remove_tree_orphan_with(
    base: &Path,
    path: &Path,
    membership_available: bool,
) -> Result<OrphanOutcome> {
    let area = base.join(DIRECTORY);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let id = name.strip_suffix(PRIVATE_SUFFIX).unwrap_or(&name);
    if path.parent() != Some(area.as_path()) || !membership::is_job_id(id) {
        return Err(WorkerError::new(
            "invalid_arguments",
            format!(
                "{} is not a job entry of {}",
                path.display(),
                area.display()
            ),
        ));
    }
    if !membership::list_orphans_in(base)?.iter().any(|p| p == path) {
        return Ok(skipped(
            path,
            "it is not an orphan any more (a live job holds it, or it is gone)",
        ));
    }
    let mut outcome = OrphanOutcome {
        path: path.to_owned(),
        ..Default::default()
    };
    let stray = name.ends_with(PRIVATE_SUFFIX);
    let root = area.join(id);
    // Hold the owner lock of the job directory while it is examined and deleted.
    let lock = if stray {
        None
    } else {
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.join("owner.lock"))
        {
            Ok(file) => {
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                    return Ok(skipped(path, "a live job holds its lock"));
                }
                let linked = file.metadata().ok().is_some_and(|opened| {
                    opened.nlink() > 0
                        && std::fs::symlink_metadata(root.join("owner.lock"))
                            .is_ok_and(|now| now.dev() == opened.dev() && now.ino() == opened.ino())
                });
                if !linked {
                    return Ok(skipped(path, "a live job is shutting down"));
                }
                Some(file)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Ok(skipped(path, format!("its lock cannot be opened: {error}"))),
        }
    };
    if !stray {
        if !membership_available {
            return Ok(skipped(
                path,
                "processes cannot be searched on this system (sandbox_check is unavailable); nothing was deleted",
            ));
        }
        if let Err(reason) = end_processes(&root, &mut outcome) {
            outcome.note = Some(format!("{reason}; nothing was deleted"));
            return Ok(outcome);
        }
    }
    let private = area.join(format!("{id}{PRIVATE_SUFFIX}"));
    let mut failures = Vec::new();
    for target in [&private, &root] {
        match std::fs::symlink_metadata(target) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => failures.push(format!("{}: {error}", target.display())),
            Ok(_) if !real_directory_of_ours(target) => failures.push(format!(
                "{} is not a plain directory of yours; left alone",
                target.display()
            )),
            Ok(_) => {
                if let Err(error) = std::fs::remove_dir_all(target)
                    && error.kind() != io::ErrorKind::NotFound
                {
                    failures.push(format!("{}: {error}", target.display()));
                }
            }
        }
        // The private directory goes first and a failure keeps the job directory (and with it
        // the fingerprint) so a later run can finish the job.
        if !failures.is_empty() {
            break;
        }
    }
    drop(lock);
    if failures.is_empty() {
        outcome.removed = true;
    } else {
        outcome.note = Some(failures.join("; "));
    }
    Ok(outcome)
}

/// [`remove_tree_orphan_in`] for the user temp directory.
pub fn remove_tree_orphan(path: &Path) -> Result<OrphanOutcome> {
    remove_tree_orphan_in(&membership::user_temp_dir()?, path)
}

/// Why `ww tmp` must not delete this orphan: processes still match its fingerprint.
pub fn orphan_blocker(path: &Path) -> Option<String> {
    let (_, processes, error) = processes_of(path);
    if let Some(error) = error {
        return Some(format!("processes cannot be searched: {error}"));
    }
    (!processes.is_empty()).then(|| {
        format!(
            "{} process(es) still match its fingerprint; run `ww sandbox remove`",
            processes.len()
        )
    })
}

/// The liveness check of the launch (`ensure_workspace_free`) for a workspace named by its
/// canonical path and root identity, with the job directories below `base`: `Err` while
/// processes of an earlier run may still touch it (or cannot be ruled out).
pub fn workspace_free_in(base: &Path, path: &str, dev: u64, ino: u64) -> Result<()> {
    membership::ensure_workspace_free_in(
        base,
        &membership::WorkspaceId {
            path: path.to_owned(),
            dev,
            ino,
        },
    )
}

/// [`workspace_free_in`] for the user temp directory (what a launch checks).
pub fn workspace_free(path: &str, dev: u64, ino: u64) -> Result<()> {
    workspace_free_in(&membership::user_temp_dir()?, path, dev, ino)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    /// A real, private base directory (`/var` is a link, so canonicalised).
    fn base() -> tempfile::TempDir {
        let dir =
            tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        dir
    }

    /// An orphan as a crashed host leaves it: both directories, a fingerprint, a lock nobody
    /// holds.
    fn make_orphan(base: &Path) -> (PathBuf, PathBuf) {
        let area = base.join(DIRECTORY);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&area)
            .unwrap();
        let id = uuid::Uuid::new_v4().simple().to_string();
        let root = area.join(&id);
        let private = area.join(format!("{id}{PRIVATE_SUFFIX}"));
        for dir in [&root, &private] {
            std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        for file in ["owner.lock", "canary", FENCE] {
            std::fs::write(root.join(file), b"").unwrap();
        }
        std::fs::write(private.join("scratch"), b"x").unwrap();
        (root, private)
    }

    /// How long a test waits for a lock that only a sibling test's forked child still holds.
    const LOCK_RETRY: Duration = Duration::from_secs(2);

    /// Other tests in this binary spawn children (pre_exec fork). A fork that happens while a
    /// probe holds `owner.lock` open makes the child inherit the open file description, so the
    /// flock stays held for a moment after the probe is done (until the child execs or exits).
    /// A test that created an orphan as "not held" must therefore retry while that is the only
    /// reason it is not listed or removed. Tests about held locks keep their own logic.
    ///
    /// Lists the orphans of `base`, waiting up to [`LOCK_RETRY`] until `want` are listed.
    fn list_retrying(base: &Path, want: usize) -> Vec<TreeOrphan> {
        let deadline = std::time::Instant::now() + LOCK_RETRY;
        loop {
            let listed = list_tree_orphans_in(base).unwrap();
            if listed.len() >= want || std::time::Instant::now() >= deadline {
                return listed;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// [`remove_tree_orphan_in`], repeated up to [`LOCK_RETRY`] while the only reason it was not
    /// removed is a held lock.
    fn remove_retrying(base: &Path, path: &Path) -> OrphanOutcome {
        let deadline = std::time::Instant::now() + LOCK_RETRY;
        loop {
            let outcome = remove_tree_orphan_in(base, path).unwrap();
            let held = outcome
                .note
                .as_deref()
                .is_some_and(|note| note.contains("a live job holds"));
            if outcome.removed || !held || std::time::Instant::now() >= deadline {
                return outcome;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn only_job_entries_of_the_area_are_accepted() {
        let base = base();
        let (root, _private) = make_orphan(base.path());
        let elsewhere = base.path().join("keep");
        std::fs::create_dir(&elsewhere).unwrap();
        for bad in [
            elsewhere.clone(),
            base.path().join(DIRECTORY),
            base.path().join(DIRECTORY).join("not-a-job-id"),
            base.path().join(DIRECTORY).join("..").join("keep"),
            root.join("canary"),
        ] {
            let error = remove_tree_orphan_in(base.path(), &bad).unwrap_err();
            assert_eq!(error.code, "invalid_arguments", "{bad:?}");
        }
        assert!(elsewhere.exists() && root.exists());
    }

    #[test]
    fn an_orphan_without_processes_is_listed_and_removed_with_its_private_sibling() {
        if !membership::available() {
            return;
        }
        let base = base();
        let (root, private) = make_orphan(base.path());
        let listed = list_retrying(base.path(), 1);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].path, root);
        assert!(listed[0].fingerprint && listed[0].processes.is_empty());
        let outcome = remove_retrying(base.path(), &root);
        assert!(outcome.removed, "{outcome:?}");
        assert!(!root.exists() && !private.exists());
        assert!(base.path().join(DIRECTORY).is_dir(), "the area stays");
    }

    #[test]
    fn a_held_lock_is_never_removed_or_listed() {
        if !membership::available() {
            return;
        }
        let base = base();
        let (root, private) = make_orphan(base.path());
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("owner.lock"))
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(list_tree_orphans_in(base.path()).unwrap().is_empty());
        let outcome = remove_tree_orphan_in(base.path(), &root).unwrap();
        assert!(!outcome.removed && outcome.note.is_some(), "{outcome:?}");
        assert!(root.exists() && private.exists());
        drop(lock);
        // Other tests in this binary spawn children (pre_exec fork). A fork that happens while
        // the flock fd is open inherits it, so the lock can outlive `drop(lock)` for a moment
        // until that child execs or exits. Retry the removal for a bounded time.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if remove_tree_orphan_in(base.path(), &root).unwrap().removed {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the lock was never released"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_stray_private_directory_is_removed_alone() {
        let base = base();
        let (root, private) = make_orphan(base.path());
        std::fs::remove_dir_all(&root).unwrap();
        let listed = list_retrying(base.path(), 1);
        assert_eq!(listed.len(), 1);
        assert!(listed[0].stray_private);
        let outcome = remove_retrying(base.path(), &private);
        assert!(outcome.removed, "{outcome:?}");
        assert!(!private.exists());
    }

    #[test]
    fn a_link_in_place_of_a_directory_is_left_alone() {
        let base = base();
        let (root, private) = make_orphan(base.path());
        let target = base.path().join("precious");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("file"), b"data").unwrap();
        std::fs::remove_dir_all(&private).unwrap();
        std::os::unix::fs::symlink(&target, &private).unwrap();
        let outcome = remove_retrying(base.path(), &root);
        assert!(!outcome.removed && outcome.note.is_some(), "{outcome:?}");
        assert!(target.join("file").exists(), "the link target is untouched");
        assert!(private.symlink_metadata().is_ok(), "the link itself stays");
        assert!(
            root.exists(),
            "the job directory stays with its fingerprint"
        );
    }

    /// Set the modification time of a directory (to age an entry for the lockless rule).
    fn age(path: &Path, seconds: u64) {
        let then = std::time::SystemTime::now() - Duration::from_secs(seconds);
        std::fs::File::open(path)
            .unwrap()
            .set_modified(then)
            .unwrap();
    }

    #[test]
    fn a_directory_without_fingerprint_files_is_deleted_with_a_note() {
        if !membership::available() {
            return;
        }
        let base = base();
        let (root, private) = make_orphan(base.path());
        std::fs::remove_file(root.join("canary")).unwrap();
        std::fs::remove_file(root.join(FENCE)).unwrap();
        let listed = list_retrying(base.path(), 1);
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].fingerprint, "no processes can be matched");
        let outcome = remove_retrying(base.path(), &root);
        assert!(outcome.removed, "{outcome:?}");
        let note = outcome.note.expect("the missing fingerprint is stated");
        assert!(note.contains("fingerprint files are missing"), "{note}");
        assert!(!root.exists() && !private.exists());
    }

    #[test]
    fn nothing_is_deleted_when_processes_cannot_be_searched() {
        let base = base();
        let (root, private) = make_orphan(base.path());
        let outcome = remove_tree_orphan_with(base.path(), &root, false).unwrap();
        assert!(!outcome.removed, "{outcome:?}");
        let note = outcome.note.expect("the reason is stated");
        assert!(note.contains("nothing was deleted"), "{note}");
        assert!(root.exists() && private.exists());
        assert!(root.join("canary").exists());
    }

    #[test]
    fn a_lockless_directory_is_an_orphan_only_after_sixty_seconds() {
        if !membership::available() {
            return;
        }
        let base = base();
        let (root, private) = make_orphan(base.path());
        std::fs::remove_file(root.join("owner.lock")).unwrap();
        // Fresh: could be a job that is just being created.
        assert!(list_tree_orphans_in(base.path()).unwrap().is_empty());
        let outcome = remove_tree_orphan_in(base.path(), &root).unwrap();
        assert!(!outcome.removed && outcome.note.is_some(), "{outcome:?}");
        assert!(root.exists() && private.exists());
        age(&root, 120);
        let listed = list_retrying(base.path(), 1);
        assert_eq!(listed.len(), 1);
        let outcome = remove_retrying(base.path(), &root);
        assert!(outcome.removed, "{outcome:?}");
        assert!(!root.exists() && !private.exists());
    }

    #[test]
    fn entries_that_are_not_job_names_are_never_listed_or_deleted() {
        let base = base();
        let (_root, _private) = make_orphan(base.path());
        let area = base.path().join(DIRECTORY);
        for name in ["foo", "foo.private", "bar.private"] {
            let dir = area.join(name);
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            std::fs::write(dir.join("keep"), b"x").unwrap();
            age(&dir, 3600);
        }
        let listed = list_retrying(base.path(), 1);
        assert_eq!(listed.len(), 1, "only the job entry: {listed:?}");
        for name in ["foo", "foo.private", "bar.private"] {
            let path = area.join(name);
            let error = remove_tree_orphan_in(base.path(), &path).unwrap_err();
            assert_eq!(error.code, "invalid_arguments", "{name}");
            assert!(path.join("keep").exists(), "{name}");
        }
    }

    #[test]
    fn workspace_free_is_ok_without_job_directories() {
        let dir = base();
        assert!(workspace_free_in(dir.path(), "/w", 1, 2).is_ok());
    }
}
