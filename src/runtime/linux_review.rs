//! The review guard and the protection mounts around one launch on both Linux backends
//! (design P, 4.2, 10.3, 10.4, 11, 13 and 15), the counterpart of `macos_review`.
//!
//! Order of a launch: [`begin`] (claims the runs whose check never happened, scans the
//! workspace, refuses on findings or a pending check, and refuses while another live run
//! makes the launch unsafe), then the mount plan with its pinned descriptors, then the spawn,
//! then [`Reviewed::record_processes`] with the stamps of bubblewrap and of its namespace init,
//! and at the end [`Reviewed::conclude`] on every path that stays in the launch future.
//!
//! Liveness (design 10.3 L-2, 11.4): a launch of a writable workspace is `exclusive` (refused
//! while any run of the same or a nested workspace is live) and a read-only launch is refused
//! while a writable run is live. A run is live while its run file is locked or while a process
//! it recorded still exists. Two stamps are recorded (design 15.1): bubblewrap and the
//! namespace init (`child-pid` of bubblewrap's `--info-fd`). Bubblewrap alone is NOT the end of
//! a run: it leaves as soon as the payload (pid 2) exits, and only the exit of the init takes
//! every remaining process of the PID namespace with it. Both backends therefore hold the
//! payload at the same script gate (`/bin/sh /opt/ww-gate`, design 16.3) until both stamps are
//! recorded: the single backend records bubblewrap and the init, the tree backend records the
//! init before it opens its gate. A gate that is closed without its script never starts the
//! payload, so no path that ends early (an error, a cancel, a dropped future, a dead host) can
//! release a payload that is not recorded.
//!
//! The check runs only after the run's processes are confirmed gone (13.2): the single backend
//! after bubblewrap was reaped and its init has exited (a pidfd or a bounded stamp poll), the
//! tree backend after its scope was confirmed empty. A cleanup that cannot be confirmed hands
//! the guard to a background task ([`Ended::Waiting`], design 15.3): it waits for the
//! remaining processes, then runs the check and logs its notes, so the folder is free again in
//! this process. If this process ends first, the recorded stamps keep the run live until the
//! namespace is gone, and the next launch or `ww sandbox review` compares the orphan with a
//! walk made after that.
//!
//! A dropped run future or a panic is NOT handled by a drop guard (design 15.2, a recorded
//! deviation from 13.2): [`Reviewed`] only unlocks its run file, which keeps both stamps. The
//! next launch settles that orphan once the namespace is gone, so the findings of such a run
//! appear at the next launch and not at once.
//!
//! The guard is never lost and never panics (13.5 M1): it is shared with the blocking worker
//! that records the stamps, so a panic there cannot take it away.
use super::linux_init::Waiter;
use super::linux_mounts;
use crate::core::{Result, WorkerError};
use crate::runtime::launch_scan::{self, LaunchPlan, ObjectKind, ScanObject};
use crate::runtime::review_guard::{
    self, FinishReport, PendingWhy, RunGuard, Settings, with_review_hint,
};
use crate::runtime::review_store::ProcStamp;
use crate::runtime::{ProcessOutput, Sandbox, Workspace};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

/// Descriptors for binds are moved to numbers from here on, out of the way of everything
/// bubblewrap and the launcher keep open.
const FD_BASE: u64 = 512;
/// Room above the highest bind descriptor (the `--args` memfd, the seccomp memfd, pipes).
const FD_SPARE: u64 = 64;

/// The review settings of this sandbox: the private store of the doctor and setup probe, the
/// injected store folder (tests only), or the store of the current user (design 14.2).
pub(super) fn settings(sandbox: &Sandbox) -> Result<Settings> {
    #[allow(unused_mut)]
    let mut settings = chosen_settings(sandbox)?;
    #[cfg(test)]
    if let Ok(hook) = TEST_HOOK.try_with(Clone::clone) {
        settings.hook = Some(hook);
    }
    Ok(settings)
}

fn chosen_settings(sandbox: &Sandbox) -> Result<Settings> {
    if let Some(dir) = review_guard::private_store() {
        return Ok(Settings::at(dir));
    }
    #[cfg(feature = "test-support")]
    if let Some(dir) = &sandbox.native.review_store {
        return Ok(Settings::at(dir));
    }
    let _ = sandbox;
    Settings::standard()
}

#[cfg(test)]
tokio::task_local! {
    /// Test seam: the hook (`review_store::Hook`) that the guard of every launch inside the
    /// scope gets, for tests that run a real bubblewrap and need a record that fails or waits.
    pub(super) static TEST_HOOK: crate::runtime::review_store::Hook;
}

/// The descriptors and arguments of the protection mounts of one launch.
#[derive(Default)]
pub(super) struct Mounts {
    /// Descriptors the arguments refer to, at numbers from [`FD_BASE`] on, close-on-exec until
    /// `pre_exec` of the launch clears the flag.
    fds: Vec<OwnedFd>,
    /// NUL-separated bubblewrap arguments for the `--args` memfd.
    args: Vec<u8>,
}

impl Mounts {
    /// The argument bytes, empty when nothing is protected.
    pub(super) fn args(&self) -> &[u8] {
        &self.args
    }

    /// The descriptor numbers `pre_exec` has to leave open across the exec.
    pub(super) fn raw_fds(&self) -> Vec<RawFd> {
        self.fds.iter().map(AsRawFd::as_raw_fd).collect()
    }

    /// Closes the host's copies once bubblewrap was spawned (it has its own).
    pub(super) fn release(&mut self) {
        self.fds.clear();
    }
}

/// The soft and hard limit on open files, and a way to raise the soft one. A trait so the
/// refusal for a hard limit that is too small can be tested without lowering this process's.
trait NofileLimit {
    fn get(&self) -> std::io::Result<(u64, u64)>;
    fn set_soft(&self, soft: u64) -> std::io::Result<()>;
}

/// `RLIMIT_NOFILE` of this process.
struct ProcessNofile;

impl NofileLimit for ProcessNofile {
    fn get(&self) -> std::io::Result<(u64, u64)> {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid out pointer for the whole call.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((limit.rlim_cur, limit.rlim_max))
    }

    fn set_soft(&self, soft: u64) -> std::io::Result<()> {
        let (_, hard) = self.get()?;
        let limit = libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        // SAFETY: `limit` is a valid in pointer for the whole call.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// What the soft limit has to become so that `need` descriptors fit: `None` when it already
/// does, an error (L-1) when even the hard limit is too small.
fn raised_soft(soft: u64, hard: u64, need: u64) -> Result<Option<u64>> {
    if soft >= need {
        return Ok(None);
    }
    if hard < need {
        return Err(WorkerError::new(
            "sandbox_scan_limit",
            format!(
                "The hard limit on open files is {hard}; protecting this workspace needs \
                 descriptors up to {need}. Raise it (for example `ulimit -Hn {need}` before \
                 starting werkWorker) or reduce the repository and auto-run objects in the \
                 workspace"
            ),
        ));
    }
    Ok(Some(need))
}

fn ensure_descriptors(limit: &dyn NofileLimit, count: usize) -> Result<()> {
    let need = FD_BASE + count as u64 + FD_SPARE;
    let (soft, hard) = limit.get().map_err(|e| {
        WorkerError::new(
            "sandbox_scan_limit",
            format!("The limit on open files cannot be read ({e})"),
        )
    })?;
    if let Some(new) = raised_soft(soft, hard, need)? {
        limit.set_soft(new).map_err(|e| {
            WorkerError::new(
                "sandbox_scan_limit",
                format!("The limit on open files cannot be raised to {new} ({e})"),
            )
        })?;
    }
    Ok(())
}

fn changed(path: &str) -> WorkerError {
    WorkerError::new(
        "sandbox_scan_unsafe",
        format!(
            "{path:?} changed since the scan, so it cannot be protected; run the command again"
        ),
    )
}

/// Opens one scanned object beneath the pinned root, one component at a time and never
/// through a link (`O_PATH | O_NOFOLLOW`), compares it with the scan record and moves the
/// descriptor to a number from [`FD_BASE`] on.
fn open_pinned(root: BorrowedFd<'_>, object: &ScanObject) -> Result<OwnedFd> {
    let parts: Vec<&str> = if object.path == "." {
        Vec::new()
    } else {
        object.path.split('/').collect()
    };
    let mut current: Option<OwnedFd> = None;
    for (index, part) in parts.iter().enumerate() {
        let name = launch_scan::cname(part.as_bytes()).map_err(|_| changed(&object.path))?;
        let mut flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if index + 1 < parts.len() {
            flags |= libc::O_DIRECTORY;
        }
        let dir = current
            .as_ref()
            .map_or(root.as_raw_fd(), AsRawFd::as_raw_fd);
        current = Some(launch_scan::openat(dir, &name, flags).map_err(|_| changed(&object.path))?);
    }
    let fd = match current {
        Some(fd) => fd,
        None => root
            .try_clone_to_owned()
            .map_err(|_| changed(&object.path))?,
    };
    let stat = launch_scan::fstat(fd.as_raw_fd()).map_err(|_| changed(&object.path))?;
    let kind: ObjectKind = stat.kind();
    if stat.dev != object.dev || stat.ino != object.ino || kind != object.kind {
        return Err(changed(&object.path));
    }
    // SAFETY: duplicates a descriptor this function owns; the result is wrapped at once.
    let raw = unsafe {
        libc::fcntl(
            fd.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            FD_BASE as libc::c_int,
        )
    };
    if raw < 0 {
        return Err(WorkerError::new(
            "sandbox_scan_limit",
            format!(
                "A descriptor above {FD_BASE} cannot be opened for the protection mounts ({})",
                std::io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: `raw` is a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn build_with(
    root: BorrowedFd<'_>,
    plan: &LaunchPlan,
    writable: bool,
    limit: &dyn NofileLimit,
) -> Result<Mounts> {
    let entries = linux_mounts::plan_entries(plan, writable)?;
    let needed = entries.iter().filter(|e| e.action.needs_fd()).count();
    if needed > 0 {
        ensure_descriptors(limit, needed)?;
    }
    let mut fds = Vec::with_capacity(needed);
    for entry in entries.iter().filter(|e| e.action.needs_fd()) {
        fds.push(open_pinned(root, entry.object)?);
    }
    let numbers: Vec<i32> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    let args = linux_mounts::arguments(&entries, &numbers)?;
    Ok(Mounts { fds, args })
}

/// The mounts of a launch plan: descriptors pinned and compared with the scan, and the
/// bubblewrap arguments for them.
pub(super) fn build_mounts(
    root: BorrowedFd<'_>,
    plan: &LaunchPlan,
    writable: bool,
) -> Result<Mounts> {
    build_with(root, plan, writable, &ProcessNofile)
}

/// A launch that passed the guard. Holds the run file of the review store; call
/// [`Reviewed::conclude`] when the run is over, on every path.
pub(super) struct Reviewed {
    /// Shared with the blocking worker that records processes; `None` only after `conclude`
    /// took it.
    guard: Option<Arc<Mutex<RunGuard>>>,
    /// What bubblewrap mounts over the protected objects.
    pub(super) mounts: Mounts,
}

/// The canonical path of the workspace root, from its descriptor.
fn root_path(root: &std::fs::File) -> Result<PathBuf> {
    let path = std::fs::read_link(format!("/proc/self/fd/{}", root.as_raw_fd())).map_err(|e| {
        WorkerError::new(
            "sandbox_scan_unsafe",
            format!("The workspace path cannot be read from its descriptor ({e})"),
        )
    })?;
    if !path.is_absolute() || path.to_string_lossy().ends_with(" (deleted)") {
        return Err(WorkerError::new(
            "sandbox_scan_unsafe",
            "The workspace folder was removed or moved out of reach",
        ));
    }
    Ok(path)
}

/// Starts the guarded run: `begin` from a blocking thread, then the mount plan. A refusal of
/// `begin` is returned unchanged (`sandbox_review_required`, `sandbox_busy`, scan errors, the
/// pending-check sentence); a plan that does not fit ends the run at once.
pub(super) async fn begin(
    sandbox: &Sandbox,
    workspace: &Workspace,
    writable: bool,
) -> Result<Reviewed> {
    let settings = settings(sandbox)?;
    let path = root_path(&workspace.root)?;
    // A writable launch is exclusive (L-2): no other run of this or a nested workspace may be
    // live, so nothing can change what the scan saw before the mounts exist.
    let (plan, guard) =
        review_guard::begin(settings, workspace.root.as_fd(), path, writable, writable).await?;
    let guard = Arc::new(Mutex::new(guard));
    let mounts = match mounts_of(workspace, plan, writable).await {
        Ok(mounts) => mounts,
        Err(error) => {
            let report = finish_shared(guard).await;
            return Err(with_review_hint(error, &report));
        }
    };
    Ok(Reviewed {
        guard: Some(guard),
        mounts,
    })
}

async fn mounts_of(workspace: &Workspace, plan: LaunchPlan, writable: bool) -> Result<Mounts> {
    let root = workspace
        .root
        .try_clone()
        .map(OwnedFd::from)
        .map_err(|e| WorkerError::new("sandbox_scan_unsafe", e.to_string()))?;
    tokio::task::spawn_blocking(move || build_mounts(root.as_fd(), &plan, writable))
        .await
        .map_err(|_| {
            WorkerError::new("sandbox_scan_unsafe", "The protection plan did not finish")
        })?
}

/// A report for a check that could not even start.
fn pending_report(why: &str) -> FinishReport {
    FinishReport {
        notes: vec![format!(
            "the post-run check of this run is pending ({why}); `ww sandbox review` settles it"
        )],
        new_findings: 0,
        open_findings: None,
        check_pending: true,
        pending_why: Some(PendingWhy::Incomplete(why.to_owned())),
    }
}

/// Runs the post-run check of a guard that may be shared; never panics.
async fn finish_shared(shared: Arc<Mutex<RunGuard>>) -> FinishReport {
    match Arc::try_unwrap(shared) {
        Ok(mutex) => {
            let guard = mutex.into_inner().unwrap_or_else(PoisonError::into_inner);
            guard.finish().await
        }
        Err(shared) => {
            // Somebody still holds it: keep the run file locked rather than lose the check.
            std::mem::forget(shared);
            pending_report("a worker still holds the review guard")
        }
    }
}

impl Reviewed {
    /// Records the processes of the run that can outlive this one (design 11.4). The caller
    /// ends the run when this fails: without the record the guarantee cannot be given.
    pub(super) async fn record_processes(&self, stamps: Vec<ProcStamp>) -> Result<()> {
        let Some(shared) = self.guard.clone() else {
            return Err(WorkerError::new(
                "sandbox_review_store_unusable",
                "The review guard of this run is gone",
            ));
        };
        tokio::task::spawn_blocking(move || {
            let mut guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
            guard.record_processes(&stamps)
        })
        .await
        .map_err(|_| {
            WorkerError::new(
                "sandbox_review_store_unusable",
                "The process record did not finish",
            )
        })?
    }

    /// The post-run check. Call it on every path after the launch. `ended`: whether the run's
    /// processes are known to be gone (13.2). When they are not, a background task keeps the
    /// guard, waits for them, runs the check and logs its notes (15.3); the result carries the
    /// note that says so.
    pub(super) async fn conclude(
        mut self,
        result: Result<ProcessOutput>,
        ended: Ended,
    ) -> Result<ProcessOutput> {
        let Some(shared) = self.guard.take() else {
            return merge(
                result,
                pending_report("the review guard of this run is gone"),
            );
        };
        match ended {
            Ended::Confirmed => merge(result, finish_shared(shared).await),
            Ended::Waiting(waiter) => {
                finish_in_background(shared, waiter);
                merge(result, pending_report(UNCONFIRMED))
            }
        }
    }
}

/// Why the check of a run with an unconfirmed cleanup is pending (design 15.3).
const UNCONFIRMED: &str = "the processes of the run could not be confirmed ended; the check \
     runs once the remaining processes are gone; if ww exits first, at the next sandboxed \
     command in this folder";

/// Whether the processes of a run are known to be gone.
pub(super) enum Ended {
    /// Every process is gone: the check runs now.
    Confirmed,
    /// They could not be confirmed: the wait ends once they are.
    Waiting(Waiter),
}

/// Waits for the processes of a run, then runs its check and logs the notes: the launch it
/// belongs to has returned already. The run file stays locked until then. The task owns
/// nothing but the guard and the wait, and the guard holds its own review settings, so the
/// private store of a probe is not needed here.
fn finish_in_background(shared: Arc<Mutex<RunGuard>>, waiter: Waiter) {
    tokio::spawn(async move {
        waiter.await;
        let report = finish_shared(shared).await;
        for note in report.notes {
            eprintln!("werk-worker: post-run check of a Linux run: {note}");
        }
    });
}

/// The result of a run with the report of its post-run check.
fn merge(result: Result<ProcessOutput>, report: FinishReport) -> Result<ProcessOutput> {
    match result {
        Ok(mut output) => {
            output.attachment_notes.extend(report.notes);
            Ok(output)
        }
        Err(error) => Err(with_review_hint(error, &report)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protected_paths::Class;
    use std::os::unix::fs::MetadataExt;

    struct FakeLimit {
        soft: std::cell::Cell<u64>,
        hard: u64,
    }

    impl NofileLimit for FakeLimit {
        fn get(&self) -> std::io::Result<(u64, u64)> {
            Ok((self.soft.get(), self.hard))
        }
        fn set_soft(&self, soft: u64) -> std::io::Result<()> {
            self.soft.set(soft);
            Ok(())
        }
    }

    fn object_of(root: &std::path::Path, rel: &str, class: Class) -> ScanObject {
        let meta = std::fs::symlink_metadata(root.join(rel)).unwrap();
        ScanObject {
            path: rel.to_owned(),
            class,
            kind: if meta.is_dir() {
                ObjectKind::Dir
            } else {
                ObjectKind::File
            },
            dev: meta.dev(),
            ino: meta.ino(),
            nlink: meta.nlink(),
            ctime_ns: 0,
            size: meta.len(),
            in_dependency_tree: false,
        }
    }

    fn root_fd(path: &std::path::Path) -> OwnedFd {
        OwnedFd::from(std::fs::File::open(path).unwrap())
    }

    #[test]
    fn the_soft_limit_is_raised_only_as_far_as_needed() {
        assert_eq!(raised_soft(1024, 1 << 20, 700).unwrap(), None);
        assert_eq!(raised_soft(128, 1 << 20, 700).unwrap(), Some(700));
        assert_eq!(raised_soft(128, 700, 700).unwrap(), Some(700));
    }

    #[test]
    fn a_hard_limit_that_is_too_small_refuses_with_a_scan_limit() {
        let error = raised_soft(128, 699, 700).unwrap_err();
        assert_eq!(error.code, "sandbox_scan_limit");
        assert!(error.message.contains("699"), "{}", error.message);
        // Through the whole plan, with a fake limit instead of this process's.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let plan = LaunchPlan {
            objects: vec![object_of(dir.path(), ".git", Class::Repository)],
            ..Default::default()
        };
        let root = root_fd(dir.path());
        let limit = FakeLimit {
            soft: 128.into(),
            hard: 300,
        };
        let error = match build_with(root.as_fd(), &plan, true, &limit) {
            Err(error) => error,
            Ok(_) => panic!("a hard limit of 300 cannot hold descriptors from 512 on"),
        };
        assert_eq!(error.code, "sandbox_scan_limit");
        // A plan without descriptors does not look at the limit at all.
        let plan = LaunchPlan::default();
        build_with(root.as_fd(), &plan, true, &limit).unwrap();
    }

    #[test]
    fn descriptors_are_pinned_above_512_and_the_limit_is_raised_for_them() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/.vscode")).unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let plan = LaunchPlan {
            objects: vec![
                object_of(dir.path(), ".git", Class::Repository),
                object_of(dir.path(), "a/.vscode", Class::AutoRun),
            ],
            ..Default::default()
        };
        let root = root_fd(dir.path());
        let limit = FakeLimit {
            soft: 128.into(),
            hard: 1 << 20,
        };
        let mounts = build_with(root.as_fd(), &plan, true, &limit).unwrap();
        assert_eq!(limit.soft.get(), FD_BASE + 2 + FD_SPARE);
        let fds = mounts.raw_fds();
        assert_eq!(fds.len(), 2);
        assert!(fds.iter().all(|fd| *fd >= FD_BASE as RawFd), "{fds:?}");
        let text = String::from_utf8(mounts.args().to_vec()).unwrap();
        assert!(
            text.starts_with(&format!("--ro-bind-fd\0{}\0/workspace/.git\0", fds[0])),
            "{text:?}"
        );
        assert!(text.ends_with(&format!("--ro-bind-fd\0{}\0/workspace/a/.vscode\0", fds[1])));
        // Close-on-exec until the launch clears it in `pre_exec`.
        for fd in fds {
            // SAFETY: the descriptor is open and owned by `mounts`.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
    }

    #[test]
    fn an_object_replaced_after_the_scan_refuses() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let object = object_of(dir.path(), ".git", Class::Repository);
        let plan = LaunchPlan {
            objects: vec![object],
            ..Default::default()
        };
        let root = root_fd(dir.path());
        // The folder is swapped for another one (new inode).
        std::fs::rename(dir.path().join(".git"), dir.path().join("old")).unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let limit = FakeLimit {
            soft: 4096.into(),
            hard: 4096,
        };
        let error = match build_with(root.as_fd(), &plan, true, &limit) {
            Err(error) => error,
            Ok(_) => panic!("a swapped object must refuse"),
        };
        assert_eq!(error.code, "sandbox_scan_unsafe");
        assert!(
            error.message.contains("changed since the scan"),
            "{}",
            error.message
        );
    }

    #[test]
    fn an_object_replaced_between_the_real_scan_and_the_mounts_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(canonical.join(".git")).unwrap();
        std::fs::write(canonical.join(".env"), "x").unwrap();
        let root = std::fs::File::open(&canonical).unwrap();
        let mut settings = Settings::at(canonical.join("../store-unused"));
        settings.hard_dirs = Some(Vec::new());
        let outcome = settings.scan(root.as_fd(), &canonical, &[]).unwrap();
        assert!(outcome.plan.objects.iter().any(|o| o.path == ".git"));
        // Unchanged: the mounts are built (a mask and a pinned descriptor).
        let mounts = build_mounts(root.as_fd(), &outcome.plan, true).unwrap();
        assert_eq!(mounts.raw_fds().len(), 1);
        // Swapped after the scan: refused.
        std::fs::rename(canonical.join(".git"), canonical.join("old")).unwrap();
        std::fs::create_dir(canonical.join(".git")).unwrap();
        let error = match build_mounts(root.as_fd(), &outcome.plan, true) {
            Err(error) => error,
            Ok(_) => panic!("a swapped object must refuse"),
        };
        assert_eq!(error.code, "sandbox_scan_unsafe");
    }

    #[test]
    fn a_link_in_the_place_of_an_object_refuses_and_is_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::fs::create_dir(dir.path().join("elsewhere")).unwrap();
        let object = object_of(dir.path(), ".git", Class::Repository);
        let plan = LaunchPlan {
            objects: vec![object],
            ..Default::default()
        };
        let root = root_fd(dir.path());
        std::fs::remove_dir(dir.path().join(".git")).unwrap();
        std::os::unix::fs::symlink("elsewhere", dir.path().join(".git")).unwrap();
        let limit = FakeLimit {
            soft: 4096.into(),
            hard: 4096,
        };
        let error = match build_with(root.as_fd(), &plan, true, &limit) {
            Err(error) => error,
            Ok(_) => panic!("a link must refuse"),
        };
        assert_eq!(error.code, "sandbox_scan_unsafe");
        // A link in the middle of the path is not followed either.
        std::fs::create_dir_all(dir.path().join("elsewhere/.vscode")).unwrap();
        let mut deep = object_of(dir.path(), "elsewhere/.vscode", Class::AutoRun);
        deep.path = "viaLink/.vscode".to_owned();
        std::os::unix::fs::symlink("elsewhere", dir.path().join("viaLink")).unwrap();
        let plan = LaunchPlan {
            objects: vec![deep],
            ..Default::default()
        };
        assert_eq!(
            match build_with(root.as_fd(), &plan, true, &limit) {
                Err(error) => error.code,
                Ok(_) => panic!("a link in the path must refuse"),
            },
            "sandbox_scan_unsafe"
        );
    }

    #[test]
    fn masks_and_the_root_need_no_descriptor_but_the_root_can_be_bound() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "x").unwrap();
        let plan = LaunchPlan {
            objects: vec![object_of(dir.path(), ".env", Class::Secret)],
            ..Default::default()
        };
        let root = root_fd(dir.path());
        let limit = FakeLimit {
            soft: 4096.into(),
            hard: 4096,
        };
        let mounts = build_with(root.as_fd(), &plan, true, &limit).unwrap();
        assert!(mounts.raw_fds().is_empty());
        assert_eq!(mounts.args(), b"--ro-bind\0/dev/null\0/workspace/.env\0");
        // A bare-repository root is bound as `/workspace` itself.
        let meta = std::fs::metadata(dir.path()).unwrap();
        let mut bare = object_of(dir.path(), ".env", Class::Repository);
        bare.path = ".".to_owned();
        bare.kind = ObjectKind::Dir;
        bare.dev = meta.dev();
        bare.ino = meta.ino();
        let plan = LaunchPlan {
            extra_repository: vec![bare],
            ..Default::default()
        };
        let mounts = build_with(root.as_fd(), &plan, true, &limit).unwrap();
        assert_eq!(mounts.raw_fds().len(), 1);
        assert!(
            String::from_utf8(mounts.args().to_vec())
                .unwrap()
                .ends_with("\0/workspace\0")
        );
    }

    #[test]
    fn the_root_path_comes_from_the_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let file = std::fs::File::open(&canonical).unwrap();
        assert_eq!(root_path(&file).unwrap(), canonical);
    }

    #[test]
    fn a_report_that_could_not_run_is_a_pending_check_in_both_result_shapes() {
        let report = pending_report("why");
        let error = merge(
            Err(WorkerError::new("sandbox_unavailable", "failed")),
            report.clone(),
        )
        .unwrap_err();
        assert!(
            error.message.contains("could not complete (why)"),
            "{}",
            error.message
        );
        assert!(error.message.contains("ww sandbox review"));
        let output = ProcessOutput {
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            cancelled: false,
            timed_out: false,
            observations: Default::default(),
            network: None,
            attachment_notes: Vec::new(),
        };
        let merged = merge(Ok(output), report).unwrap();
        assert_eq!(merged.attachment_notes.len(), 1);
        assert!(merged.attachment_notes[0].contains("pending"));
    }

    fn plain_output() -> ProcessOutput {
        ProcessOutput {
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            cancelled: false,
            timed_out: false,
            observations: Default::default(),
            network: None,
            attachment_notes: Vec::new(),
        }
    }

    /// A guard of a writable run in a fresh workspace, with the store settings of the test.
    async fn guarded_run(
        canonical: &std::path::Path,
        store: &std::path::Path,
    ) -> std::result::Result<(Reviewed, std::fs::File), WorkerError> {
        let root = std::fs::File::open(canonical).unwrap();
        let mut settings = Settings::at(store);
        settings.hard_dirs = Some(Vec::new());
        let (_plan, guard) =
            review_guard::begin(settings, root.as_fd(), canonical.to_owned(), true, true).await?;
        Ok((
            Reviewed {
                guard: Some(Arc::new(Mutex::new(guard))),
                mounts: Mounts::default(),
            },
            root,
        ))
    }

    #[tokio::test]
    async fn an_unconfirmed_cleanup_finishes_in_the_background_and_frees_the_folder() {
        let base = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(base.path()).unwrap();
        let workspace = canonical.join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let store = canonical.join("store");
        // A scope that still holds a process, as the tree backend's teardown test fakes it.
        let scope = canonical.join("scope");
        std::fs::create_dir(&scope).unwrap();
        std::fs::write(scope.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        let (reviewed, _root) = guarded_run(&workspace, &store).await.unwrap();
        let output = reviewed
            .conclude(
                Ok(plain_output()),
                Ended::Waiting(super::super::linux_tree::scope_empty(scope.clone())),
            )
            .await
            .unwrap();
        // The note says what really happens next (design 15.3).
        assert_eq!(output.attachment_notes.len(), 1, "{output:?}");
        assert!(
            output.attachment_notes[0].contains(
                "the check runs once the remaining processes are gone; if ww exits first, at \
                 the next sandboxed command in this folder"
            ),
            "{}",
            output.attachment_notes[0]
        );
        // While the scope is populated the folder is busy for this very process.
        let busy = guarded_run(&workspace, &store).await.err().unwrap();
        assert_eq!(busy.code, "sandbox_busy", "{busy:?}");
        // Once the scope has emptied the background task runs the check and releases the
        // run file: the same process launches again without restarting.
        std::fs::write(scope.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let again = loop {
            match guarded_run(&workspace, &store).await {
                Ok(again) => break again,
                Err(error) => {
                    assert_eq!(error.code, "sandbox_busy", "{error:?}");
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the folder stayed busy after the scope emptied"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        };
        let finished = again.0.conclude(Ok(plain_output()), Ended::Confirmed).await;
        assert!(finished.unwrap().attachment_notes.is_empty());
    }

    #[tokio::test]
    async fn a_confirmed_cleanup_checks_at_once_and_a_dropped_run_leaves_an_orphan() {
        let base = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(base.path()).unwrap();
        let workspace = canonical.join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let store = canonical.join("store");
        let (reviewed, _root) = guarded_run(&workspace, &store).await.unwrap();
        let output = reviewed
            .conclude(Ok(plain_output()), Ended::Confirmed)
            .await
            .unwrap();
        assert!(output.attachment_notes.is_empty(), "{output:?}");
        // A run that is dropped (no `conclude`) keeps its run file, unlocked (design 15.2).
        let (dropped, _root) = guarded_run(&workspace, &store).await.unwrap();
        drop(dropped);
        let runs = std::fs::read_dir(&store)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".run-"))
            .count();
        assert_eq!(runs, 1, "the dropped run leaves its run file");
    }
}
