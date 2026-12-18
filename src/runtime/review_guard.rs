//! Launch guard and post-run check of the macOS and Linux sandboxes (design P, section 10.4 and
//! 11).
//!
//! [`begin`] runs before a sandboxed command starts. It claims the run files of earlier runs of
//! the same folder whose check never happened (orphans, and pending checks), scans the
//! workspace once, compares every claimed run file with that walk, refuses a workspace that has
//! findings or a pending check (`sandbox_review_required`) and otherwise records the baseline of
//! the new run in a locked run file, built from the same walk. The returned [`RunGuard`] holds
//! that lock for the whole run; `finish` walks the workspace again, compares it with the
//! baseline, stores what it found and removes the run file once the findings are stored. A
//! check that cannot complete keeps the run file as a pending check. Backends call `finish` on
//! EVERY path (success, failure, timeout, cancel, teardown); dropping a guard never walks and
//! never blocks, it only closes the descriptors, so the run file stays as an orphan for the next
//! `begin` or `ww sandbox review`.
//!
//! A run file is removed only after the record that carries its findings is stored (design
//! 11.3). All of it blocks. `begin` and `RunGuard::finish` are `async` wrappers around
//! `spawn_blocking`; the `_blocking` functions are for threads that may block.
use crate::core::{Result, WorkerError};
use crate::runtime::attach_notes::sanitize_full;
use crate::runtime::launch_scan::{self, LaunchPlan, OwnedRecord, ScanLimits, ScanOutcome, fstat};
use crate::runtime::review_check::Verdict;
use crate::runtime::review_check::{Fresh, compare, judge_run, kind_name};
use crate::runtime::review_store::{
    Claimed, Draft, FlockFd, Key, LOCK_WAIT, Loaded, Locked, Overlap, Probe, ProcStamp, RootId,
    RunFile, SCHEMA, Store, default_store_dir, now_secs,
};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where the store is, what the scan may spend and what the tests inject.
#[derive(Clone, Debug)]
pub struct Settings {
    pub store_dir: PathBuf,
    pub limits: ScanLimits,
    /// The hard directories the scan refuses (`None`: those of the current user).
    pub hard_dirs: Option<Vec<PathBuf>>,
    pub lock_wait: Duration,
    /// The user the store must belong to (`None`: the effective user).
    pub store_uid: Option<u32>,
    /// Test seam (see `review_store::Hook`).
    #[cfg(test)]
    pub hook: Option<crate::runtime::review_store::Hook>,
}

impl Settings {
    /// The default store folder of the current user and the default scan limits.
    pub fn standard() -> Result<Self> {
        Ok(Self::at(default_store_dir()?))
    }

    /// A store at `dir` with the default limits.
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self {
            store_dir: dir.into(),
            limits: ScanLimits::default(),
            hard_dirs: None,
            lock_wait: LOCK_WAIT,
            store_uid: None,
            #[cfg(test)]
            hook: None,
        }
    }

    fn uid(&self) -> u32 {
        self.store_uid.unwrap_or_else(launch_scan::effective_uid)
    }

    /// Opens the store, creating it when it is missing (a launch or a review change needs it).
    pub fn open_store(&self) -> Result<Store> {
        #[allow(unused_mut)]
        let mut store = Store::open_as(&self.store_dir, self.uid(), self.lock_wait)?;
        #[cfg(test)]
        store.set_hook(self.hook.clone());
        Ok(store)
    }

    /// Opens the store only when it exists: nothing is created and no mode is changed. `None`
    /// when there is no store (listing, dry runs and the project-metadata gate use this).
    pub fn open_existing_store(&self) -> Result<Option<Store>> {
        #[allow(unused_mut)]
        let mut store = Store::open_existing_as(&self.store_dir, self.uid(), self.lock_wait)?;
        #[cfg(test)]
        if let Some(store) = store.as_mut() {
            store.set_hook(self.hook.clone());
        }
        Ok(store)
    }

    /// What the store folder is: missing, empty, damaged (no lock file) or a store.
    pub fn dir_state(&self) -> Result<crate::runtime::review_store::DirState> {
        crate::runtime::review_store::dir_state(&self.store_dir, self.uid())
    }

    /// The scan of one workspace with these settings.
    pub fn scan(
        &self,
        root: BorrowedFd<'_>,
        root_path: &Path,
        owned: &[OwnedRecord],
    ) -> Result<ScanOutcome> {
        #[cfg(test)]
        crate::runtime::review_store::seam::walked();
        match &self.hard_dirs {
            Some(dirs) => launch_scan::scan_with(root, root_path, self.limits, owned, dirs, None),
            None => launch_scan::scan(root, root_path, self.limits, owned),
        }
    }

    /// Calls the test seam, if any, at a named point.
    #[cfg(test)]
    pub(crate) fn fire(&self, point: &str) -> Option<String> {
        self.hook.as_ref().and_then(|h| (h.0)(point))
    }
}

fn scan_unstable() -> WorkerError {
    WorkerError::new(
        "sandbox_scan_unsafe",
        "The workspace cannot be verified completely: the review store changed while the \
         workspace was scanned; run the command again",
    )
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

/// The one sentence a refusal adds while the check of an earlier run is pending.
const PENDING_SENTENCE: &str =
    "The check of an earlier run in this workspace stays pending until it can complete.";

fn review_required(findings: usize, pending: usize) -> WorkerError {
    let waiting = format!(
        "{findings} finding{} of the post-run check of this workspace {} waiting for review",
        plural(findings),
        if findings == 1 { "is" } else { "are" },
    );
    let stuck = format!(
        "the post-run check of {pending} earlier run{} in this workspace cannot complete because \
         {} cannot be read",
        plural(pending),
        if pending == 1 {
            "its baseline"
        } else {
            "their baselines"
        },
    );
    let what = match (findings > 0, pending > 0) {
        (true, true) => format!("{waiting}, and {stuck}"),
        (true, false) => waiting,
        _ => {
            let mut text = stuck;
            text[..1].make_ascii_uppercase();
            text
        }
    };
    WorkerError::new(
        "sandbox_review_required",
        format!(
            "{what}, so no sandboxed command was started. Run `ww sandbox review` to look at \
             what it lists and accept what you keep."
        ),
    )
}

fn busy() -> WorkerError {
    WorkerError::new(
        "sandbox_busy",
        "A sandboxed command is running in this workspace (possibly from this process); wait for \
         it to finish and try again.",
    )
}

/// An earlier run of the workspace is being checked right now (design 12.1).
fn busy_claimed(workspace: &str) -> WorkerError {
    WorkerError::new(
        "sandbox_busy",
        format!(
            "A werkWorker process (possibly this one) is checking an earlier run in {}; try again \
             when it is done.",
            sanitize_full(workspace)
        ),
    )
}

/// The refusal for data of workspaces that overlap this one (design 12.6).
fn overlap_required(overlap: &Overlap) -> WorkerError {
    let mut parts = Vec::new();
    for (workspace, count) in &overlap.findings {
        parts.push(format!(
            "{count} finding{} in the overlapping workspace {}",
            plural(*count),
            sanitize_full(workspace)
        ));
    }
    for workspace in &overlap.pending {
        parts.push(format!(
            "a check of an earlier run that cannot complete in the overlapping workspace {}",
            sanitize_full(workspace)
        ));
    }
    WorkerError::new(
        "sandbox_review_required",
        format!(
            "The post-run check left {} waiting for review, so no sandboxed command was started. \
             Run `ww sandbox review` to look at what it lists and accept what you keep.",
            parts.join(", and ")
        ),
    )
}

/// The error of a failed walk, with the sentence about the check that stays pending.
fn with_pending_sentence(error: WorkerError, pending: bool) -> WorkerError {
    if !pending {
        return error;
    }
    WorkerError {
        message: format!("{} {PENDING_SENTENCE}", error.message.trim_end()),
        ..error
    }
}

/// What `finish` reports (design 11.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FinishReport {
    /// Findings first, then notes; each line sanitized with `sanitize_full`.
    pub notes: Vec<String>,
    /// Findings of this run that were not stored before.
    pub new_findings: usize,
    /// All open findings of the workspace after the update; `None` when the store failed.
    pub open_findings: Option<usize>,
    /// The check could not complete (or its result could not be stored): the run file stays
    /// as a pending check that the next launch or `ww sandbox review` repeats.
    pub check_pending: bool,
    /// Why the check is pending (design 12.7); `None` when it is not.
    pub pending_why: Option<PendingWhy>,
}

/// Why a check stays pending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingWhy {
    /// The comparison could not complete.
    Incomplete(String),
    /// The comparison completed, but its findings could not be stored.
    NotStored(String),
}

/// Appends what the post-run check found to the message of a failed run: `attachment_notes` do
/// not reach the user on the error path (M5). Sentences are joined with ". ".
pub fn with_review_hint(error: WorkerError, report: &FinishReport) -> WorkerError {
    let mut sentences = Vec::new();
    if report.new_findings > 0 {
        sentences.push(format!(
            "The post-run check of this run found {} new finding{}",
            report.new_findings,
            plural(report.new_findings)
        ));
    }
    if let Some(open) = report.open_findings
        && open > 0
        && open != report.new_findings
    {
        sentences.push(format!(
            "{open} finding{} of this workspace {} waiting for review",
            plural(open),
            if open == 1 { "is" } else { "are" }
        ));
    }
    if report.check_pending {
        sentences.push(match &report.pending_why {
            Some(PendingWhy::Incomplete(why)) => format!(
                "The post-run check of this run could not complete ({}) and stays pending",
                sanitize_full(why)
            ),
            Some(PendingWhy::NotStored(why)) => format!(
                "The post-run check of this run completed, but its findings could not be stored \
                 ({}); it stays pending until they can be",
                sanitize_full(why)
            ),
            None => {
                "The post-run check of this run could not complete and stays pending".to_owned()
            }
        });
    }
    if sentences.is_empty() {
        return error;
    }
    sentences.push("Run `ww sandbox review` to look at them".to_owned());
    WorkerError {
        message: format!(
            "{}. {}.",
            error.message.trim_end().trim_end_matches('.'),
            sentences.join(". ")
        ),
        ..error
    }
}

tokio::task_local! {
    /// The private store of the doctor and setup probe (design 14.2, D-impl-98).
    static PRIVATE_STORE: PathBuf;
}

/// Runs `work` with the guard of every sandboxed launch inside it using the store at `dir`
/// instead of the user's. Only the doctor and setup probe does this (D-impl-92): there is no
/// public way to give the guard and the project gate different stores. The route follows the
/// task of `work` (the launch's `begin` runs inline in it), not tasks that it spawns.
pub(crate) async fn with_private_store<F: std::future::Future>(dir: PathBuf, work: F) -> F::Output {
    PRIVATE_STORE.scope(dir, work).await
}

/// The store of the enclosing [`with_private_store`], if any.
pub(crate) fn private_store() -> Option<PathBuf> {
    PRIVATE_STORE.try_with(Clone::clone).ok()
}

/// Starts a guarded run in the workspace: see [`begin_blocking`]. Async wrapper; the
/// descriptor is duplicated for the blocking thread.
pub async fn begin(
    settings: Settings,
    root: BorrowedFd<'_>,
    root_path: PathBuf,
    writable: bool,
    exclusive: bool,
) -> Result<(LaunchPlan, RunGuard)> {
    let root = root.try_clone_to_owned().map_err(|e| {
        WorkerError::new(
            "sandbox_scan_unsafe",
            format!("The workspace descriptor cannot be used ({e})"),
        )
    })?;
    tokio::task::spawn_blocking(move || {
        begin_blocking(&settings, root.as_fd(), &root_path, writable, exclusive)
    })
    .await
    .map_err(|e| {
        WorkerError::new(
            "sandbox_scan_unsafe",
            format!("The workspace check did not finish ({e})"),
        )
    })?
}

/// What one launch attempt works with.
struct Launch<'a> {
    store: &'a Store,
    root: BorrowedFd<'a>,
    root_path: &'a Path,
    key: &'a Key,
    workspace: &'a str,
    writable: bool,
    exclusive: bool,
}

/// The launch guard: claim, scan, orphans and pending checks, refusal on findings, baseline of
/// the new run.
///
/// The caller's liveness check of its backend (`ensure_workspace_free` on the macOS tree
/// backend and its counterparts elsewhere) must run BEFORE this: an orphan is only an orphan
/// when nothing of its run is alive any more.
///
/// `exclusive`: this run wants the workspace to itself. It is refused with `sandbox_busy` while
/// any run is live in the same workspace (also a nested one), and a run that is not exclusive
/// is refused while an exclusive one is live (design 11.4).
pub fn begin_blocking(
    settings: &Settings,
    root: BorrowedFd<'_>,
    root_path: &Path,
    writable: bool,
    exclusive: bool,
) -> Result<(LaunchPlan, RunGuard)> {
    // The records name the workspace as text. A path that is not valid UTF-8 (Linux only; APFS
    // names always are) would be stored in a changed form and could not be found again, so it
    // is refused before anything is stored: a documented limit (design 14.3 item 7).
    let Some(workspace) = root_path.to_str().map(str::to_owned) else {
        return Err(WorkerError::new(
            "sandbox_scan_unsafe",
            format!(
                "The workspace path {} is not valid UTF-8, so the post-run check cannot record it; \
                 move the workspace to a folder whose path is valid UTF-8",
                sanitize_full(&root_path.to_string_lossy())
            ),
        ));
    };
    let store = settings.open_store()?;
    let stat = fstat(root.as_raw_fd()).map_err(|e| {
        WorkerError::new(
            "sandbox_scan_unsafe",
            format!("The workspace cannot be examined ({e})"),
        )
    })?;
    let key = Key::new(root_path, RootId::of(&stat));
    for _ in 0..3 {
        // 1. Claim the run files of this folder, and take the owned records, under a short
        //    lock. The claim keeps their locks while the walk runs (and a claim file shows it
        //    to everybody else): what dies later is not compared against a walk that is older
        //    than its death (design 11.3, 12.1).
        let (owned, claimed) = {
            let locked = store.lock()?;
            let ws = locked.gather(&key, &workspace)?;
            let claimed = locked.claim(&|p| key.same_identity(&p.key))?;
            (ws.record.owned, claimed)
        };
        // 2. One walk serves the comparisons and the baseline of this run.
        let outcome = match settings.scan(root, root_path, &owned) {
            Ok(outcome) => outcome,
            Err(error) => {
                let pending = !claimed.is_empty();
                if pending {
                    part_a_only(&store, &key, &workspace, root, claimed, &error);
                }
                return Err(with_pending_sentence(error, pending));
            }
        };
        #[cfg(test)]
        settings.fire("after_walk");
        let launch = Launch {
            store: &store,
            root,
            root_path,
            key: &key,
            workspace: &workspace,
            writable,
            exclusive,
        };
        let matched_owned = outcome.matched_owned.clone();
        if let Some((name, fd, plan, run)) = locked_part(&launch, claimed, &owned, outcome)? {
            let guard = RunGuard {
                settings: settings.clone(),
                store,
                root_fd: root
                    .try_clone_to_owned()
                    .map_err(|e| WorkerError::new("sandbox_scan_unsafe", e.to_string()))?,
                root_path: root_path.to_owned(),
                key,
                workspace,
                run_name: name,
                _run_fd: fd,
                baseline: plan.clone(),
                owned,
                matched_owned,
                run,
            };
            return Ok((plan, guard));
        }
    }
    Err(scan_unstable())
}

/// The own walk failed while run files of earlier runs are claimed: part (a) of their
/// comparison still runs (the root is open with the right identity), its findings are committed
/// under the lock, the run files stay, and the claims are released (design 12.7).
fn part_a_only(
    store: &Store,
    key: &Key,
    workspace: &str,
    root: BorrowedFd<'_>,
    claimed: Vec<Claimed>,
    why: &WorkerError,
) {
    let Ok(locked) = store.lock() else {
        return;
    };
    if let Ok(mut ws) = locked.gather(key, workspace) {
        for c in &claimed {
            let verdict = judge_run(&c.run, Fresh::Open(root.as_raw_fd(), Err(&why.message)));
            ws.add_findings(&verdict.findings);
        }
        // Whatever cannot be stored now is found again by the next comparison: the run files
        // stay either way.
        let _ = ws.commit(&locked);
    }
    for c in claimed {
        let _ = locked.release(c, false);
    }
}

type Started = (String, FlockFd, LaunchPlan, RunFile);

/// Whether a live run of another (or the same) workspace stands in the way of this launch.
fn conflicts(launch: &Launch<'_>, other_key: &Key, other: &Loaded<RunFile>) -> bool {
    match other {
        Loaded::Ok(run) => {
            let same_workspace = run.root == launch.key.root
                || Path::new(&run.workspace).starts_with(launch.root_path)
                || launch.root_path.starts_with(&run.workspace);
            same_workspace && (launch.exclusive || run.exclusive)
        }
        // A live run whose baseline cannot be read counts as exclusive when it may be this
        // workspace (fail closed).
        _ => launch.key.same_identity(other_key) || launch.key.hash == other_key.hash,
    }
}

/// Steps 3 to 8 of `begin` under the store lock, then the release of the claims;
/// `None` when the store changed since the claim and the walk (retry).
fn locked_part(
    launch: &Launch<'_>,
    claimed: Vec<Claimed>,
    owned: &[OwnedRecord],
    outcome: ScanOutcome,
) -> Result<Option<Started>> {
    let locked = launch.store.lock()?;
    let result = locked_steps(launch, &locked, &claimed, owned, outcome);
    // Under the lock: unlink the claim files, then drop the descriptors. The run files that
    // were settled are gone already.
    for c in claimed {
        let _ = locked.release(c, false);
    }
    result
}

fn locked_steps(
    launch: &Launch<'_>,
    locked: &Locked<'_>,
    claimed: &[Claimed],
    owned: &[OwnedRecord],
    outcome: ScanOutcome,
) -> Result<Option<Started>> {
    let (store, key) = (launch.store, launch.key);
    locked.clean_temps()?;
    let mut ws = locked.gather(key, launch.workspace)?;
    if outcome
        .matched_owned
        .iter()
        .any(|m| !ws.record.owned.contains(m))
    {
        return Ok(None);
    }
    // 3. The other run files: a live one is counted; a claimed one of this folder is being
    //    checked by somebody else; one nobody holds that was not claimed died after the claim,
    //    so the walk is too old for it.
    let mut live: Vec<(Key, Loaded<RunFile>)> = Vec::new();
    let mut claimed_elsewhere: Option<String> = None;
    for parsed in locked.all_runs()? {
        if claimed.iter().any(|c| c.name == parsed.name) {
            continue;
        }
        match store.probe_run(locked, &parsed.name)? {
            Probe::Gone => {}
            Probe::Live(run) => live.push((parsed.key, run)),
            Probe::Claimed(run) => {
                if key.same_identity(&parsed.key) {
                    claimed_elsewhere.get_or_insert_with(|| match run {
                        Loaded::Ok(run) => run.workspace,
                        _ => launch.workspace.to_owned(),
                    });
                }
            }
            Probe::Orphan(_) | Probe::Broken(_) => {
                if key.same_identity(&parsed.key) {
                    return Ok(None);
                }
            }
        }
    }
    // 4. Compare the claimed run files with this walk (never creating owned records). A run
    //    file whose comparison cannot complete stays and blocks.
    let mut settled: Vec<&Claimed> = Vec::new();
    let mut pending = 0usize;
    for c in claimed {
        let verdict = judge_run(&c.run, Fresh::Open(launch.root.as_raw_fd(), Ok(&outcome)));
        ws.add_findings(&verdict.findings);
        if verdict.incomplete.is_none() {
            settled.push(c);
        } else {
            pending += 1;
        }
    }
    // Commit first; the run files go only after their findings are stored (design 11.3).
    if ws.commit(locked)?.is_stored() {
        for c in settled {
            store.remove_run_file(locked, &c.name)?;
        }
    }
    // 5. Somebody is checking an earlier run of this workspace (or one that overlaps it), and
    //    exclusive runs.
    if let Some(workspace) = claimed_elsewhere {
        return Err(busy_claimed(&workspace));
    }
    let overlap = locked.overlapping(key, launch.root_path)?;
    if let Some(workspace) = overlap.claimed.first() {
        return Err(busy_claimed(workspace));
    }
    if live.iter().any(|(k, run)| conflicts(launch, k, run)) {
        return Err(busy());
    }
    // 6. Another folder's open data at this path, and the pre-run findings of the scan, again at
    //    every launch while their cause remains.
    let foreign = locked.foreign(key, &ws.record.acknowledged)?;
    ws.sync_pointers(&foreign);
    let drafts: Vec<Draft> = outcome
        .findings
        .iter()
        .map(|f| Draft::new(&f.path, f.class, kind_name(f.kind), f.reason.clone()))
        .collect();
    ws.add_findings(&drafts);
    ws.commit(locked)?;
    // 7. Any finding, or a check that cannot complete, refuses the launch; so does data of an
    //    overlapping workspace (design 12.6).
    if ws.finding_count() > 0 || pending > 0 {
        return Err(review_required(ws.finding_count(), pending));
    }
    if overlap.needs_review() {
        return Err(overlap_required(&overlap));
    }
    // 8. The own run file, locked for the whole run, with the owned set the walk used.
    let run = RunFile {
        schema: SCHEMA,
        workspace: launch.workspace.to_owned(),
        root: key.root,
        pid: std::process::id(),
        writable: launch.writable,
        exclusive: launch.exclusive,
        started_at: now_secs(),
        owned: owned.to_vec(),
        plan: outcome.plan.clone(),
        processes: Vec::new(),
    };
    let (name, fd) = store.create_run_file(locked, key, &run)?;
    Ok(Some((name, fd, outcome.plan, run)))
}

/// One guarded run. See the module comment.
pub struct RunGuard {
    settings: Settings,
    store: Store,
    root_fd: OwnedFd,
    root_path: PathBuf,
    key: Key,
    workspace: String,
    run_name: String,
    /// Holds the lock of the run file for the whole run; unlocked explicitly, then closed,
    /// when the guard goes (design 16.1).
    _run_fd: FlockFd,
    baseline: LaunchPlan,
    /// The owned records the baseline walk used (the starting set of this run).
    owned: Vec<OwnedRecord>,
    /// The records of `owned` that matched an object when this run started (owned and
    /// unchanged). Only these can be refreshed after the run (design 13.1): a record that did
    /// not match was edited by the host, and a later run must not make that content owned.
    matched_owned: Vec<OwnedRecord>,
    /// The content of the run file as it was last written.
    run: RunFile,
}

/// What the store update of `finish` did.
struct Updated {
    added: usize,
    open: usize,
}

#[cfg(test)]
impl RunGuard {
    /// Drops the guard like a run whose process died and checks at once that its run file
    /// reads as an orphan. The guard unlocks the file explicitly, so a child that another test
    /// thread forks at that moment (it shares the open file description until its `exec`) does
    /// not keep the lock (design 16.1).
    pub(crate) fn abandon(self) -> String {
        let mut settings = self.settings.clone();
        settings.hook = None;
        let name = self.run_name.clone();
        drop(self);
        let store = settings.open_store().expect("the store opens");
        let locked = store.lock().expect("the store lock");
        match store.probe_run(&locked, &name).expect("probe") {
            Probe::Orphan(_) | Probe::Gone => name,
            Probe::Live(_) => panic!("the run file {name} still reads as live after its drop"),
            Probe::Claimed(_) => panic!("the run file {name} still reads as claimed"),
            Probe::Broken(_) => panic!("the run file {name} reads as broken"),
        }
    }
}

impl RunGuard {
    /// The name of the run file of this run (inside the store folder).
    pub fn run_file_name(&self) -> &str {
        &self.run_name
    }

    /// Records processes of this run that can outlive the launching process, so that a run
    /// whose host died stays live (not an orphan) while one of them exists (design 11.4,
    /// macOS single-process backend). The guard holds the lock of the run file, so the file is
    /// rewritten in place, under the store lock (readers never see a torn file): the new
    /// content is written over the old, the file is cut to its length and synced; the inode
    /// stays. Processes already recorded are kept; a process that is recorded twice counts once.
    pub fn record_processes(&mut self, processes: &[ProcStamp]) -> Result<()> {
        #[cfg(test)]
        if let Some(why) = self.settings.fire(&format!(
            "record_processes:{}",
            processes.first().map_or(0, |s| s.pid)
        )) {
            return Err(WorkerError::new("sandbox_review_store_unusable", why));
        }
        let mut run = self.run.clone();
        for stamp in processes {
            if !run.processes.contains(stamp) {
                run.processes.push(*stamp);
            }
        }
        if run.processes == self.run.processes {
            return Ok(());
        }
        let locked = self.store.lock()?;
        self.store
            .rewrite_run_file(&locked, &self.run_name, self._run_fd.as_fd(), &run)?;
        drop(locked);
        self.run = run;
        Ok(())
    }

    /// The post-run check. Call it on every path. Async wrapper around [`finish_blocking`].
    ///
    /// [`finish_blocking`]: RunGuard::finish_blocking
    pub async fn finish(self) -> FinishReport {
        match tokio::task::spawn_blocking(move || self.finish_blocking()).await {
            Ok(report) => report,
            Err(error) => FinishReport {
                notes: vec![sanitize_full(&format!(
                    "the post-run check did not finish ({error}); `ww sandbox review` settles it"
                ))],
                new_findings: 0,
                open_findings: None,
                check_pending: true,
                pending_why: Some(PendingWhy::Incomplete(format!(
                    "the check did not finish ({error})"
                ))),
            },
        }
    }

    /// The post-run check on the calling thread: walk, compare, store, and remove the run file
    /// once its findings are stored. A comparison that cannot complete keeps the run file (a
    /// pending check) and reports `check_pending`.
    pub fn finish_blocking(self) -> FinishReport {
        #[cfg(test)]
        let _ = self.settings.fire("finish");
        let current = self
            .settings
            .scan(self.root_fd.as_fd(), &self.root_path, &self.owned);
        let verdict = compare(
            self.root_fd.as_raw_fd(),
            &self.baseline,
            &self.owned,
            current.as_ref().map_err(|e| e.message.as_str()),
            true,
        );
        let matched: Vec<OwnedRecord> = current
            .as_ref()
            .map(|o| o.matched_owned.clone())
            .unwrap_or_default();
        // An owned file the sandbox rewrote in place keeps its identity and gets a new change
        // time, so the scan no longer matches its record. It stays owned: the record is
        // refreshed (the comparison itself skips it, because its identity is in the baseline
        // set). Without this the next run could not write the file any more (review minor 12).
        let mut verdict = verdict;
        // A read-only run cannot rewrite a file: a change during it is the host's (13.1).
        if verdict.incomplete.is_none()
            && self.run.writable
            && let Ok(outcome) = &current
        {
            for record in self.matched_owned.iter().filter(|o| !matched.contains(o)) {
                let same = outcome.plan.objects.iter().find(|x| {
                    x.class == crate::protected_paths::Class::Secret
                        && x.in_dependency_tree
                        && x.kind == launch_scan::ObjectKind::File
                        && x.path == record.path
                        && (x.dev, x.ino) == (record.dev, record.ino)
                });
                if let Some(object) = same {
                    verdict.new_owned.push(OwnedRecord {
                        path: object.path.clone(),
                        dev: object.dev,
                        ino: object.ino,
                        ctime_ns: object.ctime_ns,
                    });
                }
            }
        }
        let mut notes: Vec<String> = verdict
            .findings
            .iter()
            .map(|d| sanitize_full(&format!("{}: {} ({})", d.kind, d.path, d.reason)))
            .collect();
        if let Some(why) = &verdict.incomplete {
            notes.push(sanitize_full(&format!(
                "the post-run check could not complete ({why}); it stays pending, and the next \
                 sandboxed command or `ww sandbox review` repeats it"
            )));
        }
        notes.extend(verdict.notes.iter().map(|n| sanitize_full(n)));
        match self.store_update(&verdict, &matched) {
            Ok(updated) => FinishReport {
                notes,
                new_findings: updated.added,
                open_findings: Some(updated.open),
                check_pending: verdict.incomplete.is_some(),
                pending_why: verdict.incomplete.clone().map(PendingWhy::Incomplete),
            },
            Err(error) => {
                notes.push(sanitize_full(&format!(
                    "the review store could not be updated ({}); the run stays recorded and the \
                     next launch or `ww sandbox review` repeats the check",
                    error.message
                )));
                FinishReport {
                    notes,
                    new_findings: verdict.findings.len(),
                    open_findings: None,
                    check_pending: true,
                    pending_why: Some(match &verdict.incomplete {
                        Some(why) => PendingWhy::Incomplete(why.clone()),
                        None => PendingWhy::NotStored(error.message.clone()),
                    }),
                }
            }
        }
    }

    /// Store update under the store lock: merge findings and owned records, drop the stale
    /// owned records of this run's starting set, delete an empty record, and (for a complete
    /// check, after the record is stored) unlink the own run file while holding its lock.
    fn store_update(&self, verdict: &Verdict, matched: &[OwnedRecord]) -> Result<Updated> {
        let locked = self.store.lock()?;
        let mut ws = locked.gather(&self.key, &self.workspace)?;
        let added = ws.add_findings(&verdict.findings);
        let complete = verdict.incomplete.is_none();
        if complete {
            // Only a record this run started with can be judged stale by it; records that
            // other runs made since are none of its business (design 11.4). A record whose
            // file was rewritten in place is dropped here and comes back, refreshed, in
            // `verdict.new_owned` (see `finish_blocking`).
            let stale = |o: &OwnedRecord| self.owned.contains(o) && !matched.contains(o);
            ws.update_owned(&stale, &verdict.new_owned);
        }
        if !ws.commit(&locked)?.is_stored() {
            return Err(WorkerError::new(
                "sandbox_review_store_unusable",
                "The sandbox review store cannot be used: the record of this workspace cannot be \
                 read and was kept as it is, so these findings could not be stored",
            ));
        }
        if complete {
            // The run file goes while this process still holds its lock (`run_fd` is open).
            self.store.remove_run_file(&locked, &self.run_name)?;
        }
        Ok(Updated {
            added,
            open: ws.finding_count(),
        })
    }
}

#[cfg(test)]
#[path = "review_amend_tests.rs"]
mod amend_tests;
#[cfg(test)]
#[path = "review_claim_tests.rs"]
mod claim_tests;
#[cfg(test)]
#[path = "review_errno_tests.rs"]
mod errno_tests;

#[cfg(test)]
#[path = "review_fix_tests.rs"]
mod fix_tests;
#[cfg(test)]
#[path = "review_live_tests.rs"]
mod live_tests;
#[cfg(test)]
#[path = "review_nolock_tests.rs"]
mod nolock_tests;
#[cfg(test)]
#[path = "review_overlap_tests.rs"]
mod overlap_tests;
#[cfg(test)]
#[path = "review_place_tests.rs"]
mod place_tests;
#[cfg(test)]
#[path = "review_proc_tests.rs"]
mod proc_tests;
#[cfg(test)]
#[path = "review_rules_tests.rs"]
mod rules_tests;
#[cfg(test)]
#[path = "review_test_support.rs"]
pub(crate) mod test_support;
#[cfg(test)]
#[path = "review_tests.rs"]
mod tests;
