//! The review guard around one launch on both macOS backends (design P, 10.2, 10.4 and 11).
//!
//! Order of a launch: the backend's own liveness check (the tree backend's
//! `ensure_workspace_free`), then [`begin`] (claims the runs whose check never happened, scans
//! the workspace, refuses on findings or a pending check), then the protection parameters of
//! the plan (done inside `begin`, so a plan that does not fit refuses before anything starts),
//! then the exec size check with the real argument list and environment, then the spawn.
//!
//! [`Reviewed::conclude`] runs on EVERY path after a successful `begin` (success, error,
//! timeout, cancellation, spawn failure): it runs the post-run check. A successful run carries
//! the notes of the check in `attachment_notes`; a failed run carries the count of new
//! findings and the hint `ww sandbox review` in its error (M5), because the notes do not reach
//! the user on that path.
//!
//! Both `begin` and `conclude` can block up to the lock wait of the store (30 s) plus the walk
//! time, on a blocking thread. Cancellation therefore waits for the check as well: the run is
//! ended first, then the check runs, then the result is returned.
use super::protect;
use crate::core::{Result, WorkerError};
use crate::runtime::launch_scan::LaunchPlan;
use crate::runtime::review_guard::{
    self, FinishReport, PendingWhy, RunGuard, Settings, with_review_hint,
};
use crate::runtime::review_store::ProcStamp;
use crate::runtime::{ProcessOutput, Sandbox};
use std::fs::File;
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The review settings of this sandbox: the private store of the doctor and setup probe, the
/// injected store folder (tests only), or the store of the current user (design 14.2).
pub(in crate::runtime) fn settings(sandbox: &Sandbox) -> Result<Settings> {
    if let Some(dir) = review_guard::private_store() {
        return Ok(Settings::at(dir));
    }
    #[cfg(feature = "test-support")]
    match &sandbox.native.review_store {
        #[cfg(test)]
        Some(dir) if test_hooks::lookup(dir).is_some() => {
            let mut settings = Settings::at(dir);
            settings.hook = test_hooks::lookup(dir);
            return Ok(settings);
        }
        Some(dir) => return Ok(Settings::at(dir)),
        None => {}
    }
    let _ = sandbox;
    Settings::standard()
}

/// The run guard and the report of its check, shared between the launch (`Reviewed`) and, on the
/// tree backend, the job's cleanup (design 13.2). The guard is never lost: it stays in the slot
/// when a blocking task fails, and `conclude` handles an empty slot (design 13.5 M1).
pub(in crate::runtime) struct ReviewSlot {
    guard: Mutex<Option<RunGuard>>,
    report: Mutex<Option<FinishReport>>,
    /// The cleanup of the job owns the check from now on (tree backend).
    handed: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl ReviewSlot {
    pub(in crate::runtime) fn new(guard: RunGuard) -> Arc<Self> {
        Arc::new(Self {
            guard: Mutex::new(Some(guard)),
            report: Mutex::new(None),
            handed: AtomicBool::new(false),
        })
    }

    #[cfg(test)]
    pub(in crate::runtime) fn empty() -> Arc<Self> {
        Arc::new(Self {
            guard: Mutex::new(None),
            report: Mutex::new(None),
            handed: AtomicBool::new(false),
        })
    }

    /// Records processes of the run in the run file (blocking). The guard stays in the slot.
    pub(in crate::runtime) fn record_blocking(&self, stamps: &[ProcStamp]) -> Result<()> {
        match lock(&self.guard).as_mut() {
            Some(guard) => guard.record_processes(stamps),
            None => Err(WorkerError::new(
                "sandbox_review_store_unusable",
                "The run guard is not available to record the processes",
            )),
        }
    }

    /// The post-run check, once (blocking); the report waits for `conclude`. A failure inside
    /// the check becomes a pending report, never a panic.
    pub(in crate::runtime) fn finish_blocking(&self) {
        let Some(guard) = lock(&self.guard).take() else {
            return;
        };
        let report =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| guard.finish_blocking()))
                .unwrap_or_else(|_| lost_report("the check failed unexpectedly"));
        *lock(&self.report) = Some(report);
    }

    /// The report of a check that ran in the cleanup; `None` while it has not.
    pub(in crate::runtime) fn take_report(&self) -> Option<FinishReport> {
        lock(&self.report).take()
    }
}

/// The report of a check that did not run or did not finish: pending, with the reason.
fn lost_report(why: &str) -> FinishReport {
    FinishReport {
        notes: vec![format!(
            "the post-run check did not run ({why}); `ww sandbox review` settles it"
        )],
        new_findings: 0,
        open_findings: None,
        check_pending: true,
        pending_why: Some(PendingWhy::Incomplete(why.to_owned())),
    }
}

/// Test seam: a hook per store folder, so a test can fail a step of the guard of its own run.
#[cfg(test)]
pub(in crate::runtime) mod test_hooks {
    use crate::runtime::review_store::Hook;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static HOOKS: Mutex<Vec<(PathBuf, Hook)>> = Mutex::new(Vec::new());

    pub fn install(dir: &Path, hook: Hook) {
        HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((dir.to_owned(), hook));
    }

    pub fn lookup(dir: &Path) -> Option<Hook> {
        HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(d, _)| d == dir)
            .map(|(_, h)| h.clone())
    }
}

/// A launch that passed the guard. Call [`Reviewed::conclude`] when the run is over, on every
/// path.
pub(in crate::runtime) struct Reviewed {
    slot: Arc<ReviewSlot>,
    /// What the launch protects (the review's own, current plan).
    pub(in crate::runtime) plan: LaunchPlan,
    /// `WORKSPACE_RE` and the slots of the plan, ready for `-D`.
    pub(in crate::runtime) params: Vec<(String, String)>,
}

/// Starts the guarded run: `begin` from a blocking thread, then the protection parameters. A
/// refusal of `begin` is returned unchanged (`sandbox_review_required`, `sandbox_busy`, scan
/// errors, the pending-check sentence); a plan that does not fit ends the run at once.
pub(in crate::runtime) async fn begin(
    sandbox: &Sandbox,
    root: &File,
    root_path: &Path,
    writable: bool,
) -> Result<Reviewed> {
    let settings = settings(sandbox)?;
    let (plan, guard) = review_guard::begin(
        settings,
        root.as_fd(),
        root_path.to_owned(),
        writable,
        false,
    )
    .await?;
    match protect::launch_params(&plan, root_path) {
        Ok(params) => Ok(Reviewed {
            slot: ReviewSlot::new(guard),
            plan,
            params,
        }),
        Err(error) => {
            let report = guard.finish().await;
            Err(with_review_hint(error, &report))
        }
    }
}

impl Reviewed {
    /// A reviewed launch around a slot (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn with_slot(slot: Arc<ReviewSlot>) -> Self {
        Self {
            slot,
            plan: LaunchPlan::default(),
            params: Vec::new(),
        }
    }

    /// Records the processes of the run that can outlive this one (design 11.4). The caller
    /// ends the run when this fails: without the record the guarantee cannot be given. The guard
    /// stays in its slot whatever happens to the blocking task.
    pub(in crate::runtime) async fn record_processes(&self, stamps: Vec<ProcStamp>) -> Result<()> {
        let slot = self.slot.clone();
        tokio::task::spawn_blocking(move || slot.record_blocking(&stamps))
            .await
            .map_err(|_| {
                WorkerError::new(
                    "sandbox_review_store_unusable",
                    "The process record did not finish",
                )
            })?
    }

    /// Hands the check to the job's cleanup (tree backend): from now on it runs once the
    /// cleanup is confirmed, and `conclude` only collects the report.
    pub(in crate::runtime) fn hand_over(&self) -> Arc<ReviewSlot> {
        self.slot.handed.store(true, Ordering::SeqCst);
        self.slot.clone()
    }

    /// The post-run check. See the module comment: call it on every path.
    pub(in crate::runtime) async fn conclude(
        self,
        result: Result<ProcessOutput>,
    ) -> Result<ProcessOutput> {
        let report = if self.slot.handed.load(Ordering::SeqCst) {
            // The cleanup runs the check once it is confirmed; until then it is pending.
            self.slot
                .take_report()
                .unwrap_or_else(|| lost_report("it runs when the cleanup of the run is confirmed"))
        } else {
            let guard = lock(&self.slot.guard).take();
            match guard {
                Some(guard) => guard.finish().await,
                None => lost_report("its guard is not available"),
            }
        };
        merge(result, report)
    }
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
#[path = "macos_review_tests.rs"]
mod tests;
