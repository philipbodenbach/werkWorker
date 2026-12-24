use super::*;
use crate::runtime::Workspace;

fn output() -> ProcessOutput {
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

#[tokio::test]
async fn conclude_without_a_guard_reports_the_check_as_pending_and_does_not_panic() {
    let reviewed = Reviewed::with_slot(ReviewSlot::empty());
    let ok = reviewed.conclude(Ok(output())).await.unwrap();
    assert!(
        ok.attachment_notes
            .iter()
            .any(|n| n.contains("did not run")),
        "{:?}",
        ok.attachment_notes
    );
    let reviewed = Reviewed::with_slot(ReviewSlot::empty());
    let error = reviewed
        .conclude(Err(WorkerError::new("sandbox_unavailable", "It failed")))
        .await
        .unwrap_err();
    assert_eq!(error.code, "sandbox_unavailable");
    assert!(error.message.contains("pending"), "{}", error.message);
}

#[tokio::test]
async fn a_handed_over_check_without_a_report_is_pending() {
    let slot = ReviewSlot::empty();
    let reviewed = Reviewed::with_slot(slot);
    let _ = reviewed.hand_over();
    let out = reviewed.conclude(Ok(output())).await.unwrap();
    assert!(
        out.attachment_notes
            .iter()
            .any(|n| n.contains("cleanup of the run is confirmed")),
        "{:?}",
        out.attachment_notes
    );
}

/// Review P3 M2: when `record_processes` fails, the run ends WITHOUT a panic and the supervisor
/// is reaped BEFORE the post-run check walks (the check would otherwise see a payload that is
/// still being killed). The step is failed by a hook of the guard; the hook of `finish`
/// observes whether the supervisor was reaped already (ECHILD).
#[tokio::test]
async fn a_failed_process_record_ends_the_run_and_reaps_before_the_check() {
    use crate::runtime::review_store::Hook;
    use std::sync::atomic::{AtomicI32, Ordering};
    let dir = tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let root = base.join("ws");
    std::fs::create_dir(&root).unwrap();
    let store = base.join("store");
    let supervisor = Arc::new(AtomicI32::new(0));
    let reaped = Arc::new(AtomicI32::new(0));
    let hook_supervisor = supervisor.clone();
    let hook_reaped = reaped.clone();
    test_hooks::install(
        &store,
        Hook(Arc::new(move |point: &str| {
            if let Some(pid) = point.strip_prefix("record_processes:") {
                hook_supervisor.store(pid.parse().unwrap_or(0), Ordering::SeqCst);
                return Some("injected record failure".to_owned());
            }
            if point == "finish" {
                let pid = hook_supervisor.load(Ordering::SeqCst);
                let mut status = 0;
                // SAFETY: waitpid on a pid number with a valid status pointer.
                let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                let gone = waited < 0
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD);
                hook_reaped.store(if gone { 1 } else { 2 }, Ordering::SeqCst);
            }
            None
        })),
    );
    let sandbox = Sandbox {
        native: crate::runtime::NativeSandboxConfig {
            macos_path_based_workspace: true,
            macos_system_task_access: true,
            review_store: Some(store),
            ..Default::default()
        },
        limits: crate::runtime::ProcessLimits {
            memory_bytes: 1024 * 1024 * 1024 * 1024,
            ..Default::default()
        },
        ..Default::default()
    };
    let workspace = Workspace::open(&root).await.unwrap();
    let error = sandbox
        .run(
            &workspace,
            true,
            &["/usr/bin/true".to_owned()],
            ".",
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .expect_err("the process record fails");
    assert_eq!(error.code, "sandbox_review_store_unusable", "{error:?}");
    assert!(
        supervisor.load(Ordering::SeqCst) > 0,
        "the record was tried"
    );
    assert_eq!(
        reaped.load(Ordering::SeqCst),
        1,
        "the supervisor must be reaped before the check starts"
    );
}
