//! The start gate of the Linux single profile with a real bubblewrap (design 16.3): the payload
//! starts as `/bin/sh /opt/ww-gate <argv...>` and the script is written only after the stamps of
//! the run are recorded. Every path that does not open the gate must leave the payload unrun
//! and return.
//!
//! These tests run only on Linux, in CI. Without a usable bubblewrap each prints `SKIP`; with
//! `REQUIRE_SANDBOX=1` that is a failure. Every run here injects its review store (next to the
//! workspace), so the state home of the user is never touched.
use super::linux_init::SinglePipes;
use super::linux_review::TEST_HOOK;
use super::linux_tree::{Report, read_report};
use super::review_store::Hook;
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

fn required() -> bool {
    std::env::var_os("REQUIRE_SANDBOX").is_some()
}

fn bubblewrap() -> PathBuf {
    std::env::var_os("WERK_WORKER_BWRAP")
        .map(PathBuf::from)
        .unwrap_or_else(|| Sandbox::default().bubblewrap)
}

fn sandbox_for(store: &Path, timeout_ms: u64) -> Sandbox {
    Sandbox {
        bubblewrap: bubblewrap(),
        limits: ProcessLimits {
            timeout_ms,
            cpu_seconds: 60,
            ..Default::default()
        },
        native: NativeSandboxConfig {
            review_store: Some(store.to_owned()),
            ..Default::default()
        },
    }
}

struct Fixture {
    _base: tempfile::TempDir,
    root: PathBuf,
    store: PathBuf,
    sandbox: Sandbox,
    workspace: Workspace,
}

/// A workspace, a store next to it and a sandbox that uses both; `None` (after printing SKIP)
/// when bubblewrap cannot run here.
async fn fixture(timeout_ms: u64) -> Option<Fixture> {
    let base = tempfile::tempdir().unwrap();
    let canonical = std::fs::canonicalize(base.path()).unwrap();
    let root = canonical.join("ws");
    std::fs::create_dir(&root).unwrap();
    let store = canonical.join("store");
    let sandbox = sandbox_for(&store, timeout_ms);
    if let Err(error) = sandbox.require_process_backend().await {
        assert!(!required(), "Required real sandbox unavailable: {error}");
        eprintln!("SKIP linux single gate: {error}; set REQUIRE_SANDBOX=1 in supported CI");
        return None;
    }
    let workspace = Workspace::open(&root).await.unwrap();
    Some(Fixture {
        _base: base,
        root,
        store,
        sandbox,
        workspace,
    })
}

fn shell(script: &str) -> Vec<String> {
    ["/bin/sh", "-c", script].map(str::to_owned).to_vec()
}

fn run_files(store: &Path) -> Vec<String> {
    std::fs::read_dir(store)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.contains(".run-") && name.ends_with(".json"))
                .collect()
        })
        .unwrap_or_default()
}

fn processes_with(marker: &str) -> usize {
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|entry| {
            std::fs::read(entry.path().join("cmdline"))
                .is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains(marker))
        })
        .count()
}

/// Waits until no process has `marker` in its command line.
async fn wait_for_no_process_with(marker: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while processes_with(marker) > 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "processes with `{marker}` survived"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_file(path: &Path) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Spawns bubblewrap for `script` exactly as a guarded single-profile launch does (the real
/// command line, the report and gate pipes), without the review guard.
async fn spawn_gated(
    sandbox: &Sandbox,
    workspace: &Workspace,
    script: &str,
) -> (tokio::process::Child, SinglePipes) {
    let mut pipes = SinglePipes::new().unwrap();
    let mut command = sandbox
        .build_command(
            Some(workspace),
            true,
            &shell(script),
            ".",
            false,
            false,
            None,
            None,
            Some(&pipes),
        )
        .await
        .unwrap();
    let child = command.spawn().unwrap();
    drop(command);
    pipes.close_child_ends();
    (child, pipes)
}

/// The namespace init that bubblewrap reports while it waits at the gate.
async fn parked_init(child: &mut tokio::process::Child, pipes: &mut SinglePipes) -> u32 {
    let read = pipes.take_info().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    match read_report(read, child, &CancellationToken::new(), deadline)
        .await
        .unwrap()
    {
        Report::Pid(pid) => pid,
        other => panic!("no report: {:?}", std::mem::discriminant(&other)),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_gate_never_starts_the_payload() {
    let Some(f) = fixture(60_000).await else {
        return;
    };
    let marker = format!("sleep 41261 # ww-single-empty-{}", std::process::id());
    let (mut child, mut pipes) =
        spawn_gated(&f.sandbox, &f.workspace, &format!("touch ran; {marker}")).await;
    parked_init(&mut child, &mut pipes).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !f.root.join("ran").exists(),
        "the payload ran behind a shut gate"
    );
    // The host closes the gate without the script (an error, a cancel, a dropped future).
    pipes.close_gate();
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("bubblewrap did not end after the gate was closed")
        .unwrap();
    assert!(status.success(), "{status:?}");
    assert!(
        !f.root.join("ran").exists(),
        "the payload ran although the gate carried no script"
    );
    wait_for_no_process_with(&marker).await;
    assert!(!f.root.join("ran").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_written_gate_starts_the_payload() {
    let Some(f) = fixture(60_000).await else {
        return;
    };
    let (mut child, mut pipes) = spawn_gated(&f.sandbox, &f.workspace, "touch ran").await;
    parked_init(&mut child, &mut pipes).await;
    pipes.open_gate().unwrap();
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("bubblewrap did not end")
        .unwrap();
    assert!(status.success(), "{status:?}");
    assert!(
        f.root.join("ran").exists(),
        "the payload did not run after the gate was written"
    );
}

/// The payload environment is exactly the documented one (design 17.4): dash exports `PWD`
/// even from an empty environment, and the gate script unsets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_payload_environment_is_exactly_the_descriptors() {
    let Some(f) = fixture(60_000).await else {
        return;
    };
    let output = f
        .sandbox
        .run(
            &f.workspace,
            true,
            &["/usr/bin/env".to_owned()],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    let seen: std::collections::BTreeSet<&str> = output
        .stdout
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        .collect();
    let expected = linux_environment_entries();
    let expected: std::collections::BTreeSet<&str> = expected
        .iter()
        .filter_map(|entry| entry.split_once('=').map(|(name, _)| name))
        .collect();
    assert_eq!(seen, expected, "stdout:\n{}", output.stdout);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_gate_is_a_closed_empty_gate() {
    let Some(f) = fixture(60_000).await else {
        return;
    };
    let marker = format!("sleep 41262 # ww-single-drop-{}", std::process::id());
    let (mut child, mut pipes) =
        spawn_gated(&f.sandbox, &f.workspace, &format!("touch ran; {marker}")).await;
    parked_init(&mut child, &mut pipes).await;
    // A dropped run future or a panic drops the pipes: the same as a closed empty gate.
    drop(pipes);
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("bubblewrap did not end after the gate was dropped")
        .unwrap();
    assert!(status.success(), "{status:?}");
    wait_for_no_process_with(&marker).await;
    assert!(!f.root.join("ran").exists());
}

/// Base folder shared by the parent test and its doomed host (`host_loss_helper`).
const LOSS_DIR: &str = "WW_SINGLE_GATE_LOSS_DIR";

/// The doomed host of `host_loss_while_parked_at_the_gate_never_runs_the_payload`: it spawns
/// the single profile like a guarded launch does and stops before the gate could open, so the
/// gate stays shut by construction. Without the variable (every normal run) it returns at
/// once. Test-only code.
#[tokio::test]
async fn host_loss_helper() {
    let Some(base) = std::env::var_os(LOSS_DIR).map(PathBuf::from) else {
        return;
    };
    let sandbox = sandbox_for(&base.join("store"), 300_000);
    let workspace = Workspace::open(&base.join("ws")).await.unwrap();
    let (mut child, mut pipes) = spawn_gated(
        &sandbox,
        &workspace,
        "touch ran; sleep 41263 # ww-single-loss",
    )
    .await;
    parked_init(&mut child, &mut pipes).await;
    let note = base.join("parked.tmp");
    std::fs::write(&note, "parked").unwrap();
    std::fs::rename(&note, base.join("parked")).unwrap();
    // The gate's write end is held in `pipes` until the host is killed.
    tokio::time::sleep(Duration::from_secs(300)).await;
    drop((pipes, child));
}

/// Kills and reaps the doomed host however the test ends.
struct HostGuard(std::process::Child);

impl Drop for HostGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_loss_while_parked_at_the_gate_never_runs_the_payload() {
    let Some(f) = fixture(60_000).await else {
        return;
    };
    let base = tempfile::tempdir().unwrap();
    std::fs::create_dir(base.path().join("ws")).unwrap();
    let _ = &f;
    let mut host = HostGuard(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime::linux_single_tests::host_loss_helper",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(LOSS_DIR, base.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    // Deterministic: the helper announces only after bubblewrap reported its init, which
    // waits for the gate script.
    let parked = base.path().join("parked");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !parked.exists() {
        assert!(
            host.0.try_wait().unwrap().is_none(),
            "the helper host exited before it parked at the gate"
        );
        assert!(std::time::Instant::now() < deadline, "helper never parked");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !base.path().join("ws/ran").exists(),
        "the payload ran behind a shut gate"
    );
    // Abrupt loss of the host: the kernel closes the gate's write end.
    host.0.kill().unwrap();
    host.0.wait().unwrap();
    wait_for_no_process_with("ww-single-loss").await;
    assert!(
        !base.path().join("ws/ran").exists(),
        "the payload ran after the host was lost at the gate"
    );
}

/// A hook that fails every `record_processes` of the guard it is given to.
fn failing_record() -> Hook {
    Hook(Arc::new(|point: &str| {
        point
            .starts_with("record_processes:")
            .then(|| "injected record failure".to_owned())
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_record_never_starts_the_payload() {
    let Some(f) = fixture(60_000).await else {
        return;
    };
    let marker = format!("sleep 41264 # ww-single-record-{}", std::process::id());
    let result = TEST_HOOK
        .scope(
            failing_record(),
            f.sandbox.run(
                &f.workspace,
                true,
                &shell(&format!("touch ran; {marker}")),
                ".",
                CancellationToken::new(),
            ),
        )
        .await;
    let error = result.expect_err("the record failed, so the run must be refused");
    assert_eq!(error.code, "sandbox_review_store_unusable", "{error:?}");
    // The payload had no chance to run, and nothing of the run is left.
    wait_for_no_process_with(&marker).await;
    assert!(!f.root.join("ran").exists(), "the payload ran unrecorded");
    assert_eq!(run_files(&f.store), Vec::<String>::new());
}

/// A hook that blocks the record until `release` is set, and says when it got there.
fn blocking_record(entered: Arc<AtomicBool>, release: Arc<AtomicBool>) -> Hook {
    Hook(Arc::new(move |point: &str| {
        if point.starts_with("record_processes:") {
            entered.store(true, Ordering::SeqCst);
            let deadline = std::time::Instant::now() + Duration::from_secs(60);
            while !release.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        None
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_while_the_record_is_pending_never_starts_the_payload() {
    let Some(f) = fixture(60_000).await else {
        return;
    };
    let marker = format!("sleep 41265 # ww-single-cancel-{}", std::process::id());
    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let cancel = CancellationToken::new();
    let task = {
        let (sandbox, workspace, cancel) = (f.sandbox.clone(), f.workspace.clone(), cancel.clone());
        let hook = blocking_record(entered.clone(), release.clone());
        let script = format!("touch ran; {marker}");
        tokio::spawn(TEST_HOOK.scope(hook, async move {
            sandbox
                .run(&workspace, true, &shell(&script), ".", cancel)
                .await
        }))
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !entered.load(Ordering::SeqCst) {
        assert!(std::time::Instant::now() < deadline, "no record started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Both stamps are known and the init waits at the gate: cancel, then let the record end.
    cancel.cancel();
    release.store(true, Ordering::SeqCst);
    // Without the gate the parked init holds the output pipes and the run never returned
    // (review P4fix I-1 case 6): the run must return, bounded.
    let output = tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("the cancelled run did not return")
        .unwrap()
        .expect("a cancelled run is a result, not an error");
    assert!(output.cancelled, "{output:?}");
    wait_for_no_process_with(&marker).await;
    assert!(!f.root.join("ran").exists(), "the cancelled payload ran");
    assert_eq!(run_files(&f.store), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_out_of_time_while_the_record_is_pending_never_starts_the_payload() {
    let Some(mut f) = fixture(60_000).await else {
        return;
    };
    // The doctor probe above needed time; the run itself may last 1.5 s.
    f.sandbox.limits.timeout_ms = 1_500;
    let marker = format!("sleep 41266 # ww-single-late-{}", std::process::id());
    // The record takes longer than the whole run may last.
    let hook = Hook(Arc::new(|point: &str| {
        if point.starts_with("record_processes:") {
            std::thread::sleep(Duration::from_millis(2_500));
        }
        None
    }));
    let output = tokio::time::timeout(
        Duration::from_secs(60),
        TEST_HOOK.scope(
            hook,
            f.sandbox.run(
                &f.workspace,
                true,
                &shell(&format!("touch ran; {marker}")),
                ".",
                CancellationToken::new(),
            ),
        ),
    )
    .await
    .expect("the run did not return")
    .expect("a run out of time is a result, not an error");
    assert!(output.timed_out, "{output:?}");
    wait_for_no_process_with(&marker).await;
    assert!(!f.root.join("ran").exists(), "the late payload ran");
    assert_eq!(run_files(&f.store), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_launcher_that_exits_before_it_reports_returns_at_once() {
    let base = tempfile::tempdir().unwrap();
    let canonical = std::fs::canonicalize(base.path()).unwrap();
    let root = canonical.join("ws");
    std::fs::create_dir(&root).unwrap();
    let store = canonical.join("store");
    let mut sandbox = sandbox_for(&store, 60_000);
    // A launcher that fails at once: the report never comes, no sandbox is ever started.
    sandbox.bubblewrap = PathBuf::from("/bin/false");
    if !sandbox.bubblewrap.is_file() {
        return;
    }
    let workspace = Workspace::open(&root).await.unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        sandbox.run(
            &workspace,
            true,
            &shell("touch ran"),
            ".",
            CancellationToken::new(),
        ),
    )
    .await
    .expect("a launcher that exited early did not end the run");
    // Either shape is fine; the payload never ran and nothing of the run is left.
    match result {
        Ok(output) => assert_ne!(output.exit_code, Some(0), "{output:?}"),
        Err(error) => assert!(!error.code.is_empty()),
    }
    assert!(!root.join("ran").exists());
    assert_eq!(run_files(&store), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_after_the_gate_opened_ends_the_whole_namespace() {
    let Some(f) = fixture(60_000).await else {
        return;
    };
    let marker = format!("sleep 41267 # ww-single-open-{}", std::process::id());
    let cancel = CancellationToken::new();
    let task = {
        let (sandbox, workspace, cancel) = (f.sandbox.clone(), f.workspace.clone(), cancel.clone());
        let script = format!("touch started; {marker}");
        tokio::spawn(async move {
            sandbox
                .run(&workspace, true, &shell(&script), ".", cancel)
                .await
        })
    };
    wait_for_file(&f.root.join("started")).await;
    cancel.cancel();
    let output = tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("the cancelled run did not return")
        .unwrap()
        .expect("a cancelled run is a result");
    assert!(output.cancelled, "{output:?}");
    // The run returns only after the init is gone (the end is confirmed), so nothing of it
    // is left but zombies that are being reaped.
    wait_for_no_process_with(&marker).await;
    assert_eq!(run_files(&f.store), Vec::<String>::new());
}

/// Design D-H15 on the real start path: a launcher whose folder another account can write is
/// refused before anything is executed, whether it is a copy of the system launcher or a script
/// that would leave a mark when it ran.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_launcher_in_a_group_writable_folder_is_refused_before_anything_runs() {
    use std::os::unix::fs::PermissionsExt;
    let Some(mut f) = fixture(60_000).await else {
        return;
    };
    let folder = f.root.parent().unwrap().join("launcher");
    std::fs::create_dir(&folder).unwrap();
    let copy = folder.join("bwrap");
    std::fs::copy(bubblewrap(), &copy).unwrap();
    let mark = f.root.parent().unwrap().join("launcher-ran");
    let script = folder.join("script");
    std::fs::write(&script, format!("#!/bin/sh\ntouch '{}'\n", mark.display())).unwrap();
    for file in [&copy, &script] {
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o775)).unwrap();
    for launcher in [&copy, &script] {
        f.sandbox.bubblewrap = launcher.clone();
        let error = f
            .sandbox
            .run(
                &f.workspace,
                true,
                &shell("touch ran"),
                ".",
                CancellationToken::new(),
            )
            .await
            .expect_err("a launcher in a group-writable folder must not start");
        assert_eq!(error.code, "sandbox_unavailable", "{}", error.message);
        assert!(
            error.message.contains("ask the owner of") && error.message.contains("group or others"),
            "{}",
            error.message
        );
    }
    assert!(!mark.exists(), "the refused launcher was executed");
    assert!(!f.root.join("ran").exists());
    assert_eq!(run_files(&f.store), Vec::<String>::new());
    // With the folder fixed, the same copy is accepted by the check (the script is not a
    // launcher, only the check matters here).
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    super::launcher_trust::trusted_launcher(&copy).expect("the fixed folder is trusted");
}
