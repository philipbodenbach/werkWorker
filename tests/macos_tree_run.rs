//! End-to-end runs of the macOS process-tree profile through the public `Sandbox::run` and the
//! managed (leased) path with the real helper, the real toolchain and the real SDK. Every test
//! reaps what it starts. Run natively on macOS; the tests never skip.
//!
//! After a run returns, the assertions are immediate (no polling): the payload processes, the
//! helper, the job directories and the workspace lease are all gone the moment the call returns.
//! Where a test needs the payload to have been running, it waits for a sign of it first (a
//! marker file or the process itself) so that the later "gone" is not trivially true.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[path = "support/platform.rs"]
mod platform;
use werk_worker::{
    net_proxy::Allowlist,
    runtime::{
        MacosProcessTreeConfig, NativeSandboxConfig, ProcessOutput, Sandbox, Workspace,
        macos_tree_test_support::{TreeHooks, drop_leased_run, install_hooks, run_leased},
    },
};

const HELPER: &str = env!("CARGO_BIN_EXE_ww-macos-tree-supervisor");
static SERIAL: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

fn output_of(program: &str, args: &[&str]) -> PathBuf {
    let out = Command::new(program).args(args).output().unwrap();
    assert!(out.status.success(), "{program} failed");
    std::fs::canonicalize(String::from_utf8(out.stdout).unwrap().trim()).unwrap()
}

/// A self-contained rustup toolchain (the Homebrew one links libraries outside the profile).
fn toolchain() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap();
    let rustup = home.join(".rustup/toolchains/stable-aarch64-apple-darwin");
    assert!(rustup.is_dir(), "the stable rustup toolchain is required");
    std::fs::canonicalize(rustup).unwrap()
}

/// The directory the host puts its job directories in.
fn job_area() -> PathBuf {
    let temp = output_of("/usr/bin/getconf", &["DARWIN_USER_TEMP_DIR"]);
    temp.join("werk_tree")
}

fn job_entries() -> BTreeSet<String> {
    std::fs::read_dir(job_area())
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

struct Fixture {
    _dir: tempfile::TempDir,
    workspace: Workspace,
    root: PathBuf,
    sandbox: Sandbox,
    /// The job directories that existed before the test (not ours to judge).
    before: BTreeSet<String>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

async fn fixture(timeout_ms: u64) -> Fixture {
    let guard = SERIAL.lock().await;
    let before = job_entries();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    std::fs::create_dir(&path).unwrap();
    let workspace = Workspace::open(&path).await.unwrap();
    let root = workspace.path.clone();
    let sandbox = Sandbox {
        native: NativeSandboxConfig {
            macos_path_based_workspace: true,
            macos_system_task_access: true,
            macos_process_tree: Some(MacosProcessTreeConfig {
                toolchain: toolchain(),
                developer_dir: output_of("/usr/bin/xcode-select", &["-p"]),
                supervisor: Some(PathBuf::from(HELPER)),
            }),
            review_store: Some(dir.path().join("review-store")),
            ..Default::default()
        },
        limits: werk_worker::runtime::ProcessLimits {
            timeout_ms,
            ..Default::default()
        },
        ..Default::default()
    };
    Fixture {
        _dir: dir,
        workspace,
        root,
        sandbox,
        before,
        _guard: guard,
    }
}

impl Fixture {
    /// The state right after a run returned: no job directory of this run, no helper and no
    /// process of the given commands. Nothing is waited for.
    fn assert_gone(&self, markers: &[&str]) {
        for marker in markers {
            let pids = running_pids(marker);
            assert!(pids.is_empty(), "{marker} still runs:\n{}", ps_lines(&pids));
        }
        assert!(!helper_running(), "a helper process is left");
        let now = job_entries();
        let new: Vec<_> = now.difference(&self.before).collect();
        assert!(new.is_empty(), "job directories left: {new:?}");
    }
}

fn sh(script: &str) -> Vec<String> {
    ["/bin/sh", "-c", script].map(String::from).to_vec()
}

/// The processes whose whole command line is `marker` (also with a directory before the
/// program, as in `/bin/sleep 31901`). Anchored on purpose: an unanchored `pgrep -f "sleep 1"`
/// also matches the `sleep 10` or `sleep 1800` of any other process on the machine. The marker
/// is a literal made of letters, digits, spaces and `.`; use a unique number in it.
fn running_pids(marker: &str) -> Vec<i32> {
    assert!(
        marker
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c)),
        "marker {marker:?} is not a plain literal"
    );
    let pattern = format!("(^|/){}$", marker.replace('.', "\\."));
    let out = Command::new("/usr/bin/pgrep")
        .args(["-f", &pattern])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|pid| pid.parse().ok())
        .collect()
}

fn running(marker: &str) -> bool {
    !running_pids(marker).is_empty()
}

/// `ps -o pid,ppid,stat,command` of the given processes, for a failure message.
fn ps_lines(pids: &[i32]) -> String {
    let list = pids
        .iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let out = Command::new("/bin/ps")
        .args(["-o", "pid,ppid,stat,command", "-p", &list])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Whether `pid` is a descendant of `ancestor` (walks the parent chain).
fn descends_from(pid: i32, ancestor: i32) -> bool {
    let mut current = pid;
    for _ in 0..16 {
        match parent_of(current) {
            Some(parent) if parent == ancestor => return true,
            Some(parent) if parent > 1 => current = parent,
            _ => return false,
        }
    }
    false
}

/// The parent process id of `pid`, if the process exists.
fn parent_of(pid: i32) -> Option<i32> {
    let out = Command::new("/bin/ps")
        .args(["-o", "ppid=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// The helpers this test process started: only processes that descend from this process, so a
/// helper of another user, session or test run is never reported (and never signalled).
fn helper_pids() -> Vec<i32> {
    let out = Command::new("/usr/bin/pgrep")
        .args(["-f", "werk_tree/.*/ww-macos-tree-supervisor"])
        .output()
        .unwrap();
    let own = std::process::id() as i32;
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|pid| pid.parse().ok())
        .filter(|pid| descends_from(*pid, own))
        .collect()
}

fn helper_running() -> bool {
    !helper_pids().is_empty()
}

/// Wait (a precondition, not a result) until `condition` holds.
async fn eventually(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !condition() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Watches from the host for a process with `marker` in its command line while a run is on.
fn watch_running(marker: &'static str) -> tokio::task::JoinHandle<bool> {
    tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if running(marker) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    })
}

/// A tiny program that starts `/bin/sleep <tag>` as a truly detached descendant: it forks, the
/// child calls `setsid` (new session and group), forks again and execs `sleep` in the
/// grandchild, so the sleeper has no link to the payload's group or session.
const PROBE: &str = r#"
use std::ffi::CString;
use std::os::raw::c_char;
extern "C" {
    fn fork() -> i32;
    fn setsid() -> i32;
    fn _exit(code: i32) -> !;
    fn execv(path: *const c_char, argv: *const *const c_char) -> i32;
}
fn main() {
    let tag = std::env::args().nth(1).expect("tag");
    let program = CString::new("/bin/sleep").unwrap();
    let name = CString::new("sleep").unwrap();
    let tag = CString::new(tag).unwrap();
    let argv = [name.as_ptr(), tag.as_ptr(), std::ptr::null()];
    unsafe {
        if fork() == 0 {
            setsid();
            if fork() == 0 {
                execv(program.as_ptr(), argv.as_ptr());
                _exit(127);
            }
            _exit(0);
        }
    }
}
"#;

/// Build the probe into the workspace as `probe` (rustc of the configured toolchain).
fn build_probe(fx: &Fixture) {
    let source = fx._dir.path().join("probe.rs");
    std::fs::write(&source, PROBE).unwrap();
    let rustc = fx
        .sandbox
        .native
        .macos_process_tree
        .as_ref()
        .unwrap()
        .toolchain
        .join("bin/rustc");
    let status = Command::new(rustc)
        .arg(&source)
        .arg("-o")
        .arg(fx.root.join("probe"))
        .arg("-Copt-level=0")
        .status()
        .unwrap();
    assert!(status.success(), "the probe did not build");
}

fn ok(output: werk_worker::core::Result<ProcessOutput>) -> ProcessOutput {
    output.unwrap_or_else(|error| panic!("{}: {}", error.code, error.message))
}

#[tokio::test]
async fn a_run_returns_output_and_leaves_nothing_behind() {
    let fx = fixture(30_000).await;
    let marker = "sleep 31901";
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        // The payload proves the background process was alive when it finished.
        &sh(&format!(
            "echo ok; {marker} & pid=$!; kill -0 $pid && echo alive >&2; echo err >&2"
        )),
        CancellationToken::new(),
    )
    .await;
    let output = ok(result);
    assert_eq!(output.exit_code, Some(0));
    assert_eq!(output.stdout, "ok\n");
    assert_eq!(output.stderr, "alive\nerr\n");
    assert!(!output.cancelled && !output.timed_out);
    assert!(output.observations.total_processes.is_some());
    assert!(lease_free, "the lease was not released");
    fx.assert_gone(&[marker]);
    // The same workspace runs again right away.
    let again = ok(fx
        .sandbox
        .run(
            &fx.workspace,
            false,
            &sh("echo second"),
            ".",
            CancellationToken::new(),
        )
        .await);
    assert_eq!(again.stdout, "second\n");
}

#[tokio::test]
async fn cancellation_ends_the_whole_tree() {
    let fx = fixture(60_000).await;
    let marker = "sleep 31902";
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let was_running = Arc::new(AtomicBool::new(false));
    let seen = was_running.clone();
    let started = fx.root.join("started");
    tokio::spawn(async move {
        eventually("the payload started", || {
            started.exists() && running(marker)
        })
        .await;
        seen.store(true, Ordering::SeqCst);
        trigger.cancel();
    });
    let begin = Instant::now();
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh(&format!("echo go > started; ({marker} &); {marker}")),
        cancel,
    )
    .await;
    let output = ok(result);
    assert!(
        was_running.load(Ordering::SeqCst),
        "it was running at cancel"
    );
    assert!(output.cancelled);
    assert!(begin.elapsed() < Duration::from_secs(25));
    assert!(lease_free, "the lease was not released");
    fx.assert_gone(&[marker]);
}

#[tokio::test]
async fn the_timeout_ends_the_whole_tree_and_an_exit_code_is_reported() {
    let fx = fixture(2_500).await;
    let marker = "sleep 31903";
    let watcher = watch_running(marker);
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh(&format!("echo go > started; ({marker} &); {marker}")),
        CancellationToken::new(),
    )
    .await;
    let output = ok(result);
    assert!(output.timed_out);
    assert!(watcher.await.unwrap(), "the payload was never running");
    assert!(fx.root.join("started").exists());
    assert!(lease_free);
    fx.assert_gone(&[marker]);
    drop(fx);
    let fx = fixture(30_000).await;
    let output = ok(fx
        .sandbox
        .run(
            &fx.workspace,
            false,
            &sh("exit 3"),
            ".",
            CancellationToken::new(),
        )
        .await);
    assert_eq!(output.exit_code, Some(3));
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn the_payload_runs_in_the_workspace_and_writes_only_when_writable() {
    let fx = fixture(30_000).await;
    let script = "pwd > marker.txt";
    let denied = ok(fx
        .sandbox
        .run(
            &fx.workspace,
            false,
            &sh(script),
            ".",
            CancellationToken::new(),
        )
        .await);
    assert_ne!(denied.exit_code, Some(0));
    assert!(!Path::new(&fx.workspace.path).join("marker.txt").exists());
    let allowed = ok(fx
        .sandbox
        .run(
            &fx.workspace,
            true,
            &sh(script),
            ".",
            CancellationToken::new(),
        )
        .await);
    assert_eq!(allowed.exit_code, Some(0));
    assert!(Path::new(&fx.workspace.path).join("marker.txt").exists());
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn a_dropped_run_still_ends_the_tree_and_releases_the_lease() {
    let fx = fixture(60_000).await;
    let marker = "sleep 31904";
    let argv = sh(&format!("echo go > started; ({marker} &); {marker}"));
    // Long enough for the payload to start, then the future is dropped.
    let freed = drop_leased_run(
        &fx.sandbox,
        &fx.workspace,
        true,
        &argv,
        Duration::from_millis(3000),
        Duration::from_secs(60),
    )
    .await;
    assert!(freed.is_some(), "the lease was never released");
    assert!(
        fx.root.join("started").exists(),
        "the payload had not started when the future was dropped"
    );
    // The lease goes last: when it is free, everything else is gone.
    fx.assert_gone(&[marker]);
}

#[tokio::test]
async fn a_truly_detached_descendant_is_killed_by_the_fingerprint_scan() {
    let fx = fixture(60_000).await;
    build_probe(&fx);
    // Ending the payload normally.
    let marker = "sleep 31911";
    let watcher = watch_running(marker);
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh("./probe 31911; sleep 1; echo done"),
        CancellationToken::new(),
    )
    .await;
    let output = ok(result);
    assert_eq!(output.stdout, "done\n");
    assert!(watcher.await.unwrap(), "the detached sleeper never ran");
    assert!(lease_free);
    fx.assert_gone(&[marker]);

    // Cancelling while it runs; the sleeper is in its own session and group.
    let marker = "sleep 31912";
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let was_running = Arc::new(AtomicBool::new(false));
    let seen = was_running.clone();
    tokio::spawn(async move {
        eventually("the detached sleeper runs", || running(marker)).await;
        seen.store(true, Ordering::SeqCst);
        trigger.cancel();
    });
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh("./probe 31912; sleep 60.3141"),
        cancel,
    )
    .await;
    assert!(ok(result).cancelled);
    assert!(was_running.load(Ordering::SeqCst));
    assert!(lease_free);
    fx.assert_gone(&[marker, "sleep 60.3141"]);
}

#[tokio::test]
async fn a_killed_helper_is_replaced_by_the_host_teardown() {
    let fx = fixture(60_000).await;
    build_probe(&fx);
    let marker = "sleep 31913";
    let started = fx.root.join("started");
    let killer = async {
        eventually("payload and detached sleeper run", || {
            started.exists() && running(marker) && !helper_pids().is_empty()
        })
        .await;
        for pid in helper_pids() {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    };
    let argv = sh("./probe 31913; echo go > started; sleep 61.3142");
    let ((result, lease_free), ()) = tokio::join!(
        run_leased(
            &fx.sandbox,
            &fx.workspace,
            true,
            &argv,
            CancellationToken::new(),
        ),
        killer
    );
    let error = result.expect_err("a lost helper is not a result");
    assert_ne!(error.code, "cleanup_failed", "{}", error.message);
    // The lease went only after the host's own scans found nothing; right now all is gone.
    assert!(lease_free, "the lease was not released");
    fx.assert_gone(&[marker, "sleep 61.3142"]);
}

#[tokio::test]
async fn a_done_reported_after_the_supervision_deadline_is_the_result() {
    let fx = fixture(1_000).await;
    let marker = "sleep 31922";
    // No slack, and the host sees the helper's `done` only 2 s late: the host's deadline (at
    // the job's own time limit) has always passed when the report arrives, and the report is
    // still the result.
    let _hooks = install_hooks(TreeHooks {
        supervision_slack: Some(Duration::ZERO),
        helper_exit_wait: Some(Duration::from_secs(20)),
        report_delay: Some(Duration::from_secs(2)),
        ..Default::default()
    });
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh(&format!("echo go > started; {marker}")),
        CancellationToken::new(),
    )
    .await;
    let output = ok(result);
    assert!(output.timed_out, "the helper's report is the result");
    assert!(!output.cancelled);
    assert!(lease_free, "the lease was not released");
    fx.assert_gone(&[marker]);
}

#[tokio::test]
async fn a_cancelled_report_after_the_host_deadline_is_a_timeout() {
    // The job's own limit is far away; the host's deadline falls after one second, closes the
    // control pipe, and the helper reports that as a cancellation. The caller sees a timeout.
    let fx = fixture(60_000).await;
    let marker = "sleep 31924";
    let _hooks = install_hooks(TreeHooks {
        supervision_deadline: Some(Duration::from_secs(1)),
        helper_exit_wait: Some(Duration::from_secs(20)),
        ..Default::default()
    });
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh(&format!("echo go > started; {marker}")),
        CancellationToken::new(),
    )
    .await;
    let output = ok(result);
    assert!(output.timed_out, "the host deadline is a timeout");
    assert!(!output.cancelled);
    assert!(lease_free, "the lease was not released");
    fx.assert_gone(&[marker]);
}

#[tokio::test]
async fn a_caller_cancellation_stays_a_cancellation() {
    let fx = fixture(60_000).await;
    let marker = "sleep 31925";
    let _hooks = install_hooks(TreeHooks {
        supervision_deadline: Some(Duration::from_secs(30)),
        helper_exit_wait: Some(Duration::from_secs(20)),
        ..Default::default()
    });
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let started = fx.root.join("started");
    tokio::spawn(async move {
        eventually("the payload runs", || started.exists() && running(marker)).await;
        trigger.cancel();
    });
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh(&format!("echo go > started; {marker}")),
        cancel,
    )
    .await;
    let output = ok(result);
    assert!(output.cancelled);
    assert!(!output.timed_out);
    assert!(lease_free);
    fx.assert_gone(&[marker]);
}

#[tokio::test]
async fn a_stopped_helper_is_given_up_on_and_replaced_by_the_host_teardown() {
    let fx = fixture(1_000).await;
    let marker = "sleep 31921";
    let _hooks = install_hooks(TreeHooks {
        supervision_slack: Some(Duration::from_millis(500)),
        helper_exit_wait: Some(Duration::from_secs(2)),
        ..Default::default()
    });
    let started = fx.root.join("started");
    let argv = sh(&format!("echo go > started; {marker}"));
    let freezer = async {
        eventually("the payload runs", || started.exists() && running(marker)).await;
        for pid in helper_pids() {
            unsafe { libc::kill(pid, libc::SIGSTOP) };
        }
    };
    let begun = Instant::now();
    let ((result, lease_free), ()) = tokio::join!(
        run_leased(
            &fx.sandbox,
            &fx.workspace,
            true,
            &argv,
            CancellationToken::new(),
        ),
        freezer
    );
    // timeout (1 s) + slack (0.5 s) + exit wait (2 s) + host teardown, well under the 60 s
    // the sleeper would otherwise have run.
    assert!(
        begun.elapsed() < Duration::from_secs(30),
        "{:?}",
        begun.elapsed()
    );
    let error = result.expect_err("a helper that never reports is not a result");
    assert_eq!(error.code, "sandbox_unavailable", "{}", error.message);
    assert!(lease_free, "the lease was not released");
    fx.assert_gone(&[marker]);
}

#[tokio::test]
async fn a_failed_verification_keeps_the_gate_closed() {
    let fx = fixture(30_000).await;
    let _hooks = install_hooks(TreeHooks {
        fail_verification: true,
        ..Default::default()
    });
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh("echo ran > marker.txt"),
        CancellationToken::new(),
    )
    .await;
    let error = result.expect_err("the gate must not open");
    assert_eq!(error.code, "sandbox_unavailable", "{}", error.message);
    assert!(!fx.root.join("marker.txt").exists(), "the payload ran");
    assert!(lease_free);
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn an_admission_timeout_keeps_the_gate_closed() {
    let fx = fixture(30_000).await;
    let _hooks = install_hooks(TreeHooks {
        admission_timeout: Some(Duration::ZERO),
        ..Default::default()
    });
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh("echo ran > marker.txt"),
        CancellationToken::new(),
    )
    .await;
    let error = result.expect_err("the gate must not open");
    assert_eq!(error.code, "sandbox_unavailable", "{}", error.message);
    assert!(!fx.root.join("marker.txt").exists(), "the payload ran");
    assert!(lease_free);
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn a_cancellation_between_ready_and_go_keeps_the_gate_closed() {
    let fx = fixture(30_000).await;
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let _hooks = install_hooks(TreeHooks {
        // Runs after the gate check passed and before the host writes `go`.
        after_verified: Some(Arc::new(move || trigger.cancel())),
        ..Default::default()
    });
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh("echo ran > marker.txt"),
        cancel,
    )
    .await;
    match result {
        Ok(output) => assert!(output.cancelled, "{}", output.stdout),
        Err(error) => assert_eq!(error.code, "cancelled", "{}", error.message),
    }
    assert!(!fx.root.join("marker.txt").exists(), "the payload ran");
    assert!(lease_free);
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn the_descriptor_and_the_doctor_name_the_tree_backend() {
    let fx = fixture(30_000).await;
    let description = fx
        .sandbox
        .execution_description(&fx.workspace, false)
        .await
        .unwrap();
    assert_eq!(description["backend"], "seatbelt-tree");
    assert_eq!(description["version"], 4);
    assert_eq!(description["protected_paths"], 1);
    let report = fx.sandbox.doctor().await.unwrap();
    assert_eq!(
        report["capabilities"]["process"]["available"], true,
        "{report}"
    );
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn cargo_runs_inside_the_tree() {
    let fx = fixture(60_000).await;
    let cargo = fx
        .sandbox
        .native
        .macos_process_tree
        .as_ref()
        .unwrap()
        .toolchain
        .join("bin/cargo");
    let output = ok(fx
        .sandbox
        .run(
            &fx.workspace,
            false,
            &[cargo.to_string_lossy().into_owned(), "--version".into()],
            ".",
            CancellationToken::new(),
        )
        .await);
    assert_eq!(
        output.exit_code,
        Some(0),
        "{} / {}",
        output.stdout,
        output.stderr
    );
    assert!(output.stdout.starts_with("cargo "), "{}", output.stdout);
    fx.assert_gone(&[]);
}

/// A local TCP server standing in for the approved upstream. It counts connections and keeps the
/// first bytes of each.
struct Upstream {
    port: u16,
    accepted: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Upstream {
    fn start() -> Self {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log, flag) = (accepted.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_millis(500)))
                            .unwrap();
                        let mut buffer = [0u8; 16];
                        let n = stream.read(&mut buffer).unwrap_or(0);
                        log.lock().unwrap().push(buffer[..n].to_vec());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Self {
            port,
            accepted,
            stop,
            thread: Some(thread),
        }
    }

    fn connections(&self) -> usize {
        self.accepted.lock().unwrap().len()
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[tokio::test]
async fn the_network_goes_through_the_proxy_only_and_the_token_never_shows() {
    let mut fx = fixture(60_000).await;
    let upstream = Upstream::start();
    let up = upstream.port;
    fx.sandbox.native.net_allowlist =
        Allowlist::from_entries([format!("local.test:{up}").as_str()]);
    let tokens = Arc::new(Mutex::new(Vec::new()));
    let _hooks = install_hooks(TreeHooks {
        resolve: vec![("local.test".to_owned(), "127.0.0.1".parse().unwrap())],
        token_sink: Some(tokens.clone()),
        ..Default::default()
    });
    let script = format!(
        r#"P=${{HTTPS_PROXY##*:}}
echo "env_https=$HTTPS_PROXY"
echo "env_http=$http_proxy"
echo "--- authorised"
/usr/bin/curl -sS -v -p -x "$HTTPS_PROXY" --connect-timeout 5 -m 10 https://local.test:{up}/ 2>&1
echo "--- no credentials"
/usr/bin/curl -sS -p -x "http://127.0.0.1:$P" --connect-timeout 5 -m 10 https://local.test:{up}/ 2>&1
echo "--- ::1 proxy port"
/usr/bin/curl -sS -g -i --noproxy '*' --connect-timeout 5 -m 10 "http://[::1]:$P/" 2>&1
echo "--- direct upstream"
/usr/bin/curl -sS --noproxy '*' --connect-timeout 3 -m 5 "http://127.0.0.1:{up}/" 2>&1
echo "direct_rc=$?"
/usr/bin/curl -sS -g --noproxy '*' --connect-timeout 3 -m 5 "http://[::1]:{up}/" 2>&1
echo "direct6_rc=$?"
"#
    );
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        false,
        &sh(&script),
        CancellationToken::new(),
    )
    .await;
    let output = ok(result);
    let text = format!("{}\n{}", output.stdout, output.stderr);
    assert!(lease_free);
    // Only the credentialed CONNECT reached the upstream.
    assert_eq!(upstream.connections(), 1, "{text}");
    assert!(text.contains("200"), "no tunnel was opened: {text}");
    // Without credentials: 407, and nothing reached the upstream for it.
    assert!(text.contains("407"), "{text}");
    // [::1]:P is the proxy, which answers a plain request itself.
    let v6 = text.split("--- ::1 proxy port").nth(1).unwrap();
    let v6 = v6.split("--- direct upstream").next().unwrap();
    assert!(
        v6.contains("HTTP/1.1 4") && v6.contains("Proxy-Authenticate"),
        "{v6}"
    );
    // Everything else is closed: the upstream directly, on either loopback address.
    let direct = text.split("--- direct upstream").nth(1).unwrap();
    assert!(
        !direct.contains("direct_rc=0") && !direct.contains("direct6_rc=0"),
        "{direct}"
    );
    // The token never appears in anything captured, in any of its forms.
    let seen = tokens.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let token = &seen[0];
    let basic = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(format!("run:{token}"))
    };
    assert!(
        !text.contains(token.as_str()) && !text.contains(&basic),
        "{text}"
    );
    assert!(
        text.contains("env_https=http://run:<redacted>@127.0.0.1:"),
        "{text}"
    );
    assert!(output.network.is_some());
    drop(upstream);
    fx.assert_gone(&[]);
}

/// The names of everything below `root`, relative, for before/after comparisons.
fn names_below(root: &Path) -> BTreeSet<String> {
    fn walk(dir: &Path, root: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            out.insert(path.strip_prefix(root).unwrap().display().to_string());
            if path.is_dir() {
                walk(&path, root, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out);
    out
}

/// Design 3.8, D13 (task 7): approved hosts whose CA bundle cannot be trusted fail the start
/// with `sandbox_network_ca_missing`, before anything exists: no payload, no job directory, no
/// review run file, a free lease. The hook names a CA file that does not exist; the CA checks
/// run unchanged on it. Entered at the backend itself (past the static checks of
/// `run_observed`), so it proves the backend's own decision.
#[tokio::test]
async fn approved_hosts_without_a_trusted_ca_fail_before_anything_exists() {
    let mut fx = fixture(30_000).await;
    fx.sandbox.native.net_allowlist = Allowlist::from_entries(["example.com"]);
    let store = fx.sandbox.native.review_store.clone().unwrap();
    let store_before = names_below(&store);
    let _hooks = install_hooks(TreeHooks {
        ca_bundle: Some(fx._dir.path().join("no-such-ca.pem")),
        ..Default::default()
    });
    let (result, lease_free) = werk_worker::runtime::macos_tree_test_support::run_backend_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh("echo ran > marker.txt"),
        CancellationToken::new(),
    )
    .await;
    let error = result.expect_err("hosts without a trusted CA must fail");
    assert_eq!(
        error.code, "sandbox_network_ca_missing",
        "{}",
        error.message
    );
    assert!(
        error.message.contains("/private/etc/ssl/cert.pem"),
        "{}",
        error.message
    );
    assert!(!fx.root.join("marker.txt").exists(), "the payload ran");
    assert!(lease_free, "the lease must be free");
    assert_eq!(
        names_below(&store),
        store_before,
        "a review run file was made"
    );
    fx.assert_gone(&[]);
    // The managed path (static check in `run_observed`) reports the same, also before any
    // backend work.
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh("echo ran > marker.txt"),
        CancellationToken::new(),
    )
    .await;
    let error = result.expect_err("the managed start must fail");
    assert_eq!(
        error.code, "sandbox_network_ca_missing",
        "{}",
        error.message
    );
    assert!(!fx.root.join("marker.txt").exists());
    assert!(lease_free);
    assert_eq!(names_below(&store), store_before);
    fx.assert_gone(&[]);
}

/// A proxy that cannot start fails the start with `network_unavailable` and leaves nothing: the
/// job directory is gone once the guard settled, no helper runs and the payload never ran.
#[tokio::test]
async fn a_proxy_that_cannot_start_fails_the_start_and_leaves_nothing() {
    let mut fx = fixture(30_000).await;
    fx.sandbox.native.net_allowlist = Allowlist::from_entries(["example.com"]);
    let _hooks = install_hooks(TreeHooks {
        fail_proxy_start: true,
        ..Default::default()
    });
    let (result, lease_free) = werk_worker::runtime::macos_tree_test_support::run_leased_settled(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh("echo ran > marker.txt"),
        CancellationToken::new(),
        Duration::from_secs(20),
    )
    .await;
    let error = result.expect_err("a proxy that cannot start must fail the start");
    assert_eq!(error.code, "network_unavailable", "{}", error.message);
    assert!(
        error.message.contains("the program did not start"),
        "{}",
        error.message
    );
    assert!(error.message.contains("--net-off"), "{}", error.message);
    assert!(!fx.root.join("marker.txt").exists(), "the payload ran");
    assert!(lease_free, "the lease must be free once the settle is done");
    // The job directory is removed by the guard's settle, which can finish just after the
    // call returned.
    eventually("the job directory of the failed start is gone", || {
        job_entries().difference(&fx.before).next().is_none()
    })
    .await;
    assert!(!helper_running(), "a helper process is left");
}

#[tokio::test]
async fn a_workspace_with_stranded_processes_refuses_a_new_run_until_they_are_gone() {
    use werk_worker::runtime::macos_tree_test_support::StrandedJob;
    let fx = fixture(30_000).await;
    // Another workspace of the same user, to show the refusal is per workspace.
    let other_dir = tempfile::tempdir().unwrap();
    let other_path = other_dir.path().join("workspace");
    std::fs::create_dir(&other_path).unwrap();
    let other = Workspace::open(&other_path).await.unwrap();

    let mut stranded = StrandedJob::start(&fx.root).unwrap();
    let area_before = job_entries();
    let (result, free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        false,
        &sh("echo must-not-run"),
        CancellationToken::new(),
    )
    .await;
    let error = result.expect_err("the workspace is held by stranded processes");
    assert_eq!(error.code, "cleanup_required", "{error:?}");
    assert!(error.message.contains("ww sandbox status"), "{error:?}");
    assert!(error.message.contains("ww sandbox remove"), "{error:?}");
    assert!(free, "the lease must be released after the refusal");
    // The refusal creates nothing, and the stranded processes are not touched.
    assert_eq!(job_entries(), area_before);
    assert!(!stranded.member_pids().is_empty());

    // Another workspace is not affected.
    let (result, _) = run_leased(
        &fx.sandbox,
        &other,
        false,
        &sh("echo fine"),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(ok(result).stdout.trim(), "fine");

    // Without live members the orphan stays listable but no longer blocks.
    stranded.end_members();
    let (result, _) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        false,
        &sh("echo again"),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(ok(result).stdout.trim(), "again");
    assert!(stranded.root().exists());
    drop(stranded);
    fx.assert_gone(&[]);
}

/// Review P3 M3: survivors of a tree run (host and helper lost) still write to the workspace.
/// A single-process launch of the same workspace is refused too, instead of claiming the
/// orphan run file and comparing it while they write.
#[tokio::test]
async fn a_single_process_launch_is_refused_while_a_tree_run_left_survivors() {
    use werk_worker::runtime::macos_tree_test_support::StrandedJob;
    let fx = fixture(30_000).await;
    let single = Sandbox {
        native: NativeSandboxConfig {
            macos_path_based_workspace: true,
            macos_system_task_access: true,
            review_store: Some(fx._dir.path().join("single-store")),
            ..Default::default()
        },
        limits: werk_worker::runtime::ProcessLimits {
            memory_bytes: 1024 * 1024 * 1024 * 1024,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut stranded = StrandedJob::start(&fx.root).unwrap();
    let error = single
        .run(
            &fx.workspace,
            false,
            &["/usr/bin/true".to_owned()],
            ".",
            CancellationToken::new(),
        )
        .await
        .expect_err("the workspace is held by stranded processes");
    assert_eq!(error.code, "cleanup_required", "{error:?}");
    assert!(!stranded.member_pids().is_empty());
    stranded.end_members();
    let again = single
        .run(
            &fx.workspace,
            false,
            &["/usr/bin/true".to_owned()],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(again.exit_code, Some(0), "{again:?}");
    drop(stranded);
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn a_folder_the_host_makes_during_a_tree_run_blocks_the_next_launch_with_the_hint() {
    let fx = fixture(30_000).await;
    let argv = sh("sleep 2");
    let (output, ()) = tokio::join!(
        fx.sandbox
            .run(&fx.workspace, true, &argv, ".", CancellationToken::new()),
        async {
            // After the launch has taken its baseline, never after a fixed delay: the first tree
            // launch of a process hashes the launcher and the toolchain first (about 1 s).
            platform::wait_for_run_file(&fx._dir.path().join("review-store")).await;
            std::fs::create_dir(fx.root.join(".vscode")).unwrap();
        }
    );
    let output = ok(output);
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    assert!(
        output
            .attachment_notes
            .iter()
            .any(|n| n.contains(".vscode")),
        "{:?}",
        output.attachment_notes
    );
    let refused = fx
        .sandbox
        .run(
            &fx.workspace,
            true,
            &sh("echo no"),
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, "sandbox_review_required", "{refused:?}");
    assert!(refused.message.contains("ww sandbox review"));
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn a_secret_of_the_real_plan_is_read_denied_in_the_tree_backend() {
    let fx = fixture(30_000).await;
    std::fs::write(fx.root.join(".env"), "K=v\n").unwrap();
    let output = ok(fx
        .sandbox
        .run(
            &fx.workspace,
            true,
            &sh("cat .env; echo rc=$?"),
            ".",
            CancellationToken::new(),
        )
        .await);
    assert!(!output.stdout.contains("K=v"), "{output:?}");
    assert!(!output.stdout.contains("rc=0"), "{output:?}");
}
