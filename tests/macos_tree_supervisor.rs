//! Drives the real `ww-macos-tree-supervisor` helper through the host-side spawner.
//! Every test reaps what it starts. Run natively on macOS; the tests never skip.
#![cfg(target_os = "macos")]

use serde_json::Value;
use std::{
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use werk_worker::runtime::macos_tree_test_support::{Fault, Options, TestJob, process_exists};

const HELPER: &str = env!("CARGO_BIN_EXE_ww-macos-tree-supervisor");
static SERIAL: Mutex<()> = Mutex::new(());

struct Fixture {
    // Dropped first: ends the helper and every process before the directory goes.
    job: TestJob,
    _dir: tempfile::TempDir,
    _guard: std::sync::MutexGuard<'static, ()>,
}

fn start(options: Options) -> Fixture {
    let guard = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let job = TestJob::start(dir.path(), Path::new(HELPER), &options).unwrap();
    Fixture {
        job,
        _dir: dir,
        _guard: guard,
    }
}

fn sh(script: &str) -> Options {
    Options::new(&["/bin/sh", "-c", script])
}

fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn ready(fixture: &mut Fixture) -> Value {
    let event = fixture.job.ready().expect("no event from the helper");
    assert_eq!(event["event"], "ready", "{event}");
    assert!(event["gate_pid"].as_i64().unwrap() > 1);
    assert_eq!(event["gate_pid"], event["pgid"]);
    assert!(event["nproc_limit"].as_u64().unwrap() > 128);
    assert!(event["nproc_baseline"].as_u64().unwrap() > 0, "{event}");
    event
}

fn finish(fixture: &mut Fixture) -> Value {
    let done = fixture
        .job
        .done(Duration::from_secs(30))
        .expect("no done event");
    assert_eq!(done["event"], "done", "{done}");
    done
}

/// After a torn-down job: confirmed cleanup, no member, no helper, and both of the job's
/// directories removed by the helper.
fn assert_clean(fixture: &mut Fixture, done: &Value) {
    assert_eq!(done["cleanup_confirmed"], true, "{done}");
    assert_eq!(done["dirs_removed"], true, "{done}");
    assert!(fixture.job.member_pids().is_empty(), "members remain");
    assert!(
        fixture.job.wait_helper_exit(Duration::from_secs(10)),
        "helper still running"
    );
    assert!(!fixture.job.job_root().exists(), "job directory remains");
    assert!(
        !fixture.job.private_path().exists(),
        "private directory remains"
    );
}

/// After a failure that happened before anything of the job existed: nothing was removed (the
/// host owns the directories), the helper is gone and no member exists.
fn assert_refused(fixture: &mut Fixture, done: &Value) {
    assert_eq!(done["reason"], "setup_failed", "{done}");
    assert_eq!(done["status"], Value::Null, "{done}");
    assert_eq!(done["dirs_removed"], false, "{done}");
    assert!(fixture.job.member_pids().is_empty(), "members remain");
    assert!(
        fixture.job.wait_helper_exit(Duration::from_secs(10)),
        "helper still running"
    );
    assert!(fixture.job.job_root().exists());
    assert!(fixture.job.private_path().exists());
}

/// A program compiled once per test process.
fn compiled(cell: &'static OnceLock<Vec<u8>>, source: &Path) -> &'static [u8] {
    cell.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("probe");
        let built = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or("rustc".into()))
            .args(["--edition=2024", "-C", "debuginfo=0", "-o"])
            .arg(&out)
            .arg(source)
            .output()
            .unwrap();
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        std::fs::read(out).unwrap()
    })
}

fn install(fixture: &Fixture, name: &str, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    let path = fixture.job.workspace().join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn read_pid(fixture: &Fixture, name: &str) -> i32 {
    let path = fixture.job.workspace().join(name);
    wait_for(name, || {
        std::fs::read_to_string(&path).is_ok_and(|text| !text.trim().is_empty())
    });
    std::fs::read_to_string(path)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn regular_exit_with_a_grandchild_is_torn_down() {
    // Perl probes descriptors with dup(2); a shell would add descriptors of its own.
    let mut options = Options::new(&[
        "/usr/bin/perl",
        "-e",
        "use POSIX; open(M, '>', 'marker'); print M $ENV{WW_MARK}; close M; \
         for my $n (3 .. 24) { if (defined POSIX::dup($n)) { open(L, '>>', 'fds'); \
         print L \"leak$n\\n\"; close L } } \
         my $p = fork; if ($p == 0) { exec '/bin/sleep', '300' } \
         open(G, '>', 'grandchild'); print G $p; close G; exit 3",
    ]);
    options.environment.push("WW_MARK=token-123".into());
    let mut fixture = start(options);
    ready(&mut fixture);
    fixture.job.open_gate();
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "exit", "{done}");
    assert_eq!(done["status"], 3 << 8, "{done}");
    assert_eq!(done["setup"], Value::Null);
    assert_eq!(done["limit"], Value::Null);
    assert!(done["peak_processes"].as_u64().unwrap() >= 1, "{done}");
    assert_clean(&mut fixture, &done);
    let grandchild = read_pid(&fixture, "grandchild");
    wait_for("the grandchild to end", || !process_exists(grandchild));
    let workspace = fixture.job.workspace();
    assert_eq!(
        std::fs::read_to_string(workspace.join("marker")).unwrap(),
        "token-123"
    );
    // The payload sees exactly 0, 1 and 2: the gate closed 3 and nothing else leaked.
    assert!(
        !workspace.join("fds").exists(),
        "{:?}",
        std::fs::read_to_string(workspace.join("fds"))
    );
}

#[test]
fn gate_never_opened_and_control_closed_never_runs_the_payload() {
    let mut fixture = start(sh("touch ran"));
    ready(&mut fixture);
    fixture.job.close_control();
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "cancelled", "{done}");
    assert_clean(&mut fixture, &done);
    assert!(!fixture.job.workspace().join("ran").exists());
}

#[test]
fn gate_closed_empty_never_runs_the_payload() {
    let mut fixture = start(sh("touch ran"));
    ready(&mut fixture);
    fixture.job.close_gate();
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "exit", "{done}");
    assert_ne!(done["status"], 0, "{done}");
    assert_clean(&mut fixture, &done);
    assert!(!fixture.job.workspace().join("ran").exists());
}

#[test]
fn timeout_ends_a_detached_setsid_descendant() {
    let mut options = Options::new(&[
        "/usr/bin/perl",
        "-e",
        "use POSIX; my $p = fork; if ($p == 0) { POSIX::setsid(); \
         open(F, '>', 'detached.tmp'); print F $$; close F; rename('detached.tmp', 'detached'); \
         exec '/bin/sleep', '300' } sleep 300",
    ]);
    options.timeout_ms = 2_000;
    let mut fixture = start(options);
    ready(&mut fixture);
    fixture.job.open_gate();
    let detached = read_pid(&fixture, "detached");
    assert!(process_exists(detached));
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "timed_out", "{done}");
    assert!(done["peak_processes"].as_u64().unwrap() >= 2, "{done}");
    assert_clean(&mut fixture, &done);
    wait_for("the detached process to end", || !process_exists(detached));
}

fn cancel_with(close: bool) {
    let mut fixture = start(sh("touch started; exec /bin/sleep 300"));
    ready(&mut fixture);
    fixture.job.open_gate();
    wait_for("the payload", || {
        fixture.job.workspace().join("started").exists()
    });
    if close {
        fixture.job.close_control();
    } else {
        fixture.job.write_control();
    }
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "cancelled", "{done}");
    assert_clean(&mut fixture, &done);
}

#[test]
fn control_close_cancels() {
    cancel_with(true);
}

#[test]
fn control_byte_cancels() {
    cancel_with(false);
}

#[test]
fn host_loss_ends_the_job() {
    let mut options = sh("touch started; exec /bin/sleep 300");
    options.via_shell_host = true;
    let mut fixture = start(options);
    ready(&mut fixture);
    fixture.job.open_gate();
    wait_for("the payload", || {
        fixture.job.workspace().join("started").exists()
    });
    fixture.job.kill_host();
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "host_lost", "{done}");
    assert_clean(&mut fixture, &done);
}

#[test]
fn memory_limit_ends_the_job_with_limit_memory() {
    let mut options = Options::new(&[
        "/usr/bin/perl",
        "-e",
        "my $x = 'a' x (400 * 1024 * 1024); open(F, '>', 'allocated'); close F; sleep 300",
    ]);
    options.memory_bytes = 150 << 20;
    let mut fixture = start(options);
    ready(&mut fixture);
    fixture.job.open_gate();
    let done = finish(&mut fixture);
    assert_eq!(done["limit"], "memory", "{done}");
    assert_eq!(done["reason"], "exit", "{done}");
    assert_clean(&mut fixture, &done);
}

#[test]
fn workspace_rename_is_a_conflict() {
    let mut fixture = start(sh("touch started; exec /bin/sleep 300"));
    ready(&mut fixture);
    fixture.job.open_gate();
    wait_for("the payload", || {
        fixture.job.workspace().join("started").exists()
    });
    fixture.job.rename_workspace().unwrap();
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "workspace_conflict", "{done}");
    assert_clean(&mut fixture, &done);
}

#[test]
fn changed_fingerprint_is_cleanup_failed_and_never_confirmed() {
    let mut fixture = start(sh("touch started; exec /bin/sleep 300"));
    ready(&mut fixture);
    fixture.job.open_gate();
    wait_for("the payload", || {
        fixture.job.workspace().join("started").exists()
    });
    fixture.job.replace_canary().unwrap();
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "cleanup_failed", "{done}");
    assert_eq!(done["cleanup_confirmed"], false, "{done}");
    assert!(
        fixture.job.wait_helper_exit(Duration::from_secs(10)),
        "helper still running"
    );
    // Unconfirmed cleanup keeps both directories for the host's own recovery.
    assert_eq!(done["dirs_removed"], false, "{done}");
    assert!(fixture.job.job_root().exists());
    assert!(fixture.job.private_path().exists());
    wait_for("the payload to end", || {
        fixture.job.member_pids().is_empty()
    });
}

#[test]
fn launcher_that_cannot_exec_is_a_setup_failure() {
    let mut options = sh("touch ran");
    options.launcher = Some("/nonexistent/sandbox-exec".into());
    let mut fixture = start(options);
    let done = fixture.job.ready().unwrap();
    assert_eq!(done["event"], "done", "{done}");
    assert_eq!(done["reason"], "setup_failed", "{done}");
    assert_eq!(done["setup"]["stage"], 5, "{done}");
    // The detail is the errno of the failed exec: ENOENT.
    assert_eq!(done["setup"]["detail"], libc::ENOENT, "{done}");
    assert_eq!(done["status"], Value::Null);
    assert_clean(&mut fixture, &done);
    assert!(!fixture.job.workspace().join("ran").exists());
}

#[test]
fn wrong_host_pid_is_a_setup_failure_before_any_process_starts() {
    let mut options = sh("touch ran");
    options.host_pid = Some(std::process::id() as i32 + 7);
    let mut fixture = start(options);
    let done = fixture.job.ready().unwrap();
    assert_eq!(done["reason"], "setup_failed", "{done}");
    assert_eq!(done["setup"]["stage"], 2, "{done}");
    assert_refused(&mut fixture, &done);
    assert!(!fixture.job.workspace().join("ran").exists());
}

#[test]
fn host_that_owns_the_control_pipe_and_dies_is_host_lost_not_cancelled() {
    // The dying host closes the control pipe and exits at the same moment; the helper must not
    // report that as a cancellation. Repeated: the order of the two events is a race.
    for round in 0..5 {
        let mut options = sh("touch started; exec /bin/sleep 300");
        options.via_shell_host = true;
        options.host_owns_control = true;
        let mut fixture = start(options);
        ready(&mut fixture);
        fixture.job.open_gate();
        wait_for("the payload", || {
            fixture.job.workspace().join("started").exists()
        });
        fixture.job.kill_host();
        let done = finish(&mut fixture);
        assert_eq!(done["reason"], "host_lost", "round {round}: {done}");
        assert_eq!(done["cause"], Value::Null, "{done}");
        // A SIGKILLed host cannot clean up: the helper removed both directories.
        assert_clean(&mut fixture, &done);
    }
}

#[test]
fn an_explicit_byte_is_cancelled_even_when_the_host_is_gone() {
    let mut fixture = start(sh("touch started; exec /bin/sleep 300"));
    ready(&mut fixture);
    fixture.job.open_gate();
    wait_for("the payload", || {
        fixture.job.workspace().join("started").exists()
    });
    fixture.job.write_control();
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "cancelled", "{done}");
    assert_eq!(done["cause"], Value::Null, "{done}");
}

#[test]
fn the_helper_exits_zero_once_the_done_report_was_written() {
    let mut fixture = start(sh("exit 0"));
    ready(&mut fixture);
    fixture.job.open_gate();
    let done = finish(&mut fixture);
    assert_clean(&mut fixture, &done);
    assert_eq!(fixture.job.helper_exit_code(), Some(0));
}

#[test]
fn limits_are_visible_in_the_payload_and_nproc_is_reported() {
    let mut options = sh("{ ulimit -u; ulimit -t; ulimit -n; ulimit -c; } > limits");
    options.cpu_seconds = 600;
    options.processes = 100_000;
    let mut fixture = start(options);
    let event = ready(&mut fixture);
    fixture.job.open_gate();
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "exit", "{done}");
    assert_eq!(done["status"], 0, "{done}");
    // The wanted limit (user's processes + 100000) is clamped to the hard limit.
    let mut hard = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut hard) }, 0);
    let applied = event["nproc_limit"].as_u64().unwrap();
    assert!(
        applied <= hard.rlim_max,
        "{applied} above {}",
        hard.rlim_max
    );
    assert!(applied > 128, "{applied}");
    let text = std::fs::read_to_string(fixture.job.workspace().join("limits")).unwrap();
    let seen: Vec<&str> = text.lines().collect();
    assert_eq!(
        seen,
        [applied.to_string().as_str(), "600", "1024", "0"],
        "{text}"
    );
    assert_clean(&mut fixture, &done);
}

#[test]
fn nproc_is_counted_in_the_child_and_adds_the_budget() {
    let mut options = sh("exit 0");
    options.processes = 50;
    let mut fixture = start(options);
    let event = ready(&mut fixture);
    fixture.job.open_gate();
    let done = finish(&mut fixture);
    assert_clean(&mut fixture, &done);
    // Budget 50 on top of the user's current processes: far below the 100000 budget case.
    let applied = event["nproc_limit"].as_u64().unwrap();
    assert!(
        (51..50 + 20_000).contains(&applied),
        "unexpected nproc limit {applied}"
    );
    // The baseline is the user's count (the payload root included) the budget was added to:
    // the budget counts the root, so the limit is `baseline - 1 + budget`.
    let baseline = event["nproc_baseline"].as_u64().unwrap();
    assert_eq!(applied + 1 - baseline, 50, "{event}");
}

#[test]
fn a_cpu_limit_that_ends_the_final_child_is_reported_as_limit_cpu() {
    let mut options = Options::new(&["/usr/bin/perl", "-e", "1 while 1;"]);
    options.cpu_seconds = 1;
    let mut fixture = start(options);
    ready(&mut fixture);
    fixture.job.open_gate();
    let done = finish(&mut fixture);
    assert_eq!(done["limit"], "cpu", "{done}");
    assert_eq!(done["reason"], "exit", "{done}");
    assert_clean(&mut fixture, &done);
}

#[test]
fn the_token_never_appears_in_a_report_or_in_the_helper_stderr() {
    const TOKEN: &str = "tok-5f3a9c-never-print-me";
    for launcher in [None, Some("/nonexistent/sandbox-exec".to_owned())] {
        let failing = launcher.is_some();
        let mut options = sh("echo \"$WW_PROXY_TOKEN\" > got");
        options.environment.push(format!("WW_PROXY_TOKEN={TOKEN}"));
        options.capture_helper_stderr = true;
        options.launcher = launcher;
        let mut fixture = start(options);
        let first = fixture.job.ready().unwrap();
        if !failing {
            assert_eq!(first["event"], "ready", "{first}");
            fixture.job.open_gate();
        }
        let done = finish(&mut fixture);
        assert_clean(&mut fixture, &done);
        let reports = format!("{:?}", fixture.job.all_events());
        assert!(!reports.contains(TOKEN), "token in a report: {reports}");
        assert!(!fixture.job.helper_stderr().contains(TOKEN));
        let got = fixture.job.workspace().join("got");
        if failing {
            assert!(!got.exists());
        } else {
            // Positive control: the payload does receive it.
            assert_eq!(std::fs::read_to_string(got).unwrap().trim(), TOKEN);
        }
    }
}

const FD_PROBE: &str = r#"
unsafe extern "C" {
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
}
fn main() {
    let open: Vec<String> = (0..1024)
        .filter(|fd| unsafe { fcntl(*fd, 1) } >= 0)
        .map(|fd| fd.to_string())
        .collect();
    std::fs::write("fds", open.join(" ")).unwrap();
}
"#;

#[test]
fn the_payload_holds_exactly_descriptors_0_1_2() {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("fds.rs");
    std::fs::write(&source, FD_PROBE).unwrap();
    let bytes = compiled(&BYTES, &source);
    let mut fixture = start(Options::new(&["./fdprobe"]));
    install(&fixture, "fdprobe", bytes);
    ready(&mut fixture);
    fixture.job.open_gate();
    let done = finish(&mut fixture);
    assert_eq!(done["status"], 0, "{done}");
    let seen = std::fs::read_to_string(fixture.job.workspace().join("fds")).unwrap();
    assert_eq!(seen, "0 1 2", "descriptors of the payload");
    assert_clean(&mut fixture, &done);
}

#[test]
fn a_grandchild_has_no_host_ports_bootstrap_or_exceptions() {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/native_process_probe.rs");
    let bytes = compiled(&BYTES, &source);
    // The shell is the payload, the probe its child: a grandchild of the final child.
    let mut fixture = start(sh("./machprobe mach-state > mach.out; echo $? > mach.rc"));
    install(&fixture, "machprobe", bytes);
    ready(&mut fixture);
    fixture.job.open_gate();
    let done = finish(&mut fixture);
    assert_eq!(done["reason"], "exit", "{done}");
    let workspace = fixture.job.workspace();
    assert_eq!(
        std::fs::read_to_string(workspace.join("mach.rc"))
            .unwrap()
            .trim(),
        "0"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("mach.out"))
            .unwrap()
            .trim(),
        "registered=false;bootstrap=false;access_retained=true;exceptions=false"
    );
    assert_clean(&mut fixture, &done);
}

fn unique_id(pid: i32) -> Option<u64> {
    let mut info = [0_u64; 7];
    let size = std::mem::size_of_val(&info) as libc::c_int;
    let read = unsafe { libc::proc_pidinfo(pid, 17, 0, info.as_mut_ptr().cast(), size) };
    (read == size).then_some(info[2])
}

#[test]
fn owner_lock_records_pid_and_unique_id_of_the_helper() {
    let mut fixture = start(sh("exec /bin/sleep 300"));
    ready(&mut fixture);
    let (pid, unique) = fixture.job.lock_record().expect("owner.lock record");
    assert_eq!(pid, fixture.job.spawned_pid());
    assert_eq!(Some(unique), unique_id(pid));
    assert_ne!(unique, 0);
    fixture.job.close_control();
    let done = finish(&mut fixture);
    assert_clean(&mut fixture, &done);
}

#[test]
fn a_lock_held_by_somebody_else_fails_at_stage_4_without_a_record() {
    let mut options = sh("touch ran");
    options.fault = Some(Fault::ForeignLock);
    let mut fixture = start(options);
    let done = fixture.job.ready().unwrap();
    assert_eq!(done["setup"]["stage"], 4, "{done}");
    assert_refused(&mut fixture, &done);
    assert!(fixture.job.lock_record().is_none());
    assert!(!fixture.job.workspace().join("ran").exists());
}

#[test]
fn descriptors_and_directories_that_do_not_match_the_description_are_refused() {
    for fault in [
        Fault::JobIdentity,
        Fault::CanaryIdentity,
        Fault::FenceIdentity,
        Fault::RootIdentity,
        Fault::CwdIdentity,
        Fault::WrongLockFile,
    ] {
        let mut options = sh("touch ran");
        options.fault = Some(fault);
        let mut fixture = start(options);
        let done = fixture.job.ready().unwrap();
        assert_eq!(done["setup"]["stage"], 2, "{fault:?}: {done}");
        assert_refused(&mut fixture, &done);
        assert!(!fixture.job.workspace().join("ran").exists(), "{fault:?}");
    }
}

#[test]
fn an_oversize_or_invalid_job_description_is_a_stage_1_failure() {
    for bytes in [
        vec![b'{'; (1 << 20) + 2],
        b"not json".to_vec(),
        b"{}".to_vec(),
    ] {
        let mut options = sh("touch ran");
        options.raw_job = Some(bytes);
        let mut fixture = start(options);
        let done = fixture.job.ready().unwrap();
        assert_eq!(done["reason"], "setup_failed", "{done}");
        assert_eq!(done["setup"]["stage"], 1, "{done}");
        assert!(fixture.job.member_pids().is_empty());
        assert!(!fixture.job.workspace().join("ran").exists());
    }
}

#[test]
fn a_job_description_that_never_ends_fails_at_stage_1_after_the_deadline() {
    let mut options = sh("touch ran");
    options.raw_job = Some(b"{\"host_pid\":".to_vec());
    options.hold_job_open = true;
    let mut fixture = start(options);
    let started = Instant::now();
    let done = fixture.job.ready().unwrap();
    assert_eq!(done["setup"]["stage"], 1, "{done}");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(4) && waited < Duration::from_secs(12),
        "{waited:?}"
    );
}
