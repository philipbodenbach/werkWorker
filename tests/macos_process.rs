//! Real Apple Silicon tests of the explicitly limited Seatbelt mode.
//! These tests never skip a failed isolation probe; run natively on macOS 15+.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::{os::fd::AsRawFd, path::PathBuf, process::Command, time::Duration};
use tokio_util::sync::CancellationToken;
use werk_worker::runtime::{NativeSandboxConfig, Sandbox, Workspace};

#[path = "support/platform.rs"]
mod platform;

/// The injected review store of a test: next to the workspace folder, so it goes with the
/// test's temporary folder and the real state home is never used.
fn store_next_to(workspace: &std::path::Path) -> PathBuf {
    workspace.parent().unwrap().join("review-store")
}

struct Fixture {
    root: tempfile::TempDir,
    workspace: Workspace,
    probe: PathBuf,
    sandbox: Sandbox,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_root(tempfile::tempdir().unwrap()).await
    }

    async fn with_root(root: tempfile::TempDir) -> Self {
        let workspace_path = root.path().join("workspace ü with spaces");
        std::fs::create_dir(&workspace_path).unwrap();
        let probe = workspace_path.join("native probe");
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/native_process_probe.rs");
        let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--edition=2024", "-C", "debuginfo=0"])
            .arg(source)
            .arg("-o")
            .arg(&probe)
            .output()
            .unwrap();
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let workspace = Workspace::open(&workspace_path).await.unwrap();
        let sandbox = Sandbox {
            native: NativeSandboxConfig {
                macos_path_based_workspace: true,
                macos_system_task_access: true,
                review_store: Some(store_next_to(&workspace_path)),
                ..Default::default()
            },
            // The test host already has a VM map before fork. The backend must
            // reject a requested limit it cannot lower, rather than ignore it.
            limits: werk_worker::runtime::ProcessLimits {
                memory_bytes: 1024 * 1024 * 1024 * 1024,
                ..Default::default()
            },
            ..Default::default()
        };
        Self {
            root,
            workspace,
            probe,
            sandbox,
        }
    }

    async fn run(&self, writable: bool, arguments: &[&str]) -> werk_worker::runtime::ProcessOutput {
        let argv: Vec<_> = std::iter::once(self.probe.to_string_lossy().into_owned())
            .chain(arguments.iter().map(|value| (*value).to_owned()))
            .collect();
        self.sandbox
            .run(
                &self.workspace,
                writable,
                &argv,
                ".",
                CancellationToken::new(),
            )
            .await
            .expect("native sandbox must be available and enforce required limits")
    }

    fn outside(&self, arguments: &[&str]) -> std::process::Output {
        Command::new(&self.probe)
            .args(arguments)
            .current_dir(&self.workspace.path)
            .output()
            .unwrap()
    }
}

fn assert_probe_denied(output: &werk_worker::runtime::ProcessOutput, operation: &str) {
    // Only the running probe emits this marker and exits 77. A launcher error,
    // signal, or timeout must not count as evidence of the sandbox boundary.
    assert_eq!(output.exit_code, Some(77), "{operation}: {output:?}");
    assert!(
        output.stderr.contains("probe denied/error:"),
        "{operation}: the payload must report the denied operation: {output:?}"
    );
    assert!(!output.timed_out && !output.cancelled, "{output:?}");
}

#[tokio::test]
async fn system_and_workspace_executables_start_through_canonical_and_alias_paths() {
    // Pick a system alias explicitly; an arbitrary TMPDIR must not silently
    // turn this into two identical paths or skip the alias regression.
    let fixture = Fixture::with_root(tempfile::tempdir_in("/private/tmp").unwrap()).await;
    let canonical = std::fs::canonicalize(&fixture.probe).unwrap();
    let alias = PathBuf::from("/").join(canonical.strip_prefix("/private").unwrap());
    assert_ne!(canonical, alias);
    assert_eq!(std::fs::canonicalize(&alias).unwrap(), canonical);
    let marker = "native loader reached payload";
    let mut failures = Vec::new();
    for (label, executable, arguments, expected_stdout) in [
        (
            "system",
            PathBuf::from("/usr/bin/true"),
            vec![],
            String::new(),
        ),
        (
            "canonical workspace",
            canonical,
            vec!["echo", marker],
            format!("{}:{marker}\n", marker.len()),
        ),
        (
            "aliased workspace",
            alias,
            vec!["echo", marker],
            format!("{}:{marker}\n", marker.len()),
        ),
    ] {
        let argv = std::iter::once(executable.to_string_lossy().into_owned())
            .chain(arguments.iter().map(|value| (*value).to_owned()))
            .collect::<Vec<_>>();
        // First run the freshly built workspace executable inside. An outside
        // execution must not warm a code-signing/loader cache before this check.
        let inside = fixture
            .sandbox
            .run(
                &fixture.workspace,
                false,
                &argv,
                ".",
                CancellationToken::new(),
            )
            .await;
        let outside = Command::new(&executable)
            .args(&arguments)
            .current_dir(&fixture.workspace.path)
            .output();
        match outside {
            Ok(output)
                if output.status.success() && output.stdout == expected_stdout.as_bytes() => {}
            result => failures.push(format!("{label}, outside control: {result:?}")),
        }
        match inside {
            Ok(output)
                if output.exit_code == Some(0)
                    && output.stdout == expected_stdout
                    && !output.timed_out
                    && !output.cancelled => {}
            result => failures.push(format!("{label}, inside sandbox: {result:?}")),
        }
    }
    assert!(
        failures.is_empty(),
        "Native startup matrix failed:\n{}",
        failures.join("\n")
    );
}

#[tokio::test]
async fn native_mode_requires_explicit_trusted_host_selection() {
    let root = tempfile::tempdir().unwrap();
    let workspace = Workspace::open(root.path()).await.unwrap();
    let error = Sandbox::default()
        .run(
            &workspace,
            false,
            &["/usr/bin/true".into()],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "sandbox_requirement_unavailable");
}

#[tokio::test]
async fn system_task_access_exception_requires_separate_host_opt_in() {
    let mut fixture = Fixture::new().await;
    // An existing host configuration accepts only the path/rename limitation;
    // adding a new native exception must not silently expand that selection.
    fixture.sandbox.native = serde_json::from_value(serde_json::json!({
        "macos_path_based_workspace": true,
    }))
    .unwrap();
    assert!(!fixture.sandbox.native.macos_system_task_access);
    let argv = vec![
        fixture.probe.to_string_lossy().into_owned(),
        "write".into(),
        "must-not-run".into(),
        "unapproved task-access exception".into(),
    ];
    let error = fixture
        .sandbox
        .run(
            &fixture.workspace,
            true,
            &argv,
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "sandbox_requirement_unavailable");
    assert!(
        error.message.contains("macos_system_task_access"),
        "{error:?}"
    );
    assert!(!fixture.workspace.path.join("must-not-run").exists());
}

#[tokio::test]
async fn impossible_address_space_limit_fails_before_untrusted_code() {
    let mut fixture = Fixture::new().await;
    fixture.sandbox.limits.memory_bytes = 1;
    let argv = vec![
        fixture.probe.to_string_lossy().into_owned(),
        "write".into(),
        "must-not-run".into(),
        "escaped setup failure".into(),
    ];
    let error = fixture
        .sandbox
        .run(
            &fixture.workspace,
            true,
            &argv,
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "sandbox_requirement_unavailable");
    assert!(!fixture.workspace.path.join("must-not-run").exists());
}

#[tokio::test]
async fn read_write_stdin_argv_and_exit_status_are_native() {
    let fixture = Fixture::new().await;
    let contract = fixture
        .sandbox
        .execution_description(&fixture.workspace, false)
        .await
        .unwrap();
    assert_eq!(contract["configuration_version"], 10);
    assert_eq!(
        contract["host_requirements"],
        "unprivileged-uid;host-port-IKOT_HOST-only;task-access-system-taskgated-only"
    );
    assert_eq!(
        contract["host_ipc"],
        "denied-except-verified-system-task-access"
    );
    assert_eq!(
        contract["task_access_exception"],
        serde_json::json!({
            "service": "com.apple.taskgated",
            "registry": "privileged-bootstrap-lookup",
            "user_getter": "retained-send-right",
            "scope": "system-service-only",
        })
    );
    for version in [1, 2, 3, 4, 5, 6, 7, 8, 9] {
        let mut legacy = contract.clone();
        legacy["configuration_version"] = version.into();
        assert_eq!(
            fixture
                .sandbox
                .verify_execution_description(&fixture.workspace, false, &legacy)
                .await
                .unwrap_err()
                .code,
            "sandbox_contract_changed",
            "configuration version {version} must require a new approval"
        );
    }
    for change in ["changed", "missing"] {
        let mut altered = contract.clone();
        match change {
            "changed" => altered["task_access_exception"]["service"] = "another-service".into(),
            "missing" => {
                altered
                    .as_object_mut()
                    .unwrap()
                    .remove("task_access_exception");
            }
            _ => unreachable!(),
        }
        assert_eq!(
            fixture
                .sandbox
                .verify_execution_description(&fixture.workspace, false, &altered)
                .await
                .unwrap_err()
                .code,
            "sandbox_contract_changed",
            "{change} task-access exception must require a new approval"
        );
    }
    let echo = fixture
        .run(
            false,
            &["echo", "", "space value", "Grüße 世界", "$(not-a-shell)"],
        )
        .await;
    assert_eq!(echo.exit_code, Some(0), "{}", echo.stderr);
    assert_eq!(
        echo.stdout,
        "0:\n11:space value\n14:Grüße 世界\n14:$(not-a-shell)\n"
    );
    let argv = vec![fixture.probe.to_string_lossy().into_owned(), "stdin".into()];
    let input = "literal stdin\n'\"$(); 世界";
    let output = fixture
        .sandbox
        .run_with_stdin(
            &fixture.workspace,
            false,
            &argv,
            ".",
            CancellationToken::new(),
            input,
        )
        .await
        .unwrap();
    assert_eq!(output.stdout, input);
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    let written = fixture
        .run(true, &["write", "created.txt", "native contents"])
        .await;
    assert_eq!(written.exit_code, Some(0), "{}", written.stderr);
    assert_eq!(
        fixture.workspace.read("created.txt", 100).await.unwrap(),
        b"native contents"
    );
    assert_eq!(
        fixture.run(false, &["read", "created.txt"]).await.stdout,
        "native contents"
    );
    let denied = fixture
        .run(false, &["write", "created.txt", "forbidden"])
        .await;
    assert_probe_denied(&denied, "read-only write");
    assert_eq!(
        fixture.workspace.read("created.txt", 100).await.unwrap(),
        b"native contents"
    );
    // 125 is a valid application exit, distinct from the supervisor's setup pipe.
    assert_eq!(
        fixture.run(false, &["exit", "125"]).await.exit_code,
        Some(125)
    );
}

#[tokio::test]
async fn outside_files_network_and_host_ipc_have_positive_controls() {
    let fixture = Fixture::new().await;
    let secret = fixture.root.path().join("synthetic-host-secret");
    std::fs::write(&secret, "only a test marker").unwrap();
    let secret = secret.to_str().unwrap();
    for mode in ["read", "exec-read"] {
        let outside = fixture.outside(&[mode, secret]);
        assert!(outside.status.success(), "{mode}: {outside:?}");
        assert_eq!(outside.stdout, b"only a test marker", "{mode}");
        assert_probe_denied(&fixture.run(false, &[mode, secret]).await, mode);
    }
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = tcp.local_addr().unwrap().to_string();
    assert!(fixture.outside(&["tcp", &address]).status.success());
    assert_probe_denied(&fixture.run(false, &["tcp", &address]).await, "tcp");
    let socket = fixture.root.path().join("host.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let socket = socket.to_str().unwrap();
    assert!(fixture.outside(&["unix-socket", socket]).status.success());
    assert_probe_denied(
        &fixture.run(false, &["unix-socket", socket]).await,
        "unix-socket",
    );
    let secret_fd = std::fs::File::open(secret).unwrap();
    // Deliberately inheritable host descriptor: the native child must close it.
    assert_eq!(
        unsafe { libc::fcntl(secret_fd.as_raw_fd(), libc::F_SETFD, 0) },
        0
    );
    let number = secret_fd.as_raw_fd().to_string();
    assert!(fixture.outside(&["inherited-fd", &number]).status.success());
    assert_probe_denied(
        &fixture.run(false, &["inherited-fd", &number]).await,
        "inherited-fd",
    );
}

#[tokio::test]
async fn verified_task_access_exception_and_setter_denial_survive_exec() {
    let fixture = Fixture::new().await;
    for mode in ["mach-special-ports", "exec-mach-special-ports"] {
        let outside = fixture.outside(&[mode]);
        assert!(
            outside.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&outside.stderr)
        );
        // A real live send right proves the getter works on this native host;
        // no message is sent to the system taskgated endpoint.
        assert_eq!(
            String::from_utf8(outside.stdout).unwrap().trim(),
            "access_get=0;access_live=true;bootstrap_set=0",
            "{mode}: positive control"
        );
        let inside = fixture.run(false, &[mode]).await;
        assert_eq!(inside.exit_code, Some(0), "{mode}: {}", inside.stderr);
        // The launcher authenticates the retained taskgated endpoint before
        // execution. This payload checks the documented getter exception and
        // the setter's exact KERN_DENIED=53, including after a second exec.
        assert_eq!(
            inside.stdout.trim(),
            "access_get=0;access_live=true;bootstrap_set=53",
            "{mode}: sandbox boundary"
        );
    }
}

#[tokio::test]
async fn forks_detaches_and_posix_spawn_are_denied_before_descendant_code() {
    let fixture = Fixture::new().await;
    let positive = fixture.workspace.path.join("outside-detached");
    assert!(
        fixture
            .outside(&["fork-detach", positive.to_str().unwrap()])
            .status
            .success()
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        positive.exists(),
        "positive control must prove detach/write works on host"
    );
    let marker = fixture.workspace.path.join("sandbox-detached");
    let detached = fixture
        .run(true, &["fork-detach", marker.to_str().unwrap()])
        .await;
    assert_eq!(detached.exit_code, Some(77), "{detached:?}");
    assert!(detached.stderr.contains("fork denied:"), "{detached:?}");
    assert!(!marker.exists());
    assert!(
        fixture
            .outside(&["spawn", "/usr/bin/true"])
            .status
            .success()
    );
    assert_probe_denied(
        &fixture.run(false, &["spawn", "/usr/bin/true"]).await,
        "spawn",
    );
}

#[tokio::test]
async fn timeout_and_cancellation_reap_before_reporting_completion() {
    let mut fixture = Fixture::new().await;
    fixture.sandbox.limits.timeout_ms = 100;
    let timed = fixture
        .run(true, &["late-write", "ready", "late", "1000"])
        .await;
    assert!(timed.timed_out && !timed.cancelled, "{timed:?}");
    assert!(!fixture.workspace.path.join("late").exists());
    fixture.sandbox.limits.timeout_ms = 10_000;
    let cancel = CancellationToken::new();
    let child_cancel = cancel.clone();
    let ready = fixture.workspace.path.join("cancel-ready");
    let argv = vec![
        fixture.probe.to_string_lossy().into_owned(),
        "late-write".into(),
        "cancel-ready".into(),
        "cancel-late".into(),
        "1000".into(),
    ];
    let monitor = async {
        for _ in 0..500 {
            if ready.exists() {
                cancel.cancel();
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("native probe never started");
    };
    let (output, _) = tokio::join!(
        fixture
            .sandbox
            .run(&fixture.workspace, true, &argv, ".", child_cancel),
        monitor
    );
    let output = output.unwrap();
    assert!(output.cancelled && !output.timed_out);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(!fixture.workspace.path.join("cancel-late").exists());
    assert!(!fixture.workspace.path.join("late").exists());
}

#[tokio::test]
async fn host_exit_fixture() {
    let Some(root) = std::env::var_os("WERK_MACOS_HOST_EXIT_FIXTURE") else {
        return;
    };
    let root = PathBuf::from(root);
    let workspace = Workspace::open(&root).await.unwrap();
    let sandbox = Sandbox {
        native: NativeSandboxConfig {
            macos_path_based_workspace: true,
            macos_system_task_access: true,
            review_store: Some(store_next_to(&root)),
            ..Default::default()
        },
        limits: werk_worker::runtime::ProcessLimits {
            memory_bytes: 1024 * 1024 * 1024 * 1024,
            timeout_ms: 10_000,
            ..Default::default()
        },
        ..Default::default()
    };
    // This embedding-host subprocess receives the synthetic secret, while its
    // sandboxed process must receive only the backend's fixed environment.
    assert_eq!(
        std::env::var("WERK_NATIVE_TEST_SECRET").unwrap(),
        "synthetic environment marker"
    );
    let probe = root.join("native probe");
    // Register an actual synthetic Mach send right in this isolated host.
    // A regular child must inherit it and send the marker to our receive right.
    unsafe extern "C" {
        static mach_task_self_: u32;
        fn mach_port_allocate(task: u32, right: i32, port: *mut u32) -> i32;
        fn mach_port_insert_right(task: u32, name: u32, right: u32, kind: u32) -> i32;
        fn mach_ports_register(task: u32, ports: *mut u32, count: u32) -> i32;
        fn mach_msg(
            message: *mut std::ffi::c_void,
            option: u32,
            send_size: u32,
            receive_limit: u32,
            receive_name: u32,
            timeout: u32,
            notify: u32,
        ) -> i32;
    }
    let task = unsafe { mach_task_self_ };
    let mut host_port = 0;
    assert_eq!(unsafe { mach_port_allocate(task, 1, &mut host_port) }, 0);
    assert_eq!(
        unsafe { mach_port_insert_right(task, host_port, host_port, 20) },
        0
    );
    assert_eq!(unsafe { mach_ports_register(task, &mut host_port, 1) }, 0);
    let outside_mach = Command::new(&probe).arg("mach-state").output().unwrap();
    assert_eq!(outside_mach.status.code(), Some(77));
    assert!(
        String::from_utf8(outside_mach.stdout)
            .unwrap()
            .contains("registered=true")
    );
    let mut received = [0_u32; 32];
    assert_eq!(
        unsafe {
            mach_msg(
                received.as_mut_ptr().cast(),
                2 | 0x100,
                0,
                std::mem::size_of_val(&received) as u32,
                host_port,
                1000,
                0,
            )
        },
        0
    );
    assert_eq!(
        received[5], 1112,
        "positive control did not reach host Mach endpoint"
    );
    let inside_mach = sandbox
        .run(
            &workspace,
            false,
            &[probe.to_string_lossy().into_owned(), "mach-state".into()],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(inside_mach.exit_code, Some(0), "{inside_mach:?}");
    assert_eq!(
        inside_mach.stdout.trim(),
        "registered=false;bootstrap=false;access_retained=true;exceptions=false"
    );
    let outside = Command::new(&probe)
        .args(["env", "WERK_NATIVE_TEST_SECRET"])
        .output()
        .unwrap();
    assert_eq!(outside.status.code(), Some(77));
    assert_eq!(
        String::from_utf8(outside.stdout).unwrap().trim(),
        "synthetic environment marker"
    );
    let inside = sandbox
        .run(
            &workspace,
            false,
            &[
                probe.to_string_lossy().into_owned(),
                "env".into(),
                "WERK_NATIVE_TEST_SECRET".into(),
            ],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(inside.exit_code, Some(0), "{}", inside.stderr);
    assert!(inside.stdout.is_empty());
    let argv = vec![
        root.join("native probe").to_string_lossy().into_owned(),
        "late-write".into(),
        "crash-ready".into(),
        "crash-late".into(),
        "1500".into(),
    ];
    sandbox
        .run(&workspace, true, &argv, ".", CancellationToken::new())
        .await
        .unwrap();
}

#[tokio::test]
async fn supervisor_survives_embedding_host_sigkill_and_prevents_late_write() {
    let fixture = Fixture::new().await;
    let host_tmp = std::env::temp_dir().join(format!("werk_f1_host_tmp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&host_tmp);
    std::fs::create_dir(&host_tmp).unwrap();
    let mut host = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "host_exit_fixture", "--nocapture"])
        .env("TMPDIR", &host_tmp)
        .env("WERK_MACOS_HOST_EXIT_FIXTURE", &fixture.workspace.path)
        .env("WERK_NATIVE_TEST_SECRET", "synthetic environment marker")
        .spawn()
        .unwrap();
    let ready = fixture.workspace.path.join("crash-ready");
    for _ in 0..500 {
        if ready.exists() {
            break;
        }
        assert!(
            host.try_wait().unwrap().is_none(),
            "fixture host failed before starting a process"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(ready.exists());
    host.kill().unwrap();
    host.wait().unwrap();
    tokio::time::sleep(Duration::from_millis(1800)).await;
    assert!(!fixture.workspace.path.join("crash-late").exists());
    let leftovers: Vec<_> = std::fs::read_dir(&host_tmp)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n.to_string_lossy().starts_with("werk_process_"))
        .collect();
    let _ = std::fs::remove_dir_all(&host_tmp);
    assert!(leftovers.is_empty(), "private temp leaked: {leftovers:?}");
}

// Early supervisor exits must not leak the private temp directory when the
// host dies right after fork. The fixture host registers atfork handlers: the
// child handler delays only the first fork (the supervisor, before its getppid
// check) and the parent handler exits the host immediately.
mod early_exit {
    use std::sync::atomic::{AtomicBool, Ordering};
    pub static FIRST_FORK: AtomicBool = AtomicBool::new(true);
    pub static DELAY_CHILD: AtomicBool = AtomicBool::new(false);
    pub extern "C" fn prepare() {
        DELAY_CHILD.store(FIRST_FORK.swap(false, Ordering::SeqCst), Ordering::SeqCst);
    }
    pub extern "C" fn parent() {
        if DELAY_CHILD.load(Ordering::SeqCst) {
            unsafe { libc::_exit(0) }
        }
    }
    pub extern "C" fn child() {
        if DELAY_CHILD.load(Ordering::SeqCst) {
            unsafe { libc::usleep(300_000) };
            DELAY_CHILD.store(false, Ordering::SeqCst);
        }
    }
}

#[tokio::test]
async fn early_exit_fixture() {
    let Some(root) = std::env::var_os("WERK_MACOS_EARLY_EXIT_FIXTURE") else {
        return;
    };
    let workspace = Workspace::open(&PathBuf::from(&root)).await.unwrap();
    let sandbox = Sandbox {
        native: NativeSandboxConfig {
            macos_path_based_workspace: true,
            macos_system_task_access: true,
            review_store: Some(store_next_to(&PathBuf::from(&root))),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        unsafe {
            libc::pthread_atfork(
                Some(early_exit::prepare),
                Some(early_exit::parent),
                Some(early_exit::child),
            )
        },
        0
    );
    // The parent atfork handler terminates this process right after the fork.
    let _ = sandbox
        .run(
            &workspace,
            false,
            &["/usr/bin/true".into()],
            ".",
            CancellationToken::new(),
        )
        .await;
    unreachable!("the fixture host must exit in its parent atfork handler");
}

#[tokio::test]
async fn early_supervisor_exit_after_host_death_removes_private_temp() {
    let fixture = Fixture::new().await;
    let host_tmp = std::env::temp_dir().join(format!("werk_f2_host_tmp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&host_tmp);
    std::fs::create_dir(&host_tmp).unwrap();
    let mut host = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "early_exit_fixture", "--nocapture"])
        .env("TMPDIR", &host_tmp)
        .env("WERK_MACOS_EARLY_EXIT_FIXTURE", &fixture.workspace.path)
        .spawn()
        .unwrap();
    let status = host.wait().unwrap();
    let leftovers = || -> Vec<_> {
        std::fs::read_dir(&host_tmp)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().starts_with("werk_process_"))
            .collect()
    };
    let mut remaining = leftovers();
    for _ in 0..200 {
        if remaining.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        remaining = leftovers();
    }
    let _ = std::fs::remove_dir_all(&host_tmp);
    assert!(status.success(), "fixture host: {status:?}");
    assert!(remaining.is_empty(), "private temp leaked: {remaining:?}");
}

// All host-port mutations live in a separate test process. Never change the
// ports of the parallel test harness or its embedding Tokio runtime.
mod host_ports {
    // mach/task_special_ports.h: selector 2, distinct from IKOT_HOST (type 3).
    pub const TASK_HOST_PORT: i32 = 2;
    unsafe extern "C" {
        pub static mach_task_self_: u32;
        pub fn mach_port_deallocate(task: u32, name: u32) -> i32;
        pub fn mach_port_kobject(task: u32, name: u32, kind: *mut u32, address: *mut u64) -> i32;
        pub fn mach_port_allocate(task: u32, right: i32, port: *mut u32) -> i32;
        pub fn mach_port_insert_right(task: u32, name: u32, right: u32, kind: u32) -> i32;
        pub fn task_get_special_port(task: u32, which: i32, port: *mut u32) -> i32;
        pub fn task_set_special_port(task: u32, which: i32, port: u32) -> i32;
        pub fn mach_msg(
            message: *mut std::ffi::c_void,
            options: u32,
            send: u32,
            receive: u32,
            port: u32,
            timeout: u32,
            notify: u32,
        ) -> i32;
    }

    pub unsafe fn endpoint() -> u32 {
        let task = unsafe { mach_task_self_ };
        let mut port = 0;
        // No allocation/panic in the atfork child callback.
        if unsafe { mach_port_allocate(task, 1, &mut port) } != 0
            || unsafe { mach_port_insert_right(task, port, port, 20) } != 0
        {
            unsafe { libc::_exit(119) }
        }
        port
    }

    pub extern "C" fn replace_after_fork() {
        unsafe {
            let port = endpoint();
            if task_set_special_port(mach_task_self_, TASK_HOST_PORT, port) != 0 {
                libc::_exit(119);
            }
        }
    }
}

#[tokio::test]
async fn custom_host_port_fixture() {
    let Some(mode) = std::env::var_os("WERK_MACOS_HOST_PORT_FIXTURE") else {
        return; // subprocess entry point; invoked by both mandatory parent tests
    };
    use host_ports::*;
    let fixture = Fixture::new().await;
    let task = unsafe { mach_task_self_ };
    let mut normal = 0;
    assert_eq!(
        unsafe { task_get_special_port(task, TASK_HOST_PORT, &mut normal) },
        0
    );
    #[allow(deprecated)]
    let host_self = unsafe { libc::mach_host_self() };
    assert_ne!(host_self, 0);
    assert_eq!(
        normal, host_self,
        "fixture selector must identify the actual host port"
    );
    let released = unsafe { mach_port_deallocate(task, host_self) };
    assert_eq!(released, 0);
    let endpoint = unsafe { endpoint() };
    let installed = unsafe { task_set_special_port(task, TASK_HOST_PORT, endpoint) };
    if installed != 0 {
        // A protected developer Mac must enforce the kernel's own denial.
        // Hosted CI requires the custom-port case so it cannot pass by taking
        // this branch instead of reproducing its observed SIP configuration.
        assert_ne!(
            std::env::var("WERK_REQUIRE_CUSTOM_MACH_HOST_PORT").as_deref(),
            Ok("1"),
            "CI must exercise custom host-port injection; status={installed}"
        );
        assert_eq!(installed, 8, "expected KERN_NO_ACCESS from SIP");
        let control = fixture.run(false, &["exit", "0"]).await;
        assert_eq!(control.exit_code, Some(0), "{control:?}");
        return;
    }

    // Positive control: the installed custom slot is a working IPC endpoint in
    // this isolated parent. Verify its type before sending a userspace message.
    let mut custom = 0;
    let queried = unsafe { task_get_special_port(task, TASK_HOST_PORT, &mut custom) };
    let mut kind = u32::MAX;
    let mut address = 0_u64;
    let inspected = unsafe { mach_port_kobject(task, custom, &mut kind, &mut address) };
    let sent = if queried == 0 && inspected == 0 && kind == 0 {
        let mut message = [19_u32, 24, custom, 0, 0, 1113];
        unsafe { mach_msg(message.as_mut_ptr().cast(), 1 | 0x10, 24, 0, 0, 1000, 0) }
    } else {
        -1
    };
    let released = unsafe { mach_port_deallocate(task, custom) };

    // BSD fork refreshes the child's security tokens and replaces its host
    // slot with the ordinary kernel host port. Check that behavior directly;
    // sending the userspace marker to that kernel port would trigger a fatal
    // Mach message-type guard. The atfork negative case below injects its
    // custom port after this kernel reset, before the supervisor validates it.
    let child = unsafe { libc::fork() };
    if child == 0 {
        unsafe {
            let child_task = mach_task_self_;
            let mut child_host = 0;
            if task_get_special_port(child_task, TASK_HOST_PORT, &mut child_host) != 0 {
                libc::_exit(118);
            }
            let mut child_kind = u32::MAX;
            let mut child_address = 0_u64;
            if mach_port_kobject(child_task, child_host, &mut child_kind, &mut child_address) != 0 {
                libc::_exit(117);
            }
            if child_kind != 3 {
                // IKOT_HOST, not the custom userspace endpoint
                libc::_exit(116);
            }
            if mach_port_deallocate(child_task, child_host) != 0 {
                libc::_exit(115);
            }
            libc::_exit(0);
        }
    }
    assert_eq!(
        unsafe { task_set_special_port(task, TASK_HOST_PORT, normal) },
        0
    );
    assert!(child > 0);
    let mut status = 0;
    let waited = loop {
        let result = unsafe { libc::waitpid(child, &mut status, 0) };
        if result < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break result;
    };
    assert_eq!(waited, child);
    let exit = libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status));
    let signal = libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status));
    assert_eq!(
        exit,
        Some(0),
        "fork host-port control failed: exit={exit:?}, signal={signal:?}, raw_status={status}"
    );
    assert_eq!(queried, 0);
    assert_eq!(custom, endpoint);
    assert_eq!(inspected, 0);
    assert_eq!(kind, 0, "installed host slot must be a userspace endpoint");
    assert_eq!(sent, 0, "custom host endpoint must accept the marker");
    assert_eq!(released, 0);
    let mut received = [0_u32; 32];
    let received_status = unsafe {
        mach_msg(
            received.as_mut_ptr().cast(),
            2 | 0x100,
            0,
            std::mem::size_of_val(&received) as u32,
            endpoint,
            1000,
            0,
        )
    };
    assert_eq!(received_status, 0);
    assert_eq!(
        received[5], 1113,
        "custom host endpoint must receive the marker"
    );

    // The same normal host successfully runs isolated code before tampering.
    let control = fixture.run(false, &["exit", "0"]).await;
    assert_eq!(control.exit_code, Some(0), "{control:?}");
    if mode == "after-fork" {
        assert_eq!(
            unsafe { libc::pthread_atfork(None, None, Some(replace_after_fork)) },
            0
        );
    } else {
        assert_eq!(mode, "before-launch");
        assert_eq!(
            unsafe { task_set_special_port(task, TASK_HOST_PORT, endpoint) },
            0
        );
    }
    let argv = vec![
        fixture.probe.to_string_lossy().into_owned(),
        "write".into(),
        "must-not-run".into(),
        "escaped host port".into(),
    ];
    let result = fixture
        .sandbox
        .run(
            &fixture.workspace,
            true,
            &argv,
            ".",
            CancellationToken::new(),
        )
        .await;
    assert_eq!(
        unsafe { task_set_special_port(task, TASK_HOST_PORT, normal) },
        0
    );
    let error = result.unwrap_err();
    assert_eq!(error.code, "sandbox_requirement_unavailable");
    assert!(error.message.contains("stage=9, detail=0"), "{error:?}");
    assert!(!fixture.workspace.path.join("must-not-run").exists());
    // No sandbox payload may send to the host's custom endpoint either.
    assert_eq!(
        unsafe {
            mach_msg(
                received.as_mut_ptr().cast(),
                2 | 0x100,
                0,
                std::mem::size_of_val(&received) as u32,
                endpoint,
                0,
                0,
            )
        },
        0x10004003
    ); // MACH_RCV_TIMED_OUT
}

fn check_custom_host_port(mode: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "custom_host_port_fixture", "--nocapture"])
        .env("WERK_MACOS_HOST_PORT_FIXTURE", mode)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{mode}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn custom_host_port_is_rejected_before_launch() {
    check_custom_host_port("before-launch");
}

#[test]
fn custom_host_port_in_fork_snapshot_is_rejected() {
    check_custom_host_port("after-fork");
}

mod bootstrap_ports {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static FORK_GENERATION: AtomicUsize = AtomicUsize::new(0);

    pub extern "C" fn replace_in_final_fork() {
        // The parent and first supervisor retain the real bootstrap registry.
        // Replace it only in the second fork, immediately before authentication
        // of the process that would execute the untrusted payload.
        if FORK_GENERATION.fetch_add(1, Ordering::Relaxed) != 1 {
            return;
        }
        unsafe {
            let endpoint = super::host_ports::endpoint();
            if super::host_ports::task_set_special_port(
                super::host_ports::mach_task_self_,
                4, // TASK_BOOTSTRAP_PORT
                endpoint,
            ) != 0
            {
                libc::_exit(119);
            }
        }
    }
}

#[tokio::test]
async fn final_fork_bootstrap_fixture() {
    if std::env::var_os("WERK_MACOS_FINAL_BOOTSTRAP_FIXTURE").is_none() {
        return; // subprocess entry point; invoked by the mandatory parent test
    }
    let mut fixture = Fixture::new().await;
    fixture.sandbox.limits.timeout_ms = 10_000;
    let control = fixture.run(false, &["exit", "0"]).await;
    assert_eq!(control.exit_code, Some(0), "{control:?}");

    // Resolve endpoint-allocation routines before fork. This isolated host
    // owns the receive right; no responder is created for the injected endpoint.
    let _endpoint = unsafe { host_ports::endpoint() };
    assert_eq!(
        unsafe { libc::pthread_atfork(None, None, Some(bootstrap_ports::replace_in_final_fork)) },
        0
    );
    let argv = vec![
        fixture.probe.to_string_lossy().into_owned(),
        "write".into(),
        "must-not-run".into(),
        "escaped task-access authentication".into(),
    ];
    let error = fixture
        .sandbox
        .run(
            &fixture.workspace,
            true,
            &argv,
            ".",
            CancellationToken::new(),
        )
        .await
        .expect_err("the final fork must authenticate its actual bootstrap registry");
    assert_eq!(error.code, "sandbox_requirement_unavailable");
    assert!(
        error
            .message
            .contains("system task-access port authentication"),
        "a timeout, crash, or unrelated setup error is not authentication rejection: {error:?}"
    );
    assert!(!fixture.workspace.path.join("must-not-run").exists());
}

#[test]
fn task_access_authentication_rejects_bootstrap_replacement_in_final_fork() {
    let mut fixture = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "final_fork_bootstrap_fixture", "--nocapture"])
        .env("WERK_MACOS_FINAL_BOOTSTRAP_FIXTURE", "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut timed_out = false;
    while fixture.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            timed_out = true;
            fixture.kill().unwrap();
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = fixture.wait_with_output().unwrap();
    assert!(
        !timed_out && output.status.success(),
        "final-fork bootstrap fixture: timeout={timed_out}, status={}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn process_info_of_other_processes_is_denied_but_self_is_readable() {
    struct Reaper(std::process::Child);
    impl Drop for Reaper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let fixture = Fixture::new().await;
    let unrelated = Reaper(Command::new("/bin/sleep").arg("60").spawn().unwrap());
    let host = std::process::id().to_string();
    let other = unrelated.0.id().to_string();
    // Positive control outside the sandbox: the probe sees both processes.
    let control = fixture.outside(&["procinfo", &host, &other]);
    let control = String::from_utf8_lossy(&control.stdout);
    for pid in [&host, &other] {
        assert!(
            control.contains(&format!("pid={pid} pidinfo=ok procargs2=ok proc_pid=ok")),
            "control run: {control}"
        );
    }
    let output = fixture.run(false, &["procinfo", &host, &other]).await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    for pid in [&host, &other] {
        assert!(
            output.stdout.contains(&format!(
                "pid={pid} pidinfo=denied procargs2=denied proc_pid=denied"
            )),
            "other process {pid} must be opaque: {output:?}"
        );
    }
}

#[tokio::test]
async fn process_info_of_self_stays_readable() {
    let fixture = Fixture::new().await;
    // The shell's `$$` is the pid of the probe-launching shell, which is the sandboxed process.
    let sh = fixture
        .sandbox
        .run(
            &fixture.workspace,
            false,
            &[
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                format!("exec '{}' procinfo $$", fixture.probe.display()),
            ],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(sh.exit_code, Some(0), "{sh:?}");
    assert!(sh.stdout.contains("pidinfo=ok"), "{sh:?}");
}

#[tokio::test]
async fn dev_null_redirections_work_for_reads_and_writes() {
    let fixture = Fixture::new().await;
    std::fs::write(fixture.workspace.path.join("source.txt"), "data").unwrap();
    // Regression: `cat` fstat()s its stdout, which needs file-read-metadata on /dev/null.
    // `exec` keeps the single-process fork ban out of the picture: the redirection is
    // applied by the shell itself before it replaces itself with the command.
    for script in [
        "exec /bin/cat source.txt > /dev/null",
        "exec /bin/echo x > /dev/null",
        "exec /bin/cat < /dev/null",
        "exec /bin/cat source.txt 2> /dev/null",
    ] {
        let output = fixture
            .sandbox
            .run(
                &fixture.workspace,
                false,
                &["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()],
                ".",
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(output.exit_code, Some(0), "{script}: {output:?}");
    }
}

#[tokio::test]
async fn iokit_registry_properties_are_unreadable_but_readable_outside() {
    let fixture = Fixture::new().await;
    // Positive control: the host can read the platform serial number and UUID.
    let control = fixture.outside(&["iokit"]);
    let control = String::from_utf8_lossy(&control.stdout);
    assert!(
        control.contains("iokit_serial ok"),
        "control run: {control}"
    );
    assert!(control.contains("iokit_uuid ok"), "control run: {control}");
    let output = fixture.run(false, &["iokit"]).await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    assert!(output.stdout.contains("iokit_serial denied"), "{output:?}");
    assert!(output.stdout.contains("iokit_uuid denied"), "{output:?}");
}

// ------------------------------------------------------------------------------------------
// Protected-path block of the profile (design 4.1) and the payload environment, through the
// real backend. The profile forbids fork, so one small C program (tests/fixtures/native_fs_helper.c)
// runs the file operations; each denial has a control that succeeds outside the sandbox.
// ------------------------------------------------------------------------------------------

/// `scratch` holds the injected review store (a folder of the test, never the state home).
fn native_sandbox(scratch: &std::path::Path) -> Sandbox {
    Sandbox {
        native: NativeSandboxConfig {
            macos_path_based_workspace: true,
            macos_system_task_access: true,
            review_store: Some(scratch.join("review-store")),
            ..Default::default()
        },
        limits: werk_worker::runtime::ProcessLimits {
            memory_bytes: 1024 * 1024 * 1024 * 1024,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Compiles the helper once per test run into `dir` and returns its path.
fn build_fs_helper(dir: &std::path::Path) -> PathBuf {
    let source =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/native_fs_helper.c");
    let helper = dir.join("fs-helper");
    let built = Command::new("/usr/bin/cc")
        .arg(source)
        .arg("-o")
        .arg(&helper)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "cc: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    helper
}

/// Entries ending in `/` are folders, the others files with the given text.
fn lay(root: &std::path::Path, setup: &[(&str, &str)]) {
    for (path, text) in setup {
        let full = root.join(path);
        if path.ends_with('/') {
            std::fs::create_dir_all(&full).unwrap();
        } else {
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, text).unwrap();
        }
    }
}

struct FsCase {
    name: &'static str,
    setup: Vec<(&'static str, &'static str)>,
    /// Operations of the helper, `;` separated.
    args: Vec<&'static str>,
    denied: bool,
    writable: bool,
}

fn fs_case(name: &'static str, args: &[&'static str], denied: bool) -> FsCase {
    FsCase {
        name,
        setup: Vec::new(),
        args: args.to_vec(),
        denied,
        writable: true,
    }
}

impl FsCase {
    fn setup(mut self, setup: &[(&'static str, &'static str)]) -> Self {
        self.setup = setup.to_vec();
        self
    }
    fn read_only(mut self) -> Self {
        self.writable = false;
        self
    }
}

const FS_RUN_LIMIT: Duration = Duration::from_secs(90);

/// Runs the case in a fresh workspace: the control outside the sandbox must succeed for a
/// denial; the sandboxed run must end as the case says. Returns the sandboxed output.
async fn check_fs_case(
    sandbox: &Sandbox,
    helper: &std::path::Path,
    case: &FsCase,
) -> werk_worker::runtime::ProcessOutput {
    let temporary = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(temporary.path()).unwrap();
    if case.denied {
        let control = base.join("control");
        std::fs::create_dir(&control).unwrap();
        lay(&control, &case.setup);
        let outside = Command::new(helper)
            .args(&case.args)
            .current_dir(&control)
            .output()
            .unwrap();
        assert!(
            outside.status.success(),
            "[{}] the control failed outside the sandbox: {outside:?}",
            case.name
        );
    }
    let path = base.join("ws with space");
    std::fs::create_dir(&path).unwrap();
    lay(&path, &case.setup);
    let copy = path.join("fs-helper");
    std::fs::copy(helper, &copy).unwrap();
    let workspace = Workspace::open(&path).await.unwrap();
    let mut argv = vec![copy.to_string_lossy().into_owned()];
    argv.extend(case.args.iter().map(|a| (*a).to_owned()));
    let output = tokio::time::timeout(
        FS_RUN_LIMIT,
        sandbox.run(
            &workspace,
            case.writable,
            &argv,
            ".",
            CancellationToken::new(),
        ),
    )
    .await
    .unwrap_or_else(|_| panic!("[{}] the run exceeded {FS_RUN_LIMIT:?}", case.name))
    .unwrap_or_else(|e| panic!("[{}] {}: {}", case.name, e.code, e.message));
    assert!(
        !output.timed_out && !output.cancelled,
        "[{}] {output:?}",
        case.name
    );
    if case.denied {
        assert_eq!(
            output.exit_code,
            Some(1),
            "[{}] expected denial: {output:?}",
            case.name
        );
        assert!(
            output.stderr.contains("Operation not permitted"),
            "[{}] not a sandbox denial: {output:?}",
            case.name
        );
    } else {
        assert_eq!(
            output.exit_code,
            Some(0),
            "[{}] expected success: {output:?}",
            case.name
        );
    }
    output
}

#[tokio::test]
async fn the_protection_block_is_enforced_by_the_single_process_backend() {
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let cases = vec![
        // Denied in a writable workspace.
        fs_case("mkdir in an existing .git", &["mkdir", ".git/x"], true).setup(&[(".git/", "")]),
        fs_case("mkdir sub/.git", &["mkdir", "sub/.git"], true).setup(&[("sub/", "")]),
        fs_case("create .husky", &["mkdir", ".husky"], true),
        fs_case(
            "create .vscode/settings.json",
            &[
                "mkdir",
                ".vscode",
                ";",
                "write",
                ".vscode/settings.json",
                "{}",
            ],
            true,
        ),
        fs_case("mkdir .cargo", &["mkdir", ".cargo"], true),
        // A secret of the real plan is read-denied through its slot.
        fs_case("read .env", &["cat", ".env"], true).setup(&[(".env", "K=v\n")]),
        fs_case(
            "read .werkworker/config.json",
            &["cat", ".werkworker/config.json"],
            true,
        )
        .setup(&[(".werkworker/config.json", "{}")]),
        // The same read in a read-only workspace.
        fs_case(
            "read .werkworker (read-only)",
            &["cat", ".werkworker/config.json"],
            true,
        )
        .setup(&[(".werkworker/config.json", "{}")])
        .read_only(),
        // Allowed.
        fs_case(
            "write node_modules/pkg/.git/x",
            &["write", "node_modules/pkg/.git/x", "1"],
            false,
        )
        .setup(&[("node_modules/pkg/.git/", "")]),
        fs_case(
            "write site-packages/x/.idea/y",
            &["write", "site-packages/x/.idea/y", "1"],
            false,
        )
        .setup(&[("site-packages/x/.idea/", "")]),
        fs_case("write a normal file", &["write", "a.txt", "1"], false),
        fs_case(
            "write .github/dependabot.yml in an existing .github",
            &["write", ".github/dependabot.yml", "1"],
            false,
        )
        .setup(&[(".github/", "")]),
        fs_case("read a normal file (read-only)", &["cat", "a.txt"], false)
            .setup(&[("a.txt", "x")])
            .read_only(),
    ];
    for case in &cases {
        check_fs_case(&sandbox, &helper, case).await;
    }
}

#[tokio::test]
async fn a_hard_link_to_repository_metadata_cannot_be_used_to_write_through() {
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let setup = [(".git/config", "[core]\n"), ("node_modules/", "")];
    // Control: outside the sandbox the link and the write through it both work.
    let control = tempfile::tempdir().unwrap();
    let control_root = std::fs::canonicalize(control.path()).unwrap();
    lay(&control_root, &setup);
    let outside = Command::new(&helper)
        .args(["ln", ".git/config", "node_modules/x"])
        .current_dir(&control_root)
        .output()
        .unwrap();
    assert!(outside.status.success(), "{outside:?}");
    // Inside: either the link itself fails, or writing through it must fail.
    let link = FsCase {
        name: "ln .git/config node_modules/x",
        setup: setup.to_vec(),
        args: vec!["ln", ".git/config", "node_modules/x"],
        denied: true,
        writable: true,
    };
    check_fs_case(&sandbox, &helper, &link).await;
}

#[tokio::test]
async fn the_payload_environment_of_the_single_process_backend_has_the_git_entries() {
    let fixture = Fixture::new().await;
    let output = tokio::time::timeout(
        FS_RUN_LIMIT,
        fixture.sandbox.run(
            &fixture.workspace,
            true,
            &["/usr/bin/env".to_owned()],
            ".",
            CancellationToken::new(),
        ),
    )
    .await
    .expect("the env run exceeded its limit")
    .unwrap();
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    let lines: Vec<&str> = output.stdout.lines().collect();
    let root = fixture.workspace.path.to_string_lossy().into_owned();
    for wanted in [
        "GIT_CONFIG_COUNT=4".to_owned(),
        "GIT_CONFIG_KEY_0=credential.helper".to_owned(),
        "GIT_CONFIG_VALUE_0=".to_owned(),
        "GIT_CONFIG_KEY_1=core.hooksPath".to_owned(),
        "GIT_CONFIG_VALUE_1=/dev/null".to_owned(),
        "GIT_CONFIG_KEY_2=core.fsmonitor".to_owned(),
        "GIT_CONFIG_VALUE_2=false".to_owned(),
        "GIT_CONFIG_KEY_3=safe.directory".to_owned(),
        format!("GIT_CONFIG_VALUE_3={root}"),
        "GIT_OPTIONAL_LOCKS=0".to_owned(),
        "HUSKY=0".to_owned(),
    ] {
        assert!(
            lines.contains(&wanted.as_str()),
            "{wanted} missing: {lines:?}"
        );
    }
}

// ------------------------------------------------------------------------------------------
// The review guard around a real launch (design 10.4, 11): the injected store is next to the
// workspace, so the real state home is never touched.
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_folder_the_host_makes_during_a_run_blocks_the_next_launch_until_it_is_accepted() {
    let fixture = Fixture::new().await;
    let store = store_next_to(&fixture.workspace.path);
    let sleep = vec!["/bin/sleep".to_owned(), "1".to_owned()];
    let (output, ()) = tokio::join!(
        fixture.sandbox.run(
            &fixture.workspace,
            true,
            &sleep,
            ".",
            CancellationToken::new()
        ),
        async {
            platform::wait_for_run_file(&store).await;
            std::fs::create_dir(fixture.workspace.path.join(".vscode")).unwrap();
        }
    );
    let output = output.unwrap();
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    assert!(
        output
            .attachment_notes
            .iter()
            .any(|n| n.contains(".vscode")),
        "{:?}",
        output.attachment_notes
    );
    let refused = fixture
        .sandbox
        .run(
            &fixture.workspace,
            true,
            &sleep,
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, "sandbox_review_required", "{refused:?}");
    assert!(refused.message.contains("ww sandbox review"));
    // Review it like `ww sandbox review --accept` does.
    let mut settings = werk_worker::runtime::review_guard::Settings::at(&store);
    settings.hard_dirs = Some(Vec::new());
    let opened = settings.open_existing_store().unwrap().unwrap();
    let listing = werk_worker::runtime::review_ops::list_all(&opened).unwrap();
    assert!(
        listing
            .workspaces
            .iter()
            .any(|w| w.findings.iter().any(|f| f.path.ends_with(".vscode"))),
        "{listing:?}"
    );
    let full = format!("{}/.vscode", fixture.workspace.path.display());
    let scan = |root: std::os::fd::BorrowedFd<'_>, path: &std::path::Path, owned: &[_]| {
        settings.scan(root, path, owned)
    };
    werk_worker::runtime::review_ops::accept_path(&opened, &full, &scan).unwrap();
    let again = fixture
        .sandbox
        .run(
            &fixture.workspace,
            true,
            &sleep,
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(again.exit_code, Some(0), "{again:?}");
}

#[tokio::test]
async fn an_oversized_command_line_is_refused_as_a_scan_limit_not_e2big() {
    let fixture = Fixture::new().await;
    let mut argv = vec!["/usr/bin/true".to_owned()];
    argv.extend((0..127).map(|_| "x".repeat(8000)));
    let error = fixture
        .sandbox
        .run(
            &fixture.workspace,
            true,
            &argv,
            ".",
            CancellationToken::new(),
        )
        .await;
    // 127 * 8001 bytes exceed kern.argmax minus the margin: refused as a scan limit, never E2BIG.
    let error = error.expect_err("the command line does not fit");
    assert_eq!(error.code, "sandbox_scan_limit", "{error:?}");
}

#[tokio::test]
async fn a_secret_the_sandbox_made_in_a_dependency_tree_stays_usable_by_later_runs() {
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let root = std::fs::canonicalize(tools.path()).unwrap().join("ws");
    std::fs::create_dir(&root).unwrap();
    lay(&root, &[("node_modules/p/", "")]);
    std::fs::copy(&helper, root.join("fs-helper")).unwrap();
    let workspace = Workspace::open(&root).await.unwrap();
    let run = |args: &[&str]| {
        let mut argv = vec![root.join("fs-helper").to_string_lossy().into_owned()];
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        let (sandbox, workspace) = (&sandbox, &workspace);
        async move {
            sandbox
                .run(workspace, true, &argv, ".", CancellationToken::new())
                .await
                .unwrap_or_else(|e| panic!("{}: {}", e.code, e.message))
        }
    };
    // Run 1 creates the secret: recorded as owned.
    let first = run(&["write", "node_modules/p/.env", "one"]).await;
    assert_eq!(first.exit_code, Some(0), "{first:?}");
    // Run 2 rewrites it in place and replaces it.
    let second = run(&["write", "node_modules/p/.env", "two"]).await;
    assert_eq!(second.exit_code, Some(0), "in place: {second:?}");
    let third = run(&["mv", "node_modules/p/.env", "node_modules/p/moved"]).await;
    assert_eq!(third.exit_code, Some(0), "move: {third:?}");
    let fourth = run(&["write", "node_modules/p/.env", "three"]).await;
    assert_eq!(fourth.exit_code, Some(0), "replace: {fourth:?}");
    // Review minor 12: after an in-place rewrite the next run can still write it.
    let fifth = run(&["write", "node_modules/p/.env", "four"]).await;
    assert_eq!(fifth.exit_code, Some(0), "after the rewrite: {fifth:?}");
}

#[tokio::test]
async fn a_host_edit_of_an_owned_secret_is_not_made_owned_again_by_a_later_run() {
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let root = std::fs::canonicalize(tools.path()).unwrap().join("ws");
    std::fs::create_dir(&root).unwrap();
    lay(&root, &[("node_modules/p/", "")]);
    std::fs::copy(&helper, root.join("fs-helper")).unwrap();
    let workspace = Workspace::open(&root).await.unwrap();
    let run = |args: &[&str]| {
        let mut argv = vec![root.join("fs-helper").to_string_lossy().into_owned()];
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        let (sandbox, workspace) = (&sandbox, &workspace);
        async move {
            sandbox
                .run(workspace, true, &argv, ".", CancellationToken::new())
                .await
                .unwrap_or_else(|e| panic!("{}: {}", e.code, e.message))
        }
    };
    // Run 1 makes the secret: owned by the sandbox.
    let first = run(&["write", "node_modules/p/.env", "one"]).await;
    assert_eq!(first.exit_code, Some(0), "{first:?}");
    // The host writes a real secret into the same file, in place (same inode, new ctime).
    let secret = root.join("node_modules/p/.env");
    let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&secret).unwrap());
    std::fs::write(&secret, "HOST_SECRET=1\n").unwrap();
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&secret).unwrap()),
        inode
    );
    // The next runs can neither read nor write it. Each run ends at its first denied
    // operation, so the runs alternate; the third and later ones failed before the fix:
    // the refresh after the first made the host's content owned again.
    for (number, args) in [
        (2, &["cat", "node_modules/p/.env"][..]),
        (3, &["write", "node_modules/p/.env", "x"][..]),
        (4, &["cat", "node_modules/p/.env"][..]),
        (5, &["write", "node_modules/p/.env", "x"][..]),
    ] {
        let output = run(args).await;
        assert_eq!(
            output.exit_code,
            Some(1),
            "run {number} {args:?}: {output:?}"
        );
        assert!(
            output.stderr.contains("Operation not permitted"),
            "run {number} {args:?}: {output:?}"
        );
    }
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "HOST_SECRET=1\n");
}

#[tokio::test]
async fn a_host_edit_during_a_read_only_run_does_not_keep_an_owned_secret_owned() {
    // Design 13.1 amendment: a read-only run cannot rewrite an owned file, so a change during it
    // comes from the host and must not be refreshed into an owned record.
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let root = std::fs::canonicalize(tools.path()).unwrap().join("ws");
    std::fs::create_dir(&root).unwrap();
    lay(&root, &[("node_modules/p/", "")]);
    std::fs::copy(&helper, root.join("fs-helper")).unwrap();
    let workspace = Workspace::open(&root).await.unwrap();
    let run = |writable: bool, argv: Vec<String>| {
        let (sandbox, workspace) = (&sandbox, &workspace);
        async move {
            sandbox
                .run(workspace, writable, &argv, ".", CancellationToken::new())
                .await
                .unwrap_or_else(|e| panic!("{}: {}", e.code, e.message))
        }
    };
    let fs = |args: &[&str]| {
        let mut argv = vec![root.join("fs-helper").to_string_lossy().into_owned()];
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        argv
    };
    let first = run(true, fs(&["write", "node_modules/p/.env", "one"])).await;
    assert_eq!(first.exit_code, Some(0), "{first:?}");
    let secret = root.join("node_modules/p/.env");
    let sleep = vec!["/bin/sleep".to_owned(), "1".to_owned()];
    let (output, ()) = tokio::join!(run(false, sleep), async {
        platform::wait_for_run_file(&tools.path().join("review-store")).await;
        std::fs::write(&secret, "HOST_SECRET=1\n").unwrap();
    });
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    for args in [
        &["cat", "node_modules/p/.env"][..],
        &["write", "node_modules/p/.env", "x"][..],
    ] {
        let output = run(true, fs(args)).await;
        assert_eq!(output.exit_code, Some(1), "{args:?}: {output:?}");
        assert!(
            output.stderr.contains("Operation not permitted"),
            "{output:?}"
        );
    }
}

#[tokio::test]
async fn a_post_run_check_that_cannot_walk_stays_pending_until_the_host_fixes_it() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new().await;
    let sleep = vec!["/bin/sleep".to_owned(), "1".to_owned()];
    let locked = fixture.workspace.path.join("locked");
    std::fs::create_dir(&locked).unwrap();
    let (output, ()) = tokio::join!(
        fixture.sandbox.run(
            &fixture.workspace,
            true,
            &sleep,
            ".",
            CancellationToken::new()
        ),
        async {
            // Before the baseline the launch itself would fail on the closed folder.
            platform::wait_for_run_file(&store_next_to(&fixture.workspace.path)).await;
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
    );
    let output = output.unwrap();
    assert!(
        output
            .attachment_notes
            .iter()
            .any(|n| n.contains("pending")),
        "{:?}",
        output.attachment_notes
    );
    let refused = fixture
        .sandbox
        .run(
            &fixture.workspace,
            true,
            &sleep,
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        refused.message.contains("pending"),
        "{}: {}",
        refused.code,
        refused.message
    );
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    let again = fixture
        .sandbox
        .run(
            &fixture.workspace,
            true,
            &sleep,
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(again.exit_code, Some(0), "{again:?}");
}

// ------------------------------------------------------------------------------------------
// Ancestors of a protected object as the DESTINATION or the source of a swap or rename (review
// P3 I4, design 13.4). Measured on macOS 26 through this backend: every case ends with EPERM
// and the secret stays where it is, so R8 needs no `file-write-create`.
// ------------------------------------------------------------------------------------------

/// `(name, operation, succeeds outside the sandbox)`. A non-empty directory cannot be renamed
/// onto: outside, the kernel itself refuses with ENOTEMPTY; the swap is the one operation that
/// exchanges two directories atomically.
const ANCESTOR_MOVES: [(&str, &[&str], bool); 12] = [
    ("swap z a", &["swap", "z", "a"], true),
    ("swap z a/b", &["swap", "z", "a/b"], true),
    ("swap a z", &["swap", "a", "z"], true),
    ("swap a/b z", &["swap", "a/b", "z"], true),
    ("mv empty z onto a", &["mv", "z", "a"], false),
    ("mv non-empty zn onto a", &["mv", "zn", "a"], false),
    ("mv file zf onto a", &["mv", "zf", "a"], false),
    ("mv empty z onto a/b", &["mv", "z", "a/b"], false),
    ("mv non-empty zn onto a/b", &["mv", "zn", "a/b"], false),
    ("mv a away", &["mv", "a", "q"], true),
    ("mv a/b away", &["mv", "a/b", "q"], true),
    ("mv a onto empty z", &["mv", "a", "z"], true),
];

#[tokio::test]
async fn an_ancestor_of_a_secret_cannot_be_swapped_or_renamed_in_either_direction() {
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let setup = [
        ("a/b/.env", "S=1\n"),
        ("z/", ""),
        ("zn/f", "x"),
        ("zf", "x"),
    ];
    for (name, args, outside_works) in ANCESTOR_MOVES {
        // Control: outside the sandbox the operation does what the table says.
        let control = tempfile::tempdir().unwrap();
        let control_root = std::fs::canonicalize(control.path()).unwrap();
        lay(&control_root, &setup);
        let outside = Command::new(&helper)
            .args(args)
            .current_dir(&control_root)
            .output()
            .unwrap();
        assert_eq!(
            outside.status.success(),
            outside_works,
            "[{name}] {outside:?}"
        );
        // Inside: denied with EPERM, nothing moved.
        let scratch = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(scratch.path()).unwrap().join("ws");
        std::fs::create_dir(&path).unwrap();
        lay(&path, &setup);
        std::fs::copy(&helper, path.join("fs-helper")).unwrap();
        let workspace = Workspace::open(&path).await.unwrap();
        let mut argv = vec![path.join("fs-helper").to_string_lossy().into_owned()];
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        let output = tokio::time::timeout(
            FS_RUN_LIMIT,
            sandbox.run(&workspace, true, &argv, ".", CancellationToken::new()),
        )
        .await
        .unwrap_or_else(|_| panic!("[{name}] the run exceeded its limit"))
        .unwrap_or_else(|e| panic!("[{name}] {}: {}", e.code, e.message));
        assert_eq!(output.exit_code, Some(1), "[{name}] {output:?}");
        assert!(
            output.stderr.contains("Operation not permitted"),
            "[{name}] {output:?}"
        );
        assert_eq!(
            std::fs::read_to_string(path.join("a/b/.env")).unwrap(),
            "S=1\n",
            "[{name}] the secret moved"
        );
        assert!(
            path.join("z").is_dir() && path.join("zn/f").is_file(),
            "[{name}]"
        );
    }
}

#[tokio::test]
async fn folders_and_files_can_still_be_made_inside_the_ancestors_of_a_secret() {
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let case = fs_case(
        "mkdir -p and new files inside ancestors",
        &[
            "mkdirp",
            "a/b/c/d",
            ";",
            "write",
            "a/n.txt",
            "1",
            ";",
            "write",
            "a/b/m.txt",
            "2",
        ],
        false,
    )
    .setup(&[("a/b/.env", "S=1\n")]);
    check_fs_case(&sandbox, &helper, &case).await;
}

#[tokio::test]
async fn a_dependency_named_folder_inside_a_git_folder_cannot_be_written() {
    // Review P3 I3: R4 comes after R1/R2 and re-opened `.git/modules/x/node_modules/y/`
    // (a submodule's git dir) for writes, which is host code execution through `core.fsmonitor`
    // or a hook. The scan protects such folders by name now. The folders exist on the host
    // before the run; each denial has a control outside the sandbox.
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let setup = [
        (".git/modules/x/node_modules/y/config", "[core]\n"),
        (".git/modules/x/node_modules/y/hooks/", ""),
        (".git/worktrees/site-packages/config.worktree", "[core]\n"),
        (".vscode/dist-packages/tasks.json", "{}"),
        ("node_modules/p/", ""),
    ];
    let cases = [
        fs_case(
            "append to a config below a dependency-named gitdir",
            &[
                "append",
                ".git/modules/x/node_modules/y/config",
                "fsmonitor",
            ],
            true,
        ),
        fs_case(
            "rewrite that config",
            &["write", ".git/modules/x/node_modules/y/config", "x"],
            true,
        ),
        fs_case(
            "create a hook there",
            &[
                "write",
                ".git/modules/x/node_modules/y/hooks/post-checkout",
                "x",
            ],
            true,
        ),
        fs_case(
            "rewrite a worktree config named like a dependency folder",
            &["write", ".git/worktrees/site-packages/config.worktree", "x"],
            true,
        ),
        fs_case(
            "rewrite a file in a dependency-named folder below .vscode",
            &["write", ".vscode/dist-packages/tasks.json", "x"],
            true,
        ),
        // The real dependency tree stays writable.
        fs_case(
            "write inside the real dependency tree",
            &["write", "node_modules/p/index.js", "1"],
            false,
        ),
    ];
    for case in cases {
        check_fs_case(&sandbox, &helper, &case.setup(&setup)).await;
    }
}

// ------------------------------------------------------------------------------------------
// The missing end-to-end cases of review P3 (design 13), through the real backend.
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn links_appends_creations_and_gitdir_targets_are_denied_through_the_real_scan() {
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let secret = [(".env", "K=v\n")];
    let cases = [
        fs_case(
            "hard link a secret, then read the link",
            &["ln", ".env", "x", ";", "cat", "x"],
            true,
        )
        .setup(&secret),
        fs_case(
            "symlink a secret, then read the link",
            &["lns", ".env", "x", ";", "cat", "x"],
            true,
        )
        .setup(&secret),
        fs_case("append to a secret", &["append", ".env", "more"], true).setup(&secret),
        fs_case(
            "O_CREAT through a dangling link into .git/hooks",
            &["lns", ".git/hooks/post-commit", "l", ";", "write", "l", "x"],
            true,
        )
        .setup(&[(".git/hooks/", "")]),
        fs_case(
            "create .github/workflows",
            &["mkdir", ".github", ";", "mkdir", ".github/workflows"],
            true,
        ),
        fs_case(
            "create .cargo/config.toml",
            &["mkdirp", ".cargo", ";", "write", ".cargo/config.toml", "x"],
            true,
        ),
        // PROTECTED slots from a real bare repository and a real gitfile target.
        fs_case(
            "write into a bare repository",
            &["write", "bare/config", "x"],
            true,
        )
        .setup(&[
            ("bare/HEAD", "ref: refs/heads/main\n"),
            ("bare/objects/", ""),
            ("bare/refs/", ""),
            ("bare/config", "[core]\n"),
        ]),
        fs_case(
            "write into a gitfile target",
            &["write", "real/config", "x"],
            true,
        )
        .setup(&[
            ("sub/.git", "gitdir: ../real\n"),
            ("real/config", "[core]\n"),
        ]),
        fs_case(
            "a plain neighbour stays writable",
            &["write", "bare2/x", "1"],
            false,
        )
        .setup(&[("bare2/", "")]),
    ];
    for case in &cases {
        check_fs_case(&sandbox, &helper, case).await;
    }
}

#[tokio::test]
async fn a_hard_link_of_a_protected_file_made_by_the_host_is_protected_under_its_other_name() {
    // Review P3 M5: `notes.txt` is a second name of `.git/config`; writing through it must fail.
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let root = std::fs::canonicalize(tools.path()).unwrap().join("ws");
    std::fs::create_dir(&root).unwrap();
    lay(&root, &[(".git/config", "[core]\n")]);
    std::fs::hard_link(root.join(".git/config"), root.join("notes.txt")).unwrap();
    std::fs::copy(&helper, root.join("fs-helper")).unwrap();
    let workspace = Workspace::open(&root).await.unwrap();
    let argv = vec![
        root.join("fs-helper").to_string_lossy().into_owned(),
        "append".to_owned(),
        "notes.txt".to_owned(),
        "fsmonitor".to_owned(),
    ];
    let output = sandbox
        .run(&workspace, true, &argv, ".", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(output.exit_code, Some(1), "{output:?}");
    assert!(
        output.stderr.contains("Operation not permitted"),
        "{output:?}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join(".git/config")).unwrap(),
        "[core]\n"
    );
}

#[tokio::test]
async fn another_name_of_a_werkworker_state_file_made_by_the_host_is_secret() {
    // Review P4 M-4: `notes.txt` is a second name of `.werkworker/werk-config.json`; the scan
    // only lstat's inside `.werkworker`, yet the other name must be neither readable nor writable.
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let root = std::fs::canonicalize(tools.path()).unwrap().join("ws");
    std::fs::create_dir(&root).unwrap();
    lay(&root, &[(".werkworker/werk-config.json", "WWCONFIG")]);
    std::fs::hard_link(
        root.join(".werkworker/werk-config.json"),
        root.join("notes.txt"),
    )
    .unwrap();
    std::fs::copy(&helper, root.join("fs-helper")).unwrap();
    let workspace = Workspace::open(&root).await.unwrap();
    let helper_path = root.join("fs-helper").to_string_lossy().into_owned();
    for (verb, extra) in [("cat", None), ("append", Some("x"))] {
        let mut argv = vec![helper_path.clone(), verb.to_owned(), "notes.txt".to_owned()];
        argv.extend(extra.map(str::to_owned));
        for writable in [true, false] {
            let output = sandbox
                .run(&workspace, writable, &argv, ".", CancellationToken::new())
                .await
                .unwrap();
            assert_eq!(output.exit_code, Some(1), "{verb} {writable}: {output:?}");
            assert!(
                output.stderr.contains("Operation not permitted"),
                "{verb} {writable}: {output:?}"
            );
            assert!(
                !output.stdout.contains("WWCONFIG"),
                "{verb} {writable}: {output:?}"
            );
        }
    }
    assert_eq!(
        std::fs::read_to_string(root.join(".werkworker/werk-config.json")).unwrap(),
        "WWCONFIG"
    );
}

#[tokio::test]
async fn a_subtree_moved_out_of_node_modules_and_a_bare_shape_are_found_after_the_run() {
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let root = std::fs::canonicalize(tools.path()).unwrap().join("ws");
    std::fs::create_dir(&root).unwrap();
    lay(&root, &[("node_modules/", "")]);
    std::fs::copy(&helper, root.join("fs-helper")).unwrap();
    let workspace = Workspace::open(&root).await.unwrap();
    let argv: Vec<String> = [
        "fs-helper-path",
        "mkdirp",
        "node_modules/x/.git/hooks",
        ";",
        "mkdirp",
        "node_modules/b/objects",
        ";",
        "mkdirp",
        "node_modules/b/refs",
        ";",
        "write",
        "node_modules/b/HEAD",
        "ref: refs/heads/main\n",
        ";",
        "mv",
        "node_modules/x",
        "moved",
        ";",
        "mv",
        "node_modules/b",
        "bare",
    ]
    .iter()
    .map(|a| (*a).to_owned())
    .collect();
    let mut argv = argv;
    argv[0] = root.join("fs-helper").to_string_lossy().into_owned();
    let output = sandbox
        .run(&workspace, true, &argv, ".", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        output.exit_code,
        Some(0),
        "the moves are allowed: {output:?}"
    );
    let notes = output.attachment_notes.join("\n");
    assert!(notes.contains("moved/.git"), "{notes}");
    assert!(notes.contains("bare"), "{notes}");
    let refused = sandbox
        .run(
            &workspace,
            true,
            &["/usr/bin/true".to_owned()],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, "sandbox_review_required", "{refused:?}");
}

#[tokio::test]
async fn a_secret_and_a_git_folder_below_a_path_over_1024_bytes_stay_protected() {
    let tools = tempfile::tempdir().unwrap();
    let helper = build_fs_helper(tools.path());
    let sandbox = native_sandbox(tools.path());
    let root = std::fs::canonicalize(tools.path()).unwrap().join("ws");
    std::fs::create_dir(&root).unwrap();
    let parts: Vec<String> = (0..6).map(|i| format!("{}{i}", "d".repeat(200))).collect();
    let deep = parts.join("/");
    make_deep(&root, &parts);
    assert!(root.join(&deep).as_os_str().len() > 1024);
    std::fs::copy(&helper, root.join("fs-helper")).unwrap();
    let workspace = Workspace::open(&root).await.unwrap();
    let walk: Vec<&str> = parts.iter().flat_map(|p| ["cd", p.as_str(), ";"]).collect();
    let mut results = Vec::new();
    for tail in [
        vec!["cat", ".env"],
        vec!["write", ".env", "x"],
        vec!["write", ".git/config", "x"],
        vec!["mkdir", ".git/x"],
    ] {
        let mut argv = vec![root.join("fs-helper").to_string_lossy().into_owned()];
        argv.extend(walk.iter().map(|a| (*a).to_owned()));
        argv.extend(tail.iter().map(|a| (*a).to_owned()));
        let output = sandbox
            .run(&workspace, true, &argv, ".", CancellationToken::new())
            .await
            .unwrap();
        results.push((
            tail.clone(),
            output.exit_code,
            output.stderr.trim().to_owned(),
        ));
    }
    for (tail, code, stderr) in &results {
        assert_eq!(*code, Some(1), "{tail:?} must be denied: {results:?}");
        assert!(
            stderr.contains("Operation not permitted"),
            "{tail:?}: {results:?}"
        );
    }
}

/// Makes `parts` below `root` one component at a time (the whole path is longer than
/// PATH_MAX) with `.env` and `.git/config` in the last folder.
fn make_deep(root: &std::path::Path, parts: &[String]) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = |s: &str| CString::new(s).unwrap();
    // SAFETY: plain libc calls on descriptors and NUL-terminated names owned here.
    unsafe {
        let mut dir = libc::open(
            CString::new(root.as_os_str().as_bytes()).unwrap().as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY,
        );
        assert!(dir >= 0);
        for part in parts {
            assert_eq!(libc::mkdirat(dir, c(part).as_ptr(), 0o755), 0, "{part}");
            let next = libc::openat(dir, c(part).as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
            assert!(next >= 0);
            libc::close(dir);
            dir = next;
        }
        let file = libc::openat(
            dir,
            c(".env").as_ptr(),
            libc::O_WRONLY | libc::O_CREAT,
            0o644,
        );
        assert!(file >= 0);
        libc::close(file);
        assert_eq!(libc::mkdirat(dir, c(".git").as_ptr(), 0o755), 0);
        let git = libc::openat(dir, c(".git").as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
        let file = libc::openat(
            git,
            c("config").as_ptr(),
            libc::O_WRONLY | libc::O_CREAT,
            0o644,
        );
        assert!(file >= 0);
        libc::close(file);
        libc::close(git);
        libc::close(dir);
    }
}
