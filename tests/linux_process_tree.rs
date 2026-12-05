//! Real-kernel qualification of the opt-in Linux process-tree profile (`bubblewrap-tree`):
//! a per-job systemd user scope with cgroup v2 limits, a read-only toolchain and teardown of
//! the whole scope. Needs bubblewrap, a systemd user session with delegated `pids` and
//! `memory` controllers, and a Rust toolchain (`WERK_WORKER_TREE_TOOLCHAIN`, else the default
//! rustup toolchain). Without them every test prints `SKIP`; with `REQUIRE_LINUX_TREE=1` a
//! missing prerequisite fails instead. `WERK_WORKER_BWRAP` selects the bubblewrap binary.
//! The tests share one lock because they assert that no `ww-job-*` scope is left over.
#![cfg(target_os = "linux")]

use serde_json::json;
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use werk_worker::runtime::{
    LinuxProcessTreeConfig, NativeSandboxConfig, ProcessLimits, ProcessOutput, Sandbox, Workspace,
};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static READY: tokio::sync::OnceCell<Option<PathBuf>> = tokio::sync::OnceCell::const_new();

fn required() -> bool {
    std::env::var_os("REQUIRE_LINUX_TREE").is_some_and(|value| value == "1")
}

/// Skip, or fail when the qualification is required.
fn unavailable(reason: &str) -> Option<Fixture> {
    assert!(
        !required(),
        "Required Linux process-tree sandbox unavailable: {reason}"
    );
    eprintln!(
        "SKIP linux process tree: {reason}; set REQUIRE_LINUX_TREE=1 in a prepared environment"
    );
    None
}

fn rustup_toolchain() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("WERK_WORKER_TREE_TOOLCHAIN") {
        return Some(PathBuf::from(path));
    }
    let home = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".rustup")))?;
    let toolchains = home.join("toolchains");
    let default = std::fs::read_to_string(home.join("settings.toml"))
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let value = line.strip_prefix("default_toolchain")?;
                Some(value.split('"').nth(1)?.to_owned())
            })
        });
    if let Some(name) = default {
        let exact = toolchains.join(&name);
        if exact.is_dir() {
            return Some(exact);
        }
        let prefix = format!("{name}-");
        if let Some(found) = std::fs::read_dir(&toolchains)
            .ok()?
            .flatten()
            .find(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        {
            return Some(found.path());
        }
    }
    let mut all: Vec<_> = std::fs::read_dir(&toolchains).ok()?.flatten().collect();
    (all.len() == 1).then(|| all.remove(0).path())
}

fn bubblewrap() -> PathBuf {
    std::env::var_os("WERK_WORKER_BWRAP")
        .map(Into::into)
        .unwrap_or_else(|| Sandbox::default().bubblewrap)
}

fn limits(processes: u64, memory_bytes: u64, timeout_ms: u64) -> ProcessLimits {
    ProcessLimits {
        timeout_ms,
        memory_bytes,
        processes,
        cpu_seconds: 300,
        ..Default::default()
    }
}

fn tree_sandbox(toolchain: &Path, limits: ProcessLimits) -> Sandbox {
    Sandbox {
        bubblewrap: bubblewrap(),
        limits,
        native: NativeSandboxConfig {
            linux_process_tree: Some(LinuxProcessTreeConfig {
                toolchain: toolchain.to_owned(),
                ..Default::default()
            }),
            ..Default::default()
        },
    }
}

struct Fixture {
    toolchain: PathBuf,
    workspace: Workspace,
    dir: tempfile::TempDir,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

impl Fixture {
    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn sandbox(&self, limits: ProcessLimits) -> Sandbox {
        tree_sandbox(&self.toolchain, limits)
    }

    async fn run(
        &self,
        limits: ProcessLimits,
        argv: &[&str],
        cancel: CancellationToken,
    ) -> werk_worker::Result<ProcessOutput> {
        let argv: Vec<String> = argv.iter().map(|part| part.to_string()).collect();
        self.sandbox(limits)
            .run(&self.workspace, true, &argv, ".", cancel)
            .await
    }

    async fn sh(&self, limits: ProcessLimits, script: &str) -> ProcessOutput {
        self.run(limits, &["/bin/sh", "-c", script], CancellationToken::new())
            .await
            .unwrap()
    }
}

/// A prepared environment, or `None` (after printing SKIP) when it is not available here.
async fn fixture() -> Option<Fixture> {
    let guard = LOCK.lock().await;
    let ready = READY
        .get_or_init(|| async {
            let toolchain = rustup_toolchain()?;
            // The doctor probe runs `cargo --version` through the complete launch path.
            let sandbox = tree_sandbox(&toolchain, limits(256, 2 << 30, 60_000));
            match sandbox.require_process_backend().await {
                Ok(_) => Some(toolchain),
                Err(error) => {
                    eprintln!("process-tree prerequisites missing: {}", error.message);
                    None
                }
            }
        })
        .await
        .clone();
    let Some(toolchain) = ready else {
        return unavailable("no usable toolchain or systemd user session");
    };
    let dir = tempfile::tempdir().unwrap();
    let workspace = Workspace::open(dir.path()).await.unwrap();
    // Leftovers of an earlier test would make every later assertion ambiguous.
    wait_for_no_scopes().await;
    Some(Fixture {
        toolchain,
        workspace,
        dir,
        _guard: guard,
    })
}

fn app_slice() -> PathBuf {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
    ))
}

fn job_scopes() -> Vec<String> {
    std::fs::read_dir(app_slice())
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with("ww-job-"))
                .collect()
        })
        .unwrap_or_default()
}

async fn wait_for_no_scopes() {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !job_scopes().is_empty() {
        assert!(
            Instant::now() < deadline,
            "a ww-job scope was left behind: {:?}",
            job_scopes()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Host processes whose command line contains `needle` (arguments joined by spaces).
fn processes_matching(needle: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(entry.path().join("cmdline")) {
            let text = String::from_utf8_lossy(&bytes).replace('\0', " ");
            if text.contains(needle) {
                found.push(format!("{name}: {text}"));
            }
        }
    }
    found
}

async fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn assert_clean(needle: &str) {
    wait_for_no_scopes().await;
    assert_eq!(processes_matching(needle), Vec::<String>::new());
}

#[tokio::test]
async fn cargo_test_with_a_grandchild_runs_inside_the_boundary() {
    let Some(f) = fixture().await else { return };
    std::fs::write(
        f.path().join("Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir(f.path().join("src")).unwrap();
    std::fs::write(
        f.path().join("src/lib.rs"),
        r#"#[test]
fn grandchild() {
    let output = std::process::Command::new("/bin/sh")
        .args(["-c", "sh -c 'echo GRANDCHILD_OK'"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("GRANDCHILD_OK"));
    std::fs::write("inside.txt", "x").unwrap();
    assert!(std::fs::write("/usr/escape.txt", "x").is_err());
    assert!(std::fs::write("/opt/toolchain/escape.txt", "x").is_err());
    assert!(std::net::TcpStream::connect("1.1.1.1:80").is_err());
    println!("TREE_MARKERS_OK");
}
"#,
    )
    .unwrap();
    let output = f
        .run(
            limits(256, 2 << 30, 240_000),
            &[
                "/opt/toolchain/bin/cargo",
                "test",
                "--offline",
                "--",
                "--nocapture",
            ],
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        output.exit_code,
        Some(0),
        "{}\n{}",
        output.stdout,
        output.stderr
    );
    assert!(
        output.stdout.contains("TREE_MARKERS_OK"),
        "{}",
        output.stdout
    );
    assert!(f.path().join("inside.txt").exists());
    assert!(!output.timed_out && !output.cancelled);
    // cargo, rustc, the test harness and the grandchild shells were all counted.
    let total = output
        .observations
        .total_processes
        .expect("peak task count");
    assert!(total >= 3, "total_processes {total}");
    assert_eq!(output.observations.limit, None);
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn process_budget_is_enforced_and_reported() {
    let Some(f) = fixture().await else { return };
    // Twenty sleepers against a budget of eight tasks. A shell dies on a refused fork, so the
    // forking happens in a subshell while the job's own shell keeps waiting for a sleeper
    // until the timeout and the sampler sees the refused forks.
    let output = f
        .sh(
            limits(8, 1 << 30, 2_000),
            "sleep 31337 & ( i=0; while [ $i -lt 20 ]; do sleep 31337 & i=$((i+1)); done ); wait",
        )
        .await;
    assert!(output.timed_out, "{}\n{}", output.stdout, output.stderr);
    assert_eq!(
        output.observations.limit,
        Some("process"),
        "{}",
        output.stderr
    );
    let total = output.observations.total_processes.unwrap();
    assert!((1..=8).contains(&total), "total_processes {total}");
    drop(f);
    assert_clean("sleep 31337").await;
}

#[tokio::test]
async fn memory_budget_is_enforced_and_reported() {
    let Some(f) = fixture().await else { return };
    // A subshell grows a 128 MiB shell variable inside a 64 MiB budget and is OOM-killed; the
    // job itself stays alive (`wait`) until the timeout so the kill is sampled.
    let output = f
        .sh(
            limits(128, 64 << 20, 2_500),
            "sleep 31338 & ( x=$(head -c 134217728 /dev/zero | tr '\\0' x) ); echo survived-oom; wait",
        )
        .await;
    assert!(output.timed_out, "{}\n{}", output.stdout, output.stderr);
    assert_eq!(
        output.observations.limit,
        Some("memory"),
        "{}",
        output.stderr
    );
    drop(f);
    assert_clean("sleep 31338").await;
}

#[tokio::test]
async fn timeout_ends_detached_descendants_and_the_scope() {
    let Some(f) = fixture().await else { return };
    let output = f
        .sh(
            limits(128, 1 << 30, 1_500),
            "setsid sleep 41234 & sleep 41235 & wait",
        )
        .await;
    assert!(output.timed_out && !output.cancelled);
    drop(f);
    assert_clean("sleep 4123").await;
}

#[tokio::test]
async fn cancel_ends_detached_descendants_and_the_scope() {
    let Some(f) = fixture().await else { return };
    let marker = f.path().join("started");
    let cancel = CancellationToken::new();
    let job = {
        let sandbox = f.sandbox(limits(128, 1 << 30, 60_000));
        let workspace = f.workspace.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            sandbox
                .run(
                    &workspace,
                    true,
                    &[
                        "/bin/sh".into(),
                        "-c".into(),
                        "setsid sleep 41236 & touch /workspace/started; wait".into(),
                    ],
                    ".",
                    cancel,
                )
                .await
        })
    };
    wait_for_file(&marker).await;
    cancel.cancel();
    let output = job.await.unwrap().unwrap();
    assert!(output.cancelled && !output.timed_out);
    drop(f);
    assert_clean("sleep 41236").await;
}

#[tokio::test]
async fn dropping_the_run_future_kills_the_scope() {
    let Some(f) = fixture().await else { return };
    let marker = f.path().join("started");
    let job = {
        let sandbox = f.sandbox(limits(128, 1 << 30, 60_000));
        let workspace = f.workspace.clone();
        tokio::spawn(async move {
            sandbox
                .run(
                    &workspace,
                    true,
                    &[
                        "/bin/sh".into(),
                        "-c".into(),
                        "setsid sleep 41237 & touch /workspace/started; wait".into(),
                    ],
                    ".",
                    CancellationToken::new(),
                )
                .await
        })
    };
    wait_for_file(&marker).await;
    job.abort();
    let _ = job.await;
    drop(f);
    assert_clean("sleep 41237").await;
}

#[tokio::test]
async fn an_unavailable_session_stops_before_the_payload_runs() {
    let Some(f) = fixture().await else { return };
    let nowhere = f.path().join("no-runtime-dir");
    // No user bus in this directory (it is private but empty), and a directory that is absent.
    let empty = tempfile::tempdir().unwrap();
    for runtime_dir in [nowhere, empty.path().to_owned()] {
        let mut sandbox = f.sandbox(limits(128, 1 << 30, 10_000));
        sandbox
            .native
            .linux_process_tree
            .as_mut()
            .unwrap()
            .runtime_dir = Some(runtime_dir);
        let error = sandbox
            .run(
                &f.workspace,
                true,
                &[
                    "/bin/sh".into(),
                    "-c".into(),
                    "touch /workspace/payload-ran".into(),
                ],
                ".",
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, "sandbox_unavailable");
        assert!(
            error.message.contains("systemd user session"),
            "{}",
            error.message
        );
        assert!(!f.path().join("payload-ran").exists());
        // The descriptor fails closed in the same way.
        assert_eq!(
            sandbox
                .execution_description(&f.workspace, true)
                .await
                .unwrap_err()
                .code,
            "sandbox_unavailable"
        );
    }
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn a_bad_toolchain_stops_before_the_payload_runs() {
    let Some(f) = fixture().await else { return };
    let not_a_toolchain = tempfile::tempdir().unwrap();
    for toolchain in [
        PathBuf::from("relative/toolchain"),
        not_a_toolchain.path().to_owned(),
        // The workspace itself is never a toolchain.
        f.path().to_owned(),
    ] {
        let error = tree_sandbox(&toolchain, limits(128, 1 << 30, 10_000))
            .run(
                &f.workspace,
                true,
                &[
                    "/bin/sh".into(),
                    "-c".into(),
                    "touch /workspace/payload-ran".into(),
                ],
                ".",
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, "sandbox_unavailable", "{}", toolchain.display());
        assert!(error.message.contains("toolchain"), "{}", error.message);
        assert!(!f.path().join("payload-ran").exists());
    }
}

#[tokio::test]
async fn payload_sees_only_stdio_and_a_read_only_system() {
    let Some(f) = fixture().await else { return };
    let output = f
        .sh(
            limits(64, 1 << 30, 20_000),
            "ls /proc/self/fd; echo --; echo $PATH; echo $CARGO_HOME; echo --; \
             touch /opt/toolchain/x 2>&1; touch /usr/x 2>&1; touch /etc/alternatives/x 2>&1; echo --; cat",
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    let mut parts = output.stdout.split("--\n");
    // `ls` itself holds one more descriptor for the directory it lists.
    let descriptors: Vec<_> = parts.next().unwrap().split_whitespace().collect();
    assert!(
        descriptors
            .iter()
            .all(|fd| matches!(*fd, "0" | "1" | "2" | "3")),
        "inherited descriptors: {descriptors:?}"
    );
    assert_eq!(
        parts.next().unwrap().trim(),
        "/opt/toolchain/bin:/usr/bin:/bin\n/tmp/cargo-home"
    );
    let refusals = parts.next().unwrap();
    assert_eq!(
        refusals.matches("Read-only file system").count(),
        3,
        "{refusals}"
    );
}

#[tokio::test]
async fn standard_input_reaches_the_payload() {
    let Some(f) = fixture().await else { return };
    let output = f
        .sandbox(limits(64, 1 << 30, 20_000))
        .run_with_stdin(
            &f.workspace,
            false,
            &["/bin/cat".into()],
            ".",
            CancellationToken::new(),
            "through the gate",
        )
        .await
        .unwrap();
    assert_eq!(output.stdout, "through the gate");
    assert_eq!(output.exit_code, Some(0));
}

#[tokio::test]
async fn the_descriptor_names_the_profile_and_the_default_one_is_unchanged() {
    let Some(f) = fixture().await else { return };
    let tree = f.sandbox(limits(128, 1 << 30, 10_000));
    let description = tree
        .execution_description(&f.workspace, true)
        .await
        .unwrap();
    assert_eq!(description["backend"], "bubblewrap-tree");
    assert_eq!(description["network"], json!(false));
    assert_eq!(description["host_home"], json!(false));
    for key in [
        "launcher_sha256",
        "scope_launcher",
        "scope_launcher_sha256",
        "toolchain",
        "toolchain_cargo_sha256",
        "toolchain_rustc_sha256",
    ] {
        assert!(description[key].is_string(), "{key}: {description}");
    }
    assert_eq!(
        description["toolchain_cargo_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(
        description["resource_scope"]
            .as_str()
            .unwrap()
            .contains("cgroup v2")
    );
    assert_eq!(
        description["native_configuration"]["linux_process_tree"]["toolchain"],
        json!(description["toolchain"])
    );
    // The same host state describes itself identically (the approval contract).
    tree.verify_execution_description(&f.workspace, true, &description)
        .await
        .unwrap();
    // Without the profile the descriptor is the unchanged bubblewrap one.
    let default = Sandbox {
        bubblewrap: bubblewrap(),
        limits: limits(128, 1 << 30, 10_000),
        ..Default::default()
    };
    let default = default
        .execution_description(&f.workspace, true)
        .await
        .unwrap();
    assert_eq!(default["backend"], "bubblewrap");
    assert!(
        default["native_configuration"]
            .get("linux_process_tree")
            .is_none()
    );
    assert!(default.get("scope_launcher").is_none());
}

/// Set by the qualification below when it re-executes this test binary as a host that is
/// killed on purpose: the workspace folder and the toolchain.
const HOST_LOSS_WORKSPACE: &str = "WW_TREE_HOST_LOSS_WORKSPACE";
const HOST_LOSS_TOOLCHAIN: &str = "WW_TREE_HOST_LOSS_TOOLCHAIN";

/// The doomed host of `host_process_loss_ends_the_scope`. Without the guard variables (every
/// normal run) it returns at once.
#[tokio::test]
async fn host_loss_helper() {
    let (Some(workspace), Some(toolchain)) = (
        std::env::var_os(HOST_LOSS_WORKSPACE),
        std::env::var_os(HOST_LOSS_TOOLCHAIN),
    ) else {
        return;
    };
    let workspace = Workspace::open(Path::new(&workspace)).await.unwrap();
    // Runs until it is killed from outside; the parent kills this whole process.
    let _ = tree_sandbox(Path::new(&toolchain), limits(128, 1 << 30, 300_000))
        .run(
            &workspace,
            true,
            &[
                "/bin/sh".into(),
                "-c".into(),
                "setsid sleep 41240 & sleep 41241 & touch /workspace/started; wait".into(),
            ],
            ".",
            CancellationToken::new(),
        )
        .await;
}

#[tokio::test]
async fn host_process_loss_ends_the_scope() {
    let Some(f) = fixture().await else { return };
    let marker = f.path().join("started");
    let mut host = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "host_loss_helper",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HOST_LOSS_WORKSPACE, f.path())
        .env(HOST_LOSS_TOOLCHAIN, &f.toolchain)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // The job is running (its payload wrote the marker) and owns a scope.
    wait_for_file(&marker).await;
    assert!(!job_scopes().is_empty(), "the running job has no scope");
    assert!(!processes_matching("sleep 41240").is_empty());
    // Abrupt loss of the host: no teardown code of the host can run.
    host.kill().unwrap();
    host.wait().unwrap();
    // Bubblewrap dies with its parent, the PID namespace takes the whole tree with it
    // (including the detached sleeper) and systemd collects the empty scope.
    wait_for_no_scopes().await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !processes_matching("sleep 4124").is_empty() {
        assert!(
            Instant::now() < deadline,
            "descendants survived the host: {:?}",
            processes_matching("sleep 4124")
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(f);
}
