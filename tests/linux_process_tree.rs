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

#[path = "support/platform.rs"]
mod platform;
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

/// `store`: the folder of the review store of this sandbox, never inside a workspace and never
/// the real state home of the user.
fn tree_sandbox(toolchain: &Path, limits: ProcessLimits, store: &Path) -> Sandbox {
    Sandbox {
        bubblewrap: bubblewrap(),
        limits,
        native: NativeSandboxConfig {
            review_store: Some(store.to_owned()),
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
    /// The review store of every sandbox this fixture makes.
    store: tempfile::TempDir,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

impl Fixture {
    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn sandbox(&self, limits: ProcessLimits) -> Sandbox {
        tree_sandbox(&self.toolchain, limits, self.store.path())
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
            let store = tempfile::tempdir().unwrap();
            let sandbox = tree_sandbox(&toolchain, limits(256, 2 << 30, 60_000), store.path());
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
        store: tempfile::tempdir().unwrap(),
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
        let error = tree_sandbox(&toolchain, limits(128, 1 << 30, 10_000), f.store.path())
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

/// The payload environment is exactly the documented one (design 17.4): the set of variable
/// names that `/usr/bin/env` prints through the real gate equals the names of the descriptor's
/// environment. dash exports `PWD` unless the gate script unsets it.
#[tokio::test]
async fn the_payload_environment_is_exactly_the_descriptors() {
    let Some(f) = fixture().await else { return };
    let sandbox = f.sandbox(limits(64, 1 << 30, 20_000));
    let description = sandbox
        .execution_description(&f.workspace, true)
        .await
        .unwrap();
    let expected: std::collections::BTreeSet<String> = description["environment"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .unwrap()
                .split('=')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    let output = f
        .run(
            limits(64, 1 << 30, 20_000),
            &["/usr/bin/env"],
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    let seen: std::collections::BTreeSet<String> = output
        .stdout
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name.to_owned()))
        .collect();
    assert_eq!(seen, expected, "stdout:\n{}", output.stdout);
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
async fn tree_profile_applies_the_seccomp_filter() {
    let Some(f) = fixture().await else { return };
    let script = "import ctypes,errno
libc=ctypes.CDLL(None,use_errno=True)
r=libc.socket(40,1,0)
print('vsock',r,ctypes.get_errno()==errno.EPERM)
r=libc.unshare(0x10000000)
print('unshare',r,ctypes.get_errno()==errno.EPERM)
r=libc.syscall(435,0,0)
print('clone3',r,ctypes.get_errno()==errno.ENOSYS)
";
    let output = f
        .run(
            limits(64, 1 << 30, 20_000),
            &["/usr/bin/python3", "-c", script],
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    assert_eq!(
        output.stdout,
        "vsock -1 True
unshare -1 True
clone3 -1 True
"
    );
}

/// A Windows executable must not reach Windows from inside the sandbox (WSL interop runs
/// through binfmt_misc and a socket the sandbox does not have). Only meaningful on WSL.
#[tokio::test]
async fn windows_executable_does_not_reach_windows() {
    let source = Path::new("/mnt/c/Windows/System32/whoami.exe");
    if !Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists() || !source.is_file() {
        eprintln!("SKIP windows interop: not WSL or whoami.exe unreadable");
        return;
    }
    let Some(f) = fixture().await else { return };
    let target = f.path().join("whoami.exe");
    std::fs::copy(source, &target).unwrap();
    // Executable bit: a copy from a Windows drive may not carry it.
    std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let output = f
        .sh(limits(64, 1 << 30, 20_000), "/workspace/whoami.exe")
        .await;
    assert_ne!(output.exit_code, Some(0), "{}", output.stdout);
    assert!(!output.stdout.contains('\\'), "{}", output.stdout);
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
    assert_eq!(description["seccomp"]["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(description["start_gate"]["kind"], "sh-script");
    assert_eq!(
        description["start_gate"]["sha256"].as_str().unwrap().len(),
        64
    );
    assert_eq!(description["version"], json!(4));
    // The descriptor carries the protected-path table and every variable the payload gets, so
    // an approval of an older launch contract is asked again (design 7 and 13.5 M7).
    assert_eq!(
        description["protected_paths"],
        json!(werk_worker::protected_paths::POLICY_VERSION)
    );
    let environment: Vec<&str> = description["environment"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect();
    for entry in [
        "PATH=/opt/toolchain/bin:/usr/bin:/bin",
        "HOME=/tmp",
        "CARGO_HOME=/tmp/cargo-home",
        "CARGO_NET_OFFLINE=true",
        "GIT_CONFIG_VALUE_3=<workspace>",
        "HUSKY=0",
    ] {
        assert!(environment.contains(&entry), "{entry}: {environment:?}");
    }
    assert!(matches!(
        description["seccomp"]["arch"].as_str(),
        Some("x86_64" | "aarch64")
    ));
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
    assert_eq!(
        default["protected_paths"],
        json!(werk_worker::protected_paths::POLICY_VERSION)
    );
    assert!(
        default["environment"]
            .as_array()
            .unwrap()
            .contains(&json!("GIT_OPTIONAL_LOCKS=0"))
    );
    assert!(
        default["native_configuration"]
            .get("linux_process_tree")
            .is_none()
    );
    assert!(default.get("scope_launcher").is_none());
    // Both profiles carry the same filter.
    assert_eq!(default["seccomp"], description["seccomp"]);
}

/// Set by the qualification below when it re-executes this test binary as a host that is
/// killed on purpose: the workspace folder and the toolchain.
const HOST_LOSS_WORKSPACE: &str = "WW_TREE_HOST_LOSS_WORKSPACE";
const HOST_LOSS_TOOLCHAIN: &str = "WW_TREE_HOST_LOSS_TOOLCHAIN";
const HOST_LOSS_STORE: &str = "WW_TREE_HOST_LOSS_STORE";

/// The doomed host of `host_process_loss_ends_the_scope`. Without the guard variables (every
/// normal run) it returns at once.
#[tokio::test]
async fn host_loss_helper() {
    let (Some(workspace), Some(toolchain), Some(store)) = (
        std::env::var_os(HOST_LOSS_WORKSPACE),
        std::env::var_os(HOST_LOSS_TOOLCHAIN),
        std::env::var_os(HOST_LOSS_STORE),
    ) else {
        return;
    };
    let workspace = Workspace::open(Path::new(&workspace)).await.unwrap();
    // Runs until it is killed from outside; the parent kills this whole process.
    let _ = tree_sandbox(
        Path::new(&toolchain),
        limits(128, 1 << 30, 300_000),
        Path::new(&store),
    )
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
        .env(HOST_LOSS_STORE, f.store.path())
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
    // The dead host left an orphan run file. Once nothing of its run lives (the recorded
    // bubblewrap is gone, the scope is empty), the next launch settles it by comparing a new
    // walk with its baseline, and runs.
    // A launcher that is not reaped yet still counts as live: retry `sandbox_busy` for a
    // bounded time.
    let retry_until = Instant::now() + Duration::from_secs(30);
    let again = loop {
        match f
            .run(
                limits(64, 1 << 30, 20_000),
                &["/bin/true"],
                CancellationToken::new(),
            )
            .await
        {
            Err(error) if error.code == "sandbox_busy" && Instant::now() < retry_until => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            other => break other.unwrap(),
        }
    };
    assert_eq!(again.exit_code, Some(0), "{again:?}");
    assert_eq!(run_files(f.store.path()), Vec::<String>::new());
    drop(f);
}

/// The run files (`<key>.run-<id>.json`) in a review store.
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

// ---- Protected paths in the tree profile (design P, 4.2) ----

fn value(output: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    output
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
        .unwrap_or_else(|| panic!("no `{key}` line in {output:?}"))
}

#[tokio::test]
async fn the_protected_paths_are_mounted_in_the_tree_profile() {
    let Some(f) = fixture().await else { return };
    let root = f.path();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(root.join(".npmrc"), "registry=x\n").unwrap();
    std::fs::create_dir_all(root.join(".vscode")).unwrap();
    std::fs::write(root.join(".vscode/settings.json"), "{}").unwrap();
    std::fs::write(root.join(".vscode/leak.pem"), "PEMSECRET").unwrap();
    std::fs::create_dir_all(root.join(".werkworker")).unwrap();
    std::fs::write(root.join(".werkworker/state.json"), "WWSTATE").unwrap();
    std::fs::create_dir_all(root.join("sub/.werkworker")).unwrap();
    std::fs::write(root.join("sub/.werkworker/x"), "DEEPSTATE").unwrap();
    std::fs::write(root.join(".env"), "TOKEN=hunter2\n").unwrap();
    let output = f
        .sh(
            limits(64, 1 << 30, 30_000),
            "ls /proc/self/fd; echo --\n\
             echo git_head=$(cat .git/HEAD)\n\
             touch .git/new 2>/dev/null; echo git_touch=$?\n\
             (echo x >> .npmrc) 2>/dev/null; echo npmrc_write=$?\n\
             mv .vscode .vscode.old 2>/dev/null; echo vscode_mv=$?\n\
             echo vscode_json=$(cat .vscode/settings.json)\n\
             echo leak=$(cat .vscode/leak.pem 2>/dev/null)\n\
             echo ww_count=$(ls -A .werkworker | wc -l)\n\
             touch .werkworker/new 2>/dev/null; echo ww_touch=$?\n\
             echo deep=$(cat sub/.werkworker/x 2>/dev/null)\n\
             echo env=$(cat .env 2>/dev/null)\n\
             (echo x > .env) 2>/dev/null\n\
             echo env_after=$(cat .env 2>/dev/null)\n\
             echo payload=$GIT_CONFIG_COUNT:$GIT_CONFIG_VALUE_3:$HUSKY:$GIT_OPTIONAL_LOCKS",
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    let out = &output.stdout;
    // Protected objects are mounted (the checks below), and no pinned descriptor of those mounts
    // reached the payload: `ls` itself holds one more descriptor for the directory it lists
    // (design 19.8, as in `payload_sees_only_stdio_and_a_read_only_system`).
    let descriptors: Vec<_> = out
        .split("--\n")
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    assert!(
        !descriptors.is_empty()
            && descriptors
                .iter()
                .all(|fd| matches!(*fd, "0" | "1" | "2" | "3")),
        "inherited descriptors: {descriptors:?}"
    );
    assert_eq!(value(out, "git_head"), "ref: refs/heads/main");
    for key in ["git_touch", "npmrc_write", "vscode_mv", "ww_touch"] {
        assert_ne!(value(out, key), "0", "{key} must fail: {out}");
    }
    assert_eq!(value(out, "vscode_json"), "{}");
    for key in ["leak", "deep", "env", "env_after"] {
        assert_eq!(value(out, key), "", "{key} is masked: {out}");
    }
    assert_eq!(value(out, "ww_count"), "0");
    assert_eq!(value(out, "payload"), "4:/workspace:0:0");
    for secret in ["hunter2", "PEMSECRET", "WWSTATE", "DEEPSTATE"] {
        assert!(
            !out.contains(secret) && !output.stderr.contains(secret),
            "{secret}"
        );
    }
    // The host side is exactly as it was.
    assert!(!root.join(".git/new").exists());
    assert_eq!(
        std::fs::read_to_string(root.join(".npmrc")).unwrap(),
        "registry=x\n"
    );
    assert!(root.join(".vscode/settings.json").is_file());
    assert!(!root.join(".vscode.old").exists());
    assert_eq!(
        std::fs::read_to_string(root.join(".env")).unwrap(),
        "TOKEN=hunter2\n"
    );
    assert!(!root.join(".werkworker/new").exists());
    assert_eq!(
        std::fs::read_to_string(root.join(".werkworker/state.json")).unwrap(),
        "WWSTATE"
    );
    // Nothing changed in a protected place, so the check has nothing to report.
    assert!(
        output.attachment_notes.is_empty(),
        "{:?}",
        output.attachment_notes
    );
    assert_eq!(run_files(f.store.path()), Vec::<String>::new());
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn a_folder_the_host_makes_during_a_tree_run_blocks_the_next_launch_until_accepted() {
    let Some(f) = fixture().await else { return };
    let (output, ()) = tokio::join!(
        f.run(
            limits(64, 1 << 30, 30_000),
            &["/bin/sleep", "2"],
            CancellationToken::new()
        ),
        async {
            // After the launch has taken its baseline, never after a fixed delay.
            platform::wait_for_run_file(f.store.path()).await;
            std::fs::create_dir(f.path().join(".vscode")).unwrap();
        }
    );
    let output = output.unwrap();
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    assert!(
        output
            .attachment_notes
            .iter()
            .any(|note| note.contains(".vscode")),
        "{:?}",
        output.attachment_notes
    );
    let refused = f
        .run(
            limits(64, 1 << 30, 30_000),
            &["/bin/true"],
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, "sandbox_review_required", "{refused:?}");
    assert!(refused.message.contains("ww sandbox review"));
    // Review it like `ww sandbox review --accept` does.
    let mut settings = werk_worker::runtime::review_guard::Settings::at(f.store.path());
    settings.hard_dirs = Some(Vec::new());
    let store = settings.open_existing_store().unwrap().unwrap();
    let full = format!("{}/.vscode", f.workspace.path.display());
    let scan = |root: std::os::fd::BorrowedFd<'_>, path: &Path, owned: &[_]| {
        settings.scan(root, path, owned)
    };
    werk_worker::runtime::review_ops::accept_path(&store, &full, &scan).unwrap();
    let again = f
        .run(
            limits(64, 1 << 30, 30_000),
            &["/bin/true"],
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(again.exit_code, Some(0), "{again:?}");
    // The folder is read-only for the next run now that it exists.
    let touch = f
        .sh(
            limits(64, 1 << 30, 30_000),
            "touch .vscode/x 2>/dev/null; echo rc=$?",
        )
        .await;
    assert_ne!(value(&touch.stdout, "rc"), "0");
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn two_writable_tree_launches_in_one_workspace_give_sandbox_busy() {
    let Some(f) = fixture().await else { return };
    let cancel = CancellationToken::new();
    let first = {
        let sandbox = f.sandbox(limits(64, 1 << 30, 60_000));
        let workspace = f.workspace.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            sandbox
                .run(
                    &workspace,
                    true,
                    &["/bin/sleep".to_owned(), "30".to_owned()],
                    ".",
                    cancel,
                )
                .await
        })
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while run_files(f.store.path()).is_empty() {
        assert!(Instant::now() < deadline, "the first run never started");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for writable in [true, false] {
        let error = f
            .sandbox(limits(64, 1 << 30, 10_000))
            .run(
                &f.workspace,
                writable,
                &["/bin/true".to_owned()],
                ".",
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, "sandbox_busy", "writable={writable}: {error:?}");
    }
    cancel.cancel();
    let output = first.await.unwrap().unwrap();
    assert!(output.cancelled, "{output:?}");
    wait_for_no_scopes().await;
    let again = f
        .run(
            limits(64, 1 << 30, 10_000),
            &["/bin/true"],
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(again.exit_code, Some(0), "{again:?}");
    drop(f);
}

/// The pids of the processes the only run file of the store records, in order; empty without
/// a run file.
fn recorded_pids(store: &Path) -> Vec<i32> {
    let Some(name) = run_files(store).into_iter().next() else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(store.join(name)) else {
        return Vec::new();
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|value| {
            value["processes"].as_array().map(|list| {
                list.iter()
                    .filter_map(|stamp| stamp["pid"].as_i64().map(|pid| pid as i32))
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// Parent pid from `/proc/<pid>/stat`; `None` when the process is gone.
fn parent_of(pid: i32) -> Option<i32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &text[text.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

#[tokio::test]
async fn the_run_file_records_bubblewrap_and_the_namespace_init_before_the_payload_runs() {
    let Some(f) = fixture().await else { return };
    let cancel = CancellationToken::new();
    let task = {
        let sandbox = f.sandbox(limits(64, 1 << 30, 60_000));
        let workspace = f.workspace.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            sandbox
                .run(
                    &workspace,
                    true,
                    &["/bin/sleep".to_owned(), "30".to_owned()],
                    ".",
                    cancel,
                )
                .await
        })
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let pids = loop {
        let pids = recorded_pids(f.store.path());
        if pids.len() == 2 {
            break pids;
        }
        assert!(Instant::now() < deadline, "no two stamps in the run file");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    // The first is the launcher that became bubblewrap, the second its namespace init.
    assert_eq!(parent_of(pids[1]), Some(pids[0]), "{pids:?}");
    cancel.cancel();
    let output = task.await.unwrap().unwrap();
    assert!(output.cancelled, "{output:?}");
    wait_for_no_scopes().await;
    assert_eq!(run_files(f.store.path()), Vec::<String>::new());
    drop(f);
}

// ---- Network through the per-run host proxy (grants present) ----

/// The payload talks to the proxy it finds in `HTTPS_PROXY`: no credentials, then the token
/// with a host that is not approved. Prints the status line of each answer.
const PROXY_PROBE: &str = r#"
import os, re, socket, base64
url = os.environ["HTTPS_PROXY"]
token = re.match(r"http://run:([^@]+)@127\.0\.0\.1:47820$", url).group(1)
def ask(extra, target="denied.invalid:443"):
    s = socket.create_connection(("127.0.0.1", 47820), 5)
    s.settimeout(5)
    s.sendall(("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n" + extra + "\r\n").encode())
    head = s.recv(600).decode().split("\r\n")
    s.close()
    marks = [h for h in head if h.lower().startswith("x-werk-proxy-error")]
    return head[0] + " | " + " ".join(marks)
print("anonymous:", ask(""))
auth = base64.b64encode(("run:" + token).encode()).decode()
print("token:", ask("Proxy-Authorization: Basic " + auth + "\r\n"))
if os.environ.get("ASK_LOCALHOST"):
    print("private:", ask("Proxy-Authorization: Basic " + auth + "\r\n", "localhost:443"))
"#;

fn with_hosts(mut sandbox: Sandbox, hosts: &[&str]) -> Sandbox {
    sandbox.native.net_allowlist =
        werk_worker::net_proxy::Allowlist::from_entries(hosts.iter().copied());
    sandbox
}

async fn run_python(
    f: &Fixture,
    sandbox: &Sandbox,
    script: &str,
) -> werk_worker::Result<ProcessOutput> {
    let _ = f;
    sandbox
        .run(
            &f.workspace,
            true,
            &["/usr/bin/python3".into(), "-c".into(), script.into()],
            ".",
            CancellationToken::new(),
        )
        .await
}

#[tokio::test]
async fn no_grants_means_offline() {
    let Some(f) = fixture().await else { return };
    let sandbox = f.sandbox(limits(64, 1 << 30, 20_000));
    let script = r#"
import os, socket
print("offline:", os.environ.get("CARGO_NET_OFFLINE"))
print("proxy:", "HTTPS_PROXY" in os.environ, "HTTP_PROXY" in os.environ, "SSL_CERT_FILE" in os.environ)
try:
    socket.create_connection(("127.0.0.1", 47820), 2)
    print("listener: connected")
except OSError as e:
    print("listener:", type(e).__name__)
"#;
    let output = run_python(&f, &sandbox, script).await.unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    assert!(output.stdout.contains("offline: true"), "{}", output.stdout);
    assert!(
        output.stdout.contains("proxy: False False False"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("listener: ConnectionRefusedError"),
        "{}",
        output.stdout
    );
    assert!(output.network.is_none());
    let description = sandbox
        .execution_description(&f.workspace, true)
        .await
        .unwrap();
    assert_eq!(description["network"], json!(false));
    assert!(description.get("network_proxy").is_none_or(|v| v.is_null()));
}

#[tokio::test]
async fn proxy_answers_inside_the_job() {
    let Some(f) = fixture().await else { return };
    let sandbox = with_hosts(f.sandbox(limits(64, 1 << 30, 20_000)), &["example.com"]);
    let sockets_before = socket_inodes();
    let output = run_python(&f, &sandbox, PROXY_PROBE).await.unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    assert!(
        output.stdout.contains("anonymous: HTTP/1.1 407"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("token: HTTP/1.1 403"),
        "{}",
        output.stdout
    );
    assert!(
        output
            .stdout
            .to_lowercase()
            .contains("x-werk-proxy-error: proxy_host_denied"),
        "{}",
        output.stdout
    );
    let network = output.network.as_ref().expect("network observation");
    assert!(
        network.denied_connections >= 1,
        "denied {}",
        network.denied_connections
    );
    assert_eq!(network.hosts_approved, 1);
    // Host names stay in the local note: the tool result carries an opaque id only.
    assert!(!format!("{:?}", output.local_notes()).contains("denied.invalid"));
    let description = sandbox
        .execution_description(&f.workspace, true)
        .await
        .unwrap();
    assert_eq!(description["network"], json!("proxy"));
    assert_eq!(description["network_proxy"]["hosts"], json!(1));
    assert_eq!(description["network_proxy"]["cargo"], json!(false));
    assert_eq!(
        description["network_proxy"]["listener"],
        json!("host-owned loopback in the job network namespace")
    );
    assert!(
        description["runtime_resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["path"] == "/etc/ssl/certs")
    );
    sandbox
        .verify_execution_description(&f.workspace, true, &description)
        .await
        .unwrap();
    // The proxy no longer holds anything of this run: no new socket remains in the host.
    assert_no_new_sockets(&sockets_before).await;
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn a_private_address_is_refused_with_its_own_reason() {
    let Some(f) = fixture().await else { return };
    // `localhost` resolves through /etc/hosts to a loopback address, which the proxy refuses.
    let sandbox = with_hosts(f.sandbox(limits(64, 1 << 30, 20_000)), &["localhost"]);
    let script = format!("import os\nos.environ['ASK_LOCALHOST'] = '1'\n{PROXY_PROBE}");
    let output = run_python(&f, &sandbox, &script).await.unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    assert!(
        output.stdout.contains("private: HTTP/1.1 403"),
        "{}",
        output.stdout
    );
    assert!(
        output
            .stdout
            .to_lowercase()
            .contains("x-werk-proxy-error: proxy_private_address"),
        "{}",
        output.stdout
    );
    drop(f);
    wait_for_no_scopes().await;
}

// ---- The user host list through the production merge (network approvals, design 4) ----

/// Writes a list file the way a user's editor or a tamperer might: private folders, `mode` for
/// the file. Not the production writer, so it can hold content the writer refuses.
fn write_raw_list(path: &Path, bytes: &[u8], mode: u32) {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.parent().unwrap())
        .unwrap();
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The user list of a test: a private folder tree below its own temporary folder, written with
/// the production writer (`user_hosts::add`).
fn list_in(config: &Path) -> PathBuf {
    config.join("werkworker/network-hosts.json")
}

fn write_list(config: &Path, hosts: &[&str]) -> PathBuf {
    let path = list_in(config);
    let grants: Vec<_> = hosts
        .iter()
        .map(|h| werk_worker::net_proxy::allowlist::grant_for(h))
        .collect();
    werk_worker::net_proxy::user_hosts::add(&path, &grants).unwrap();
    path
}

/// The allowlist of a tool call: the production merge of the policy, no session hosts and the
/// list at `list`, applied through the one helper every caller uses.
fn with_list(sandbox: &mut Sandbox, policy: &werk_worker::policy::HostPolicy, list: &Path) {
    let view = werk_worker::net_proxy::effective_hosts_from_files(
        policy,
        &[],
        Some(list),
        werk_worker::core::now_ms(),
    );
    sandbox.native.apply_effective_hosts(view);
}

fn hard_deny() -> werk_worker::policy::HostPolicy {
    werk_worker::policy::HostPolicy {
        hard_denied_tools: vec![werk_worker::net_proxy::TOOL.to_owned()],
        ..Default::default()
    }
}

/// The probe asks for `localhost:443` too (`private:` line) and for `denied.invalid:443`
/// (`token:` line).
fn ask_localhost() -> String {
    format!("import os\nos.environ['ASK_LOCALHOST'] = '1'\n{PROXY_PROBE}")
}

#[tokio::test]
async fn a_host_of_the_user_list_is_admitted() {
    let Some(f) = fixture().await else { return };
    let config = tempfile::tempdir().unwrap();
    let list = write_list(config.path(), &["localhost:443"]);
    let mut sandbox = f.sandbox(limits(64, 1 << 30, 20_000));
    with_list(&mut sandbox, &Default::default(), &list);
    assert_eq!(sandbox.native.net_allowlist.len(), 1);
    assert!(sandbox.native.net_setup_error.is_none());
    let output = run_python(&f, &sandbox, &ask_localhost()).await.unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    // The host passed the allowlist; the address guard refused the loopback address.
    assert!(
        output.stdout.contains("private: HTTP/1.1 403"),
        "{}",
        output.stdout
    );
    assert!(
        output
            .stdout
            .to_lowercase()
            .contains("x-werk-proxy-error: proxy_private_address"),
        "{}",
        output.stdout
    );
    let network = output.network.as_ref().expect("network observation");
    assert_eq!(network.hosts_approved, 1, "{network:?}");
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn a_host_that_is_not_in_the_user_list_is_refused() {
    let Some(f) = fixture().await else { return };
    let config = tempfile::tempdir().unwrap();
    let list = write_list(config.path(), &["localhost:443"]);
    let mut sandbox = f.sandbox(limits(64, 1 << 30, 20_000));
    with_list(&mut sandbox, &Default::default(), &list);
    let output = run_python(&f, &sandbox, PROXY_PROBE).await.unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    assert!(
        output.stdout.contains("token: HTTP/1.1 403"),
        "{}",
        output.stdout
    );
    assert!(
        output
            .stdout
            .to_lowercase()
            .contains("x-werk-proxy-error: proxy_host_denied"),
        "{}",
        output.stdout
    );
    let network = output.network.as_ref().expect("network observation");
    assert!(network.denied_connections >= 1, "{network:?}");
    assert_eq!(network.allowed_connections, 0, "{network:?}");
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn a_hard_deny_of_the_network_wins_over_the_user_list() {
    let Some(f) = fixture().await else { return };
    let config = tempfile::tempdir().unwrap();
    let list = write_list(config.path(), &["localhost:443", "example.com:443"]);
    let script = r#"
import os, socket
print("proxy:", "HTTPS_PROXY" in os.environ, "HTTP_PROXY" in os.environ, "SSL_CERT_FILE" in os.environ)
try:
    socket.create_connection(("127.0.0.1", 47820), 2)
    print("listener: connected")
except OSError as e:
    print("listener:", type(e).__name__)
"#;
    let mut sandbox = f.sandbox(limits(64, 1 << 30, 20_000));
    with_list(&mut sandbox, &hard_deny(), &list);
    assert!(sandbox.native.net_allowlist.is_empty());
    assert!(sandbox.native.net_allowlist_origins.is_empty());
    assert!(sandbox.native.net_setup_error.is_none());
    for round in ["valid list", "invalid list"] {
        if round == "invalid list" {
            // Under a hard deny the list is not even read.
            write_raw_list(&list, b"{ not json", 0o600);
            with_list(&mut sandbox, &hard_deny(), &list);
            assert!(sandbox.native.net_setup_error.is_none());
        }
        let output = run_python(&f, &sandbox, script).await.unwrap();
        assert_eq!(output.exit_code, Some(0), "{round}: {}", output.stderr);
        assert!(
            output.stdout.contains("proxy: False False False"),
            "{round}: {}",
            output.stdout
        );
        assert!(
            output.stdout.contains("listener: ConnectionRefusedError"),
            "{round}: {}",
            output.stdout
        );
        assert!(output.network.is_none(), "{round}");
        let description = sandbox
            .execution_description(&f.workspace, true)
            .await
            .unwrap();
        assert_eq!(description["network"], json!(false), "{round}");
    }
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn an_unusable_user_list_refuses_the_start_before_the_payload() {
    let Some(f) = fixture().await else { return };
    let config = tempfile::tempdir().unwrap();
    let list = write_list(config.path(), &["example.com:443"]);
    let valid = std::fs::read(&list).unwrap();
    let marker = f.path().join("marker");
    let argv = ["/bin/sh".to_owned(), "-c".into(), "touch marker".into()];
    let cases: [(&str, &str, Vec<u8>, u32); 3] = [
        (
            "unparsable JSON",
            "network_hosts_invalid",
            b"{ not json".to_vec(),
            0o600,
        ),
        (
            "unsupported version",
            "network_hosts_invalid",
            br#"{"version":99,"grants":[]}"#.to_vec(),
            0o600,
        ),
        (
            "group- and world-writable",
            "network_hosts_untrusted",
            valid,
            0o666,
        ),
    ];
    let mut sandbox = f.sandbox(limits(64, 1 << 30, 20_000));
    for (what, code, bytes, mode) in cases {
        write_raw_list(&list, &bytes, mode);
        with_list(&mut sandbox, &Default::default(), &list);
        assert_eq!(
            sandbox
                .native
                .net_setup_error
                .as_ref()
                .map(|e| e.code.as_str()),
            Some(code),
            "{what}"
        );
        let error = sandbox
            .run(&f.workspace, true, &argv, ".", CancellationToken::new())
            .await
            .expect_err(what);
        assert_eq!(error.code, code, "{what}: {}", error.message);
        assert!(
            !error.message.contains(list.to_str().unwrap())
                && !error.message.contains("werkworker/"),
            "{what}: the error names the list's path: {}",
            error.message
        );
        assert!(!marker.exists(), "{what}: the payload started");
    }
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn direct_routes_fail() {
    let Some(f) = fixture().await else { return };
    let sandbox = with_hosts(f.sandbox(limits(64, 1 << 30, 30_000)), &["example.com"]);
    let script = r#"
import socket, errno
def tcp(family, addr):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect(addr)
        return "connected"
    except OSError:
        return "error"
    finally:
        s.close()
print("tcp4", tcp(socket.AF_INET, ("1.1.1.1", 443)))
print("tcp6", tcp(socket.AF_INET6, ("2606:4700:4700::1111", 443)))
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(1)
try:
    u.sendto(b"x", ("8.8.8.8", 53))
    u.recvfrom(100)
    print("udp", "answered")
except OSError:
    print("udp", "error")
for name, family, kind in (("vsock", 40, socket.SOCK_STREAM), ("packet", 17, socket.SOCK_RAW)):
    try:
        socket.socket(family, kind)
        print(name, "created")
    except OSError as e:
        print(name, errno.errorcode.get(e.errno))
try:
    socket.getaddrinfo("example.com", 443)
    print("dns", "resolved")
except OSError:
    print("dns", "error")
"#;
    let output = run_python(&f, &sandbox, script).await.unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    assert_eq!(
        output.stdout,
        "tcp4 error\ntcp6 error\nudp error\nvsock EPERM\npacket EPERM\ndns error\n"
    );
    drop(f);
    wait_for_no_scopes().await;
}

#[tokio::test]
async fn concurrent_network_runs() {
    let Some(f) = fixture().await else { return };
    let other_dir = tempfile::tempdir().unwrap();
    let other = Workspace::open(other_dir.path()).await.unwrap();
    let sandbox = with_hosts(f.sandbox(limits(64, 1 << 30, 30_000)), &["example.com"]);
    // Each payload asks its own proxy and then keeps the job alive for a second, so the two
    // jobs provably overlap in time.
    let script = format!(
        "import time\nprint('start', time.time(), flush=True)\n{PROXY_PROBE}\ntime.sleep(1)\nprint('end', time.time())\n"
    );
    let argv: Vec<String> = ["/usr/bin/python3", "-c", script.as_str()]
        .map(String::from)
        .into();
    let (a, b) = tokio::join!(
        sandbox.run(&f.workspace, true, &argv, ".", CancellationToken::new()),
        sandbox.run(&other, true, &argv, ".", CancellationToken::new()),
    );
    let mut windows = Vec::new();
    for output in [a.unwrap(), b.unwrap()] {
        assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
        assert!(
            output.stdout.contains("anonymous: HTTP/1.1 407"),
            "{}",
            output.stdout
        );
        assert!(
            output.stdout.contains("token: HTTP/1.1 403"),
            "{}",
            output.stdout
        );
        let stamp = |key: &str| -> f64 {
            output
                .stdout
                .lines()
                .find_map(|line| line.strip_prefix(key)?.trim().parse().ok())
                .unwrap_or_else(|| panic!("no {key} in {}", output.stdout))
        };
        windows.push((stamp("start "), stamp("end ")));
    }
    let latest_start = windows[0].0.max(windows[1].0);
    let earliest_end = windows[0].1.min(windows[1].1);
    assert!(
        latest_start < earliest_end,
        "the two runs did not overlap: {windows:?}"
    );
    drop(other);
    drop(f);
    wait_for_no_scopes().await;
}

/// The `socket:[inode]` entries of this process's descriptors.
fn socket_inodes() -> std::collections::BTreeSet<String> {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .flatten()
        .filter_map(|entry| {
            let target = std::fs::read_link(entry.path()).ok()?;
            let target = target.to_string_lossy().into_owned();
            target.starts_with("socket:").then_some(target)
        })
        .collect()
}

/// Waits (briefly: the proxy's tasks close their sockets asynchronously) until every socket
/// of this process existed before. Sockets that other code closed meanwhile do not matter;
/// only a new one that stays is a leak.
async fn assert_no_new_sockets(before: &std::collections::BTreeSet<String>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let extra: Vec<String> = socket_inodes().difference(before).cloned().collect();
        if extra.is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "sockets left behind: {extra:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Children of this process that were not reaped.
fn zombie_children() -> Vec<String> {
    let me = std::process::id();
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(text) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // "pid (comm) S ppid ..."; comm may contain spaces, so split after the last ')'.
        let Some(rest) = text.rsplit_once(')').map(|(_, rest)| rest) else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let (state, ppid) = (fields.next(), fields.next());
        if state == Some("Z") && ppid == Some(&me.to_string()) {
            found.push(text.clone());
        }
    }
    found
}

#[tokio::test]
async fn network_run_cleanup_on_cancel() {
    let Some(f) = fixture().await else { return };
    let sandbox = with_hosts(f.sandbox(limits(64, 1 << 30, 60_000)), &["example.com"]);
    // Two half-sent requests that need no DNS and no internet: one without credentials, one
    // with. The proxy holds both open (a client that has not finished its header), and the
    // job stays alive until it is cancelled.
    let script = r#"
import os, re, socket, time, base64
token = re.match(r"http://run:([^@]+)@", os.environ["HTTPS_PROXY"]).group(1)
auth = base64.b64encode(("run:" + token).encode()).decode()
held = []
for extra in ("", "Proxy-Authorization: Basic " + auth + "\r\n"):
    s = socket.create_connection(("127.0.0.1", 47820), 5)
    s.sendall(("CONNECT example.com:443 HTTP/1.1\r\n" + extra).encode())
    held.append(s)
print("TUNNEL_REQUESTED", len(held), flush=True)
open("/workspace/tunnels-ready", "w").close()
time.sleep(120)
"#;
    let before = socket_inodes();
    let cancel = CancellationToken::new();
    let started = Instant::now();
    let job = {
        let workspace = f.workspace.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            sandbox
                .run(
                    &workspace,
                    true,
                    &["/usr/bin/python3".into(), "-c".into(), script.into()],
                    ".",
                    cancel,
                )
                .await
        })
    };
    // Cancel only once the payload has really opened both connections.
    wait_for_file(&f.path().join("tunnels-ready")).await;
    cancel.cancel();
    let output = job.await.unwrap().unwrap();
    assert!(output.cancelled, "{}", output.stderr);
    assert!(
        output.stdout.contains("TUNNEL_REQUESTED 2"),
        "the cancel did not happen with open connections: {} / {}",
        output.stdout,
        output.stderr
    );
    assert!(started.elapsed() < Duration::from_secs(30));
    let network = output.network.as_ref().expect("network observation");
    assert_eq!(network.hosts_approved, 1);
    wait_for_no_scopes().await;
    assert_no_new_sockets(&before).await;
    assert_eq!(zombie_children(), Vec::<String>::new());
    assert_clean("time.sleep(120)").await;
    drop(f);
}

#[tokio::test]
async fn cargo_env_follows_the_crates_hosts() {
    let Some(f) = fixture().await else { return };
    let script = r#"
import os, re
proxy = os.environ.get("CARGO_HTTP_PROXY")
print("offline:", os.environ.get("CARGO_NET_OFFLINE"))
print("cainfo:", os.environ.get("CARGO_HTTP_CAINFO"))
print("same_as_https_proxy:", proxy is not None and proxy == os.environ.get("HTTPS_PROXY"))
print("proxy_format:", bool(proxy) and re.fullmatch(r"http://run:[^@:]+@127\.0\.0\.1:47820", proxy) is not None)
print("HTTPS_PROXY" in os.environ, "https_proxy_present")
"#;
    // Both crates hosts: cargo goes through the proxy.
    let online = with_hosts(
        f.sandbox(limits(64, 1 << 30, 20_000)),
        &["index.crates.io", "static.crates.io"],
    );
    let output = run_python(&f, &online, script).await.unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    assert!(output.stdout.contains("offline: None"), "{}", output.stdout);
    assert!(
        output
            .stdout
            .contains("cainfo: /etc/ssl/certs/ca-certificates.crt"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("same_as_https_proxy: True")
            && output.stdout.contains("proxy_format: True"),
        "{}",
        output.stdout
    );
    let description = online
        .execution_description(&f.workspace, true)
        .await
        .unwrap();
    assert_eq!(description["network_proxy"]["cargo"], json!(true));
    // Only one of them: cargo stays offline, the other tools still get the proxy.
    let partial = with_hosts(f.sandbox(limits(64, 1 << 30, 20_000)), &["index.crates.io"]);
    let output = run_python(&f, &partial, script).await.unwrap();
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    assert!(output.stdout.contains("offline: true"), "{}", output.stdout);
    assert!(output.stdout.contains("cainfo: None"), "{}", output.stdout);
    // The other tools still get the proxy.
    assert!(
        output.stdout.contains("True https_proxy_present"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("same_as_https_proxy: False"),
        "{}",
        output.stdout
    );
    let description = partial
        .execution_description(&f.workspace, true)
        .await
        .unwrap();
    assert_eq!(description["network_proxy"]["cargo"], json!(false));
}
