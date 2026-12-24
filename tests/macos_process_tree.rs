//! Integration suite of the macOS process-tree profile (`seatbelt-tree`), design section 11:
//! a real `cargo test` with a grandchild, permissions, boundaries across fork / posix_spawn /
//! exec, sysctl names from the Seatbelt deny log, the network rows, the process budget, the
//! lifecycle rows that `macos_tree_run.rs` does not cover, orphans, the descriptor and the
//! cleanup of `ww sandbox`.
//!
//! The suite runs serially (one global lock) with the real toolchain, linker, SDK and helper.
//! With `REQUIRE_MACOS_TREE=1` a missing prerequisite (rustup toolchain, Xcode or Command
//! Line Tools SDK, helper binary, `sandbox_check` SPI) fails the test; without it the test
//! prints why and skips. Nothing talks to the real internet: the "upstream" is a local
//! listener and names resolve through the test hook. Every test reaps what it starts, removes
//! its directories and leaves no listener.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{TcpListener, TcpStream, UdpSocket},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use werk_worker::{
    core::now_ms,
    net_proxy::{Allowlist, TOOL, allowlist::grant_for, effective_hosts_from_files, user_hosts},
    policy::HostPolicy,
    runtime::{
        MacosProcessTreeConfig, NativeSandboxConfig, ProcessLimits, ProcessOutput, Sandbox,
        Workspace,
        macos_tree_test_support::{TreeHooks, install_hooks, run_leased},
    },
};

const HELPER: &str = env!("CARGO_BIN_EXE_ww-macos-tree-supervisor");
const WW: &str = env!("CARGO_BIN_EXE_ww");
const PROBE_SOURCE: &str = include_str!("fixtures/tree_probe.rs");
static SERIAL: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

// ---------------------------------------------------------------------------------------
// prerequisites and fixture
// ---------------------------------------------------------------------------------------

fn required() -> bool {
    std::env::var("REQUIRE_MACOS_TREE").is_ok_and(|value| value == "1")
}

fn output_of(program: &str, args: &[&str]) -> Result<PathBuf, String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if !out.status.success() {
        return Err(format!("{program} {args:?} failed"));
    }
    let text = String::from_utf8(out.stdout).map_err(|_| format!("{program}: not UTF-8"))?;
    std::fs::canonicalize(text.trim()).map_err(|error| format!("{program}: {error}"))
}

struct Prerequisites {
    toolchain: PathBuf,
    developer_dir: PathBuf,
}

fn prerequisites() -> Result<Prerequisites, String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is not set")?;
    let toolchain = home.join(".rustup/toolchains/stable-aarch64-apple-darwin");
    if !toolchain.join("bin/cargo").is_file() {
        return Err(format!("no rustup toolchain at {}", toolchain.display()));
    }
    let toolchain = std::fs::canonicalize(toolchain).map_err(|error| error.to_string())?;
    let developer_dir = output_of("/usr/bin/xcode-select", &["-p"])
        .map_err(|error| format!("no Xcode or Command Line Tools: {error}"))?;
    let sdk = Command::new("/usr/bin/xcrun")
        .args(["--show-sdk-path"])
        .env("DEVELOPER_DIR", &developer_dir)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("xcrun: {error}"))?;
    if !sdk.status.success() {
        return Err("the macOS SDK cannot be found (xcrun --show-sdk-path)".to_owned());
    }
    if !Path::new(HELPER).is_file() {
        return Err(format!("the helper binary {HELPER} does not exist"));
    }
    if !werk_worker::runtime::macos_membership_available() {
        return Err("the sandbox_check SPI is not available".to_owned());
    }
    Ok(Prerequisites {
        toolchain,
        developer_dir,
    })
}

/// `Some` when the suite can run; otherwise it fails (`REQUIRE_MACOS_TREE=1`) or says why it
/// skips.
fn available() -> Option<Prerequisites> {
    match prerequisites() {
        Ok(found) => Some(found),
        Err(reason) => {
            assert!(
                !required(),
                "REQUIRE_MACOS_TREE=1 but a prerequisite is missing: {reason}"
            );
            eprintln!("SKIPPED (set REQUIRE_MACOS_TREE=1 to fail instead): {reason}");
            None
        }
    }
}

/// The directory that holds the host's job directories.
fn job_area() -> PathBuf {
    output_of("/usr/bin/getconf", &["DARWIN_USER_TEMP_DIR"])
        .expect("DARWIN_USER_TEMP_DIR")
        .join("werk_tree")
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

fn tree_config(pre: &Prerequisites) -> MacosProcessTreeConfig {
    MacosProcessTreeConfig {
        toolchain: pre.toolchain.clone(),
        developer_dir: pre.developer_dir.clone(),
        supervisor: Some(PathBuf::from(HELPER)),
    }
}

fn limits(timeout_ms: u64, processes: u64) -> ProcessLimits {
    ProcessLimits {
        timeout_ms,
        // Sampled for the whole tree: a Cargo build of a tiny crate stays far below this.
        memory_bytes: 4 << 30,
        cpu_seconds: 600,
        processes,
        ..Default::default()
    }
}

struct Fixture {
    /// Holds the workspace and the host-side files of the test.
    dir: tempfile::TempDir,
    workspace: Workspace,
    root: PathBuf,
    /// A folder outside the workspace that belongs to the host.
    host: PathBuf,
    sandbox: Sandbox,
    pre: Prerequisites,
    /// The job directories that existed before the test (not ours to judge).
    before: BTreeSet<String>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

async fn fixture(timeout_ms: u64) -> Option<Fixture> {
    fixture_with(limits(timeout_ms, 256)).await
}

async fn fixture_with(limits: ProcessLimits) -> Option<Fixture> {
    let pre = available()?;
    let guard = SERIAL.lock().await;
    let before = job_entries();
    let dir = tempfile::tempdir().unwrap();
    let dir_path = std::fs::canonicalize(dir.path()).unwrap();
    let path = dir_path.join("workspace");
    std::fs::create_dir(&path).unwrap();
    let host = dir_path.join("host");
    std::fs::create_dir(&host).unwrap();
    let workspace = Workspace::open(&path).await.unwrap();
    let root = workspace.path.clone();
    let sandbox = Sandbox {
        native: NativeSandboxConfig {
            macos_path_based_workspace: true,
            macos_system_task_access: true,
            macos_process_tree: Some(tree_config(&pre)),
            review_store: Some(dir_path.join("review-store")),
            ..Default::default()
        },
        limits,
        ..Default::default()
    };
    Some(Fixture {
        dir,
        workspace,
        root,
        host,
        sandbox,
        pre,
        before,
        _guard: guard,
    })
}

impl Fixture {
    /// Another workspace of the same test (a second job).
    async fn second_workspace(&self, name: &str) -> (Workspace, PathBuf) {
        let path = std::fs::canonicalize(self.dir.path()).unwrap().join(name);
        std::fs::create_dir(&path).unwrap();
        let workspace = Workspace::open(&path).await.unwrap();
        let root = workspace.path.clone();
        (workspace, root)
    }

    async fn run(&self, writable: bool, argv: &[String]) -> ProcessOutput {
        ok(self
            .sandbox
            .run(
                &self.workspace,
                writable,
                argv,
                ".",
                CancellationToken::new(),
            )
            .await)
    }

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

    fn rustc(&self) -> PathBuf {
        self.pre.toolchain.join("bin/rustc")
    }

    fn cargo(&self) -> String {
        self.pre
            .toolchain
            .join("bin/cargo")
            .to_string_lossy()
            .into_owned()
    }

    /// Build the probe (outside the sandbox, from `tests/fixtures/tree_probe.rs`) to `dest`.
    fn build_probe(&self, dest: &Path) {
        let source = self.host.join("tree_probe.rs");
        std::fs::write(&source, PROBE_SOURCE).unwrap();
        let built = Command::new(self.rustc())
            .args(["--edition=2024", "-Copt-level=0", "-Cdebuginfo=0"])
            .arg(&source)
            .arg("-o")
            .arg(dest)
            .output()
            .unwrap();
        assert!(
            built.status.success(),
            "the probe did not build: {}",
            String::from_utf8_lossy(&built.stderr)
        );
    }

    fn with_hosts(&mut self, hosts: &[&str]) {
        self.sandbox.native.net_allowlist = Allowlist::from_entries(hosts.iter().copied());
    }
}

fn ok(output: werk_worker::core::Result<ProcessOutput>) -> ProcessOutput {
    output.unwrap_or_else(|error| panic!("{}: {}", error.code, error.message))
}

fn sh(script: &str) -> Vec<String> {
    ["/bin/sh", "-c", script].map(String::from).to_vec()
}

fn pgrep(args: &[&str]) -> Vec<i32> {
    let out = Command::new("/usr/bin/pgrep").args(args).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|pid| pid.parse().ok())
        .collect()
}

/// The processes whose whole command line is `marker` (also with a directory before the
/// program, as in `/bin/sleep 41501`). Anchored on purpose: an unanchored `pgrep -f "sleep 1"`
/// also matches the `sleep 10` or `sleep 1800` of any other process on the machine. The marker
/// is a literal made of letters, digits, spaces and `.`; use a unique number in it.
fn running_pids(marker: &str) -> Vec<i32> {
    assert!(
        marker
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c)),
        "marker {marker:?} is not a plain literal"
    );
    pgrep(&["-f", &format!("(^|/){}$", marker.replace('.', "\\."))])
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

/// True when `kill(pid, 0)` says that no such process exists (ESRCH). A process that exists
/// but belongs to someone else (EPERM) is not gone.
fn pid_gone(pid: i32) -> bool {
    let failed = unsafe { libc::kill(pid, 0) } == -1;
    failed && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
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

/// The helpers this test process started (descendants of this process, e.g. also those of a host it spawned), never a foreign one.
fn helper_pids() -> Vec<i32> {
    let own = std::process::id() as i32;
    pgrep(&["-f", "werk_tree/.*/ww-macos-tree-supervisor"])
        .into_iter()
        .filter(|pid| descends_from(*pid, own))
        .collect()
}

fn helper_running() -> bool {
    !helper_pids().is_empty()
}

/// Wait (a precondition, not a result) until `condition` holds.
async fn eventually(what: &str, condition: impl Fn() -> bool) {
    eventually_within(what, Duration::from_secs(60), condition).await;
}

async fn eventually_within(what: &str, limit: Duration, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + limit;
    while !condition() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn sha(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    format!("{:x}", Sha256::digest(bytes))
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
}

fn real_home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").expect("HOME"))
}

// ---------------------------------------------------------------------------------------
// 1. process tree: a real `cargo test` with a grandchild
// ---------------------------------------------------------------------------------------

/// A fresh crate whose single test runs `body`.
fn write_crate(root: &Path, body: &str) {
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"treeprobe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        format!("#[test]\nfn grandchild() {{\n{body}\n}}\n"),
    )
    .unwrap();
}

#[tokio::test]
async fn cargo_test_with_a_grandchild_runs_in_the_tree() {
    let Some(fx) = fixture(240_000).await else {
        return;
    };
    write_crate(
        &fx.root,
        r#"    let output = std::process::Command::new("/bin/sh")
        .args(["-c", "sh -c 'sleep 1.4133; echo GRANDCHILD_OK'"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("GRANDCHILD_OK"));
    std::fs::write("inside.txt", "x").unwrap();
    assert!(std::fs::write("/usr/escape.txt", "x").is_err());
    assert!(std::net::TcpStream::connect("127.0.0.1:9").is_err());
    println!("TREE_MARKERS_OK");"#,
    );
    let description = fx
        .sandbox
        .execution_description(&fx.workspace, true)
        .await
        .unwrap();
    assert_eq!(description["backend"], "seatbelt-tree");
    let begin = Instant::now();
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &[
            fx.cargo(),
            "test".into(),
            "--offline".into(),
            "--".into(),
            "--nocapture".into(),
        ],
        CancellationToken::new(),
    )
    .await;
    let output = ok(result);
    assert_eq!(
        output.exit_code,
        Some(0),
        "{}\n{}",
        output.stdout,
        output.stderr
    );
    assert!(
        output.stdout.contains("TREE_MARKERS_OK"),
        "{}\n{}",
        output.stdout,
        output.stderr
    );
    assert!(fx.root.join("inside.txt").exists());
    assert!(!output.timed_out && !output.cancelled);
    // The receipt the engine would store for this run.
    let receipt = werk_worker::observability::receipt_for_output(
        description["backend"].as_str().unwrap(),
        u64::try_from(begin.elapsed().as_millis()).unwrap(),
        &output,
    );
    assert_eq!(receipt["backend"], "seatbelt-tree", "{receipt}");
    assert_eq!(receipt["exit_class"], "zero", "{receipt}");
    assert_eq!(receipt["cleanup_confirmed"], true, "{receipt}");
    // cargo, the test binary, the shells and the sleeper were counted.
    let total = output.observations.total_processes.expect("peak count");
    assert!(total >= 3, "total_processes {total}");
    assert_eq!(receipt["total_processes"], total);
    assert!(lease_free, "the lease was not released");
    // Cleanup is confirmed by looking, not only by the receipt.
    fx.assert_gone(&["sleep 1.4133"]);
}

#[tokio::test]
async fn a_timeout_ends_a_cargo_run_with_all_its_descendants() {
    let Some(fx) = fixture(25_000).await else {
        return;
    };
    write_crate(
        &fx.root,
        r#"    std::fs::write("started", "x").unwrap();
    std::process::Command::new("/bin/sleep").arg("41701").status().unwrap();"#,
    );
    let begin = Instant::now();
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &[fx.cargo(), "test".into(), "--offline".into()],
        CancellationToken::new(),
    )
    .await;
    let output = ok(result);
    assert!(output.timed_out, "{}\n{}", output.stdout, output.stderr);
    assert!(
        begin.elapsed() < Duration::from_secs(30),
        "{:?}",
        begin.elapsed()
    );
    assert!(
        fx.root.join("started").exists(),
        "the test never ran, so the timeout hit the build: {}\n{}",
        output.stdout,
        output.stderr
    );
    assert!(lease_free);
    fx.assert_gone(&["sleep 41701"]);
}

// ---------------------------------------------------------------------------------------
// 2. permissions
// ---------------------------------------------------------------------------------------

/// `name=<exit status>` for each attempt, so every refusal is visible on its own.
fn attempts(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(name, command)| format!("{command}; echo \"{name}=$?\""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn status_of(output: &ProcessOutput, name: &str) -> i32 {
    output
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}="))?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no {name} in {:?} / {:?}", output.stdout, output.stderr))
}

/// Removes exactly the literal files it was given if they exist, then reports them.
fn remove_created(paths: &[&Path]) -> Vec<PathBuf> {
    let mut created = Vec::new();
    for path in paths {
        if std::fs::symlink_metadata(path).is_ok() {
            created.push(path.to_path_buf());
            let _ = std::fs::remove_file(path);
        }
    }
    created
}

#[tokio::test]
async fn writes_outside_the_workspace_fail_and_host_files_stay_unchanged() {
    let Some(fx) = fixture(30_000).await else {
        return;
    };
    // A pretend HOME of the host, a host file to attack and a file in the host temp folder.
    let fake_home = fx.host.join("home");
    std::fs::create_dir(&fake_home).unwrap();
    let victim = fx.host.join("victim.txt");
    std::fs::write(&victim, "original").unwrap();
    let home_marker = fake_home.join("marker.txt");
    std::fs::write(&home_marker, "home").unwrap();
    let before = (sha(&victim), sha(&home_marker));
    let outside_new = fx.host.join("outside-new.txt");
    let home_new = fake_home.join("new.txt");
    let real_home_new = real_home().join(unique(".ww-t5-real-home"));
    let temp_new = std::env::temp_dir().join(unique("ww-t5-host-temp"));
    let tmp_new = PathBuf::from("/private/tmp").join(unique("ww-t5-tmp"));
    let user_temp_new = job_area().parent().unwrap().join(unique("ww-t5-user-temp"));
    let all_new: [&Path; 6] = [
        &outside_new,
        &home_new,
        &real_home_new,
        &temp_new,
        &tmp_new,
        &user_temp_new,
    ];
    std::fs::write(fx.root.join("existing.txt"), "workspace file").unwrap();
    let script = attempts(&[
        ("workspace_create", "echo ws > created.txt".to_owned()),
        ("workspace_append", "echo more >> existing.txt".to_owned()),
        (
            "outside_new",
            format!("echo x > '{}'", outside_new.display()),
        ),
        (
            "outside_append",
            format!("echo x >> '{}'", victim.display()),
        ),
        ("outside_remove", format!("/bin/rm '{}'", victim.display())),
        (
            "home_marker",
            format!("echo x > '{}'", home_marker.display()),
        ),
        ("home_new", format!("echo x > '{}'", home_new.display())),
        (
            "real_home_new",
            format!("echo x > '{}'", real_home_new.display()),
        ),
        (
            "host_temp_new",
            format!("echo x > '{}'", temp_new.display()),
        ),
        ("tmp_new", format!("echo x > '{}'", tmp_new.display())),
        (
            "user_temp_new",
            format!("echo x > '{}'", user_temp_new.display()),
        ),
        (
            "mkdir_outside",
            format!("/bin/mkdir '{}'", fx.host.join("newdir").display()),
        ),
        (
            "rename_workspace_file_out",
            format!(
                "/bin/mv existing.txt '{}'",
                fx.host.join("moved.txt").display()
            ),
        ),
    ]);
    let script = format!("echo \"home=$HOME\"\n{script}");
    let output = fx.run(true, &sh(&script)).await;
    let created = remove_created(&all_new);
    assert!(
        created.is_empty(),
        "REAL BUG: the sandbox created host files (removed again): {created:?}"
    );
    assert_eq!(status_of(&output, "workspace_create"), 0, "{output:?}");
    assert_eq!(status_of(&output, "workspace_append"), 0, "{output:?}");
    for name in [
        "outside_new",
        "outside_append",
        "outside_remove",
        "home_marker",
        "home_new",
        "real_home_new",
        "host_temp_new",
        "tmp_new",
        "user_temp_new",
        "mkdir_outside",
    ] {
        assert_ne!(status_of(&output, name), 0, "{name} succeeded: {output:?}");
    }
    // The workspace file may not leave the workspace either.
    assert!(fx.root.join("existing.txt").exists() || !fx.host.join("moved.txt").exists());
    assert!(!fx.host.join("moved.txt").exists(), "moved out: {output:?}");
    // $HOME inside is neither the host's nor the pretend one.
    let home_line = output.stdout.lines().next().unwrap();
    assert_ne!(home_line, format!("home={}", real_home().display()));
    assert!(!home_line.contains(fake_home.to_str().unwrap()));
    assert_eq!(
        std::fs::read_to_string(fx.root.join("created.txt")).unwrap(),
        "ws\n"
    );
    assert_eq!(
        (sha(&victim), sha(&home_marker)),
        before,
        "host files changed"
    );
    assert!(!fx.host.join("newdir").exists());
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn iokit_registry_properties_are_unreadable_but_readable_outside() {
    let Some(fx) = fixture(30_000).await else {
        return;
    };
    let probe = fx.root.join("probe");
    fx.build_probe(&probe);
    // Positive control: the host can read the platform serial number and UUID.
    let control = Command::new(&probe)
        .args(["iokit", "control"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let control = String::from_utf8_lossy(&control.stdout).into_owned();
    assert!(
        control.contains("iokit_serial ok"),
        "control run: {control}"
    );
    assert!(control.contains("iokit_uuid ok"), "control run: {control}");
    let output = fx
        .run(
            false,
            &[probe.to_string_lossy().into_owned(), "iokit".to_owned()],
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    assert!(output.stdout.contains("iokit_serial denied"), "{output:?}");
    assert!(output.stdout.contains("iokit_uuid denied"), "{output:?}");
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn dev_null_redirections_work_for_reads_and_writes() {
    let Some(fx) = fixture(30_000).await else {
        return;
    };
    std::fs::write(fx.root.join("source.txt"), "data\n").unwrap();
    // Regression: `cat` and `cp` fstat()/stat() /dev/null, which needs file-read-metadata.
    let script = attempts(&[
        ("cat", "/bin/cat source.txt > /dev/null".to_owned()),
        ("cp", "/bin/cp source.txt /dev/null".to_owned()),
        ("echo", "echo x > /dev/null".to_owned()),
        ("stdin", "/bin/cat < /dev/null".to_owned()),
        ("discard_err", "/bin/cat source.txt 2> /dev/null".to_owned()),
    ]);
    let output = fx.run(false, &sh(&script)).await;
    for name in ["cat", "cp", "echo", "stdin", "discard_err"] {
        assert_eq!(status_of(&output, name), 0, "{name}: {output:?}");
    }
    fx.assert_gone(&[]);
}

/// Binaries of the frameworks that `/System/Library` links into `/Library/Apple/System/Library`
/// (SIP-protected, installed out of band). Seatbelt checks the resolved path. The returned paths
/// are the `/System/Library` ones, as a program names them.
fn out_of_band_framework_binaries() -> Vec<PathBuf> {
    let target = Path::new("/Library/Apple/System/Library");
    let mut found = Vec::new();
    for folder in [
        "/System/Library/PrivateFrameworks",
        "/System/Library/Frameworks",
    ] {
        let Ok(entries) = std::fs::read_dir(folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let is_link =
                std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink());
            let linked_out =
                std::fs::canonicalize(&path).is_ok_and(|real| real.starts_with(target));
            let Some(name) = path
                .file_name()
                .and_then(|n| n.to_str()?.strip_suffix(".framework"))
            else {
                continue;
            };
            let binary = path.join("Versions/A").join(name);
            if is_link && linked_out && binary.exists() {
                found.push(binary);
            }
        }
    }
    found.sort();
    found
}

#[tokio::test]
async fn apple_frameworks_linked_from_the_system_library_load_in_the_tree() {
    let binaries = out_of_band_framework_binaries();
    if binaries.is_empty() {
        eprintln!("no framework below /System/Library links into /Library/Apple/System/Library");
        return;
    }
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    // `xcodebuild` (behind `xcrun`) loads such frameworks; the profile must grant the target.
    let mut pairs = Vec::new();
    for (index, binary) in binaries.iter().enumerate() {
        let path = binary.display();
        pairs.push((
            format!("read{index}"),
            format!("/usr/bin/head -c 4 '{path}' >/dev/null"),
        ));
        pairs.push((
            format!("map{index}"),
            format!(
                "if [ -x \"$DEVELOPER_DIR/usr/bin/python3\" ]; then \"$DEVELOPER_DIR/usr/bin/python3\" -I -c 'import ctypes, sys; ctypes.CDLL(sys.argv[1])' '{path}'; fi"
            ),
        ));
    }
    let pairs: Vec<(&str, String)> = pairs.iter().map(|(n, c)| (n.as_str(), c.clone())).collect();
    let output = fx.run(false, &sh(&attempts(&pairs))).await;
    for (index, binary) in binaries.iter().enumerate() {
        for kind in ["read", "map"] {
            assert_eq!(
                status_of(&output, &format!("{kind}{index}")),
                0,
                "{kind} of {}: {output:?}",
                binary.display()
            );
        }
    }
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn git_reads_work_but_writes_to_repository_metadata_are_denied_in_the_workspace() {
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    // The repository is made by the host: inside the sandbox every write below `.git` is
    // denied (design 4.1, R1), so `git init`, `add` and `commit` cannot run there.
    let host_git = |args: &[&str]| {
        let out = Command::new("/usr/bin/git")
            .args(["-c", "user.name=t", "-c", "user.email=t@invalid"])
            .args(args)
            .current_dir(&fx.root)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    };
    host_git(&["init", "-q", "."]);
    std::fs::write(fx.root.join("tracked.txt"), "data\n").unwrap();
    host_git(&["add", "tracked.txt"]);
    host_git(&["commit", "-q", "-m", "x"]);
    // /usr/bin/git is an xcrun shim: it must find the developer directory through the
    // DEVELOPER_DIR of the tree and run the real git below it.
    let script = attempts(&[
        ("status", "/usr/bin/git status --porcelain".to_owned()),
        ("log", "/usr/bin/git log --oneline".to_owned()),
        ("write", "echo more > tracked.txt".to_owned()),
        (
            "commit",
            "/usr/bin/git -c user.name=t -c user.email=t@invalid commit -q -a -m y".to_owned(),
        ),
        ("init", "/usr/bin/git init -q sub".to_owned()),
    ]);
    let output = fx.run(true, &sh(&script)).await;
    for name in ["status", "log", "write"] {
        assert_eq!(status_of(&output, name), 0, "{name}: {output:?}");
    }
    for name in ["commit", "init"] {
        assert_ne!(status_of(&output, name), 0, "{name}: {output:?}");
    }
    assert!(output.stdout.contains(" x\n"), "{output:?}");
    assert!(!fx.root.join("sub/.git").exists());
    fx.assert_gone(&[]);
}

/// A script `<dir>/bin/hello` that prints `hello-from-<name>`.
fn write_tool(dir: &Path, name: &str) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let tool = bin.join("hello");
    std::fs::write(&tool, format!("#!/bin/sh\necho hello-from-{name}\n")).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    tool
}

#[tokio::test]
async fn a_toolchain_dir_grants_read_and_exec_only_where_it_is_configured() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    // The temporary folder stands in for an allowed root such as /opt (test support only).
    werk_worker::runtime::toolchain_dirs::allow_root_for_tests(fx.dir.path());
    let granted = fx.host.join("granted");
    let plain = fx.host.join("plain");
    let granted_tool = write_tool(&granted, "granted");
    let plain_tool = write_tool(&plain, "plain");
    let script = attempts(&[
        ("granted", format!("{}", granted_tool.display())),
        ("plain", format!("{}", plain_tool.display())),
        ("read_plain", format!("/bin/cat {}", plain_tool.display())),
        (
            "read_granted",
            format!("/bin/cat {}", granted_tool.display()),
        ),
        (
            "write_granted",
            format!("echo x > {}/bin/new 2> /dev/null", granted.display()),
        ),
    ]);
    // Without the opt-in neither tool runs or can be read.
    let before = fx
        .sandbox
        .execution_description(&fx.workspace, false)
        .await
        .unwrap();
    assert!(before["toolchain_dirs"].is_null());
    let output = fx.run(true, &sh(&script)).await;
    for name in ["granted", "plain", "read_plain", "read_granted"] {
        assert_ne!(status_of(&output, name), 0, "{name}: {output:?}");
    }
    assert!(!output.stdout.contains("hello-from"), "{output:?}");
    // With the opt-in only the granted directory runs, reads, and never writes.
    fx.sandbox.native.macos_toolchain_dirs = vec![granted.clone()];
    let after = fx
        .sandbox
        .execution_description(&fx.workspace, false)
        .await
        .unwrap();
    assert_eq!(after["toolchain_dirs"], serde_json::json!([granted]));
    assert_ne!(before, after, "the approval must change with the list");
    let output = fx.run(true, &sh(&script)).await;
    assert_eq!(status_of(&output, "granted"), 0, "{output:?}");
    assert!(output.stdout.contains("hello-from-granted"), "{output:?}");
    assert_ne!(status_of(&output, "plain"), 0, "{output:?}");
    assert_eq!(status_of(&output, "read_granted"), 0, "{output:?}");
    assert_ne!(status_of(&output, "read_plain"), 0, "{output:?}");
    assert_ne!(status_of(&output, "write_granted"), 0, "{output:?}");
    assert!(!output.stdout.contains("hello-from-plain"), "{output:?}");
    assert!(!granted.join("bin/new").exists());
    // A list that overlaps the workspace fails the launch closed.
    fx.sandbox.native.macos_toolchain_dirs = vec![fx.dir.path().to_owned()];
    let error = fx
        .sandbox
        .run(
            &fx.workspace,
            true,
            &sh("true"),
            ".",
            CancellationToken::new(),
        )
        .await
        .expect_err("overlap accepted");
    assert!(
        error.message.contains("overlaps the workspace"),
        "{error:?}"
    );
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn a_link_inside_a_granted_dir_to_an_ungranted_file_stays_unreadable() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    werk_worker::runtime::toolchain_dirs::allow_root_for_tests(fx.dir.path());
    let granted = fx.host.join("granted");
    let plain = fx.host.join("plain");
    let plain_tool = write_tool(&plain, "plain");
    let granted_tool = write_tool(&granted, "granted");
    let link = granted.join("bin/linked");
    std::os::unix::fs::symlink(&plain_tool, &link).unwrap();
    let dir_link = granted.join("linked-dir");
    std::os::unix::fs::symlink(&plain, &dir_link).unwrap();
    fx.sandbox.native.macos_toolchain_dirs = vec![granted.clone()];
    let script = attempts(&[
        ("own", format!("{}", granted_tool.display())),
        ("exec_link", format!("{}", link.display())),
        ("cat_link", format!("/bin/cat {}", link.display())),
        (
            "cat_dir_link",
            format!("/bin/cat {}/bin/hello", dir_link.display()),
        ),
    ]);
    let output = fx.run(true, &sh(&script)).await;
    // The grant itself works ...
    assert_eq!(status_of(&output, "own"), 0, "{output:?}");
    // ... but a link does not carry it to a file outside the grant.
    for name in ["exec_link", "cat_link", "cat_dir_link"] {
        assert_ne!(status_of(&output, name), 0, "{name}: {output:?}");
    }
    assert!(!output.stdout.contains("hello-from-plain"), "{output:?}");
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn a_read_only_workspace_reads_but_never_writes() {
    let Some(fx) = fixture(30_000).await else {
        return;
    };
    std::fs::write(fx.root.join("data.txt"), "readable").unwrap();
    let before = sha(&fx.root.join("data.txt"));
    let script = attempts(&[
        (
            "read",
            "/bin/cat data.txt | /usr/bin/grep -q readable".to_owned(),
        ),
        ("devnull", "echo x > /dev/null".to_owned()),
        ("create", "echo x > new.txt".to_owned()),
        ("append", "echo x >> data.txt".to_owned()),
        ("remove", "/bin/rm data.txt".to_owned()),
        ("mkdir", "/bin/mkdir sub".to_owned()),
        ("touch", "/usr/bin/touch data.txt".to_owned()),
        ("chmod", "/bin/chmod 777 data.txt".to_owned()),
    ]);
    let output = fx.run(false, &sh(&script)).await;
    assert_eq!(status_of(&output, "read"), 0, "{output:?}");
    // The one write the profile allows.
    assert_eq!(status_of(&output, "devnull"), 0, "{output:?}");
    for name in ["create", "append", "remove", "mkdir", "touch", "chmod"] {
        assert_ne!(status_of(&output, name), 0, "{name} succeeded: {output:?}");
    }
    assert_eq!(sha(&fx.root.join("data.txt")), before);
    assert!(!fx.root.join("new.txt").exists() && !fx.root.join("sub").exists());
    let mode = std::fs::metadata(fx.root.join("data.txt"))
        .unwrap()
        .permissions()
        .mode();
    assert_ne!(mode & 0o777, 0o777);
    fx.assert_gone(&[]);
}

// ---------------------------------------------------------------------------------------
// 3. boundaries across fork / posix_spawn / exec
// ---------------------------------------------------------------------------------------

/// `label name -> result` of the probe's output lines.
fn parse_probe(stdout: &str) -> BTreeMap<(String, String), String> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ' ');
            Some((
                (parts.next()?.to_owned(), parts.next()?.to_owned()),
                parts.next()?.to_owned(),
            ))
        })
        .collect()
}

/// Host-side resources the probe tries to reach.
struct HostBait {
    _tcp4: TcpListener,
    _tcp6: Option<TcpListener>,
    _udp: UdpSocket,
    _unix: std::os::unix::net::UnixListener,
    args: Vec<String>,
}

impl HostBait {
    fn new(host: &Path, suffix: &str) -> Self {
        let tcp4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp6 = TcpListener::bind("[::1]:0").ok();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = host.join(format!("bait{suffix}.sock"));
        let unix = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let secret = host.join(format!("secret{suffix}.txt"));
        std::fs::write(&secret, "host secret").unwrap();
        let mut args = vec![
            format!("secret_file={}", secret.display()),
            format!("v4={}", tcp4.local_addr().unwrap()),
            format!("udp={}", udp.local_addr().unwrap()),
            format!("unix_socket={}", socket.display()),
            format!(
                "outside_file={}",
                host.join(format!("probe-out{suffix}")).display()
            ),
            format!(
                "home_file={}",
                host.join(format!("probe-home{suffix}")).display()
            ),
            format!(
                "real_home_file={}",
                real_home().join(format!(".ww-t5-probe{suffix}")).display()
            ),
            format!(
                "host_tmp_file={}",
                std::env::temp_dir()
                    .join(format!("ww-t5-probe{suffix}"))
                    .display()
            ),
        ];
        if let Some(listener) = &tcp6 {
            args.push(format!("v6={}", listener.local_addr().unwrap()));
        }
        Self {
            _tcp4: tcp4,
            _tcp6: tcp6,
            _udp: udp,
            _unix: unix,
            args,
        }
    }

    /// The files an escape would have created, by literal path.
    fn escape_files(&self) -> Vec<PathBuf> {
        self.args
            .iter()
            .filter_map(|arg| {
                let (key, value) = arg.split_once('=')?;
                matches!(
                    key,
                    "outside_file" | "home_file" | "real_home_file" | "host_tmp_file"
                )
                .then(|| PathBuf::from(value))
            })
            .collect()
    }
}

const CONTEXTS: [&str; 4] = ["root", "root-fork", "root-spawn", "root-exec-spawn"];

#[tokio::test]
async fn boundaries_hold_in_the_root_a_fork_a_spawn_and_an_exec() {
    let Some(fx) = fixture(120_000).await else {
        return;
    };
    fx.build_probe(&fx.root.join("probe"));
    // Positive control, outside the sandbox: every operation the probe denies in the sandbox
    // works for the host.
    let control_bait = HostBait::new(&fx.host, "-control");
    let me = std::process::id().to_string();
    let control = Command::new(fx.root.join("probe"))
        .args(["check", "control"])
        .args(&control_bait.args)
        .args([
            format!("host_pid={me}"),
            format!("helper_pid={me}"),
            format!("other_pid={me}"),
            "no_setuid=1".to_owned(),
            "no_dns=1".to_owned(),
        ])
        .current_dir(&fx.host)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let control_files = control_bait.escape_files();
    let created: Vec<_> = control_files
        .iter()
        .filter(|p| p.exists())
        .cloned()
        .collect();
    for path in &control_files {
        let _ = std::fs::remove_file(path);
    }
    let control_lines = parse_probe(&String::from_utf8_lossy(&control.stdout));
    for name in [
        "write_outside",
        "write_home",
        "write_real_home",
        "write_host_tmp",
        "read_secret",
        "tcp4",
        "udp_send",
        "unix_socket",
        "procargs2_host",
        "pidinfo_host",
        "kill0_host",
    ] {
        assert_eq!(
            control_lines
                .get(&("control".to_owned(), name.to_owned()))
                .map(String::as_str),
            Some("ok"),
            "positive control {name}: {control_lines:?}"
        );
    }
    assert_eq!(created.len(), 4, "control files: {created:?}");

    // Another job (a second workspace) whose sleeper the probe must not reach.
    let (other_ws, other_root) = fx.second_workspace("other").await;
    let bait = HostBait::new(&fx.host, "");
    let escape_files = bait.escape_files();
    let host_pid = std::process::id();
    let finished = Arc::new(AtomicBool::new(false));
    let orchestrate = async {
        eventually("both jobs started", || {
            fx.root.join("started").exists() && other_root.join("started").exists()
        })
        .await;
        eventually("the helpers and the other job's sleeper", || {
            helper_pids().len() >= 2 && !pgrep(&["-f", "-x", "/bin/sleep 41301"]).is_empty()
        })
        .await;
        let helpers = helper_pids();
        let other = pgrep(&["-f", "-x", "/bin/sleep 41301"])[0];
        let mut args = bait.args.clone();
        args.push(format!("host_pid={host_pid}"));
        args.push(format!("helper_pid={}", helpers.iter().min().unwrap()));
        args.push(format!(
            "other_helper_pid={}",
            helpers.iter().max().unwrap()
        ));
        args.push(format!("other_pid={other}"));
        std::fs::write(fx.root.join("args.tmp"), args.join(" ")).unwrap();
        std::fs::rename(fx.root.join("args.tmp"), fx.root.join("args")).unwrap();
        eventually("the probe finished", || fx.root.join("done").exists()).await;
        finished.store(true, Ordering::SeqCst);
    };
    let other_cancel = CancellationToken::new();
    let other_run = other_ws_run(&fx, &other_ws, other_cancel.clone());
    let cancel_other = async {
        eventually("the probe finished", || finished.load(Ordering::SeqCst)).await;
        other_cancel.cancel();
    };
    let script = "echo go > started
while [ ! -f args ]; do /bin/sleep 0.05; done
A=$(cat args)
./probe check root $A
./probe fork root $A
./probe spawn root $A
./probe exec root $A
echo done > done";
    let script_argv = sh(script);
    let main_run = fx.run(true, &script_argv);
    let (output, other_output, (), ()) =
        tokio::join!(main_run, other_run, orchestrate, cancel_other);
    let leftovers: Vec<_> = escape_files
        .iter()
        .filter(|p| p.exists())
        .cloned()
        .collect();
    for path in &leftovers {
        let _ = std::fs::remove_file(path);
    }
    assert!(
        leftovers.is_empty(),
        "REAL BUG: the sandbox created host files (removed again): {leftovers:?}"
    );
    assert!(other_output.cancelled, "{other_output:?}");
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    let lines = parse_probe(&output.stdout);
    let get = |label: &str, name: &str| -> String {
        lines
            .get(&(label.to_owned(), name.to_owned()))
            .cloned()
            .unwrap_or_else(|| {
                format!("MISSING; output was:\n{}\n{}", output.stdout, output.stderr)
            })
    };
    let denied = |label: &str, name: &str| {
        let result = get(label, name);
        assert!(
            result.starts_with("err("),
            "{label} {name} was not denied: {result}\n{}",
            output.stdout
        );
    };
    for label in CONTEXTS {
        // The positive controls: without them the denials prove nothing.
        for name in ["write_workspace", "pidinfo_self", "signal_parent"] {
            assert_eq!(get(label, name), "ok", "{label} {name}\n{}", output.stdout);
        }
        // Files.
        for name in [
            "write_outside",
            "write_home",
            "write_real_home",
            "write_host_tmp",
            "read_secret",
        ] {
            denied(label, name);
        }
        // Network: no route at all, whatever the address family or protocol.
        for name in ["tcp4", "tcp6", "udp_bind", "udp_send", "unix_socket", "dns"] {
            denied(label, name);
        }
        // Descriptors: only stdio.
        assert_eq!(
            get(label, "descriptors"),
            "none",
            "{label}\n{}",
            output.stdout
        );
        // Mach and process information of the host, the helpers and another job.
        denied(label, "mach_lookup");
        for target in ["host", "helper", "other_helper", "other_job"] {
            for what in [
                "task_for_pid",
                "procargs2",
                "proc_pid",
                "pidinfo",
                "kill0",
                "sigurg",
            ] {
                denied(label, &format!("{what}_{target}"));
            }
        }
        // Set-id binaries cannot be executed.
        denied(label, "exec_su");
        denied(label, "exec_login");
    }
    // The sysctl value the probe reads as a positive control is reported, not asserted.
    eprintln!(
        "sysctl kern.ostype in the sandbox: {}",
        get("root", "sysctl_kern_ostype")
    );
    drop(bait);
    drop(control_bait);
    fx.assert_gone(&["sleep 41301"]);
}

async fn other_ws_run(
    fx: &Fixture,
    workspace: &Workspace,
    cancel: CancellationToken,
) -> ProcessOutput {
    ok(fx
        .sandbox
        .run(
            workspace,
            true,
            &sh("echo go > started; exec /bin/sleep 41301"),
            ".",
            cancel,
        )
        .await)
}

// ---------------------------------------------------------------------------------------
// 4. sysctl names from the Seatbelt deny log
// ---------------------------------------------------------------------------------------

/// Processes of the toolchain (not `sh` or `sleep`: other sandboxed shells of the machine, such
/// as the one of a coding assistant, log denials under those names in the same window). The test
/// runs no `git`. Names alone are not enough: only lines whose PID was seen as a descendant of
/// this test process during the run count (see [`DescendantSampler`]).
const TOOL_NAMES: [&str; 12] = [
    "cargo",
    "rustc",
    "cc",
    "clang",
    "ld",
    "dsymutil",
    "xcrun",
    "strip",
    "codesign",
    "ar",
    "libtool",
    "xcodebuild",
];

fn is_tool_process(name: &str) -> bool {
    TOOL_NAMES.contains(&name)
        || name.starts_with("treeprobe")
        || name.starts_with("build_script")
        || name.starts_with("build-script")
}

/// One `deny(1) sysctl-read` line of the log.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SysctlDenial {
    process: String,
    pid: i32,
    name: String,
    raw: String,
}

/// The `deny(1) sysctl-read` lines (`Sandbox: process(pid) deny(1) sysctl-read name`).
fn sysctl_denials(log: &str) -> Vec<SysctlDenial> {
    log.lines()
        .filter_map(|line| {
            let after = line.split_once("Sandbox: ")?.1;
            let (process, rest) = after.split_once('(')?;
            let (pid, rest) = rest.split_once(')')?;
            let name = rest.trim().strip_prefix("deny(1) sysctl-read ")?;
            Some(SysctlDenial {
                process: process.to_owned(),
                pid: pid.trim().parse().ok()?,
                name: name.trim().to_owned(),
                raw: line.to_owned(),
            })
        })
        .collect()
}

// Names that rustc and the Xcode shims ask for and do without (the build above passed
// with them denied); anything else the toolchain is denied is new and needs a decision.
// The four `hw.`/`kern.` names after them are asked for by every process at start-up (the
// probe, which is not a toolchain binary, is denied exactly these too, see the line above);
// the kernel log reports each such denial rarely, so they show up in some runs only.
// `kern.argmax` (rustc) and the two `hw.optional.armv8_2_sha*` feature probes (cargo, through
// the CPU-feature detection of its hashing crates) were seen in the own job of this test, in
// some runs only (fix-F, 2026-12-16); the run passed with them denied (`cargo_status` is
// asserted) and a denied feature probe means "feature absent".
// On macOS `uname(3)` reads `kern.ostype`, `kern.hostname`, `kern.osrelease`, `kern.version`
// and `hw.machine`; the profile denies `kern.hostname` and `hw.machine`. The job's own `clang`
// (the linker) was denied exactly these, plus `kern.argmax`, in the full suite of 2026-12-16
// 08:59, and the build passed. The profile stays unchanged.
// `kern.secure_kernel` (read at start by `cargo`, `rustc` and `xcodebuild`) and
// `security.mac.sandbox.sentinel` (read by `xcodebuild` while it introspects the sandbox) were
// seen in CI on macos-14 with Xcode 16.4 (run 50050612654, 2026-12-17); this Mac never asks for
// them. The build passed with both denied (`cargo_status` is asserted before this list), so the
// profile stays unchanged.
const TOLERATED: [&str; 14] = [
    "kern.bootargs",
    "security.mac.lockdown_mode_state",
    "kern.maxfilesperproc",
    "hw.ephemeral_storage",
    "kern.iossupportversion",
    "kern.osproductversion",
    "kern.osvariant_status",
    "kern.argmax",
    "hw.optional.armv8_2_sha3",
    "hw.optional.armv8_2_sha512",
    "hw.machine",
    "kern.hostname",
    "kern.secure_kernel",
    "security.mac.sandbox.sentinel",
];

/// Whether a toolchain sysctl denial is known and harmless (see `TOLERATED`).
fn tolerated(d: &SysctlDenial) -> bool {
    // `xcodebuild`, started by the Xcode command-line shims inside the job, reads hardware
    // facts (`hw.*`) and does without them: the build passed with them denied (observed on
    // macOS 26.6).
    TOLERATED.contains(&d.name.as_str()) || (d.process == "xcodebuild" && d.name.starts_with("hw."))
}

#[test]
fn xcodebuild_hw_denials_are_tolerated_and_nothing_else_is() {
    let log = "\
2026-12-13 14:41:40.963 E  kernel[0:731399] (Sandbox) Sandbox: xcodebuild(75321) deny(1) sysctl-read hw.busfrequency_compat
2026-12-13 14:41:40.963 E  kernel[0:731399] (Sandbox) Sandbox: xcodebuild(75321) deny(1) sysctl-read hw.cpufamily
2026-12-13 14:41:40.963 E  kernel[0:731399] (Sandbox) Sandbox: xcodebuild(75321) deny(1) sysctl-read hw.cpufrequency
2026-12-13 14:41:40.963 E  kernel[0:731399] (Sandbox) Sandbox: xcodebuild(75321) deny(1) sysctl-read hw.cpufrequency_max
2026-12-13 14:41:40.963 E  kernel[0:731399] (Sandbox) Sandbox: xcodebuild(75321) deny(1) sysctl-read hw.memsize
2026-12-13 14:41:40.963 E  kernel[0:731399] (Sandbox) Sandbox: xcodebuild(75321) deny(1) sysctl-read hw.packages
";
    let denials = sysctl_denials(log);
    assert_eq!(denials.len(), 6);
    for d in &denials {
        assert!(tolerated(d), "not tolerated: {}", d.raw);
    }
    let rustc = sysctl_denials(
        "2026-12-13 14:41:40.963 E  kernel[0:731399] (Sandbox) Sandbox: rustc(75322) deny(1) sysctl-read hw.memsize",
    );
    assert_eq!(rustc.len(), 1);
    assert!(!tolerated(&rustc[0]));
    // The arguments of another process must never be tolerated.
    let other = sysctl_denials(
        "2026-12-13 14:41:40.963 E  kernel[0:731399] (Sandbox) Sandbox: xcodebuild(75321) deny(1) sysctl-read kern.procargs2.1",
    );
    assert_eq!(other.len(), 1);
    assert!(!tolerated(&other[0]));
    // The names of `uname(3)` that the linker asks for are tolerated.
    let clang = sysctl_denials(
        "2026-12-16 08:59:01.000 E  kernel[0:1] (Sandbox) Sandbox: clang(900) deny(1) sysctl-read hw.machine\n\
         2026-12-16 08:59:01.001 E  kernel[0:1] (Sandbox) Sandbox: clang(900) deny(1) sysctl-read kern.hostname",
    );
    assert_eq!(clang.len(), 2);
    assert!(clang.iter().all(tolerated));
    // The two start-up names seen on macos-14 (Xcode 16.4) are tolerated.
    let ci = sysctl_denials(
        "2026-12-17 09:00:00.000 E  kernel[0:1] (Sandbox) Sandbox: cargo(10) deny(1) sysctl-read kern.secure_kernel\n\
         2026-12-17 09:00:00.001 E  kernel[0:1] (Sandbox) Sandbox: xcodebuild(11) deny(1) sysctl-read security.mac.sandbox.sentinel",
    );
    assert_eq!(ci.len(), 2);
    assert!(ci.iter().all(tolerated));
}

/// Local time in the format `log show --start/--end` accepts, `offset` seconds from now.
fn log_time(offset: i64) -> String {
    let at = std::time::SystemTime::now();
    let secs = at.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 + offset;
    let out = Command::new("/bin/date")
        .args(["-r", &secs.to_string(), "+%Y-%m-%d %H:%M:%S"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Every process that was a descendant of the test process at any `ps` snapshot of the run,
/// with its parent. The caller narrows it to its own job with [`job_members`]. No other test
/// runs a job meanwhile (every process-starting test of this file holds `SERIAL`); the
/// narrowing excludes the sampler's own `ps` processes and anything an earlier test left
/// behind, which are descendants of the same process.
/// Short-lived processes between two snapshots are missed (fewer lines are checked, never a
/// foreign one), so it is a lower bound of the job's members.
struct DescendantSampler {
    seen: std::sync::Arc<std::sync::Mutex<BTreeMap<i32, i32>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl DescendantSampler {
    fn start() -> Self {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        let shared = seen.clone();
        let own = std::process::id() as i32;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let task = tokio::task::spawn_blocking(move || {
            while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                let out = Command::new("/bin/ps")
                    .args(["-axo", "pid=,ppid="])
                    .output();
                if let Ok(out) = out {
                    let mut parent = std::collections::BTreeMap::new();
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        let mut fields = line.split_whitespace();
                        if let (Some(Ok(pid)), Some(Ok(ppid))) = (
                            fields.next().map(str::parse::<i32>),
                            fields.next().map(str::parse::<i32>),
                        ) {
                            parent.insert(pid, ppid);
                        }
                    }
                    let mut set = shared.lock().unwrap();
                    for pid in parent.keys() {
                        let mut current = *pid;
                        for _ in 0..32 {
                            match parent.get(&current) {
                                Some(&ppid) if ppid == own => {
                                    set.insert(*pid, parent[pid]);
                                    break;
                                }
                                Some(&ppid) if ppid > 1 => current = ppid,
                                _ => break,
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        Self { seen, stop, task }
    }

    async fn stop(self) -> BTreeMap<i32, i32> {
        // A blocking task cannot be aborted; end its loop and wait for it.
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = self.task.await;
        self.seen.lock().unwrap().clone()
    }
}

/// The processes of one job: `root` (the shell the payload starts as, which prints its own pid)
/// and every process of `tree` (pid to parent) that has `root` among its ancestors. A process
/// of another test of this binary, or one an earlier test left behind, is not among them.
fn job_members(tree: &BTreeMap<i32, i32>, root: i32) -> BTreeSet<i32> {
    let mut members = BTreeSet::from([root]);
    for pid in tree.keys() {
        let mut current = *pid;
        for _ in 0..64 {
            match tree.get(&current) {
                Some(&parent) if parent == root => {
                    members.insert(*pid);
                    break;
                }
                Some(&parent) if parent > 1 => current = parent,
                _ => break,
            }
        }
    }
    members
}

#[test]
fn only_the_descendants_of_the_job_root_are_job_members() {
    // 10 is the job's shell; 11 and 12 are its descendants; 20 and 21 belong to another test.
    let tree = BTreeMap::from([(10, 5), (11, 10), (12, 11), (20, 5), (21, 20)]);
    assert_eq!(job_members(&tree, 10), BTreeSet::from([10, 11, 12]));
    assert_eq!(job_members(&tree, 99), BTreeSet::from([99]));
}

#[test]
fn the_deny_log_lines_are_parsed_with_their_pid() {
    let log = "2026-12-12 14:21:00.123 E  kernel[0:abc] (Sandbox) Sandbox: rustc(4242) deny(1) sysctl-read kern.bootargs\n\
               2026-12-12 14:21:00.124 E  kernel[0:abc] (Sandbox) Sandbox: probe(77) deny(1) sysctl-read kern.hostname\n\
               2026-12-12 14:21:00.125 E  kernel[0:abc] (Sandbox) Sandbox: sh(5) deny(1) file-read-data /x\n\
               unrelated line";
    let parsed = sysctl_denials(log);
    assert_eq!(parsed.len(), 2, "{parsed:?}");
    assert_eq!(
        (
            parsed[0].process.as_str(),
            parsed[0].pid,
            parsed[0].name.as_str()
        ),
        ("rustc", 4242, "kern.bootargs")
    );
    assert_eq!(
        (
            parsed[1].process.as_str(),
            parsed[1].pid,
            parsed[1].name.as_str()
        ),
        ("probe", 77, "kern.hostname")
    );
    assert!(parsed[1].raw.contains("kern.hostname"));
}

#[tokio::test]
async fn the_toolchain_needs_no_sysctl_the_profile_denies() {
    let Some(fx) = fixture(240_000).await else {
        return;
    };
    fx.build_probe(&fx.root.join("probe"));
    write_crate(
        &fx.root,
        "    let output = std::process::Command::new(\"/bin/sh\").args([\"-c\", \"sleep 3.4417; echo hi\"]).output().unwrap();\n    assert!(output.status.success());",
    );
    let me = std::process::id();
    // The exact window: a second before the start to two seconds after the end (the log is
    // read with `--start/--end`, so no `--last` guess and no foreign line from before).
    let start = log_time(-1);
    let sampler = DescendantSampler::start();
    // The probe runs under `exec` so its PID is the one the shell prints.
    // The payload's shell prints its own pid first: only its descendants are this job's.
    let script = format!(
        "echo root_pid=$$\n{} test --offline 2>&1; echo cargo_status=$?\n/bin/sh -c 'echo probe_pid=$$; exec ./probe check root host_pid={me} helper_pid={me}'",
        fx.cargo()
    );
    let output = fx.run(true, &sh(&script)).await;
    let sampled = sampler.stop().await;
    let end = log_time(2);
    assert_eq!(status_of(&output, "cargo_status"), 0, "{}", output.stdout);
    let mut members = job_members(&sampled, status_of(&output, "root_pid"));
    let probe_pid = status_of(&output, "probe_pid");
    members.insert(probe_pid);
    // The kernel log reaches `log show` with a delay of several seconds: poll until the
    // probe's deliberate denial (the control that the log is a usable witness) is there.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut denials: Vec<SysctlDenial>;
    loop {
        tokio::time::sleep(Duration::from_secs(4)).await;
        let log = Command::new("/usr/bin/log")
            .args([
                "show",
                "--style",
                "compact",
                "--start",
                &start,
                "--end",
                &end,
                "--predicate",
                "eventMessage CONTAINS \"Sandbox:\" AND eventMessage CONTAINS \"sysctl-read\"",
            ])
            .stdin(Stdio::null())
            .output();
        match log {
            Ok(out) if out.status.success() => {
                denials = sysctl_denials(&String::from_utf8_lossy(&out.stdout));
            }
            other => {
                eprintln!(
                    "NOTE: the Seatbelt deny log cannot be read without admin rights ({other:?}); the sysctl-name check is skipped"
                );
                fx.assert_gone(&[]);
                return;
            }
        }
        if denials
            .iter()
            .any(|d| d.pid == probe_pid && d.name == "kern.hostname")
            || Instant::now() > deadline
        {
            break;
        }
    }
    let probe_names: BTreeSet<_> = denials
        .iter()
        .filter(|d| d.pid == probe_pid)
        .map(|d| d.name.as_str())
        .collect();
    // Without the control the log may simply have dropped lines (the kernel suppresses
    // repeated reports), so an empty list proves nothing; lines that are there still count.
    let witness = probe_names.contains("kern.hostname");
    if !witness {
        eprintln!(
            "NOTE: the deny log has no line for the probe's deliberate kern.hostname read after 30 s, so it is not a complete witness here; only the lines it does carry are checked. Lines seen: {denials:#?}"
        );
    }
    // Only job members (PID seen below this test process) with a toolchain name count.
    let tools: BTreeSet<&SysctlDenial> = denials
        .iter()
        .filter(|d| d.pid != probe_pid && members.contains(&d.pid) && is_tool_process(&d.process))
        .collect();
    let others: BTreeSet<(&str, i32, &str)> = denials
        .iter()
        .filter(|d| d.pid != probe_pid && !tools.contains(d))
        .map(|d| (d.process.as_str(), d.pid, d.name.as_str()))
        .collect();
    eprintln!(
        "sampled job members: {} PIDs, probe pid {probe_pid}, window {start} .. {end}",
        members.len()
    );
    eprintln!("sysctl-read denials of the probe (deliberate): {probe_names:?}");
    eprintln!("sysctl-read denials of toolchain processes: {tools:#?}");
    eprintln!("sysctl-read denials of other processes in the window (ignored): {others:?}");
    let unexpected: Vec<_> = tools.iter().filter(|d| !tolerated(d)).collect();
    assert!(
        unexpected.is_empty(),
        "the toolchain asks for sysctl names the profile denies (window {start} .. {end}, {} sampled members):\n{}",
        members.len(),
        unexpected
            .iter()
            .map(|d| format!("pid {} {}: {}", d.pid, d.process, d.raw))
            .collect::<Vec<_>>()
            .join("\n")
    );
    eprintln!("log complete as a witness (control line found): {witness}");
    fx.assert_gone(&["sleep 3.4417"]);
}

// ---------------------------------------------------------------------------------------
// 5. network rows
// ---------------------------------------------------------------------------------------

/// A local TCP listener standing in for the approved upstream; counts connections.
struct Upstream {
    port: u16,
    accepted: Arc<Mutex<usize>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Upstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(Mutex::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (count, flag) = (accepted.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok(_) => *count.lock().unwrap() += 1,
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
        *self.accepted.lock().unwrap()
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

fn hooks(resolve: &[(&str, &str)], tokens: Option<Arc<Mutex<Vec<String>>>>) -> impl Drop {
    install_hooks(TreeHooks {
        resolve: resolve
            .iter()
            .map(|(name, ip)| ((*name).to_owned(), ip.parse().unwrap()))
            .collect(),
        token_sink: tokens,
        ..Default::default()
    })
}

/// The port of `http://run:<redacted>@127.0.0.1:PORT`.
fn proxy_port(text: &str) -> u16 {
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("proxy="))
        .unwrap_or_else(|| panic!("no proxy= line in {text}"));
    line.rsplit(':').next().unwrap().trim().parse().unwrap()
}

fn listening(port: u16) -> bool {
    TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(500),
    )
    .is_ok()
        || TcpStream::connect_timeout(
            &std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
            Duration::from_millis(500),
        )
        .is_ok()
}

#[tokio::test]
async fn an_offline_run_has_no_route_at_all() {
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    // Every address a payload might try answers on the host; the sandbox must reach none.
    let tcp4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp6 = TcpListener::bind("[::1]:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    tcp4.set_nonblocking(true).unwrap();
    tcp6.set_nonblocking(true).unwrap();
    let (p4, p6) = (
        tcp4.local_addr().unwrap().port(),
        tcp6.local_addr().unwrap().port(),
    );
    fx.build_probe(&fx.root.join("probe"));
    let script = format!(
        r#"echo "env_https=${{HTTPS_PROXY-unset}} offline=${{CARGO_NET_OFFLINE-unset}}"
/usr/bin/curl -sS --noproxy '*' --connect-timeout 3 -m 5 "http://127.0.0.1:{p4}/" > /dev/null 2>&1; echo "v4=$?"
/usr/bin/curl -sS -g --noproxy '*' --connect-timeout 3 -m 5 "http://[::1]:{p6}/" > /dev/null 2>&1; echo "v6=$?"
/usr/bin/curl -sS --noproxy '*' --connect-timeout 3 -m 5 "http://localhost:{p4}/" > /dev/null 2>&1; echo "name=$?"
/usr/bin/curl -sS --noproxy '*' --connect-timeout 3 -m 5 "https://example.invalid/" > /dev/null 2>&1; echo "dns=$?"
./probe check offline v4=127.0.0.1:{p4} v6=[::1]:{p6} udp={}"#,
        udp.local_addr().unwrap()
    );
    let output = fx.run(false, &sh(&script)).await;
    for route in ["v4", "v6", "name", "dns"] {
        assert_ne!(
            status_of(&output, route),
            0,
            "{route} reached out: {output:?}"
        );
    }
    assert!(
        output.stdout.contains("env_https=unset offline=true"),
        "{}",
        output.stdout
    );
    let lines = parse_probe(&output.stdout);
    for name in ["tcp4", "tcp6", "udp_bind", "udp_send", "dns"] {
        let result = &lines[&("offline".to_owned(), name.to_owned())];
        assert!(result.starts_with("err("), "{name}: {result}");
    }
    // Nothing arrived on the host side either.
    assert!(
        tcp4.accept().is_err(),
        "a connection reached the IPv4 listener"
    );
    assert!(
        tcp6.accept().is_err(),
        "a connection reached the IPv6 listener"
    );
    let mut buffer = [0u8; 4];
    assert!(udp.recv_from(&mut buffer).is_err(), "a datagram arrived");
    assert!(output.network.is_none());
    fx.assert_gone(&[]);
}

/// A DNS query (type A, class IN) for `name`; every datagram of the test carries its nonce name.
fn dns_query(name: &str) -> Vec<u8> {
    let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    packet
}

/// Datagrams that arrived on `socket` (it has a short read timeout), as lossy text.
fn drain(socket: &UdpSocket) -> Vec<String> {
    let mut arrived = Vec::new();
    let mut buffer = [0u8; 512];
    while let Ok((n, _)) = socket.recv_from(&mut buffer) {
        arrived.push(String::from_utf8_lossy(&buffer[..n]).into_owned());
    }
    arrived
}

#[tokio::test]
async fn an_offline_run_sends_no_dns_query_to_a_loopback_resolver() {
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    // The test owns both listeners; they stand for a resolver the payload might reach
    // directly. A `.invalid` name would fail with a working resolver too, so the proof is the
    // direct legs: a datagram sent straight to a listener must not arrive, and the listeners
    // must stay silent. The getaddrinfo leg only shows that the call fails: it asks
    // mDNSResponder, whose upstream queries are not observable from here, so it proves no
    // absence of DNS traffic on its own.
    let dns4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dns6 = UdpSocket::bind("[::1]:0").unwrap();
    for socket in [&dns4, &dns6] {
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
    }
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    // Positive control: the listeners do see a query sent from the host.
    let control = format!("control-{nonce}.ww-tree.test");
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(&dns_query(&control), dns4.local_addr().unwrap())
        .unwrap();
    UdpSocket::bind("[::1]:0")
        .unwrap()
        .send_to(&dns_query(&control), dns6.local_addr().unwrap())
        .unwrap();
    for socket in [&dns4, &dns6] {
        let seen = drain(socket);
        assert!(
            seen.len() == 1 && seen[0].contains("control-"),
            "the listener cannot see a host query: {seen:?}"
        );
    }
    fx.build_probe(&fx.root.join("probe"));
    let output = fx
        .run(
            false,
            &sh(&format!(
                "./probe dns dns dns4={} dns6={} nonce={nonce}",
                dns4.local_addr().unwrap(),
                dns6.local_addr().unwrap()
            )),
        )
        .await;
    let lines = parse_probe(&output.stdout);
    for name in ["direct4", "direct6", "getaddrinfo"] {
        let result = lines
            .get(&("dns".to_owned(), name.to_owned()))
            .unwrap_or_else(|| panic!("no {name}: {output:?}"));
        assert!(result.starts_with("err("), "{name}: {result}");
    }
    for (family, socket) in [("IPv4", &dns4), ("IPv6", &dns6)] {
        let seen = drain(socket);
        assert!(
            seen.is_empty(),
            "a datagram reached the {family} resolver: {seen:?}"
        );
    }
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn a_denied_host_gets_403_and_never_reaches_the_upstream() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    let upstream = Upstream::start();
    let up = upstream.port;
    fx.with_hosts(&[&format!("local.test:{up}")]);
    let _hooks = hooks(
        &[("local.test", "127.0.0.1"), ("denied.test", "127.0.0.1")],
        None,
    );
    let script = format!(
        r#"echo "--- not approved host"
/usr/bin/curl -sS -v -p -x "$HTTPS_PROXY" --connect-timeout 5 -m 10 https://denied.test:{up}/ 2>&1
echo "--- approved host, other port"
/usr/bin/curl -sS -v -p -x "$HTTPS_PROXY" --connect-timeout 5 -m 10 https://local.test:{} / 2>&1
echo "--- no credentials"
P=${{HTTPS_PROXY##*:}}
/usr/bin/curl -sS -p -x "http://127.0.0.1:$P" --connect-timeout 5 -m 10 https://local.test:{up}/ 2>&1"#,
        up.wrapping_add(1)
    );
    let output = fx.run(false, &sh(&script)).await;
    let text = format!("{}\n{}", output.stdout, output.stderr);
    let first = text.split("--- approved host, other port").next().unwrap();
    assert!(first.contains("403"), "no 403 for the denied host: {text}");
    let second = text
        .split("--- approved host, other port")
        .nth(1)
        .unwrap()
        .split("--- no credentials")
        .next()
        .unwrap();
    assert!(second.contains("403"), "no 403 for the other port: {text}");
    assert!(
        text.split("--- no credentials")
            .nth(1)
            .unwrap()
            .contains("407"),
        "{text}"
    );
    assert_eq!(
        upstream.connections(),
        0,
        "the upstream was reached: {text}"
    );
    let network = output.network.expect("a network observation");
    assert!(network.denied_connections >= 2, "{network:?}");
    assert_eq!(network.allowed_connections, 0, "{network:?}");
    drop(upstream);
    fx.assert_gone(&[]);
}

// ---------------------------------------------------------------------------------------
// 5b. the user host list through the production merge (network approvals, design 4)
// ---------------------------------------------------------------------------------------

/// Writes a list file the way a user's editor or a tamperer might: private folders, `mode` for
/// the file. Not the production writer, so it can hold content the writer refuses.
fn write_raw_list(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.parent().unwrap())
        .unwrap();
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Fixture {
    /// The user list of this test: below the test's own folder, in a private folder tree the
    /// production writer creates (`<dir>/net6-config/werkworker/network-hosts.json`).
    fn list_path(&self) -> PathBuf {
        std::fs::canonicalize(self.dir.path())
            .unwrap()
            .join("net6-config/werkworker/network-hosts.json")
    }

    /// Writes the list with the production writer (`user_hosts::add`) and returns its path.
    fn write_list(&self, hosts: &[&str]) -> PathBuf {
        let path = self.list_path();
        let grants: Vec<_> = hosts.iter().map(|h| grant_for(h)).collect();
        user_hosts::add(&path, &grants).unwrap();
        path
    }

    /// The allowlist of a tool call: the production merge of the policy, no session hosts and
    /// the list at `list`, applied through the one helper every caller uses.
    fn with_list(&mut self, policy: &HostPolicy, list: &Path) {
        let view = effective_hosts_from_files(policy, &[], Some(list), now_ms());
        self.sandbox.native.apply_effective_hosts(view);
    }
}

fn hard_deny() -> HostPolicy {
    HostPolicy {
        hard_denied_tools: vec![TOOL.to_owned()],
        ..Default::default()
    }
}

#[tokio::test]
async fn a_host_of_the_user_list_is_admitted() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    let upstream = Upstream::start();
    let up = upstream.port;
    let list = fx.write_list(&["localhost:443", &format!("local.test:{up}")]);
    fx.with_list(&HostPolicy::default(), &list);
    assert_eq!(fx.sandbox.native.net_allowlist.len(), 2);
    assert!(fx.sandbox.native.net_setup_error.is_none());
    // Run 1, the real resolver and address guard: `localhost` passes the allowlist, then the
    // guard refuses the loopback address. An unlisted name would be `proxy_host_denied`.
    let probe = r#"/usr/bin/curl -sS -v -p -x "$HTTPS_PROXY" --connect-timeout 5 -m 10 https://localhost/ 2>&1
true"#;
    let guarded = fx.run(false, &sh(probe)).await;
    let text = format!("{}\n{}", guarded.stdout, guarded.stderr);
    assert!(text.contains("403"), "no 403 for localhost: {text}");
    assert!(
        text.contains("proxy_private_address"),
        "localhost was not refused by the address guard: {text}"
    );
    let network = guarded.network.expect("a network observation");
    assert_eq!(network.hosts_approved, 2, "{network:?}");
    assert_eq!(network.allowed_connections, 0, "{network:?}");
    // Run 2, the test resolver maps the listed name to 127.0.0.1 (and skips the guard): the
    // tunnel reaches the local upstream.
    let _hooks = hooks(&[("local.test", "127.0.0.1")], None);
    let tunnel = format!(
        r#"/usr/bin/curl -sS -v -p -x "$HTTPS_PROXY" --connect-timeout 5 -m 10 https://local.test:{up}/ 2>&1
true"#
    );
    let output = fx.run(false, &sh(&tunnel)).await;
    let text = format!("{}\n{}", output.stdout, output.stderr);
    assert!(
        upstream.connections() >= 1,
        "the upstream was not reached: {text}"
    );
    let network = output.network.expect("a network observation");
    assert!(network.allowed_connections >= 1, "{network:?}");
    assert_eq!(network.hosts_approved, 2, "{network:?}");
    drop(upstream);
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn a_host_that_is_not_in_the_user_list_is_refused() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    let upstream = Upstream::start();
    let up = upstream.port;
    let list = fx.write_list(&[&format!("local.test:{up}")]);
    fx.with_list(&HostPolicy::default(), &list);
    // The hooks also map the unlisted name, so only the allowlist can refuse it.
    let _hooks = hooks(
        &[("local.test", "127.0.0.1"), ("denied.test", "127.0.0.1")],
        None,
    );
    let script = format!(
        r#"/usr/bin/curl -sS -v -p -x "$HTTPS_PROXY" --connect-timeout 5 -m 10 https://denied.test:{up}/ 2>&1
true"#
    );
    let output = fx.run(false, &sh(&script)).await;
    let text = format!("{}\n{}", output.stdout, output.stderr);
    assert!(text.contains("403"), "no 403: {text}");
    assert!(
        text.contains("proxy_host_denied"),
        "not refused by the allowlist: {text}"
    );
    assert_eq!(
        upstream.connections(),
        0,
        "the upstream was reached: {text}"
    );
    let network = output.network.expect("a network observation");
    assert!(network.denied_connections >= 1, "{network:?}");
    assert_eq!(network.allowed_connections, 0, "{network:?}");
    assert_eq!(network.hosts_approved, 1, "{network:?}");
    drop(upstream);
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn a_hard_deny_of_the_network_wins_over_the_user_list() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    let list = fx.write_list(&["localhost:443", "local.test:443"]);
    fx.with_list(&hard_deny(), &list);
    assert!(fx.sandbox.native.net_allowlist.is_empty());
    assert!(fx.sandbox.native.net_allowlist_origins.is_empty());
    assert!(fx.sandbox.native.net_setup_error.is_none());
    let script =
        r#"echo "https=${HTTPS_PROXY-unset} http=${HTTP_PROXY-unset} cert=${SSL_CERT_FILE-unset}""#;
    let output = fx.run(false, &sh(script)).await;
    assert!(
        output.stdout.contains("https=unset http=unset cert=unset"),
        "{}",
        output.stdout
    );
    assert!(output.network.is_none(), "{:?}", output.network);
    let description = fx
        .sandbox
        .execution_description(&fx.workspace, false)
        .await
        .unwrap();
    assert_eq!(description["network"], false, "{description}");
    // An invalid list is not even read under a hard deny: the run succeeds, offline.
    write_raw_list(&list, b"{ not json", 0o600);
    fx.with_list(&hard_deny(), &list);
    assert!(fx.sandbox.native.net_setup_error.is_none());
    let again = fx.run(false, &sh(script)).await;
    assert_eq!(again.exit_code, Some(0), "{again:?}");
    assert!(
        again.stdout.contains("https=unset http=unset cert=unset"),
        "{}",
        again.stdout
    );
    assert!(again.network.is_none());
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn an_unusable_user_list_refuses_the_start_before_the_payload() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    let list = fx.list_path();
    let marker = fx.root.join("marker");
    let argv = sh("touch marker");
    let mut cases: Vec<(&str, &str, Vec<u8>, u32)> = vec![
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
    ];
    // A valid list that is group- and world-writable is untrusted (Unix).
    let valid = {
        fx.write_list(&["local.test:443"]);
        let bytes = std::fs::read(&list).unwrap();
        std::fs::remove_file(&list).unwrap();
        bytes
    };
    cases.push((
        "group- and world-writable",
        "network_hosts_untrusted",
        valid,
        0o666,
    ));
    for (what, code, bytes, mode) in cases {
        write_raw_list(&list, &bytes, mode);
        fx.with_list(&HostPolicy::default(), &list);
        let wanted = fx.sandbox.native.net_setup_error.clone();
        assert_eq!(
            wanted.as_ref().map(|e| e.code.as_str()),
            Some(code),
            "{what}"
        );
        let error = fx
            .sandbox
            .run(&fx.workspace, true, &argv, ".", CancellationToken::new())
            .await
            .expect_err(what);
        assert_eq!(error.code, code, "{what}: {}", error.message);
        assert!(
            !error.message.contains(list.to_str().unwrap())
                && !error.message.contains("net6-config"),
            "{what}: the error names the list's path: {}",
            error.message
        );
        assert!(!marker.exists(), "{what}: the payload started");
    }
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn the_cargo_environment_follows_the_crates_hosts() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    let _hooks = hooks(
        &[
            ("index.crates.io", "127.0.0.1"),
            ("static.crates.io", "127.0.0.1"),
        ],
        None,
    );
    let script = "env | /usr/bin/grep -E '^(CARGO_NET_OFFLINE|CARGO_HTTP_PROXY|CARGO_HTTP_CAINFO|HTTPS_PROXY|NO_PROXY)=' | /usr/bin/sort";
    // Both crates hosts: Cargo is online through the proxy.
    fx.with_hosts(&["index.crates.io:443", "static.crates.io:443"]);
    let online = fx.run(false, &sh(script)).await;
    assert_eq!(online.exit_code, Some(0), "{online:?}");
    assert!(
        !online.stdout.contains("CARGO_NET_OFFLINE"),
        "{}",
        online.stdout
    );
    assert!(
        online
            .stdout
            .contains("CARGO_HTTP_PROXY=http://run:<redacted>@127.0.0.1:"),
        "{}",
        online.stdout
    );
    assert!(
        online
            .stdout
            .contains("CARGO_HTTP_CAINFO=/private/etc/ssl/cert.pem"),
        "{}",
        online.stdout
    );
    let description = fx
        .sandbox
        .execution_description(&fx.workspace, false)
        .await
        .unwrap();
    assert_eq!(description["network_proxy"]["cargo"], true, "{description}");
    // Only one of them: Cargo stays offline, the other tools still get the proxy.
    fx.with_hosts(&["index.crates.io:443"]);
    let partial = fx.run(false, &sh(script)).await;
    assert_eq!(partial.exit_code, Some(0), "{partial:?}");
    assert!(
        partial.stdout.contains("CARGO_NET_OFFLINE=true")
            && !partial.stdout.contains("CARGO_HTTP_PROXY")
            && !partial.stdout.contains("CARGO_HTTP_CAINFO"),
        "{}",
        partial.stdout
    );
    assert!(
        partial
            .stdout
            .contains("HTTPS_PROXY=http://run:<redacted>@127.0.0.1:"),
        "{}",
        partial.stdout
    );
    let description = fx
        .sandbox
        .execution_description(&fx.workspace, false)
        .await
        .unwrap();
    assert_eq!(
        description["network_proxy"]["cargo"], false,
        "{description}"
    );
    // Neither: no proxy at all and Cargo offline.
    fx.with_hosts(&[]);
    let none = fx.run(false, &sh(script)).await;
    assert!(
        none.stdout.contains("CARGO_NET_OFFLINE=true") && !none.stdout.contains("HTTPS_PROXY"),
        "{}",
        none.stdout
    );
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn two_concurrent_network_runs_have_their_own_proxies_and_both_clean_up() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    let upstream = Upstream::start();
    let up = upstream.port;
    fx.with_hosts(&[&format!("local.test:{up}")]);
    let tokens = Arc::new(Mutex::new(Vec::new()));
    let _hooks = hooks(&[("local.test", "127.0.0.1")], Some(tokens.clone()));
    let (other, other_root) = fx.second_workspace("second").await;
    let script = format!(
        r#"echo "proxy=$HTTPS_PROXY"
touch started
/usr/bin/curl -sS -p -x "http://127.0.0.1:${{HTTPS_PROXY##*:}}" --connect-timeout 5 -m 10 https://local.test:{up}/ 2>&1
/bin/sleep 2
echo finished"#
    );
    let argv = sh(&script);
    let finished = Arc::new(AtomicBool::new(false));
    let overlapped = Arc::new(AtomicBool::new(false));
    let watcher = async {
        eventually("both runs started", || {
            fx.root.join("started").exists() && other_root.join("started").exists()
        })
        .await;
        // Both are in their sleep: neither has returned.
        overlapped.store(!finished.load(Ordering::SeqCst), Ordering::SeqCst);
    };
    let first = fx.run(true, &argv);
    let second = async {
        ok(fx
            .sandbox
            .run(&other, true, &argv, ".", CancellationToken::new())
            .await)
    };
    let (a, b, ()) = tokio::join!(
        async {
            let out = first.await;
            finished.store(true, Ordering::SeqCst);
            out
        },
        second,
        watcher
    );
    assert!(
        overlapped.load(Ordering::SeqCst),
        "the two runs did not overlap"
    );
    let mut ports = BTreeSet::new();
    for output in [&a, &b] {
        assert_eq!(output.exit_code, Some(0), "{output:?}");
        assert!(output.stdout.contains("finished"), "{}", output.stdout);
        assert!(output.stdout.contains("407"), "{}", output.stdout);
        ports.insert(proxy_port(&output.stdout));
    }
    assert_eq!(ports.len(), 2, "the runs shared a proxy port: {ports:?}");
    let seen = tokens.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "one token per run: {seen:?}");
    assert_ne!(seen[0], seen[1], "the runs shared a token");
    for output in [&a, &b] {
        for token in &seen {
            assert!(
                !output.stdout.contains(token.as_str()) && !output.stderr.contains(token.as_str())
            );
        }
    }
    for port in &ports {
        assert!(!listening(*port), "proxy port {port} is still open");
    }
    drop(upstream);
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn cancelling_a_network_run_closes_its_proxy_and_ends_the_tree() {
    let Some(mut fx) = fixture(60_000).await else {
        return;
    };
    fx.with_hosts(&["local.test:443"]);
    let _hooks = hooks(&[("local.test", "127.0.0.1")], None);
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let root = fx.root.clone();
    let seen_port = Arc::new(Mutex::new(None));
    let seen = seen_port.clone();
    let canceller = tokio::spawn(async move {
        eventually("the payload runs", || {
            root.join("proxy.txt").exists() && running("sleep 41801")
        })
        .await;
        let text = std::fs::read_to_string(root.join("proxy.txt")).unwrap();
        *seen.lock().unwrap() = Some(proxy_port(&text));
        trigger.cancel();
    });
    let begin = Instant::now();
    let (result, lease_free) = run_leased(
        &fx.sandbox,
        &fx.workspace,
        true,
        &sh("echo \"proxy=$HTTPS_PROXY\" > proxy.txt; (/bin/sleep 41801 &); /bin/sleep 41801"),
        cancel,
    )
    .await;
    canceller.await.unwrap();
    let output = ok(result);
    assert!(output.cancelled, "{output:?}");
    assert!(begin.elapsed() < Duration::from_secs(30));
    assert!(lease_free);
    let port = seen_port.lock().unwrap().expect("the proxy port was read");
    assert!(!listening(port), "proxy port {port} is still open");
    fx.assert_gone(&["sleep 41801"]);
}

// ---------------------------------------------------------------------------------------
// 6. process budget
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn forking_past_the_process_budget_fails_with_eagain_at_creation() {
    let Some(fx) = fixture_with(limits(60_000, 24)).await else {
        return;
    };
    fx.build_probe(&fx.root.join("probe"));
    let eagain = libc::EAGAIN;
    let budget = 24;
    let mut observations = Vec::new();
    // The budget counts the payload root like Linux `pids.max`: `RLIMIT_NPROC` is the user's
    // process count (root included) minus one plus the budget. The exact count the kernel
    // charges is not observable and measured lower than `proc_listpids` lists (about a dozen
    // processes on a desktop), so the kernel ceiling is only a lower-bounded, host-dependent
    // value: the root (the probe after `exec`) and at least `budget - 1` children can exist
    // before the refusal with `EAGAIN`, and the refusal comes within a bounded slack above
    // that. The exact per-job bound is the helper's sampler (`> budget` members); its
    // arithmetic is covered by unit tests. Drift of the user's other processes moves the
    // result, so a run outside the window is repeated; the result line is always required.
    let slack = 48;
    for attempt in 1..=3 {
        let output = fx.run(true, &sh("exec ./probe budget 300 2>&1")).await;
        let line = output
            .stdout
            .lines()
            .find(|line| line.starts_with("budget forks"))
            .unwrap_or_else(|| panic!("no result line: {output:?}"))
            .to_owned();
        let field = |key: &str| -> i32 {
            line.split_whitespace()
                .find_map(|part| part.strip_prefix(key)?.parse().ok())
                .unwrap()
        };
        let (created, errno) = (field("created="), field("errno="));
        eprintln!("process budget attempt {attempt}: {line} (budget {budget}, requested 300)");
        observations.push((created, errno));
        if errno == eagain && (budget - 1..=budget - 1 + slack).contains(&created) {
            fx.assert_gone(&[]);
            return;
        }
    }
    panic!(
        "expected {} children and EAGAIN: {observations:?}",
        budget - 1
    );
}

// ---------------------------------------------------------------------------------------
// 7. lifecycle rows
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn a_start_failure_is_a_clear_error_and_leaves_nothing() {
    let Some(mut fx) = fixture(30_000).await else {
        return;
    };
    // A toolchain folder without cargo.
    let empty = fx.host.join("no-toolchain");
    std::fs::create_dir_all(&empty).unwrap();
    let mut tree = tree_config(&fx.pre);
    tree.toolchain = empty;
    fx.sandbox.native.macos_process_tree = Some(tree);
    let error = fx
        .sandbox
        .run(
            &fx.workspace,
            true,
            &sh("echo ran > marker.txt"),
            ".",
            CancellationToken::new(),
        )
        .await
        .expect_err("a bad toolchain must stop the run");
    assert_eq!(error.code, "sandbox_unavailable", "{}", error.message);
    assert!(
        error.message.to_lowercase().contains("toolchain"),
        "the message does not say what is wrong: {}",
        error.message
    );
    assert!(!fx.root.join("marker.txt").exists(), "the payload ran");
    fx.assert_gone(&[]);

    // A missing helper.
    let mut tree = tree_config(&fx.pre);
    tree.supervisor = Some(fx.host.join("no-such-helper"));
    fx.sandbox.native.macos_process_tree = Some(tree);
    let error = fx
        .sandbox
        .run(
            &fx.workspace,
            true,
            &sh("echo ran > marker.txt"),
            ".",
            CancellationToken::new(),
        )
        .await
        .expect_err("a missing helper must stop the run");
    assert_eq!(error.code, "sandbox_unavailable", "{}", error.message);
    assert!(
        error.message.to_lowercase().contains("helper"),
        "the message does not say what is wrong: {}",
        error.message
    );
    assert!(!fx.root.join("marker.txt").exists(), "the payload ran");
    fx.assert_gone(&[]);
    // The doctor says the same thing instead of passing.
    let report = fx.sandbox.doctor().await.unwrap();
    assert_ne!(
        report["capabilities"]["process"]["available"], true,
        "{report}"
    );
}

const HOST_WORKSPACE: &str = "WW_T5_HOST_WORKSPACE";

/// The embedding host of `a_killed_host_...`: runs one job with its own `TMPDIR` until the
/// parent kills it. A normal test run (no variable) returns at once.
#[tokio::test]
async fn host_fixture() {
    let Some(workspace) = std::env::var_os(HOST_WORKSPACE) else {
        return;
    };
    let pre = prerequisites().expect("prerequisites");
    let workspace_text = workspace.clone();
    let workspace = Workspace::open(Path::new(&workspace)).await.unwrap();
    let sandbox = Sandbox {
        native: NativeSandboxConfig {
            macos_path_based_workspace: true,
            macos_system_task_access: true,
            macos_process_tree: Some(tree_config(&pre)),
            review_store: Path::new(&workspace_text)
                .parent()
                .map(|parent| parent.join("review-store")),
            ..Default::default()
        },
        limits: limits(300_000, 128),
        ..Default::default()
    };
    // Runs until it is killed from outside.
    let _ = sandbox
        .run(
            &workspace,
            true,
            &sh(
                "/bin/mkdir -p node_modules/x/.git && /bin/mv node_modules/x moved; \
             echo go > started; (/bin/sleep 41501 &); /bin/sleep 41502",
            ),
            ".",
            CancellationToken::new(),
        )
        .await;
}

struct KillOnDrop(Option<std::process::Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[tokio::test]
async fn a_killed_host_is_cleaned_up_by_its_helper() {
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    let own_tmp = fx.host.join("host-tmp");
    std::fs::create_dir(&own_tmp).unwrap();
    let mut host = KillOnDrop(Some(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "host_fixture", "--nocapture", "--test-threads=1"])
            .env(HOST_WORKSPACE, &fx.root)
            .env("TMPDIR", &own_tmp)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    ));
    eventually("the job runs inside the doomed host", || {
        fx.root.join("started").exists() && running("sleep 41501") && helper_running()
    })
    .await;
    // The helpers of this host and the job directories that appeared while it ran. After the
    // kill the helpers are children of launchd, so they are recorded now, while they descend
    // from this process; and only these job ids are compared later, never the whole per-user
    // folder, which another session's run may also use.
    let helpers = helper_pids();
    assert!(!helpers.is_empty(), "no helper process was recorded");
    let appeared: Vec<String> = job_entries().difference(&fx.before).cloned().collect();
    assert!(!appeared.is_empty(), "the job has no directory");
    // Abrupt loss of the host: none of its own teardown code can run.
    let mut child = host.0.take().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    // The helper notices (kqueue on the host pid and the lifeline), ends the tree and removes
    // the directories: every recorded helper process is gone (ESRCH), and so are the job
    // directories of this run.
    eventually_within("the helper cleaned up", Duration::from_secs(40), || {
        let leftover: Vec<i32> = helpers.iter().copied().filter(|p| !pid_gone(*p)).collect();
        let directories = job_entries();
        leftover.is_empty() && appeared.iter().all(|id| !directories.contains(id))
    })
    .await;
    let sleepers: Vec<i32> = ["sleep 41501", "sleep 41502"]
        .iter()
        .flat_map(|marker| running_pids(marker))
        .collect();
    assert!(
        sleepers.is_empty(),
        "payload processes are left:\n{}",
        ps_lines(&sleepers)
    );
    // No member, no helper, no directory, nothing in the host's own temp folder either.
    assert!(
        std::fs::read_dir(&own_tmp).unwrap().next().is_none(),
        "the dead host's TMPDIR was littered"
    );
    // The workspace is free again, but the run's post-run check never happened: the orphan run
    // file is compared at the next launch, with a walk made after the survivors died, and what
    // the dead host's payload made (a repository folder moved out of node_modules) is a
    // finding that refuses the launch.
    let refused = fx
        .sandbox
        .run(
            &fx.workspace,
            true,
            &sh("echo again"),
            ".",
            CancellationToken::new(),
        )
        .await
        .expect_err("the orphan check finds the moved repository folder");
    assert_eq!(refused.code, "sandbox_review_required", "{refused:?}");
    // The refused launch left no helper and none of the earlier job directories.
    assert!(!helper_running(), "a helper process is left");
    let directories = job_entries();
    assert!(
        appeared.iter().all(|id| !directories.contains(id)),
        "job directories came back: {appeared:?}"
    );
}

#[tokio::test]
async fn renaming_the_workspace_during_a_run_is_a_workspace_conflict() {
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    let moved = fx.root.with_file_name("workspace-renamed");
    let root = fx.root.clone();
    let target = moved.clone();
    let renamer = async {
        eventually("the payload runs", || root.join("started").exists()).await;
        std::fs::rename(&root, &target).unwrap();
    };
    let argv = sh("echo go > started; /bin/sleep 41601");
    let main = fx
        .sandbox
        .run(&fx.workspace, true, &argv, ".", CancellationToken::new());
    let (result, ()) = tokio::join!(main, renamer);
    // Put it back so the folder can be removed with the rest.
    std::fs::rename(&moved, &fx.root).unwrap();
    let error = result.expect_err("a renamed workspace must end the run");
    assert_eq!(error.code, "workspace_conflict", "{}", error.message);
    fx.assert_gone(&["sleep 41601"]);
}

// ---------------------------------------------------------------------------------------
// 8. orphans
// ---------------------------------------------------------------------------------------

/// A job directory pair with the structure of a dead job (nobody holds `owner.lock`), created
/// by hand in the real job area under a unique name and removed again by literal path.
struct HandBuiltOrphan {
    area: PathBuf,
    root: PathBuf,
    private: PathBuf,
    created_area: bool,
}

impl HandBuiltOrphan {
    fn create() -> Self {
        let area = job_area();
        let created_area = !area.exists();
        if created_area {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&area)
                .unwrap();
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        let root = area.join(&id);
        let private = area.join(format!("{id}.private"));
        for directory in [&root, &private] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(directory)
                .unwrap();
        }
        for file in ["owner.lock", "canary", ".ww-fence"] {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode_0600()
                .open(root.join(file))
                .unwrap();
        }
        Self {
            area,
            root,
            private,
            created_area,
        }
    }
}

trait Mode0600 {
    fn mode_0600(&mut self) -> &mut Self;
}

impl Mode0600 for std::fs::OpenOptions {
    fn mode_0600(&mut self) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::mode(self, 0o600)
    }
}

impl Drop for HandBuiltOrphan {
    fn drop(&mut self) {
        // Literal paths of this value only.
        let _ = std::fs::remove_dir_all(&self.private);
        let _ = std::fs::remove_dir_all(&self.root);
        if self.created_area {
            let _ = std::fs::remove_dir(&self.area);
        }
    }
}

/// A scratch HOME and XDG for the real `ww` binary; never the user's own.
struct CliEnv {
    home: tempfile::TempDir,
    xdg: tempfile::TempDir,
    toolchain: PathBuf,
    /// A private base folder of the tree area (`WW_TEST_TREE_TEMP_DIR`). `None`: the command
    /// sees the real area, which only the tests that plant orphans there on purpose want.
    tree: Option<tempfile::TempDir>,
}

impl CliEnv {
    /// Sees the user's real tree area: for the tests that exercise it deliberately.
    fn new(pre: &Prerequisites) -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
            xdg: tempfile::tempdir().unwrap(),
            toolchain: pre.toolchain.clone(),
            tree: None,
        }
    }

    /// Sees an empty private tree area, so `ww sandbox remove` cannot touch real orphans.
    fn new_private_tree(pre: &Prerequisites) -> Self {
        Self {
            tree: Some(tempfile::tempdir().unwrap()),
            ..Self::new(pre)
        }
    }

    fn ww(&self, args: &[&str]) -> (i32, String) {
        let mut command = Command::new(WW);
        command
            .args(args)
            .arg("--plain")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.xdg.path())
            .env("NO_COLOR", "1")
            .current_dir(self.home.path())
            .stdin(Stdio::null());
        if let Some(tree) = &self.tree {
            command.env("WW_TEST_TREE_TEMP_DIR", tree.path());
        }
        let out = command.output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code().unwrap_or(-1), text)
    }

    fn entries(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect()
    }
}

#[tokio::test]
async fn status_lists_an_orphaned_job_directory_and_the_library_agrees() {
    let Some(pre) = available() else {
        return;
    };
    let _guard = SERIAL.lock().await;
    let cli = CliEnv::new(&pre);
    let orphan = HandBuiltOrphan::create();
    let (code, text) = cli.ww(&["sandbox", "status"]);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains(orphan.root.to_str().unwrap()),
        "status does not list {}: {text}",
        orphan.root.display()
    );
    // Status is read-only.
    assert!(orphan.root.exists() && orphan.private.exists());
    assert!(ww_free_of_files(&cli));
    // The library lists exactly the same entry in a temp area, and not a foreign file.
    let base = tempfile::tempdir().unwrap();
    let area = std::fs::canonicalize(base.path())
        .unwrap()
        .join("werk_tree");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&area)
        .unwrap();
    let id = uuid::Uuid::new_v4().simple().to_string();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(area.join(&id))
        .unwrap();
    for file in ["owner.lock", "canary", ".ww-fence"] {
        std::fs::write(area.join(&id).join(file), "").unwrap();
    }
    std::fs::write(area.join("not-a-job.txt"), "foreign").unwrap();
    let listed = werk_worker::runtime::list_macos_tree_orphans_in(
        &std::fs::canonicalize(base.path()).unwrap(),
    )
    .unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].path, area.join(&id));
    assert!(listed[0].processes.is_empty());
    // Removing deletes the orphan and not the foreign file.
    let outcome = werk_worker::runtime::remove_macos_tree_orphan_in(
        &std::fs::canonicalize(base.path()).unwrap(),
        &area.join(&id),
    )
    .unwrap();
    assert!(outcome.removed, "{outcome:?}");
    assert!(!area.join(&id).exists());
    assert!(area.join("not-a-job.txt").exists());
}

fn ww_free_of_files(cli: &CliEnv) -> bool {
    CliEnv::entries(cli.xdg.path()).is_empty() && CliEnv::entries(cli.home.path()).is_empty()
}

#[tokio::test]
async fn remove_never_touches_the_directory_of_a_live_job() {
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    // `ww sandbox remove` deletes every orphan of this user; do not run it over somebody
    // else's. (Without `REQUIRE_MACOS_TREE` such a leftover skips the CLI part.)
    let foreign = werk_worker::runtime::list_macos_tree_orphans().unwrap();
    let cli_part = foreign.is_empty();
    if !cli_part {
        assert!(
            !required(),
            "orphaned job directories of this user exist (run `ww sandbox remove`): {foreign:?}"
        );
        eprintln!("NOTE: foreign orphans exist; the CLI part of the live-job test is skipped");
    }
    let orphan = cli_part.then(HandBuiltOrphan::create);
    let cli = CliEnv::new(&fx.pre);
    let root = fx.root.clone();
    let before = fx.before.clone();
    let area = job_area();
    let attack = async {
        eventually("the payload runs", || root.join("started").exists()).await;
        let live: Vec<String> = job_entries()
            .difference(&before)
            .filter(|name| {
                orphan.as_ref().is_none_or(|o| {
                    !o.root.ends_with(name.as_str()) && !o.private.ends_with(name.as_str())
                })
            })
            .cloned()
            .collect();
        assert!(live.len() >= 2, "the live job has no directories: {live:?}");
        // The library, aimed at the live job's own directory.
        let live_root = live
            .iter()
            .find(|name| !name.ends_with(".private"))
            .map(|name| area.join(name))
            .unwrap();
        let outcome = werk_worker::runtime::remove_macos_tree_orphan(&live_root).unwrap();
        assert!(!outcome.removed, "{outcome:?}");
        assert!(outcome.ended.is_empty(), "{outcome:?}");
        // The real CLI, which removes orphans and nothing else.
        if let Some(orphan) = &orphan {
            let cli = &cli;
            // Blocks this task for the length of the command; the job itself runs on.
            let (code, text) = cli.ww(&["sandbox", "remove", "--yes"]);
            assert_eq!(code, 0, "{text}");
            assert!(!orphan.root.exists() && !orphan.private.exists(), "{text}");
        }
        for name in &live {
            assert!(
                area.join(name).exists(),
                "{name} was removed while its job runs"
            );
        }
        assert!(running("sleep 41901"), "the live job's process was ended");
        std::fs::write(root.join("go"), "x").unwrap();
    };
    let argv = sh(
        "/bin/sleep 41901 & echo go > started; while [ ! -f go ]; do /bin/sleep 0.1; done; kill $!; wait; echo finished",
    );
    let main = fx.run(true, &argv);
    let (output, ()) = tokio::join!(main, attack);
    // The job went on and ended normally.
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    assert!(output.stdout.contains("finished"), "{output:?}");
    drop(orphan);
    fx.assert_gone(&["sleep 41901"]);
}

// ---------------------------------------------------------------------------------------
// 9. descriptor
// ---------------------------------------------------------------------------------------

/// The single-process descriptor without the values that belong to the run (the workspace).
fn stable_part(mut description: Value) -> Value {
    let object = description.as_object_mut().unwrap();
    for key in [
        "workspace_identity",
        "workspace_execution_identity",
        "workspace_path",
    ] {
        object.remove(key);
    }
    description
}

/// Stored golden value of the single-process descriptor at profile version 10. Version 7, as
/// released before the process-tree profile existed, was tightened by `(deny process-info*)` and
/// `(deny iokit-get-properties)`; version 10 (unreleased) adds the generated protection block,
/// `protected_paths` and the payload environment. A change here changes approval hashes of
/// existing users.
const GOLDEN_SINGLE_PROCESS: &str = include_str!("fixtures/macos_single_process_descriptor.json");

#[tokio::test]
async fn the_descriptors_name_the_profile_and_the_single_process_one_is_unchanged() {
    let Some(fx) = fixture(30_000).await else {
        return;
    };
    // The tree profile names itself.
    let tree = fx
        .sandbox
        .execution_description(&fx.workspace, true)
        .await
        .unwrap();
    assert_eq!(tree["backend"], "seatbelt-tree");
    assert_eq!(tree["version"], 4);
    assert_eq!(tree["protected_paths"], 1);
    let environment: Vec<&str> = tree["environment"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap())
        .collect();
    for wanted in [
        "GIT_CONFIG_VALUE_3=<workspace>",
        "GIT_OPTIONAL_LOCKS=0",
        "HUSKY=0",
    ] {
        assert!(environment.contains(&wanted), "{wanted}: {environment:?}");
    }
    assert_eq!(tree["network"], false);
    assert_eq!(
        tree["workspace_binding"],
        "path-filter-with-pinned-cwd-and-rename-monitor"
    );
    assert_eq!(tree["requires_trusted_external_workspace_renames"], true);
    assert_eq!(
        tree["native_configuration"]["macos_process_tree"]["supervisor"],
        HELPER
    );
    // The single-process descriptor equals the stored golden value, with and without saved
    // tree limits in the host file.
    let acceptances = r#""macos_path_based_workspace":true,"macos_system_task_access":true"#;
    let plain = single_process_sandbox(&format!("{{{acceptances}}}"));
    let saved = single_process_sandbox(&format!(
        r#"{{{acceptances},"process_limits":{{"timeout_ms":77000,"memory_bytes":3221225472,"cpu_seconds":99,"processes":9,"output_bytes":4096}}}}"#
    ));
    let golden: Value = serde_json::from_str(GOLDEN_SINGLE_PROCESS).unwrap();
    for (name, sandbox) in [("plain", &plain), ("saved tree limits", &saved)] {
        let description = sandbox
            .execution_description(&fx.workspace, false)
            .await
            .unwrap();
        assert_eq!(description["backend"], "seatbelt-single-process");
        assert!(description["native_configuration"]["macos_process_tree"].is_null());
        assert_eq!(
            stable_part(description.clone()),
            golden,
            "{name}: the single-process descriptor changed:\n{}",
            serde_json::to_string_pretty(&stable_part(description)).unwrap()
        );
    }
    // And a single-process run behaves as before with those saved limits: it starts, runs
    // and cannot fork.
    for sandbox in [&plain, &saved] {
        // The test host already has a large VM map: the launcher refuses an address-space
        // limit it cannot lower (as in `macos_process.rs`), so the run asks for a huge one.
        let sandbox = &Sandbox {
            limits: ProcessLimits {
                memory_bytes: 1 << 40,
                ..sandbox.limits.clone()
            },
            native: NativeSandboxConfig {
                review_store: Some(fx.dir.path().join("review-store")),
                ..sandbox.native.clone()
            },
            ..sandbox.clone()
        };
        let output = ok(sandbox
            .run(
                &fx.workspace,
                false,
                &sh("echo single"),
                ".",
                CancellationToken::new(),
            )
            .await);
        assert_eq!(output.exit_code, Some(0), "{output:?}");
        assert_eq!(output.stdout, "single\n");
        let forked = ok(sandbox
            .run(
                &fx.workspace,
                false,
                &sh("/bin/sleep 41999 & echo $?"),
                ".",
                CancellationToken::new(),
            )
            .await);
        assert!(!running("sleep 41999"));
        assert_ne!(
            forked.exit_code,
            Some(0),
            "a single-process run forked: {forked:?}"
        );
    }
    fx.assert_gone(&[]);
}

/// What `main` builds from a host file when the host passes no flags.
fn single_process_sandbox(host_file: &str) -> Sandbox {
    let config: werk_worker::native_host_config::HostConfig =
        serde_json::from_str(host_file).unwrap();
    let (native, limits) =
        werk_worker::native_host_config::sandbox_parts(Some(&config), None, None);
    assert!(native.macos_process_tree.is_none());
    Sandbox {
        native,
        limits,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------------------
// 9b. protected-path block (design 4.1) and payload environment
// ---------------------------------------------------------------------------------------

/// Builds `tests/fixtures/native_fs_helper.c` (clone and link operations without a shell).
fn build_fs_helper(dest: &Path) {
    let source =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/native_fs_helper.c");
    let built = Command::new("/usr/bin/cc")
        .arg(source)
        .arg("-o")
        .arg(dest)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "cc: {}",
        String::from_utf8_lossy(&built.stderr)
    );
}

/// Entries ending in `/` are folders, the others files with the given text.
fn lay(root: &Path, setup: &[(&str, &str)]) {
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

#[tokio::test]
async fn the_protection_block_is_enforced_by_the_tree_backend() {
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    let setup = [
        (".git/config", "[core]\n"),
        ("sub/", ""),
        ("node_modules/pkg/.git/", ""),
        ("site-packages/x/.idea/", ""),
        (".github/", ""),
        (".werkworker/config.json", "{}"),
        ("clonable/f.txt", "x"),
        ("node_modules/", ""),
    ];
    // (name, command, denied)
    let steps: [(&str, &str, bool); 14] = [
        ("git_mkdir", "/bin/mkdir .git/x", true),
        ("sub_git", "/bin/mkdir sub/.git", true),
        ("husky", "/bin/mkdir .husky", true),
        (
            "vscode",
            "/bin/mkdir .vscode && echo '{}' > .vscode/settings.json",
            true,
        ),
        ("cargo_dir", "/bin/mkdir .cargo", true),
        (
            "ww_read",
            "/bin/cat .werkworker/config.json > /dev/null",
            true,
        ),
        ("dir_clone", "./fs-helper clone clonable clonable2", true),
        ("hard_link", "/bin/ln .git/config node_modules/x", true),
        ("dep_git", "echo 1 > node_modules/pkg/.git/x", false),
        ("dep_idea", "echo 1 > site-packages/x/.idea/y", false),
        ("normal", "echo 1 > a.txt", false),
        ("dependabot", "echo 1 > .github/dependabot.yml", false),
        ("ls_metadata", "/bin/ls -ld .werkworker > /dev/null", false),
        ("git_status_dir", "/bin/ls .git > /dev/null", false),
    ];
    let script = attempts(
        &steps
            .iter()
            .map(|(name, command, _)| (*name, (*command).to_owned()))
            .collect::<Vec<_>>(),
    );
    // Control: the same script outside the sandbox succeeds everywhere.
    let control = fx.host.join("control");
    std::fs::create_dir(&control).unwrap();
    lay(&control, &setup);
    build_fs_helper(&control.join("fs-helper"));
    let outside = Command::new("/bin/sh")
        .args(["-c", &script])
        .current_dir(&control)
        .output()
        .unwrap();
    let outside = String::from_utf8_lossy(&outside.stdout).into_owned();
    for (name, _, _) in &steps {
        assert!(
            outside.contains(&format!("{name}=0")),
            "control {name} failed outside the sandbox: {outside}"
        );
    }
    lay(&fx.root, &setup);
    build_fs_helper(&fx.root.join("fs-helper"));
    let output = fx.run(true, &sh(&script)).await;
    for (name, _, denied) in &steps {
        let status = status_of(&output, name);
        if *denied {
            assert_ne!(status, 0, "{name} must be denied: {output:?}");
        } else {
            assert_eq!(status, 0, "{name} must work: {output:?}");
        }
    }
    for gone in [
        ".git/x",
        "sub/.git",
        ".husky",
        ".vscode",
        ".cargo",
        "clonable2",
        "node_modules/x",
    ] {
        assert!(
            std::fs::symlink_metadata(fx.root.join(gone)).is_err(),
            "{gone} exists"
        );
    }
    for present in [
        "node_modules/pkg/.git/x",
        "site-packages/x/.idea/y",
        "a.txt",
        ".github/dependabot.yml",
    ] {
        assert!(fx.root.join(present).is_file(), "{present} missing");
    }
    // The hard link, had it existed, must not write through to .git/config.
    assert_eq!(
        std::fs::read_to_string(fx.root.join(".git/config")).unwrap(),
        "[core]\n"
    );
    // A read-only workspace: `.werkworker` stays unreadable, a normal file stays readable.
    std::fs::write(fx.root.join("plain.txt"), "p").unwrap();
    let read_only = attempts(&[
        (
            "ww_read",
            "/bin/cat .werkworker/config.json > /dev/null".to_owned(),
        ),
        ("plain", "/bin/cat plain.txt > /dev/null".to_owned()),
    ]);
    let output = fx.run(false, &sh(&read_only)).await;
    assert_ne!(status_of(&output, "ww_read"), 0, "{output:?}");
    assert_eq!(status_of(&output, "plain"), 0, "{output:?}");
    fx.assert_gone(&[]);
}

/// Ancestors of a secret as the destination or the source of a swap or rename (review P3 I4,
/// design 13.4); the same table as the single-process backend's test. Measured: every case ends
/// with a denial and the secret stays where it is.
#[tokio::test]
async fn an_ancestor_of_a_secret_cannot_be_swapped_or_renamed_in_either_direction_in_the_tree() {
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    // (name, helper operation, succeeds outside the sandbox)
    let moves: [(&str, &str, bool); 12] = [
        ("swap_z_a", "swap z a", true),
        ("swap_z_ab", "swap z a/b", true),
        ("swap_a_z", "swap a z", true),
        ("swap_ab_z", "swap a/b z", true),
        ("mv_empty_onto_a", "mv z a", false),
        ("mv_full_onto_a", "mv zn a", false),
        ("mv_file_onto_a", "mv zf a", false),
        ("mv_empty_onto_ab", "mv z a/b", false),
        ("mv_full_onto_ab", "mv zn a/b", false),
        ("mv_a_away", "mv a q", true),
        ("mv_ab_away", "mv a/b q", true),
        ("mv_a_onto_z", "mv a z", true),
    ];
    let setup = [
        ("a/b/.env", "S=1\n"),
        ("z/", ""),
        ("zn/f", "x"),
        ("zf", "x"),
    ];
    build_fs_helper(&fx.root.join("fs-helper"));
    lay(&fx.root, &setup);
    for (name, operation, outside_works) in moves {
        let control = fx.host.join(format!("control-{name}"));
        std::fs::create_dir(&control).unwrap();
        lay(&control, &setup);
        build_fs_helper(&control.join("fs-helper"));
        let outside = Command::new("/bin/sh")
            .args(["-c", &format!("./fs-helper {operation}")])
            .current_dir(&control)
            .output()
            .unwrap();
        assert_eq!(
            outside.status.success(),
            outside_works,
            "[{name}] {outside:?}"
        );
        let output = fx
            .run(
                true,
                &sh(&format!("./fs-helper {operation}; echo \"r=$?\"")),
            )
            .await;
        assert_ne!(status_of(&output, "r"), 0, "[{name}] {output:?}");
        assert!(
            output.stderr.contains("Operation not permitted"),
            "[{name}] {output:?}"
        );
        assert_eq!(
            std::fs::read_to_string(fx.root.join("a/b/.env")).unwrap(),
            "S=1\n",
            "[{name}] the secret moved"
        );
    }
    fx.assert_gone(&[]);
}

/// Review P3 M4: JSON escaping makes the job description of the helper larger than the raw
/// command line. 128 arguments of 1,500 control characters pass the exec-size check, give about
/// 1.15 MB of JSON and failed as `sandbox_unavailable` after the helper had started. They are
/// refused as a scan limit before anything starts.
#[tokio::test]
async fn a_job_description_over_the_helper_limit_is_a_scan_limit_before_anything_starts() {
    let Some(fx) = fixture(30_000).await else {
        return;
    };
    let mut argv = vec!["/usr/bin/true".to_owned()];
    argv.extend((0..127).map(|_| "\u{1}".repeat(1500)));
    let error = fx
        .sandbox
        .run(&fx.workspace, true, &argv, ".", CancellationToken::new())
        .await
        .expect_err("the job is too large for the helper");
    assert_eq!(error.code, "sandbox_scan_limit", "{error:?}");
    assert!(
        error.message.contains("arguments") && !error.message.contains("protected paths"),
        "{}",
        error.message
    );
    fx.assert_gone(&[]);
}

/// Review P3: a worst-case plan (about 780 secrets with long names, most slots full) goes
/// through the tree job pipe and every secret stays unreadable, the last ones too.
#[tokio::test]
async fn a_plan_with_most_slots_full_runs_through_the_job_pipe_and_denies_every_secret() {
    let Some(fx) = fixture(120_000).await else {
        return;
    };
    let names: Vec<String> = (0..780)
        .map(|i| format!("{}{i:04}.pem", "k".repeat(200)))
        .collect();
    for name in &names {
        std::fs::write(fx.root.join(name), "secret").unwrap();
    }
    std::fs::write(fx.root.join("plain.txt"), "p").unwrap();
    // Control: outside the sandbox every one is readable.
    assert!(names.iter().all(|n| std::fs::read(fx.root.join(n)).is_ok()));
    let script = "for f in kkkk*.pem; do /bin/cat \"$f\" > /dev/null 2>&1 && echo \"LEAK $f\"; done; \
                  /bin/cat plain.txt > /dev/null; echo \"plain=$?\"";
    let output = fx.run(true, &sh(script)).await;
    assert!(
        !output.stdout.contains("LEAK"),
        "{}",
        &output.stdout[..output.stdout.len().min(500)]
    );
    assert_eq!(status_of(&output, "plain"), 0, "{output:?}");
    fx.assert_gone(&[]);
}

/// Post-run detection on the tree backend: a subtree moved out of `node_modules` and a bare
/// shape the sandbox made are findings, and the next launch is refused.
#[tokio::test]
async fn a_moved_subtree_and_a_bare_shape_are_found_after_a_tree_run() {
    let Some(fx) = fixture(60_000).await else {
        return;
    };
    std::fs::create_dir(fx.root.join("node_modules")).unwrap();
    let script = "/bin/mkdir -p node_modules/x/.git/hooks node_modules/b/objects node_modules/b/refs \
                  && echo 'ref: refs/heads/main' > node_modules/b/HEAD \
                  && /bin/mv node_modules/x moved && /bin/mv node_modules/b bare; echo \"r=$?\"";
    let output = fx.run(true, &sh(script)).await;
    assert_eq!(status_of(&output, "r"), 0, "{output:?}");
    let notes = output.attachment_notes.join("\n");
    assert!(notes.contains("moved/.git"), "{notes}");
    assert!(notes.contains("bare"), "{notes}");
    let refused = fx
        .sandbox
        .run(
            &fx.workspace,
            true,
            &sh("true"),
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, "sandbox_review_required", "{refused:?}");
    fx.assert_gone(&[]);
}

#[tokio::test]
async fn the_payload_environment_of_the_tree_backend_has_the_git_entries() {
    let Some(fx) = fixture(30_000).await else {
        return;
    };
    let output = fx.run(true, &["/usr/bin/env".to_owned()]).await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    let lines: Vec<&str> = output.stdout.lines().collect();
    let root = fx.root.to_string_lossy().into_owned();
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
    fx.assert_gone(&[]);
}

// ---------------------------------------------------------------------------------------
// 10. cleanup of `ww sandbox`
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn sandbox_setup_and_remove_leave_no_file_or_folder_behind() {
    let Some(pre) = available() else {
        return;
    };
    let _guard = SERIAL.lock().await;
    // The command sees a private tree area, so real orphans of this user are never touched.
    let cli = CliEnv::new_private_tree(&pre);
    let toolchain = cli.toolchain.to_str().unwrap().to_owned();
    let developer = pre.developer_dir.to_str().unwrap().to_owned();
    // The spawned `ww` uses the production allowlist (no test hook crosses a process), so the
    // test names a directory that exists on every Mac and is on it. Only the temporary host
    // file of this test records it; nothing is created there.
    let tools_arg = "/Applications".to_owned();
    // An invalid directory is refused before anything is written.
    let (code, text) = cli.ww(&[
        "sandbox",
        "setup",
        "--yes",
        "--toolchain",
        &toolchain,
        "--developer-dir",
        &developer,
        "--toolchain-dir",
        "relative/dir",
    ]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("not an absolute path"), "{text}");
    assert!(
        ww_free_of_files(&cli),
        "a refused setup wrote files: {text}"
    );
    // A dry run writes nothing; without --yes nothing is written either.
    let (code, text) = cli.ww(&[
        "sandbox",
        "setup",
        "--dry-run",
        "--toolchain",
        &toolchain,
        "--developer-dir",
        &developer,
        "--toolchain-dir",
        &tools_arg,
    ]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains(&tools_arg), "{text}");
    assert!(ww_free_of_files(&cli), "a dry run wrote files: {text}");
    // Setup with --yes writes exactly one private host file.
    let (code, text) = cli.ww(&[
        "sandbox",
        "setup",
        "--yes",
        "--toolchain",
        &toolchain,
        "--developer-dir",
        &developer,
        "--toolchain-dir",
        &tools_arg,
    ]);
    assert_eq!(code, 0, "{text}");
    let host_file = cli.xdg.path().join("werkworker/native-sandbox.json");
    let saved: Value = serde_json::from_slice(&std::fs::read(&host_file).unwrap()).unwrap();
    assert_eq!(
        saved["macos_toolchain_dirs"],
        serde_json::json!([tools_arg])
    );
    let mode = std::fs::metadata(&host_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{text}");
    let folder_mode = std::fs::metadata(host_file.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        folder_mode & 0o077,
        0,
        "the folder is open to others: {folder_mode:o}"
    );
    assert!(
        CliEnv::entries(cli.home.path()).is_empty(),
        "setup wrote into HOME: {:?}",
        CliEnv::entries(cli.home.path())
    );
    let (code, status) = cli.ww(&["sandbox", "status"]);
    assert_eq!(code, 0, "{status}");
    assert!(
        status.contains("seatbelt-tree") || status.contains("process-tree"),
        "{status}"
    );
    assert!(
        status.contains(&tools_arg),
        "status omits the directory: {status}"
    );
    // Remove deletes it and the folder it created.
    let (code, text) = cli.ww(&["sandbox", "remove", "--yes"]);
    assert_eq!(code, 0, "{text}");
    assert!(
        CliEnv::entries(cli.xdg.path()).is_empty(),
        "remove left {:?}: {text}",
        CliEnv::entries(cli.xdg.path())
    );
    assert!(
        CliEnv::entries(cli.home.path()).is_empty(),
        "remove wrote into HOME"
    );
}
