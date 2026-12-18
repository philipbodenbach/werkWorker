//! Platform-correct process fixtures for integration tests.
//!
//! Unix tests run POSIX shell commands inside the real sandbox. The Windows
//! sandbox is a single-process LPAC backend that runs System32 or workspace
//! `.exe` files in a dedicated workspace prepared with
//! `Sandbox::create_native_workspace` (`cmd.exe` cannot be used: it cannot start
//! in the `\\?\` workspace path). The equivalent scenarios therefore run
//! `tests/fixtures/portable_process.rs`, compiled into the workspace. Every
//! builder has the same observable result on both platforms (exit code, stdout, stderr, file effects); callers
//! must pass simple text without quotes or shell metacharacters.
#![allow(dead_code)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(windows)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Upper bound for one workspace-using test. The scripted scenarios finish in
/// seconds; a stuck one must not block the suite.
pub const TEST_TIME_LIMIT: Duration = Duration::from_secs(240);

/// A workspace directory the sandbox can execute in. On Windows this is a
/// dedicated LPAC workspace whose AppContainer profiles are removed on drop; on
/// other platforms a plain temporary directory. Creating one also arms a
/// watchdog for the calling test: if the test is still running after
/// [`TEST_TIME_LIMIT`], profiles are removed and the process exits with a
/// message naming the test, so no test can hang the suite.
pub struct TestWorkspace {
    path: PathBuf,
    done: Arc<AtomicBool>,
    #[cfg(windows)]
    native: Arc<Mutex<Option<werk_worker::runtime::Workspace>>>,
    /// The review store of every sandboxed launch of this test (design 16.4).
    store: PrivateStore,
    // Declared last: profiles must be removed before the directory is deleted.
    _root: tempfile::TempDir,
}

pub async fn workspace() -> TestWorkspace {
    TestWorkspace::new().await
}

#[cfg(windows)]
fn remove_profiles(native: &Mutex<Option<werk_worker::runtime::Workspace>>) {
    // Engines created from this workspace must already be closed.
    if let Some(workspace) = native.lock().unwrap_or_else(|e| e.into_inner()).take()
        && let Err(error) =
            werk_worker::runtime::Sandbox::default().remove_native_workspace_profiles(&workspace)
    {
        eprintln!("AppContainer profile cleanup failed: {error}");
    }
}

/// Compiles `tests/fixtures/portable_process.rs` once per test binary.
#[cfg(windows)]
fn probe_executable() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| {
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("test-probe.exe");
        let source =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portable_process.rs");
        let compilation =
            std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
                .args(["--edition=2024", "-C", "debuginfo=0"])
                .arg(source)
                .arg("-o")
                .arg(&output)
                .output()
                .unwrap();
        assert!(
            compilation.status.success(),
            "{}",
            String::from_utf8_lossy(&compilation.stderr)
        );
        std::fs::read(output).unwrap()
    })
}

impl TestWorkspace {
    pub async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let (path, native) = {
            let native = werk_worker::runtime::Sandbox::default()
                .create_native_workspace(root.path().join("workspace"))
                .await
                .unwrap();
            (native.path.clone(), Arc::new(Mutex::new(Some(native))))
        };
        #[cfg(windows)]
        // The engine classifies commands by program name (`cat`, `sh -n`), so the
        // portable probe is also installed under the names it stands in for.
        for name in ["test-probe.exe", "cat.exe", "sh.exe"] {
            std::fs::write(path.join(name), probe_executable()).unwrap();
        }
        #[cfg(not(windows))]
        let path = root.path().to_owned();
        let done = Arc::new(AtomicBool::new(false));
        let name = std::thread::current().name().unwrap_or("test").to_owned();
        let watch = done.clone();
        #[cfg(windows)]
        let watch_native = native.clone();
        std::thread::spawn(move || {
            let deadline = Instant::now() + TEST_TIME_LIMIT;
            while Instant::now() < deadline {
                if watch.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            eprintln!("test {name} exceeded {TEST_TIME_LIMIT:?}; aborting the test binary");
            #[cfg(windows)]
            remove_profiles(&watch_native);
            std::process::exit(101);
        });
        Self {
            path,
            done,
            #[cfg(windows)]
            native,
            store: PrivateStore::new(),
            _root: root,
        }
    }
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// This test's private review store.
    pub fn store(&self) -> &PrivateStore {
        &self.store
    }

    /// The default sandbox with this test's private review store injected (design 16.4).
    pub fn sandbox(&self) -> werk_worker::runtime::Sandbox {
        self.store.sandbox()
    }

    /// `sandbox` with this test's private review store injected; every other setting is kept.
    pub fn inject(&self, sandbox: werk_worker::runtime::Sandbox) -> werk_worker::runtime::Sandbox {
        self.store.inject(sandbox)
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        #[cfg(windows)]
        remove_profiles(&self.native);
    }
}

/// Whether the review store at `store` holds a run file (`<key>.run-<id>.json`).
fn holds_run_file(store: &Path) -> bool {
    std::fs::read_dir(store).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.contains(".run-") && name.ends_with(".json")
        })
    })
}

/// Waits until the review store of the test holds a run file: the guard of the running launch
/// has taken its baseline of the workspace (the run file is created after the scan; read-only
/// and writable runs alike, on both backends). A host action that must come DURING a run waits
/// for this instead of a fixed delay: the first launch of a process can spend a second
/// hashing the launcher and the toolchain before it takes the baseline, and a change made
/// earlier would simply be part of that baseline. Polls every 10 ms, for at most 30 s.
pub async fn wait_for_run_file(store: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !holds_run_file(store) {
        assert!(
            Instant::now() < deadline,
            "the launch never took its baseline: no run file appeared in {store:?} within 30 s"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A review store folder private to one test (design 15.5): the review guard of every sandboxed
/// launch of the test uses it instead of the state home of the user, so no test shares or
/// leaves findings, and a developer's own store is never touched. It lives in its own
/// temporary folder, outside every workspace, and goes away with the value.
pub struct PrivateStore {
    dir: tempfile::TempDir,
}

impl PrivateStore {
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    /// The store folder (created by the first launch).
    pub fn path(&self) -> PathBuf {
        self.dir.path().join("store")
    }

    /// `sandbox` with this store injected; every other setting is kept.
    pub fn inject(
        &self,
        mut sandbox: werk_worker::runtime::Sandbox,
    ) -> werk_worker::runtime::Sandbox {
        sandbox.native.review_store = Some(self.path());
        sandbox
    }

    /// The default sandbox with this store injected.
    pub fn sandbox(&self) -> werk_worker::runtime::Sandbox {
        self.inject(werk_worker::runtime::Sandbox::default())
    }
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

/// Picks the argv for the current platform: the POSIX command on Unix, its
/// portable-probe equivalent on Windows.
fn pick(unix: Vec<String>, windows: Vec<String>) -> Vec<String> {
    if cfg!(windows) { windows } else { unix }
}

fn sh_c(script: String) -> Vec<String> {
    args(&["/bin/sh", "-c", &script])
}

/// Windows argv running the portable probe in the workspace. The leading `./`
/// makes the Windows sandbox resolve it there, not in System32.
fn probe(command: &[&str]) -> Vec<String> {
    let mut argv = args(&["./test-probe.exe"]);
    argv.extend(command.iter().map(|part| (*part).to_owned()));
    argv
}

/// Exits 0 only when the first line of `file` is exactly `expected`.
pub fn file_equals(file: &str, expected: &str) -> Vec<String> {
    pick(
        sh_c(format!("test \"$(cat {file})\" = {expected}")),
        probe(&["eq", file, expected]),
    )
}

/// Writes `text` (no trailing newline) to `file`.
pub fn write_file(file: &str, text: &str) -> Vec<String> {
    pick(
        sh_c(format!("printf {text} > {file}")),
        probe(&["write", file, text]),
    )
}

/// Prints `text` and a newline to stdout; exits 0.
pub fn print(text: &str) -> Vec<String> {
    pick(sh_c(format!("printf '{text}\n'")), probe(&["print", text]))
}

/// Prints `text` without a trailing newline (`printf text`).
pub fn print_plain(text: &str) -> Vec<String> {
    pick(
        sh_c(format!("printf '{text}'")),
        probe(&["print-plain", text]),
    )
}

/// Prints `text` to stderr and exits 1. `nonce` only makes the call distinct.
pub fn fail_with(text: &str, nonce: impl std::fmt::Display) -> Vec<String> {
    let nonce = nonce.to_string();
    pick(
        sh_c(format!("printf '{text}\n' >&2; exit 1 # attempt {nonce}")),
        probe(&["fail", text, &nonce]),
    )
}

/// Prints the contents of `file`. Windows runs the probe installed as `cat.exe`,
/// which the engine classifies as a source reader exactly like `cat`.
pub fn cat(file: &str) -> Vec<String> {
    pick(args(&["cat", file]), args(&["./cat.exe", file]))
}

/// `cat file` made distinct by `label` (a shell comment; an ignored argument on
/// Windows) so that repeated inspections are not identical calls.
pub fn cat_labeled(file: &str, label: &str) -> Vec<String> {
    pick(
        sh_c(format!("cat {file} # {label}")),
        args(&["./cat.exe", file, label]),
    )
}

/// Exits 0 only when `file` equals `expected` and then prints `count` lines.
pub fn file_equals_then_lines(file: &str, expected: &str, count: u32) -> Vec<String> {
    pick(
        sh_c(format!("test $(cat {file}) = {expected} && seq 1 {count}")),
        probe(&["eq-lines", file, expected, &count.to_string()]),
    )
}

/// Sources the shell file `file` (defining one-line `name() { printf ...; }`
/// functions), calls `function arg` and exits 0 only when its output equals
/// `expected`. Otherwise `message`, with `{}` replaced by the actual output, goes
/// to stderr and the exit code is 1. Windows evaluates the same function source
/// with the probe, because there is no shell there.
pub fn source_and_expect(
    file: &str,
    function: &str,
    arg: &str,
    expected: &str,
    message: &str,
) -> Vec<String> {
    let shown = if message.contains("{}") {
        "'".to_owned() + &message.replace("{}", "%s") + "\n' \"$actual\""
    } else {
        "'%s\n' '".to_owned() + message + "'"
    };
    pick(
        sh_c(format!(
            ". ./{file}; actual=$({function} {arg}); if [ \"$actual\" != {expected} ]; then printf {shown} >&2; exit 1; fi"
        )),
        probe(&["call", file, function, arg, expected, message]),
    )
}

/// Exits 0 when sourcing `file` succeeds (`sh -c ". ./file"`).
pub fn source_file(file: &str) -> Vec<String> {
    pick(sh_c(format!(". ./{file}")), probe(&["syntax", file]))
}

/// Syntax-only check (`sh -n file`); Windows runs the probe installed as `sh.exe`.
pub fn syntax_check(file: &str) -> Vec<String> {
    pick(
        args(&["/bin/sh", "-n", file]),
        args(&["./sh.exe", "-n", file]),
    )
}

/// A program that reads standard input to its end and echoes it (`cat`).
pub fn echo_stdin() -> Vec<String> {
    pick(args(&["cat"]), args(&["./cat.exe"]))
}

/// A program that exits 0 at once without reading standard input (`true`).
pub fn exit_immediately() -> Vec<String> {
    pick(args(&["true"]), probe(&["print-plain", ""]))
}

/// A program that runs for `seconds` unless it is stopped (`sh -c "sleep N"`).
pub fn sleep(seconds: u32) -> Vec<String> {
    pick(
        args(&["sh", "-c", &format!("sleep {seconds}")]),
        probe(&["sleep", &seconds.to_string()]),
    )
}

/// The shell reading its script from standard input. Windows runs the probe
/// installed as `sh.exe`, which understands the `. ./file` / `test "$(fn arg)" = x`
/// scripts the tests use.
pub fn shell_stdin() -> Vec<String> {
    pick(args(&["sh"]), args(&["./sh.exe"]))
}

/// Like [`cat`] but `/bin/cat` on Unix, for tests that match the exact argv.
pub fn cat_bin(file: &str) -> Vec<String> {
    pick(args(&["/bin/cat", file]), args(&["./cat.exe", file]))
}

/// Creates `dir` and parents (`mkdir -p`). Unix callers use the sandbox alias path.
pub fn make_dir(unix_dir: &str, windows_dir: &str) -> Vec<String> {
    pick(
        args(&["mkdir", "-p", unix_dir]),
        probe(&["mkdir", windows_dir]),
    )
}

/// Prints the first line of `file` and exits 1 when it is negative, else 0.
pub fn print_unless_negative(unix_file: &str, windows_file: &str) -> Vec<String> {
    pick(
        sh_c(format!(
            "value=$(cat {unix_file}); printf '%s\n' \"$value\"; test \"$value\" -ge 0"
        )),
        probe(&["print-nonnegative", windows_file]),
    )
}

/// `/bin/sleep seconds` (fractions allowed) as a directly executed program.
pub fn sleep_program(seconds: &str) -> Vec<String> {
    pick(args(&["/bin/sleep", seconds]), probe(&["sleep", seconds]))
}
