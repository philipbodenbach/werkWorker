//! Tests with two real processes: the test binary runs itself as a helper (`--exact helper
//! --ignored`, configured by environment variables) that holds a run; the parent talks to it
//! through its stdin and stdout pipes. Every helper is waited for.
use super::*;
use crate::runtime::review_guard::test_support::Env;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

const STORE: &str = "WW_REVIEW_HELPER_STORE";
const ROOT: &str = "WW_REVIEW_HELPER_ROOT";
const MARK: &str = "WW-HELPER-READY";

/// The helper: begins a run, prints a marker, waits for a line on stdin (or EOF), finishes.
/// Without its environment variables it does nothing, so a plain `--ignored` run is harmless.
#[test]
#[ignore = "helper process of the multi-process tests"]
fn helper_holds_a_run() {
    let (Some(store), Some(root)) = (std::env::var_os(STORE), std::env::var_os(ROOT)) else {
        return;
    };
    let root = PathBuf::from(root);
    let mut settings = Settings::at(PathBuf::from(store));
    settings.hard_dirs = Some(Vec::new());
    let handle = std::fs::File::open(&root).unwrap();
    let guard = match begin_blocking(&settings, handle.as_fd(), &root, true, false) {
        Ok((_, guard)) => guard,
        Err(error) => {
            println!("{MARK} ERR {}", error.code);
            return;
        }
    };
    println!("{MARK} OK");
    std::io::stdout().flush().unwrap();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    guard.finish_blocking();
}

/// How long the parent waits for the marker of the helper.
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// The helper process. It owns the child from the moment it is spawned, so every way out of a
/// test (a failed check, a panic, a timeout) kills and reaps it in `Drop`.
struct Helper {
    child: Option<Child>,
    /// Reads the helper's stdout until it closes (so the helper never blocks on a full pipe).
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Helper {
    fn start(env: &Env) -> Helper {
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "runtime::review_guard::proc_tests::helper_holds_a_run",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(STORE, &env.store_dir)
            .env(ROOT, &env.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let mut helper = Helper {
            child: Some(child),
            reader: None,
        };
        let (lines, received) = std::sync::mpsc::channel::<String>();
        helper.reader = Some(std::thread::spawn(move || {
            let mut out = BufReader::new(out);
            let mut line = String::new();
            loop {
                line.clear();
                match out.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    // The parent may have stopped listening: keep draining all the same.
                    Ok(_) => drop(lines.send(line.clone())),
                }
            }
        }));
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = match received.recv_timeout(left) {
                Ok(line) => line,
                Err(RecvTimeoutError::Timeout) => {
                    panic!("the helper printed no marker within {START_TIMEOUT:?}")
                }
                Err(RecvTimeoutError::Disconnected) => {
                    panic!("the helper ended before it held a run")
                }
            };
            // The test harness prints its own text before the marker on the same line.
            if let Some((_, rest)) = line.trim().split_once(MARK) {
                assert_eq!(rest.trim(), "OK", "the helper could not begin: {line}");
                return helper;
            }
        }
    }

    fn finish_reader(&mut self) {
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }

    /// Lets the helper finish and waits for it.
    fn release(mut self) {
        let mut child = self.child.take().unwrap();
        writeln!(child.stdin.as_mut().unwrap()).unwrap();
        drop(child.stdin.take());
        let status = child.wait().unwrap();
        self.finish_reader();
        assert!(status.success());
    }

    /// SIGKILL, then waits for the process.
    fn kill(mut self) {
        let mut child = self.child.take().unwrap();
        child.kill().unwrap();
        let _ = child.wait().unwrap();
        self.finish_reader();
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.finish_reader();
    }
}

#[test]
fn a_run_held_by_another_process_is_live() {
    let env = Env::new();
    let helper = Helper::start(&env);
    let listing = env.list();
    assert_eq!(listing.runs.len(), 1, "{:?}", listing.runs);
    assert!(listing.runs[0].live);
    assert_eq!(listing.runs[0].writable, Some(true));
    // The live run blocks an exclusive launch and does not block a plain one.
    let refused = env.begin(true, true).err().expect("busy");
    assert_eq!(refused.code, "sandbox_busy");
    let (_, guard) = env.begin(true, false).unwrap();
    assert_eq!(env.list().runs.iter().filter(|r| r.live).count(), 2);
    guard.finish_blocking();
    helper.release();
    assert_eq!(env.files(), Vec::<String>::new());
}

#[test]
fn a_process_killed_with_sigkill_leaves_an_orphan_that_the_next_begin_processes() {
    let env = Env::new();
    let helper = Helper::start(&env);
    env.dir(".vscode");
    helper.kill();
    let listing = env.list();
    assert_eq!(listing.runs.len(), 1);
    assert!(!listing.runs[0].live, "the lock died with the process");
    let refused = env
        .begin(true, false)
        .err()
        .expect("the orphan found .vscode");
    assert_eq!(refused.code, "sandbox_review_required");
    assert!(refused.message.contains("1 finding"), "{}", refused.message);
    assert!(env.list().runs.is_empty());
}
