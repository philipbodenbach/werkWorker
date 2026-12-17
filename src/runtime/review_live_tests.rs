//! A run whose launching process died stays live while a process it recorded exists (design
//! 11.4, macOS single-process backend): the lock of the run file is gone, the payload child is
//! not.
use crate::runtime::review_guard::test_support::{Env, code};
use crate::runtime::review_store::{Probe, ProcStamp, RunFile};
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command, Stdio};

/// A helper process that is killed and reaped when it goes out of scope.
struct Helper(Option<Child>);

impl Helper {
    fn start() -> Self {
        Self(Some(
            Command::new("/bin/sleep")
                .arg("120")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ))
    }

    fn pid(&self) -> i32 {
        self.0.as_ref().unwrap().id() as i32
    }

    fn stamp(&self) -> ProcStamp {
        ProcStamp::of(self.pid()).expect("a running helper has a stamp")
    }

    /// Ends the helper and reaps it; its pid is free afterwards.
    fn end(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.end();
    }
}

fn probe(env: &Env, name: &str) -> Probe {
    let store = env.store();
    let locked = store.lock().unwrap();
    store.probe_run(&locked, name).unwrap()
}

fn is_live(env: &Env, name: &str) -> bool {
    matches!(probe(env, name), Probe::Live(_))
}

fn is_orphan(env: &Env, name: &str) -> bool {
    matches!(probe(env, name), Probe::Orphan(_))
}

#[test]
fn a_run_whose_lock_is_released_but_whose_recorded_process_lives_is_live() {
    let env = Env::new();
    let mut helper = Helper::start();
    let (_, mut guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    guard.record_processes(&[helper.stamp()]).unwrap();
    // The host dies: its descriptors close and the lock is gone, the run file stays.
    drop(guard);
    assert!(
        is_live(&env, &name),
        "a recorded process lives: the run is live"
    );
    // Every consumer of the probe sees it as live: the launch gate, the project gate and the
    // listing.
    let listing = env.list();
    assert_eq!(listing.runs.len(), 1);
    assert!(listing.runs[0].live, "{:?}", listing.runs[0]);
    assert_eq!(
        crate::runtime::review_ops::project_block(&env.settings(), &env.root).unwrap(),
        Some(crate::runtime::review_ops::ProjectBlock::LiveWritableRun)
    );
    // The run file is not claimed and not processed while the process lives: a second launch
    // is allowed (nothing is exclusive), and it leaves the first run file alone.
    let (_, second) = env.begin(true, false).unwrap();
    assert!(is_live(&env, &name));
    drop(second);
    helper.end();
    assert!(is_orphan(&env, &name), "the process is gone: an orphan");
}

#[test]
fn after_the_recorded_process_exits_the_run_is_an_orphan_and_gets_processed() {
    let env = Env::new();
    let mut helper = Helper::start();
    let (_, mut guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    guard.record_processes(&[helper.stamp()]).unwrap();
    env.file(".vscode/tasks.json", "{}");
    drop(guard);
    helper.end();
    // The orphan is compared with the workspace now: the folder made during the run is found.
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert!(
        !env.files().iter().any(|f| f.contains(".run-")),
        "{:?}",
        env.files()
    );
    assert!(!env.files().contains(&name));
}

#[test]
fn a_reused_pid_with_another_unique_id_does_not_count() {
    let env = Env::new();
    let helper = Helper::start();
    let real = helper.stamp();
    let (_, mut guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    guard
        .record_processes(&[ProcStamp {
            pid: real.pid,
            unique_id: real.unique_id ^ 1,
        }])
        .unwrap();
    drop(guard);
    assert!(
        is_orphan(&env, &name),
        "the pid lives, but it is not the recorded process"
    );
}

#[test]
fn a_run_file_without_recorded_processes_reads_as_before() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    let text = std::fs::read_to_string(env.store_dir.join(&name)).unwrap();
    assert!(
        !text.contains("processes"),
        "an empty list is not written: {text}"
    );
    let parsed: RunFile = serde_json::from_str(&text).unwrap();
    assert!(parsed.processes.is_empty());
    drop(guard);
}

#[test]
fn recording_processes_rewrites_the_run_file_in_place_and_keeps_the_lock() {
    let env = Env::new();
    let first = Helper::start();
    let second = Helper::start();
    let (_, mut guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    let path = env.store_dir.join(&name);
    let before = std::fs::metadata(&path).unwrap();
    guard.record_processes(&[first.stamp()]).unwrap();
    guard
        .record_processes(&[first.stamp(), second.stamp()])
        .unwrap();
    let after = std::fs::metadata(&path).unwrap();
    assert_eq!(
        (before.dev(), before.ino()),
        (after.dev(), after.ino()),
        "same inode"
    );
    let parsed: RunFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(parsed.processes, vec![first.stamp(), second.stamp()]);
    assert_eq!(after.len() as usize, std::fs::read(&path).unwrap().len());
    // The lock is still held by the guard.
    assert!(is_live(&env, &name));
    let report = guard.finish_blocking();
    assert!(
        report.new_findings == 0 && !report.check_pending,
        "{report:?}"
    );
    assert!(!path.exists(), "a complete check removes the run file");
}
