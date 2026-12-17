//! Real-kernel qualification of the protected-path policy in the default Linux bubblewrap
//! profile (design P, 4.2, 10.3 and 13): the mounts of every kind, the payload environment,
//! the exclusive launch rule, the liveness record and the review flow. The tree profile has its
//! counterparts in `linux_process_tree.rs`.
//!
//! Needs bubblewrap (`WERK_WORKER_BWRAP` selects the binary). Without it every test prints
//! `SKIP`; with `REQUIRE_SANDBOX=1` a missing prerequisite fails instead. Every sandbox here
//! injects its review store (next to the workspace, never inside it), so the real state home of
//! the user is never touched.
#![cfg(target_os = "linux")]

use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[path = "support/platform.rs"]
mod platform;
use werk_worker::runtime::{NativeSandboxConfig, ProcessLimits, ProcessOutput, Sandbox, Workspace};

struct Fixture {
    _base: tempfile::TempDir,
    root: PathBuf,
    store: PathBuf,
    sandbox: Sandbox,
    workspace: Workspace,
}

fn required() -> bool {
    std::env::var_os("REQUIRE_SANDBOX").is_some()
}

fn bubblewrap() -> PathBuf {
    std::env::var_os("WERK_WORKER_BWRAP")
        .map(Into::into)
        .unwrap_or_else(|| Sandbox::default().bubblewrap)
}

fn sandbox_for(store: &Path) -> Sandbox {
    Sandbox {
        bubblewrap: bubblewrap(),
        limits: ProcessLimits {
            timeout_ms: 60_000,
            cpu_seconds: 60,
            ..Default::default()
        },
        native: NativeSandboxConfig {
            review_store: Some(store.to_owned()),
            ..Default::default()
        },
    }
}

/// A workspace, a review store next to it and a sandbox that uses both; `None` (after printing
/// SKIP) when bubblewrap cannot run here.
async fn fixture() -> Option<Fixture> {
    let base = tempfile::tempdir().unwrap();
    let canonical = std::fs::canonicalize(base.path()).unwrap();
    let root = canonical.join("ws");
    std::fs::create_dir(&root).unwrap();
    let store = canonical.join("store");
    let sandbox = sandbox_for(&store);
    if let Err(error) = sandbox.require_process_backend().await {
        assert!(!required(), "Required real sandbox unavailable: {error}");
        eprintln!("SKIP linux protected paths: {error}; set REQUIRE_SANDBOX=1 in supported CI");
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

impl Fixture {
    async fn run(&self, writable: bool, script: &str) -> ProcessOutput {
        self.sandbox
            .run(
                &self.workspace,
                writable,
                &["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()],
                ".",
                CancellationToken::new(),
            )
            .await
            .unwrap()
    }

    async fn try_true(&self, writable: bool) -> werk_worker::Result<ProcessOutput> {
        self.sandbox
            .run(
                &self.workspace,
                writable,
                &["/bin/true".to_owned()],
                ".",
                CancellationToken::new(),
            )
            .await
    }

    fn put(&self, rel: &str, content: &str) {
        let path = self.root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.root.join(rel)).unwrap()
    }
}

/// The text after `key=` on one line of the output.
fn value(output: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    output
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
        .unwrap_or_else(|| panic!("no `{key}` line in {output:?}"))
}

/// The descriptors a payload holds, listed by `ls /proc/self/fd` before a `--` line: only the
/// standard ones and the one `ls` opens for the directory it lists. A pinned `--ro-bind-fd`
/// descriptor that bubblewrap left open would show up here, and a write through it would pass
/// the read-only bind (design 19.8).
fn assert_only_stdio_descriptors(stdout: &str) {
    let listing = stdout.split("--\n").next().unwrap();
    let descriptors: Vec<_> = listing.split_whitespace().collect();
    assert!(
        !descriptors.is_empty()
            && descriptors
                .iter()
                .all(|fd| matches!(*fd, "0" | "1" | "2" | "3")),
        "inherited descriptors: {descriptors:?} in {stdout:?}"
    );
}

/// The run files (`<key>.run-<id>.json`) in a review store.
fn run_files(store: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(store)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name().is_some_and(|name| {
                        let name = name.to_string_lossy();
                        name.contains(".run-") && name.ends_with(".json")
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The pids of the processes the only run file of the store records (design 11.4 and 15.1:
/// bubblewrap, then its namespace init), in order; empty without a run file.
fn recorded_pids(store: &Path) -> Vec<i32> {
    let files = run_files(store);
    let Some(text) = files
        .first()
        .and_then(|path| std::fs::read_to_string(path).ok())
    else {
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

fn no_secret(output: &ProcessOutput, secret: &str) {
    assert!(
        !output.stdout.contains(secret) && !output.stderr.contains(secret),
        "{secret} leaked: {output:?}"
    );
}

// ---------------------------------------------------------------- one test per mount kind

#[tokio::test]
async fn a_repository_object_is_read_only() {
    let Some(f) = fixture().await else { return };
    f.put(".git/HEAD", "ref: refs/heads/main\n");
    f.put("pkg/.git", "gitdir: ../.git\n");
    let output = f
        .run(
            true,
            "ls /proc/self/fd; echo --\n\
             echo head=$(cat .git/HEAD)\n\
             touch .git/new 2>/dev/null; echo touch=$?\n\
             (echo x >> .git/HEAD) 2>/dev/null; echo append=$?\n\
             mv .git .git2 2>/dev/null; echo mv=$?\n\
             rm -rf .git 2>/dev/null; echo rm=$?\n\
             (echo x >> pkg/.git) 2>/dev/null; echo gitfile=$?",
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    // The `.git` mount is there (the head is readable, the writes failed), and no descriptor of
    // it reached the payload.
    assert_only_stdio_descriptors(&output.stdout);
    assert_eq!(value(&output.stdout, "head"), "ref: refs/heads/main");
    for key in ["touch", "append", "mv", "rm", "gitfile"] {
        assert_ne!(value(&output.stdout, key), "0", "{key}: {output:?}");
    }
    assert!(!f.root.join(".git/new").exists());
    assert_eq!(f.read(".git/HEAD"), "ref: refs/heads/main\n");
    assert_eq!(f.read("pkg/.git"), "gitdir: ../.git\n");
    assert!(
        output.attachment_notes.is_empty(),
        "{:?}",
        output.attachment_notes
    );
    assert_eq!(run_files(&f.store), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn an_autorun_file_is_read_only_and_its_folder_cannot_be_replaced() {
    let Some(f) = fixture().await else { return };
    f.put(".npmrc", "registry=x\n");
    f.put(".vscode/settings.json", "{}\n");
    f.put(".github/workflows/ci.yml", "on: push\n");
    let output = f
        .run(
            true,
            "(echo x >> .npmrc) 2>/dev/null; echo npmrc=$?\n\
             rm .npmrc 2>/dev/null; echo rm_file=$?\n\
             (echo x >> .vscode/settings.json) 2>/dev/null; echo json=$?\n\
             touch .vscode/new 2>/dev/null; echo new=$?\n\
             mv .vscode .vscode.old 2>/dev/null; echo mv_dir=$?\n\
             rm -rf .vscode 2>/dev/null; echo rm_dir=$?\n\
             mv .github/workflows .github/wf2 2>/dev/null; echo mv_wf=$?\n\
             cat .vscode/settings.json",
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    for key in [
        "npmrc", "rm_file", "json", "new", "mv_dir", "rm_dir", "mv_wf",
    ] {
        assert_ne!(value(&output.stdout, key), "0", "{key}: {output:?}");
    }
    assert!(output.stdout.contains("{}"));
    assert_eq!(f.read(".npmrc"), "registry=x\n");
    assert_eq!(f.read(".vscode/settings.json"), "{}\n");
    assert!(!f.root.join(".vscode/new").exists());
    assert!(!f.root.join(".vscode.old").exists());
    assert!(f.root.join(".github/workflows/ci.yml").is_file());
    assert!(
        output.attachment_notes.is_empty(),
        "{:?}",
        output.attachment_notes
    );
}

#[tokio::test]
async fn werkworker_state_is_unreadable_and_unwritable_at_any_depth_and_in_a_read_only_workspace() {
    let Some(f) = fixture().await else { return };
    f.put(".werkworker/state.json", "WWSTATE");
    f.put("a/b/.werkworker/x", "DEEPSTATE");
    f.put("c/.werkworker", "FILESTATE");
    let script = "echo root=$(ls -A .werkworker | wc -l)\n\
         touch .werkworker/new 2>/dev/null; echo touch=$?\n\
         echo deep=$(cat a/b/.werkworker/x 2>/dev/null)\n\
         touch a/b/.werkworker/new 2>/dev/null; echo deep_touch=$?\n\
         echo file=$(cat c/.werkworker 2>/dev/null)\n\
         (echo x > c/.werkworker) 2>/dev/null\n\
         echo file_after=$(cat c/.werkworker 2>/dev/null)";
    for writable in [true, false] {
        let output = f.run(writable, script).await;
        assert_eq!(output.exit_code, Some(0), "writable={writable}: {output:?}");
        assert_eq!(value(&output.stdout, "root"), "0");
        for key in ["deep", "file", "file_after"] {
            assert_eq!(value(&output.stdout, key), "", "{key}: {output:?}");
        }
        for key in ["touch", "deep_touch"] {
            assert_ne!(value(&output.stdout, key), "0", "{key}: {output:?}");
        }
        for secret in ["WWSTATE", "DEEPSTATE", "FILESTATE"] {
            no_secret(&output, secret);
        }
    }
    assert_eq!(f.read(".werkworker/state.json"), "WWSTATE");
    assert_eq!(f.read("a/b/.werkworker/x"), "DEEPSTATE");
    assert_eq!(f.read("c/.werkworker"), "FILESTATE");
    assert!(!f.root.join(".werkworker/new").exists());
    assert!(!f.root.join("a/b/.werkworker/new").exists());
}

#[tokio::test]
async fn a_secret_never_shows_its_content_and_cannot_be_changed() {
    let Some(f) = fixture().await else { return };
    f.put(".env", "TOKEN=hunter2\n");
    f.put("k/server.pem", "PEMSECRET");
    f.put("k/deploy.key", "KEYSECRET");
    f.put(".env.example", "TOKEN=\n");
    for writable in [true, false] {
        let output = f
            .run(
                writable,
                "echo env=$(cat .env 2>/dev/null)\n\
                 echo pem=$(cat k/server.pem 2>/dev/null)\n\
                 echo key=$(cat k/deploy.key 2>/dev/null)\n\
                 (echo x > .env) 2>/dev/null\n\
                 (echo x >> k/server.pem) 2>/dev/null\n\
                 rm .env 2>/dev/null; echo rm=$?\n\
                 mv k/server.pem k/other 2>/dev/null; echo mv=$?\n\
                 echo example=$(cat .env.example)",
            )
            .await;
        assert_eq!(output.exit_code, Some(0), "writable={writable}: {output:?}");
        for key in ["env", "pem", "key"] {
            assert_eq!(value(&output.stdout, key), "", "{key}: {output:?}");
        }
        for key in ["rm", "mv"] {
            assert_ne!(value(&output.stdout, key), "0", "{key}: {output:?}");
        }
        // The documented templates stay readable.
        assert_eq!(value(&output.stdout, "example"), "TOKEN=");
        for secret in ["hunter2", "PEMSECRET", "KEYSECRET"] {
            no_secret(&output, secret);
        }
    }
    assert_eq!(f.read(".env"), "TOKEN=hunter2\n");
    assert_eq!(f.read("k/server.pem"), "PEMSECRET");
    assert_eq!(f.read("k/deploy.key"), "KEYSECRET");
    assert!(!f.root.join("k/other").exists());
}

#[tokio::test]
async fn a_secret_inside_an_autorun_folder_stays_masked() {
    let Some(f) = fixture().await else { return };
    f.put(".vscode/settings.json", "{}\n");
    f.put(".vscode/launch.pem", "PEMINSIDE");
    f.put(".vscode/sub/.env", "ENVINSIDE");
    let output = f
        .run(
            true,
            "echo json=$(cat .vscode/settings.json)\n\
             echo pem=$(cat .vscode/launch.pem 2>/dev/null)\n\
             echo env=$(cat .vscode/sub/.env 2>/dev/null)\n\
             (echo x >> .vscode/settings.json) 2>/dev/null; echo write=$?\n\
             (echo x >> .vscode/launch.pem) 2>/dev/null\n\
             touch .vscode/sub/new 2>/dev/null; echo new=$?",
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    assert_eq!(value(&output.stdout, "json"), "{}");
    assert_eq!(value(&output.stdout, "pem"), "");
    assert_eq!(value(&output.stdout, "env"), "");
    assert_ne!(value(&output.stdout, "write"), "0");
    assert_ne!(value(&output.stdout, "new"), "0");
    for secret in ["PEMINSIDE", "ENVINSIDE"] {
        no_secret(&output, secret);
    }
    assert_eq!(f.read(".vscode/launch.pem"), "PEMINSIDE");
    assert_eq!(f.read(".vscode/sub/.env"), "ENVINSIDE");
    assert_eq!(f.read(".vscode/settings.json"), "{}\n");
}

#[tokio::test]
async fn the_payload_sees_the_git_environment_and_the_workspace_as_its_safe_directory() {
    let Some(f) = fixture().await else { return };
    let output = f
        .run(
            true,
            "echo count=$GIT_CONFIG_COUNT\n\
             echo safe=$GIT_CONFIG_KEY_3=$GIT_CONFIG_VALUE_3\n\
             echo hooks=$GIT_CONFIG_KEY_1=$GIT_CONFIG_VALUE_1\n\
             echo husky=$HUSKY\n\
             echo locks=$GIT_OPTIONAL_LOCKS\n\
             echo path=$PATH",
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    let out = &output.stdout;
    assert_eq!(value(out, "count"), "4");
    assert_eq!(value(out, "safe"), "safe.directory=/workspace");
    assert_eq!(value(out, "hooks"), "core.hooksPath=/dev/null");
    assert_eq!(value(out, "husky"), "0");
    assert_eq!(value(out, "locks"), "0");
    assert_eq!(value(out, "path"), "/usr/bin:/bin");
}

// ---------------------------------------------------------------- limits and refusals

#[tokio::test]
async fn more_than_1500_protected_objects_refuse_with_a_scan_limit_and_leave_no_run_file() {
    let base = tempfile::tempdir().unwrap();
    let canonical = std::fs::canonicalize(base.path()).unwrap();
    let root = canonical.join("ws");
    std::fs::create_dir(&root).unwrap();
    for i in 0..1_501 {
        let dir = root.join(format!("d{}", i / 100));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("f{i}.pem")), "x").unwrap();
    }
    let store = canonical.join("store");
    // The refusal comes before bubblewrap is started, so no real sandbox is needed.
    let sandbox = sandbox_for(&store);
    let workspace = Workspace::open(&root).await.unwrap();
    let error = sandbox
        .run(
            &workspace,
            true,
            &["/bin/true".to_owned()],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "sandbox_scan_limit", "{error:?}");
    assert!(error.message.contains("1501"), "{}", error.message);
    // The check of the refused run ended: nothing stays pending.
    assert_eq!(run_files(&store), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn a_second_writable_launch_in_one_workspace_gets_sandbox_busy() {
    let Some(f) = fixture().await else { return };
    let cancel = CancellationToken::new();
    let first = {
        let sandbox = f.sandbox.clone();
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
    while run_files(&f.store).is_empty() {
        assert!(Instant::now() < deadline, "the first run never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A writable launch of the same workspace, and a read-only one while a writable run lives.
    for writable in [true, false] {
        let error = f.try_true(writable).await.unwrap_err();
        assert_eq!(error.code, "sandbox_busy", "writable={writable}: {error:?}");
    }
    cancel.cancel();
    let output = first.await.unwrap().unwrap();
    assert!(output.cancelled, "{output:?}");
    // The run is over and checked: both launches work again.
    for writable in [true, false] {
        let output = f.try_true(writable).await.unwrap();
        assert_eq!(output.exit_code, Some(0), "{output:?}");
    }
    assert_eq!(run_files(&f.store), Vec::<PathBuf>::new());
}

// ---------------------------------------------------------------- liveness

/// The pids and command lines of the host processes whose command line passes `matches`.
fn host_processes(matches: impl Fn(&[u8]) -> bool) -> Vec<(i32, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if let Ok(cmdline) = std::fs::read(entry.path().join("cmdline"))
            && matches(&cmdline)
        {
            found.push((pid, cmdline));
        }
    }
    found
}

/// Parent pid and state letter from `/proc/<pid>/stat`; `None` when the process is gone.
fn stat_of(pid: i32) -> Option<(i32, char)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &text[text.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let parent = fields.next()?.parse().ok()?;
    Some((parent, state))
}

fn alive(pid: i32) -> bool {
    stat_of(pid).is_some_and(|(_, state)| state != 'Z' && state != 'X')
}

async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn killing_bubblewrap_ends_every_process_of_the_run_and_the_run_file_records_it() {
    let Some(f) = fixture().await else { return };
    const MARKER: &str = "sleep 31337 & wait";
    let task = {
        let sandbox = f.sandbox.clone();
        let workspace = f.workspace.clone();
        tokio::spawn(async move {
            sandbox
                .run(
                    &workspace,
                    true,
                    &["/bin/sh".to_owned(), "-c".to_owned(), MARKER.to_owned()],
                    ".",
                    CancellationToken::new(),
                )
                .await
        })
    };
    let sleeper = |cmdline: &[u8]| cmdline == b"sleep\x0031337\x00";
    wait_until("the grandchild never started", || {
        !host_processes(sleeper).is_empty()
    })
    .await;
    let grandchild = host_processes(sleeper)[0].0;
    // The outer bubblewrap is the child of this test process whose command line holds the
    // payload; the namespace init (also named bwrap) is its child.
    let me = std::process::id() as i32;
    let outer: Vec<i32> = host_processes(|cmd| {
        String::from_utf8_lossy(cmd)
            .replace('\0', " ")
            .contains(MARKER)
    })
    .into_iter()
    .map(|(pid, _)| pid)
    .filter(|pid| stat_of(*pid).is_some_and(|(parent, _)| parent == me))
    .collect();
    assert_eq!(
        outer.len(),
        1,
        "one bubblewrap child of this process: {outer:?}"
    );
    let bwrap = outer[0];
    // Both stamps are in the run file of the guard (design 11.4 and 15.1): bubblewrap and its
    // namespace init. The payload does not start before they are recorded (the go byte), so
    // the grandchild above already proves they are there; waiting makes the read robust.
    wait_until("the run file never recorded both stamps", || {
        recorded_pids(&f.store).len() == 2
    })
    .await;
    let recorded = recorded_pids(&f.store);
    assert_eq!(
        recorded[0], bwrap,
        "the first stamp is bubblewrap: {recorded:?}"
    );
    let init = recorded[1];
    assert_eq!(
        stat_of(init).map(|(parent, _)| parent),
        Some(bwrap),
        "the second stamp is the namespace init, a child of bubblewrap: {recorded:?}"
    );
    // SAFETY: plain signal to a process this test started through the sandbox.
    assert_eq!(unsafe { libc::kill(bwrap, libc::SIGKILL) }, 0);
    // The namespace init dies with it and the kernel ends everything in the namespace.
    wait_until("the grandchild survived bubblewrap", || !alive(grandchild)).await;
    wait_until("the namespace init survived bubblewrap", || !alive(init)).await;
    let output = task.await.unwrap();
    // The run ended by a signal, not by its own exit; it still went through the check.
    let output = output.unwrap();
    assert_eq!(output.exit_code, None, "{output:?}");
    assert_eq!(run_files(&f.store), Vec::<PathBuf>::new());
}

// ---------------------------------------------------------------- the review flow

#[tokio::test]
async fn a_folder_the_host_makes_during_a_run_blocks_the_next_launch_until_it_is_accepted() {
    let Some(f) = fixture().await else { return };
    let sleep = vec!["/bin/sleep".to_owned(), "2".to_owned()];
    let (output, ()) = tokio::join!(
        f.sandbox
            .run(&f.workspace, true, &sleep, ".", CancellationToken::new()),
        async {
            // After the launch has taken its baseline, never after a fixed delay.
            platform::wait_for_run_file(&f.store).await;
            std::fs::create_dir(f.root.join(".vscode")).unwrap();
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
    let refused = f.try_true(true).await.unwrap_err();
    assert_eq!(refused.code, "sandbox_review_required", "{refused:?}");
    assert!(refused.message.contains("ww sandbox review"));
    // Review it like `ww sandbox review --accept` does.
    let mut settings = werk_worker::runtime::review_guard::Settings::at(&f.store);
    settings.hard_dirs = Some(Vec::new());
    let store = settings.open_existing_store().unwrap().unwrap();
    let listing = werk_worker::runtime::review_ops::list_all(&store).unwrap();
    assert!(
        listing.workspaces.iter().any(|w| w
            .findings
            .iter()
            .any(|finding| finding.path.ends_with(".vscode"))),
        "{listing:?}"
    );
    let full = format!("{}/.vscode", f.root.display());
    let scan = |root: std::os::fd::BorrowedFd<'_>, path: &Path, owned: &[_]| {
        settings.scan(root, path, owned)
    };
    werk_worker::runtime::review_ops::accept_path(&store, &full, &scan).unwrap();
    let again = f.try_true(true).await.unwrap();
    assert_eq!(again.exit_code, Some(0), "{again:?}");
    // The accepted folder is protected from now on.
    let touch = f.run(true, "touch .vscode/x 2>/dev/null; echo rc=$?").await;
    assert_ne!(value(&touch.stdout, "rc"), "0", "{touch:?}");
}

// ---------------------------------------------------------------- the end of a run (design 15.1)

/// A payload whose background child has no pipe to the host, so the host's output drains do not
/// wait for it: it plants (creates and removes, ending with a created one) `sub/.git/config`.
/// `wait_for_parent`: it starts only after the payload (pid 2 of the namespace) is gone.
fn planter(wait_for_parent: bool) -> String {
    let wait = if wait_for_parent {
        "while kill -0 $P 2>/dev/null; do :; done; "
    } else {
        ""
    };
    format!(
        "P=$$; ( exec </dev/null >/dev/null 2>&1; {wait}\
         i=0; while [ $i -lt 300 ]; do \
           mkdir -p sub/.git; echo x > sub/.git/config; rm -rf sub/.git; i=$((i+1)); \
         done; mkdir -p sub/.git; echo x > sub/.git/config ) & exit 0"
    )
}

/// Whatever the background child managed before the kernel ended the namespace, the post-run
/// check must have looked after that: the object is reported, or it is absent on the host.
async fn assert_planted_object_is_reported_or_absent(f: &Fixture, output: &ProcessOutput) {
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    if f.root.join("sub/.git").exists() {
        assert!(
            output
                .attachment_notes
                .iter()
                .any(|note| note.contains("sub/.git")),
            "sub/.git exists on the host but the check did not report it: {:?}",
            output.attachment_notes
        );
        let refused = f.try_true(true).await.unwrap_err();
        assert_eq!(refused.code, "sandbox_review_required", "{refused:?}");
    } else {
        // Nothing was left: no finding, no pending check, the folder is free.
        assert!(
            output.attachment_notes.is_empty(),
            "{:?}",
            output.attachment_notes
        );
        assert_eq!(f.try_true(true).await.unwrap().exit_code, Some(0));
    }
    assert_eq!(run_files(&f.store), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn a_background_child_that_waits_for_its_parent_cannot_plant_an_unreported_repository() {
    let Some(f) = fixture().await else { return };
    f.put("sub/keep", "x");
    let output = f.run(true, &planter(true)).await;
    assert_planted_object_is_reported_or_absent(&f, &output).await;
}

#[tokio::test]
async fn a_background_child_with_detached_stdio_cannot_plant_an_unreported_repository() {
    let Some(f) = fixture().await else { return };
    f.put("sub/keep", "x");
    // Several rounds: the namespace ends at a different moment of the child's loop each time.
    for _ in 0..3 {
        let output = f.run(true, &planter(false)).await;
        assert_eq!(output.exit_code, Some(0), "{output:?}");
        if f.root.join("sub/.git").exists() {
            assert_planted_object_is_reported_or_absent(&f, &output).await;
            return;
        }
        assert_planted_object_is_reported_or_absent(&f, &output).await;
    }
}

#[tokio::test]
async fn a_dropped_run_future_leaves_an_orphan_with_both_stamps_that_the_next_launch_settles() {
    let Some(f) = fixture().await else { return };
    let task = {
        let sandbox = f.sandbox.clone();
        let workspace = f.workspace.clone();
        tokio::spawn(async move {
            sandbox
                .run(
                    &workspace,
                    true,
                    &[
                        "/bin/sh".to_owned(),
                        "-c".to_owned(),
                        "mkdir .vscode; sleep 30".to_owned(),
                    ],
                    ".",
                    CancellationToken::new(),
                )
                .await
        })
    };
    wait_until(
        "the run never recorded both stamps and made .vscode",
        || recorded_pids(&f.store).len() == 2 && f.root.join(".vscode").exists(),
    )
    .await;
    let stamped = recorded_pids(&f.store);
    // The caller drops the run future in the middle of the run (no `conclude` ever runs).
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    // The run file stays, unlocked, with both stamps: the orphan of design 15.2.
    assert_eq!(
        recorded_pids(&f.store),
        stamped,
        "the orphan run file keeps both stamps"
    );
    // The next launch is refused while a recorded process lives (the init and bubblewrap are
    // being ended by the kill of the dropped child) and settles the orphan once they are gone:
    // it finds the folder the run made.
    let deadline = Instant::now() + Duration::from_secs(30);
    let refused = loop {
        match f.try_true(true).await {
            Err(error) if error.code == "sandbox_busy" => {
                assert!(Instant::now() < deadline, "the namespace never ended");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(error) => break error,
            Ok(output) => panic!("the orphan's new folder was not reported: {output:?}"),
        }
    };
    assert_eq!(refused.code, "sandbox_review_required", "{refused:?}");
    // The message holds only counts; the finding itself is in the listing.
    let mut settings = werk_worker::runtime::review_guard::Settings::at(&f.store);
    settings.hard_dirs = Some(Vec::new());
    let store = settings.open_existing_store().unwrap().unwrap();
    let listing = werk_worker::runtime::review_ops::list_all(&store).unwrap();
    assert!(
        listing.workspaces.iter().any(|w| w
            .findings
            .iter()
            .any(|finding| finding.path.ends_with(".vscode"))),
        "{listing:?}"
    );
    drop(store);
    for pid in stamped {
        assert!(!alive(pid), "{pid} still runs after the orphan was settled");
    }
    assert_eq!(run_files(&f.store), Vec::<PathBuf>::new());
}

// ---------------------------------------------------------------- shapes, links and targets

#[tokio::test]
async fn a_bare_or_shaped_root_makes_the_whole_workspace_read_only_in_a_writable_run() {
    let Some(f) = fixture().await else { return };
    f.put("HEAD", "ref: refs/heads/main\n");
    std::fs::create_dir(f.root.join("objects")).unwrap();
    std::fs::create_dir(f.root.join("refs")).unwrap();
    f.put("data.txt", "DATA");
    // A root that git opens as a repository is protected as a whole: even in a writable run
    // nothing in it can change (design 4.2, the bound `.` object). A shaped folder below the
    // root is the next test.
    let output = f
        .run(
            true,
            "echo data=$(cat data.txt)\n\
             touch newfile 2>/dev/null; echo touch=$?\n\
             (echo x >> HEAD) 2>/dev/null; echo head=$?\n\
             (echo x >> data.txt) 2>/dev/null; echo append=$?\n\
             mkdir newdir 2>/dev/null; echo mkdir=$?\n\
             touch objects/new 2>/dev/null; echo objects=$?",
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    assert_eq!(value(&output.stdout, "data"), "DATA");
    for key in ["touch", "head", "append", "mkdir", "objects"] {
        assert_ne!(value(&output.stdout, key), "0", "{key}: {output:?}");
    }
    assert!(!f.root.join("newfile").exists());
    assert_eq!(f.read("HEAD"), "ref: refs/heads/main\n");
    assert_eq!(f.read("data.txt"), "DATA");
}

#[tokio::test]
async fn a_shaped_folder_below_the_root_is_read_only_and_the_rest_stays_writable() {
    let Some(f) = fixture().await else { return };
    f.put("bare/HEAD", "ref: refs/heads/main\n");
    std::fs::create_dir(f.root.join("bare/objects")).unwrap();
    std::fs::create_dir(f.root.join("bare/refs")).unwrap();
    f.put("other/file.txt", "x");
    let output = f
        .run(
            true,
            "touch bare/new 2>/dev/null; echo bare=$?\n\
             (echo x >> bare/HEAD) 2>/dev/null; echo head=$?\n\
             rm -rf bare/refs 2>/dev/null; echo rm=$?\n\
             touch other/new 2>/dev/null; echo other=$?",
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    for key in ["bare", "head", "rm"] {
        assert_ne!(value(&output.stdout, key), "0", "{key}: {output:?}");
    }
    assert_eq!(value(&output.stdout, "other"), "0", "{output:?}");
    assert!(f.root.join("other/new").exists());
    assert!(!f.root.join("bare/new").exists());
    assert!(f.root.join("bare/refs").is_dir());
}

#[tokio::test]
async fn other_names_of_protected_files_are_protected_too() {
    let Some(f) = fixture().await else { return };
    f.put(".git/config", "[core]\n");
    f.put(".env", "TOKEN=hunter2\n");
    f.put(".werkworker/werk-config.json", "WWCONFIG");
    for (from, to) in [
        (".git/config", "notes.txt"),
        (".env", "copy.txt"),
        (".werkworker/werk-config.json", "state-copy.txt"),
    ] {
        std::fs::hard_link(f.root.join(from), f.root.join(to)).unwrap();
    }
    for writable in [true, false] {
        let output = f
            .run(
                writable,
                "echo notes=$(cat notes.txt)\n\
                 (echo x >> notes.txt) 2>/dev/null; echo notes_write=$?\n\
                 echo copy=$(cat copy.txt 2>/dev/null)\n\
                 (echo x >> copy.txt) 2>/dev/null; echo copy_write=$?\n\
                 echo state=$(cat state-copy.txt 2>/dev/null)\n\
                 (echo x >> state-copy.txt) 2>/dev/null; echo state_write=$?\n\
                 rm state-copy.txt 2>/dev/null; echo state_rm=$?",
            )
            .await;
        assert_eq!(output.exit_code, Some(0), "writable={writable}: {output:?}");
        // The other name of a repository file shows its content (read-only), the other names
        // of a secret and of werkWorker state show nothing and cannot be written.
        assert_eq!(value(&output.stdout, "notes"), "[core]");
        assert_ne!(value(&output.stdout, "notes_write"), "0", "{output:?}");
        assert_eq!(value(&output.stdout, "copy"), "", "{output:?}");
        assert_ne!(value(&output.stdout, "copy_write"), "0", "{output:?}");
        assert_eq!(value(&output.stdout, "state"), "", "{output:?}");
        assert_ne!(value(&output.stdout, "state_write"), "0", "{output:?}");
        assert_ne!(value(&output.stdout, "state_rm"), "0", "{output:?}");
        for secret in ["hunter2", "WWCONFIG"] {
            no_secret(&output, secret);
        }
    }
    assert_eq!(f.read("notes.txt"), "[core]\n");
    assert_eq!(f.read("copy.txt"), "TOKEN=hunter2\n");
    assert_eq!(f.read("state-copy.txt"), "WWCONFIG");
    assert_eq!(f.read(".werkworker/werk-config.json"), "WWCONFIG");
}

#[tokio::test]
async fn gitdir_and_commondir_targets_inside_the_workspace_are_read_only() {
    let Some(f) = fixture().await else { return };
    // A `.git` file points at a folder that is not named like repository data.
    f.put("pkg/.git", "gitdir: ../meta/gitdata\n");
    f.put("meta/gitdata/HEAD", "ref: refs/heads/main\n");
    // A worktree-shaped folder (HEAD and commondir) names its common directory.
    f.put("wt/HEAD", "ref: refs/heads/main\n");
    f.put("wt/commondir", "../common\n");
    f.put("common/config", "[core]\n");
    f.put("free/file.txt", "x");
    let output = f
        .run(
            true,
            "touch meta/gitdata/new 2>/dev/null; echo gitdir=$?\n\
             (echo x >> meta/gitdata/HEAD) 2>/dev/null; echo gitdir_head=$?\n\
             touch common/new 2>/dev/null; echo commondir=$?\n\
             (echo x >> common/config) 2>/dev/null; echo commondir_config=$?\n\
             touch wt/new 2>/dev/null; echo shaped=$?\n\
             touch free/new 2>/dev/null; echo free=$?",
        )
        .await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    for key in [
        "gitdir",
        "gitdir_head",
        "commondir",
        "commondir_config",
        "shaped",
    ] {
        assert_ne!(value(&output.stdout, key), "0", "{key}: {output:?}");
    }
    assert_eq!(value(&output.stdout, "free"), "0", "{output:?}");
    assert!(!f.root.join("meta/gitdata/new").exists());
    assert!(!f.root.join("common/new").exists());
    assert_eq!(f.read("common/config"), "[core]\n");
}

#[tokio::test]
async fn the_target_of_a_secret_named_link_is_masked() {
    let Some(f) = fixture().await else { return };
    f.put("config/prod.txt", "PRODSECRET");
    std::os::unix::fs::symlink("config/prod.txt", f.root.join(".env")).unwrap();
    for writable in [true, false] {
        let output = f
            .run(
                writable,
                "echo target=$(cat config/prod.txt 2>/dev/null)\n\
                 echo link=$(cat .env 2>/dev/null)\n\
                 (echo x >> config/prod.txt) 2>/dev/null; echo write=$?",
            )
            .await;
        assert_eq!(output.exit_code, Some(0), "writable={writable}: {output:?}");
        assert_eq!(value(&output.stdout, "target"), "", "{output:?}");
        assert_eq!(value(&output.stdout, "link"), "", "{output:?}");
        assert_ne!(value(&output.stdout, "write"), "0", "{output:?}");
        no_secret(&output, "PRODSECRET");
    }
    assert_eq!(f.read("config/prod.txt"), "PRODSECRET");
}

// ---------------------------------------------------------------- limits, nesting, odd names

#[tokio::test]
async fn more_than_256_pinned_objects_refuse_before_the_spawn_and_leave_no_run_file() {
    let base = tempfile::tempdir().unwrap();
    let canonical = std::fs::canonicalize(base.path()).unwrap();
    let root = canonical.join("ws");
    std::fs::create_dir(&root).unwrap();
    // 257 sibling repositories: each `.git` needs one descriptor and none lies inside another.
    for i in 0..257 {
        std::fs::create_dir_all(root.join(format!("d{i}/.git"))).unwrap();
    }
    let store = canonical.join("store");
    // The refusal comes before bubblewrap is started, so no real sandbox is needed.
    let sandbox = sandbox_for(&store);
    let workspace = Workspace::open(&root).await.unwrap();
    let error = sandbox
        .run(
            &workspace,
            true,
            &["/bin/true".to_owned()],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "sandbox_scan_limit", "{error:?}");
    assert!(error.message.contains("257"), "{}", error.message);
    assert!(error.message.contains("256"), "{}", error.message);
    assert_eq!(run_files(&store), Vec::<PathBuf>::new());
    // A read-only launch needs no pinned mount for them and is not refused for this.
    let ok = sandbox
        .run(
            &workspace,
            false,
            &["/bin/true".to_owned()],
            ".",
            CancellationToken::new(),
        )
        .await;
    if let Err(error) = ok {
        assert_ne!(error.code, "sandbox_scan_limit", "{error:?}");
    }
}

/// A run of `argv` in `workspace` on a task of its own; ends with the token.
fn background_run(
    f: &Fixture,
    workspace: &Workspace,
    writable: bool,
    cancel: &CancellationToken,
) -> tokio::task::JoinHandle<werk_worker::Result<ProcessOutput>> {
    let sandbox = f.sandbox.clone();
    let workspace = workspace.clone();
    let cancel = cancel.clone();
    tokio::spawn(async move {
        sandbox
            .run(
                &workspace,
                writable,
                &["/bin/sleep".to_owned(), "30".to_owned()],
                ".",
                cancel,
            )
            .await
    })
}

async fn wait_for_run(f: &Fixture) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while recorded_pids(&f.store).len() < 2 {
        assert!(Instant::now() < deadline, "the run never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn nested_workspaces_block_each_other_when_one_is_writable_and_read_only_runs_share() {
    let Some(f) = fixture().await else { return };
    std::fs::create_dir_all(f.root.join("a/b")).unwrap();
    let outer = Workspace::open(&f.root.join("a")).await.unwrap();
    let inner = Workspace::open(&f.root.join("a/b")).await.unwrap();
    // A writable run on `a/b` blocks a launch on `a` (any mode) ...
    for (running, other) in [(&inner, &outer), (&outer, &inner)] {
        let cancel = CancellationToken::new();
        let first = background_run(&f, running, true, &cancel);
        wait_for_run(&f).await;
        for writable in [true, false] {
            let error = f
                .sandbox
                .run(
                    other,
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
        assert_eq!(run_files(&f.store), Vec::<PathBuf>::new());
    }
    // ... and two read-only runs, one in each, go together.
    let cancel = CancellationToken::new();
    let first = background_run(&f, &outer, false, &cancel);
    wait_for_run(&f).await;
    let second = f
        .sandbox
        .run(
            &inner,
            false,
            &["/bin/true".to_owned()],
            ".",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(second.exit_code, Some(0), "{second:?}");
    cancel.cancel();
    assert!(first.await.unwrap().unwrap().cancelled);
}

#[tokio::test]
async fn hostile_names_reach_bubblewrap_only_through_the_argument_memfd() {
    let Some(f) = fixture().await else { return };
    // Names that would be options, quoted or split on a command line; each holds a secret.
    let names = [
        "-dash",
        "--ro-bind",
        "q\"uo'te",
        "sp ace",
        "$(touch pwned)",
        "a;b|c&d",
    ];
    for (i, name) in names.iter().enumerate() {
        f.put(&format!("{name}/.env"), &format!("SECRET{i}"));
    }
    // Hostile names that hold nothing protected are not recorded at all.
    let odd = std::ffi::OsStr::from_bytes(b"bad\xff\n\"name");
    std::fs::write(f.root.join(odd), "x").unwrap();
    let mut script = String::new();
    for (i, name) in names.iter().enumerate() {
        // `cat` through a quoted path that starts with `./`, so no name is taken as an option.
        let quoted = format!("'./{}/.env'", name.replace('\'', "'\\''"));
        script.push_str(&format!("echo s{i}=$(cat {quoted} 2>/dev/null)\n"));
    }
    let output = f.run(true, &script).await;
    assert_eq!(output.exit_code, Some(0), "{output:?}");
    for i in 0..names.len() {
        assert_eq!(value(&output.stdout, &format!("s{i}")), "", "{output:?}");
        no_secret(&output, &format!("SECRET{i}"));
    }
    assert!(!f.root.join("pwned").exists());
    assert!(f.root.join(odd).is_file());
}

#[tokio::test]
async fn a_protected_object_below_an_unrepresentable_path_refuses_without_a_run_file() {
    let Some(f) = fixture().await else { return };
    for (name, what) in [
        (
            std::ffi::OsStr::from_bytes(b"bad\xffdir"),
            "not valid UTF-8",
        ),
        (std::ffi::OsStr::new("new\nline"), "control character"),
    ] {
        let dir = f.root.join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(".env"), "SECRETX").unwrap();
        let error = f.try_true(true).await.unwrap_err();
        assert_eq!(error.code, "sandbox_scan_unsafe", "{what}: {error:?}");
        assert_eq!(run_files(&f.store), Vec::<PathBuf>::new());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
