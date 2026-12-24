use super::*;
use crate::runtime::review_guard::Settings;
use crate::runtime::review_guard::test_support::Env;
use std::os::unix::fs::{PermissionsExt, symlink};

fn id(dev: u64, ino: u64) -> RootId {
    RootId { dev, ino }
}

/// `Store::open_run` under a store lock taken just for it.
fn open_run(store: &Store, name: &str) -> RunState {
    let locked = store.lock().unwrap();
    store.open_run(&locked, name).unwrap()
}

/// `Store::probe_run` under a store lock taken just for it.
fn probe_run(store: &Store, name: &str) -> Probe {
    let locked = store.lock().unwrap();
    store.probe_run(&locked, name).unwrap()
}

fn code<T>(result: Result<T>) -> (String, String) {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(e) => (e.code, e.message),
    }
}

#[test]
fn keys_and_file_names_round_trip() {
    let key = Key::new(Path::new("/a/b"), id(16777234, 98765));
    assert_eq!(key.hash.len(), 32);
    assert_eq!(Key::parse(&key.text()), Some(key.clone()));
    assert!(key.text().ends_with("-16777234-98765"));
    for (name, kind) in [
        (key.record_name(), NameKind::Record),
        (key.run_name("abc123"), NameKind::Run),
        (key.temp_name("abc123"), NameKind::Temp),
    ] {
        let parsed = parse_name(&name).unwrap();
        assert_eq!((parsed.key.clone(), parsed.kind), (key.clone(), kind));
    }
    for bad in [
        ".lock",
        "x.json",
        "zz-1-2.json",
        &format!("{}.other", key.text()),
    ] {
        assert!(parse_name(bad).is_none(), "{bad}");
    }
    // Only the same root identity (under any path) is the same folder; the same path with
    // another identity is another folder at that path; unrelated ones are neither.
    let other_identity = Key::new(Path::new("/a/b"), id(1, 2));
    let other_path = Key::new(Path::new("/c"), id(16777234, 98765));
    let unrelated = Key::new(Path::new("/c"), id(1, 2));
    assert!(!key.same_identity(&other_identity));
    assert!(key.same_identity(&other_path));
    assert!(!key.same_identity(&unrelated));
    assert!(key.same_path_other_folder(&other_identity));
    assert!(!key.same_path_other_folder(&other_path));
    assert!(!key.same_path_other_folder(&key));
    assert!(!key.same_path_other_folder(&unrelated));
}

#[test]
fn the_default_store_lies_below_a_hard_directory() {
    let store = default_store_dir().unwrap();
    assert!(store.ends_with("werk-worker/sandbox-review"));
    let dirs = crate::protected_paths::user_hard_dirs();
    assert!(
        dirs.iter().any(|d| store.starts_with(d)),
        "{store:?} is not covered by {dirs:?}"
    );
}

/// The environment variable that tells [`guard_child`] which open to perform.
const GUARD_CHILD_VAR: &str = "WW_REVIEW_GUARD_CHILD";

/// The child half of the guard tests: does nothing unless the parent test asks for one open.
/// The guard ends this process, so the open never returns when it works.
#[test]
fn guard_child() {
    let Ok(entry) = std::env::var(GUARD_CHILD_VAR) else {
        return;
    };
    let real = default_store_dir().unwrap();
    let wait = Duration::from_millis(10);
    let uid = unsafe { libc::geteuid() };
    match entry.as_str() {
        "open" => drop(Store::open(&real)),
        "open_as" => drop(Store::open_as(&real, uid, wait)),
        "open_existing" => drop(Store::open_existing(&real)),
        "open_existing_as" => drop(Store::open_existing_as(&real, uid, wait)),
        "dir_state" => drop(dir_state(&real, uid)),
        "settings_open_store" => drop(Settings::standard().unwrap().open_store()),
        "settings_open_existing_store" => drop(Settings::standard().unwrap().open_existing_store()),
        other => panic!("unknown guard entry {other}"),
    }
}

/// Runs [`guard_child`] for `entry` in a fresh process (this test binary, run again) with a
/// private state home, and asserts that the guard ended it and touched nothing.
fn assert_guard_ends_process(entry: &str) {
    let state = tempfile::tempdir().unwrap();
    let test = module_path!().split_once("::").unwrap().1;
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("{test}::guard_child")])
        .args(["--nocapture", "--test-threads=1"])
        .env(GUARD_CHILD_VAR, entry)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(GUARD_EXIT_CODE),
        "{entry}: the guard did not end the process\n{stderr}"
    );
    assert!(
        stderr.contains("a lib test opened the user's real review store at"),
        "{entry}: {stderr}"
    );
    let left: Vec<_> = std::fs::read_dir(state.path()).unwrap().collect();
    assert!(left.is_empty(), "{entry}: the guard touched {left:?}");
}

#[test]
fn opening_the_real_store_ends_the_process() {
    assert_guard_ends_process("open");
}

#[test]
fn open_as_on_the_real_store_ends_the_process() {
    assert_guard_ends_process("open_as");
}

#[test]
fn open_existing_on_the_real_store_ends_the_process() {
    assert_guard_ends_process("open_existing");
}

#[test]
fn open_existing_as_on_the_real_store_ends_the_process() {
    assert_guard_ends_process("open_existing_as");
}

#[test]
fn dir_state_on_the_real_store_ends_the_process() {
    assert_guard_ends_process("dir_state");
}

#[test]
fn the_standard_settings_open_the_real_store_only_through_the_guard() {
    assert_guard_ends_process("settings_open_store");
    assert_guard_ends_process("settings_open_existing_store");
}

#[test]
fn another_folder_is_not_guarded() {
    let env = Env::new();
    assert!(Store::open(&env.base().join("private")).is_ok());
}

#[test]
fn a_link_as_the_store_folder_is_refused() {
    let env = Env::new();
    let real = env.base().join("real");
    std::fs::create_dir(&real).unwrap();
    symlink(&real, env.base().join("link")).unwrap();
    let (code, message) = code(Store::open(&env.base().join("link")));
    assert_eq!(code, "sandbox_review_store_unusable");
    assert!(
        message.contains("link") && message.contains("is a link"),
        "{message}"
    );
    assert!(
        std::fs::read_dir(&real).unwrap().next().is_none(),
        "nothing was created in it"
    );
}

#[test]
fn a_store_folder_of_another_owner_is_refused() {
    let env = Env::new();
    let dir = env.base().join("store");
    drop(Store::open(&dir).unwrap());
    let someone_else = effective_uid().wrapping_add(1);
    let (code, message) = code(Store::open_as(&dir, someone_else, LOCK_WAIT));
    assert_eq!(code, "sandbox_review_store_unusable");
    assert!(
        message.contains("store") && message.contains("owned by user"),
        "{message}"
    );
}

#[test]
fn group_and_other_bits_of_the_store_folder_are_tightened() {
    let env = Env::new();
    let dir = env.base().join("store");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    drop(Store::open(&dir).unwrap());
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}

#[test]
fn a_planted_link_as_the_lock_file_is_refused() {
    let env = Env::new();
    let dir = env.base().join("store");
    std::fs::create_dir(&dir).unwrap();
    let target = env.base().join("target");
    std::fs::write(&target, "x").unwrap();
    symlink(&target, dir.join(".lock")).unwrap();
    let (code, _) = code(Store::open(&dir));
    assert_eq!(code, "sandbox_review_store_unusable");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "x");
}

#[test]
fn the_store_lock_waits_a_bounded_time_and_then_refuses() {
    let env = Env::new();
    let dir = env.base().join("store");
    let first = Store::open(&dir).unwrap();
    let held = first.lock().unwrap();
    let second = Store::open_as(&dir, effective_uid(), Duration::from_millis(150)).unwrap();
    let started = Instant::now();
    let (code, message) = code(second.lock());
    assert_eq!(code, "sandbox_review_store_unusable");
    assert!(message.contains("still locked"), "{message}");
    assert!(started.elapsed() >= Duration::from_millis(150));
    drop(held);
    assert!(second.lock().is_ok(), "free again");
}

#[test]
fn a_run_file_is_live_while_another_description_holds_its_lock() {
    let env = Env::new();
    let store = env.store();
    let key = Key::new(&env.root, id(1, 2));
    let run = RunFile {
        schema: SCHEMA,
        workspace: "w".to_owned(),
        root: id(1, 2),
        pid: 1,
        writable: true,
        exclusive: false,
        started_at: 0,
        owned: Vec::new(),
        plan: LaunchPlan::default(),
        processes: Vec::new(),
    };
    let locked = store.lock().unwrap();
    let (name, fd) = store.create_run_file(&locked, &key, &run).unwrap();
    drop(locked);
    assert!(matches!(open_run(&store, &name), RunState::Live(Loaded::Ok(r)) if r.writable));
    drop(fd);
    match open_run(&store, &name) {
        RunState::Orphan(fd, Loaded::Ok(read)) => {
            assert_eq!(read, run);
            // While this descriptor holds the lock, nobody else gets it.
            let again = Store::open(&env.store_dir).unwrap();
            assert!(matches!(open_run(&again, &name), RunState::Live(_)));
            drop(fd);
        }
        _ => panic!("an unlocked run file is an orphan"),
    }
    assert!(matches!(open_run(&store, "missing.json"), RunState::Gone));
}

/// A forked child that only blocks in `read(2)` on `gate` and then calls `_exit(2)`: nothing
/// else is safe after `fork` in a threaded process. It shares every open file description of
/// this process, and so every flock, until it ends.
struct Child {
    pid: libc::pid_t,
    release: RawFd,
}

impl Child {
    fn fork_blocked() -> Self {
        let mut ends = [0 as libc::c_int; 2];
        // SAFETY: pipe fills two descriptors.
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        // SAFETY: the child calls only read(2) and _exit(2) before it ends.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let mut byte = 0u8;
            // SAFETY: async-signal-safe calls on a descriptor that is open in the child.
            unsafe {
                libc::read(ends[0], (&raw mut byte).cast(), 1);
                libc::_exit(0)
            }
        }
        // SAFETY: closing the read end that this process does not use.
        unsafe { libc::close(ends[0]) };
        Self {
            pid,
            release: ends[1],
        }
    }

    /// Lets the child exit and reaps it.
    fn finish(self) {
        // SAFETY: write one byte, close the write end, wait for the child.
        unsafe {
            let byte = 0u8;
            libc::write(self.release, (&raw const byte).cast(), 1);
            libc::close(self.release);
            let mut status = 0;
            assert_eq!(libc::waitpid(self.pid, &mut status, 0), self.pid);
        }
    }
}

#[test]
fn a_released_run_file_is_an_orphan_while_a_forked_child_still_holds_a_copy() {
    let env = Env::new();
    let store = env.store();
    let key = Key::new(&env.root, id(1, 2));
    let locked = store.lock().unwrap();
    let (name, fd) = store
        .create_run_file(&locked, &key, &plain_run("w", id(1, 2)))
        .unwrap();
    drop(locked);
    assert!(matches!(probe_run(&store, &name), Probe::Live(_)));
    let child = Child::fork_blocked();
    // The product way: dropping the owner unlocks, whatever shares the description.
    drop(fd);
    let seen = probe_run(&store, &name);
    child.finish();
    assert!(
        matches!(seen, Probe::Orphan(_)),
        "the child's copy must not keep the lock"
    );
}

#[test]
fn a_run_file_that_was_handled_elsewhere_is_skipped() {
    let env = Env::new();
    let store = env.store();
    let path = env.store_dir.join("probe");
    std::fs::write(&path, "x").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let stat = fstat(file.as_raw_fd()).unwrap();
    assert!(store.names_inode("probe", &stat));
    // Another file under the same name: another inode.
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, "y").unwrap();
    assert!(!store.names_inode("probe", &stat));
    // Unlinked while held: no names left.
    let now = std::fs::File::open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(fstat(now.as_raw_fd()).unwrap().nlink, 0);
    assert!(!store.names_inode("probe", &fstat(now.as_raw_fd()).unwrap()));
}

// ---- P2b-fix-A -----------------------------------------------------------------------------------

use crate::runtime::launch_scan::{ScanAncestor, ScanObject};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn plain_run(workspace: &str, root: RootId) -> RunFile {
    RunFile {
        schema: SCHEMA,
        workspace: workspace.to_owned(),
        root,
        pid: 1,
        writable: true,
        exclusive: false,
        started_at: 0,
        owned: Vec::new(),
        plan: LaunchPlan::default(),
        processes: Vec::new(),
    }
}

fn hook(f: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Option<Hook> {
    Some(Hook(Arc::new(f)))
}

/// Everything a caller could change about a store folder: names, modes, times, sizes, inodes.
fn snapshot(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut entries = vec![dir.to_path_buf()];
    if let Ok(read) = std::fs::read_dir(dir) {
        entries.extend(read.map(|e| e.unwrap().path()));
    }
    entries.sort();
    for path in entries {
        let meta = std::fs::symlink_metadata(&path).unwrap();
        out.push(format!(
            "{} mode={:o} mtime={}.{} size={} ino={}",
            path.display(),
            meta.mode() & 0o7777,
            meta.mtime(),
            meta.mtime_nsec(),
            meta.len(),
            meta.ino()
        ));
    }
    out
}

#[test]
fn only_eintr_and_ewouldblock_are_not_fatal_flock_errors() {
    assert_eq!(classify_flock_errno(Some(libc::EINTR)), FlockError::Retry);
    assert_eq!(
        classify_flock_errno(Some(libc::EWOULDBLOCK)),
        FlockError::Busy
    );
    for fatal in [libc::ENOLCK, libc::EBADF, libc::EACCES, libc::EIO] {
        assert_eq!(
            classify_flock_errno(Some(fatal)),
            FlockError::Fatal,
            "{fatal}"
        );
    }
    assert_eq!(classify_flock_errno(None), FlockError::Fatal);
}

#[test]
fn a_run_file_unlinked_or_replaced_between_open_and_lock_is_gone() {
    let env = Env::new();
    let mut store = env.store();
    let key = Key::new(&env.root, id(1, 2));
    let locked = store.lock().unwrap();
    let (name, fd) = store
        .create_run_file(&locked, &key, &plain_run("w", id(1, 2)))
        .unwrap();
    drop(locked);
    drop(fd);
    // Unlinked after the open: no names are left when the lock is taken.
    let path = env.store_dir.join(&name);
    let doomed = path.clone();
    store.set_hook(hook(move |point| {
        if point == "run_opened" {
            std::fs::remove_file(&doomed).unwrap();
        }
        None
    }));
    assert!(matches!(probe_run(&store, &name), Probe::Gone));
    // Replaced by another file under the same name: another inode.
    let mut store = env.store();
    let locked = store.lock().unwrap();
    let (name, fd) = store
        .create_run_file(&locked, &key, &plain_run("w", id(1, 2)))
        .unwrap();
    drop(locked);
    drop(fd);
    let target = env.store_dir.join(&name);
    store.set_hook(hook(move |point| {
        if point == "run_opened" {
            std::fs::remove_file(&target).unwrap();
            std::fs::write(&target, "other").unwrap();
        }
        None
    }));
    assert!(matches!(open_run(&store, &name), RunState::Gone));
}

#[test]
fn a_lock_taken_on_a_folder_that_was_replaced_is_not_kept() {
    let env = Env::new();
    let dir = env.base().join("store");
    let first = Store::open(&dir).unwrap();
    let mut waiter = Store::open_as(&dir, effective_uid(), Duration::from_secs(5)).unwrap();
    let fired = Arc::new(AtomicBool::new(false));
    let replaced = dir.clone();
    waiter.set_hook(hook(move |point| {
        if point == "lock_opened" && !fired.swap(true, Ordering::SeqCst) {
            // Between the open of `.lock` and its flock the whole folder is replaced.
            std::fs::remove_dir_all(&replaced).unwrap();
            drop(Store::open(&replaced).unwrap());
        }
        None
    }));
    let held = waiter.lock().unwrap();
    // The lock the waiter holds is the one the path names: nobody else gets it now.
    let other = Store::open_as(&dir, effective_uid(), Duration::from_millis(150)).unwrap();
    let (code, message) = code(other.lock());
    assert_eq!(code, "sandbox_review_store_unusable");
    assert!(message.contains("still locked"), "{message}");
    drop(held);
    assert!(other.lock().is_ok());
    drop(first);
}

#[test]
fn a_folder_removed_and_made_again_while_a_waiter_waits_cannot_be_locked_twice() {
    let env = Env::new();
    let dir = env.base().join("store");
    let first = Store::open(&dir).unwrap();
    let held = first.lock().unwrap();
    let waiter = Arc::new(Store::open_as(&dir, effective_uid(), Duration::from_secs(10)).unwrap());
    let newcomer_holds = Arc::new(AtomicBool::new(false));
    let doubled = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let thread = {
        let (waiter, newcomer_holds, doubled, done) = (
            waiter.clone(),
            newcomer_holds.clone(),
            doubled.clone(),
            done.clone(),
        );
        std::thread::spawn(move || {
            let locked = waiter.lock().unwrap();
            if newcomer_holds.load(Ordering::SeqCst) {
                doubled.store(true, Ordering::SeqCst);
            }
            done.store(true, Ordering::SeqCst);
            drop(locked);
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    std::fs::remove_dir_all(&dir).unwrap();
    let newcomer = Store::open(&dir).unwrap();
    let newcomer_lock = newcomer.lock().unwrap();
    newcomer_holds.store(true, Ordering::SeqCst);
    drop(held);
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        !done.load(Ordering::SeqCst),
        "the waiter got a lock while the new store folder was locked"
    );
    newcomer_holds.store(false, Ordering::SeqCst);
    drop(newcomer_lock);
    thread.join().unwrap();
    assert!(!doubled.load(Ordering::SeqCst));
    drop(first);
}

#[test]
fn threads_sharing_one_store_exclude_each_other() {
    let env = Env::new();
    let store = Arc::new(Store::open(&env.base().join("store")).unwrap());
    let inside = Arc::new(AtomicUsize::new(0));
    let overlap = Arc::new(AtomicBool::new(false));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let (store, inside, overlap) = (store.clone(), inside.clone(), overlap.clone());
            std::thread::spawn(move || {
                for _ in 0..5 {
                    let locked = store.lock().unwrap();
                    if inside.fetch_add(1, Ordering::SeqCst) != 0 {
                        overlap.store(true, Ordering::SeqCst);
                    }
                    std::thread::sleep(Duration::from_millis(3));
                    inside.fetch_sub(1, Ordering::SeqCst);
                    drop(locked);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert!(!overlap.load(Ordering::SeqCst), "two threads held the lock");
}

#[test]
fn opening_an_existing_store_creates_nothing_and_changes_no_mode() {
    let env = Env::new();
    // No folder: nothing, and nothing is made.
    let dir = env.base().join("absent").join("store");
    assert!(Store::open_existing(&dir).unwrap().is_none());
    assert!(!env.base().join("absent").exists());
    // A folder without a lock file: nothing is made in it and its mode stays.
    let loose = env.base().join("loose");
    std::fs::create_dir(&loose).unwrap();
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
    let before = snapshot(&loose);
    assert!(Store::open_existing(&loose).unwrap().is_none());
    assert_eq!(snapshot(&loose), before);
    // A store with loose modes is used as it is, and the lock changes none of them.
    let real = env.base().join("real");
    drop(Store::open(&real).unwrap());
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(real.join(".lock"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let before = snapshot(&real);
    let store = Store::open_existing(&real).unwrap().expect("exists");
    drop(store.lock().unwrap());
    assert_eq!(snapshot(&real), before);
}

#[test]
fn the_read_only_callers_touch_nothing_in_the_store() {
    use crate::runtime::review_ops::{list_all, project_block, remove_store};
    let env = Env::new();
    // A store with a finding, an owned record, an orphan and a loose mode.
    crate::runtime::review_guard::test_support::run_with(&env, "", |env| {
        env.dir(".vscode");
        env.file("node_modules/p/.env", "x");
    });
    drop(env.begin_at(&env.root, true, false).err());
    let (_, guard) = {
        let full = format!("{}/.vscode", env.root.display());
        let scan = |root: std::os::fd::BorrowedFd<'_>, path: &Path, owned: &[_]| {
            env.settings().scan(root, path, owned)
        };
        crate::runtime::review_ops::accept_path(&env.store(), &full, &scan).unwrap();
        env.begin(true, false).unwrap()
    };
    guard.abandon();
    std::fs::set_permissions(&env.store_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let before = snapshot(&env.store_dir);
    let settings = env.settings();
    let store = settings.open_existing_store().unwrap().unwrap();
    list_all(&store).unwrap();
    drop(store);
    project_block(&settings, &env.root).unwrap();
    remove_store(&settings, true).unwrap();
    assert_eq!(
        snapshot(&env.store_dir),
        before,
        "listing, the project gate and the uninstall dry run must change nothing"
    );
    // And a store that does not exist is not made by any of them.
    let absent = Env::new();
    let settings = absent.settings();
    assert!(settings.open_existing_store().unwrap().is_none());
    project_block(&settings, &absent.root).unwrap();
    remove_store(&settings, true).unwrap();
    assert!(!absent.store_dir.exists());
    assert!(!absent.store_dir.parent().unwrap().exists());
}

#[test]
fn a_plan_whose_run_file_would_be_too_big_is_a_scan_limit_error() {
    let env = Env::new();
    let store = env.store();
    let key = Key::new(&env.root, id(1, 2));
    let mut run = plain_run("w", id(1, 2));
    run.plan.ancestors = (0..180)
        .map(|i| ScanAncestor {
            path: format!("{}{i}", "a".repeat(100_000)),
            dev: 1,
            ino: i,
        })
        .collect();
    let locked = store.lock().unwrap();
    let (code, message) = code(store.create_run_file(&locked, &key, &run));
    assert_eq!(code, "sandbox_scan_limit");
    assert!(message.contains("too large"), "{message}");
    drop(locked);
    assert_eq!(env.files(), Vec::<String>::new(), "no temp file is left");
}

#[test]
fn stored_paths_that_could_leave_the_workspace_are_damage() {
    for good in [".", "a", "a/b", "node_modules/p/.env", "a b/c"] {
        assert!(stored_path_ok(good), "{good}");
    }
    for bad in [
        "",
        "..",
        "../x",
        "a/../b",
        "/etc/passwd",
        "a//b",
        "a/",
        "./a",
        "a/./b",
        "a\0b",
    ] {
        assert!(!stored_path_ok(bad), "{bad:?}");
    }
}

#[test]
fn a_run_file_or_record_with_a_bad_path_is_damaged_not_trusted() {
    let env = Env::new();
    let store = env.store();
    let key = Key::new(&env.root, id(1, 2));
    // A run file whose baseline names a path above the workspace.
    let mut run = plain_run("w", id(1, 2));
    run.plan.objects.push(ScanObject {
        path: "../outside".into(),
        class: Class::Secret,
        kind: crate::runtime::launch_scan::ObjectKind::File,
        dev: 1,
        ino: 3,
        nlink: 1,
        ctime_ns: 0,
        size: 0,
        in_dependency_tree: false,
    });
    let name = key.run_name("damaged");
    std::fs::write(env.store_dir.join(&name), serde_json::to_vec(&run).unwrap()).unwrap();
    match open_run(&store, &name) {
        RunState::Orphan(_, Loaded::Bad(why)) => assert!(why.contains("path"), "{why}"),
        _ => panic!("a run file with `..` in a path is damaged"),
    }
    // A record with an absolute path.
    let mut record = Record::new("w", id(1, 2));
    record.findings.push(StoredFinding {
        path: "/etc/passwd".into(),
        class: None,
        kind: KIND_NEW.into(),
        reason: "x".into(),
        found_at: 0,
        earlier: None,
    });
    std::fs::write(
        env.store_dir.join(key.record_name()),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    let locked = store.lock().unwrap();
    let ws = locked.gather(&key, "w").unwrap();
    assert_eq!(ws.unreadable, vec![key.record_name()]);
}

#[test]
fn reading_stops_at_the_size_limit_even_when_the_file_grew() {
    let mut reader = Limited {
        inner: std::io::Cursor::new(vec![b'x'; 10]),
        left: 5,
        fail: None,
    };
    let mut sink = Vec::new();
    let error = reader.read_to_end(&mut sink).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(sink.len() <= 5);
    let mut exact = Limited {
        inner: std::io::Cursor::new(vec![b'x'; 5]),
        left: 5,
        fail: None,
    };
    assert_eq!(exact.read_to_end(&mut Vec::new()).unwrap(), 5);
    // And a file that is bigger than the limit is refused before it is read.
    let env = Env::new();
    let store = env.store();
    let key = Key::new(&env.root, id(1, 2));
    let big = std::fs::File::create(env.store_dir.join(key.record_name())).unwrap();
    big.set_len(MAX_RECORD_BYTES + 1).unwrap();
    assert!(matches!(
        store.read_json::<Record>(&key.record_name(), MAX_RECORD_BYTES).unwrap(),
        Loaded::Bad(why) if why.contains("bigger")
    ));
}

#[test]
fn a_record_without_the_acknowledged_field_is_still_readable_and_the_list_is_capped() {
    let env = Env::new();
    let store = env.store();
    let key = Key::new(&env.root, id(1, 2));
    let old = r#"{"schema":1,"workspace":"w","root":{"dev":1,"ino":2},"findings":[{"path":"a","kind":"new","reason":"x","found_at":1}],"owned":[]}"#;
    std::fs::write(env.store_dir.join(key.record_name()), old).unwrap();
    let locked = store.lock().unwrap();
    let ws = locked.gather(&key, "w").unwrap();
    assert!(ws.unreadable.is_empty());
    assert!(ws.record.acknowledged.is_empty());
    assert_eq!(ws.record.findings[0].earlier, None);
    let mut record = Record::new("w", id(1, 2));
    for i in 0..(MAX_ACKNOWLEDGED + 6) {
        assert!(record.acknowledge(&format!("k{i}")));
    }
    assert!(!record.acknowledge("k69"), "already there");
    assert_eq!(record.acknowledged.len(), MAX_ACKNOWLEDGED);
    assert_eq!(record.acknowledged[0], "k6", "the oldest go first");
    assert_eq!(record.acknowledged.last().unwrap(), "k69");
}

#[test]
fn the_pointer_text_lists_at_most_twenty_paths() {
    let foreign = Foreign {
        key: Key::new(Path::new("/p"), id(7, 9)),
        paths: (0..25).map(|i| format!("p{i:02}")).collect(),
        pending: 1,
    };
    let draft = foreign.draft();
    assert_eq!(draft.kind, KIND_EARLIER);
    assert_eq!(draft.path, ".");
    assert_eq!(draft.earlier, Some(foreign.key.text()));
    for needle in [
        "this path held another folder (7:9)",
        "25 open findings and/or a pending check",
        "they stay with that folder",
        "restored, or on a filesystem whose folder numbers change",
        "p19",
        "and 5 more",
    ] {
        assert!(draft.reason.contains(needle), "{needle}: {}", draft.reason);
    }
    assert!(!draft.reason.contains("p20"), "{}", draft.reason);
}

// ---- M-3: the state field of /proc/<pid>/stat ----------------------------------------------------------

/// A stat line with the given state letter and start time (field 22).
fn stat_line(comm: &str, state: char, start: u64) -> String {
    // pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime
    // stime cutime cstime priority nice threads itrealvalue starttime ...
    format!("42 ({comm}) {state} 1 42 42 0 -1 4194304 100 0 0 0 1 1 0 0 20 0 1 0 {start} 1000 2 3")
}

#[test]
fn the_stat_line_gives_the_state_and_the_start_time() {
    assert_eq!(
        parse_proc_stat(&stat_line("sh", 'S', 98765)),
        Some(('S', 98765))
    );
    for state in ['R', 'D', 'T', 'Z', 'X'] {
        assert_eq!(parse_proc_stat(&stat_line("x", state, 7)), Some((state, 7)));
    }
    // A command name with spaces and parentheses does not move the fields.
    assert_eq!(
        parse_proc_stat(&stat_line("a) Z (b c", 'Z', 5)),
        Some(('Z', 5))
    );
    for broken in [
        "",
        "42 (x",
        "42 (x) S 1 2",
        "42 (x) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 notanumber",
    ] {
        assert_eq!(parse_proc_stat(broken), None, "{broken:?}");
    }
}

/// On Linux a stamp whose process is a zombie is not alive; here, a child that has exited and
/// is not yet reaped.
#[cfg(target_os = "linux")]
#[test]
fn a_zombie_is_not_alive_on_linux() {
    let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
    let pid = child.id() as i32;
    let stamp = ProcStamp::of(pid).expect("the child has a stamp");
    // Wait for the exit without reaping it.
    for _ in 0..500 {
        let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        if parse_proc_stat(&text).is_some_and(|(state, _)| state == 'Z') {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!stamp.alive(), "a zombie has ended");
    child.wait().unwrap();
}
