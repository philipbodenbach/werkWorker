use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::{Duration, SystemTime},
};

struct Fixture {
    root: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            root: tempfile::tempdir().unwrap(),
        };
        for name in [
            "tmp",
            "tree",
            "workspace",
            "home",
            "state",
            "cache",
            "cargo",
        ] {
            fs::create_dir(fixture.root.path().join(name)).unwrap();
        }
        fixture
    }
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.root.path().join(name)
    }
    fn write(&self, name: &str, text: &str) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ww"));
        command.current_dir(self.path("workspace"));
        for (variable, name) in [
            ("HOME", "home"),
            ("USERPROFILE", "home"),
            ("XDG_STATE_HOME", "state"),
            ("LOCALAPPDATA", "state"),
            ("XDG_CACHE_HOME", "cache"),
            ("CARGO_HOME", "cargo"),
            ("TMPDIR", "tmp"),
            ("TMP", "tmp"),
            ("TEMP", "tmp"),
            // The macOS tree-orphan area of `ww tmp` and `ww sandbox` ignores TMPDIR; this seam
            // (test builds only) moves it.
            ("WW_TEST_TREE_TEMP_DIR", "tree"),
        ] {
            command.env(variable, self.path(name));
        }
        command
    }
    fn output(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        let output = self.output(args);
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

fn old(path: &Path) {
    let file = if path.is_dir() {
        #[cfg(unix)]
        {
            fs::File::open(path).unwrap()
        }
        #[cfg(not(unix))]
        {
            return;
        }
    } else {
        fs::OpenOptions::new().write(true).open(path).unwrap()
    };
    file.set_modified(SystemTime::now() - Duration::from_secs(48 * 3600))
        .unwrap();
}

#[test]
fn tmp_selection_dry_run_age_and_unrelated_files() {
    let f = Fixture::new();
    f.write("tmp/ww-old.log", "old");
    f.write("tmp/ww-recent.log", "recent");
    f.write("tmp/werk-worker-directory/current.log", "recent descendant");
    f.write("tmp/unrelated.log", "keep");
    f.write("tmp/werk1112-test.log", "keep");
    old(&f.path("tmp/ww-old.log"));
    old(&f.path("tmp/werk-worker-directory"));
    let inventory = f.json(&["tmp", "list", "--json"]);
    assert_eq!(inventory["entries"].as_array().unwrap().len(), 3);
    let entries = inventory["entries"].as_array().unwrap();
    assert_eq!(entries.iter().filter(|e| e["blocked"].is_null()).count(), 1);
    let selected = entries.iter().find(|e| e["blocked"].is_null()).unwrap()["id"]
        .as_str()
        .unwrap();
    let preview = f.json(&["tmp", "purge", "--all", "--dry-run", "--json"]);
    assert_eq!(preview["removed"].as_array().unwrap().len(), 0);
    assert!(f.path("tmp/ww-old.log").exists());
    assert!(!f.output(&["tmp", "purge"]).status.success());
    assert!(
        !f.output(&["tmp", "purge", selected, "--all"])
            .status
            .success()
    );
    assert!(
        !f.output(&["tmp", "purge", "../unrelated.log"])
            .status
            .success()
    );
    f.json(&["tmp", "purge", selected, "--json"]);
    assert!(!f.path("tmp/ww-old.log").exists());
    assert!(f.path("tmp/ww-recent.log").exists());
    assert!(f.path("tmp/werk-worker-directory/current.log").exists());
    let removed = f.json(&[
        "temp",
        "purge",
        "--all",
        "--older-than-hours",
        "0",
        "--json",
    ]);
    assert_eq!(removed["removed"].as_array().unwrap().len(), 2);
    assert!(f.path("tmp/unrelated.log").exists());
    assert!(f.path("tmp/werk1112-test.log").exists());
    assert_eq!(fs::read_dir(f.path("state")).unwrap().count(), 0);
}

#[test]
fn cache_scope_preserves_source_sessions_models_credentials_and_installed_programs() {
    let f = Fixture::new();
    f.write(
        "workspace/Cargo.toml",
        "[package]\nname='fixture'\nversion='0.1.0'\n",
    );
    f.write("workspace/target/debug/build.o", "compiled");
    f.write(
        "workspace/examples/sdk/Cargo.toml",
        "[package]\nname='sdk'\nversion='0.1.0'\n",
    );
    f.write("workspace/examples/sdk/target/build.o", "compiled");
    f.write("workspace/unrelated/target/keep.txt", "not a Rust project");
    f.write("workspace/src/main.rs", "fn main() {}");
    f.write("state/werk-worker/backups/old/ww", "backup");
    f.write("state/werk-worker/sessions.sqlite", "history");
    f.write("cache/pip/download", "cache");
    f.write("cache/huggingface/hub/model", "model");
    f.write("cache/huggingface/token", "credential fixture");
    f.write("cargo/bin/ww", "installed");
    let inventory = f.json(&["cache", "list", "--json"]);
    assert_eq!(inventory["entries"].as_array().unwrap().len(), 3);
    assert!(
        inventory["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["kind"] != "shared")
    );
    f.json(&[
        "cache",
        "purge",
        "--all",
        "--kind",
        "build",
        "--dry-run",
        "--json",
    ]);
    assert!(f.path("workspace/target/debug/build.o").exists());
    f.json(&["cache", "purge", "--all", "--kind", "build", "--json"]);
    assert!(!f.path("workspace/target").exists());
    assert!(!f.path("workspace/examples/sdk/target").exists());
    assert!(f.path("state/werk-worker/backups/old/ww").exists());
    f.json(&["cache", "purge", "--all", "--kind", "backup", "--json"]);
    assert!(!f.path("state/werk-worker/backups/old").exists());
    assert!(f.path("cache/pip/download").exists());
    f.json(&["cache", "purge", "--all", "--kind", "shared", "--json"]);
    assert!(!f.path("cache/pip").exists());
    for name in [
        "workspace/src/main.rs",
        "workspace/unrelated/target/keep.txt",
        "state/werk-worker/sessions.sqlite",
        "cache/huggingface/hub/model",
        "cache/huggingface/token",
        "cargo/bin/ww",
    ] {
        assert!(f.path(name).exists(), "removed {name}");
    }
}

#[cfg(unix)]
#[test]
fn symlinks_never_expand_cleanup_scope_and_hard_links_are_counted_once() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    f.write("outside/keep", "outside");
    symlink(f.path("outside"), f.path("tmp/ww-outside")).unwrap();
    f.write("tmp/ww-owned/data", &"x".repeat(8192));
    fs::hard_link(f.path("tmp/ww-owned/data"), f.path("tmp/ww-owned/hardlink")).unwrap();
    symlink(f.path("outside"), f.path("tmp/ww-owned/link")).unwrap();
    let inventory = f.json(&["tmp", "list", "--older-than-hours", "0", "--json"]);
    let owned = inventory["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["blocked"].is_null())
        .unwrap();
    assert_eq!(owned["files"], 2);
    use std::os::unix::fs::MetadataExt;
    let expected = fs::symlink_metadata(f.path("tmp/ww-owned"))
        .unwrap()
        .blocks()
        * 512
        + fs::metadata(f.path("tmp/ww-owned/data")).unwrap().blocks() * 512
        + fs::symlink_metadata(f.path("tmp/ww-owned/link"))
            .unwrap()
            .blocks()
            * 512;
    assert_eq!(owned["allocated_bytes"], expected);
    f.json(&["tmp", "purge", "--all", "--older-than-hours", "0", "--json"]);
    assert!(!f.path("tmp/ww-owned").exists());
    assert!(f.path("tmp/ww-outside").is_symlink());
    assert!(f.path("outside/keep").exists());
    fs::create_dir_all(f.path("state/werk-worker")).unwrap();
    symlink(f.path("outside"), f.path("state/werk-worker/backups")).unwrap();
    let report = f.json(&["cache", "purge", "--all", "--kind", "backup", "--json"]);
    assert!(report["entries"][0]["blocked"].is_string());
    assert!(f.path("outside/keep").exists());
}

#[test]
fn active_cargo_locks_block_build_purging() {
    use fs2::FileExt;
    let f = Fixture::new();
    f.write(
        "workspace/Cargo.toml",
        "[package]\nname='fixture'\nversion='0.1.0'\n",
    );
    f.write("workspace/target/debug/.cargo-lock", "");
    f.write("workspace/target/debug/build.o", &"x".repeat(8192));
    let lock = fs::File::open(f.path("workspace/target/debug/.cargo-lock")).unwrap();
    lock.lock_exclusive().unwrap();
    let report = f.json(&["cache", "purge", "--all", "--kind", "build", "--json"]);
    assert!(
        report["entries"][0]["blocked"]
            .as_str()
            .unwrap()
            .contains("Cargo")
    );
    assert_eq!(report["entries"][0]["files"], 2);
    assert_eq!(report["entries"][0]["size_complete"], true);
    assert!(f.path("workspace/target").exists());
    drop(lock);
    f.json(&["cache", "purge", "--all", "--kind", "build", "--json"]);
    assert!(!f.path("workspace/target").exists());
}

/// The seam `WW_TEST_TREE_TEMP_DIR` end to end: `ww tmp` lists and purges an orphan job folder
/// planted in the fixture's tree base, and never looks at the user's real tree area.
#[cfg(target_os = "macos")]
#[test]
fn tmp_list_and_purge_see_the_tree_orphans_of_the_fixture_base() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let area = f.path("tree/werk_tree");
    let id = "0123456789abcdef0123456789abcdef";
    let root = area.join(id);
    let private = area.join(format!("{id}.private"));
    for dir in [&area, &root, &private] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    for file in ["owner.lock", "canary", ".ww-fence"] {
        fs::write(root.join(file), b"").unwrap();
    }
    fs::write(private.join("scratch"), b"x").unwrap();
    let listed = f.json(&["tmp", "list", "--older-than-hours", "0", "--json"]);
    let paths: Vec<&str> = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    let root_text = fs::canonicalize(&root).unwrap();
    assert!(
        paths
            .iter()
            .any(|p| Path::new(p) == root_text || Path::new(p) == root),
        "the orphan is not listed: {listed}"
    );
    let purged = f.json(&["tmp", "purge", "--all", "--older-than-hours", "0", "--json"]);
    assert!(purged["errors"].as_array().unwrap().is_empty(), "{purged}");
    assert!(!root.exists() && !private.exists(), "{purged}");
    assert!(area.is_dir(), "the area stays");
}

#[cfg(target_os = "macos")]
#[test]
fn a_bad_tree_base_variable_is_an_error_that_names_it() {
    let f = Fixture::new();
    for value in ["relative/dir", "/no/such/folder/for/ww"] {
        let output = f
            .command()
            .env("WW_TEST_TREE_TEMP_DIR", value)
            .args(["tmp", "list", "--json"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("WW_TEST_TREE_TEMP_DIR"), "{value}: {text}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn active_process_working_directory_is_not_purged() {
    let f = Fixture::new();
    fs::create_dir(f.path("tmp/ww-active")).unwrap();
    let mut child = Command::new("sleep")
        .arg("30")
        .current_dir(f.path("tmp/ww-active"))
        .spawn()
        .unwrap();
    let output = f.output(&["tmp", "purge", "--all", "--older-than-hours", "0", "--json"]);
    let _ = child.kill();
    let _ = child.wait();
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["entries"][0]["blocked"]
            .as_str()
            .unwrap()
            .contains("process")
    );
    assert!(f.path("tmp/ww-active").exists());
}

/// A relative variable is ignored by the resolver, so a purge that depends on it fails with
/// `cleanup_path` and names it instead of acting on the default folder (design D-H3). The
/// variables are set on the spawned `ww` only.
#[cfg(unix)]
#[test]
fn cache_purge_refuses_a_relative_variable_and_names_it() {
    let f = Fixture::new();
    f.write("state/werk-worker/backups/old/ww", "backup");
    f.write("cache/pip/download", "cache");
    f.write("home/.cache/pip/download", "default cache");
    let refused = |variable: &str, args: &[&str]| {
        let output = f
            .command()
            .env(variable, "relative/dir")
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{variable} {args:?}");
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(
            text.contains("cleanup_path") && text.contains(variable),
            "{variable} {args:?}: {text}"
        );
    };
    // The shared caches of one scope and of all scopes, and the backups.
    refused(
        "XDG_CACHE_HOME",
        &["cache", "purge", "--all", "--kind", "shared"],
    );
    refused("XDG_CACHE_HOME", &["cache", "purge", "--all", "--shared"]);
    refused(
        "XDG_STATE_HOME",
        &["cache", "purge", "--all", "--kind", "backup"],
    );
    refused("XDG_STATE_HOME", &["cache", "purge", "--all"]);
    refused("HOME", &["cache", "purge", "--all", "--kind", "shared"]);
    // Nothing was removed, neither in the folder the variable names nor in the default one.
    for kept in [
        "state/werk-worker/backups/old/ww",
        "cache/pip/download",
        "home/.cache/pip/download",
    ] {
        assert!(f.path(kept).exists(), "{kept}");
    }
    assert!(!f.path("workspace/relative").exists());
    // An empty value is unset, not an error: the default folder is used.
    let output = f
        .command()
        .env("XDG_CACHE_HOME", "")
        .args(["cache", "purge", "--all", "--kind", "shared", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!f.path("home/.cache/pip").exists());
    assert!(f.path("cache/pip/download").exists());
}
