//! Shared fixtures of the review store tests: a temporary workspace next to an injected store
//! folder (nothing here touches the real state home).
use crate::core::Result;
use crate::runtime::launch_scan::LaunchPlan;
use crate::runtime::review_guard::{FinishReport, RunGuard, Settings, begin_blocking};
use crate::runtime::review_ops::{Listing, list_all};
use crate::runtime::review_store::Store;
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

pub struct Env {
    pub tmp: tempfile::TempDir,
    pub store_dir: PathBuf,
    pub root: PathBuf,
}

impl Env {
    pub fn new() -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("ws");
        std::fs::create_dir(&root).unwrap();
        Env {
            store_dir: base.join("state").join("sandbox-review"),
            root,
            tmp,
        }
    }

    pub fn base(&self) -> PathBuf {
        std::fs::canonicalize(self.tmp.path()).unwrap()
    }

    pub fn settings(&self) -> Settings {
        let mut settings = Settings::at(&self.store_dir);
        settings.hard_dirs = Some(Vec::new());
        settings
    }

    pub fn store(&self) -> Store {
        self.settings().open_store().unwrap()
    }

    /// The key the workspace has at its path now.
    pub fn key(&self) -> crate::runtime::review_store::Key {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(&self.root).unwrap();
        crate::runtime::review_store::Key::new(
            &self.root,
            crate::runtime::review_store::RootId {
                dev: meta.dev(),
                ino: meta.ino(),
            },
        )
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    pub fn file(&self, rel: &str, content: &str) {
        let path = self.path(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    pub fn dir(&self, rel: &str) {
        std::fs::create_dir_all(self.path(rel)).unwrap();
    }

    pub fn link(&self, rel: &str, target: &str) {
        let path = self.path(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(target, path).unwrap();
    }

    pub fn begin(&self, writable: bool, exclusive: bool) -> Result<(LaunchPlan, RunGuard)> {
        self.begin_at(&self.root, writable, exclusive)
    }

    pub fn begin_at(
        &self,
        root: &Path,
        writable: bool,
        exclusive: bool,
    ) -> Result<(LaunchPlan, RunGuard)> {
        let handle = std::fs::File::open(root).unwrap();
        begin_blocking(&self.settings(), handle.as_fd(), root, writable, exclusive)
    }

    /// The files of the store folder except the store lock.
    pub fn files(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(&self.store_dir) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != ".lock")
            .collect();
        names.sort();
        names
    }

    pub fn list(&self) -> Listing {
        list_all(&self.store()).unwrap()
    }
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// For tests that need a permission error from a real `chmod` (the scan's own errors): root is
/// not stopped by it, so the test says so on stderr and ends. Everything the review store reads
/// itself uses the errno seam instead and runs as root too.
pub fn skipped_as_root(test: &str) -> bool {
    let root = is_root();
    if root {
        eprintln!("SKIPPED {test}: a chmod does not stop root");
    }
    root
}

pub fn code<T>(result: Result<T>) -> String {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => error.code,
    }
}

pub fn message<T>(result: Result<T>) -> String {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => error.message,
    }
}

/// Puts a folder's permissions back when it goes out of scope, so the temp folder can go.
pub struct Restore(pub PathBuf);
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

pub fn finding_kinds(env: &Env) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = env
        .list()
        .workspaces
        .iter()
        .flat_map(|w| w.findings.iter().map(|f| (f.path.clone(), f.kind.clone())))
        .collect();
    out.sort();
    out
}

pub fn has(env: &Env, path: &str, kind: &str) -> bool {
    finding_kinds(env)
        .iter()
        .any(|(p, k)| p == path && k == kind)
}

pub fn run_with(env: &Env, setup: &str, during: impl FnOnce(&Env)) -> FinishReport {
    for rel in setup.split_whitespace() {
        if let Some(dir) = rel.strip_suffix('/') {
            env.dir(dir);
        } else {
            env.file(rel, "x");
        }
    }
    let (_, guard) = env.begin(true, false).unwrap();
    during(env);
    guard.finish_blocking()
}

/// The report of a run that found nothing and left nothing pending.
pub fn clean() -> FinishReport {
    FinishReport {
        notes: Vec::new(),
        new_findings: 0,
        open_findings: Some(0),
        check_pending: false,
        pending_why: None,
    }
}
