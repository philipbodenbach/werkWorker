//! Host CLI maintenance. Never exposed as an agent tool.
use clap::{Args, Subcommand, ValueEnum};
use fs2::FileExt;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File, Metadata},
    io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use werk_worker::{Result, WorkerError, user_dirs};

#[derive(Clone, Subcommand)]
pub enum TmpCommand {
    /// List owned WerkWorker entries in the system temporary directory.
    List {
        #[arg(long)]
        json: bool,
        /// Entries modified more recently remain protected (including descendants).
        #[arg(long, default_value_t = 24)]
        older_than_hours: u64,
    },
    /// Remove one listed ID or all eligible WerkWorker temporary entries.
    Purge {
        #[command(flatten)]
        selection: Selection,
        #[arg(long, default_value_t = 24)]
        older_than_hours: u64,
    },
    /// Print the system temporary directory; only WerkWorker entries are managed.
    Path,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Build,
    Backup,
    Shared,
    #[value(skip)]
    Temporary,
}

#[derive(Clone, Args)]
pub struct Scope {
    /// Restrict entries to build, backup or shared storage.
    #[arg(long, value_enum)]
    kind: Option<Kind>,
    /// Include shared package/GPU caches used by other projects (no model weights).
    #[arg(long)]
    shared: bool,
}

#[derive(Clone, Args)]
#[group(skip)]
pub struct Selection {
    /// Exact ID printed by list; paths and wildcards are not accepted.
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    id: Option<String>,
    /// Select all eligible entries in the requested scope.
    #[arg(long)]
    all: bool,
    /// Show what would be removed without deleting anything.
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Subcommand)]
pub enum CacheCommand {
    /// List target directories in --workspace and saved program backups.
    List {
        #[command(flatten)]
        scope: Scope,
        #[arg(long)]
        json: bool,
    },
    /// Remove one listed ID or all eligible entries in the selected scope.
    Purge {
        #[command(flatten)]
        selection: Selection,
        #[command(flatten)]
        scope: Scope,
    },
}

#[derive(Clone)]
struct Candidate {
    root: PathBuf,
    path: PathBuf,
    kind: Kind,
    /// An orphaned macOS process-tree job directory: removed with its private sibling under
    /// its owner lock, and never while a process still matches its fingerprint.
    tree_orphan: bool,
}

#[derive(Serialize)]
struct Entry {
    id: String,
    kind: Kind,
    path: PathBuf,
    files: u64,
    allocated_bytes: u64,
    size_complete: bool,
    blocked: Option<String>,
}

#[derive(Default, Serialize)]
struct Report {
    dry_run: bool,
    entries: Vec<Entry>,
    eligible_bytes: u64,
    removed: Vec<PathBuf>,
    errors: Vec<String>,
    /// Things that could not be listed (for example the process-tree job area); not an entry,
    /// but never silent.
    problems: Vec<String>,
}

pub fn temporary(command: &TmpCommand) -> Result<()> {
    let root = fs::canonicalize(std::env::temp_dir())?;
    if matches!(command, TmpCommand::Path) {
        println!("{}", root.display());
        return Ok(());
    }
    let mut candidates = temp_candidates(&root)?;
    let (orphans, problem) = tree_orphan_candidates();
    candidates.extend(orphans);
    let problems: Vec<String> = problem.into_iter().collect();
    match command {
        TmpCommand::List {
            json,
            older_than_hours,
        } => run(candidates, *older_than_hours, None, *json, &problems),
        TmpCommand::Purge {
            selection,
            older_than_hours,
        } => run(
            candidates,
            *older_than_hours,
            Some(selection),
            selection.json,
            &problems,
        ),
        TmpCommand::Path => unreachable!(),
    }
}

/// Name prefixes of WerkWorker entries in the system temporary directory.
/// `werk_process_` is left behind by macOS process runs that crashed.
const TEMP_PREFIXES: [&str; 6] = [
    "ww-",
    "ww_",
    "werk-worker-",
    "werkworker-",
    "werk_doctor_",
    "werk_process_",
];

fn temp_candidates(root: &Path) -> io::Result<Vec<Candidate>> {
    Ok(fs::read_dir(root)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|path| {
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_lowercase();
            TEMP_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        })
        .map(|path| Candidate {
            root: root.to_path_buf(),
            path,
            kind: Kind::Temporary,
            tree_orphan: false,
        })
        .collect())
}

/// The folder that holds the process-tree area (`<base>/werk_tree`): the one place `ww tmp` and
/// `ww sandbox` take their base from when they list, purge or remove tree orphans.
///
/// Only a build with feature `test-support` reads `WW_TEST_TREE_TEMP_DIR` (an absolute path to
/// an existing folder) in place of the user temporary folder, so tests never see the real area.
/// Without the feature the variable is never read, and the release build scripts check that the
/// string is absent from the binaries. `ww data` does not use this area.
#[cfg(target_os = "macos")]
pub fn tree_base() -> Result<PathBuf> {
    #[cfg(feature = "test-support")]
    if let Some(value) = std::env::var_os("WW_TEST_TREE_TEMP_DIR") {
        let path = PathBuf::from(&value);
        return if path.is_absolute() && path.is_dir() {
            Ok(path)
        } else {
            Err(WorkerError::new(
                "invalid_arguments",
                "WW_TEST_TREE_TEMP_DIR must be an absolute path to an existing folder",
            ))
        };
    }
    let area = werk_worker::runtime::macos_tree_area()?;
    area.parent().map(Path::to_path_buf).ok_or_else(|| {
        WorkerError::new(
            "sandbox_unavailable",
            "The user temporary directory is unavailable",
        )
    })
}

/// Orphaned macOS process-tree job directories (`<user temp dir>/werk_tree/<id>`): job
/// directories whose owner lock no live job holds. A directory whose lock is held is never
/// listed. Empty on other systems. A listing failure comes back as a problem text.
#[cfg(target_os = "macos")]
fn tree_orphan_candidates() -> (Vec<Candidate>, Option<String>) {
    match tree_base() {
        Ok(base) => tree_orphan_candidates_in(&base),
        Err(error) => (
            Vec::new(),
            Some(format!(
                "Process-tree job directories could not be located: {}",
                error.message
            )),
        ),
    }
}

/// [`tree_orphan_candidates`] under an explicit user temporary directory `base`.
#[cfg(target_os = "macos")]
fn tree_orphan_candidates_in(base: &Path) -> (Vec<Candidate>, Option<String>) {
    let area = base.join("werk_tree");
    match werk_worker::runtime::list_macos_tree_orphans_in(base) {
        Ok(orphans) => (
            orphans
                .into_iter()
                // A stray `<id>.private` is listed too; it has no processes.
                .map(|orphan| Candidate {
                    root: area.clone(),
                    path: orphan.path,
                    kind: Kind::Temporary,
                    tree_orphan: true,
                })
                .collect(),
            None,
        ),
        Err(error) => (
            Vec::new(),
            Some(format!(
                "Process-tree job directories in {} could not be listed: {}",
                area.display(),
                error.message
            )),
        ),
    }
}

#[cfg(not(target_os = "macos"))]
fn tree_orphan_candidates() -> (Vec<Candidate>, Option<String>) {
    (Vec::new(), None)
}

/// Why an orphan must stay: processes still match its fingerprint (end them with
/// `ww sandbox remove`).
#[cfg(target_os = "macos")]
fn tree_orphan_blocker(path: &Path) -> Option<String> {
    werk_worker::runtime::macos_tree_orphan_blocker(path)
}

#[cfg(not(target_os = "macos"))]
fn tree_orphan_blocker(_: &Path) -> Option<String> {
    None
}

/// Remove one orphan by literal path (lock re-checked, both directories).
#[cfg(target_os = "macos")]
fn remove_tree_orphan(path: &Path) -> io::Result<()> {
    // `<base>/werk_tree/<entry>`: the base is two levels up.
    let base = path
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other("Not a process-tree job directory"))?;
    let outcome = werk_worker::runtime::remove_macos_tree_orphan_in(base, path)
        .map_err(|error| io::Error::other(error.message))?;
    if outcome.removed {
        Ok(())
    } else {
        Err(io::Error::other(
            outcome.note.unwrap_or_else(|| "not removed".into()),
        ))
    }
}

#[cfg(not(target_os = "macos"))]
fn remove_tree_orphan(_: &Path) -> io::Result<()> {
    Err(io::Error::other("Not a process-tree job directory"))
}

/// Totals over a set of cleanup entries, for the `ww data list` overview.
#[derive(Default)]
pub struct Summary {
    pub items: u64,
    pub files: u64,
    pub bytes: u64,
    pub newest: Option<SystemTime>,
    /// Entries `ww tmp` / `ww cache` would currently refuse to remove.
    pub protected: u64,
}

fn summarize(candidates: Vec<Candidate>) -> Summary {
    let mut summary = Summary::default();
    for candidate in candidates {
        let (entry, usage) = inspect(&candidate, 0, &[]);
        summary.items += 1;
        summary.files += entry.files;
        summary.bytes = summary.bytes.saturating_add(entry.allocated_bytes);
        summary.newest = summary.newest.max(usage.newest);
        summary.protected += u64::from(entry.blocked.is_some());
    }
    summary
}

/// Read-only totals of the entries `ww tmp` manages in `root`.
pub fn summarize_temporary(root: &Path) -> Result<Summary> {
    let root = fs::canonicalize(root)?;
    Ok(summarize(temp_candidates(&root)?))
}

/// Read-only totals of the saved program versions `ww cache --kind backup` manages.
pub fn summarize_backups(state: &Path) -> Result<Summary> {
    let mut candidates = Vec::new();
    for suffix in ["werk-worker/backups", "werk-worker/binary-backups"] {
        add_children(state, suffix, Kind::Backup, &mut candidates)?;
    }
    Ok(summarize(candidates))
}

/// Stable entry ID shared by every listing of this path (`ww tmp list`, `ww data list`).
pub fn item_id(path: &Path) -> String {
    format!("{:x}", Sha256::digest(format!("{path:?}").as_bytes()))[..16].to_owned()
}

/// Size and age of one entry below `root`; never follows symbolic links. Entries that
/// cannot be inspected completely (links, special files, unreadable trees) are blocked.
pub struct Measured {
    pub files: u64,
    pub bytes: u64,
    pub newest: Option<SystemTime>,
    pub complete: bool,
    pub blocked: Option<String>,
}

pub fn measure_tree(root: &Path, path: &Path) -> Measured {
    let (entry, usage) = inspect(
        &Candidate {
            root: root.to_path_buf(),
            path: path.to_path_buf(),
            kind: Kind::Temporary,
            tree_orphan: false,
        },
        0,
        &[],
    );
    Measured {
        files: entry.files,
        bytes: entry.allocated_bytes,
        newest: usage.newest,
        complete: entry.size_complete,
        blocked: entry.blocked,
    }
}

/// Remove `path` (a file or a whole tree) after re-checking that no component below
/// `root` is a symbolic link or junction-like redirect.
pub fn remove_tree(root: &Path, path: &Path) -> io::Result<()> {
    let candidate = Candidate {
        root: root.to_path_buf(),
        path: path.to_path_buf(),
        kind: Kind::Temporary,
        tree_orphan: false,
    };
    safe_path(&candidate)?;
    if fs::symlink_metadata(path)?.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// Remove one plain file below `root` (the same path checks as [`remove_tree`]) and never a
/// directory: an entry that was swapped for a folder after it was listed stays untouched.
pub fn remove_file_only(root: &Path, path: &Path) -> io::Result<()> {
    #[allow(clippy::redundant_closure)] // the function item is not general over the lifetime
    remove_file_only_with(root, path, |path| fs::remove_file(path))
}

/// [`remove_file_only`] with the final delete chosen by the caller (it runs only after the
/// link, owner and folder checks).
pub fn remove_file_only_with(
    root: &Path,
    path: &Path,
    remove: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let candidate = Candidate {
        root: root.to_path_buf(),
        path: path.to_path_buf(),
        kind: Kind::Temporary,
        tree_orphan: false,
    };
    safe_path(&candidate)?;
    if fs::symlink_metadata(path)?.is_dir() {
        return Err(io::Error::other(
            "it is a folder now, not the file that was listed; nothing was removed",
        ));
    }
    remove(path)
}

pub fn cache(command: &CacheCommand, workspace: &Path) -> Result<()> {
    let (scope, selection, json) = match command {
        CacheCommand::List { scope, json } => (scope, None, *json),
        CacheCommand::Purge { scope, selection } => (scope, Some(selection), selection.json),
    };
    let mut candidates = Vec::new();
    if scope.kind.is_none() || scope.kind == Some(Kind::Build) {
        let workspace = fs::canonicalize(workspace)?;
        if workspace.join("Cargo.toml").is_file() {
            discover_builds(&workspace, &workspace, 0, &mut candidates)?;
        }
    }
    if scope.kind.is_none() || scope.kind == Some(Kind::Backup) {
        // A relative `XDG_STATE_HOME` or `HOME` is ignored by the resolver; a command that
        // deletes refuses it instead of acting on the default folder (design D-H3).
        let state = user_dirs::state_home();
        user_dirs::refuse_ignored(&state.ignored)?;
        let state = state_home()?;
        for suffix in ["werk-worker/backups", "werk-worker/binary-backups"] {
            add_children(&state, suffix, Kind::Backup, &mut candidates)?;
        }
    }
    if scope.shared || scope.kind == Some(Kind::Shared) {
        let (home, cache) = (user_dirs::home(), user_dirs::cache_home());
        let mut ignored = home.ignored.clone();
        user_dirs::merge_ignored(&mut ignored, &cache.ignored);
        user_dirs::refuse_ignored(&ignored)?;
        let home = user_home()?;
        let cache = cache.path.unwrap_or_else(|| home.join(".cache"));
        let cargo = env_path("CARGO_HOME").unwrap_or_else(|| home.join(".cargo"));
        for (root, suffix) in [
            (&cache, "pip"),
            (&cache, "uv"),
            (&cache, "pipenv"),
            (&cache, "vllm"),
            (&home, ".npm/_cacache"),
            (&home, ".nv/ComputeCache"),
            (&home, ".triton/cache"),
            (&cargo, "registry/cache"),
            (&cargo, "registry/src"),
            (&cargo, "registry/index"),
        ] {
            add(root, suffix, Kind::Shared, &mut candidates)?;
        }
    }
    if let Some(kind) = scope.kind {
        candidates.retain(|candidate| candidate.kind == kind);
    }
    run(candidates, 0, selection, json, &[])
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn user_home() -> Result<PathBuf> {
    user_dirs::home()
        .path
        .ok_or_else(|| WorkerError::new("cleanup_home", "User home directory is not configured"))
}

pub(crate) use crate::protected_paths::state_home;

fn add(root: &Path, suffix: &str, kind: Kind, out: &mut Vec<Candidate>) -> Result<()> {
    if !root.is_absolute() {
        return Err(WorkerError::new(
            "cleanup_path",
            "Cleanup roots must be absolute paths",
        ));
    }
    if !root.exists() {
        return Ok(());
    }
    let root = fs::canonicalize(root)?;
    let path = root.join(suffix);
    match fs::symlink_metadata(&path) {
        Ok(_) => out.push(Candidate {
            root,
            path,
            kind,
            tree_orphan: false,
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn add_children(root: &Path, suffix: &str, kind: Kind, out: &mut Vec<Candidate>) -> Result<()> {
    let mut parents = Vec::new();
    add(root, suffix, kind, &mut parents)?;
    for parent in parents {
        // Never traverse a redirected backup directory.
        if safe_path(&parent).is_err() {
            out.push(parent);
            continue;
        }
        for child in fs::read_dir(&parent.path)? {
            out.push(Candidate {
                path: child?.path(),
                ..parent.clone()
            });
        }
    }
    Ok(())
}

fn discover_builds(
    root: &Path,
    directory: &Path,
    depth: usize,
    out: &mut Vec<Candidate>,
) -> Result<()> {
    if directory.join("Cargo.toml").is_file() {
        let manifest: toml::Value =
            toml::from_str(&fs::read_to_string(directory.join("Cargo.toml"))?)
                .map_err(|error| WorkerError::new("cleanup_manifest", error.to_string()))?;
        if manifest.get("package").is_some() || manifest.get("workspace").is_some() {
            let suffix = directory.strip_prefix(root).unwrap().join("target");
            add(root, &suffix.to_string_lossy(), Kind::Build, out)?;
        }
    }
    if depth >= 4 {
        return Ok(());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') || matches!(name.as_ref(), "target" | "node_modules" | "vendor") {
            continue;
        }
        if entry.file_type()?.is_dir() {
            discover_builds(root, &entry.path(), depth + 1, out)?;
        }
    }
    Ok(())
}

fn safe_path(candidate: &Candidate) -> io::Result<()> {
    let relative = candidate
        .path
        .strip_prefix(&candidate.root)
        .map_err(|_| io::Error::other("Path is outside its cleanup root"))?;
    if relative.as_os_str().is_empty() {
        return Err(io::Error::other("Cannot delete a cleanup root"));
    }
    let mut path = candidate.root.clone();
    for component in relative.components() {
        if !matches!(component, std::path::Component::Normal(_)) {
            return Err(io::Error::other("Invalid cleanup path"));
        }
        path.push(component);
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(io::Error::other("Symbolic links are protected"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != unsafe { libc::geteuid() } {
                return Err(io::Error::other("Entry belongs to another user"));
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Usage {
    files: u64,
    bytes: u64,
    newest: Option<SystemTime>,
    seen: HashSet<(u64, u64)>,
    locks: Vec<File>,
    blocked: Option<String>,
}

fn measure(path: &Path, usage: &mut Usage) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    usage.newest = usage.newest.max(Some(metadata.modified()?));
    if metadata.is_file() {
        usage.files += 1;
    }
    usage.bytes = usage
        .bytes
        .saturating_add(allocated(&metadata, &mut usage.seen));
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.is_file()
        && path
            .file_name()
            .is_some_and(|name| name == ".cargo-lock" || name == ".package-cache")
    {
        let file = File::open(path)?;
        if file.try_lock_exclusive().is_ok() {
            usage.locks.push(file);
        } else {
            // Listing sizes remains useful during a build; never purge the tree.
            usage.blocked = Some("Cargo is using this directory".into());
        }
    }
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            measure(&entry?.path(), usage)?;
        }
    } else if !metadata.is_file() {
        return Err(io::Error::other("Special files are protected"));
    }
    Ok(())
}

fn allocated(metadata: &Metadata, seen: &mut HashSet<(u64, u64)>) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if seen.insert((metadata.dev(), metadata.ino())) {
            metadata.blocks().saturating_mul(512)
        } else {
            0
        }
    }
    #[cfg(not(unix))]
    {
        let _ = seen;
        metadata.len()
    }
}

/// Best-effort Linux process snapshot: never read process environments or file contents.
#[cfg(target_os = "linux")]
fn active_paths() -> Vec<(PathBuf, u32)> {
    let mut paths = Vec::new();
    if let Ok(processes) = fs::read_dir("/proc") {
        use std::os::unix::fs::MetadataExt;
        for process in processes.flatten() {
            let Ok(pid) = process.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid == std::process::id()
                || process
                    .metadata()
                    .map_or(true, |m| m.uid() != unsafe { libc::geteuid() })
            {
                continue;
            }
            for name in ["exe", "cwd"] {
                if let Ok(path) = fs::read_link(process.path().join(name)) {
                    paths.push((path, pid));
                }
            }
            if let Ok(fds) = fs::read_dir(process.path().join("fd")) {
                for fd in fds.flatten() {
                    if let Ok(path) = fs::read_link(fd.path()) {
                        paths.push((path, pid));
                    }
                }
            }
        }
    }
    paths
}

#[cfg(not(target_os = "linux"))]
fn active_paths() -> Vec<(PathBuf, u32)> {
    Vec::new()
}

/// `<id>.private` next to the job directory `<id>`; none for a stray `.private` entry itself.
fn private_sibling(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    (!name.ends_with(".private")).then(|| path.with_file_name(format!("{name}.private")))
}

fn inspect(candidate: &Candidate, hours: u64, active: &[(PathBuf, u32)]) -> (Entry, Usage) {
    let id = format!(
        "{:x}",
        Sha256::digest(format!("{:?}", candidate.path).as_bytes())
    )[..16]
        .to_owned();
    let mut usage = Usage::default();
    let mut measured = safe_path(candidate).and_then(|()| measure(&candidate.path, &mut usage));
    if measured.is_ok()
        && candidate.tree_orphan
        && let Some(sibling) = private_sibling(&candidate.path)
    {
        // The `.private` directory goes with the job directory: its size counts, and the age
        // is the newer of both.
        let sibling = Candidate {
            path: sibling,
            ..candidate.clone()
        };
        measured = match fs::symlink_metadata(&sibling.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => safe_path(&sibling).and_then(|()| measure(&sibling.path, &mut usage)),
        };
    }
    let size_complete = measured.is_ok();
    let mut blocked = measured
        .err()
        .map(|e| e.to_string())
        .or_else(|| usage.blocked.clone());
    if blocked.is_none()
        && hours > 0
        && usage.newest.is_some_and(|time| {
            SystemTime::now().duration_since(time).unwrap_or_default()
                < Duration::from_secs(hours.saturating_mul(3600))
        })
    {
        blocked = Some(format!("Modified within the last {hours} hours"));
    }
    if blocked.is_none() && candidate.tree_orphan {
        blocked = tree_orphan_blocker(&candidate.path);
    }
    if blocked.is_none()
        && let Some((_, pid)) = active
            .iter()
            .find(|(path, _)| path.starts_with(&candidate.path))
    {
        blocked = Some(format!("In use by process {pid}"));
    }
    (
        Entry {
            id,
            kind: candidate.kind,
            path: candidate.path.clone(),
            files: usage.files,
            allocated_bytes: usage.bytes,
            size_complete,
            blocked,
        },
        usage,
    )
}

fn run(
    mut candidates: Vec<Candidate>,
    hours: u64,
    selection: Option<&Selection>,
    json: bool,
    problems: &[String],
) -> Result<()> {
    candidates.sort_by(|a, b| a.path.cmp(&b.path));
    candidates.dedup_by(|a, b| a.path == b.path);
    let active = active_paths();
    let mut report = Report {
        dry_run: selection.is_some_and(|s| s.dry_run),
        problems: problems.to_vec(),
        ..Default::default()
    };
    let mut selected = false;
    for candidate in candidates {
        let (mut entry, _locks) = inspect(&candidate, hours, &active);
        if let Some(selection) = selection {
            if !selection.all && selection.id.as_deref() != Some(&entry.id) {
                continue;
            }
            selected = true;
            if entry.blocked.is_none() && !selection.dry_run {
                // Recheck roots immediately before removal. remove_dir_all does not follow child links.
                let removed = safe_path(&candidate).and_then(|()| {
                    if candidate.tree_orphan {
                        remove_tree_orphan(&candidate.path)
                    } else if fs::symlink_metadata(&candidate.path)?.is_dir() {
                        fs::remove_dir_all(&candidate.path)
                    } else {
                        fs::remove_file(&candidate.path)
                    }
                });
                match removed {
                    Ok(()) => report.removed.push(candidate.path.clone()),
                    Err(error) => {
                        let message = format!("{}: {error}", candidate.path.display());
                        entry.blocked = Some(message.clone());
                        report.errors.push(message);
                    }
                }
            }
        }
        if entry.blocked.is_none() {
            report.eligible_bytes = report.eligible_bytes.saturating_add(entry.allocated_bytes);
        }
        report.entries.push(entry);
    }
    if selection.is_some_and(|s| s.id.is_some()) && !selected {
        return Err(WorkerError::new(
            "cleanup_not_found",
            "Unknown ID in this scope; run list with the same options first",
        ));
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for entry in &report.entries {
            let kind = match entry.kind {
                Kind::Temporary => "tmp",
                Kind::Build => "build",
                Kind::Backup => "backup",
                Kind::Shared => "shared",
            };
            println!(
                "{}  {:6}  {:>9.1} MiB  {:>7} files  {}\n  {}",
                entry.id,
                kind,
                entry.allocated_bytes as f64 / 1048576.0,
                entry.files,
                entry.path.display(),
                entry.blocked.as_deref().unwrap_or(if selection.is_none() {
                    "eligible"
                } else if report.dry_run {
                    "would remove"
                } else {
                    "removed"
                })
            );
            if !entry.size_complete {
                println!("  Size is incomplete: this entry could not be fully inspected.");
            }
        }
        for problem in &report.problems {
            println!("PROBLEM: {problem}");
        }
        println!(
            "{} entries; {:.1} MiB eligible; {} removed{}",
            report.entries.len(),
            report.eligible_bytes as f64 / 1048576.0,
            report.removed.len(),
            if report.dry_run { " (dry run)" } else { "" }
        );
        if selection.is_none() {
            println!(
                "Purge requires an ID or --all. Use --dry-run to preview. Sizes count allocated storage; hard links can reduce reclaimed space."
            );
        }
    }
    if !report.errors.is_empty()
        || (selection.is_some_and(|s| s.id.is_some())
            && report.entries.iter().any(|e| e.blocked.is_some()))
    {
        return Err(WorkerError::new(
            "cleanup_blocked",
            "Selected entries could not be removed; see the report",
        ));
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tree_tests {
    use super::*;
    use std::os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        io::AsRawFd,
    };

    fn base() -> tempfile::TempDir {
        let dir = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn orphan(base: &Path) -> PathBuf {
        let area = base.join("werk_tree");
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&area)
            .unwrap();
        let id = uuid::Uuid::new_v4().simple().to_string();
        let root = area.join(&id);
        for dir in [root.clone(), area.join(format!("{id}.private"))] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        for file in ["owner.lock", "canary", ".ww-fence"] {
            fs::write(root.join(file), b"").unwrap();
        }
        root
    }

    fn select_all(dry_run: bool) -> Selection {
        Selection {
            id: None,
            all: true,
            dry_run,
            json: true,
        }
    }

    #[test]
    fn tmp_lists_and_purges_tree_orphans_but_never_a_live_job() {
        if !werk_worker::runtime::macos_membership_available() {
            return;
        }
        let base = base();
        let orphan_dir = orphan(base.path());
        let orphan_private = PathBuf::from(format!("{}.private", orphan_dir.display()));
        let live = orphan(base.path());
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(live.join("owner.lock"))
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let (candidates, problem) = tree_orphan_candidates_in(base.path());
        assert!(problem.is_none());
        assert_eq!(
            candidates.iter().map(|c| &c.path).collect::<Vec<_>>(),
            vec![&orphan_dir]
        );
        // Listing and a dry run delete nothing.
        run(candidates.clone(), 0, None, true, &[]).unwrap();
        run(candidates.clone(), 0, Some(&select_all(true)), true, &[]).unwrap();
        assert!(orphan_dir.exists() && orphan_private.exists());
        run(candidates, 0, Some(&select_all(false)), true, &[]).unwrap();
        assert!(!orphan_dir.exists() && !orphan_private.exists());
        assert!(live.exists(), "a held lock is never touched");
    }

    #[test]
    fn a_listing_error_is_a_visible_problem_not_silence() {
        let base = base();
        let area = base.path().join("werk_tree");
        fs::DirBuilder::new().mode(0o755).create(&area).unwrap();
        fs::set_permissions(&area, fs::Permissions::from_mode(0o755)).unwrap();
        let (candidates, problem) = tree_orphan_candidates_in(base.path());
        assert!(candidates.is_empty());
        let problem = problem.expect("a werk_tree that is not 0700 must be reported");
        assert!(problem.contains("could not be listed"), "{problem}");
    }

    #[test]
    fn the_private_sibling_counts_for_size_and_age() {
        let base = base();
        let orphan_dir = orphan(base.path());
        let private = PathBuf::from(format!("{}.private", orphan_dir.display()));
        fs::write(private.join("scratch"), vec![7u8; 100_000]).unwrap();
        let (candidates, _) = tree_orphan_candidates_in(base.path());
        let (entry, _usage) = inspect(&candidates[0], 0, &[]);
        assert!(entry.size_complete);
        assert!(
            entry.allocated_bytes >= 100_000,
            "the .private size must be counted: {}",
            entry.allocated_bytes
        );
        assert!(entry.files >= 4, "{}", entry.files);
    }
}
