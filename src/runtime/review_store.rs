//! The review store of the macOS and Linux sandboxes (design P, section 5, 10.4 and 11): the
//! files under `<state home>/werk-worker/sandbox-review/` that carry what the post-run check
//! found (findings), what the sandbox owns (secret files it made inside dependency trees) and
//! the baselines of the runs that are open.
//!
//! Layout (all names are relative to one folder descriptor; nothing is looked up by path twice):
//! - `.lock`: the store-wide lock. Every read-modify-write of the store runs under
//!   `flock(.lock, LOCK_EX)` (and, inside one process, under a mutex), in short sections (the
//!   walks run outside), never waiting for a run file lock while holding it.
//! - `<key>.json`: the record of one workspace ([`Record`]).
//! - `<key>.run-<uuid>.json`: the baseline of one open run ([`RunFile`]); the launching process
//!   holds an exclusive `flock` on it for the whole run, so an unlocked one is an orphan (a run
//!   whose check never happened, or one whose check could not complete: a pending check).
//! - `<key>.tmp-<uuid>`: temporary names of files that are being written.
//!
//! `<key>` is the first 32 hex digits of sha256(canonical root path bytes), then `-<dev>-<ino>`
//! of the root. Records and run files belong to the root identity: they are found, merged,
//! moved and processed by the identity part only (design 11.2). A file with the same path hash
//! and another identity is the data of another folder at that path: it is never touched, and
//! it blocks the new folder with a pointer finding until that is accepted.
//!
//! Every file is created `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` with mode 0600 and is only
//! replaced by rename after fsync (and an fsync of the folder). A file that cannot be read back
//! is never overwritten silently: it counts as one finding `.` until it is reviewed.
//!
//! All functions block; async callers go through `spawn_blocking` (see `review_guard`).
use crate::core::{Result, WorkerError};
use crate::protected_paths::Class;
use crate::runtime::launch_scan::{
    LaunchPlan, OwnedRecord, Stat, cname, effective_uid, fstat, fstatat, list,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::any::Any;
use std::collections::HashMap;
use std::fmt::Display;
use std::io::{BufReader, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The schema of every file of the store.
pub const SCHEMA: u32 = 1;
/// A workspace record holds at most this many bytes.
pub const MAX_RECORD_BYTES: u64 = 1 << 20;
/// A run file holds a launch plan (up to 4,000 objects); it is bounded by the scan limits.
pub const MAX_RUN_BYTES: u64 = 16 << 20;
/// Findings kept per workspace, plus one summary finding.
pub const MAX_FINDINGS: usize = 1_000;
/// Owned records kept per workspace; beyond it nothing is recorded (the file stays protected).
pub const MAX_OWNED: usize = 4_000;
/// Keys of other folders a record may have acknowledged; the oldest go first.
pub const MAX_ACKNOWLEDGED: usize = 64;
/// Paths of an earlier folder's findings named in a pointer finding.
pub const MAX_POINTER_PATHS: usize = 20;
/// How long a store lock may be waited for.
pub const LOCK_WAIT: Duration = Duration::from_secs(30);

// Kinds of the findings the post-run check makes (the pre-run kinds are the names of
// `FindingKind`).
pub const KIND_NEW: &str = "new";
pub const KIND_REPLACED: &str = "replaced";
pub const KIND_CHANGED: &str = "changed";
pub const KIND_MISSING: &str = "missing or unreachable";
/// The finding of a record file that cannot be read (path `.`).
pub const KIND_INCOMPLETE: &str = "check incomplete";
pub const KIND_SUMMARY: &str = "summary";
/// The pointer finding: another folder with open data was at this path (design 11.2).
pub const KIND_EARLIER: &str = "earlier folder";
pub const REASON_UNREADABLE: &str = "review store record unreadable";

/// Test seam: called at named points; a returned text makes that point fail (where the point
/// can fail at all).
#[cfg(test)]
pub type HookFn = dyn Fn(&str) -> Option<String> + Send + Sync;

#[cfg(test)]
#[derive(Clone)]
pub struct Hook(pub std::sync::Arc<HookFn>);

#[cfg(test)]
impl std::fmt::Debug for Hook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hook")
    }
}

/// Test seam of the file system errors (design 14.3 item 4): a test names a point and an errno,
/// and the code under test fails there with it, as root and as a user alike (a `chmod` does not
/// stop root). Points: `open:<file>` and `read:<file>` (files of the store), `lstat:<path>` and
/// `open_folder:<path>` (workspace folders), `fstat:<file>` (the `fstat` of an open file of the
/// store). The seam is per thread and ends with its guard.
#[cfg(test)]
pub(crate) mod seam {
    use std::cell::RefCell;

    struct Entry {
        point: String,
        errno: i32,
    }

    thread_local! {
        static POINTS: RefCell<Vec<Entry>> = const { RefCell::new(Vec::new()) };
        static PARSED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Notes that a workspace was walked (`Settings::scan`).
    pub fn walked() {
        WALKS.with(|w| w.set(w.get() + 1));
    }

    /// The walks on this thread since the last call.
    pub fn take_walks() -> usize {
        WALKS.with(|w| w.replace(0))
    }

    /// Notes that the file `name` of the store was parsed.
    pub fn parsed(name: &str) {
        PARSED.with(|p| p.borrow_mut().push(name.to_owned()));
    }

    /// The names parsed on this thread since the last call.
    pub fn take_parsed() -> Vec<String> {
        PARSED.with(|p| std::mem::take(&mut *p.borrow_mut()))
    }

    /// Keeps one injected error until it is dropped.
    pub struct Injected(String);

    pub fn inject(point: impl Into<String>, errno: i32) -> Injected {
        let point = point.into();
        POINTS.with(|p| {
            p.borrow_mut().push(Entry {
                point: point.clone(),
                errno,
            });
        });
        Injected(point)
    }

    impl Drop for Injected {
        fn drop(&mut self) {
            POINTS.with(|p| p.borrow_mut().retain(|e| e.point != self.0));
        }
    }

    pub fn errno(point: &str) -> Option<i32> {
        POINTS.with(|p| {
            p.borrow()
                .iter()
                .find(|e| e.point == point)
                .map(|e| e.errno)
        })
    }
}

/// The errno a test injected at `point`; always `None` outside tests.
#[cfg(test)]
fn injected(point: &str) -> Option<i32> {
    seam::errno(point)
}

#[cfg(not(test))]
fn injected(_point: &str) -> Option<i32> {
    None
}

/// Whether an error means "this file is broken or not ours to read" (design 14.3 item 4): a
/// permission error. Every other error of the file system is the store's, and a refusal.
fn is_permission(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::EACCES | libc::EPERM))
}

/// Whether `mode` is that of an ordinary file.
// u16 on macOS, u32 on Linux
#[allow(clippy::unnecessary_cast)]
fn is_regular(mode: u32) -> bool {
    mode & libc::S_IFMT as u32 == libc::S_IFREG as u32
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The identity of a workspace root folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RootId {
    pub dev: u64,
    pub ino: u64,
}

impl RootId {
    pub fn of(stat: &Stat) -> Self {
        Self {
            dev: stat.dev,
            ino: stat.ino,
        }
    }
}

/// One finding of the store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFinding {
    /// Workspace-relative, `/`-separated; `.` is the workspace itself.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<Class>,
    pub kind: String,
    pub reason: String,
    /// Unix seconds.
    pub found_at: u64,
    /// For a pointer finding: the key of the other folder it points at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earlier: Option<String>,
}

/// The record of one workspace (`<key>.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub schema: u32,
    /// The canonical path at the last update.
    pub workspace: String,
    pub root: RootId,
    pub findings: Vec<StoredFinding>,
    pub owned: Vec<OwnedRecord>,
    /// Keys of other folders (at the same path) whose pointer finding was accepted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acknowledged: Vec<String>,
}

impl Record {
    pub fn new(workspace: &str, root: RootId) -> Self {
        Self {
            schema: SCHEMA,
            workspace: workspace.to_owned(),
            root,
            findings: Vec::new(),
            owned: Vec::new(),
            acknowledged: Vec::new(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty() && self.owned.is_empty() && self.acknowledged.is_empty()
    }

    /// Records that the pointer to another folder was accepted (at most
    /// [`MAX_ACKNOWLEDGED`] keys, the oldest dropped first). Returns whether anything changed.
    pub fn acknowledge(&mut self, key_text: &str) -> bool {
        if self.acknowledged.iter().any(|k| k == key_text) {
            return false;
        }
        self.acknowledged.push(key_text.to_owned());
        if self.acknowledged.len() > MAX_ACKNOWLEDGED {
            self.acknowledged.remove(0);
        }
        true
    }
}

/// The baseline of one open run (`<key>.run-<uuid>.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunFile {
    pub schema: u32,
    pub workspace: String,
    pub root: RootId,
    pub pid: u32,
    pub writable: bool,
    /// The run asked for exclusive use of the workspace (design 11.4).
    #[serde(default)]
    pub exclusive: bool,
    pub started_at: u64,
    /// The owned records the baseline walk used.
    pub owned: Vec<OwnedRecord>,
    pub plan: LaunchPlan,
    /// Processes of the run that can outlive the launching process (the supervisor and the
    /// payload child of the macOS single-process backend), recorded while the run is under way.
    /// Absent in older files and while nothing is recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<ProcStamp>,
}

/// A process by pid and by a stamp that a reused pid does not share: the unique id of the
/// process on macOS, its start time on Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStamp {
    pub pid: i32,
    pub unique_id: u64,
}

impl ProcStamp {
    /// The stamp of a process that exists now (`None`: it does not, or it cannot be read).
    pub fn of(pid: i32) -> Option<Self> {
        process_stamp(pid).map(|unique_id| Self { pid, unique_id })
    }

    /// Whether that very process exists: the pid is in use and carries the same stamp.
    pub fn alive(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            // A zombie or a dead process has ended, and a namespace init that is a zombie has
            // taken its namespace with it (design 16.5, as `linux_init::running`).
            std::fs::read_to_string(format!("/proc/{}/stat", self.pid))
                .ok()
                .and_then(|text| parse_proc_stat(&text))
                .is_some_and(|(state, start)| {
                    start == self.unique_id && state != 'Z' && state != 'X'
                })
        }
        #[cfg(not(target_os = "linux"))]
        {
            process_stamp(self.pid) == Some(self.unique_id)
        }
    }
}

/// The state letter (field 3) and the start time (field 22, in clock ticks since boot) of a
/// `/proc/<pid>/stat` line.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat(text: &str) -> Option<(char, u64)> {
    // The command name is in parentheses and may hold anything; the fields follow the last `)`.
    let rest = &text[text.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // Field 3 is `state`, field 22 the start time: 19 more fields after the state.
    let start = fields.nth(18)?.parse().ok()?;
    Some((state, start))
}

#[cfg(target_os = "macos")]
fn process_stamp(pid: i32) -> Option<u64> {
    crate::runtime::macos_tree_supervisor::unique_id(pid)
}

/// The start time (field 22 of `/proc/<pid>/stat`, in clock ticks since boot).
#[cfg(target_os = "linux")]
fn process_stamp(pid: i32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat(&text).map(|(_, start)| start)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn process_stamp(_pid: i32) -> Option<u64> {
    None
}

/// A stored path is `.` or non-empty components without `.`, `..` or an empty component.
pub fn stored_path_ok(path: &str) -> bool {
    path == "."
        || (!path.is_empty()
            && !path.contains('\0')
            && path
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."))
}

/// The start of a record or a run file: which folder it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub schema: u32,
    pub workspace: String,
    pub root: RootId,
}

/// What reading one file gave, with its head when the content could be parsed at all (also
/// when it is damaged or has another schema, so the folder it names is known).
#[derive(Debug)]
pub struct Cached<T> {
    pub loaded: Loaded<T>,
    pub head: Option<Head>,
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// The first fields of a record or a run file, for a file whose other content does not parse.
#[derive(Deserialize)]
struct HeadWire {
    schema: u32,
    workspace: String,
    root: RootId,
}

/// The reason of a file that is not valid JSON of its kind.
const NOT_VALID: &str = "it is not valid";

/// A file of the store that is checked after it is parsed.
trait Stored: DeserializeOwned + Clone + Send + Sync + 'static {
    fn schema(&self) -> u32;
    /// Where the folder of the file is, as far as the file says (design 12.6).
    fn head(&self) -> Head;
    /// Why the content is damaged (a path that could leave the workspace), if it is.
    fn damaged(&self) -> Option<String>;
}

fn first_bad<'a>(mut paths: impl Iterator<Item = &'a str>) -> Option<String> {
    paths
        .find(|p| !stored_path_ok(p))
        .map(|p| format!("it holds a path that cannot be right ({p:?})"))
}

impl Stored for Record {
    fn schema(&self) -> u32 {
        self.schema
    }
    fn head(&self) -> Head {
        Head {
            schema: self.schema,
            workspace: self.workspace.clone(),
            root: self.root,
        }
    }
    fn damaged(&self) -> Option<String> {
        first_bad(
            self.findings
                .iter()
                .map(|f| f.path.as_str())
                .chain(self.owned.iter().map(|o| o.path.as_str())),
        )
    }
}

impl Stored for RunFile {
    fn schema(&self) -> u32 {
        self.schema
    }
    fn head(&self) -> Head {
        Head {
            schema: self.schema,
            workspace: self.workspace.clone(),
            root: self.root,
        }
    }
    fn damaged(&self) -> Option<String> {
        let plan = &self.plan;
        first_bad(
            plan.objects
                .iter()
                .chain(&plan.extra_repository)
                .chain(&plan.secret_link_targets)
                .map(|o| o.path.as_str())
                .chain(plan.ancestors.iter().map(|a| a.path.as_str()))
                .chain(self.owned.iter().map(|o| o.path.as_str())),
        )
    }
}

/// Opens the folder at `path` (not following a link at the last component).
pub fn open_folder(path: &str) -> std::io::Result<OwnedFd> {
    if let Some(errno) = injected(&format!("open_folder:{path}")) {
        return Err(std::io::Error::from_raw_os_error(errno));
    }
    let c = cname(path.as_bytes())?;
    // SAFETY: `c` is NUL-terminated; the result is checked.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `open` returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The folder of a record or run file, opened for a second look: the descriptor, or why the
/// workspace cannot be looked at (design 12.2: "not at its recorded path" is said only for a
/// folder that is gone).
pub enum Folder {
    Open(OwnedFd),
    Unavailable(String),
}

pub fn open_place(workspace: &str, root: RootId) -> Folder {
    let gone = "the workspace is not at its recorded path any more, or another folder is there";
    match locate(workspace, root) {
        Place::Gone => Folder::Unavailable(gone.to_owned()),
        Place::Unknown(why) => Folder::Unavailable(format!(
            "the path of the workspace cannot be examined ({why})"
        )),
        Place::Here => match open_folder(workspace) {
            Err(e) => Folder::Unavailable(format!(
                "the workspace is at its recorded path but cannot be opened ({e})"
            )),
            Ok(fd) => match fstat(fd.as_raw_fd()) {
                Ok(stat) if RootId::of(&stat) == root => Folder::Open(fd),
                Ok(_) => Folder::Unavailable(gone.to_owned()),
                Err(e) => Folder::Unavailable(format!(
                    "the workspace is at its recorded path but cannot be examined ({e})"
                )),
            },
        },
    }
}

/// Where the folder of a record or a run file is now, by `lstat` of its recorded path (the last
/// component is not followed; design 12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// Missing, not a folder, or another folder (another device and inode).
    Gone,
    /// The same identity, a folder.
    Here,
    /// Any other error of `lstat`, named.
    Unknown(String),
}

pub fn locate(path: &str, root: RootId) -> Place {
    let looked = match injected(&format!("lstat:{path}")) {
        Some(errno) => Err(std::io::Error::from_raw_os_error(errno)),
        None => std::fs::symlink_metadata(path),
    };
    match looked {
        Ok(meta) if meta.is_dir() && (meta.dev(), meta.ino()) == (root.dev, root.ino) => {
            Place::Here
        }
        Ok(_) => Place::Gone,
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => Place::Gone,
        Err(e) => Place::Unknown(e.to_string()),
    }
}

// ---------------------------------------------------------------------------------------
// Keys and names

/// The key of a workspace: path hash and root identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    /// 32 lower-case hex digits.
    pub hash: String,
    pub root: RootId,
}

impl Key {
    pub fn new(root_path: &Path, root: RootId) -> Self {
        let digest = Sha256::digest(root_path.as_os_str().as_bytes());
        let hash: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
        Self { hash, root }
    }

    pub fn text(&self) -> String {
        format!("{}-{}-{}", self.hash, self.root.dev, self.root.ino)
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.splitn(3, '-');
        let hash = parts.next()?;
        let dev = parts.next()?;
        let ino = parts.next()?;
        if hash.len() != 32 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        Some(Self {
            hash: hash.to_owned(),
            root: RootId {
                dev: dev.parse().ok()?,
                ino: ino.parse().ok()?,
            },
        })
    }

    /// Whether a file of the store with this key belongs to the same folder: the same root
    /// identity, under any path. Only these files are merged, moved and processed.
    pub fn same_identity(&self, other: &Key) -> bool {
        self.root == other.root
    }

    /// Whether the key names another folder that was at the same path (the same path hash,
    /// another identity). Its data is never touched (design 11.2).
    pub fn same_path_other_folder(&self, other: &Key) -> bool {
        self.hash == other.hash && self.root != other.root
    }

    pub fn record_name(&self) -> String {
        format!("{}.json", self.text())
    }

    pub fn run_name(&self, id: &str) -> String {
        format!("{}.run-{id}.json", self.text())
    }

    pub fn temp_name(&self, id: &str) -> String {
        format!("{}.tmp-{id}", self.text())
    }

    /// The claim file of the run file `run-<id>` (design 12.1).
    pub fn claim_name(&self, id: &str) -> String {
        format!("{}.claim-{id}", self.text())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameKind {
    Record,
    Run,
    Temp,
    /// An empty file that is `flock`ed while a run file is claimed (design 12.1).
    Claim,
}

/// A file name of the store, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub name: String,
    pub key: Key,
    pub kind: NameKind,
}

pub fn parse_name(name: &str) -> Option<Parsed> {
    let (key_text, rest) = name.split_once('.')?;
    let key = Key::parse(key_text)?;
    let kind = if rest == "json" {
        NameKind::Record
    } else if rest.strip_prefix("run-").is_some_and(|r| {
        r.strip_suffix(".json")
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
    }) {
        NameKind::Run
    } else if rest
        .strip_prefix("tmp-")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        NameKind::Temp
    } else if rest
        .strip_prefix("claim-")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        NameKind::Claim
    } else {
        return None;
    };
    Some(Parsed {
        name: name.to_owned(),
        key,
        kind,
    })
}

impl Parsed {
    /// The name of the claim file that belongs to this run file.
    pub fn claim_name(&self) -> Option<String> {
        let id = self
            .name
            .split_once(".run-")?
            .1
            .strip_suffix(".json")
            .filter(|_| self.kind == NameKind::Run)?;
        Some(self.key.claim_name(id))
    }
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

// ---------------------------------------------------------------------------------------
// The store folder

/// The default store folder: `<state home>/werk-worker/sandbox-review`.
pub fn default_store_dir() -> Result<PathBuf> {
    Ok(crate::protected_paths::state_home()?
        .join("werk-worker")
        .join("sandbox-review"))
}

/// An open store: the folder descriptor and what the lock needs. The `.lock` file is opened
/// anew for every [`Store::lock`], so a store folder that was removed and made again while a
/// waiter waited is noticed (design 11.4).
pub struct Store {
    dir: PathBuf,
    dir_fd: RwLock<OwnedFd>,
    uid: u32,
    wait: Duration,
    /// Created by `open` (and re-created when it is removed); `open_existing` never creates.
    create: bool,
    /// Excludes the other threads of this process (the flock does not).
    thread: Mutex<()>,
    /// What was parsed during the current lock hold (`None` while the lock is not held): no file
    /// is parsed twice in one hold (design 14.3 item 10). Every change of the folder empties it.
    parsed: Mutex<Option<HashMap<String, Arc<dyn Any + Send + Sync>>>>,
    #[cfg(test)]
    hook: Option<Hook>,
}

/// The result of reading one file of the store.
#[derive(Clone, Debug)]
pub enum Loaded<T> {
    Missing,
    /// The file exists but is not a usable file of this schema (the reason).
    Bad(String),
    Ok(T),
}

/// What opening a run file for processing found.
pub enum RunState {
    /// The file is gone, or was handled elsewhere (no links left or another inode under the name).
    Gone,
    /// Another process holds its lock: a live run.
    Live(Loaded<RunFile>),
    /// Another process holds its lock and its claim file: an earlier run is being checked
    /// (design 12.1).
    Claimed(Loaded<RunFile>),
    /// The file cannot be a run file (a link, not an ordinary file, not ours, several names):
    /// nothing to lock or compare.
    Broken(String),
    /// Nobody holds it; the descriptor holds the lock now.
    Orphan(FlockFd, Loaded<RunFile>),
}

/// [`RunState`] without reading an orphan's content.
pub enum Probe {
    Gone,
    Live(Loaded<RunFile>),
    Claimed(Loaded<RunFile>),
    Broken(String),
    Orphan(FlockFd),
}

/// What one `flock` error means.
#[derive(Debug, PartialEq, Eq)]
pub enum FlockError {
    /// Interrupted: try again at once.
    Retry,
    /// Somebody else holds the lock.
    Busy,
    /// Anything else (for example ENOLCK on network storage): the store cannot be used.
    Fatal,
}

/// Classifies the errno of a failed `flock(LOCK_NB)`. Only EINTR and EWOULDBLOCK are not fatal.
pub fn classify_flock_errno(errno: Option<i32>) -> FlockError {
    match errno {
        Some(libc::EINTR) => FlockError::Retry,
        Some(libc::EWOULDBLOCK) => FlockError::Busy,
        _ => FlockError::Fatal,
    }
}

/// A descriptor on which the holder took a `flock`. Its `Drop` runs `flock(LOCK_UN)` before it
/// closes the descriptor (design 16.1): a flock belongs to the open file description, and a
/// child that another thread forks meanwhile shares that description until its `exec`, so
/// closing alone may leave the lock held for a moment. A holder that is kept on purpose
/// (`mem::forget`) keeps its lock.
#[derive(Debug)]
pub struct FlockFd(OwnedFd);

impl FlockFd {
    /// Takes over `fd`, on which the caller has just got a `flock`.
    fn new(fd: OwnedFd) -> Self {
        Self(fd)
    }

    /// A duplicate of the descriptor. It shares the open file description and so the lock; it
    /// does not unlock when it is dropped.
    pub fn try_clone(&self) -> std::io::Result<OwnedFd> {
        self.0.try_clone()
    }
}

impl AsFd for FlockFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsRawFd for FlockFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Drop for FlockFd {
    fn drop(&mut self) {
        // SAFETY: flock on an open descriptor.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

enum Attempt {
    Held(FlockFd),
    Busy,
    Replaced,
}

impl Store {
    /// Opens (and creates) the store folder `dir`, owned by the current user.
    pub fn open(dir: &Path) -> Result<Store> {
        Self::open_as(dir, effective_uid(), LOCK_WAIT)
    }

    /// [`Store::open`] with the user id the folder must belong to and the lock wait injectable
    /// (tests).
    pub fn open_as(dir: &Path, uid: u32, wait: Duration) -> Result<Store> {
        let dir_fd = open_dir(dir, uid, true)?.ok_or_else(|| unusable(dir, &"it is missing"))?;
        // The lock file exists (and is checked) from now on; every lock opens it again.
        open_lock_file(dir_fd.as_raw_fd(), dir, uid, true)?;
        Ok(Self::build(dir, dir_fd, uid, wait, true))
    }

    /// Opens a store that exists, creating nothing and changing no mode: `None` when there is
    /// no store folder, or it is empty. A folder that holds files but no lock file is a damaged
    /// store (design 12.4): `sandbox_review_store_unusable`, and `ww sandbox review` repairs it.
    pub fn open_existing(dir: &Path) -> Result<Option<Store>> {
        Self::open_existing_as(dir, effective_uid(), LOCK_WAIT)
    }

    /// [`Store::open_existing`] with the user id and the lock wait injectable (tests).
    pub fn open_existing_as(dir: &Path, uid: u32, wait: Duration) -> Result<Option<Store>> {
        let Some(dir_fd) = open_dir(dir, uid, false)? else {
            return Ok(None);
        };
        if open_lock_file(dir_fd.as_raw_fd(), dir, uid, false)?.is_none() {
            return if folder_names(&dir_fd)?.is_empty() {
                Ok(None)
            } else {
                Err(unusable(
                    dir,
                    &"it holds data but no lock file; `ww sandbox review` repairs it",
                ))
            };
        }
        Ok(Some(Self::build(dir, dir_fd, uid, wait, false)))
    }

    fn build(dir: &Path, dir_fd: OwnedFd, uid: u32, wait: Duration, create: bool) -> Store {
        Store {
            dir: dir.to_owned(),
            dir_fd: RwLock::new(dir_fd),
            uid,
            wait,
            create,
            thread: Mutex::new(()),
            parsed: Mutex::new(None),
            #[cfg(test)]
            hook: None,
        }
    }

    /// Installs the test seam.
    #[cfg(test)]
    pub(crate) fn set_hook(&mut self, hook: Option<Hook>) {
        self.hook = hook;
    }

    /// The test seam at a named point; a failing point is an error.
    pub(crate) fn checkpoint(&self, point: &str) -> Result<()> {
        #[cfg(test)]
        if let Some(why) = self.hook.as_ref().and_then(|h| (h.0)(point)) {
            return Err(self.fail("(test)", why));
        }
        let _ = point;
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The descriptor of the store folder now. It only changes inside [`Store::lock`], which
    /// holds the thread mutex; every other use is under a [`Locked`].
    fn dfd(&self) -> RawFd {
        self.dir_fd
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_raw_fd()
    }

    fn path_of(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn fail(&self, name: &str, why: impl Display) -> WorkerError {
        unusable(&self.path_of(name), &why)
    }

    fn still_locked(&self) -> WorkerError {
        self.fail(
            ".lock",
            format!(
                "it is still locked by another werkWorker process after {} s",
                self.wait.as_secs()
            ),
        )
    }

    /// Takes the store lock, waiting at most the configured time. The lock excludes other
    /// processes (flock) and other threads of this process (a mutex).
    pub fn lock(&self) -> Result<Locked<'_>> {
        let start = Instant::now();
        let mut pause = Duration::from_millis(1);
        let guard = loop {
            match self.thread.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(p)) => break p.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    if start.elapsed() >= self.wait {
                        return Err(self.still_locked());
                    }
                    std::thread::sleep(pause);
                    pause = (pause * 2).min(Duration::from_millis(50));
                }
            }
        };
        let mut pause = Duration::from_millis(1);
        loop {
            match self.try_flock()? {
                Attempt::Held(file) => {
                    *lock_unpoisoned(&self.parsed) = Some(HashMap::new());
                    return Ok(Locked {
                        store: self,
                        file,
                        _thread: guard,
                    });
                }
                Attempt::Busy => {}
                // A store that is only read never makes its lock file again: it is gone.
                Attempt::Replaced if !self.create => {
                    return Err(self.fail(".lock", "its lock file disappeared"));
                }
                Attempt::Replaced => self.reopen_dir()?,
            }
            if start.elapsed() >= self.wait {
                return Err(self.still_locked());
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(50));
        }
    }

    /// One try: open `.lock`, `flock(LOCK_EX | LOCK_NB)`, then make sure the path still names
    /// the locked inode (the folder may have been removed and made again meanwhile).
    fn try_flock(&self) -> Result<Attempt> {
        let Some(file) = open_lock_file(self.dfd(), &self.dir, self.uid, self.create)? else {
            return Ok(Attempt::Replaced);
        };
        let _ = self.checkpoint("lock_opened");
        let Ok(file) = self.try_lock(file, ".lock")? else {
            return Ok(Attempt::Busy);
        };
        let held = fstat(file.as_raw_fd()).map_err(|e| self.fail(".lock", e))?;
        let names_it = std::fs::symlink_metadata(self.dir.join(".lock"))
            .is_ok_and(|m| (m.dev(), m.ino()) == (held.dev, held.ino));
        if held.nlink == 0 || !names_it {
            return Ok(Attempt::Replaced);
        }
        Ok(Attempt::Held(file))
    }

    /// One `flock(LOCK_EX | LOCK_NB)` on `fd`, the file `name` of the store: `true` when it got
    /// the lock, `false` when somebody else holds it, an error for any other failure (design
    /// 11.4: only EINTR and EWOULDBLOCK are not fatal).
    fn flock_nb(&self, fd: RawFd, name: &str) -> Result<bool> {
        loop {
            let errno = match self.injected_errno(name) {
                Some(errno) => errno,
                // SAFETY: flock on an open descriptor.
                None if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 => {
                    return Ok(true);
                }
                None => std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            };
            match classify_flock_errno(Some(errno)) {
                FlockError::Retry => {}
                FlockError::Busy => return Ok(false),
                FlockError::Fatal => {
                    return Err(self.fail(
                        name,
                        format!(
                            "it cannot be locked ({})",
                            std::io::Error::from_raw_os_error(errno)
                        ),
                    ));
                }
            }
        }
    }

    /// [`Store::flock_nb`] on an owned descriptor: the lock comes back owned by a [`FlockFd`],
    /// or the descriptor comes back when somebody else holds the lock.
    fn try_lock(&self, fd: OwnedFd, name: &str) -> Result<std::result::Result<FlockFd, OwnedFd>> {
        Ok(if self.flock_nb(fd.as_raw_fd(), name)? {
            Ok(FlockFd::new(fd))
        } else {
            Err(fd)
        })
    }

    /// Test seam: the hook may answer the point `flock:<name>` with an errno that this `flock`
    /// then fails with.
    #[cfg(test)]
    fn injected_errno(&self, name: &str) -> Option<i32> {
        self.hook
            .as_ref()
            .and_then(|h| (h.0)(&format!("flock:{name}")))
            .and_then(|text| text.parse().ok())
    }

    #[cfg(not(test))]
    fn injected_errno(&self, _name: &str) -> Option<i32> {
        None
    }

    /// Opens the store folder by its path again (it was removed or replaced).
    fn reopen_dir(&self) -> Result<()> {
        let fresh = open_dir(&self.dir, self.uid, self.create)?
            .ok_or_else(|| unusable(&self.dir, &"it was removed while it was in use"))?;
        *self.dir_fd.write().unwrap_or_else(|e| e.into_inner()) = fresh;
        Ok(())
    }

    /// The names of the files of the store that belong to it (everything else is ignored).
    fn names(&self) -> Result<Vec<Parsed>> {
        let names = list(self.dfd())
            .map_err(|e| unusable(&self.dir, &format!("it cannot be listed ({e})")))?;
        let mut parsed: Vec<Parsed> = names
            .iter()
            .filter_map(|n| std::str::from_utf8(n).ok())
            .filter_map(parse_name)
            .collect();
        parsed.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(parsed)
    }

    /// Every name in the store folder (not only the store's own files), sorted.
    fn raw_names(&self) -> Result<Vec<String>> {
        let mut names: Vec<String> = list(self.dfd())
            .map_err(|e| unusable(&self.dir, &format!("it cannot be listed ({e})")))?
            .iter()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        names.sort();
        Ok(names)
    }

    fn open_read(&self, name: &str) -> std::io::Result<OwnedFd> {
        if let Some(errno) = injected(&format!("open:{name}")) {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        let c = cname(name.as_bytes())?;
        // SAFETY: `c` is NUL-terminated, the directory descriptor is open.
        let fd = unsafe {
            libc::openat(
                self.dfd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: openat returned a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn create_new(&self, name: &str) -> std::io::Result<OwnedFd> {
        create_exclusive(self.dfd(), name)
    }

    fn sync_dir(&self, name: &str) -> Result<()> {
        // SAFETY: fsync on an open descriptor.
        if unsafe { libc::fsync(self.dfd()) } != 0 {
            return Err(self.fail(
                name,
                format!(
                    "the folder cannot be synced ({})",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(())
    }

    /// Reads and parses a file of the store; never follows a link, never reads a file that
    /// belongs to somebody else or is bigger than `max`. Bad means a link, not an ordinary file,
    /// another owner, several names, a failed parse or a permission error (design 14.3 item 4);
    /// any other error of the file system (EMFILE, EIO, ...) is an error of the store.
    fn read_json<T: Stored>(&self, name: &str, max: u64) -> Result<Loaded<T>> {
        Ok(self.read_cached::<T>(name, max)?.loaded.clone())
    }

    /// [`Store::read_json`] with the head of the file, and without a copy: during one lock hold
    /// a file is parsed once, whoever asks (design 14.3 item 10).
    fn read_cached<T: Stored>(&self, name: &str, max: u64) -> Result<Arc<Cached<T>>> {
        if let Some(hit) = self.cache_get::<T>(name) {
            return Ok(hit);
        }
        let fresh = match self.open_read(name) {
            Ok(fd) => self.parse_fd::<T>(fd, name, max)?,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Cached {
                loaded: Loaded::Missing,
                head: None,
            },
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) || is_permission(e.raw_os_error()) => {
                Cached {
                    loaded: Loaded::Bad(format!("it cannot be opened ({e})")),
                    head: None,
                }
            }
            Err(e) => return Err(self.fail(name, format!("it cannot be opened ({e})"))),
        };
        Ok(self.cache_put(name, fresh))
    }

    /// Reads the open file `fd` of the store file `name` (see [`Store::read_cached`]).
    fn read_fd<T: Stored>(&self, fd: OwnedFd, name: &str, max: u64) -> Result<Loaded<T>> {
        if let Some(hit) = self.cache_get::<T>(name) {
            return Ok(hit.loaded.clone());
        }
        let fresh = self.parse_fd::<T>(fd, name, max)?;
        Ok(self.cache_put(name, fresh).loaded.clone())
    }

    /// [`read_json_fd`] with the errors of the store made into errors.
    fn parse_fd<T: Stored>(&self, fd: OwnedFd, name: &str, max: u64) -> Result<Cached<T>> {
        #[cfg(test)]
        seam::parsed(name);
        let mut read = read_json_fd(
            fd,
            self.uid,
            max,
            injected(&format!("read:{name}")),
            injected(&format!("fstat:{name}")),
        )
        .map(|(loaded, head)| Cached { loaded, head })
        .map_err(|why| self.fail(name, why))?;
        // A file whose body does not parse may still say which folder it belongs to (design
        // 12.6: a pending check whose path is known counts for overlapping workspaces).
        if read.head.is_none()
            && matches!(&read.loaded, Loaded::Bad(why) if why.starts_with(NOT_VALID))
        {
            read.head = self.head_only(name, max);
        }
        Ok(read)
    }

    /// The head of a file by itself, if it can be read (a second look at a damaged file).
    fn head_only(&self, name: &str, max: u64) -> Option<Head> {
        let fd = self.open_read(name).ok()?;
        let stat = fstat(fd.as_raw_fd()).ok()?;
        if !is_regular(stat.mode) || stat.uid != self.uid || stat.nlink > 1 || stat.size > max {
            return None;
        }
        let file = std::fs::File::from(fd);
        let reader = BufReader::new(Limited {
            inner: file,
            left: max,
            fail: None,
        });
        let wire: HeadWire = serde_json::from_reader(reader).ok()?;
        Some(Head {
            schema: wire.schema,
            workspace: wire.workspace,
            root: wire.root,
        })
    }

    fn cache_get<T: Stored>(&self, name: &str) -> Option<Arc<Cached<T>>> {
        let held = lock_unpoisoned(&self.parsed);
        let hit = held.as_ref()?.get(name)?.clone();
        hit.downcast::<Cached<T>>().ok()
    }

    fn cache_put<T: Stored>(&self, name: &str, fresh: Cached<T>) -> Arc<Cached<T>> {
        let fresh = Arc::new(fresh);
        if let Some(map) = lock_unpoisoned(&self.parsed).as_mut() {
            map.insert(name.to_owned(), fresh.clone());
        }
        fresh
    }

    /// Forgets what was parsed: a file of the folder changes.
    fn forget(&self) {
        if let Some(map) = lock_unpoisoned(&self.parsed).as_mut() {
            map.clear();
        }
    }

    /// Writes a file atomically: temp name, fsync, rename, fsync of the folder.
    fn write_json<T: Serialize>(&self, name: &str, key: &Key, value: &T, max: u64) -> Result<()> {
        self.forget();
        let bytes = serde_json::to_vec(value).map_err(|e| self.fail(name, e))?;
        if bytes.len() as u64 > max {
            return Err(self.fail(name, format!("it would hold {} bytes", bytes.len())));
        }
        let temp = key.temp_name(&new_id());
        let mut file = std::fs::File::from(
            self.create_new(&temp)
                .map_err(|e| self.fail(&temp, format!("it cannot be created ({e})")))?,
        );
        let written = file
            .write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| self.fail(&temp, format!("it cannot be written ({e})")));
        drop(file);
        if let Err(error) = written {
            self.unlink_quiet(&temp);
            return Err(error);
        }
        if let Err(error) = self.rename(&temp, name) {
            self.unlink_quiet(&temp);
            return Err(error);
        }
        self.sync_dir(name)
    }

    fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.forget();
        let (a, b) = (
            cname(from.as_bytes()).map_err(|e| self.fail(from, e))?,
            cname(to.as_bytes()).map_err(|e| self.fail(to, e))?,
        );
        // SAFETY: both names are NUL-terminated, the directory descriptor is open.
        let rc = unsafe { libc::renameat(self.dfd(), a.as_ptr(), self.dfd(), b.as_ptr()) };
        if rc != 0 {
            return Err(self.fail(
                to,
                format!(
                    "it cannot be put in place ({})",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(())
    }

    fn unlink_quiet(&self, name: &str) {
        self.forget();
        if let Ok(c) = cname(name.as_bytes()) {
            // SAFETY: `c` is NUL-terminated, the directory descriptor is open.
            unsafe { libc::unlinkat(self.dfd(), c.as_ptr(), 0) };
        }
    }

    fn unlink(&self, name: &str) -> Result<()> {
        self.forget();
        let c = cname(name.as_bytes()).map_err(|e| self.fail(name, e))?;
        // SAFETY: `c` is NUL-terminated, the directory descriptor is open.
        let rc = unsafe { libc::unlinkat(self.dfd(), c.as_ptr(), 0) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                return Err(self.fail(name, format!("it cannot be removed ({error})")));
            }
        }
        Ok(())
    }

    /// Whether the path of a store file still names this inode.
    fn names_inode(&self, name: &str, stat: &Stat) -> bool {
        cname(name.as_bytes())
            .ok()
            .and_then(|c| fstatat(self.dfd(), &c).ok())
            .is_some_and(|now| (now.dev, now.ino) == (stat.dev, stat.ino))
    }

    /// Creates the run file of a new run: temp name, flock, write, fsync, rename, fsync of the
    /// folder; the returned descriptor keeps the lock. Caller holds the store lock. A plan whose
    /// run file would exceed the limit is `sandbox_scan_limit`.
    pub fn create_run_file(
        &self,
        _locked: &Locked<'_>,
        key: &Key,
        run: &RunFile,
    ) -> Result<(String, FlockFd)> {
        let id = new_id();
        let temp = key.temp_name(&id);
        let name = key.run_name(&id);
        let bytes = serde_json::to_vec(run).map_err(|e| self.fail(&name, e))?;
        if bytes.len() as u64 > MAX_RUN_BYTES {
            return Err(WorkerError::new(
                "sandbox_scan_limit",
                format!(
                    "The workspace is too large to verify: its baseline would hold {} bytes, more \
                     than the {MAX_RUN_BYTES} bytes a run file may hold",
                    bytes.len()
                ),
            ));
        }
        let fd = self
            .create_new(&temp)
            .map_err(|e| self.fail(&temp, format!("it cannot be created ({e})")))?;
        // Unlocked explicitly on every path (design 16.1); a failed `flock` left nothing to unlock.
        let fd = FlockFd::new(fd);
        let result = (|| -> Result<()> {
            flock_blocking(fd.as_raw_fd()).map_err(|e| self.fail(&temp, e))?;
            // The duplicate shares the open file description, and so the lock; it is only used
            // for the write.
            let mut file = std::fs::File::from(fd.try_clone().map_err(|e| self.fail(&temp, e))?);
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|e| self.fail(&temp, format!("it cannot be written ({e})")))?;
            drop(file);
            self.rename(&temp, &name)?;
            self.sync_dir(&name)
        })();
        if let Err(error) = result {
            self.unlink_quiet(&temp);
            self.unlink_quiet(&name);
            return Err(error);
        }
        Ok((name, fd))
    }

    /// Opens a run file and takes its lock without reading it (see the module comment):
    /// `flock(LOCK_EX | LOCK_NB)`, then the `nlink` and same-inode checks. Never waits. A file
    /// that cannot be a run file is `Broken`; any other failure to open or lock it is an error
    /// of the store (design 12.2).
    pub fn probe_run(&self, _locked: &Locked<'_>, name: &str) -> Result<Probe> {
        let fd = match self.open_read(name) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(Probe::Gone),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Ok(Probe::Broken("it is a link".to_owned()));
            }
            Err(e) if is_permission(e.raw_os_error()) => {
                return Ok(Probe::Broken(format!("it cannot be opened ({e})")));
            }
            Err(e) => return Err(self.fail(name, format!("it cannot be opened ({e})"))),
        };
        let stat = fstat(fd.as_raw_fd()).map_err(|e| self.fail(name, e))?;
        if !is_regular(stat.mode) {
            return Ok(Probe::Broken("it is not an ordinary file".to_owned()));
        }
        if stat.uid != self.uid {
            return Ok(Probe::Broken("it belongs to another user".to_owned()));
        }
        if stat.nlink > 1 {
            return Ok(Probe::Broken("it has several names".to_owned()));
        }
        // Between the open and the lock another process may unlink or replace the file.
        let _ = self.checkpoint("run_opened");
        let fd = match self.try_lock(fd, name)? {
            Ok(fd) => fd,
            Err(fd) => {
                let content = self.read_fd::<RunFile>(fd, name, MAX_RUN_BYTES)?;
                let content = self.run_content(name, content);
                return Ok(if self.claim_held(name)? {
                    Probe::Claimed(content)
                } else {
                    Probe::Live(content)
                });
            }
        };
        let stat = fstat(fd.as_raw_fd()).map_err(|e| self.fail(name, e))?;
        if stat.nlink == 0 || !self.names_inode(name, &stat) {
            return Ok(Probe::Gone);
        }
        // Nobody holds the lock, but the launching process may be gone while a process it
        // recorded is not (the macOS single-process backend): the run is live as long as that
        // very process exists. `fd` unlocks when it is dropped (design 16.1); the file is read through
        // a second description.
        if let Loaded::Ok(run) =
            self.run_content(name, self.read_json::<RunFile>(name, MAX_RUN_BYTES)?)
            && run.processes.iter().any(ProcStamp::alive)
        {
            return Ok(Probe::Live(Loaded::Ok(run)));
        }
        Ok(Probe::Orphan(fd))
    }

    /// A run file whose content names another folder than its file name is damaged (design
    /// 12.2): its identity is the one of its name.
    fn run_content(&self, name: &str, read: Loaded<RunFile>) -> Loaded<RunFile> {
        match (read, parse_name(name)) {
            (Loaded::Ok(run), Some(parsed)) if run.root != parsed.key.root => {
                Loaded::Bad("its content names another folder than its file name".to_owned())
            }
            (read, _) => read,
        }
    }

    /// Whether another description holds the claim file of this (locked) run file.
    fn claim_held(&self, run_name: &str) -> Result<bool> {
        let Some(claim) = parse_name(run_name).and_then(|p| p.claim_name()) else {
            return Ok(false);
        };
        let fd = match self.open_read(&claim) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(false),
            Err(e) => return Err(self.fail(&claim, format!("it cannot be opened ({e})"))),
        };
        self.check_claim_file(&claim, &fd)?;
        // Nobody holds a claim file that can be locked: it is stale.
        Ok(self.try_lock(fd, &claim)?.is_err())
    }

    fn check_claim_file(&self, name: &str, fd: &OwnedFd) -> Result<()> {
        let stat = fstat(fd.as_raw_fd()).map_err(|e| self.fail(name, e))?;
        if !is_regular(stat.mode) {
            return Err(self.fail(name, "it is not an ordinary file"));
        }
        if stat.uid != self.uid {
            return Err(self.fail(name, "it belongs to another user"));
        }
        if stat.nlink > 1 {
            return Err(self.fail(name, "it has several names"));
        }
        Ok(())
    }

    /// Creates (or reuses) a claim file and locks it. `None`: somebody holds it. Caller holds
    /// the store lock.
    fn create_claim(&self, _locked: &Locked<'_>, name: &str) -> Result<Option<FlockFd>> {
        let c = cname(name.as_bytes()).map_err(|e| self.fail(name, e))?;
        // SAFETY: `c` is NUL-terminated, the directory descriptor is open; the mode argument
        // is the variadic one `O_CREAT` needs.
        let raw = unsafe {
            libc::openat(
                self.dfd(),
                c.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(self.fail(
                name,
                format!("it cannot be created ({})", std::io::Error::last_os_error()),
            ));
        }
        // SAFETY: openat returned a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        self.check_claim_file(name, &fd)?;
        // SAFETY: fchmod on an open descriptor.
        unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) };
        Ok(self.try_lock(fd, name)?.ok())
    }

    /// [`Store::probe_run`], and the content of an orphan read through a second open file
    /// description (so the position of the locked one does not matter).
    pub fn open_run(&self, locked: &Locked<'_>, name: &str) -> Result<RunState> {
        Ok(match self.probe_run(locked, name)? {
            Probe::Gone => RunState::Gone,
            Probe::Live(run) => RunState::Live(run),
            Probe::Claimed(run) => RunState::Claimed(run),
            Probe::Broken(why) => RunState::Broken(why),
            Probe::Orphan(fd) => match self.read_json::<RunFile>(name, MAX_RUN_BYTES)? {
                Loaded::Missing => RunState::Gone,
                other => RunState::Orphan(fd, self.run_content(name, other)),
            },
        })
    }

    /// Rewrites the run file whose lock the caller holds (`fd`) in place: the new content is
    /// written at offset 0, then the file is cut to its length and synced. The inode stays, so
    /// the lock and the name stay valid. Caller holds the store lock.
    pub fn rewrite_run_file(
        &self,
        _locked: &Locked<'_>,
        name: &str,
        fd: std::os::fd::BorrowedFd<'_>,
        run: &RunFile,
    ) -> Result<()> {
        self.forget();
        let bytes = serde_json::to_vec(run).map_err(|e| self.fail(name, e))?;
        if bytes.len() as u64 > MAX_RUN_BYTES {
            return Err(WorkerError::new(
                "sandbox_scan_limit",
                format!(
                    "The workspace is too large to verify: its run file would hold {} bytes, \
                     more than the {MAX_RUN_BYTES} bytes a run file may hold",
                    bytes.len()
                ),
            ));
        }
        let stat = fstat(fd.as_raw_fd()).map_err(|e| self.fail(name, e))?;
        if stat.nlink == 0 || !self.names_inode(name, &stat) {
            return Err(self.fail(name, "it is not the file this run holds"));
        }
        let file = std::fs::File::from(fd.try_clone_to_owned().map_err(|e| self.fail(name, e))?);
        file.write_all_at(&bytes, 0)
            .and_then(|()| file.set_len(bytes.len() as u64))
            .and_then(|()| file.sync_all())
            .map_err(|e| self.fail(name, format!("it cannot be written ({e})")))
    }

    /// Removes a run file the caller holds the lock of. Caller holds the store lock.
    pub fn remove_run_file(&self, _locked: &Locked<'_>, name: &str) -> Result<()> {
        self.unlink(name)?;
        self.sync_dir(name)
    }
}

fn unusable(path: &Path, why: &dyn Display) -> WorkerError {
    WorkerError::new(
        "sandbox_review_store_unusable",
        format!(
            "The sandbox review store cannot be used: {} ({why}). Check the owner and permissions \
             of the folder and its files (they must belong to you and must not be links).",
            crate::runtime::attach_notes::sanitize_full(&path.to_string_lossy())
        ),
    )
}

/// Exit code of a lib test process that tried to open the user's real review store (see
/// [`refuse_real_store_in_tests`]).
#[cfg(test)]
const GUARD_EXIT_CODE: i32 = 87;

/// Lib unit tests never touch the user's real review store (design D-H10 a). Opening the store at
/// exactly the path `default_store_dir()` returns prints a message and ends the test process with
/// [`GUARD_EXIT_CODE`] before any filesystem access. If that path cannot be computed, there is
/// nothing to guard.
///
/// It exits instead of panicking because two places swallow a panic that crosses a
/// `spawn_blocking` (`src/project.rs` and `src/runtime/review_guard.rs` turn the `JoinError` into
/// an error code), so a test that expects an error would pass. It exits instead of aborting
/// because an abort leaves a crash report on macOS.
///
/// Only the exact path `default_store_dir()` returns is caught; another spelling of the same
/// folder (a link, a `..` segment) is not. Integration tests and test-built binaries link the
/// library without `cfg(test)` and are not covered: see D-H10 (a') and the section on running the
/// tests in `CONTRIBUTING.md`.
#[cfg(test)]
fn refuse_real_store_in_tests(dir: &Path) {
    if default_store_dir().is_ok_and(|real| real == dir) {
        eprintln!(
            "a lib test opened the user's real review store at {}; set \
             `sandbox.native.review_store` (feature `test-support`), use \
             `review_guard::with_private_store`, or pass `Settings::at(<tempdir>)`",
            dir.display()
        );
        std::process::exit(GUARD_EXIT_CODE);
    }
}

/// Opens the store folder by its path. `create`: make it (mode 0700) and tighten a looser mode;
/// otherwise a missing folder is `None` and nothing is created or changed.
fn open_dir(dir: &Path, uid: u32, create: bool) -> Result<Option<OwnedFd>> {
    #[cfg(test)]
    refuse_real_store_in_tests(dir);
    let unusable = |why: &dyn Display| unusable(dir, why);
    if create {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| unusable(&format!("it cannot be created ({e})")))?;
    }
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unusable(&format!("it cannot be examined ({e})"))),
    };
    if meta.file_type().is_symlink() {
        return Err(unusable(&"it is a link"));
    }
    if !meta.is_dir() {
        return Err(unusable(&"it is not a folder"));
    }
    if meta.uid() != uid {
        return Err(unusable(&format!(
            "it is owned by user {} and not by the current user",
            meta.uid()
        )));
    }
    let path = cname(dir.as_os_str().as_bytes()).map_err(|e| unusable(&e))?;
    // SAFETY: `path` is NUL-terminated; the result is checked.
    let raw = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(unusable(&format!(
            "it cannot be opened ({})",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `open` returned a new descriptor that nothing else owns.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let stat = fstat(dir_fd.as_raw_fd()).map_err(|e| unusable(&e))?;
    if (stat.dev, stat.ino) != (meta.dev(), meta.ino()) || stat.uid != uid {
        return Err(unusable(&"it changed while it was opened"));
    }
    if create && stat.mode & 0o077 != 0 {
        // SAFETY: fchmod on an open descriptor.
        if unsafe { libc::fchmod(dir_fd.as_raw_fd(), 0o700) } != 0 {
            return Err(unusable(&format!(
                "its permissions cannot be tightened ({})",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(Some(dir_fd))
}

/// What lies in the store folder besides records, run files, claim files and the lock: the
/// interrupted writes (`<key>.tmp-<id>`) and the names that are not the store's at all
/// (design 14.3 item 6).
pub fn stray_names(names: &[String]) -> (Vec<String>, Vec<String>) {
    let (mut temps, mut unknown) = (Vec::new(), Vec::new());
    for name in names {
        match parse_name(name) {
            _ if name == ".lock" => {}
            Some(parsed) if parsed.kind == NameKind::Temp => temps.push(name.clone()),
            Some(_) => {}
            None => unknown.push(name.clone()),
        }
    }
    (temps, unknown)
}

/// The names in a folder (everything but `.` and `..`), sorted.
fn folder_names(dir_fd: &OwnedFd) -> Result<Vec<String>> {
    let mut names: Vec<String> = list(dir_fd.as_raw_fd())
        .map_err(|e| {
            WorkerError::new(
                "sandbox_review_store_unusable",
                format!("The sandbox review store folder cannot be listed ({e})"),
            )
        })?
        .iter()
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect();
    names.sort();
    Ok(names)
}

/// What the store folder is (design 12.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirState {
    /// There is no folder.
    Missing,
    /// The folder is empty: werkWorker made it and never used it.
    Empty,
    /// The folder holds these files but no lock file.
    Damaged(Vec<String>),
    /// The folder has a lock file.
    Store,
}

/// Looks at the store folder `dir` without creating or changing anything.
pub fn dir_state(dir: &Path, uid: u32) -> Result<DirState> {
    let Some(dir_fd) = open_dir(dir, uid, false)? else {
        return Ok(DirState::Missing);
    };
    if open_lock_file(dir_fd.as_raw_fd(), dir, uid, false)?.is_some() {
        return Ok(DirState::Store);
    }
    let names = folder_names(&dir_fd)?;
    Ok(if names.is_empty() {
        DirState::Empty
    } else {
        DirState::Damaged(names)
    })
}

/// Opens (and with `create` makes) `.lock` below a folder descriptor. `None`: it is not there
/// (the folder was removed, or `create` is off and it never existed).
fn open_lock_file(dir_fd: RawFd, dir: &Path, uid: u32, create: bool) -> Result<Option<OwnedFd>> {
    let path = dir.join(".lock");
    let fail = |why: &dyn Display| unusable(&path, why);
    let created = if create {
        match create_exclusive(dir_fd, ".lock") {
            Ok(fd) => Some(fd),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => None,
            // The folder was removed while this descriptor was open.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(e) => return Err(fail(&format!("it cannot be created ({e})"))),
        }
    } else {
        None
    };
    let fd = match created {
        Some(fd) => fd,
        None => {
            let c = cname(b".lock").map_err(|e| fail(&e))?;
            // SAFETY: `c` is NUL-terminated, the directory descriptor is open.
            let raw = unsafe {
                libc::openat(
                    dir_fd,
                    c.as_ptr(),
                    libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if raw < 0 {
                let error = std::io::Error::last_os_error();
                return if error.raw_os_error() == Some(libc::ENOENT) {
                    Ok(None)
                } else {
                    Err(fail(&format!("it cannot be opened ({error})")))
                };
            }
            // SAFETY: openat returned a new descriptor that nothing else owns.
            unsafe { OwnedFd::from_raw_fd(raw) }
        }
    };
    let stat = fstat(fd.as_raw_fd()).map_err(|e| fail(&e))?;
    if !is_regular(stat.mode) {
        return Err(fail(&"it is not an ordinary file"));
    }
    if stat.uid != uid {
        return Err(fail(&"it belongs to another user"));
    }
    if create && stat.mode & 0o177 != 0 {
        // SAFETY: fchmod on an open descriptor.
        unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) };
    }
    Ok(Some(fd))
}

/// `openat(O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)`, mode 0600.
fn create_exclusive(dir: RawFd, name: &str) -> std::io::Result<OwnedFd> {
    let c = cname(name.as_bytes())?;
    // SAFETY: `c` is NUL-terminated, `dir` is an open descriptor; the mode argument is the
    // variadic one `O_CREAT` needs.
    let fd = unsafe {
        libc::openat(
            dir,
            c.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A blocking `flock(LOCK_EX)` on a file nobody else knows yet.
fn flock_blocking(fd: RawFd) -> std::io::Result<()> {
    loop {
        // SAFETY: flock on an open descriptor.
        if unsafe { libc::flock(fd, libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error);
        }
    }
}

/// Passes at most `left` bytes and fails when there are more (a hard size check that does not
/// trust the size the file had when it was opened).
struct Limited<R> {
    inner: R,
    left: u64,
    /// Test seam: the read fails with this errno.
    fail: Option<i32>,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(errno) = self.fail {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        if self.left == 0 {
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "it grew beyond its size limit",
                )),
            };
        }
        let cap = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..cap])?;
        self.left -= n as u64;
        Ok(n)
    }
}

/// Reads one open file. `Ok(Loaded::Bad)` for a file that is not usable (not an ordinary file,
/// another owner, several names, too big, not valid, a permission error); `Err(why)` for any
/// other error of the file system, which is an error of the store (design 14.3 item 4). The
/// head is there whenever the content could be parsed, usable or not. `fail` and `fstat_fail`
/// are the test seams of a read error and of an `fstat` error. An `fstat` error of an open file
/// is an error of the store, not a damaged file (design 16.5, M-8).
fn read_json_fd<T: Stored>(
    fd: OwnedFd,
    uid: u32,
    max: u64,
    fail: Option<i32>,
    fstat_fail: Option<i32>,
) -> std::result::Result<(Loaded<T>, Option<Head>), String> {
    let bad = |why: String| Ok((Loaded::Bad(why), None));
    let stat = match fstat_fail
        .map(|errno| Err(std::io::Error::from_raw_os_error(errno)))
        .unwrap_or_else(|| fstat(fd.as_raw_fd()))
    {
        Ok(stat) => stat,
        Err(e) => return Err(format!("it cannot be examined ({e})")),
    };
    if !is_regular(stat.mode) {
        return bad("it is not an ordinary file".to_owned());
    }
    if stat.uid != uid {
        return bad("it belongs to another user".to_owned());
    }
    if stat.nlink > 1 {
        return bad("it has several names".to_owned());
    }
    if stat.size > max {
        return bad(format!("it is bigger than {max} bytes"));
    }
    // Parsed as a stream: the memory it takes follows the data, not a copy of the file.
    let file = std::fs::File::from(fd);
    let reader = BufReader::new(Limited {
        inner: file,
        left: max,
        fail,
    });
    match serde_json::from_reader::<_, T>(reader) {
        Ok(parsed) => {
            let head = Some(parsed.head());
            let loaded = if parsed.schema() != SCHEMA {
                Loaded::Bad("it has an unknown schema".to_owned())
            } else {
                match parsed.damaged() {
                    Some(why) => Loaded::Bad(why),
                    None => Loaded::Ok(parsed),
                }
            };
            Ok((loaded, head))
        }
        Err(e) if e.classify() == serde_json::error::Category::Io => {
            let io: std::io::Error = e.into();
            match io.raw_os_error() {
                // A read that grew beyond its limit has no errno: the file is not usable.
                None => bad(format!("it cannot be read ({io})")),
                errno if is_permission(errno) => bad(format!("it cannot be read ({io})")),
                Some(_) => Err(format!("it cannot be read ({io})")),
            }
        }
        Err(e) => bad(format!("{NOT_VALID} ({e})")),
    }
}

/// The held store lock; released on drop.
pub struct Locked<'a> {
    store: &'a Store,
    /// The open `.lock` file this lock was taken on; unlocked explicitly when it goes.
    file: FlockFd,
    _thread: MutexGuard<'a, ()>,
}

impl Locked<'_> {
    pub fn store(&self) -> &Store {
        self.store
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        *lock_unpoisoned(&self.store.parsed) = None;
        // SAFETY: flock on an open descriptor.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

// ---------------------------------------------------------------------------------------
// Operations under the store lock

/// Everything the store knows about one folder (one root identity), merged from every record
/// file with that identity, under any path.
pub struct Workspace {
    pub key: Key,
    pub record: Record,
    /// Record files that could not be read (they stay as they are; each counts as a finding).
    pub unreadable: Vec<String>,
    /// Record files found under another key (same identity, another path) and merged here;
    /// removed by [`Workspace::commit`].
    pub sources: Vec<String>,
    pub dirty: bool,
}

/// The result of [`Workspace::commit`].
#[derive(Debug, PartialEq, Eq)]
pub enum Committed {
    Written,
    Removed,
    Unchanged,
    /// The record of the key cannot be read; it was not overwritten.
    Blocked,
}

impl Committed {
    /// Whether the record is safely stored, so run files whose findings it carries may go.
    pub fn is_stored(&self) -> bool {
        !matches!(self, Committed::Blocked)
    }
}

impl Workspace {
    /// Findings that block a launch: the stored ones and one per unreadable record file.
    pub fn finding_count(&self) -> usize {
        self.record.findings.len() + self.unreadable.len()
    }

    /// Adds findings (deduplicated by path, kind and pointer target); returns how many were
    /// new and kept.
    pub fn add_findings(&mut self, drafts: &[Draft]) -> usize {
        let now = now_secs();
        let mut added = 0;
        for draft in drafts {
            let present = self.record.findings.iter().any(|f| draft.is(f));
            if !present {
                self.record.findings.push(StoredFinding {
                    path: draft.path.clone(),
                    class: draft.class,
                    kind: draft.kind.clone(),
                    reason: draft.reason.clone(),
                    found_at: now,
                    earlier: draft.earlier.clone(),
                });
                added += 1;
            }
        }
        if added > 0 {
            self.dirty = true;
            normalize(&mut self.record);
        }
        added
    }

    /// Brings the pointer findings in line with the other folders' data found at this path
    /// (`foreign`, acknowledged ones left out): stale pointers go, missing ones are added.
    /// Returns how many were added.
    pub fn sync_pointers(&mut self, foreign: &[Foreign]) -> usize {
        let before = self.record.findings.len();
        self.record.findings.retain(|f| {
            f.kind != KIND_EARLIER
                || f.earlier
                    .as_ref()
                    .is_some_and(|k| foreign.iter().any(|o| &o.key.text() == k))
        });
        if self.record.findings.len() != before {
            self.dirty = true;
        }
        let drafts: Vec<Draft> = foreign.iter().map(Foreign::draft).collect();
        // A pointer that is already stored says what is true now (the count and the paths of the
        // other folder's findings); its id does not include the reason (design 12.7).
        for draft in &drafts {
            if let Some(stored) = self.record.findings.iter_mut().find(|f| draft.is(f))
                && stored.reason != draft.reason
            {
                stored.reason.clone_from(&draft.reason);
                self.dirty = true;
            }
        }
        self.add_findings(&drafts)
    }

    /// Merges the owned records of a run: the ones `stale` accepts go (only a run decides that,
    /// and only about records it started with), new ones are added up to the cap.
    pub fn update_owned(&mut self, stale: &dyn Fn(&OwnedRecord) -> bool, new: &[OwnedRecord]) {
        let before = self.record.owned.len();
        self.record.owned.retain(|o| !stale(o));
        let mut changed = self.record.owned.len() != before;
        for record in new {
            if self.record.owned.len() >= MAX_OWNED {
                break;
            }
            let present = self
                .record
                .owned
                .iter()
                .any(|o| o.path == record.path && o.dev == record.dev && o.ino == record.ino);
            if !present {
                self.record.owned.push(record.clone());
                changed = true;
            }
        }
        if changed {
            self.dirty = true;
        }
    }

    /// Writes the record (or removes the file when it is empty) and removes the files merged
    /// from other keys. Run files whose findings this record carries may only be removed after
    /// a result for which [`Committed::is_stored`] holds (design 11.3).
    pub fn commit(&mut self, locked: &Locked<'_>) -> Result<Committed> {
        let store = locked.store();
        let name = self.key.record_name();
        if self.unreadable.contains(&name) {
            return Ok(Committed::Blocked);
        }
        if !self.dirty && self.sources.is_empty() {
            return Ok(Committed::Unchanged);
        }
        store.checkpoint("commit")?;
        normalize(&mut self.record);
        fit(&mut self.record);
        let outcome = if self.record.is_empty() {
            store.unlink(&name)?;
            Committed::Removed
        } else {
            store.write_json(&name, &self.key, &self.record, MAX_RECORD_BYTES)?;
            Committed::Written
        };
        for source in std::mem::take(&mut self.sources) {
            store.unlink(&source)?;
        }
        store.sync_dir(&name)?;
        self.dirty = false;
        Ok(outcome)
    }
}

/// A finding before it is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    pub path: String,
    pub class: Option<Class>,
    pub kind: String,
    pub reason: String,
    /// For a pointer finding: the key of the other folder.
    pub earlier: Option<String>,
}

impl Draft {
    pub fn new(path: &str, class: Option<Class>, kind: &str, reason: impl Into<String>) -> Self {
        Self {
            path: path.to_owned(),
            class,
            kind: kind.to_owned(),
            reason: reason.into(),
            earlier: None,
        }
    }

    /// Whether this draft is the stored finding (same path, kind and pointer target).
    pub fn is(&self, finding: &StoredFinding) -> bool {
        finding.path == self.path && finding.kind == self.kind && finding.earlier == self.earlier
    }
}

/// The open data of another folder that was at the same path (design 11.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Foreign {
    pub key: Key,
    /// The paths of its open findings (an unreadable record counts as `.`).
    pub paths: Vec<String>,
    /// Run files of that folder nobody holds: pending checks.
    pub pending: usize,
}

impl Foreign {
    /// The pointer finding for this folder.
    pub fn draft(&self) -> Draft {
        let shown: Vec<&str> = self
            .paths
            .iter()
            .take(MAX_POINTER_PATHS)
            .map(String::as_str)
            .collect();
        let more = self.paths.len().saturating_sub(MAX_POINTER_PATHS);
        let mut reason = format!(
            "this path held another folder ({}:{}) with {} open finding{} and/or a pending \
             check; they stay with that folder. If this folder is the same one (restored, or on \
             a filesystem whose folder numbers change), look at them first",
            self.key.root.dev,
            self.key.root.ino,
            self.paths.len(),
            if self.paths.len() == 1 { "" } else { "s" },
        );
        if !shown.is_empty() {
            reason.push_str(&format!(": {}", shown.join(", ")));
            if more > 0 {
                reason.push_str(&format!(" and {more} more"));
            }
        }
        let mut draft = Draft::new(".", None, KIND_EARLIER, reason);
        draft.earlier = Some(self.key.text());
        draft
    }
}

fn summary_count(finding: &StoredFinding) -> u64 {
    finding
        .reason
        .split(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Removes the summary finding of a record and returns the count it carried.
fn take_summary(record: &mut Record) -> u64 {
    let mut hidden = 0u64;
    record.findings.retain(|f| {
        if f.kind == KIND_SUMMARY {
            hidden = hidden.max(summary_count(f));
            false
        } else {
            true
        }
    });
    hidden
}

/// Caps the findings at [`MAX_FINDINGS`] plus one summary finding. The summary count is the
/// larger of the old count and what is cut now, so findings that come back after they were cut
/// (a launch is refused again and again) do not make it grow.
pub fn normalize(record: &mut Record) {
    let mut hidden = take_summary(record);
    if record.findings.len() > MAX_FINDINGS {
        let excess = record.findings.len() - MAX_FINDINGS;
        hidden = hidden.max(excess as u64);
        drop_lowest(record, excess);
    }
    if hidden > 0 {
        push_summary(record, hidden);
    }
}

/// How long a finding survives a cut (design 14.1): findings of werkWorker's own state first,
/// then repository metadata, then auto-run objects, then everything else.
fn cut_rank(finding: &StoredFinding) -> u8 {
    match finding.class {
        Some(Class::WwState) => 0,
        Some(Class::Repository) => 1,
        Some(Class::AutoRun) => 2,
        _ => 3,
    }
}

/// Removes `count` findings: the lowest group first, each group from its end, so what is kept
/// stays in walk order.
fn drop_lowest(record: &mut Record, mut count: usize) {
    for rank in (0..=3u8).rev() {
        let mut i = record.findings.len();
        while i > 0 && count > 0 {
            i -= 1;
            if cut_rank(&record.findings[i]) == rank {
                record.findings.remove(i);
                count -= 1;
            }
        }
    }
}

fn push_summary(record: &mut Record, hidden: u64) {
    record.findings.push(StoredFinding {
        path: ".".to_owned(),
        class: None,
        kind: KIND_SUMMARY.to_owned(),
        reason: format!(
            "{hidden} more changes are not listed; accepting this finding accepts them unseen. \
             Check the whole folder first, for example with `git status --ignored`"
        ),
        found_at: now_secs(),
        earlier: None,
    });
}

fn too_big(record: &Record) -> bool {
    serde_json::to_vec(record).is_ok_and(|b| b.len() as u64 > MAX_RECORD_BYTES)
}

/// Makes the serialized record fit the size limit. Owned records go first (losing one only
/// protects its file), then findings from the end; what is dropped is counted in the summary
/// (never lower than the count it had).
fn fit(record: &mut Record) {
    let before = take_summary(record);
    let mut dropped = 0u64;
    loop {
        let hidden = before.max(dropped);
        if hidden > 0 {
            push_summary(record, hidden);
        }
        if !too_big(record) {
            return;
        }
        if hidden > 0 {
            take_summary(record);
        }
        if !record.owned.is_empty() {
            let keep = record.owned.len() / 2;
            record.owned.truncate(keep);
        } else if record.findings.len() > 1 {
            let drop = (record.findings.len() / 8).max(1);
            drop_lowest(record, drop);
            dropped += drop as u64;
        } else {
            let hidden = before.max(dropped);
            if hidden > 0 {
                push_summary(record, hidden);
            }
            return;
        }
    }
}

fn merge_into(record: &mut Record, from: Record) -> bool {
    let mut changed = false;
    for finding in from.findings {
        if !record.findings.iter().any(|f| {
            f.path == finding.path && f.kind == finding.kind && f.earlier == finding.earlier
        }) {
            record.findings.push(finding);
            changed = true;
        }
    }
    for owned in from.owned {
        if !record
            .owned
            .iter()
            .any(|o| o.path == owned.path && o.dev == owned.dev && o.ino == owned.ino)
            && record.owned.len() < MAX_OWNED
        {
            record.owned.push(owned);
            changed = true;
        }
    }
    for key in from.acknowledged {
        if !record.acknowledged.contains(&key) {
            record.acknowledged.push(key);
            changed = true;
        }
    }
    let excess = record.acknowledged.len().saturating_sub(MAX_ACKNOWLEDGED);
    record.acknowledged.drain(..excess);
    changed
}

/// A run file whose lock the caller holds (an orphan), or one that cannot even be opened.
pub struct Claimed {
    pub name: String,
    pub key: Key,
    /// Keeps the lock of the run file; `None` for a file that cannot be a run file (broken).
    pub fd: Option<FlockFd>,
    /// The claim file (name and descriptor holding its lock) that makes this claim visible to
    /// others (design 12.1); `None` for a broken file, which has no lock to claim.
    pub claim: Option<(String, FlockFd)>,
    /// The content; `Bad` for a run file that cannot be read (a pending check that cannot
    /// complete).
    pub run: Loaded<RunFile>,
}

impl Locked<'_> {
    /// Deletes the stale temp files and the stale claim files: one that can be locked with
    /// `LOCK_NB` has no writer and no claimer.
    pub fn clean_temps(&self) -> Result<()> {
        let store = self.store;
        for parsed in store
            .names()?
            .into_iter()
            .filter(|p| matches!(p.kind, NameKind::Temp | NameKind::Claim))
        {
            let Ok(fd) = store.open_read(&parsed.name) else {
                continue;
            };
            if let Ok(_held) = store.try_lock(fd, &parsed.name)? {
                store.unlink(&parsed.name)?;
            }
        }
        Ok(())
    }

    /// The names of the record and run files of the folder with the identity of `key`.
    pub fn files_of(&self, key: &Key, kind: NameKind) -> Result<Vec<Parsed>> {
        Ok(self
            .store
            .names()?
            .into_iter()
            .filter(|p| p.kind == kind && key.same_identity(&p.key))
            .collect())
    }

    /// Claims the run files nobody holds that `wanted` accepts: the descriptors keep their
    /// locks, and a claim file (design 12.1) makes the claim visible to everybody else, until
    /// [`Locked::release`]. A live or already claimed run is left alone; a file that cannot be
    /// a run file comes back as a claimed one without a descriptor (a broken pending check).
    pub fn claim(&self, wanted: &dyn Fn(&Parsed) -> bool) -> Result<Vec<Claimed>> {
        let mut out = Vec::new();
        for parsed in self.all_runs()?.into_iter().filter(|p| wanted(p)) {
            match self.store.open_run(self, &parsed.name)? {
                RunState::Gone | RunState::Live(_) | RunState::Claimed(_) => {}
                RunState::Broken(why) => out.push(Claimed {
                    name: parsed.name,
                    key: parsed.key,
                    fd: None,
                    claim: None,
                    run: Loaded::Bad(why),
                }),
                RunState::Orphan(fd, run) => {
                    let Some(claim_name) = parsed.claim_name() else {
                        continue;
                    };
                    let Some(claim_fd) = self.store.create_claim(self, &claim_name)? else {
                        continue;
                    };
                    out.push(Claimed {
                        name: parsed.name,
                        key: parsed.key,
                        fd: Some(fd),
                        claim: Some((claim_name, claim_fd)),
                        run,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Ends a claim (design 12.1), in this order: the run file goes when it is settled
    /// (`remove`), the claim file is unlinked while it still names the held inode, and both
    /// descriptors are dropped. The claim is released even when the run file cannot be removed;
    /// that error is returned.
    pub fn release(&self, claimed: Claimed, remove: bool) -> Result<()> {
        let removed = if remove {
            self.store.remove_run_file(self, &claimed.name)
        } else {
            Ok(())
        };
        if let Some((name, fd)) = &claimed.claim
            && let Ok(stat) = fstat(fd.as_raw_fd())
            && self.store.names_inode(name, &stat)
        {
            self.store.unlink_quiet(name);
        }
        drop(claimed);
        removed
    }

    /// Loads the record of a folder, merging every record file with its root identity (under
    /// any path) into the current key; they are removed by the commit. Records of other
    /// identities at the same path are not touched (see [`Locked::foreign`]).
    pub fn gather(&self, key: &Key, workspace: &str) -> Result<Workspace> {
        let mut ws = Workspace {
            key: key.clone(),
            record: Record::new(workspace, key.root),
            unreadable: Vec::new(),
            sources: Vec::new(),
            dirty: false,
        };
        let own = key.record_name();
        for parsed in self.files_of(key, NameKind::Record)? {
            match self
                .store
                .read_json::<Record>(&parsed.name, MAX_RECORD_BYTES)?
            {
                Loaded::Missing => {}
                Loaded::Bad(_) => ws.unreadable.push(parsed.name.clone()),
                Loaded::Ok(record) => {
                    let is_own = parsed.name == own;
                    if is_own && (record.workspace != workspace || record.root != key.root) {
                        ws.dirty = true;
                    }
                    merge_into(&mut ws.record, record);
                    if !is_own {
                        ws.sources.push(parsed.name.clone());
                    }
                }
            }
        }
        if !ws.sources.is_empty() {
            ws.dirty = true;
        }
        Ok(ws)
    }

    /// The open data of other folders that were at the path of `key` (same path hash, another
    /// identity) and that this folder has not acknowledged: readable records with findings,
    /// unreadable records, and run files nobody holds. Nothing is changed.
    pub fn foreign(&self, key: &Key, acknowledged: &[String]) -> Result<Vec<Foreign>> {
        let mut found: Vec<Foreign> = Vec::new();
        let entry = |found: &mut Vec<Foreign>, other: &Key| -> usize {
            match found.iter().position(|f| &f.key == other) {
                Some(at) => at,
                None => {
                    found.push(Foreign {
                        key: other.clone(),
                        paths: Vec::new(),
                        pending: 0,
                    });
                    found.len() - 1
                }
            }
        };
        for parsed in self.store.names()? {
            if !key.same_path_other_folder(&parsed.key) || acknowledged.contains(&parsed.key.text())
            {
                continue;
            }
            match parsed.kind {
                NameKind::Record => match self
                    .store
                    .read_json::<Record>(&parsed.name, MAX_RECORD_BYTES)?
                {
                    Loaded::Missing => {}
                    Loaded::Bad(_) => {
                        let at = entry(&mut found, &parsed.key);
                        found[at].paths.push(".".to_owned());
                    }
                    Loaded::Ok(record) => {
                        if !record.findings.is_empty() {
                            let at = entry(&mut found, &parsed.key);
                            found[at]
                                .paths
                                .extend(record.findings.iter().map(|f| f.path.clone()));
                        }
                    }
                },
                // A claimed run is a pending check that is being looked at right now: the pointer
                // stays until it is settled (design 14.3 item 1).
                NameKind::Run => match self.store.probe_run(self, &parsed.name)? {
                    Probe::Orphan(_) | Probe::Broken(_) | Probe::Claimed(_) => {
                        let at = entry(&mut found, &parsed.key);
                        found[at].pending += 1;
                    }
                    Probe::Gone | Probe::Live(_) => {}
                },
                NameKind::Temp | NameKind::Claim => {}
            }
        }
        for item in &mut found {
            item.paths.sort();
            item.paths.dedup();
        }
        found.retain(|f| !f.paths.is_empty() || f.pending > 0);
        Ok(found)
    }

    /// Every record of the store, readable or not, with the key of its file name.
    pub fn all_records(&self) -> Result<Vec<(Parsed, Loaded<Record>)>> {
        let mut out = Vec::new();
        for parsed in self
            .store
            .names()?
            .into_iter()
            .filter(|p| p.kind == NameKind::Record)
        {
            let read = self
                .store
                .read_json::<Record>(&parsed.name, MAX_RECORD_BYTES)?;
            out.push((parsed, read));
        }
        Ok(out)
    }

    /// The interrupted writes and the unknown names of the store folder (see [`stray_names`]).
    pub fn strays(&self) -> Result<(Vec<String>, Vec<String>)> {
        Ok(stray_names(&self.store.raw_names()?))
    }

    /// The names of the claim files of the store.
    pub fn claim_names(&self) -> Result<Vec<String>> {
        Ok(self
            .store
            .names()?
            .into_iter()
            .filter(|p| p.kind == NameKind::Claim)
            .map(|p| p.name)
            .collect())
    }

    /// Every run file name of the store.
    pub fn all_runs(&self) -> Result<Vec<Parsed>> {
        Ok(self
            .store
            .names()?
            .into_iter()
            .filter(|p| p.kind == NameKind::Run)
            .collect())
    }

    /// Overwrites the record of `key` (used by the review operations, which edit it).
    pub fn write_record(&self, key: &Key, record: &Record) -> Result<()> {
        let mut record = record.clone();
        normalize(&mut record);
        fit(&mut record);
        self.store
            .write_json(&key.record_name(), key, &record, MAX_RECORD_BYTES)
    }

    pub fn remove_record(&self, name: &str) -> Result<()> {
        self.store.unlink(name)?;
        self.store.sync_dir(name)
    }

    pub fn read_record(&self, name: &str) -> Result<Loaded<Record>> {
        self.store.read_json(name, MAX_RECORD_BYTES)
    }
}

#[path = "review_overlap.rs"]
mod overlap;
pub use overlap::Overlap;

#[cfg(test)]
#[path = "review_store_tests.rs"]
mod tests;
