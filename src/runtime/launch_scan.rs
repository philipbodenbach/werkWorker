//! Launch scan of a workspace for the macOS and Linux sandboxes (design P, section 3).
//!
//! The scan finds every object the sandbox must not touch (the protected names of
//! `protected_paths`, secret files, repository shapes) and returns them as a [`LaunchPlan`]
//! together with the pre-run [`Finding`]s (links and multi-link files named like metadata,
//! `.git` files and `commondir` files that cannot be followed). It is a pure function of the
//! open root descriptor, the canonical root path, the limits and the `owned` records: it keeps
//! no state, and the backends run it on the very root they launch with.
//!
//! The walk goes one component at a time with `openat(O_NOFOLLOW | O_DIRECTORY)` and
//! `fstatat(AT_SYMLINK_NOFOLLOW)`, so a link is never followed and a swapped folder is noticed.
//! Every folder is walked except `.werkworker`, which is recorded and never entered. A `.git`
//! folder, a bare-repository-shaped folder below the root and the contents of AutoRun folders
//! and dependency trees are walked in a relaxed mode: only secrets and werkWorker state are
//! recorded inside, secret-named links are resolved, and multi-link files are collected as
//! hard-link candidates; no shapes, names or link findings are recorded there (a link named
//! like werkWorker state is a finding everywhere).
//!
//! It refuses (an error, nothing is returned) in four cases: werkWorker's own settings, data or
//! state lie in the workspace or the workspace lies inside protected data
//! (`sandbox_workspace_holds_ww_state` for `.werkworker` and werkWorker's folders, otherwise
//! `sandbox_scan_unsafe`), the workspace is too big (`sandbox_scan_limit`), it cannot be
//! verified completely (`sandbox_scan_unsafe`: another device below the root, a folder that
//! cannot be listed although the user may search it, a folder the user owns but may not
//! search, a recorded path that is not UTF-8 or holds control characters, the root changed
//! while scanning). Everything else is data.
use crate::core::{Result, WorkerError};
use crate::protected_paths::{self, Class};
use crate::runtime::git_shape::{
    MEMBER_COMMONDIR, head_bytes_count, members_make_shape, shape_member,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::io::Read;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// A `.git` file or `commondir` file is small text.
const SMALL_TEXT: u64 = 4096;

/// What the scan may spend. Injectable so tests need not build a million files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanLimits {
    /// Walked directory entries.
    pub entries: u64,
    /// Recorded objects (all slots of the plan; ancestors are not counted).
    pub objects: usize,
    /// Nesting depth below the root (one descriptor per level stays open).
    pub depth: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            entries: 1_000_000,
            objects: 4_000,
            depth: 128,
        }
    }
}

/// A secret file the sandbox made inside a dependency tree on an earlier run; it stays
/// accessible while its identity is unchanged (design section 3 "Secret", section 5 step 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedRecord {
    /// Workspace-relative, `/`-separated.
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub ctime_ns: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Dir,
    File,
    Symlink,
    Other,
}

/// One object of the launch plan, with the identity the post-run check compares.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanObject {
    /// Workspace-relative, `/`-separated; `.` is the root itself.
    pub path: String,
    pub class: Class,
    pub kind: ObjectKind,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub ctime_ns: i64,
    pub size: u64,
    /// A `node_modules`, `site-packages` or `dist-packages` component lies above it.
    pub in_dependency_tree: bool,
}

/// A folder strictly between the root and a recorded object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanAncestor {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
}

/// What the launch protects, by identity.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchPlan {
    /// Objects found by name (and the other hard links of found secrets).
    pub objects: Vec<ScanObject>,
    /// Folders between the root and any recorded object, each once.
    pub ancestors: Vec<ScanAncestor>,
    /// Bare-repository-shaped folders (the root included) and the targets of `gitdir:` files
    /// and `commondir` files that lie inside the root and outside a recorded `.git` folder.
    pub extra_repository: Vec<ScanObject>,
    /// Targets (inside the root) of links that are named like secrets; class `Secret`.
    pub secret_link_targets: Vec<ScanObject>,
    /// Directory entries the walk looked at.
    pub walked_entries: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// A symlink named like metadata (or like the first part of a name such as `.github`).
    LinkNamedLikeMetadata,
    /// A non-folder with such a name that has several names.
    MultiLinkNamedLikeMetadata,
    /// A link in the place of HEAD, objects, refs or commondir of a repository-shaped folder.
    LinkInRepositoryShape,
    /// A `.git` file whose `gitdir:` cannot be read or followed.
    UnresolvableGitfile,
    /// A `commondir` file that cannot be read or followed.
    UnresolvableCommondir,
}

/// A pre-run finding: recorded, and the launch is refused until it is reviewed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Workspace-relative, `/`-separated.
    pub path: String,
    /// The class of the name, when it has one.
    pub class: Option<Class>,
    pub kind: FindingKind,
    /// One short sentence.
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanOutcome {
    pub plan: LaunchPlan,
    pub findings: Vec<Finding>,
    /// The `owned` records that exempted a file in this walk (the others are stale).
    pub matched_owned: Vec<OwnedRecord>,
}

/// Scans the workspace whose open directory descriptor and canonical path are given. Blocking
/// I/O (callers use `spawn_blocking`). `owned`: records that exempt matching secret files
/// inside dependency trees.
pub fn scan(
    root: BorrowedFd<'_>,
    root_path: &Path,
    limits: ScanLimits,
    owned: &[OwnedRecord],
) -> Result<ScanOutcome> {
    scan_with(
        root,
        root_path,
        limits,
        owned,
        &protected_paths::user_hard_dirs(),
        None,
    )
}

/// [`scan`] with the hard directories and the device of every entry injectable (tests).
pub(crate) fn scan_with(
    root: BorrowedFd<'_>,
    root_path: &Path,
    limits: ScanLimits,
    owned: &[OwnedRecord],
    hard_dirs: &[PathBuf],
    dev_of: Option<DeviceHook<'_>>,
) -> Result<ScanOutcome> {
    for dir in hard_dirs {
        if protected_paths::is_under_workspace(dir, root_path) {
            return Err(holds_ww_state(dir, root_path));
        }
    }
    // The workspace itself lies inside protected data: the policy covers only what is below
    // the root, so nothing could be protected (D-impl-76).
    if let Some((class, what)) = protected_paths::root_inside_protected(root_path, hard_dirs) {
        return Err(if class == Class::WwState {
            workspace_inside_ww_state(&what, root_path)
        } else {
            unsafe_scan(format!(
                "the workspace {} lies inside {}, which is protected as a whole; open the \
                 project folder instead",
                shown(&root_path.to_string_lossy()),
                shown(&what)
            ))
        });
    }
    let mut walker = Walker {
        root_path,
        limits,
        owned: owned
            .iter()
            .map(|o| (o.path.as_str(), o.dev, o.ino, o.ctime_ns))
            .collect(),
        dev_of,
        root_dev: 0,
        root_stat: None,
        walked: 0,
        frames: Vec::new(),
        objects: Vec::new(),
        extra: Vec::new(),
        targets: Vec::new(),
        ancestors: Vec::new(),
        ancestor_seen: HashSet::new(),
        recorded: HashSet::new(),
        findings: Vec::new(),
        hard_candidates: Vec::new(),
        state_links: HashSet::new(),
        secret_links: Vec::new(),
        pending_targets: Vec::new(),
        root_fd: None,
        matched: Vec::new(),
    };
    walker.run(root)?;
    Ok(ScanOutcome {
        plan: LaunchPlan {
            objects: walker.objects,
            ancestors: walker.ancestors,
            extra_repository: walker.extra,
            secret_link_targets: walker.targets,
            walked_entries: walker.walked,
        },
        findings: walker.findings,
        matched_owned: walker.matched,
    })
}

// ---------------------------------------------------------------------------------------
// Errors

fn shown(text: &str) -> String {
    crate::runtime::attach_notes::sanitize_full(text)
}

fn holds_ww_state(dir: &Path, root: &Path) -> WorkerError {
    WorkerError::new(
        "sandbox_workspace_holds_ww_state",
        format!(
            "werkWorker's own settings, data or state ({}) lie inside the workspace {}",
            shown(&dir.to_string_lossy()),
            shown(&root.to_string_lossy())
        ),
    )
}

fn workspace_inside_ww_state(what: &str, root: &Path) -> WorkerError {
    WorkerError::new(
        "sandbox_workspace_holds_ww_state",
        format!(
            "the workspace {} lies inside werkWorker's own settings, data or state ({}); open \
             the project folder instead",
            shown(&root.to_string_lossy()),
            shown(what)
        ),
    )
}

fn unsafe_scan(why: impl AsRef<str>) -> WorkerError {
    WorkerError::new(
        "sandbox_scan_unsafe",
        format!(
            "The workspace cannot be verified completely: {}",
            why.as_ref()
        ),
    )
}

fn over_limit(why: impl AsRef<str>) -> WorkerError {
    WorkerError::new(
        "sandbox_scan_limit",
        format!("The workspace is too large to verify: {}", why.as_ref()),
    )
}

// ---------------------------------------------------------------------------------------
// System calls (descriptor-relative)

/// Test hook: the device an entry (by workspace-relative path) is taken to be on.
type DeviceHook<'a> = &'a dyn Fn(&str, u64) -> u64;

/// A path's folders on the way (relative path and identity) and its own identity.
type Beneath = (Vec<(Vec<u8>, Stat)>, Stat);

#[derive(Clone, Copy, Debug)]
pub struct Stat {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) mode: u32,
    pub(crate) nlink: u64,
    pub(crate) ctime_ns: i64,
    pub(crate) size: u64,
    pub(crate) uid: u32,
}

impl Stat {
    // The casts are no-ops on some systems and widening on others (st_dev, st_nlink, ...).
    #[allow(clippy::unnecessary_cast)]
    pub(crate) fn from_raw(st: &libc::stat) -> Self {
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            mode: st.st_mode as u32,
            nlink: st.st_nlink as u64,
            ctime_ns: (st.st_ctime as i64)
                .saturating_mul(1_000_000_000)
                .saturating_add(st.st_ctime_nsec as i64),
            size: st.st_size.max(0) as u64,
            uid: st.st_uid as u32,
        }
    }
    // u16 on macOS, u32 on Linux
    #[allow(clippy::unnecessary_cast)]
    pub(crate) fn kind(&self) -> ObjectKind {
        match self.mode & libc::S_IFMT as u32 {
            m if m == libc::S_IFDIR as u32 => ObjectKind::Dir,
            m if m == libc::S_IFREG as u32 => ObjectKind::File,
            m if m == libc::S_IFLNK as u32 => ObjectKind::Symlink,
            _ => ObjectKind::Other,
        }
    }
}

pub(crate) fn cname(name: &[u8]) -> std::io::Result<CString> {
    CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
}

pub(crate) fn fstatat(dir: RawFd, name: &CStr) -> std::io::Result<Stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `name` is NUL-terminated, `st` is a valid out pointer, `dir` is an open descriptor.
    let rc = unsafe {
        libc::fstatat(
            dir,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fstatat succeeded and filled the structure.
    Ok(Stat::from_raw(&unsafe { st.assume_init() }))
}

pub(crate) fn fstat(fd: RawFd) -> std::io::Result<Stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `st` is a valid out pointer and `fd` an open descriptor.
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded and filled the structure.
    Ok(Stat::from_raw(&unsafe { st.assume_init() }))
}

pub(crate) fn openat(dir: RawFd, name: &CStr, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    // SAFETY: `name` is NUL-terminated and `dir` an open descriptor.
    let fd = unsafe {
        libc::openat(
            dir,
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn openat_dir(dir: RawFd, name: &CStr) -> std::io::Result<OwnedFd> {
    openat(dir, name, libc::O_RDONLY | libc::O_DIRECTORY)
}

/// Whether the user may search the folder (`faccessat(X_OK)`): what is inside is reachable.
fn may_search(dir: RawFd, name: &CStr) -> bool {
    // SAFETY: `name` is NUL-terminated and `dir` an open descriptor.
    unsafe { libc::faccessat(dir, name.as_ptr(), libc::X_OK, libc::AT_EACCESS) == 0 }
}

/// A folder the user may not search is skipped only when somebody else owns it: nothing inside
/// is reachable for the sandbox either. The owner could give themselves the permission (and
/// the sandbox runs as the same user), so such a folder cannot be skipped.
fn unsearchable_is_skipped(owner: u32, euid: u32) -> bool {
    owner != euid
}

pub(crate) fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() as u32 }
}

fn clear_errno() {
    // SAFETY: the errno location of the calling thread is always valid.
    unsafe {
        #[cfg(target_os = "linux")]
        {
            *libc::__errno_location() = 0;
        }
        #[cfg(not(target_os = "linux"))]
        {
            *libc::__error() = 0;
        }
    }
}

/// All names of a folder except `.` and `..`.
pub(crate) fn list(fd: RawFd) -> std::io::Result<Vec<Vec<u8>>> {
    // A new open file description (not a `dup`): a duplicate would share the read offset, so a
    // second scan of the same descriptor would start at the end of the folder.
    let dup = openat(fd, c".", libc::O_RDONLY | libc::O_DIRECTORY)?.into_raw_fd();
    // SAFETY: `dup` is a descriptor of a folder; on success the DIR stream owns it.
    let dir = unsafe { libc::fdopendir(dup) };
    if dir.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed, so `dup` is still ours.
        unsafe { libc::close(dup) };
        return Err(error);
    }
    let mut names = Vec::new();
    let mut failure = None;
    loop {
        clear_errno();
        // SAFETY: `dir` is an open DIR stream used by this thread only.
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error().is_some_and(|code| code != 0) {
                failure = Some(error);
            }
            break;
        }
        // SAFETY: readdir returned a valid entry whose name is NUL-terminated.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    // SAFETY: closes the stream and the duplicated descriptor.
    unsafe { libc::closedir(dir) };
    match failure {
        Some(error) => Err(error),
        None => Ok(names),
    }
}

// ---------------------------------------------------------------------------------------
// Names

/// Cheap prefilter for the protected-name matcher: every table name starts with a dot or is
/// `rust-toolchain*`, secrets end in `.pem`/`.key` or start with `.env`. Non-ASCII names always
/// go to the matcher (it knows the look-alike folds). Pinned against the table by a test.
fn may_be_protected(name: &str) -> bool {
    if !name.is_ascii() || name.starts_with('.') {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.starts_with("rust-toolchain") || lower.ends_with(".pem") || lower.ends_with(".key")
}

/// The class of a name (`parent` is the name of the folder above, for `.github/workflows`
/// and `.cargo/config`). A folder is never a secret.
fn classify_entry(parent: Option<&str>, name: &str, is_dir: bool) -> Option<Class> {
    if !may_be_protected(name) && !parent.is_some_and(may_be_protected) {
        return None;
    }
    let single = protected_paths::classify(name).map(|(class, _)| class);
    let single = match single {
        Some(Class::Secret) if is_dir => None,
        other => other,
    };
    if single.is_some() {
        return single;
    }
    let parent = parent?;
    protected_paths::classify(&format!("{parent}/{name}"))
        .map(|(class, _)| class)
        .filter(|class| *class != Class::Secret)
}

/// Whether a name is the first part of a multi-part table name (`.github`, `.cargo`).
fn is_first_component(name: &str) -> bool {
    if !may_be_protected(name) {
        return false;
    }
    protected_paths::builtin_entries()
        .iter()
        .filter_map(|(entry, _)| entry.split_once('/').map(|(_, second)| second))
        .any(|second| protected_paths::classify(&format!("{name}/{second}")).is_some())
}

/// A dependency folder name, compared like Seatbelt and APFS compare names (design 13.5 M6):
/// `node_moduleſ`, `diﬆ-packages` and the Kelvin sign are the same folders.
fn is_dependency_dir(name: &[u8]) -> bool {
    if name.is_ascii() {
        return protected_paths::DEPENDENCY_DIRS
            .iter()
            .any(|dir| name.eq_ignore_ascii_case(dir.as_bytes()));
    }
    std::str::from_utf8(name).is_ok_and(protected_paths::is_dependency_dir_name)
}

/// A dependency folder lies strictly above the last component.
fn path_in_dependency_tree(rel: &[u8]) -> bool {
    let mut parts: Vec<&[u8]> = rel.split(|b| *b == b'/').collect();
    parts.pop();
    parts.iter().any(|part| is_dependency_dir(part))
}

/// A recorded path: UTF-8 without control characters (U+0000-U+001F, U+007F); the root is `.`.
fn checked_path(rel: &[u8]) -> Result<String> {
    if rel.is_empty() {
        return Ok(".".to_owned());
    }
    let text = std::str::from_utf8(rel).map_err(|_| {
        unsafe_scan(format!(
            "the path {} is not valid UTF-8",
            shown(&String::from_utf8_lossy(rel))
        ))
    })?;
    if text.chars().any(|c| c.is_ascii_control()) {
        return Err(unsafe_scan(format!(
            "the path {} holds a control character",
            shown(text)
        )));
    }
    Ok(text.to_owned())
}

pub(crate) fn join(parent: &[u8], name: &[u8]) -> Vec<u8> {
    if parent.is_empty() {
        name.to_vec()
    } else {
        let mut out = Vec::with_capacity(parent.len() + 1 + name.len());
        out.extend_from_slice(parent);
        out.push(b'/');
        out.extend_from_slice(name);
        out
    }
}

// ---------------------------------------------------------------------------------------
// The walk

struct Frame {
    fd: OwnedFd,
    rel: Vec<u8>,
    name: Option<String>,
    in_dep: bool,
    /// Inside a folder the table protects as a whole: only secrets and werkWorker state count.
    protected: bool,
    /// Inside a dependency-named folder that is itself protected by name (design 13.3).
    covered: bool,
    /// Inside a `.werkworker` folder: entries are only examined, never judged or read
    /// (design 15.4); it finds the files that have more than one name.
    state_only: bool,
    stat: Stat,
    pending: Vec<PendingDir>,
}

struct PendingDir {
    name: Vec<u8>,
    stat: Stat,
    protected: bool,
    covered: bool,
    state_only: bool,
}

struct Entry {
    name: Vec<u8>,
    name_str: Option<String>,
    stat: Stat,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Objects,
    Extra,
    Targets,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    Gitfile,
    Commondir,
}

struct PendingTarget {
    dir_rel: Vec<u8>,
    file: Vec<u8>,
    kind: TargetKind,
}

enum Resolved {
    Outside,
    Inside(Vec<u8>),
    Bad(String),
}

struct Walker<'a> {
    root_path: &'a Path,
    limits: ScanLimits,
    owned: HashSet<(&'a str, u64, u64, i64)>,
    dev_of: Option<DeviceHook<'a>>,
    root_dev: u64,
    root_stat: Option<Stat>,
    root_fd: Option<OwnedFd>,
    walked: u64,
    frames: Vec<Frame>,
    objects: Vec<ScanObject>,
    extra: Vec<ScanObject>,
    targets: Vec<ScanObject>,
    ancestors: Vec<ScanAncestor>,
    ancestor_seen: HashSet<String>,
    recorded: HashSet<String>,
    findings: Vec<Finding>,
    /// Regular files with several names (and whether the name lies inside a protected
    /// folder): candidates for the other links of a secret, or of a file inside a protected
    /// folder.
    hard_candidates: Vec<(Vec<u8>, Stat, bool)>,
    /// Identities (device, inode) of the files inside `.werkworker` folders that have more
    /// than one name; their other names are secrets (design 15.4).
    state_links: HashSet<(u64, u64)>,
    /// Symlinks with a secret name (relative paths).
    secret_links: Vec<Vec<u8>>,
    pending_targets: Vec<PendingTarget>,
    /// Owned records that exempted a file.
    matched: Vec<OwnedRecord>,
}

impl Walker<'_> {
    fn run(&mut self, root: BorrowedFd<'_>) -> Result<()> {
        let root_fd = root
            .try_clone_to_owned()
            .map_err(|e| unsafe_scan(format!("the workspace descriptor cannot be used ({e})")))?;
        let stat = fstat(root_fd.as_raw_fd())
            .map_err(|e| unsafe_scan(format!("the workspace cannot be examined ({e})")))?;
        let named = std::fs::metadata(self.root_path)
            .map_err(|e| unsafe_scan(format!("the workspace path cannot be examined ({e})")))?;
        {
            use std::os::unix::fs::MetadataExt;
            if (named.dev(), named.ino()) != (stat.dev, stat.ino) {
                return Err(unsafe_scan(
                    "the workspace path is not the folder the scan was given",
                ));
            }
        }
        self.root_dev = stat.dev;
        self.root_stat = Some(stat);
        self.root_fd =
            Some(root_fd.try_clone().map_err(|e| {
                unsafe_scan(format!("the workspace descriptor cannot be used ({e})"))
            })?);
        self.frames.push(Frame {
            fd: root_fd,
            rel: Vec::new(),
            name: None,
            in_dep: false,
            protected: false,
            covered: false,
            state_only: false,
            stat,
            pending: Vec::new(),
        });
        self.list_frame(0)?;
        while let Some(top) = self.frames.last_mut() {
            let Some(next) = top.pending.pop() else {
                self.frames.pop();
                continue;
            };
            self.descend(next)?;
        }
        self.record_hard_links()?;
        self.resolve_secret_links()?;
        self.resolve_targets()?;
        Ok(())
    }

    fn descend(&mut self, next: PendingDir) -> Result<()> {
        let parent = self.frames.len() - 1;
        let parent_fd = self.frames[parent].fd.as_raw_fd();
        let name = cname(&next.name).map_err(|e| unsafe_scan(e.to_string()))?;
        let rel = join(&self.frames[parent].rel, &next.name);
        if !may_search(parent_fd, &name) {
            // Inside a werkWorker state folder only a vanished entry is skipped (design 16.5):
            // a folder the host made unsearchable could hide a hard link to a state file, so it
            // fails closed like the normal walk.
            if next.state_only
                && fstatat(parent_fd, &name).is_err_and(|e| e.raw_os_error() == Some(libc::ENOENT))
            {
                return Ok(());
            }
            if unsearchable_is_skipped(next.stat.uid, effective_uid()) {
                // Nothing inside is reachable for the sandbox either.
                return Ok(());
            }
            return Err(unsafe_scan(format!(
                "the folder {} is yours but cannot be searched, so what is inside cannot be \
                 checked and the sandbox could make it reachable; run `chmod u+x` on it or \
                 remove it",
                shown(&String::from_utf8_lossy(&rel))
            )));
        }
        if self.frames.len() > self.limits.depth {
            return Err(over_limit(format!(
                "folders are nested deeper than {} levels",
                self.limits.depth
            )));
        }
        let fd = match openat_dir(parent_fd, &name) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
            // Inside a state folder an entry that was replaced since it was listed (not a
            // folder any more, or a link) is an identity change: skipped, as below.
            Err(e)
                if next.state_only
                    && matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) =>
            {
                return Ok(());
            }
            Err(e) if e.raw_os_error() == Some(libc::EMFILE) => {
                return Err(over_limit("too many folders are open at once"));
            }
            Err(e) => {
                return Err(unsafe_scan(format!(
                    "the folder {} cannot be listed ({e})",
                    shown(&String::from_utf8_lossy(&rel))
                )));
            }
        };
        let opened = fstat(fd.as_raw_fd()).map_err(|e| unsafe_scan(e.to_string()))?;
        if (opened.dev, opened.ino) != (next.stat.dev, next.stat.ino) {
            if next.state_only {
                return Ok(());
            }
            return Err(unsafe_scan(format!(
                "the folder {} changed while it was scanned",
                shown(&String::from_utf8_lossy(&rel))
            )));
        }
        let parent_frame = &self.frames[parent];
        // No dependency tree starts inside a protected folder (design 13.3): R4 would re-open
        // what R1 and R2 deny there. The folder itself is protected by name instead.
        let in_dep = parent_frame.in_dep || (is_dependency_dir(&next.name) && !next.protected);
        let name_str = std::str::from_utf8(&next.name).ok().map(str::to_owned);
        self.frames.push(Frame {
            fd,
            rel,
            name: name_str,
            in_dep,
            protected: next.protected,
            covered: next.covered,
            state_only: next.state_only,
            stat: opened,
            pending: Vec::new(),
        });
        self.list_frame(self.frames.len() - 1)
    }

    fn lossy_rel(rel: &[u8]) -> String {
        String::from_utf8_lossy(rel).into_owned()
    }

    /// Lists and judges the entries of `frames[idx]`; its sub-folders to enter go to `pending`.
    fn list_frame(&mut self, idx: usize) -> Result<()> {
        let fd = self.frames[idx].fd.as_raw_fd();
        let frame_rel = self.frames[idx].rel.clone();
        let in_dep = self.frames[idx].in_dep;
        let mut protected = self.frames[idx].protected;
        let covered = self.frames[idx].covered;
        let parent_name = self.frames[idx].name.clone();
        let state_only = self.frames[idx].state_only;
        let mut relaxed = in_dep || protected;
        let mut names = match list(fd) {
            Ok(names) => names,
            Err(e) => {
                return Err(unsafe_scan(format!(
                    "the folder {} cannot be listed ({e})",
                    shown(&Self::lossy_rel(&frame_rel))
                )));
            }
        };
        self.walked += names.len() as u64;
        if self.walked > self.limits.entries {
            return Err(over_limit(format!(
                "more than {} entries",
                self.limits.entries
            )));
        }
        names.sort();
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            let c = cname(&name).map_err(|e| unsafe_scan(e.to_string()))?;
            let stat = match fstatat(fd, &c) {
                Ok(stat) => stat,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => {
                    return Err(unsafe_scan(format!(
                        "{} cannot be examined ({e})",
                        shown(&Self::lossy_rel(&join(&frame_rel, &name)))
                    )));
                }
            };
            let dev = match self.dev_of {
                Some(hook) => hook(&Self::lossy_rel(&join(&frame_rel, &name)), stat.dev),
                None => stat.dev,
            };
            if dev != self.root_dev && state_only {
                // Not followed: only the files of this device can share an inode with the
                // workspace's other names.
                continue;
            }
            if dev != self.root_dev {
                return Err(unsafe_scan(format!(
                    "{} is on another device (a mount point or a subvolume)",
                    shown(&Self::lossy_rel(&join(&frame_rel, &name)))
                )));
            }
            let name_str = std::str::from_utf8(&name).ok().map(str::to_owned);
            entries.push(Entry {
                name,
                name_str,
                stat,
            });
        }

        // Inside a werkWorker state folder nothing is judged or recorded and nothing is read:
        // the entries are only examined, to find the files that have more than one name.
        if state_only {
            let mut descend = Vec::new();
            for entry in &entries {
                match entry.stat.kind() {
                    ObjectKind::File if entry.stat.nlink > 1 => {
                        self.state_links.insert((entry.stat.dev, entry.stat.ino));
                    }
                    ObjectKind::Dir => descend.push(PendingDir {
                        name: entry.name.clone(),
                        stat: entry.stat,
                        protected: true,
                        covered: true,
                        state_only: true,
                    }),
                    _ => {}
                }
            }
            descend.reverse();
            self.frames[idx].pending = descend;
            return Ok(());
        }

        // A folder that git would open as a repository (not below dependency trees). Below the
        // root it is recorded as a whole and walked like the contents of an AutoRun folder:
        // only secrets and werkWorker state are recorded inside. A shaped root stays as it is.
        if !relaxed && self.judge_shape(idx, &entries)? && idx > 0 {
            self.frames[idx].protected = true;
            protected = true;
            relaxed = true;
        }

        let mut descend = Vec::new();
        for entry in &entries {
            let rel = join(&frame_rel, &entry.name);
            let kind = entry.stat.kind();
            let is_dir = kind == ObjectKind::Dir;
            let class = entry
                .name_str
                .as_deref()
                .and_then(|n| classify_entry(parent_name.as_deref(), n, is_dir));
            if kind == ObjectKind::File && entry.stat.nlink > 1 {
                self.hard_candidates
                    .push((rel.clone(), entry.stat, protected));
            }
            let enter = is_dir;
            let mut enter_state = false;
            let mut enter_protected = protected;
            let mut enter_covered = covered;
            if protected && !in_dep && is_dir && !covered && is_dependency_dir(&entry.name) {
                self.record_walked(
                    idx,
                    Slot::Extra,
                    &rel,
                    Class::Repository,
                    &entry.stat,
                    false,
                )?;
                enter_covered = true;
            }
            if relaxed {
                match (class, kind) {
                    // A link named like werkWorker state is never an object (D-impl-80).
                    (Some(Class::WwState), ObjectKind::Symlink) => self.find(
                        &rel,
                        Some(Class::WwState),
                        FindingKind::LinkNamedLikeMetadata,
                        "a link named like werkWorker state; it is never followed",
                    )?,
                    (Some(Class::WwState), _) => {
                        self.record_walked(
                            idx,
                            Slot::Objects,
                            &rel,
                            Class::WwState,
                            &entry.stat,
                            in_dep,
                        )?;
                        // A state folder is entered to examine its entries only (15.4).
                        enter_state = is_dir;
                    }
                    (Some(Class::Secret), ObjectKind::File) => {
                        self.record_secret(idx, &rel, &entry.stat, in_dep)?;
                    }
                    (Some(Class::Secret), ObjectKind::Symlink) => {
                        self.secret_links.push(rel.clone())
                    }
                    _ => {}
                }
            } else {
                let first =
                    class.is_none() && entry.name_str.as_deref().is_some_and(is_first_component);
                match kind {
                    ObjectKind::Symlink => match class {
                        Some(Class::Secret) => self.secret_links.push(rel.clone()),
                        Some(c) => self.find(
                            &rel,
                            Some(c),
                            FindingKind::LinkNamedLikeMetadata,
                            "a link named like repository, editor or tool configuration; it is never followed",
                        )?,
                        None if first => self.find(
                            &rel,
                            None,
                            FindingKind::LinkNamedLikeMetadata,
                            "a link named like the folder of repository or tool configuration; it is never followed",
                        )?,
                        None => {}
                    },
                    ObjectKind::Dir => match class {
                        Some(Class::WwState) => {
                            self.record_walked(idx, Slot::Objects, &rel, Class::WwState, &entry.stat, false)?;
                            enter_state = true;
                        }
                        Some(Class::Repository) => {
                            // Walked like an AutoRun folder: secrets and werkWorker state only.
                            self.record_walked(idx, Slot::Objects, &rel, Class::Repository, &entry.stat, false)?;
                            enter_protected = true;
                        }
                        Some(Class::AutoRun) => {
                            self.record_walked(idx, Slot::Objects, &rel, Class::AutoRun, &entry.stat, false)?;
                            enter_protected = true;
                        }
                        _ => {}
                    },
                    ObjectKind::File | ObjectKind::Other => match class {
                        Some(Class::Secret) => {
                            if kind == ObjectKind::File {
                                self.record_secret(idx, &rel, &entry.stat, false)?;
                            }
                        }
                        Some(c) => {
                            if entry.stat.nlink > 1 {
                                self.find(
                                    &rel,
                                    Some(c),
                                    FindingKind::MultiLinkNamedLikeMetadata,
                                    "a file with several names (hard links) named like repository, editor or tool configuration",
                                )?;
                            } else {
                                self.record_walked(idx, Slot::Objects, &rel, c, &entry.stat, false)?;
                                if c == Class::Repository && kind == ObjectKind::File {
                                    self.pending_targets.push(PendingTarget {
                                        dir_rel: frame_rel.clone(),
                                        file: entry.name.clone(),
                                        kind: TargetKind::Gitfile,
                                    });
                                }
                            }
                        }
                        None if first && entry.stat.nlink > 1 => self.find(
                            &rel,
                            None,
                            FindingKind::MultiLinkNamedLikeMetadata,
                            "a file with several names (hard links) named like the folder of repository or tool configuration",
                        )?,
                        None => {}
                    },
                }
            }
            if enter {
                descend.push(PendingDir {
                    name: entry.name.clone(),
                    stat: entry.stat,
                    protected: enter_protected,
                    covered: enter_covered,
                    state_only: enter_state,
                });
            }
        }
        descend.reverse();
        self.frames[idx].pending = descend;
        Ok(())
    }

    /// Decides whether `frames[idx]` is repository-shaped; if so records it, notes member links
    /// and a `commondir` to follow. Returns whether it is shaped.
    fn judge_shape(&mut self, idx: usize, entries: &[Entry]) -> Result<bool> {
        let mut members = 0u8;
        let mut member_links = Vec::new();
        let mut heads = Vec::new();
        let mut commondir = None;
        for entry in entries {
            let member = entry.name_str.as_deref().map_or(0, shape_member);
            members |= member;
            if member != 0 && entry.stat.kind() == ObjectKind::Symlink {
                member_links.push(entry.name.clone());
            }
            if member == 1 {
                heads.push(entry);
            }
            if member == MEMBER_COMMONDIR {
                commondir = Some(entry.name.clone());
            }
        }
        if !members_make_shape(members) {
            return Ok(false);
        }
        let fd = self.frames[idx].fd.as_raw_fd();
        if !heads.iter().any(|head| head_counts(fd, head)) {
            return Ok(false);
        }
        let rel = self.frames[idx].rel.clone();
        let stat = self.frames[idx].stat;
        // The folder itself is the object: its ancestors end one level up.
        if idx > 0 {
            self.add_frame_ancestors(idx - 1)?;
        }
        self.record(
            Slot::Extra,
            &rel,
            Class::Repository,
            &stat,
            self.frames[idx].in_dep,
        )?;
        for name in member_links {
            let path = join(&rel, &name);
            self.find(
                &path,
                Some(Class::Repository),
                FindingKind::LinkInRepositoryShape,
                "a link in the place of HEAD, objects, refs or commondir of a folder git opens as a repository",
            )?;
        }
        if let Some(file) = commondir {
            self.pending_targets.push(PendingTarget {
                dir_rel: rel,
                file,
                kind: TargetKind::Commondir,
            });
        }
        Ok(true)
    }

    // ------------------------------------------------------------------ recording

    fn find(
        &mut self,
        rel: &[u8],
        class: Option<Class>,
        kind: FindingKind,
        reason: &str,
    ) -> Result<()> {
        let path = checked_path(rel)?;
        let finding = Finding {
            path,
            class,
            kind,
            reason: reason.to_owned(),
        };
        if !self.findings.contains(&finding) {
            self.findings.push(finding);
        }
        Ok(())
    }

    fn add_ancestor(&mut self, rel: &[u8], stat: &Stat) -> Result<()> {
        let path = checked_path(rel)?;
        if self.ancestor_seen.insert(path.clone()) {
            self.ancestors.push(ScanAncestor {
                path,
                dev: stat.dev,
                ino: stat.ino,
            });
        }
        Ok(())
    }

    /// The folders `frames[1..=upto]`.
    fn add_frame_ancestors(&mut self, upto: usize) -> Result<()> {
        for i in 1..=upto {
            let rel = self.frames[i].rel.clone();
            let stat = self.frames[i].stat;
            self.add_ancestor(&rel, &stat)?;
        }
        Ok(())
    }

    /// Records an object found in `frames[idx]` (ancestors included).
    fn record_walked(
        &mut self,
        idx: usize,
        slot: Slot,
        rel: &[u8],
        class: Class,
        stat: &Stat,
        in_dep: bool,
    ) -> Result<()> {
        self.add_frame_ancestors(idx)?;
        self.record(slot, rel, class, stat, in_dep)
    }

    fn record_secret(&mut self, idx: usize, rel: &[u8], stat: &Stat, in_dep: bool) -> Result<()> {
        if in_dep {
            let path = checked_path(rel)?;
            if self
                .owned
                .contains(&(path.as_str(), stat.dev, stat.ino, stat.ctime_ns))
            {
                self.matched.push(OwnedRecord {
                    path,
                    dev: stat.dev,
                    ino: stat.ino,
                    ctime_ns: stat.ctime_ns,
                });
                return Ok(());
            }
        }
        self.record_walked(idx, Slot::Objects, rel, Class::Secret, stat, in_dep)
    }

    fn record(
        &mut self,
        slot: Slot,
        rel: &[u8],
        class: Class,
        stat: &Stat,
        in_dep: bool,
    ) -> Result<()> {
        let path = checked_path(rel)?;
        if !self.recorded.insert(path.clone()) {
            return Ok(());
        }
        let total = self.objects.len() + self.extra.len() + self.targets.len();
        if total >= self.limits.objects {
            return Err(over_limit(format!(
                "more than {} protected objects",
                self.limits.objects
            )));
        }
        let object = ScanObject {
            path,
            class,
            kind: stat.kind(),
            dev: stat.dev,
            ino: stat.ino,
            nlink: stat.nlink,
            ctime_ns: stat.ctime_ns,
            size: stat.size,
            in_dependency_tree: in_dep,
        };
        match slot {
            Slot::Objects => self.objects.push(object),
            Slot::Extra => self.extra.push(object),
            Slot::Targets => self.targets.push(object),
        }
        Ok(())
    }

    // ------------------------------------------------------------------ after the walk

    /// `lstat` of a path below the root without following anything, with the folders on the way.
    fn stat_beneath(&self, rel: &[u8]) -> Result<Option<Beneath>> {
        let root = self.root_fd.as_ref().expect("root is open during the scan");
        let parts: Vec<&[u8]> = rel
            .split(|b| *b == b'/')
            .filter(|p| !p.is_empty())
            .collect();
        let Some((last, dirs)) = parts.split_last() else {
            return Ok(self.root_stat.map(|stat| (Vec::new(), stat)));
        };
        let mut chain = Vec::new();
        let mut current: Option<OwnedFd> = None;
        let mut prefix: Vec<u8> = Vec::new();
        for part in dirs {
            let name = cname(part).map_err(|e| unsafe_scan(e.to_string()))?;
            let at = current
                .as_ref()
                .map_or(root.as_raw_fd(), |fd| fd.as_raw_fd());
            let fd = match openat_dir(at, &name) {
                Ok(fd) => fd,
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(unsafe_scan(format!("a folder cannot be opened ({e})"))),
            };
            prefix = join(&prefix, part);
            let stat = fstat(fd.as_raw_fd()).map_err(|e| unsafe_scan(e.to_string()))?;
            chain.push((prefix.clone(), stat));
            current = Some(fd);
        }
        let at = current
            .as_ref()
            .map_or(root.as_raw_fd(), |fd| fd.as_raw_fd());
        let name = cname(last).map_err(|e| unsafe_scan(e.to_string()))?;
        match fstatat(at, &name) {
            Ok(stat) => Ok(Some((chain, stat))),
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => Ok(None),
            Err(e) => Err(unsafe_scan(format!("an object cannot be examined ({e})"))),
        }
    }

    /// Records a path found after the walk, with its ancestors.
    fn record_found(
        &mut self,
        slot: Slot,
        rel: &[u8],
        class: Class,
        ancestors: &[(Vec<u8>, Stat)],
        stat: &Stat,
    ) -> Result<()> {
        for (path, stat) in ancestors {
            self.add_ancestor(path, stat)?;
        }
        self.record(slot, rel, class, stat, path_in_dependency_tree(rel))
    }

    /// Every other name of a recorded secret file met in the walk is a secret too. Every other
    /// name of a file inside a protected folder (`notes.txt` linked to `.git/config`) is
    /// protected too: it goes into the protected slots (design 13.5 M5), unless it lies inside
    /// a protected folder itself.
    fn record_hard_links(&mut self) -> Result<()> {
        // The identities whose every name is a secret: secret files, werkWorker state files
        // and the files with more than one name inside werkWorker state folders (15.4).
        let mut secrets: HashSet<(u64, u64)> = self
            .objects
            .iter()
            .filter(|o| {
                matches!(o.class, Class::Secret | Class::WwState)
                    && o.kind == ObjectKind::File
                    && o.nlink > 1
            })
            .map(|o| (o.dev, o.ino))
            .collect();
        secrets.extend(self.state_links.iter().copied());
        let inside: HashSet<(u64, u64)> = self
            .hard_candidates
            .iter()
            .filter(|(_, _, protected)| *protected)
            .map(|(_, stat, _)| (stat.dev, stat.ino))
            .collect();
        if secrets.is_empty() && inside.is_empty() {
            return Ok(());
        }
        let candidates = std::mem::take(&mut self.hard_candidates);
        for (rel, stat, protected) in candidates {
            let id = (stat.dev, stat.ino);
            let (secret, shared) = (secrets.contains(&id), inside.contains(&id));
            if (!secret && !shared) || self.recorded.contains(&checked_path(&rel)?) {
                continue;
            }
            if let Some((chain, now)) = self.stat_beneath(&rel)? {
                if secret {
                    self.record_found(Slot::Objects, &rel, Class::Secret, &chain, &now)?;
                } else if !protected {
                    self.record_found(Slot::Extra, &rel, Class::Repository, &chain, &now)?;
                }
            }
        }
        Ok(())
    }

    /// A link with a secret name records its target when that lies inside the root.
    fn resolve_secret_links(&mut self) -> Result<()> {
        let links = std::mem::take(&mut self.secret_links);
        for rel in links {
            let full = self.root_path.join(OsStr::from_bytes(&rel));
            let Ok(canonical) = std::fs::canonicalize(&full) else {
                continue;
            };
            let Ok(inside) = canonical.strip_prefix(self.root_path) else {
                continue;
            };
            let target = inside.as_os_str().as_bytes().to_vec();
            if target.is_empty() {
                continue;
            }
            if let Some((chain, stat)) = self.stat_beneath(&target)?
                && stat.kind() == ObjectKind::File
            {
                self.record_found(Slot::Targets, &target, Class::Secret, &chain, &stat)?;
            }
        }
        Ok(())
    }

    /// `gitdir:` files and `commondir` files: the target inside the root is protected too.
    fn resolve_targets(&mut self) -> Result<()> {
        let git_dirs: Vec<String> = self
            .objects
            .iter()
            .filter(|o| o.class == Class::Repository && o.kind == ObjectKind::Dir)
            .map(|o| o.path.clone())
            .collect();
        let items = std::mem::take(&mut self.pending_targets);
        for item in items {
            let file_rel = join(&item.dir_rel, &item.file);
            let bad = |this: &mut Self, why: &str| {
                let (kind, what) = match item.kind {
                    TargetKind::Gitfile => (FindingKind::UnresolvableGitfile, "its gitdir"),
                    TargetKind::Commondir => (FindingKind::UnresolvableCommondir, "its commondir"),
                };
                this.find(
                    &file_rel,
                    Some(Class::Repository),
                    kind,
                    &format!(
                        "{what} {why}; git could read configuration from somewhere not checked"
                    ),
                )
            };
            let text = match self.read_small(&item.dir_rel, &item.file) {
                Ok(text) => text,
                Err(why) => {
                    bad(self, &why)?;
                    continue;
                }
            };
            let wanted = match item.kind {
                TargetKind::Gitfile => parse_gitfile(&text),
                TargetKind::Commondir => parse_commondir(&text),
            };
            let resolved = match wanted {
                Ok(text) => self.resolve(&item.dir_rel, &text)?,
                Err(why) => Resolved::Bad(why),
            };
            match resolved {
                Resolved::Outside => {}
                Resolved::Bad(why) => bad(self, &why)?,
                Resolved::Inside(rel) => {
                    let path = checked_path(&rel)?;
                    let covered = git_dirs
                        .iter()
                        .any(|dir| path == *dir || path.starts_with(&format!("{dir}/")));
                    if covered {
                        continue;
                    }
                    if let Some((chain, stat)) = self.stat_beneath(&rel)? {
                        self.record_found(Slot::Extra, &rel, Class::Repository, &chain, &stat)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Small text of a regular file, never through a link.
    fn read_small(&self, dir_rel: &[u8], name: &[u8]) -> std::result::Result<Vec<u8>, String> {
        let root = self.root_fd.as_ref().expect("root is open during the scan");
        let mut current: Option<OwnedFd> = None;
        for part in dir_rel.split(|b| *b == b'/').filter(|p| !p.is_empty()) {
            let c = cname(part).map_err(|e| e.to_string())?;
            let at = current
                .as_ref()
                .map_or(root.as_raw_fd(), |fd| fd.as_raw_fd());
            current = Some(openat_dir(at, &c).map_err(|e| format!("cannot be read ({e})"))?);
        }
        let at = current
            .as_ref()
            .map_or(root.as_raw_fd(), |fd| fd.as_raw_fd());
        let c = cname(name).map_err(|e| e.to_string())?;
        let file = openat(at, &c, libc::O_RDONLY | libc::O_NONBLOCK)
            .map_err(|_| "is a link or cannot be read".to_owned())?;
        let stat = fstat(file.as_raw_fd()).map_err(|e| format!("cannot be read ({e})"))?;
        if stat.kind() != ObjectKind::File || stat.size > SMALL_TEXT {
            return Err("is not a small ordinary file".to_owned());
        }
        let mut bytes = Vec::new();
        std::fs::File::from(file)
            .take(SMALL_TEXT + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot be read ({e})"))?;
        if bytes.len() as u64 > SMALL_TEXT {
            return Err("is not a small ordinary file".to_owned());
        }
        Ok(bytes)
    }

    /// Resolves a `gitdir:` or `commondir` text without following a link inside the root.
    /// `..` may only lead the text; inside the root every folder on the way must be a real
    /// folder and the target must exist (`stat_beneath` follows nothing). A target outside
    /// the root is ignored unless a link outside leads back into it.
    fn resolve(&self, dir_rel: &[u8], text: &str) -> Result<Resolved> {
        let mut seen_name = false;
        let mut parts = Vec::new();
        for part in text.split('/').filter(|p| !p.is_empty() && *p != ".") {
            if part == ".." {
                if seen_name {
                    return Ok(Resolved::Bad("uses `..` after a folder name".to_owned()));
                }
            } else {
                seen_name = true;
            }
            parts.push(part);
        }
        let start = if text.starts_with('/') {
            PathBuf::from("/")
        } else {
            self.root_path.join(OsStr::from_bytes(dir_rel))
        };
        let mut joined = start;
        for part in &parts {
            joined.push(part);
        }
        let target = lexical(&joined);
        match target.strip_prefix(self.root_path) {
            Ok(inside) => {
                let rel = inside.as_os_str().as_bytes().to_vec();
                match self.stat_beneath(&rel)? {
                    Some((_, stat)) if stat.kind() != ObjectKind::Symlink => {
                        Ok(Resolved::Inside(rel))
                    }
                    _ => Ok(Resolved::Bad(
                        "points at something that does not exist or passes through a link"
                            .to_owned(),
                    )),
                }
            }
            Err(_) => match std::fs::canonicalize(&target) {
                Ok(real) if real.starts_with(self.root_path) => Ok(Resolved::Bad(
                    "reaches the workspace through a link outside it".to_owned(),
                )),
                _ => Ok(Resolved::Outside),
            },
        }
    }
}

/// Whether a HEAD entry is one git opens: a link, a file with several names, a file that
/// cannot be read (fail closed) or one whose bytes git accepts. A folder in its place is not
/// opened by git.
fn head_counts(dir: RawFd, entry: &Entry) -> bool {
    match entry.stat.kind() {
        ObjectKind::Dir => return false,
        ObjectKind::Symlink | ObjectKind::Other => return true,
        ObjectKind::File => {}
    }
    if entry.stat.nlink > 1 {
        return true;
    }
    let Ok(name) = cname(&entry.name) else {
        return true;
    };
    let Ok(file) = openat(dir, &name, libc::O_RDONLY | libc::O_NONBLOCK) else {
        return true;
    };
    let mut head = Vec::with_capacity(64);
    if std::fs::File::from(file)
        .take(256)
        .read_to_end(&mut head)
        .is_err()
    {
        return true;
    }
    head_bytes_count(&head)
}

/// The path of a `gitdir:` file as git reads it: `gitdir: ` then the path, trailing CR/LF dropped.
fn parse_gitfile(bytes: &[u8]) -> std::result::Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "is not readable text".to_owned())?;
    let Some(rest) = text.strip_prefix("gitdir: ") else {
        return Err("does not start with `gitdir: `".to_owned());
    };
    let rest = rest.trim_end_matches(['\r', '\n']);
    if rest.is_empty() || rest.contains('\0') {
        return Err("is empty or not readable".to_owned());
    }
    Ok(rest.to_owned())
}

/// The path of a `commondir` file: trailing CR/LF dropped. A NUL byte is refused (git would
/// read only the text before it; the file is not what it seems).
fn parse_commondir(bytes: &[u8]) -> std::result::Result<String, String> {
    if bytes.contains(&0) {
        return Err("contains a NUL byte".to_owned());
    }
    let mut bytes = bytes;
    while let Some((last, rest)) = bytes.split_last() {
        if matches!(last, b'\n' | b'\r') {
            bytes = rest;
        } else {
            break;
        }
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "is not readable text".to_owned())?;
    if text.is_empty() {
        return Err("is empty".to_owned());
    }
    Ok(text.to_owned())
}

/// `.` and `..` resolved without touching the file system.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
#[path = "launch_scan_tests.rs"]
mod tests;
