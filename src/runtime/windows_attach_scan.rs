//! Scans of an attached folder for repository metadata that appeared after the attach.
//!
//! The attach walk protects the protected names (`.git`, `.husky`, `.vscode`, `.werkworker`,
//! `.github\workflows`) that exist at that moment. A repository the user clones into the folder
//! later, or an editor folder the user creates, is owned by the user, inherits the sandbox's
//! Modify grant and carries no deny: the payload could rewrite `.git\config` (`core.fsmonitor`)
//! or `.vscode\tasks.json` and have the user's own tools run its code.
//!
//! Two scans, both as the launching user, no privilege (the owner of an object may always
//! change its DACL), under the invocation lock:
//!
//! * the PRE-RUN scan (`scan_protected_names`) protects what is the user's (or Administrators'
//!   or SYSTEM's), lists what the sandbox owns, and refuses what is neither (or a link or
//!   multi-link file with a protected name, which it never follows). Every refusal is also
//!   recorded as a finding, so `ww sandbox review` lists it. It records a baseline (identity of
//!   every candidate it saw, below `node_modules` too);
//! * the POST-RUN scan (`post_run_scan`) runs after the payload's job drained. Whatever
//!   protected-name object, link, multi-link file, gitfile or bare-repository-shaped folder
//!   is not protected and not in the baseline appeared during the run and is therefore
//!   sandbox-made by elimination: it becomes a finding that blocks further launches until
//!   it is reviewed.
//!
//! Neither scan follows reparse points. Both are bounded by an entry count only (a wall clock
//! would make the result depend on disk speed); a folder over the bound is refused.
use super::*;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub(super) struct ScanLimits {
    pub entries: u64,
    /// Generous safety net against a stuck disk, not the working limit.
    pub time: Duration,
}
impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            entries: 1_000_000,
            time: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScanMode {
    /// Launch: protect what is the host's, refuse what is neither the host's nor the sandbox's.
    Protect,
    /// Detach and doctor: change nothing, record everything.
    Report,
}

/// Something the launch cannot use (`Protect`): the launch is refused and the object becomes a
/// finding, so `ww sandbox review` lists it and `--accept` can retry.
#[derive(Clone, Debug)]
pub(super) struct Refusal {
    pub finding: Finding,
    /// The text of the `attach_metadata_unsafe` refusal.
    pub message: String,
}

/// Paths are relative to the scanned folder.
#[derive(Debug, Default)]
pub(super) struct ScanOutcome {
    /// Host-owned objects this scan protected (`Protect`).
    pub protected: Vec<String>,
    /// Host-owned objects without the sandbox denies (`Report`).
    pub unprotected: Vec<String>,
    pub sandbox_owned: Vec<String>,
    /// Neither host nor sandbox owned, unreadable, or a link / multi-link file with a protected
    /// name (`Report`; `Protect` refuses instead).
    pub foreign: Vec<String>,
    /// `Protect`: what could not be protected (the scan goes on, so all of it is known).
    pub refusals: Vec<Refusal>,
    /// Report mode: where junctions with a protected name lead (inside or outside the folder).
    pub link_targets: Vec<PathBuf>,
    /// Identity of every candidate seen (lower-case relative path -> file id), for the
    /// post-run scan. Only filled when the scan went below `node_modules` (`deep`).
    pub baseline: HashMap<String, String>,
    pub entries: u64,
}
impl ScanOutcome {
    /// `Protect`: records a refusal; `Report`: lists the object as foreign.
    fn refuse(&mut self, mode: ScanMode, relative: &str, kind: String, owner: String, why: &str) {
        let shown = if relative.is_empty() { "." } else { relative };
        match mode {
            ScanMode::Protect => self.refusals.push(Refusal {
                finding: Finding {
                    path: shown.to_owned(),
                    kind,
                    owner,
                    via: None,
                    shape: false,
                },
                message: unsafe_metadata(shown, why).message,
            }),
            ScanMode::Report => self.foreign.push(shown.to_owned()),
        }
    }
}

/// The post-run check could not read part of the folder (the caller records that as a finding).
fn cannot_check(relative: &str, why: &str) -> WorkerError {
    let shown = if relative.is_empty() { "." } else { relative };
    WorkerError::new("attach_metadata_unsafe", format!("{shown}: {why}"))
}

fn unsafe_metadata(relative: &str, why: &str) -> WorkerError {
    WorkerError::new(
        "attach_metadata_unsafe",
        format!(
            "{relative}: {why}. It was left as it is and the run was not started; `ww sandbox review` lists it. Inspect it and delete it if you did not create it; if it is yours, run `ww sandbox review --accept <path>`, which retries the protection and names anything still in the way"
        ),
    )
}

/// The refusal for a folder over the entry bound: names the biggest subfolder, because a
/// sandbox build output (`target`) is the usual cause and the user can act on that.
fn too_big(limits: &ScanLimits, sizes: &HashMap<String, u64>) -> WorkerError {
    let largest = sizes
        .iter()
        .max_by_key(|(_, count)| **count)
        .map(|(name, count)| format!(" The largest part is `{name}` with {count} entries."))
        .unwrap_or_default();
    WorkerError::new(
        "attach_scan_limit",
        format!(
            "The attached folder is too large to verify before the run (more than {} entries, or the check took more than {} s).{largest} Delete what you do not need (build output the sandbox made, for example), or detach the folder and attach a smaller one",
            limits.entries,
            limits.time.as_secs()
        ),
    )
}

/// Opens an object for reading and changing its access list only (what the owner always may).
fn open_dac(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?)
}

fn joined(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}\\{name}")
    }
}

/// Who owns an object, as the scans judge it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnerClass {
    /// The user, Administrators (what an elevated shell of the user makes objects owned by) or
    /// SYSTEM: the same `trusted_owner` rule as the project settings.
    Host,
    /// One of the three sandbox SIDs.
    Sandbox,
    Other,
}

pub(super) fn owner_class(owner: &str, sids: &SandboxSids) -> OwnerClass {
    if trusted_owner(owner, &sids.host) {
        OwnerClass::Host
    } else if sids.all().contains(&owner) {
        OwnerClass::Sandbox
    } else {
        OwnerClass::Other
    }
}

/// The owner as findings and messages show it.
pub(super) fn owner_label(owner: &str, sids: &SandboxSids) -> String {
    if owner == sids.host {
        "you".to_owned()
    } else if owner == ADMINISTRATORS_SID {
        "Administrators".to_owned()
    } else if owner == SYSTEM_SID {
        "SYSTEM".to_owned()
    } else if sids.all().contains(&owner) {
        "the sandbox".to_owned()
    } else {
        owner.to_owned()
    }
}

/// The owner of an object (`None`: it cannot be read).
fn owner_of(path: &Path) -> Option<String> {
    let file = open_object(path, false).ok()?;
    read_security(&file).ok().map(|security| security.owner)
}

fn label_of(path: &Path, sids: &SandboxSids) -> String {
    owner_of(path).map_or_else(|| "unknown".to_owned(), |o| owner_label(&o, sids))
}

/// A git dir the sandbox owns leads nowhere: git refuses it ("dubious ownership"), so where its
/// `commondir` points is neither followed nor judged (else the sandbox could get any folder of
/// the user protected or reported through it). Unreadable counts as not the sandbox's.
pub(super) fn sandbox_owned(path: &Path, sids: &SandboxSids) -> bool {
    owner_of(path).is_some_and(|owner| owner_class(&owner, sids) == OwnerClass::Sandbox)
}

/// Counts entries against the bound and remembers where they are (first path component).
struct Budget {
    limits: ScanLimits,
    started: Instant,
    entries: u64,
    sizes: HashMap<String, u64>,
}
impl Budget {
    fn new(limits: ScanLimits) -> Self {
        Self {
            limits,
            started: Instant::now(),
            entries: 0,
            sizes: HashMap::new(),
        }
    }
    fn count(&mut self, relative: &str) -> Result<()> {
        self.entries += 1;
        let top = relative.split('\\').next().unwrap_or(relative);
        *self.sizes.entry(top.to_owned()).or_default() += 1;
        if self.entries > self.limits.entries || self.started.elapsed() >= self.limits.time {
            return Err(too_big(&self.limits, &self.sizes));
        }
        if self.entries.is_multiple_of(100_000) {
            progress(format!("Checking the folder... {} entries", self.entries));
        }
        Ok(())
    }
}

/// Whether a folder looks like a git repository git opens from inside it (a bare repository
/// with `safe.bareRepository` at its default `all`, or a git directory borrowing its objects
/// through `commondir`): a HEAD that counts, and objects and refs or a `commondir`.
pub(super) fn bare_repository_shaped(dir: &Path) -> bool {
    // A link (junction) or a plain file in place of one of them is a member too: git only needs
    // the names to exist.
    let members = ["HEAD", "objects", "refs", "commondir"]
        .iter()
        .filter(|name| std::fs::symlink_metadata(dir.join(name)).is_ok())
        .fold(0u8, |bits, name| bits | shape_member(name));
    is_shape(members, dir)
}

/// Bit of HEAD, objects, refs, commondir (any kind of object: a link in their place is followed).
fn shape_member(name: &str) -> u8 {
    match name.to_ascii_lowercase().as_str() {
        "head" => 1,
        "objects" => 2,
        "refs" => 4,
        "commondir" => 8,
        _ => 0,
    }
}
const MEMBER_HEAD: u8 = 1;
const MEMBER_OBJECTS_REFS: u8 = 6;
const MEMBER_COMMONDIR: u8 = 8;

/// The shape: HEAD counts AND (objects and refs, or a `commondir`).
fn is_shape(members: u8, dir: &Path) -> bool {
    members & MEMBER_HEAD != 0
        && (members & MEMBER_OBJECTS_REFS == MEMBER_OBJECTS_REFS || members & MEMBER_COMMONDIR != 0)
        && head_counts(&dir.join("HEAD"))
}

/// Whether a HEAD is one git opens: a link, a multi-link file or an unreadable one (fail
/// closed), or a plain file whose bytes git accepts (`head_bytes_count`). A HEAD folder is not
/// opened by git.
fn head_counts(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if is_link(metadata.file_attributes()) {
        return true;
    }
    if metadata.is_dir() {
        return false;
    }
    if path_link_count(path).is_some_and(|n| n > 1) {
        return true;
    }
    // git reads at most 255 bytes of HEAD.
    let mut head = Vec::with_capacity(64);
    if File::open(path)
        .and_then(|file| file.take(256).read_to_end(&mut head))
        .is_err()
    {
        return true;
    }
    head_bytes_count(&head)
}

/// git's `validate_headref` on the raw bytes: `ref:`, any run of space, tab, CR and LF, then
/// `refs/`; or at least 40 bytes whose first 40 are hex digits (whatever follows, which covers
/// a 64-digit id too). Nothing is trimmed in front and no encoding is assumed.
fn head_bytes_count(head: &[u8]) -> bool {
    if let Some(rest) = head.strip_prefix(b"ref:") {
        let start = rest
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(rest.len());
        if rest[start..].starts_with(b"refs/") {
            return true;
        }
    }
    head.len() >= 40 && head[..40].iter().all(u8::is_ascii_hexdigit)
}

/// Whether two path components name the same thing (NTFS compares names case-insensitively).
fn same_component(a: &std::path::Component, b: &std::path::Component) -> bool {
    a.as_os_str().to_string_lossy().to_lowercase() == b.as_os_str().to_string_lossy().to_lowercase()
}

/// Where a `commondir` file of `dir` leads, relative to `root`, read as git reads it: the text
/// ends at a NUL, only trailing CR/LF are dropped, and Windows resolves `.`, `..` and a
/// trailing space or dot of the last name (GetFullPathNameW, what git's open does). Never
/// through a link. `Ok(None)`: the target does not exist. `Err`: it leads out of the folder,
/// is absolute, names a folder Windows would read under another name, or cannot be
/// understood: git would read configuration from somewhere unaccounted for.
pub(super) fn resolve_commondir(
    root: &Path,
    dir: &Path,
) -> std::result::Result<Option<String>, String> {
    let file = dir.join("commondir");
    let metadata = std::fs::symlink_metadata(&file)
        .map_err(|e| format!("its commondir cannot be read ({e})"))?;
    if is_link(metadata.file_attributes()) || !metadata.is_file() || metadata.len() > 4096 {
        return Err("its commondir is a link, not a file, or too large".into());
    }
    let mut bytes =
        std::fs::read(&file).map_err(|e| format!("its commondir cannot be read ({e})"))?;
    if let Some(end) = bytes.iter().position(|b| *b == 0) {
        bytes.truncate(end);
    }
    while bytes.last().is_some_and(|b| matches!(b, b'\n' | b'\r')) {
        bytes.pop();
    }
    let text =
        String::from_utf8(bytes).map_err(|_| "its commondir is not readable text".to_owned())?;
    if text.is_empty() || text.contains(':') || text.starts_with(['\\', '/']) {
        return Err("its commondir is empty or absolute".into());
    }
    let full = std::path::absolute(plain(dir).join(&text))
        .map_err(|e| format!("its commondir cannot be followed ({e})"))?;
    let plain_root = plain(root);
    let base: Vec<_> = plain_root.components().collect();
    let all: Vec<_> = full.components().collect();
    if all.len() < base.len() || !all.iter().zip(&base).all(|(a, b)| same_component(a, b)) {
        return Err("its commondir points outside the attached folder".into());
    }
    let mut parts = Vec::new();
    for component in &all[base.len()..] {
        match component {
            std::path::Component::Normal(name) => parts.push(name.to_string_lossy().into_owned()),
            _ => return Err("its commondir cannot be understood".into()),
        }
    }
    if parts.is_empty() {
        return Err("its commondir points at the attached folder itself".into());
    }
    // Windows drops a trailing space or dot of a name only in some places: what git opens
    // through such a name is not certain.
    if parts.iter().any(|part| part.ends_with([' ', '.'])) {
        return Err("its commondir names a folder with a trailing space or dot".into());
    }
    let mut current = root.to_path_buf();
    for part in &parts {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(m) if is_link(m.file_attributes()) => {
                return Err("its commondir goes through a link".into());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("its commondir cannot be followed ({error})")),
        }
    }
    Ok(Some(parts.join("\\")))
}

const BARE_KIND: &str = "bare git repository (HEAD with objects and refs, or a commondir)";
const MEMBER_LINK_KIND: &str = "link inside a folder that git would open as a repository";

/// A folder git opens as a repository (see `is_shape`). The attached root
/// itself is judged too (git skips the empty `.git` placeholder and opens the root).
#[allow(clippy::too_many_arguments)]
fn shaped_folder(
    root: &Path,
    dir: &Path,
    relative_dir: &str,
    members: u8,
    member_links: &[String],
    sids: &SandboxSids,
    mode: ScanMode,
    known: &HashSet<String>,
    in_modules: bool,
    outcome: &mut ScanOutcome,
) -> Result<()> {
    let first = outcome.refusals.len();
    let done = shaped_folder_body(
        root,
        dir,
        relative_dir,
        members,
        member_links,
        sids,
        mode,
        known,
        in_modules,
        outcome,
    );
    // Refusals because of the shape matter only while it lasts (a commondir target's go with
    // its git dir instead).
    for refusal in &mut outcome.refusals[first..] {
        refusal.finding.shape = refusal.finding.via.is_none();
    }
    done
}

#[allow(clippy::too_many_arguments)]
fn shaped_folder_body(
    root: &Path,
    dir: &Path,
    relative_dir: &str,
    members: u8,
    member_links: &[String],
    sids: &SandboxSids,
    mode: ScanMode,
    known: &HashSet<String>,
    in_modules: bool,
    outcome: &mut ScanOutcome,
) -> Result<()> {
    if in_modules {
        if !relative_dir.is_empty() {
            examine(
                root,
                dir,
                relative_dir,
                true,
                sids,
                mode,
                known,
                true,
                outcome,
            )?;
        }
        return Ok(());
    }
    if relative_dir.is_empty() {
        outcome.refuse(
            mode,
            ".",
            BARE_KIND.to_owned(),
            label_of(dir, sids),
            "the attached folder itself looks like a git repository (a HEAD with objects and refs, or a commondir), so git would open it and run its configuration",
        );
        return Ok(());
    }
    if !member_links.is_empty() {
        for link in member_links {
            outcome.refuse(
                mode,
                link,
                MEMBER_LINK_KIND.to_owned(),
                label_of(&root.join(link), sids),
                "is a link inside a folder that git would open as a repository",
            );
        }
        return Ok(());
    }
    // The target of a `commondir` is where git reads the objects AND the configuration from:
    // repository metadata too (and never handed over at detach).
    if members & MEMBER_COMMONDIR != 0 {
        let resolved = resolve_commondir(root, dir);
        if mode == ScanMode::Report
            && let Ok(Some(target)) = &resolved
        {
            outcome.link_targets.push(root.join(target));
        }
        if !sandbox_owned(dir, sids) {
            match resolved {
                Err(why) => {
                    outcome.refuse(
                        mode,
                        relative_dir,
                        format!("could not be protected: {why}"),
                        label_of(dir, sids),
                        &why,
                    );
                    return Ok(());
                }
                Ok(Some(target)) => {
                    let first = outcome.refusals.len();
                    examine(
                        root,
                        &root.join(&target),
                        &target,
                        true,
                        sids,
                        mode,
                        known,
                        false,
                        outcome,
                    )?;
                    for refusal in &mut outcome.refusals[first..] {
                        refusal.finding.via = Some(relative_dir.to_owned());
                    }
                }
                Ok(None) => {}
            }
        }
    }
    examine(
        root,
        dir,
        relative_dir,
        true,
        sids,
        mode,
        known,
        false,
        outcome,
    )
}

fn file_id(file: &File) -> String {
    identity(file).map(|(_, id)| id).unwrap_or_default()
}

/// The PRE-RUN scan; a refusal in `Protect` mode is an `attach_metadata_unsafe` error (the
/// first one). `known` are the protected paths the journal records (verified separately at
/// launch): neither examined nor entered. With `deep` the scan also goes below `node_modules`
/// to fill the baseline (nothing there is protected).
pub(super) fn scan_protected_names(
    root: &Path,
    sids: &SandboxSids,
    known: &[DenyTarget],
    mode: ScanMode,
    limits: ScanLimits,
    deep: bool,
) -> Result<ScanOutcome> {
    let outcome = scan_recording(root, sids, known, mode, limits, deep)?;
    match outcome.refusals.first() {
        Some(refusal) => Err(WorkerError::new(
            "attach_metadata_unsafe",
            refusal.message.clone(),
        )),
        None => Ok(outcome),
    }
}

/// [`scan_protected_names`] that keeps going after a refusal and returns every refusal in the
/// outcome, so the launch can record them all as findings (protecting what is the host's is
/// what every launch does, refused or not).
pub(super) fn scan_recording(
    root: &Path,
    sids: &SandboxSids,
    known: &[DenyTarget],
    mode: ScanMode,
    limits: ScanLimits,
    deep: bool,
) -> Result<ScanOutcome> {
    let names = DenyList::default();
    let known: HashSet<String> = known.iter().map(|t| t.path.to_ascii_lowercase()).collect();
    let mut budget = Budget::new(limits);
    let mut outcome = ScanOutcome::default();
    // In Report mode a folder that cannot be listed fails the whole scan (the caller says the
    // folder could not be checked); in Protect mode it is a refusal like any other.
    let unreadable = |outcome: &mut ScanOutcome, relative: &str, why: String| -> Result<()> {
        match mode {
            ScanMode::Report => Err(cannot_check(relative, &why)),
            ScanMode::Protect => {
                outcome.refuse(
                    mode,
                    relative,
                    format!("could not be protected: {why}"),
                    "unknown".into(),
                    &why,
                );
                Ok(())
            }
        }
    };
    // (folder, relative path, inside node_modules)
    let mut pending = vec![(root.to_path_buf(), String::new(), false)];
    while let Some((dir, relative_dir, in_modules)) = pending.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                unreadable(
                    &mut outcome,
                    &relative_dir,
                    format!("the folder cannot be listed ({e})"),
                )?;
                continue;
            }
        };
        let (mut members, mut member_links) = (0u8, Vec::<String>::new());
        let mut complete = true;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    unreadable(
                        &mut outcome,
                        &relative_dir,
                        format!("an entry cannot be read ({e})"),
                    )?;
                    complete = false;
                    break;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = joined(&relative_dir, &name);
            budget.count(&relative)?;
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(e) => {
                    unreadable(&mut outcome, &relative, format!("it cannot be read ({e})"))?;
                    continue;
                }
            };
            let path = entry.path();
            let protected_name = names.nested_match(&relative);
            let known_path = known.contains(&relative.to_ascii_lowercase());
            let member = shape_member(&name);
            members |= member;
            if member != 0 && is_link(metadata.file_attributes()) {
                member_links.push(relative.clone());
            }
            if is_link(metadata.file_attributes()) {
                if protected_name && !known_path {
                    link_named_like_metadata(
                        &path,
                        &relative,
                        "link named like repository metadata",
                        "is a link (junction or symbolic link)",
                        sids,
                        mode,
                        in_modules,
                        &mut outcome,
                    );
                }
                continue;
            }
            let is_dir = metadata.is_dir();
            if is_dir && name.eq_ignore_ascii_case("node_modules") {
                if deep {
                    pending.push((path, relative, true));
                }
                continue;
            }
            if protected_name {
                if known_path {
                    continue;
                }
                if !is_dir && path_link_count(&path).is_some_and(|n| n > 1) {
                    link_named_like_metadata(
                        &path,
                        &relative,
                        "multi-link file named like repository metadata",
                        "has several names (hard link)",
                        sids,
                        mode,
                        in_modules,
                        &mut outcome,
                    );
                    continue;
                }
                examine(
                    root,
                    &path,
                    &relative,
                    is_dir,
                    sids,
                    mode,
                    &known,
                    in_modules,
                    &mut outcome,
                )?;
                continue;
            }
            if is_dir && !known_path {
                pending.push((path, relative, in_modules));
            }
        }
        // A folder that looks like a bare repository is repository metadata like `.git`.
        if complete && is_shape(members, &dir) {
            shaped_folder(
                root,
                &dir,
                &relative_dir,
                members,
                &member_links,
                sids,
                mode,
                &known,
                in_modules,
                &mut outcome,
            )?;
        }
    }
    outcome.entries = budget.entries;
    Ok(outcome)
}

/// A junction, symbolic link or multi-link file with a protected name: never followed, never
/// protected, never blessed. A launch is refused; the report modes list it (and where a
/// junction leads, so detach does not hand that folder over).
#[allow(clippy::too_many_arguments)]
fn link_named_like_metadata(
    path: &Path,
    relative: &str,
    kind: &str,
    why: &str,
    sids: &SandboxSids,
    mode: ScanMode,
    in_modules: bool,
    outcome: &mut ScanOutcome,
) {
    if in_modules {
        // Below node_modules nothing is protected; the post-run scan notices a NEW one.
        if let Ok(file) = open_object(path, false) {
            outcome
                .baseline
                .insert(relative.to_ascii_lowercase(), file_id(&file));
        }
        return;
    }
    if mode == ScanMode::Report
        && let Ok(target) = std::fs::canonicalize(path)
    {
        outcome.link_targets.push(target);
    }
    outcome.refuse(mode, relative, kind.to_owned(), label_of(path, sids), why);
}

#[allow(clippy::too_many_arguments)]
fn examine(
    root: &Path,
    path: &Path,
    relative: &str,
    is_dir: bool,
    sids: &SandboxSids,
    mode: ScanMode,
    known: &HashSet<String>,
    in_modules: bool,
    outcome: &mut ScanOutcome,
) -> Result<()> {
    let state = open_object(path, false).and_then(|file| {
        let metadata = file.metadata()?;
        if is_link(metadata.file_attributes()) || metadata.is_dir() != is_dir {
            return Err(refuse("it changed while it was being checked"));
        }
        let id = file_id(&file);
        Ok((read_security(&file)?, id))
    });
    let (security, id) = match state {
        Ok(state) => state,
        Err(error) => {
            if mode == ScanMode::Protect && !in_modules {
                let why = format!("it cannot be read ({})", error.message);
                outcome.refuse(
                    mode,
                    relative,
                    format!("could not be protected: {why}"),
                    "unknown".into(),
                    &why,
                );
            } else {
                outcome.foreign.push(relative.to_owned());
            }
            return Ok(());
        }
    };
    outcome.baseline.insert(relative.to_ascii_lowercase(), id);
    if in_modules {
        return Ok(());
    }
    let mask = DenyList::target_for(relative, is_dir).mask();
    let denied = security.aces.as_ref().is_some_and(|list| {
        sids.all()
            .iter()
            .all(|sid| has_ace(list, DENY_ACE, sid, mask, Some(true)))
    });
    let owner = owner_label(&security.owner, sids);
    match owner_class(&security.owner, sids) {
        OwnerClass::Host => match mode {
            ScanMode::Report => {
                if !denied {
                    outcome.unprotected.push(relative.to_owned());
                }
            }
            ScanMode::Protect => {
                let done = if denied {
                    guard_ancestors(root, relative, sids, known)
                } else {
                    protect(root, path, relative, is_dir, mask, sids, known)
                };
                match done {
                    Ok(()) if !denied => outcome.protected.push(relative.to_owned()),
                    Ok(()) => {}
                    Err(failure) => {
                        outcome.refuse(mode, relative, failure.kind, owner, &failure.why);
                    }
                }
            }
        },
        OwnerClass::Sandbox => outcome.sandbox_owned.push(relative.to_owned()),
        OwnerClass::Other => {
            let why = format!("it is owned by {owner}, neither by you nor by the sandbox");
            outcome.refuse(
                mode,
                relative,
                format!("could not be protected: owned by {owner}"),
                owner.clone(),
                &why,
            );
        }
    }
    Ok(())
}

/// Why an object could not be protected.
#[derive(Debug)]
pub(super) struct Unprotectable {
    /// The finding's kind ("could not be protected: ...").
    pub kind: String,
    /// The reason in a sentence (refusal text).
    pub why: String,
    /// What is in the way (display paths, the first few).
    pub remaining: Vec<String>,
    /// Links are in the way (they are deleted, never taken over).
    pub links: bool,
    /// Some of what is in the way is owned by the sandbox (it wrote it).
    pub sandbox_owned: bool,
    /// Some of it is owned by Administrators, SYSTEM or another account (taking ownership
    /// helps).
    pub foreign_owner: bool,
}

/// Who stands behind an object whose access list could not be changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unchangeable {
    /// Owned by a sandbox SID, or its owner cannot be read at all (the sandbox can make its
    /// own files unreadable for that): only deleting it is offered.
    WrittenBySandbox,
    /// Owned by the user, who lacks the right to change it (taking ownership changes nothing).
    Yours,
    /// Owned by Administrators, SYSTEM or another account: taking ownership helps.
    OtherOwner,
}

/// Decides [`Unchangeable`] from the owner (`None`: it cannot be read).
pub(super) fn unchangeable_owner(owner: Option<&str>, sids: &SandboxSids) -> Unchangeable {
    match owner {
        None => Unchangeable::WrittenBySandbox,
        Some(owner) if sids.all().contains(&owner) => Unchangeable::WrittenBySandbox,
        Some(owner) if owner == sids.host => Unchangeable::Yours,
        Some(_) => Unchangeable::OtherOwner,
    }
}

/// What stands behind objects that could not be changed, as (sandbox_owned, foreign_owner).
fn owner_flags(found: &[Unchangeable]) -> (bool, bool) {
    (
        found.contains(&Unchangeable::WrittenBySandbox),
        found.contains(&Unchangeable::OtherOwner),
    )
}

const MAX_REMAINING: usize = 5;

/// Protects one object that is the host's (used by `review --accept`).
pub(super) fn protect_one(
    root: &Path,
    relative: &str,
    sids: &SandboxSids,
    known: &[DenyTarget],
) -> std::result::Result<(), Unprotectable> {
    let path = root.join(relative);
    let shown = plain(&path).display().to_string();
    let metadata = std::fs::symlink_metadata(&path).map_err(|e| Unprotectable {
        kind: format!("could not be protected: it cannot be read ({e})"),
        why: format!("it cannot be read ({e})"),
        remaining: vec![shown.clone()],
        links: false,
        sandbox_owned: false,
        foreign_owner: false,
    })?;
    if is_link(metadata.file_attributes()) {
        return Err(Unprotectable {
            kind: "could not be protected: it is a link".into(),
            why: "it is a link".into(),
            remaining: vec![shown],
            links: true,
            sandbox_owned: false,
            foreign_owner: false,
        });
    }
    let known: HashSet<String> = known.iter().map(|t| t.path.to_ascii_lowercase()).collect();
    let is_dir = metadata.is_dir();
    let mask = DenyList::target_for(relative, is_dir).mask();
    protect(root, &path, relative, is_dir, mask, sids, &known)
}

/// The denies attach would have written for this protected path, applied as the host user.
/// Everything below is covered first and the object itself last: an interrupted run is then
/// noticed (and finished) by the next scan instead of being taken for protected.
fn protect(
    root: &Path,
    path: &Path,
    relative: &str,
    is_dir: bool,
    mask: u32,
    sids: &SandboxSids,
    known: &HashSet<String>,
) -> std::result::Result<(), Unprotectable> {
    let shown = |inner: &str| plain(&path.join(inner)).display().to_string();
    if is_dir {
        let mut owners: Vec<String> = Vec::new();
        let mut behind: Vec<Unchangeable> = Vec::new();
        // An object whose access list cannot even be opened for changing: its owner is read
        // with READ_CONTROL alone (never through a link); unreadable counts as the sandbox's.
        let unopened = std::cell::RefCell::new(Vec::<(Unchangeable, String)>::new());
        let open = |object: &Path| {
            open_dac(object).inspect_err(|_| {
                let owner = owner_of(object);
                unopened.borrow_mut().push((
                    unchangeable_owner(owner.as_deref(), sids),
                    owner.map_or_else(
                        || "an unreadable owner".to_owned(),
                        |o| owner_label(&o, sids),
                    ),
                ));
            })
        };
        let below = walk_access(
            path,
            true,
            &open,
            &mut |_| {},
            &mut |_, file, is_dir, _, stats| {
                // Something the sandbox (or another account) wrote into the folder: not ours to
                // bless.
                let owner = read_security(file)?.owner;
                let class = owner_class(&owner, sids);
                if class != OwnerClass::Host {
                    behind.push(unchangeable_owner(Some(&owner), sids));
                    let label = owner_label(&owner, sids);
                    if !owners.contains(&label) {
                        owners.push(label.clone());
                    }
                    return Err(refuse(format!("it is owned by {label}")));
                }
                inherit_deny(file, is_dir, mask, sids, stats)
            },
            None,
            None,
        );
        for (found, label) in unopened.into_inner() {
            behind.push(found);
            if !owners.contains(&label) {
                owners.push(label);
            }
        }
        let (sandbox_owned, foreign_owner) = owner_flags(&behind);
        if below.failed > 0 {
            let by = if owners.is_empty() {
                String::new()
            } else {
                format!(" owned by {}", owners.join(", "))
            };
            return Err(Unprotectable {
                kind: format!(
                    "could not be protected: {} object(s) inside{by} could not be changed",
                    below.failed
                ),
                why: format!(
                    "{} object(s) inside it could not be protected (for example {})",
                    below.failed,
                    below.failures.first().map_or("no detail", String::as_str)
                ),
                remaining: below.failures.iter().take(MAX_REMAINING).cloned().collect(),
                links: false,
                sandbox_owned,
                foreign_owner,
            });
        }
        // Links and multi-link files inside are never followed or changed, and never blessed:
        // a `hooks` junction would run whatever it points to.
        if below.links > 0 || below.hardlinks > 0 {
            let remaining: Vec<String> = below
                .link_notes
                .iter()
                .chain(&below.hardlink_notes)
                .take(MAX_REMAINING)
                .map(|inner| shown(inner))
                .collect();
            let count = below.links + below.hardlinks;
            return Err(Unprotectable {
                kind: format!(
                    "could not be protected: link inside ({count} link(s) or multi-link file(s))"
                ),
                why: format!(
                    "it holds {count} link(s) or multi-link file(s) (for example {})",
                    remaining.first().map_or("a link", String::as_str)
                ),
                remaining,
                links: true,
                sandbox_owned: false,
                foreign_owner: false,
            });
        }
    }
    let cannot_change = |error: WorkerError| {
        let (sandbox_owned, foreign_owner) =
            owner_flags(&[unchangeable_owner(owner_of(path).as_deref(), sids)]);
        Unprotectable {
            kind: "could not be protected: its permissions cannot be changed".into(),
            why: format!("its permissions cannot be changed ({})", error.message),
            remaining: vec![plain(path).display().to_string()],
            links: false,
            sandbox_owned,
            foreign_owner,
        }
    };
    let file = open_dac(path).map_err(cannot_change)?;
    ensure_explicit_deny(&file, is_dir, mask, sids).map_err(cannot_change)?;
    guard_ancestors(root, relative, sids, known)
}

/// The folders between the root and the path cannot be deleted or renamed (a protected name
/// could otherwise be recreated empty above it). Only the host's own folders can be changed.
fn guard_ancestors(
    root: &Path,
    relative: &str,
    sids: &SandboxSids,
    known: &HashSet<String>,
) -> std::result::Result<(), Unprotectable> {
    let parts: Vec<&str> = relative.split('\\').collect();
    for end in 1..parts.len() {
        let ancestor = parts[..end].join("\\");
        if known.contains(&ancestor.to_ascii_lowercase()) {
            continue;
        }
        let path = root.join(&ancestor);
        let Ok(file) = open_object(&path, false) else {
            continue;
        };
        if !file
            .metadata()
            .is_ok_and(|m| m.is_dir() && !is_link(m.file_attributes()))
        {
            continue;
        }
        let owner = read_security(&file).map(|s| s.owner).unwrap_or_default();
        if owner_class(&owner, sids) != OwnerClass::Host {
            continue;
        }
        let cannot_change = |error: WorkerError| Unprotectable {
            kind: format!(
                "could not be protected: the folder {ancestor} above it cannot be changed"
            ),
            why: format!(
                "the permissions of the folder {ancestor} above it cannot be changed ({})",
                error.message
            ),
            remaining: vec![plain(&path).display().to_string()],
            links: false,
            sandbox_owned: false,
            foreign_owner: unchangeable_owner(Some(&owner), sids) == Unchangeable::OtherOwner,
        };
        let file = open_dac(&path).map_err(cannot_change)?;
        ensure_deny_flags(&file, 0, ANCESTOR_DENY, sids).map_err(cannot_change)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Post-run scan
// ---------------------------------------------------------------------------------------

/// Something that appeared during a run and could make the user's own git or editor run
/// code the sandbox wrote, or something a launch could not protect. Findings BLOCK further
/// launches until reviewed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Relative to the attached folder; `.` is the folder itself.
    pub path: String,
    /// What it is ("repository metadata", "link named like repository metadata", "could not be
    /// protected: ...").
    pub kind: String,
    /// Who owns it ("you", "Administrators", "SYSTEM", "the sandbox", or a SID).
    pub owner: String,
    /// The git dir whose `commondir` leads to `path` (a finding on a commondir target only
    /// matters while that git dir still opens as a repository).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The finding exists because the folder at `path` (for a link member: the folder holding
    /// it) looks like a git repository; it no longer matters once that folder does not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shape: bool,
}

/// Whether a finding of the shape kind still matters: its folder (or, for a link member, the
/// folder holding it) still opens as a repository.
pub(super) fn still_shaped(full: &Path) -> bool {
    let linked = std::fs::symlink_metadata(full).is_ok_and(|m| is_link(m.file_attributes()));
    if linked {
        full.parent().is_some_and(bare_repository_shaped)
    } else {
        bare_repository_shaped(full)
    }
}

#[derive(Debug, Default)]
pub(super) struct PostRun {
    /// Blocking: user-owned protected-name objects that appeared during the run, gitfiles,
    /// protected-name links and multi-link files, bare-repository shapes (the root and link
    /// members included), and anything unreadable.
    pub findings: Vec<Finding>,
    /// Sandbox-owned `.git` FOLDERS (a `cargo new` makes one): inert (git refuses a gitdir the
    /// user does not own), never a finding; doctor lists them.
    pub sandbox_git: Vec<String>,
    /// Other sandbox-owned objects (path, kind): reported in the receipt and by doctor, never
    /// blocking (`.werkworker` is covered by the host-side ownership check; nested
    /// `.vscode`/`.husky` are documented).
    pub report_only: Vec<(String, String)>,
    /// Identity of every candidate the check could open (lower-case relative path -> file id):
    /// the folder's last known state, kept for when it goes away and comes back.
    pub seen: HashMap<String, String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Candidate {
    /// A protected-name file or folder.
    Metadata,
    /// A file named `.git`.
    GitFile,
    /// A link, or a multi-link file, with a protected name or in a bare-repository shape.
    Link,
    /// A folder with HEAD, objects and refs.
    Bare,
}

/// The POST-RUN scan: everything in the categories above that is neither protected nor in the
/// pre-run baseline. Goes below `node_modules` too. Reads only.
pub(super) fn post_run_scan(
    root: &Path,
    sids: &SandboxSids,
    known: &[DenyTarget],
    baseline: &HashMap<String, String>,
    limits: ScanLimits,
) -> Result<PostRun> {
    let names = DenyList::default();
    let known: HashSet<String> = known.iter().map(|t| t.path.to_ascii_lowercase()).collect();
    let mut budget = Budget::new(limits);
    let mut result = PostRun::default();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, relative_dir)) = pending.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            cannot_check(&relative_dir, &format!("the folder cannot be listed ({e})"))
        })?;
        let (mut members, mut member_links) = (0u8, Vec::<(String, PathBuf)>::new());
        for entry in entries {
            let entry = entry.map_err(|e| {
                cannot_check(&relative_dir, &format!("an entry cannot be read ({e})"))
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = joined(&relative_dir, &name);
            budget.count(&relative)?;
            let metadata = entry
                .metadata()
                .map_err(|e| cannot_check(&relative, &format!("it cannot be read ({e})")))?;
            let path = entry.path();
            let protected_name = names.nested_match(&relative);
            if protected_name && known.contains(&relative.to_ascii_lowercase()) {
                continue;
            }
            let linked = is_link(metadata.file_attributes());
            let member = shape_member(&name);
            members |= member;
            if member != 0 && linked {
                member_links.push((relative.clone(), path.clone()));
            }
            let is_dir = metadata.is_dir();
            if linked {
                if protected_name {
                    judge(
                        &path,
                        &relative,
                        is_dir,
                        Candidate::Link,
                        "link named like repository metadata",
                        sids,
                        baseline,
                        &mut result,
                    );
                }
                continue;
            }
            if protected_name {
                let multi = !is_dir && path_link_count(&path).is_some_and(|n| n > 1);
                let (candidate, kind) = if multi {
                    (
                        Candidate::Link,
                        "multi-link file named like repository metadata",
                    )
                } else if !is_dir && name.eq_ignore_ascii_case(".git") {
                    (Candidate::GitFile, "gitfile (a file named .git)")
                } else {
                    (Candidate::Metadata, "repository metadata")
                };
                judge(
                    &path,
                    &relative,
                    is_dir,
                    candidate,
                    kind,
                    sids,
                    baseline,
                    &mut result,
                );
                continue;
            }
            if is_dir {
                pending.push((path, relative));
            }
        }
        if is_shape(members, &dir) {
            let first = result.findings.len();
            for (relative, path) in &member_links {
                judge(
                    path,
                    relative,
                    true,
                    Candidate::Link,
                    MEMBER_LINK_KIND,
                    sids,
                    baseline,
                    &mut result,
                );
            }
            let shown = if relative_dir.is_empty() {
                "."
            } else {
                relative_dir.as_str()
            };
            judge(
                &dir,
                shown,
                true,
                Candidate::Bare,
                BARE_KIND,
                sids,
                baseline,
                &mut result,
            );
            // A git dir the sandbox owns is inert: its commondir leads nowhere.
            if members & MEMBER_COMMONDIR != 0 && !sandbox_owned(&dir, sids) {
                match resolve_commondir(root, &dir) {
                    Err(why) => result.findings.push(Finding {
                        path: shown.to_owned(),
                        kind: format!(
                            "bare git repository whose {}",
                            why.trim_start_matches("its ")
                        ),
                        owner: label_of(&dir, sids),
                        via: None,
                        shape: false,
                    }),
                    Ok(Some(target)) => {
                        let first = result.findings.len();
                        judge(
                            &root.join(&target),
                            &target,
                            true,
                            Candidate::Bare,
                            "repository common directory (target of a commondir)",
                            sids,
                            baseline,
                            &mut result,
                        );
                        for finding in &mut result.findings[first..] {
                            finding.via = Some(shown.to_owned());
                        }
                    }
                    Ok(None) => {}
                }
            }
            for finding in &mut result.findings[first..] {
                finding.shape = finding.via.is_none();
            }
        }
    }
    Ok(result)
}

/// Decides one candidate of the post-run scan.
#[allow(clippy::too_many_arguments)]
fn judge(
    path: &Path,
    relative: &str,
    is_dir: bool,
    candidate: Candidate,
    kind: &str,
    sids: &SandboxSids,
    baseline: &HashMap<String, String>,
    result: &mut PostRun,
) {
    let finding = |owner: String| Finding {
        path: relative.to_owned(),
        kind: kind.to_owned(),
        owner,
        via: None,
        shape: false,
    };
    let Ok(file) = open_object(path, false) else {
        result.findings.push(finding("unreadable".into()));
        return;
    };
    let Ok(security) = read_security(&file) else {
        result.findings.push(finding("unreadable".into()));
        return;
    };
    // What is not a finding is the folder's last known state; a finding's object never is.
    let keep = |result: &mut PostRun| {
        result
            .seen
            .insert(relative.to_ascii_lowercase(), file_id(&file));
    };
    let linked = file
        .metadata()
        .ok()
        .is_some_and(|m| is_link(m.file_attributes()));
    let mask = DenyList::target_for(relative, is_dir).mask();
    let denied = security.aces.as_ref().is_some_and(|list| {
        sids.all()
            .iter()
            .all(|sid| has_ace(list, DENY_ACE, sid, mask, Some(true)))
    });
    let class = owner_class(&security.owner, sids);
    let by_host = class == OwnerClass::Host;
    // Protected by the host (the pre-run scan or attach): legitimate and unchanged.
    if by_host && denied && !linked {
        keep(result);
        return;
    }
    // Seen before the run (below node_modules, the user's own): unchanged identity.
    if baseline
        .get(&relative.to_ascii_lowercase())
        .is_some_and(|id| *id == file_id(&file))
    {
        keep(result);
        return;
    }
    let by_sandbox = class == OwnerClass::Sandbox;
    let owner = owner_label(&security.owner, sids);
    // A link or multi-link file carries no meaning in its own owner (git follows it to
    // content that may be the user's): always blocking. So is an object nobody can account for.
    if matches!(candidate, Candidate::Link | Candidate::GitFile)
        || linked
        || (!by_host && !by_sandbox)
    {
        result.findings.push(finding(owner));
        return;
    }
    if by_sandbox {
        // Sandbox-owned `.git` folders are inert (git refuses a gitdir the user does not own);
        // the rest is reported, never blocking.
        let name_is_git = Path::new(relative)
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(".git"));
        if is_dir && name_is_git {
            result.sandbox_git.push(relative.to_owned());
        } else {
            result
                .report_only
                .push((relative.to_owned(), kind.to_owned()));
        }
        keep(result);
        return;
    }
    result.findings.push(finding(owner));
}
