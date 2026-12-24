//! Scans of an attached folder for protected configuration that appeared after the attach.
//!
//! The attach walk protects the names of the whole protected-path table that exist at that
//! moment: `.werkworker`, `.git`, `.husky`, `.vscode`, `.github\workflows`, `.idea`,
//! `.devcontainer`, `.pre-commit-config.yaml`, `.cargo\config.toml`, `.cargo\config`,
//! `rust-toolchain.toml`, `rust-toolchain`, `.npmrc`, `.yarnrc.yml`, `.yarnrc` and
//! `.pnpmfile.cjs`. A repository the user clones into the folder later, or an editor folder the
//! user creates, is owned by the user, inherits the sandbox's Modify grant and carries no deny:
//! the payload could rewrite `.git\config` (`core.fsmonitor`), `.vscode\tasks.json` or
//! `.npmrc` and have the user's own tools run its code.
//!
//! Two scans, both as the launching user, no privilege (the owner of an object may always
//! change its DACL), under the invocation lock:
//!
//! * the PRE-RUN scan (`scan_protected_names`) protects what is the user's (or Administrators'
//!   or SYSTEM's), lists what the sandbox owns (a table name the sandbox owns refuses the start
//!   in `Protect` mode, except a `.git` folder: it can only be deleted), and refuses what is
//!   neither (or a link or multi-link file with a protected name, or a link named like the
//!   first part of one such as `.cargo` and `.github`, which it never follows). Every refusal is also
//!   recorded as a finding, so `ww sandbox review` lists it. It records a baseline (identity of
//!   every candidate it saw, below dependency trees too: `node_modules`, `site-packages` and
//!   `dist-packages`, as on macOS and Linux);
//! * the POST-RUN scan (`post_run_scan`) runs after the payload's job drained. Whatever
//!   protected-name object, link, multi-link file, gitfile or bare-repository-shaped folder
//!   is not protected and not in the baseline appeared during the run and is therefore
//!   sandbox-made by elimination: it becomes a finding that blocks further launches until
//!   it is reviewed.
//!
//! Secret files (design 19.9) are the third thing the PRE-RUN scan looks for. A host-owned
//! regular file with a single name that matches the attachment's secret patterns and was made
//! after the attach gets the secret deny (read and write), at any depth, below dependency
//! trees too. Below `.git`, other journal targets and protected-name folders the walk looks
//! for secret files only (the "secret-only" phase). That phase starts when the table walk is
//! done, uses what is left of its budget, and never refuses: a folder it cannot list, or
//! cannot reach before the budget ends, is a note, as is a secret file that cannot be
//! protected. A folder the sandbox owns (the inert `.git`) is not entered.
//!
//! Neither scan follows reparse points. Both are bounded by an entry count and a generous time
//! limit; a folder over the bound is refused (the secret-only phase only stops, with a note).
use super::*;
use crate::runtime::git_shape::{
    MEMBER_COMMONDIR, head_bytes_count, members_make_shape, shape_member,
};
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
    /// post-run scan. Only filled when the scan went below dependency trees (`deep`).
    pub baseline: HashMap<String, String>,
    pub entries: u64,
    /// Secret files (design 19.9): host-owned, single-name files whose name matches the
    /// attachment's secret patterns that this scan gave the secret deny (`Protect`).
    pub secrets_protected: Vec<String>,
    /// `Report`: the same kind of files that do not carry the secret deny yet (the next
    /// `Protect` scan protects them).
    pub secrets_unprotected: Vec<String>,
    /// Secret files that are not protected and do not refuse anything: (path, why).
    pub secrets_noted: Vec<(String, &'static str)>,
    /// Folders below which the secret-only walk could not look (path, why). Never a refusal.
    pub secrets_unchecked: Vec<(String, &'static str)>,
    /// The secret-only walk ran out of budget: the first folder it did not check and how many
    /// folders were left (that one included). Never a refusal.
    pub secrets_limit: Option<(String, usize)>,
}
/// Why a secret file was only noted (design 19.9).
pub(super) const SECRET_MULTI_LINK: &str = "has several names (hard link)";
pub(super) const SECRET_OTHER_OWNER: &str = "is owned by another account";
pub(super) const SECRET_UNCHANGEABLE: &str = "its permissions could not be changed";
pub(super) const SECRET_UNREADABLE: &str = "it could not be checked";
/// Why a folder of the secret-only walk was not checked (design 19.9).
const UNCHECKED_LISTING: &str = "the folder cannot be listed";
const UNCHECKED_ENTRY: &str = "an entry cannot be read";
const UNCHECKED_METADATA: &str = "an entry's metadata cannot be read";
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

    /// `Protect`: an object with a table name that the sandbox owns refuses the start (design
    /// 18.2); only deleting it helps. `Report`: it is listed as owned by the sandbox, as before.
    fn refuse_written_by_sandbox(&mut self, mode: ScanMode, relative: &str, owner: String) {
        match mode {
            ScanMode::Protect => {
                let shown = if relative.is_empty() { "." } else { relative };
                self.refusals.push(Refusal {
                    finding: Finding {
                        path: shown.to_owned(),
                        kind: "protected configuration written by the sandbox".to_owned(),
                        owner,
                        via: None,
                        shape: false,
                    },
                    message: format!(
                        "{shown}: {}",
                        written_by_sandbox(
                            "start again (the run was not started; `ww sandbox review` lists it). Once the object is gone the start works; if you recreated it, accept it first with `ww sandbox review --accept-id <id>` (the id the listing shows)"
                        )
                    ),
                });
            }
            ScanMode::Report => self.sandbox_owned.push(relative.to_owned()),
        }
    }
}

/// Whether an object the SANDBOX owns can only be deleted (design 18.2, D-impl-122): it has a
/// table name, outside dependency trees (`.werkworker` at any depth), and it is not a `.git`
/// FOLDER (inert: git refuses a gitdir the user does not own; a gitfile, a FILE named `.git`, is
/// not exempt). As owner the sandbox keeps WRITE_DAC and could rewrite an accepted object in
/// place under the same file id, so neither a deny entry nor the identity check of the post-run
/// scan would hold. Bare-repository shapes are no table names and stay report-only.
pub(super) fn sandbox_object_must_be_deleted(relative: &str, is_dir: bool) -> bool {
    use crate::protected_paths::{Class, builtin_class_ending, exempt_in_dependency_tree};
    match builtin_class_ending(relative) {
        None => false,
        Some(Class::Repository) if is_dir => false,
        Some(_) => !exempt_in_dependency_tree(relative),
    }
}

/// What an attach needs to know from the owner check besides "passed".
#[derive(Debug, Default)]
pub(super) struct OwnersChecked {
    /// Repository folders the sandbox owns that were accepted as inert (targets, or found inside
    /// walked folders), as shown paths: attach warns about each one (design 18.9, D-impl-137).
    pub inert_git: Vec<String>,
    /// Only with [`Unreadable::Defer`]: objects whose owner could not be read here.
    pub unread: Vec<String>,
}

/// What an owner that cannot be read means for the check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unreadable {
    /// The attach itself: refuse (fail closed).
    Refuse,
    /// The dry run, without administrator rights: the administrator step checks again.
    Defer,
}

/// One object that stops an attach.
enum Obstacle {
    /// Written by the sandbox account.
    Written(String),
    /// A link inside protected configuration; `folder` is whether it is a folder link (a
    /// junction, or a symbolic link to a folder), from the object's own attributes.
    Link { path: String, folder: bool },
    /// Its owner (or the object) cannot be read.
    Unread(String),
}

impl Obstacle {
    fn path(&self) -> &str {
        match self {
            Self::Written(path) | Self::Link { path, .. } | Self::Unread(path) => path,
        }
    }
    fn text(&self) -> String {
        match self {
            Self::Written(path) => format!("{path}: {}", written_by_sandbox("attach again")),
            Self::Link { path, folder } => format!(
                "{path} is a link inside protected configuration. {} Then attach again",
                link_way_out(*folder)
            ),
            Self::Unread(path) => format!(
                "{path} cannot be read, so werkWorker cannot check who wrote it: fix its permissions or delete it, then attach again"
            ),
        }
    }
}

/// Whether `relative` is a `.git` FOLDER (the one table name the sandbox may own: inert).
pub(super) fn is_git_folder(relative: &str, is_dir: bool) -> bool {
    is_dir
        && crate::protected_paths::builtin_class_ending(relative)
            == Some(crate::protected_paths::Class::Repository)
}

/// The owner check of an attach (design 18.8 I-2, D-impl-128; 18.9 D-impl-135), run BEFORE any
/// change on disk, with the real SIDs. Journal deny targets count as "known" for both scans and
/// for `check_attachment`, so a sandbox-owned object recorded at attach would never be refused
/// again. It refuses when
/// * the sandbox owns a deny target outside dependency trees and
///   [`sandbox_object_must_be_deleted`] holds for it (`.werkworker` below a tree is never
///   exempt: [`exempt_below_tree`]); or
/// * a target FOLDER (whoever owns it: the user, Administrators, another account) contains an
///   object the sandbox owns (the rule of `protect_one`); or
/// * a target folder contains a LINK, whoever owns it and whatever it is named (a `hooks`
///   junction would run whatever it points to; a link is never inert, not even one named
///   `.git`); or
/// * an owner or object cannot be read (its own wording).
///
/// A sandbox-owned `.git` FOLDER stays inert, as everywhere else: it is neither refused nor
/// descended into, and is returned in [`OwnersChecked::inert_git`]. A deny target that is itself
/// a link is skipped, as step 4 of the attach skips it ("is a link: NOT protected"). Each target
/// folder is walked once (a target inside an already walked folder is covered by that walk),
/// with the entry bound of [`ScanLimits::default`]. A target that does not exist yet (a
/// placeholder) has no owner.
/// `owner_of` is the lookup: production reads the real owner ([`owner_of`]); tests make mixed
/// owners (a folder of the user with a file of the sandbox in it), which an unelevated test
/// cannot create.
pub(super) fn check_owners_with(
    root: &Path,
    targets: &[DenyTarget],
    sids: &SandboxSids,
    owner_of: &dyn Fn(&Path) -> Option<String>,
    unreadable: Unreadable,
) -> Result<OwnersChecked> {
    let limits = ScanLimits::default();
    let mut entries = 0u64;
    let mut checked = OwnersChecked::default();
    let mut found: Vec<Obstacle> = Vec::new();
    let mut walked: Vec<String> = Vec::new();
    let mut ordered: Vec<&DenyTarget> = targets.iter().collect();
    ordered.sort_by(|a, b| (a.path.len(), &a.path).cmp(&(b.path.len(), &b.path)));
    let class_of = |path: &Path| owner_of(path).map(|owner| owner_class(&owner, sids));
    let shown = |path: &Path| plain(path).display().to_string();
    // An object or owner that cannot be read: refused, or left to the administrator step.
    fn cannot_read(
        unreadable: Unreadable,
        shown: String,
        found: &mut Vec<Obstacle>,
        checked: &mut OwnersChecked,
    ) {
        match unreadable {
            Unreadable::Refuse => found.push(Obstacle::Unread(shown)),
            Unreadable::Defer => checked.unread.push(shown),
        }
    }
    for target in ordered {
        let below_tree = crate::protected_paths::inside_dependency_tree(&target.path);
        if exempt_below_tree(below_tree, &target.path) {
            continue;
        }
        let lower = target.path.to_ascii_lowercase();
        if walked.iter().any(|w| lower.starts_with(w.as_str())) {
            continue;
        }
        let path = root.join(&target.path);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                cannot_read(unreadable, shown(&path), &mut found, &mut checked);
                continue;
            }
        };
        if is_link(metadata.file_attributes()) {
            continue;
        }
        match class_of(&path) {
            None => {
                // A `.git` folder stays inert whoever owns it (git refuses what it cannot
                // verify); anything else with an owner nobody can read is not checked.
                if !is_git_folder(&target.path, metadata.is_dir()) {
                    cannot_read(unreadable, shown(&path), &mut found, &mut checked);
                }
                continue;
            }
            Some(OwnerClass::Sandbox) => {
                if sandbox_object_must_be_deleted(&target.path, metadata.is_dir()) {
                    found.push(Obstacle::Written(shown(&path)));
                } else if is_git_folder(&target.path, metadata.is_dir()) {
                    checked.inert_git.push(shown(&path));
                }
                continue;
            }
            Some(_) if !metadata.is_dir() => continue,
            Some(_) => {}
        }
        walked.push(format!("{lower}\\"));
        let mut stack = vec![(path, target.path.clone())];
        while let Some((dir, relative)) = stack.pop() {
            let listing = match std::fs::read_dir(&dir) {
                Ok(listing) => listing,
                Err(_) => {
                    cannot_read(unreadable, shown(&dir), &mut found, &mut checked);
                    continue;
                }
            };
            for item in listing {
                let Ok(item) = item else {
                    cannot_read(unreadable, shown(&dir), &mut found, &mut checked);
                    continue;
                };
                entries += 1;
                if entries > limits.entries {
                    return Err(WorkerError::new(
                        "attach_scan_limit",
                        format!(
                            "A protected folder holds more than {} entries; nothing was attached. Delete what you do not need (a repository the sandbox made, for example), then attach again",
                            limits.entries
                        ),
                    ));
                }
                let name = item.file_name().to_string_lossy().into_owned();
                let (full, inner) = (item.path(), format!("{relative}\\{name}"));
                let Ok(meta) = std::fs::symlink_metadata(&full) else {
                    cannot_read(unreadable, shown(&full), &mut found, &mut checked);
                    continue;
                };
                if is_link(meta.file_attributes()) {
                    // Never inert, whoever owns it and whatever it is named.
                    found.push(Obstacle::Link {
                        path: shown(&full),
                        folder: is_folder_link(meta.file_attributes()),
                    });
                    continue;
                }
                match class_of(&full) {
                    None if is_git_folder(&inner, meta.is_dir()) => {}
                    None => cannot_read(unreadable, shown(&full), &mut found, &mut checked),
                    Some(OwnerClass::Sandbox) if is_git_folder(&inner, meta.is_dir()) => {
                        // Inert (git refuses it), but the user is told.
                        checked.inert_git.push(shown(&full));
                    }
                    Some(OwnerClass::Sandbox) => found.push(Obstacle::Written(shown(&full))),
                    Some(_) if meta.is_dir() => stack.push((full, inner)),
                    Some(_) => {}
                }
            }
        }
    }
    let Some(first) = found.first() else {
        return Ok(checked);
    };
    let mut message = first.text();
    if found.len() > 1 {
        let more: Vec<&str> = found[1..].iter().take(4).map(Obstacle::path).collect();
        message.push_str(&format!(
            ". {} more object(s) need the same attention, for example: {}",
            found.len() - 1,
            more.join(", ")
        ));
    }
    Err(WorkerError::new(
        "attach_sandbox_object",
        crate::runtime::attach_notes::sanitize_full(&message),
    ))
}

/// The way out for an object the sandbox wrote (design 18.9, D-impl-134), the one sentence every
/// Windows text about such an object uses. Moving needs no ownership: a rename needs only DELETE
/// on the object, which the folder that holds it grants, and neither the content nor a link
/// inside it is opened. Taking ownership is never advised: an elevated `takeown /r` could follow
/// a junction the sandbox planted and change objects outside the folder.
pub(super) const WAY_OUT: &str = "Delete it (`del \"<path>\"` for a file, `rmdir /s /q \"<path>\"` for a folder, with the path named here). If deleting is refused, move it, or the folder that holds it, out of the project folder to a folder of yours on the same drive (`move \"<path>\" \"<that folder>\"`): that needs no ownership. Never take ownership of it or of anything inside it (links inside it can point anywhere else), and never use its content.";

/// The way out for a link in protected configuration (design 19.1, D-impl-139). The kind comes
/// from the object's attributes, so the user does not choose between `rmdir` and `del`. The
/// command holds the literal `"<path>"`, never the path itself: the sandbox chose the name, and
/// a shell can run parts of a name as code. The path is named once, as data, by the message this
/// is part of.
pub(super) fn link_way_out(folder: bool) -> String {
    let command = if folder {
        "rmdir \"<path>\""
    } else {
        "del \"<path>\""
    };
    format!(
        "Delete the link itself: in Command Prompt run `{command}` with the path named here (this removes only the link, not what it points to). Never use `rmdir /s`, `del` on a folder link, or PowerShell `Remove-Item` on a link: these can delete what the link points to."
    )
}

/// The text for an object with a table name that the sandbox wrote: what it is, why accepting
/// would not help, and the way out. `then` says what to do after deleting. No command contains
/// the path itself (the sandbox chose the names); the message it is part of names the object.
pub(super) fn written_by_sandbox(then: &str) -> String {
    format!(
        "this protected configuration was written by the sandbox account, so werkWorker cannot protect it (the sandbox could change it again at any time) and your editor or tools would run what it contains. {WAY_OUT} Recreate it yourself if you need it, then {then}"
    )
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
            "{relative}: {why}. It was left as it is and the run was not started; `ww sandbox review` lists it. Inspect it and delete it if you did not create it; if it is yours, run `ww sandbox review --accept-id <id>` (the id the listing shows), which retries the protection and names anything still in the way"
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
pub(super) fn owner_of(path: &Path) -> Option<String> {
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

/// The shape: HEAD counts AND (objects and refs, or a `commondir`).
fn is_shape(members: u8, dir: &Path) -> bool {
    members_make_shape(members) && head_counts(&dir.join("HEAD"))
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
    .map(|_| ())
}

fn file_id(file: &File) -> String {
    identity(file).map(|(_, id)| id).unwrap_or_default()
}

/// The PRE-RUN scan; a refusal in `Protect` mode is an `attach_metadata_unsafe` error (the
/// first one). `known` are the protected paths the journal records (verified separately at
/// launch): neither examined nor entered. With `deep` the scan also goes below dependency trees
/// to fill the baseline (nothing there is protected).
pub(super) fn scan_protected_names(
    root: &Path,
    sids: &SandboxSids,
    known: &[DenyTarget],
    mode: ScanMode,
    limits: ScanLimits,
    deep: bool,
) -> Result<ScanOutcome> {
    scan_protected_names_with(root, sids, known, mode, limits, deep, None)
}

/// [`scan_protected_names`] that also looks at secret files (design 19.9) when the attachment's
/// secret names are given.
pub(super) fn scan_protected_names_with(
    root: &Path,
    sids: &SandboxSids,
    known: &[DenyTarget],
    mode: ScanMode,
    limits: ScanLimits,
    deep: bool,
    secrets: Option<&DenyList>,
) -> Result<ScanOutcome> {
    let outcome = scan_recording_with(root, sids, known, mode, limits, deep, secrets)?;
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
#[cfg(test)]
pub(super) fn scan_recording(
    root: &Path,
    sids: &SandboxSids,
    known: &[DenyTarget],
    mode: ScanMode,
    limits: ScanLimits,
    deep: bool,
) -> Result<ScanOutcome> {
    scan_recording_with(root, sids, known, mode, limits, deep, None)
}

/// [`scan_recording`] with the attachment's secret names (design 19.9): a host-owned regular
/// file with a single name whose file name matches them gets the secret deny (read and write)
/// in `Protect` mode, below dependency trees and protected folders too (as the attach walk),
/// whatever its depth. Secret files are never refused and never findings: a sandbox-owned one
/// (D-impl-138) is left alone, a multi-link one (not below a dependency tree) or one of another
/// owner is noted. Links are never followed and a link with a secret name is no file. Folders
/// below protected names and journal targets are walked AFTER the table walk, with what is
/// left of the same budget, and failures there are notes (`secrets_unchecked`,
/// `secrets_limit`), never refusals.
pub(super) fn scan_recording_with(
    root: &Path,
    sids: &SandboxSids,
    known: &[DenyTarget],
    mode: ScanMode,
    limits: ScanLimits,
    deep: bool,
    secrets: Option<&DenyList>,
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
    // (folder, relative path, inside a dependency tree, table names apply). Below a protected
    // folder or a journal target only the secret files are looked at (the attach walk found
    // them there too); without secret names such folders are not entered, as before. The table
    // walk finishes first: folders without table names wait on `secret_pending`, and the
    // secret-only phase uses what is left of the same budget and never refuses (design 19.9).
    let mut pending: Vec<WalkItem> = vec![(root.to_path_buf(), String::new(), false, true)];
    let mut secret_pending: Vec<WalkItem> = Vec::new();
    'walk: while let Some((dir, relative_dir, in_modules, table)) =
        pending.pop().or_else(|| secret_pending.pop())
    {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                if table {
                    unreadable(
                        &mut outcome,
                        &relative_dir,
                        format!("the folder cannot be listed ({e})"),
                    )?;
                } else {
                    outcome
                        .secrets_unchecked
                        .push((relative_dir.clone(), UNCHECKED_LISTING));
                }
                continue;
            }
        };
        let (mut members, mut member_links) = (0u8, Vec::<String>::new());
        let mut complete = true;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    if table {
                        unreadable(
                            &mut outcome,
                            &relative_dir,
                            format!("an entry cannot be read ({e})"),
                        )?;
                    } else {
                        outcome
                            .secrets_unchecked
                            .push((relative_dir.clone(), UNCHECKED_ENTRY));
                    }
                    complete = false;
                    break;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = joined(&relative_dir, &name);
            if table {
                budget.count(&relative)?;
            } else if budget.count(&relative).is_err() {
                // The secret-only phase ran out of budget: stop it with one note. This folder
                // and everything still waiting were not looked at.
                outcome.secrets_limit = Some((relative_dir.clone(), 1 + secret_pending.len()));
                break 'walk;
            }
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(e) => {
                    if table {
                        unreadable(&mut outcome, &relative, format!("it cannot be read ({e})"))?;
                    } else {
                        outcome
                            .secrets_unchecked
                            .push((relative.clone(), UNCHECKED_METADATA));
                    }
                    continue;
                }
            };
            let path = entry.path();
            let protected_name = table && names.nested_match(&relative);
            let known_path = known.contains(&relative.to_ascii_lowercase());
            // Below a dependency tree only Repository and AutoRun names are exempt:
            // `.werkworker` keeps its full handling at any depth (design 18.4).
            let exempt = exempt_below_tree(in_modules, &relative);
            let member = if table { shape_member(&name) } else { 0 };
            members |= member;
            if member != 0 && is_link(metadata.file_attributes()) {
                member_links.push(relative.clone());
            }
            if is_link(metadata.file_attributes()) {
                // A link named like a table name or like the FIRST part of a multi-component
                // entry (`.github`, `.cargo`) is never followed (design 18.1, as `launch_scan`).
                // A link with a secret name is no file and is ignored, as at attach.
                let named = table
                    && (protected_name || crate::protected_paths::is_first_component_name(&name));
                if named && !known_path {
                    link_named_like_metadata(
                        &path,
                        &relative,
                        "link named like protected configuration",
                        "is a link (junction or symbolic link)",
                        sids,
                        mode,
                        exempt,
                        &mut outcome,
                    );
                }
                continue;
            }
            let is_dir = metadata.is_dir();
            // A secret file (design 19.9), mirrored from the attach walk: a regular file whose
            // name matches the attachment's secret patterns, at any depth. A journal target is
            // not examined again.
            if let Some(names) = secrets
                && !is_dir
                && !known_path
                && names.secret_matches(&name)
            {
                secret_file(&path, &relative, sids, mode, in_modules, &mut outcome);
            }
            // A dependency tree (`node_modules`, `site-packages`, `dist-packages`, any case):
            // the shared list of every platform (design 17.8).
            if is_dir && crate::protected_paths::is_dependency_dir_name(&name) {
                if deep {
                    schedule(
                        &mut pending,
                        &mut secret_pending,
                        (path, relative, true, table),
                    );
                }
                continue;
            }
            if protected_name {
                if known_path {
                    // A journal target the sandbox owns (the inert `.git` of design 18.2) is
                    // not entered either.
                    if is_dir && secrets.is_some() && !sandbox_owned(&path, sids) {
                        schedule(
                            &mut pending,
                            &mut secret_pending,
                            (path, relative, in_modules, false),
                        );
                    }
                    continue;
                }
                if !is_dir && path_link_count(&path).is_some_and(|n| n > 1) {
                    link_named_like_metadata(
                        &path,
                        &relative,
                        "multi-link file named like protected configuration",
                        "has several names (hard link)",
                        sids,
                        mode,
                        exempt,
                        &mut outcome,
                    );
                    continue;
                }
                let class = examine(
                    root,
                    &path,
                    &relative,
                    is_dir,
                    sids,
                    mode,
                    &known,
                    exempt,
                    &mut outcome,
                )?;
                // A folder the sandbox owns (the inert `.git`, or one that must be deleted)
                // is not entered for secret files.
                if is_dir && secrets.is_some() && class != Some(OwnerClass::Sandbox) {
                    schedule(
                        &mut pending,
                        &mut secret_pending,
                        (path, relative, in_modules, false),
                    );
                }
                continue;
            }
            if is_dir {
                if !known_path {
                    schedule(
                        &mut pending,
                        &mut secret_pending,
                        (path, relative, in_modules, table),
                    );
                } else if secrets.is_some() && !sandbox_owned(&path, sids) {
                    schedule(
                        &mut pending,
                        &mut secret_pending,
                        (path, relative, in_modules, false),
                    );
                }
            }
        }
        // A folder that looks like a bare repository is repository metadata like `.git`.
        if complete && table && is_shape(members, &dir) {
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

/// One folder of the walk: (folder, relative path, inside a dependency tree, table names apply).
type WalkItem = (PathBuf, String, bool, bool);

/// Folders with table names wait on `pending`, folders for the secret-only phase on
/// `secret_pending`, which is taken only when `pending` is empty.
fn schedule(pending: &mut Vec<WalkItem>, secret_pending: &mut Vec<WalkItem>, item: WalkItem) {
    if item.3 {
        pending.push(item);
    } else {
        secret_pending.push(item);
    }
}

/// One secret file (design 19.9): protected with the secret deny (read and write, every sandbox
/// SID) when it is the host's, has a single name and does not carry the deny yet. Judged on
/// the opened object, never through a link. Never refuses, never a finding: a file the
/// sandbox owns is left alone (D-impl-138); a file with several names or of another owner is
/// noted (a file with several names below a dependency tree is skipped without a note: design
/// 19.6 accepts hard links there); in `Report` mode an unprotected one is listed.
fn secret_file(
    path: &Path,
    relative: &str,
    sids: &SandboxSids,
    mode: ScanMode,
    in_modules: bool,
    outcome: &mut ScanOutcome,
) {
    let note = |outcome: &mut ScanOutcome, why: &'static str| {
        outcome.secrets_noted.push((relative.to_owned(), why));
    };
    let mask = DenyTarget {
        path: relative.to_owned(),
        dir: false,
        secret: true,
    }
    .mask();
    let state = open_object(path, false).and_then(|file| {
        let metadata = file.metadata()?;
        if is_link(metadata.file_attributes()) || metadata.is_dir() {
            // Changed since it was listed: a link or a folder is no secret file.
            return Ok(None);
        }
        Ok(Some((
            read_security(&file)?,
            link_count(&file)?,
            file_id(&file),
        )))
    });
    let (security, links, id) = match state {
        Ok(Some(state)) => state,
        Ok(None) => return,
        Err(_) => return note(outcome, SECRET_UNREADABLE),
    };
    match owner_class(&security.owner, sids) {
        OwnerClass::Sandbox => return,
        OwnerClass::Other => return note(outcome, SECRET_OTHER_OWNER),
        OwnerClass::Host => {}
    }
    if links > 1 {
        // Below a dependency tree hard links are accepted (design 19.6: pnpm stores are hard
        // links): no note there.
        if !in_modules {
            note(outcome, SECRET_MULTI_LINK);
        }
        return;
    }
    let denied = security.aces.as_ref().is_some_and(|list| {
        sids.all()
            .iter()
            .all(|sid| has_ace(list, DENY_ACE, sid, mask, Some(true)))
    });
    if denied {
        return;
    }
    if mode == ScanMode::Report {
        outcome.secrets_unprotected.push(relative.to_owned());
        return;
    }
    // Changed through a second handle that still is the same single-name regular file.
    let done = open_dac(path).and_then(|file| {
        let metadata = file.metadata()?;
        if is_link(metadata.file_attributes())
            || metadata.is_dir()
            || file_id(&file) != id
            || link_count(&file)? != 1
        {
            return Err(refuse("it changed while it was being protected"));
        }
        ensure_explicit_deny(&file, false, mask, sids).map(|_| ())
    });
    match done {
        Ok(()) => outcome.secrets_protected.push(relative.to_owned()),
        Err(_) => note(outcome, SECRET_UNCHANGEABLE),
    }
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
    exempt: bool,
    outcome: &mut ScanOutcome,
) {
    if exempt {
        // Below a dependency tree nothing is protected; the post-run scan notices a NEW one.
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

/// Judges one object with a protected name. Returns who owns it (`None`: it could not be read),
/// so the secret-only walk does not enter a folder the sandbox owns.
#[allow(clippy::too_many_arguments)]
fn examine(
    root: &Path,
    path: &Path,
    relative: &str,
    is_dir: bool,
    sids: &SandboxSids,
    mode: ScanMode,
    known: &HashSet<String>,
    exempt: bool,
    outcome: &mut ScanOutcome,
) -> Result<Option<OwnerClass>> {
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
            if mode == ScanMode::Protect && !exempt {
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
            return Ok(None);
        }
    };
    outcome.baseline.insert(relative.to_ascii_lowercase(), id);
    let class = owner_class(&security.owner, sids);
    if exempt {
        return Ok(Some(class));
    }
    let mask = DenyList::target_for(relative, is_dir).mask();
    let denied = security.aces.as_ref().is_some_and(|list| {
        sids.all()
            .iter()
            .all(|sid| has_ace(list, DENY_ACE, sid, mask, Some(true)))
    });
    let owner = owner_label(&security.owner, sids);
    match class {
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
        // What the sandbox wrote under a table name can only be deleted: at every start in
        // `Protect` mode (also what was made before the rule, or accepted under an older one),
        // listed in `Report` mode (design 18.2).
        OwnerClass::Sandbox if sandbox_object_must_be_deleted(relative, is_dir) => {
            outcome.refuse_written_by_sandbox(mode, relative, owner);
        }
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
    Ok(Some(class))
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
    /// What it is ("protected configuration", "link named like protected configuration",
    /// "could not be protected: ..."). Display text only: nothing compares or parses it.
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
    /// Other sandbox-owned objects (path, kind) that are no table name: a sandbox-owned
    /// bare-repository shape or a commondir target. Reported in the receipt and by doctor,
    /// never blocking (git refuses a gitdir the user does not own). A sandbox-owned object
    /// with a table name OUTSIDE dependency trees (or `.werkworker` at any depth) is a blocking
    /// finding instead (design 4.3 and 18.4); below dependency trees the other names are
    /// listed here as before.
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
/// pre-run baseline. Goes below dependency trees too. Reads only.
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
                // A link named like a table name (any depth), or like the FIRST part of a
                // multi-component entry (`.cargo`, `.github`) outside dependency trees (design
                // 18.1): never followed, always a blocking finding when it is new.
                let first_part = crate::protected_paths::is_first_component_name(&name)
                    && !crate::protected_paths::exempt_in_dependency_tree(&relative);
                if protected_name || first_part {
                    judge(
                        &path,
                        &relative,
                        is_dir,
                        Candidate::Link,
                        "link named like protected configuration",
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
                        "multi-link file named like protected configuration",
                    )
                } else if !is_dir
                    && crate::protected_paths::builtin_class_ending(&relative)
                        == Some(crate::protected_paths::Class::Repository)
                {
                    (Candidate::GitFile, "gitfile (a file named .git)")
                } else {
                    (Candidate::Metadata, "protected configuration")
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

/// Whether a sandbox-owned candidate is a blocking finding: it has a table name (`Metadata`)
/// and is not exempt below a dependency tree (design 4.3, 17.8 and 18.4: `.werkworker` is never
/// exempt). The caller has already handled `.git` folders, which stay inert.
fn sandbox_made_name_blocks(candidate: Candidate, relative: &str) -> bool {
    candidate == Candidate::Metadata && !crate::protected_paths::exempt_in_dependency_tree(relative)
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
    // Seen before the run (below a dependency tree, the user's own): unchanged identity.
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
        // Sandbox-owned `.git` folders are inert (git refuses a gitdir the user does not own).
        // Any other object with a table name (`.vscode`, `.github\workflows`, `.idea`,
        // `.npmrc`, `.cargo\config.toml`, ...) outside dependency trees blocks the next launch:
        // the user's editor or tools would run it. Shapes and everything below dependency
        // trees are reported only.
        let name_is_git = crate::protected_paths::builtin_class_ending(relative)
            == Some(crate::protected_paths::Class::Repository);
        if is_dir && name_is_git {
            result.sandbox_git.push(relative.to_owned());
        } else if sandbox_made_name_blocks(candidate, relative) {
            result.findings.push(finding(owner));
            return;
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
