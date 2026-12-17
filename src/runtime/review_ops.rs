//! Operations of the review store for `ww sandbox review` (wired by the CLI step): listing,
//! accepting one finding, settling the run files of interrupted runs (orphans and pending
//! checks), dropping a pending check, and the gate and uninstall queries.
use crate::core::{Result, WorkerError};
use crate::runtime::attach_notes::sanitize_full;
use crate::runtime::launch_scan::{OwnedRecord, ScanOutcome};
use crate::runtime::review_check::{Fresh, Verdict, judge_run};
use crate::runtime::review_render::{display_full, escape_display, full_path, unescape_display};
use crate::runtime::review_store::{
    Claimed, DirState, Folder, KIND_INCOMPLETE, Key, Loaded, Locked, NameKind, Place, Probe,
    REASON_UNREADABLE, Record, RootId, RunFile, RunState, Store, StoredFinding, locate,
    open_folder, open_place, parse_name,
};
use sha2::{Digest, Sha256};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// One workspace of the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceEntry {
    /// The key of the record file (what `--accept` may name instead of the path).
    pub key: String,
    pub workspace: String,
    pub root: RootId,
    pub findings: Vec<StoredFinding>,
    pub owned: usize,
    /// How many other folders' keys the record acknowledged (design 14.3 item 6).
    pub acknowledged: usize,
    /// The record file cannot be read; `findings` then holds the one finding `.`.
    pub unreadable: bool,
    /// The folder with this identity is not at its recorded path (gone, or the path cannot be
    /// examined): an earlier folder (design 12.5). Its findings are relative to it.
    pub earlier: bool,
}

/// One run file of the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunEntry {
    pub name: String,
    pub key: String,
    pub workspace: Option<String>,
    pub pid: Option<u32>,
    pub writable: Option<bool>,
    pub started_at: Option<u64>,
    /// Locked by a running process; otherwise a pending check (an orphan).
    pub live: bool,
    /// Locked, and claimed by a process that is checking it (design 12.1).
    pub claimed: bool,
    /// The run file cannot be read (a pending check that can never complete).
    pub broken: bool,
    /// Where the folder of the run is, when the run file could be read.
    pub place: Option<Place>,
    /// The identity of the folder, when the run file could be read.
    pub root: Option<RootId>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub workspaces: Vec<WorkspaceEntry>,
    pub runs: Vec<RunEntry>,
    /// The names of the claim files (design 12.1), held or stale.
    pub claims: Vec<String>,
    /// Interrupted writes (`<key>.tmp-<id>`): removed by the next launch (design 14.3 item 6).
    pub temps: Vec<String>,
    /// Names in the store folder that are not store files; removed with the store.
    pub unknown: Vec<String>,
}

/// Every record with its findings and owned count, and every run file as live, claimed or
/// pending.
pub fn list_all(store: &Store) -> Result<Listing> {
    let locked = store.lock()?;
    let mut listing = Listing::default();
    for (parsed, read) in locked.all_records()? {
        match read {
            Loaded::Missing => {}
            Loaded::Ok(record) => {
                let earlier = locate(&record.workspace, record.root) != Place::Here;
                listing.workspaces.push(WorkspaceEntry {
                    key: parsed.key.text(),
                    workspace: record.workspace,
                    root: record.root,
                    findings: record.findings,
                    owned: record.owned.len(),
                    acknowledged: record.acknowledged.len(),
                    unreadable: false,
                    earlier,
                });
            }
            Loaded::Bad(_) => listing.workspaces.push(WorkspaceEntry {
                key: parsed.key.text(),
                workspace: "(unreadable record)".to_owned(),
                root: parsed.key.root,
                findings: vec![unreadable_finding()],
                owned: 0,
                acknowledged: 0,
                unreadable: true,
                earlier: false,
            }),
        }
    }
    for parsed in locked.all_runs()? {
        let (live, claimed, broken, run) = match store.open_run(&locked, &parsed.name)? {
            RunState::Gone => continue,
            RunState::Live(run) => (true, false, matches!(run, Loaded::Bad(_)), run),
            RunState::Claimed(run) => (false, true, matches!(run, Loaded::Bad(_)), run),
            RunState::Orphan(_fd, run) => (false, false, matches!(run, Loaded::Bad(_)), run),
            RunState::Broken(_) => (false, false, true, Loaded::Missing),
        };
        let run = match run {
            Loaded::Ok(run) => Some(run),
            _ => None,
        };
        listing.runs.push(RunEntry {
            name: parsed.name.clone(),
            key: parsed.key.text(),
            workspace: run.as_ref().map(|r| r.workspace.clone()),
            pid: run.as_ref().map(|r| r.pid),
            writable: run.as_ref().map(|r| r.writable),
            started_at: run.as_ref().map(|r| r.started_at),
            live,
            claimed,
            broken,
            place: run.as_ref().map(|r| locate(&r.workspace, r.root)),
            root: run.as_ref().map(|r| r.root),
        });
    }
    listing.claims = locked.claim_names()?;
    (listing.temps, listing.unknown) = locked.strays()?;
    Ok(listing)
}

fn unreadable_finding() -> StoredFinding {
    StoredFinding {
        path: ".".to_owned(),
        class: None,
        kind: KIND_INCOMPLETE.to_owned(),
        reason: REASON_UNREADABLE.to_owned(),
        found_at: 0,
        earlier: None,
    }
}

/// Length of the stable ids of findings and pending checks.
pub const ID_LEN: usize = 12;

fn short_id(parts: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            hash.update([0u8]);
        }
        hash.update(part);
    }
    hash.finalize()
        .iter()
        .take(ID_LEN / 2)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The stable id of a finding (design 11.6): 12 hex characters of sha256 of the key text of its
/// record, a NUL, its kind, a NUL and its raw relative path (see [`finding_id_of`] for pointers).
pub fn finding_id(key: &str, kind: &str, path: &str) -> String {
    short_id(&[key.as_bytes(), kind.as_bytes(), path.as_bytes()])
}

/// The stable id of a stored finding: [`finding_id`], and for a pointer finding the key of the
/// other folder as a fourth part, so every finding of a record has its own id (design 14.3
/// item 2). The id of any other finding is unchanged.
pub fn finding_id_of(key: &str, finding: &StoredFinding) -> String {
    match &finding.earlier {
        None => finding_id(key, &finding.kind, &finding.path),
        Some(earlier) => short_id(&[
            key.as_bytes(),
            finding.kind.as_bytes(),
            finding.path.as_bytes(),
            earlier.as_bytes(),
        ]),
    }
}

/// The stable id of a pending check: 12 hex characters of sha256 of its run file name.
pub fn pending_id(run_file: &str) -> String {
    short_id(&[run_file.as_bytes()])
}

/// One finding that `accept` removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cleared {
    pub kind: String,
    /// Workspace-relative as stored (`.` is the workspace itself).
    pub path: String,
}

/// What `accept` removed from one workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub key: String,
    pub workspace: String,
    /// The identity of the folder the findings belonged to.
    pub root: RootId,
    /// That folder is not at its recorded path with its identity: an earlier folder (design
    /// 12.5).
    pub earlier: bool,
    /// Every finding that was cleared, one per kind of the path.
    pub cleared: Vec<Cleared>,
}

/// What `accept_id` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reviewed {
    Findings(Accepted),
    Dropped(Dropped),
}

const LINK_KINDS: [&str; 2] = ["link_named_like_metadata", "link_in_repository_shape"];
const MULTI_LINK_KIND: &str = "multi_link_named_like_metadata";
const GITFILE_KIND: &str = "unresolvable_gitfile";
const COMMONDIR_KIND: &str = "unresolvable_commondir";

/// One finding of the store with the record it is in.
struct Candidate {
    name: String,
    key: Key,
    workspace: String,
    root: RootId,
    /// The folder is not at its recorded path with its identity (design 12.5).
    earlier: bool,
    finding: StoredFinding,
    id: String,
}

impl Candidate {
    fn full(&self) -> String {
        full_path(&self.workspace, &self.finding.path)
    }
    /// What the ambiguity message says about it.
    fn describe(&self) -> String {
        let shown = if self.earlier {
            format!(
                "{} in the earlier folder {}",
                escape_display(&self.finding.path),
                escape_display(&self.workspace)
            )
        } else {
            escape_display(&self.full())
        };
        format!(
            "{shown} ({}, id {})",
            sanitize_full(&self.finding.kind),
            self.id
        )
    }
}

fn candidates(locked: &Locked<'_>) -> Result<Vec<Candidate>> {
    let mut out = Vec::new();
    for (parsed, read) in locked.all_records()? {
        let (workspace, root, earlier, findings): (String, RootId, bool, Vec<StoredFinding>) =
            match read {
                Loaded::Ok(record) => {
                    let earlier = locate(&record.workspace, record.root) != Place::Here;
                    (record.workspace, record.root, earlier, record.findings)
                }
                Loaded::Bad(_) => (
                    "(unreadable record)".to_owned(),
                    parsed.key.root,
                    false,
                    vec![unreadable_finding()],
                ),
                Loaded::Missing => continue,
            };
        for finding in findings {
            out.push(Candidate {
                id: finding_id_of(&parsed.key.text(), &finding),
                name: parsed.name.clone(),
                key: parsed.key.clone(),
                workspace: workspace.clone(),
                root,
                earlier,
                finding,
            });
        }
    }
    Ok(out)
}

fn not_found(what: &str) -> WorkerError {
    WorkerError::new(
        "review_not_found",
        format!("There is no finding {what} in the review store"),
    )
}

fn ambiguous(what: &str, hits: &[&Candidate]) -> WorkerError {
    let mut ids: Vec<String> = hits.iter().map(|c| c.describe()).collect();
    ids.sort();
    WorkerError::new(
        "review_ambiguous",
        format!(
            "{} findings match {what}: pass exactly one of them with `--accept-id <id>`: {}",
            hits.len(),
            ids.join("; ")
        ),
    )
}

fn open_record_workspace(record: &Record) -> Option<OwnedFd> {
    match open_place(&record.workspace, record.root) {
        Folder::Open(fd) => Some(fd),
        Folder::Unavailable(_) => None,
    }
}

/// Why `finding` cannot be accepted yet: its cause is still in place and the next launch would
/// refuse the workspace again. `None` when it can go. The links and multi-link files are looked
/// at directly; a `.git` or `commondir` file that cannot be followed is checked by a new walk
/// of the workspace (`rescan`; when that fails, the launch decides).
fn cause_persists(
    record: &Record,
    finding: &StoredFinding,
    rescan: Option<&ScanOutcome>,
) -> Option<String> {
    let kind = finding.kind.as_str();
    let named_as_link = LINK_KINDS.contains(&kind);
    let named_as_multi = kind == MULTI_LINK_KIND;
    if named_as_link || named_as_multi {
        let root = Path::new(&record.workspace);
        // Only when the workspace still is that folder; elsewhere nothing can be re-checked.
        let same = std::fs::metadata(root).is_ok_and(|m| {
            RootId {
                dev: m.dev(),
                ino: m.ino(),
            } == record.root
        });
        if !same {
            return None;
        }
        let meta = std::fs::symlink_metadata(root.join(&finding.path)).ok()?;
        return if named_as_link && meta.file_type().is_symlink() {
            Some("it is a link: delete it".to_owned())
        } else if named_as_multi && meta.file_type().is_file() && meta.nlink() > 1 {
            Some("the file has several names: delete the other names or this one".to_owned())
        } else {
            None
        };
    }
    if kind == GITFILE_KIND || kind == COMMONDIR_KIND {
        let again = rescan?.findings.iter().find(|f| {
            f.path == finding.path && crate::runtime::review_check::kind_name(f.kind) == kind
        })?;
        let what = if kind == GITFILE_KIND {
            "fix the `gitdir:` line of this `.git` file so that it names a folder git can follow inside the workspace, or delete the file"
        } else {
            "fix this `commondir` file so that it names the common git folder, or delete the file"
        };
        return Some(format!("{}: {what}", sanitize_full(&again.reason)));
    }
    None
}

/// Removes the findings of one record that `pick` selects. `review_unresolved` (and nothing is
/// removed) when the cause of one of them is still there. Accepting a pointer finding
/// acknowledges the other folder; an unreadable record is reviewed by removing it.
fn clear(
    locked: &Locked<'_>,
    group: &[&Candidate],
    pick: &dyn Fn(&StoredFinding) -> bool,
    scan_fn: ScanFn<'_>,
) -> Result<Accepted> {
    let first = group[0];
    let accepted = |cleared: Vec<Cleared>| Accepted {
        key: first.key.text(),
        workspace: first.workspace.clone(),
        root: first.root,
        earlier: first.earlier,
        cleared,
    };
    let Loaded::Ok(mut record) = locked.read_record(&first.name)? else {
        locked.remove_record(&first.name)?;
        return Ok(accepted(
            group
                .iter()
                .map(|c| Cleared {
                    kind: c.finding.kind.clone(),
                    path: c.finding.path.clone(),
                })
                .collect(),
        ));
    };
    let picked: Vec<StoredFinding> = record
        .findings
        .iter()
        .filter(|f| pick(f))
        .cloned()
        .collect();
    let needs_walk = picked
        .iter()
        .any(|f| f.kind == GITFILE_KIND || f.kind == COMMONDIR_KIND);
    let rescan = needs_walk
        .then(|| open_record_workspace(&record))
        .flatten()
        .and_then(|root| scan_fn(root.as_fd(), Path::new(&record.workspace), &record.owned).ok());
    for finding in &picked {
        if let Some(fix) = cause_persists(&record, finding, rescan.as_ref()) {
            return Err(WorkerError::new(
                "review_unresolved",
                format!(
                    "{} is still in the way ({}): {fix}; then accept again. The next launch \
                     would refuse the workspace again",
                    display_full(&record.workspace, &finding.path),
                    sanitize_full(&finding.kind)
                ),
            ));
        }
    }
    let mut pointed_at = Vec::new();
    record.findings.retain(|f| {
        if !pick(f) {
            return true;
        }
        pointed_at.extend(f.earlier.clone());
        false
    });
    for other in pointed_at {
        record.acknowledge(&other);
    }
    if record.is_empty() {
        locked.remove_record(&first.name)?;
    } else {
        locked.write_record(&first.key, &record)?;
    }
    Ok(accepted(
        picked
            .into_iter()
            .map(|f| Cleared {
                kind: f.kind,
                path: f.path,
            })
            .collect(),
    ))
}

/// The path of `--accept` without a trailing slash (but `/` itself stays).
fn normalized(path: &str) -> &str {
    match path.trim_end_matches('/') {
        "" if path.starts_with('/') => "/",
        trimmed => trimmed,
    }
}

/// Removes every finding (all kinds) of one path, given as its full path as listed (design
/// 11.6): an exact match on the raw full path wins; otherwise a unique match on the displayed
/// form (`\u{...}` and `\\` stand for the characters they escape); otherwise
/// `review_ambiguous`, listing the ids (also when the same path is listed for two folders).
/// `review_not_found` when nothing matches, `review_unresolved` while the cause of one of the
/// findings is still there (nothing is removed then). `scan_fn` re-checks `.git` and
/// `commondir` files that could not be followed.
pub fn accept_path(store: &Store, given: &str, scan_fn: ScanFn<'_>) -> Result<Accepted> {
    let locked = store.lock()?;
    let all = candidates(&locked)?;
    let given = normalized(given);
    let shown = escape_display(given);
    // A full path names a finding of the folder that is at that path now; the findings of an
    // earlier folder are accepted by id (design 12.5).
    let here: Vec<&Candidate> = all.iter().filter(|c| !c.earlier).collect();
    let exact: Vec<&Candidate> = here.iter().copied().filter(|c| c.full() == given).collect();
    let raw = unescape_display(given);
    let shown_as: Vec<&Candidate> = here
        .iter()
        .copied()
        .filter(|c| {
            let full = c.full();
            escape_display(&full) == given || full == raw
        })
        .collect();
    // An exact match on the raw path wins, unless the displayed form names another finding
    // too: the path the user copied from the listing may be the display of one finding and the
    // raw name of another (design 14.3 item 3).
    let other_finding = shown_as.iter().any(|c| {
        !exact
            .iter()
            .any(|e| e.name == c.name && e.finding.path == c.finding.path)
    });
    let hits: Vec<&Candidate> = if exact.is_empty() {
        shown_as
    } else if other_finding {
        let mut both = exact.clone();
        both.extend(shown_as.into_iter().filter(|c| {
            !exact
                .iter()
                .any(|e| e.name == c.name && e.finding.path == c.finding.path)
        }));
        return Err(ambiguous(&shown, &both));
    } else {
        exact
    };
    let Some(first) = hits.first().copied() else {
        return Err(not_found(&format!("for {shown}")));
    };
    let group: Vec<&Candidate> = hits
        .iter()
        .copied()
        .filter(|c| c.name == first.name && c.finding.path == first.finding.path)
        .collect();
    if group.len() != hits.len() {
        return Err(ambiguous(&shown, &hits));
    }
    clear(&locked, &group, &|f| f.path == first.finding.path, scan_fn)
}

/// Accepts exactly one id: a finding (only that finding is removed) or a pending check, which
/// is dropped by [`drop_pending_with`] with its rules.
pub fn accept_id(store: &Store, id: &str, scan_fn: ScanFn<'_>) -> Result<Reviewed> {
    let wanted = id.trim().to_ascii_lowercase();
    let shown = format!("with id {}", sanitize_full(id.trim()));
    let pending = {
        let locked = store.lock()?;
        let all = candidates(&locked)?;
        let hits: Vec<&Candidate> = all.iter().filter(|c| c.id == wanted).collect();
        let runs: Vec<String> = locked
            .all_runs()?
            .into_iter()
            .map(|r| r.name)
            .filter(|name| pending_id(name) == wanted)
            .collect();
        match (hits.as_slice(), runs.as_slice()) {
            ([], []) => {
                return Err(WorkerError::new(
                    "review_not_found",
                    format!("There is no finding or pending check {shown} in the review store"),
                ));
            }
            ([hit], []) => {
                let (kind, path, earlier) = (
                    hit.finding.kind.clone(),
                    hit.finding.path.clone(),
                    hit.finding.earlier.clone(),
                );
                return clear(
                    &locked,
                    &[hit],
                    &|f| f.kind == kind && f.path == path && f.earlier == earlier,
                    scan_fn,
                )
                .map(Reviewed::Findings);
            }
            ([], [run]) => run.clone(),
            _ => {
                return Err(WorkerError::new(
                    "review_ambiguous",
                    format!("The id {shown} names more than one entry of the review store"),
                ));
            }
        }
    };
    drop_pending(store, &pending).map(Reviewed::Dropped)
}

/// How the walk of one workspace is made when an orphan is settled.
pub type ScanFn<'a> = &'a dyn Fn(BorrowedFd<'_>, &Path, &[OwnedRecord]) -> Result<ScanOutcome>;

/// What happened to one run file the settlement looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrphanReport {
    pub run_file: String,
    pub workspace: String,
    /// Findings the settlement added to the store.
    pub new_findings: usize,
    /// Why the check could not complete: the run file stays as a pending check.
    pub incomplete: Option<String>,
}

/// A run file the settlement left alone because the backend says its workspace is busy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub run_file: String,
    pub workspace: String,
}

/// The result of [`process_orphans_unless_busy`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settlement {
    pub reports: Vec<OrphanReport>,
    /// Run files that were left in place because `busy` said so.
    pub kept: Vec<Kept>,
}

/// Settles every run file of the store nobody holds (orphans and pending checks), one folder
/// identity at a time (design 12.1):
/// 1. under the store lock, the run files of that identity are claimed (a claim file makes the
///    claim visible);
/// 2. the lock is released, and `busy` (the backend's liveness check of its workspace, M6; it
///    must not take the store lock) is asked; the claims of a busy run are released and the run
///    is kept;
/// 3. the others are compared with a second walk of their workspace made with `scan_fn`, but
///    only when the folder at the recorded path has the identity of the run (design 11.2);
/// 4. under the lock, the findings are committed to the record of that identity, and only then
///    the run file is removed. A comparison that cannot complete keeps the run file as a
///    pending check and says why.
///
/// A claimed run file is never held through the walks of other identities.
pub fn process_orphans_unless_busy(
    store: &Store,
    scan_fn: ScanFn<'_>,
    busy: &dyn Fn(&RunFile) -> bool,
) -> Result<Settlement> {
    let identities: std::collections::BTreeSet<(u64, u64)> = {
        let locked = store.lock()?;
        locked.clean_temps()?;
        locked
            .all_runs()?
            .into_iter()
            .map(|p| (p.key.root.dev, p.key.root.ino))
            .collect()
    };
    let mut settlement = Settlement::default();
    for (dev, ino) in identities {
        let identity = RootId { dev, ino };
        let claimed = {
            let locked = store.lock()?;
            locked.claim(&|p| p.key.root == identity)?
        };
        // No lock: `busy` may do anything, also take the store lock.
        let (busy_ones, claimed): (Vec<Claimed>, Vec<Claimed>) = claimed
            .into_iter()
            .partition(|c| matches!(&c.run, Loaded::Ok(file) if busy(file)));
        for c in &busy_ones {
            if let Loaded::Ok(file) = &c.run {
                settlement.kept.push(Kept {
                    run_file: c.name.clone(),
                    workspace: file.workspace.clone(),
                });
            }
        }
        if !busy_ones.is_empty() {
            let locked = store.lock()?;
            for c in busy_ones {
                locked.release(c, false)?;
            }
        }
        if claimed.is_empty() {
            continue;
        }
        // The walks, outside the lock.
        let mut judged: Vec<(Claimed, Verdict)> = Vec::new();
        for c in claimed {
            let verdict = match &c.run {
                Loaded::Ok(run) => match open_place(&run.workspace, run.root) {
                    Folder::Open(root) => {
                        let outcome = scan_fn(root.as_fd(), Path::new(&run.workspace), &run.owned);
                        let current = outcome.as_ref().map_err(|e| e.message.as_str());
                        judge_run(&c.run, Fresh::Open(root.as_raw_fd(), current))
                    }
                    Folder::Unavailable(why) => judge_run(&c.run, Fresh::Unavailable(why)),
                },
                other => judge_run(other, Fresh::Unavailable(String::new())),
            };
            judged.push((c, verdict));
        }
        // Commit the findings, then remove the run files that are settled.
        let locked = store.lock()?;
        for (c, verdict) in judged {
            let workspace = match &c.run {
                Loaded::Ok(run) => run.workspace.clone(),
                _ => "(unknown)".to_owned(),
            };
            let mut new_findings = 0;
            let mut stored = true;
            // The record is gathered and committed before a run file goes, also when the
            // comparison found nothing (design 12.7); a run file that cannot be read has no
            // workspace to gather for, and it stays anyway.
            if verdict.incomplete.is_none() || !verdict.findings.is_empty() {
                let mut ws = locked.gather(&c.key, &workspace)?;
                new_findings = ws.add_findings(&verdict.findings);
                stored = ws.commit(&locked)?.is_stored();
            }
            let mut incomplete = verdict.incomplete;
            if !stored {
                incomplete.get_or_insert_with(|| {
                    "the record of this workspace cannot be read, so its findings could not be \
                     stored"
                        .to_owned()
                });
            }
            let run_file = c.name.clone();
            locked.release(c, incomplete.is_none())?;
            settlement.reports.push(OrphanReport {
                run_file,
                workspace,
                new_findings,
                incomplete,
            });
        }
    }
    Ok(settlement)
}

/// [`process_orphans_unless_busy`] with no liveness check.
pub fn process_orphans_all(store: &Store, scan_fn: ScanFn<'_>) -> Result<Vec<OrphanReport>> {
    Ok(process_orphans_unless_busy(store, scan_fn, &|_| false)?.reports)
}

/// Why a pending check could be dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// No folder with its identity is at its recorded path (moved or deleted).
    FolderGone,
    /// The run file cannot be read, so the check can never complete.
    Broken,
}

/// What `drop_pending` removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dropped {
    pub run_file: String,
    pub workspace: Option<String>,
    pub reason: DropReason,
    /// What the user is told about the drop (design 12.3).
    pub note: String,
}

/// The advice that comes before a drop (design 12.3): shown next to every pending check whose
/// folder is gone, and named in the refusals.
pub const DROP_ADVICE: &str = "If you moved this folder, run a sandboxed command in its new place: that completes the check, because records are found by identity. Mount a drive that is not mounted. Drop the check only if the folder is deleted or will not be used with werkWorker again.";

/// Drops a pending check without completing it (design 12.3): allowed only when the folder with
/// its identity is gone from its recorded path, or its run file is broken. It never walks the
/// workspace. Otherwise it is refused: `review_unresolved` with what stops it, `sandbox_busy`
/// while the run is live or claimed.
pub fn drop_pending(store: &Store, run_file: &str) -> Result<Dropped> {
    let missing = || {
        WorkerError::new(
            "review_not_found",
            format!(
                "There is no pending check {} in the review store",
                sanitize_full(run_file)
            ),
        )
    };
    if parse_name(run_file).is_none_or(|p| p.kind != NameKind::Run) {
        return Err(missing());
    }
    let locked = store.lock()?;
    let refuse = |workspace: &str, why: String| {
        WorkerError::new(
            "review_unresolved",
            format!(
                "The pending check of {} is not dropped: {why}. {DROP_ADVICE}",
                sanitize_full(workspace)
            ),
        )
    };
    let dropped = |workspace: Option<String>, reason: DropReason, what: &str| Dropped {
        run_file: run_file.to_owned(),
        workspace,
        reason,
        note: format!("what that run left in the folder was not checked. {what}"),
    };
    match store.open_run(&locked, run_file)? {
        RunState::Gone | RunState::Orphan(_, Loaded::Missing) => Err(missing()),
        RunState::Live(_) | RunState::Claimed(_) => Err(WorkerError::new(
            "sandbox_busy",
            "A sandboxed command is running with this run file, or it is being checked right \
             now; it is not a pending check yet. Wait for it to finish.",
        )),
        RunState::Broken(_) | RunState::Orphan(_, Loaded::Bad(_)) => {
            store.remove_run_file(&locked, run_file)?;
            Ok(dropped(
                None,
                DropReason::Broken,
                "The run file could not be read, so its check could never complete.",
            ))
        }
        RunState::Orphan(_fd, Loaded::Ok(run)) => match locate(&run.workspace, run.root) {
            Place::Here => {
                let why = match open_folder(&run.workspace) {
                    Ok(_) => "the check can run: `ww sandbox review` runs it or says what stops it"
                        .to_owned(),
                    Err(e) => format!("fix this first: the folder cannot be opened ({e})"),
                };
                Err(refuse(&run.workspace, why))
            }
            Place::Unknown(why) => Err(refuse(
                &run.workspace,
                format!("fix this first: its path cannot be examined ({why})"),
            )),
            Place::Gone => {
                store.remove_run_file(&locked, run_file)?;
                Ok(dropped(
                    Some(run.workspace.clone()),
                    DropReason::FolderGone,
                    &format!(
                        "No folder with the identity of this check is at {} any more.",
                        sanitize_full(&run.workspace)
                    ),
                ))
            }
        },
    }
}

/// Why `project::optional()` must not read `.werkworker/` of a workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectBlock {
    /// The store holds this many open findings for the workspace.
    OpenFindings(usize),
    /// A run file nobody holds, or one that is being checked: a run whose check never happened,
    /// cannot complete or is under way.
    OrphanRun,
    /// Another folder that was at this path left this many folders' worth of open findings or
    /// pending checks that this folder has not acknowledged.
    EarlierFolder(usize),
    /// Another process runs a writable sandboxed command in the workspace.
    LiveWritableRun,
    /// A workspace that overlaps this one (design 12.6) holds findings, a pending check or a
    /// claim that could have planted files here.
    OverlappingWorkspace(String),
}

/// What the store says about `workspace` (found by root identity). A store folder that does
/// not exist allows the read; one that cannot be used (or that holds data but no lock file) is
/// `sandbox_review_store_unusable`. Never creates anything and changes no mode. Blocks: call
/// from `spawn_blocking`.
pub fn project_block(
    settings: &crate::runtime::review_guard::Settings,
    workspace: &Path,
) -> Result<Option<ProjectBlock>> {
    let store = match settings.open_existing_store() {
        Ok(Some(store)) => store,
        Ok(None) => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = std::fs::metadata(workspace).map_err(|e| {
        WorkerError::new(
            "sandbox_review_store_unusable",
            format!("The workspace cannot be examined ({e}); the review store was not consulted"),
        )
    })?;
    let key = Key::new(
        workspace,
        RootId {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    );
    let locked = store.lock()?;
    let found = locked.gather(&key, &workspace.to_string_lossy())?;
    if found.finding_count() > 0 {
        return Ok(Some(ProjectBlock::OpenFindings(found.finding_count())));
    }
    let mut live_writable = false;
    for run in locked.files_of(&key, NameKind::Run)? {
        match store.probe_run(&locked, &run.name)? {
            Probe::Gone => {}
            // Unlocked now (the descriptor drops with the match arm): a run whose check never
            // ran or cannot complete; a claimed one is being checked right now.
            Probe::Orphan(_) | Probe::Broken(_) | Probe::Claimed(_) => {
                return Ok(Some(ProjectBlock::OrphanRun));
            }
            // An unreadable baseline of a live run counts as writable (fail closed).
            Probe::Live(Loaded::Ok(file)) => live_writable |= file.writable,
            Probe::Live(_) => live_writable = true,
        }
    }
    let foreign = locked.foreign(&key, &found.record.acknowledged)?;
    if !foreign.is_empty() {
        return Ok(Some(ProjectBlock::EarlierFolder(foreign.len())));
    }
    let overlap = locked.overlapping(&key, workspace)?;
    let other = overlap
        .findings
        .iter()
        .map(|(w, _)| w)
        .chain(&overlap.pending)
        .chain(&overlap.claimed)
        .min();
    if let Some(other) = other {
        return Ok(Some(ProjectBlock::OverlappingWorkspace(other.clone())));
    }
    live_writable |= !overlap.live_writable.is_empty();
    Ok(live_writable.then_some(ProjectBlock::LiveWritableRun))
}

/// One open finding the uninstall step found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalFinding {
    pub workspace: String,
    /// Relative to the workspace.
    pub path: String,
    /// The folder is not at its recorded path with its identity (design 12.5).
    pub earlier: Option<RootId>,
}

/// One run file the uninstall step found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalRun {
    pub name: String,
    pub workspace: Option<String>,
    /// `orphan run`, `broken run`, or the reason the store is kept.
    pub state: &'static str,
}

/// What the uninstall step found in (and did to) the store folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreRemoval {
    /// The store folder existed (leftovers are listed apart).
    pub existed: bool,
    /// Every open finding.
    pub findings: Vec<RemovalFinding>,
    /// Every run file nobody holds (pending checks).
    pub runs: Vec<RemovalRun>,
    /// Names of the claim files.
    pub claims: Vec<String>,
    /// The files of a store folder that has no lock file (design 12.4).
    pub damaged: Vec<String>,
    /// `.sandbox-review.removing-*` folders an interrupted uninstall left.
    pub leftovers: Vec<PathBuf>,
    /// Interrupted writes (`<key>.tmp-<id>`).
    pub temps: Vec<String>,
    /// Names in the store folder that are not store files.
    pub unknown: Vec<String>,
    /// Records that hold only acknowledged keys: (workspace, number of keys).
    pub acknowledged: Vec<(String, usize)>,
    /// Records that hold only owned entries: (workspace, number of records).
    pub kept: Vec<(String, usize)>,
    pub removed: bool,
}

/// The prefix of the folder an uninstall renames the store to before it deletes it.
pub const REMOVING_PREFIX: &str = ".sandbox-review.removing-";

/// The `.sandbox-review.removing-*` folders next to the store folder.
pub fn removing_leftovers(store_dir: &Path) -> Vec<PathBuf> {
    let Some(parent) = store_dir.parent() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(REMOVING_PREFIX))
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

/// Deletes a renamed store folder, trying again up to 3 times while it is not empty yet.
fn delete_renamed(path: &Path) -> std::io::Result<()> {
    let mut last = Ok(());
    for _ in 0..3 {
        last = std::fs::remove_dir_all(path);
        match &last {
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
            _ => break,
        }
    }
    last
}

/// The uninstall step: lists the open findings, the run files and the claim files, and removes
/// the store folder (design 12.4):
/// 1. under the store lock, the folder is renamed to `.sandbox-review.removing-<id>` next to
///    it;
/// 2. the lock is released;
/// 3. the renamed folder is deleted.
///
/// A launch that waits for the lock then finds its `.lock` gone at the path and starts a new,
/// empty store. Refuses while any run file is locked by a live process or being checked
/// (`sandbox_busy`, naming the workspace); nothing is removed then. A store folder without a
/// lock file is listed and removed too, and so are leftover renamed folders. `dry_run` only
/// reports and creates or changes nothing.
pub fn remove_store(
    settings: &crate::runtime::review_guard::Settings,
    dry_run: bool,
) -> Result<StoreRemoval> {
    let removing = |e: std::io::Error| {
        WorkerError::new(
            "uninstall_failed",
            format!(
                "The sandbox review store {} could not be removed ({e})",
                sanitize_full(&settings.store_dir.to_string_lossy())
            ),
        )
    };
    let renamed_name = || {
        settings.store_dir.with_file_name(format!(
            "{REMOVING_PREFIX}{}",
            crate::runtime::review_store::new_id()
        ))
    };
    let mut removal = StoreRemoval {
        leftovers: removing_leftovers(&settings.store_dir),
        ..StoreRemoval::default()
    };
    let finish = |mut removal: StoreRemoval| -> Result<StoreRemoval> {
        if !dry_run {
            for leftover in &removal.leftovers {
                delete_renamed(leftover).map_err(removing)?;
            }
            removal.removed = removal.existed || !removal.leftovers.is_empty();
        }
        Ok(removal)
    };
    match settings.dir_state()? {
        DirState::Missing => return finish(removal),
        DirState::Empty => {
            removal.existed = true;
            if !dry_run {
                std::fs::remove_dir(&settings.store_dir).map_err(removing)?;
            }
            return finish(removal);
        }
        DirState::Damaged(files) => {
            removal.existed = true;
            (removal.temps, removal.unknown) = crate::runtime::review_store::stray_names(&files);
            removal.damaged = files;
            if dry_run {
                return finish(removal);
            }
            // The lock file is made first, and the normal locked path below refuses a live or
            // claimed run before anything is renamed or deleted (design 14.3 item 5).
            settings.open_store()?;
        }
        DirState::Store => {}
    }
    let Some(store) = settings.open_existing_store()? else {
        return finish(removal);
    };
    let locked = store.lock()?;
    (removal.temps, removal.unknown) = locked.strays()?;
    let _ = store.checkpoint("removal_locked");
    removal.existed = true;
    let mut live = Vec::new();
    for run in locked.all_runs()? {
        match store.open_run(&locked, &run.name)? {
            RunState::Live(Loaded::Ok(file)) | RunState::Claimed(Loaded::Ok(file)) => {
                live.push(sanitize_full(&file.workspace));
            }
            RunState::Live(_) | RunState::Claimed(_) => {
                live.push(format!("(unknown workspace, run file {})", run.name));
            }
            RunState::Orphan(_, read) => removal.runs.push(RemovalRun {
                workspace: match &read {
                    Loaded::Ok(file) => Some(file.workspace.clone()),
                    _ => None,
                },
                state: if matches!(read, Loaded::Ok(_)) {
                    "orphan run"
                } else {
                    "broken run"
                },
                name: run.name,
            }),
            RunState::Broken(_) => removal.runs.push(RemovalRun {
                name: run.name,
                workspace: None,
                state: "broken run",
            }),
            RunState::Gone => {}
        }
    }
    if !live.is_empty() {
        live.sort();
        live.dedup();
        return Err(WorkerError::new(
            "sandbox_busy",
            format!(
                "The sandbox review store was kept: a sandboxed command is running or being \
                 checked in {}. Wait for it to finish, then uninstall again.",
                live.join(", ")
            ),
        ));
    }
    for (_, read) in locked.all_records()? {
        match read {
            Loaded::Ok(record) => {
                let earlier =
                    (locate(&record.workspace, record.root) != Place::Here).then_some(record.root);
                if record.findings.is_empty() {
                    if record.owned.is_empty() {
                        removal
                            .acknowledged
                            .push((record.workspace.clone(), record.acknowledged.len()));
                    } else {
                        removal
                            .kept
                            .push((record.workspace.clone(), record.owned.len()));
                    }
                }
                for f in record.findings {
                    removal.findings.push(RemovalFinding {
                        workspace: record.workspace.clone(),
                        path: f.path,
                        earlier,
                    });
                }
            }
            Loaded::Bad(_) => removal.findings.push(RemovalFinding {
                workspace: "(unreadable record)".to_owned(),
                path: ".".to_owned(),
                earlier: None,
            }),
            Loaded::Missing => {}
        }
    }
    removal.claims = locked.claim_names()?;
    if dry_run {
        return finish(removal);
    }
    let renamed = renamed_name();
    std::fs::rename(store.dir(), &renamed).map_err(removing)?;
    drop(locked);
    let _ = store.checkpoint("removing");
    delete_renamed(&renamed).map_err(removing)?;
    finish(removal)
}

#[cfg(test)]
#[path = "review_ops_cli_tests.rs"]
mod cli_tests;

#[cfg(test)]
#[path = "review_ops_tests.rs"]
mod tests;
