//! The comparison of the post-run check (design P, section 10.4): a baseline (the launch plan
//! and the owned records of a run) against what a second walk finds. It produces findings
//! (the sandbox changed something that must be reviewed), new owned records (secret files the
//! sandbox made inside dependency trees) and notes (new secret files elsewhere).
//!
//! A comparison that cannot complete (the second walk failed) still runs part (a), the second
//! look at the baseline entries, and reports why in [`Verdict::incomplete`]; the caller keeps the
//! run file as a pending check (design 11.1).
//!
//! The rules, in the order of the design:
//! - every baseline object and ancestor is looked at again without following anything; one
//!   that cannot be reached is a finding, whatever its class (a folder made unsearchable
//!   during the run hides what is below it);
//! - WwState, Repository and AutoRun entries (and extra repository objects) must keep their
//!   dev, ino and kind, and non-folders their ctime and size; secret entries may change (the
//!   host edits them), they only must stay reachable;
//! - new WwState, Repository and AutoRun objects and every pre-run finding of the new walk
//!   are findings;
//! - a new secret file inside a dependency tree becomes an owned record only when its path is
//!   not in the baseline and its (dev, ino) appears in no baseline entry (a moved folder keeps
//!   the identities of what is in it); an orphan never creates owned records.
use crate::protected_paths::Class;
use crate::runtime::launch_scan::{
    FindingKind, LaunchPlan, ObjectKind, OwnedRecord, ScanObject, Stat, cname, fstat, fstatat,
    openat_dir,
};
use crate::runtime::review_store::{
    Draft, KIND_CHANGED, KIND_MISSING, KIND_NEW, KIND_REPLACED, Loaded, RunFile,
};
use std::collections::HashSet;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

/// What a comparison found.
#[derive(Debug, Default)]
pub struct Verdict {
    pub findings: Vec<Draft>,
    /// Secret files the sandbox made inside dependency trees (not yet capped).
    pub new_owned: Vec<OwnedRecord>,
    /// Lines that are not findings (new secret files outside dependency trees).
    pub notes: Vec<String>,
    /// Why the comparison could not complete (the second walk failed): the findings are then
    /// only those of part (a), and the baseline must be kept.
    pub incomplete: Option<String>,
}

impl Verdict {
    /// A verdict without any look at the workspace (it could not be opened or is another
    /// folder).
    pub fn incomplete(why: impl Into<String>) -> Self {
        Self {
            incomplete: Some(why.into()),
            ..Self::default()
        }
    }
}

/// The name of a pre-run finding kind as stored.
pub fn kind_name(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::LinkNamedLikeMetadata => "link_named_like_metadata",
        FindingKind::MultiLinkNamedLikeMetadata => "multi_link_named_like_metadata",
        FindingKind::LinkInRepositoryShape => "link_in_repository_shape",
        FindingKind::UnresolvableGitfile => "unresolvable_gitfile",
        FindingKind::UnresolvableCommondir => "unresolvable_commondir",
    }
}

/// `lstat` of a path below the root without following anything; `None` when it cannot be
/// reached (missing, a component that is not a folder or is a link, no permission, any error).
pub fn lstat_beneath(root: RawFd, rel: &str) -> Option<Stat> {
    if !crate::runtime::review_store::stored_path_ok(rel) {
        return None;
    }
    let parts: Vec<&str> = rel
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let Some((last, dirs)) = parts.split_last() else {
        return fstat(root).ok();
    };
    let mut current: Option<OwnedFd> = None;
    for part in dirs {
        let name = cname(part.as_bytes()).ok()?;
        let at = current.as_ref().map_or(root, |fd| fd.as_raw_fd());
        current = Some(openat_dir(at, &name).ok()?);
    }
    let at = current.as_ref().map_or(root, |fd| fd.as_raw_fd());
    fstatat(at, &cname(last.as_bytes()).ok()?).ok()
}

fn is_dir_kind(kind: ObjectKind) -> bool {
    kind == ObjectKind::Dir
}

/// Compares `baseline` with `current`. `root` is the descriptor of the workspace root (for the
/// second look at the baseline entries). `current` is an error when the second walk failed: only
/// part (a) runs then and the verdict says why it is incomplete. `allow_owned` is false for
/// orphans.
pub fn compare(
    root: RawFd,
    baseline: &LaunchPlan,
    base_owned: &[OwnedRecord],
    current: Result<&crate::runtime::launch_scan::ScanOutcome, &str>,
    allow_owned: bool,
) -> Verdict {
    let mut verdict = Verdict::default();

    // a) every baseline entry once more.
    let entries = baseline
        .objects
        .iter()
        .chain(&baseline.extra_repository)
        .chain(&baseline.secret_link_targets);
    for object in entries {
        let now = lstat_beneath(root, &object.path);
        check_object(&mut verdict, object, now);
    }
    for ancestor in &baseline.ancestors {
        match lstat_beneath(root, &ancestor.path) {
            None => verdict.findings.push(Draft::new(
                &ancestor.path,
                None,
                KIND_MISSING,
                "a folder above protected files was removed or cannot be reached any more",
            )),
            Some(stat) if (stat.dev, stat.ino) != (ancestor.dev, ancestor.ino) => {
                verdict.findings.push(Draft::new(
                    &ancestor.path,
                    None,
                    KIND_REPLACED,
                    "a folder above protected files was replaced during the run",
                ));
            }
            Some(_) => {}
        }
    }

    let outcome = match current {
        Ok(outcome) => outcome,
        Err(why) => {
            verdict.incomplete = Some(why.to_owned());
            return verdict;
        }
    };

    // b) new entries and the pre-run findings of the new walk.
    let mut paths: HashSet<&str> = HashSet::new();
    let mut ids: HashSet<(u64, u64)> = HashSet::new();
    for object in baseline
        .objects
        .iter()
        .chain(&baseline.extra_repository)
        .chain(&baseline.secret_link_targets)
    {
        paths.insert(object.path.as_str());
        ids.insert((object.dev, object.ino));
    }
    for ancestor in &baseline.ancestors {
        ids.insert((ancestor.dev, ancestor.ino));
    }
    for owned in base_owned {
        ids.insert((owned.dev, owned.ino));
    }
    let now_entries = outcome
        .plan
        .objects
        .iter()
        .map(|o| (o, false))
        .chain(outcome.plan.extra_repository.iter().map(|o| (o, true)));
    for (object, extra) in now_entries {
        if paths.contains(object.path.as_str()) {
            continue;
        }
        let is_new = extra || object.class != Class::Secret;
        if is_new {
            verdict.findings.push(Draft::new(
                &object.path,
                Some(object.class),
                KIND_NEW,
                new_reason(object.class),
            ));
        }
    }
    for finding in &outcome.findings {
        verdict.findings.push(Draft::new(
            &finding.path,
            finding.class,
            kind_name(finding.kind),
            finding.reason.clone(),
        ));
    }

    // c) owned records, d) notes.
    for object in &outcome.plan.objects {
        if object.class != Class::Secret || paths.contains(object.path.as_str()) {
            continue;
        }
        if object.in_dependency_tree {
            if allow_owned
                && object.kind == ObjectKind::File
                && !ids.contains(&(object.dev, object.ino))
            {
                verdict.new_owned.push(OwnedRecord {
                    path: object.path.clone(),
                    dev: object.dev,
                    ino: object.ino,
                    ctime_ns: object.ctime_ns,
                });
            }
        } else {
            verdict.notes.push(format!(
                "new secret file outside dependency trees: {} (protected from the next run on)",
                object.path
            ));
        }
    }
    verdict
}

/// What the second comparison of an earlier run can look at.
pub enum Fresh<'a> {
    /// The workspace root is open with the identity of the run, and this is the walk of it (or
    /// why the walk failed).
    Open(
        RawFd,
        Result<&'a crate::runtime::launch_scan::ScanOutcome, &'a str>,
    ),
    /// The workspace cannot be looked at, for this reason (design 12.2).
    Unavailable(String),
}

/// The verdict for the run file of a run whose check never happened (an orphan or a pending
/// check). Never creates owned records.
pub fn judge_run(run: &Loaded<RunFile>, fresh: Fresh<'_>) -> Verdict {
    match (run, fresh) {
        (Loaded::Ok(run), Fresh::Open(root, current)) => {
            compare(root, &run.plan, &run.owned, current, false)
        }
        (Loaded::Ok(_), Fresh::Unavailable(why)) => Verdict::incomplete(why),
        (Loaded::Bad(why), _) => Verdict::incomplete(format!(
            "the baseline of the earlier run cannot be read ({why})"
        )),
        (Loaded::Missing, _) => Verdict::default(),
    }
}

fn new_reason(class: Class) -> &'static str {
    match class {
        Class::WwState => "werkWorker state appeared during the run",
        Class::Repository => "repository metadata appeared during the run",
        Class::AutoRun => "editor or tool configuration appeared during the run",
        Class::Secret => "a secret file appeared during the run",
    }
}

fn check_object(verdict: &mut Verdict, object: &ScanObject, now: Option<Stat>) {
    let Some(stat) = now else {
        verdict.findings.push(Draft::new(
            &object.path,
            Some(object.class),
            KIND_MISSING,
            "a protected object was removed or cannot be reached any more",
        ));
        return;
    };
    if object.class == Class::Secret {
        // Host edits of secrets are normal: only reachability counts.
        return;
    }
    if stat.kind() != object.kind || (stat.dev, stat.ino) != (object.dev, object.ino) {
        verdict.findings.push(Draft::new(
            &object.path,
            Some(object.class),
            KIND_REPLACED,
            "a protected object was replaced during the run",
        ));
    } else if !is_dir_kind(object.kind)
        && (stat.ctime_ns != object.ctime_ns || stat.size != object.size)
    {
        verdict.findings.push(Draft::new(
            &object.path,
            Some(object.class),
            KIND_CHANGED,
            "a protected file was changed during the run",
        ));
    }
}

#[cfg(test)]
#[path = "review_check_tests.rs"]
mod tests;
