//! Overlapping workspaces (design 12.6): a sandboxed run in `/p` can plant files below
//! `/p/pkg`, so the data of one workspace counts for every workspace whose root is at, above or
//! below its own. Only data of a folder that still is at its recorded path counts; the data of a
//! folder that is not there any more is an earlier folder and counts only through the pointer
//! finding of the exact path (design 11.2).
use super::{
    Key, Loaded, Locked, MAX_RECORD_BYTES, MAX_RUN_BYTES, NameKind, Place, Probe, Record, RunFile,
    SCHEMA, locate,
};
use crate::core::Result;
use crate::runtime::review_render::full_path;
use std::path::Path;

/// What the other workspaces that overlap one root leave in the store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overlap {
    /// (workspace, number of its open findings at or below the root).
    pub findings: Vec<(String, usize)>,
    /// Workspaces with an orphan, pending or broken (parsed) run file.
    pub pending: Vec<String>,
    /// Workspaces with a claimed run file (an earlier run is being checked).
    pub claimed: Vec<String>,
    /// Workspaces at or above the root with a live writable run.
    pub live_writable: Vec<String>,
}

impl Overlap {
    /// Whether anything of the overlapping workspaces needs review.
    pub fn needs_review(&self) -> bool {
        !self.findings.is_empty() || !self.pending.is_empty()
    }
}

/// How the recorded root of another workspace lies to `root`.
enum Relation {
    /// At or below `root`: everything of it counts.
    Below,
    /// Above `root`: what is at or below `root` counts, and every finding at `.`.
    Above,
}

fn relation(other: &str, root: &Path) -> Option<Relation> {
    let other = Path::new(other);
    if other.starts_with(root) {
        Some(Relation::Below)
    } else if root.starts_with(other) {
        Some(Relation::Above)
    } else {
        None
    }
}

impl Locked<'_> {
    /// The data of the workspaces that overlap `root_path` (not the folder `key` itself).
    /// Records and run files are first read as far as the workspace field; only an overlapping
    /// one is read completely.
    pub fn overlapping(&self, key: &Key, root_path: &Path) -> Result<Overlap> {
        let store = self.store();
        let mut found = Overlap::default();
        for parsed in store.names()? {
            if key.same_identity(&parsed.key) {
                continue;
            }
            match parsed.kind {
                NameKind::Record => {
                    // One parse serves the head and the findings (design 14.3 item 10). A record
                    // that cannot be parsed cannot be matched to a workspace: a documented limit
                    // (item 12); an error of the file system is an error of the gate.
                    let read = store.read_cached::<Record>(&parsed.name, MAX_RECORD_BYTES)?;
                    let Some(head) = &read.head else {
                        continue;
                    };
                    let Some(relation) = relation(&head.workspace, root_path) else {
                        continue;
                    };
                    if head.schema != SCHEMA || locate(&head.workspace, head.root) != Place::Here {
                        continue;
                    }
                    let Loaded::Ok(record) = &read.loaded else {
                        continue;
                    };
                    let count = record
                        .findings
                        .iter()
                        .filter(|f| match relation {
                            Relation::Below => true,
                            // A finding at `.` stands for the whole enclosing workspace: the cap
                            // summary, a pointer or any other root finding (design 14.1).
                            Relation::Above => {
                                f.path == "."
                                    || Path::new(&full_path(&record.workspace, &f.path))
                                        .starts_with(root_path)
                            }
                        })
                        .count();
                    if count > 0 {
                        found.findings.push((record.workspace.clone(), count));
                    }
                }
                NameKind::Run => {
                    let probe = store.probe_run(self, &parsed.name)?;
                    // A broken file whose content cannot be read has no known path: it cannot
                    // be told to overlap.
                    let (claimed, live) = match &probe {
                        Probe::Gone | Probe::Broken(_) => continue,
                        Probe::Claimed(_) => (true, false),
                        Probe::Live(_) => (false, true),
                        Probe::Orphan(_) => (false, false),
                    };
                    let read = store.read_cached::<RunFile>(&parsed.name, MAX_RUN_BYTES)?;
                    let Some(head) = &read.head else {
                        continue;
                    };
                    let Some(relation) = relation(&head.workspace, root_path) else {
                        continue;
                    };
                    if head.schema != SCHEMA || locate(&head.workspace, head.root) != Place::Here {
                        continue;
                    }
                    let workspace = head.workspace.clone();
                    if claimed {
                        found.claimed.push(workspace);
                    } else if live {
                        let writable = match &probe {
                            Probe::Live(Loaded::Ok(run)) => run.writable,
                            // An unreadable baseline of a live run counts as writable.
                            _ => true,
                        };
                        if writable && matches!(relation, Relation::Above) {
                            found.live_writable.push(workspace);
                        }
                    } else {
                        found.pending.push(workspace);
                    }
                }
                NameKind::Temp | NameKind::Claim => {}
            }
        }
        for list in [
            &mut found.pending,
            &mut found.claimed,
            &mut found.live_writable,
        ] {
            list.sort();
            list.dedup();
        }
        found.findings.sort();
        Ok(found)
    }
}
