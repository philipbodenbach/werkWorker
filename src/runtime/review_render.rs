//! Pure text and path helpers of `ww sandbox review` and the data kind `review-findings` on
//! macOS and Linux: the full path of a finding, the reversible display of paths, the listing and
//! the accept output.
use crate::runtime::review_ops::{
    Accepted, DROP_ADVICE, Dropped, Kept, Listing, OrphanReport, RunEntry, WorkspaceEntry,
    finding_id_of, pending_id,
};
use crate::runtime::review_store::Place;

use crate::protected_paths::Class;
use crate::runtime::attach_notes::{SHELL_ACTIVE_WARNING, has_shell_active_chars, sanitize_full};

/// The full path of a finding: the workspace for `.`, else the workspace and the relative path.
pub fn full_path(workspace: &str, rel: &str) -> String {
    if rel == "." || rel.is_empty() {
        workspace.to_owned()
    } else if workspace.ends_with('/') {
        format!("{workspace}{rel}")
    } else {
        format!("{workspace}/{rel}")
    }
}

/// A path as `ww sandbox review` shows it: control and bidi characters become `\u{hex}` and a
/// backslash becomes `\\`, so nothing reaches the terminal as an escape sequence and
/// [`unescape_display`] gives the path back (design 11.6).
pub fn escape_display(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let mut buf = [0u8; 4];
        if c == '\\' {
            out.push_str("\\\\");
        } else if c != '?' && (c.is_control() || sanitize_full(c.encode_utf8(&mut buf)) == "?") {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// The reverse of [`escape_display`]: `\\` is a backslash and `\u{hex}` the character with that
/// code point. Any other backslash stays as it is.
pub fn unescape_display(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some(after) = tail.strip_prefix("\\\\") {
            out.push('\\');
            rest = after;
            continue;
        }
        let decoded = tail
            .strip_prefix("\\u{")
            .and_then(|t| t.split_once('}'))
            .filter(|(hex, _)| (1..=6).contains(&hex.len()))
            .and_then(|(hex, after)| Some((u32::from_str_radix(hex, 16).ok()?, after)))
            .and_then(|(code, after)| Some((char::from_u32(code)?, after)));
        match decoded {
            Some((c, after)) => {
                out.push(c);
                rest = after;
            }
            None => {
                out.push('\\');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The shown form of the full path of a finding.
pub fn display_full(workspace: &str, rel: &str) -> String {
    escape_display(&full_path(workspace, rel))
}

/// `YYYY-MM-DD HH:MM` in UTC.
pub fn format_utc_secs(secs: u64) -> String {
    let secs = secs as i64;
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rest / 3600,
        rest % 3600 / 60
    )
}

pub fn class_name(class: Class) -> &'static str {
    match class {
        Class::WwState => "ww_state",
        Class::Repository => "repository",
        Class::AutoRun => "auto_run",
        Class::Secret => "secret",
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// The pending checks of the listing that the user can act on: run files nobody holds, except
/// those left alone because the backend reports their workspace busy (judged by the run file,
/// not by the workspace text). A claimed run file is being checked, not pending.
fn pending_runs<'a>(listing: &'a Listing, kept: &[Kept]) -> Vec<&'a RunEntry> {
    listing
        .runs
        .iter()
        .filter(|r| !r.live && !r.claimed && !kept.iter().any(|k| k.run_file == r.name))
        .collect()
}

/// The label of a folder that is not at its recorded path with its identity (design 12.5).
fn earlier_label(workspace: &WorkspaceEntry) -> String {
    format!(
        "earlier folder at {} ({}:{}); not at that path with its identity",
        escape_display(&workspace.workspace),
        workspace.root.dev,
        workspace.root.ino
    )
}

/// The text of `ww sandbox review` without `--accept`. `kept` holds the workspaces whose orphan
/// run files were left alone because the backend reports them busy. A run file nobody holds is
/// a pending check; the reason of its latest attempt comes from `orphans` when the check ran in
/// this invocation.
pub fn render_review(listing: &Listing, orphans: &[OrphanReport], kept: &[Kept]) -> String {
    let with_findings: Vec<_> = listing
        .workspaces
        .iter()
        .filter(|w| !w.findings.is_empty())
        .collect();
    let pending = pending_runs(listing, kept);
    let mut out = String::new();
    if with_findings.is_empty() && pending.is_empty() {
        out.push_str("Nothing to review: no sandboxed run left repository, editor, tool or secret files that your own git, editor or tools could run or read.");
    } else {
        if !with_findings.is_empty() {
            out.push_str("Repository, editor, tool or secret files that your own git or editor could run or read: made by a sandbox run, or found by a launch that could not protect them against the sandbox. Further sandboxed commands in these workspaces are blocked until you have reviewed them.\n");
        }
        for workspace in &with_findings {
            out.push('\n');
            if workspace.earlier {
                out.push_str(&earlier_label(workspace));
                out.push_str(" (paths are relative to that folder)");
            } else {
                out.push_str(&escape_display(&workspace.workspace));
            }
            out.push('\n');
            for finding in &workspace.findings {
                let class = finding
                    .class
                    .map(|c| format!(", {}", class_name(c)))
                    .unwrap_or_default();
                // The path is escaped (reversible), the rest of the line is sanitized. A finding
                // of an earlier folder is shown relative to it: a full path would look like it
                // was inside the folder that is at that path now.
                let shown = if workspace.earlier {
                    escape_display(&finding.path)
                } else {
                    display_full(&workspace.workspace, &finding.path)
                };
                out.push_str(&format!(
                    "  {shown} {}",
                    sanitize_full(&format!(
                        "({}{class}): {} [{}] id {}",
                        finding.kind,
                        finding.reason,
                        format_utc_secs(finding.found_at),
                        finding_id_of(&workspace.key, finding)
                    ))
                ));
                out.push('\n');
                if has_shell_active_chars(&shown) {
                    out.push_str(&format!("    {SHELL_ACTIVE_WARNING}\n"));
                }
            }
        }
        if !pending.is_empty() {
            out.push_str("\nPending checks (the post-run check of an earlier run could not complete; further sandboxed commands in these workspaces are blocked until it can):\n");
            for run in &pending {
                let workspace = run
                    .workspace
                    .as_deref()
                    .map_or_else(|| "(unknown workspace)".to_owned(), escape_display);
                // A run whose folder is not at its path with its identity belongs to an
                // earlier folder (design 12.5).
                let workspace = match (&run.place, run.root) {
                    (Some(Place::Gone | Place::Unknown(_)), Some(root)) => format!(
                        "earlier folder at {workspace} ({}:{}); not at that path with its identity",
                        root.dev, root.ino
                    ),
                    _ => workspace,
                };
                let reason = orphans
                    .iter()
                    .find(|o| o.run_file == run.name)
                    .and_then(|o| o.incomplete.clone())
                    .unwrap_or_else(|| {
                        if run.broken {
                            "its run file cannot be read".to_owned()
                        } else {
                            "its check has not run yet".to_owned()
                        }
                    });
                out.push_str(&format!(
                    "  {workspace} {}\n",
                    sanitize_full(&format!(
                        "(id {}, {}): {reason}",
                        pending_id(&run.name),
                        run.name
                    ))
                ));
                if run.place == Some(Place::Gone) {
                    out.push_str(&format!("    {DROP_ADVICE}\n"));
                }
            }
        }
        if !pending.is_empty() {
            out.push_str("\nA pending check can be dropped with `ww sandbox review --accept-id <id>` only when no folder with its identity is at its recorded path any more, or its run file cannot be read; otherwise fix the cause it names, or let `ww sandbox review` run the check again.");
        }
        if !with_findings.is_empty() {
            out.push_str("\nLook at each object (delete it if you do not want it), then run `ww sandbox review --accept-id <id>` (the id at the end of its line) for each finding you keep (one at a time): accepting records it as reviewed, so the next sandboxed command can start, and the object is part of the baseline from then on. `ww sandbox review --accept <path>` also works, for scripts or a path you type yourself (the path as listed; `\\u{...}` and `\\\\` are taken back to the characters they stand for), but never paste a listed path into a command line: the sandbox chose these names, and a shell can run parts of a name as code. A link, a multi-link file, or a `.git` or `commondir` file that cannot be followed is named as still in the way until you have fixed it. Consider `git config --global safe.bareRepository explicit` and VS Code Workspace Trust.");
        }
    }
    let mut info = Vec::new();
    for orphan in orphans.iter().filter(|o| o.incomplete.is_none()) {
        let workspace = escape_display(&orphan.workspace);
        info.push(format!(
            "Interrupted run in {workspace} checked: {}",
            plural(orphan.new_findings, "new finding", "new findings")
        ));
    }
    for k in kept {
        info.push(format!(
            "Interrupted run in {} left as it is: its workspace is still in use by processes of an earlier run (see `ww sandbox status`)",
            escape_display(&k.workspace)
        ));
    }
    for run in listing.runs.iter().filter(|r| r.claimed) {
        info.push(format!(
            "Interrupted run in {} is being checked by a werkWorker process (possibly this one)",
            run.workspace
                .as_deref()
                .map_or_else(|| "(unknown workspace)".to_owned(), escape_display)
        ));
    }
    let live = listing.runs.iter().filter(|r| r.live).count();
    if live > 0 {
        info.push(format!(
            "Live runs: {live} (a sandboxed command is running now)"
        ));
    }
    if !info.is_empty() {
        out.push_str("\n\n");
        out.push_str(&info.join("\n"));
    }
    out
}

/// The text of a finished `--accept` or `--accept-id`: every finding it cleared, with kind and
/// path (design 11.6).
pub fn render_accepted(accepted: &Accepted) -> String {
    let count = accepted.cleared.len();
    if accepted.earlier {
        // The folder is not at that path with its identity: its findings are relative to it, and
        // nothing is said about the next command in that path (design 12.5).
        let mut out = format!(
            "Reviewed {} of the earlier folder {} ({}:{}), which is not at that path with its identity:\n",
            plural(count, "finding", "findings"),
            escape_display(&accepted.workspace),
            accepted.root.dev,
            accepted.root.ino
        );
        for cleared in &accepted.cleared {
            out.push_str(&format!(
                "  {} {}\n",
                escape_display(&cleared.path),
                sanitize_full(&format!("({})", cleared.kind))
            ));
        }
        out.push_str("They are no longer listed; nothing else was changed.");
        return out;
    }
    let mut out = format!(
        "Reviewed {} in {}:\n",
        plural(count, "finding", "findings"),
        escape_display(&accepted.workspace)
    );
    for cleared in &accepted.cleared {
        out.push_str(&format!(
            "  {} {}\n",
            display_full(&accepted.workspace, &cleared.path),
            sanitize_full(&format!("({})", cleared.kind))
        ));
    }
    out.push_str(&format!(
        "The next sandboxed command in {} can start once no other finding is open; {} part of its baseline from now on.",
        escape_display(&accepted.workspace),
        if count == 1 { "this object is" } else { "these objects are" }
    ));
    out
}

/// The text of a dropped pending check.
pub fn render_dropped(dropped: &Dropped) -> String {
    let workspace = dropped
        .workspace
        .as_deref()
        .map_or_else(|| "(unknown workspace)".to_owned(), escape_display);
    format!(
        "Dropped the pending check {} of {workspace}; {}",
        pending_id(&dropped.run_file),
        sanitize_full(&dropped.note)
    )
}

#[cfg(test)]
#[path = "review_render_tests.rs"]
mod tests;
