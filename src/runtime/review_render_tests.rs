use super::*;
use crate::protected_paths::Class;
use crate::runtime::review_ops::{RunEntry, WorkspaceEntry};
use crate::runtime::review_store::{RootId, StoredFinding};

fn ws(path: &str, findings: Vec<StoredFinding>) -> WorkspaceEntry {
    WorkspaceEntry {
        key: "k".into(),
        workspace: path.into(),
        root: RootId { dev: 1, ino: 2 },
        findings,
        owned: 0,
        acknowledged: 0,
        unreadable: false,
        earlier: false,
    }
}

fn finding(path: &str, class: Option<Class>) -> StoredFinding {
    StoredFinding {
        path: path.into(),
        class,
        kind: "new".into(),
        reason: "created by the run".into(),
        found_at: 86_400 + 3_660,
        earlier: None,
    }
}

#[test]
fn full_path_joins_and_keeps_the_workspace_for_a_dot() {
    assert_eq!(full_path("/w", "a/b"), "/w/a/b");
    assert_eq!(full_path("/w", "."), "/w");
    assert_eq!(full_path("/", "a"), "/a");
}

#[test]
fn the_display_escapes_control_bidi_characters_and_backslashes_and_reverses() {
    assert_eq!(escape_display("/w/plain name"), "/w/plain name");
    assert_eq!(escape_display("a\u{1b}[31m"), "a\\u{1b}[31m");
    assert_eq!(
        escape_display("a\u{202e}b\u{202d}c"),
        "a\\u{202e}b\\u{202d}c"
    );
    assert_eq!(escape_display("a\\b"), "a\\\\b");
    assert_eq!(escape_display("a\\u{41}"), "a\\\\u{41}");
    assert_eq!(
        escape_display("what?"),
        "what?",
        "a plain question mark stays"
    );
    assert_eq!(escape_display("ünï/日本"), "ünï/日本");
    for raw in [
        "plain",
        "a\u{1}b",
        "a\u{202e}b",
        "a\u{202d}b",
        "x\u{7f}y\u{85}z\u{200b}",
        "back\\slash",
        "esc\\u{41}",
        "\\\\u{1}",
        "ends with \\",
        "\u{10ffff}\u{e000}",
        "",
    ] {
        let shown = escape_display(raw);
        assert_eq!(unescape_display(&shown), raw, "{raw:?} shown as {shown:?}");
        assert!(
            !shown.chars().any(|c| c.is_control()),
            "{raw:?} shown as {shown:?}"
        );
    }
}

#[test]
fn unescape_leaves_what_is_not_an_escape_alone() {
    assert_eq!(unescape_display("a\\nb"), "a\\nb");
    assert_eq!(unescape_display("a\\u{}b"), "a\\u{}b");
    assert_eq!(unescape_display("a\\u{zz}b"), "a\\u{zz}b");
    assert_eq!(unescape_display("a\\u{110000}b"), "a\\u{110000}b");
    assert_eq!(unescape_display("a\\u{1234567}b"), "a\\u{1234567}b");
    assert_eq!(
        unescape_display("a\\u{D800}b"),
        "a\\u{D800}b",
        "no surrogates"
    );
    assert_eq!(
        unescape_display("a\\u{202E}b"),
        "a\u{202e}b",
        "capitals work too"
    );
    assert_eq!(unescape_display("trailing\\"), "trailing\\");
}

#[test]
fn utc_formatting_is_fixed() {
    assert_eq!(format_utc_secs(0), "1970-01-01 00:00");
    assert_eq!(format_utc_secs(86_400 + 3_660), "1970-01-02 01:01");
}

#[test]
fn an_empty_listing_says_nothing_to_review() {
    let text = render_review(&Listing::default(), &[], &[]);
    assert!(text.starts_with("Nothing to review: "), "{text}");
    assert!(!text.contains("ww sandbox review --accept"), "{text}");
}

#[test]
fn findings_are_listed_with_header_and_closing_instruction() {
    let listing = Listing {
        workspaces: vec![ws(
            "/w",
            vec![finding(".vscode/tasks.json", Some(Class::AutoRun))],
        )],
        runs: vec![],
        claims: vec![],
        temps: vec![],
        unknown: vec![],
    };
    let text = render_review(&listing, &[], &[]);
    assert!(text.contains("blocked until you have reviewed"), "{text}");
    assert!(text.contains("\n/w\n"), "{text}");
    let id = crate::runtime::review_ops::finding_id("k", "new", ".vscode/tasks.json");
    assert!(
        text.contains(&format!(
            "  /w/.vscode/tasks.json (new, auto_run): created by the run [1970-01-02 01:01] id {id}"
        )),
        "{text}"
    );
    assert!(
        text.contains("Look at each object (delete it if you do not want it), then run `ww sandbox review --accept-id <id>` (the id at the end of its line)"),
        "{text}"
    );
    // `--accept <path>` stays as the second way, with the rule that a listed path is never
    // pasted into a command line (design 19.1).
    assert!(
        text.contains("`ww sandbox review --accept <path>` also works")
            && text.contains("never paste a listed path into a command line"),
        "{text}"
    );
    assert!(
        text.find("--accept-id <id>").unwrap() < text.find("--accept <path>").unwrap(),
        "the id leads: {text}"
    );
    assert!(
        !text.contains("can run as code: accept it by its id"),
        "{text}"
    );
}

#[test]
fn a_name_a_shell_can_run_gets_a_warning_line_under_its_finding() {
    let listing = Listing {
        workspaces: vec![ws(
            "/w",
            vec![
                finding("$(touch pwned)/.vscode", None),
                finding("plain/.vscode", None),
            ],
        )],
        runs: vec![],
        claims: vec![],
        temps: vec![],
        unknown: vec![],
    };
    let text = render_review(&listing, &[], &[]);
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.contains("$(touch pwned)/.vscode"))
        .expect("listed");
    assert!(
        lines[at + 1].contains("this name holds characters that a shell can run as code")
            && lines[at + 1].contains("accept it by its id and never paste it into a command line"),
        "{text}"
    );
    let plain = lines
        .iter()
        .position(|l| l.contains("plain/.vscode"))
        .unwrap();
    assert!(
        !lines[plain + 1].contains("can run as code"),
        "only the finding with such a name gets the line: {text}"
    );
    assert_eq!(
        text.matches("can run as code: accept it by its id").count(),
        1
    );
}

#[test]
fn names_are_escaped_reversibly_in_the_listing() {
    let listing = Listing {
        workspaces: vec![ws("/w\u{1b}[31m", vec![finding("a\u{202e}b\n", None)])],
        runs: vec![],
        claims: vec![],
        temps: vec![],
        unknown: vec![],
    };
    let text = render_review(&listing, &[], &[]);
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{202e}'),
        "{text:?}"
    );
    assert!(text.contains("\n/w\\u{1b}[31m\n"), "{text:?}");
    assert!(
        text.contains("  /w\\u{1b}[31m/a\\u{202e}b\\u{a} (new"),
        "{text:?}"
    );
}

#[test]
fn a_pending_check_is_listed_with_its_id_and_the_drop_rule() {
    let run = RunEntry {
        name: "k.run-abc.json".into(),
        key: "k".into(),
        workspace: Some("/w".into()),
        pid: None,
        writable: None,
        started_at: None,
        live: false,
        claimed: false,
        broken: false,
        place: None,
        root: None,
    };
    let listing = Listing {
        workspaces: vec![],
        runs: vec![run],
        claims: vec![],
        temps: vec![],
        unknown: vec![],
    };
    let text = render_review(&listing, &[], &[]);
    let id = crate::runtime::review_ops::pending_id("k.run-abc.json");
    assert!(
        text.contains(&format!(
            "  /w (id {id}, k.run-abc.json): its check has not run yet"
        )),
        "{text}"
    );
    assert!(text.contains("--accept-id <id>"), "{text}");
}

#[test]
fn the_accept_output_lists_every_cleared_finding_with_kind_and_path() {
    use crate::runtime::review_ops::{Accepted, Cleared};
    let accepted = Accepted {
        key: "k".into(),
        workspace: "/w".into(),
        root: RootId { dev: 1, ino: 2 },
        earlier: false,
        cleared: vec![
            Cleared {
                kind: "new".into(),
                path: ".".into(),
            },
            Cleared {
                kind: "replaced".into(),
                path: ".".into(),
            },
            Cleared {
                kind: "new".into(),
                path: "a\u{202e}b".into(),
            },
        ],
    };
    let text = render_accepted(&accepted);
    assert!(text.starts_with("Reviewed 3 findings in /w:\n"), "{text}");
    assert!(text.contains("\n  /w (new)\n"), "{text}");
    assert!(text.contains("\n  /w (replaced)\n"), "{text}");
    assert!(text.contains("\n  /w/a\\u{202e}b (new)\n"), "{text}");
    assert!(
        text.contains("these objects are part of its baseline"),
        "{text}"
    );
    let one = Accepted {
        cleared: vec![accepted.cleared[0].clone()],
        ..accepted
    };
    let text = render_accepted(&one);
    assert!(text.starts_with("Reviewed 1 finding in /w:\n"), "{text}");
    assert!(
        text.contains("this object is part of its baseline"),
        "{text}"
    );
}

#[test]
fn a_dropped_pending_check_names_its_id_and_what_it_means() {
    use crate::runtime::review_ops::{DropReason, Dropped};
    let text = render_dropped(&Dropped {
        run_file: "k.run-abc.json".into(),
        workspace: Some("/w".into()),
        reason: DropReason::FolderGone,
        note: "No folder is there.".into(),
    });
    let id = crate::runtime::review_ops::pending_id("k.run-abc.json");
    assert_eq!(
        text,
        format!("Dropped the pending check {id} of /w; No folder is there.")
    );
}

#[test]
fn orphans_kept_workspaces_and_live_runs_are_reported_after_the_list() {
    let listing = Listing {
        workspaces: vec![ws("/w", vec![finding("x", None)])],
        runs: vec![
            RunEntry {
                name: "r1".into(),
                key: "k".into(),
                workspace: Some("/w".into()),
                pid: Some(1),
                writable: Some(true),
                started_at: Some(0),
                live: true,
                claimed: false,
                broken: false,
                place: None,
                root: None,
            },
            RunEntry {
                name: "r2".into(),
                key: "k".into(),
                workspace: None,
                pid: None,
                writable: None,
                started_at: None,
                live: true,
                claimed: false,
                broken: false,
                place: None,
                root: None,
            },
        ],
        claims: vec![],
        temps: vec![],
        unknown: vec![],
    };
    let orphans = vec![
        OrphanReport {
            run_file: "o1".into(),
            workspace: "/w".into(),
            new_findings: 2,
            incomplete: None,
        },
        OrphanReport {
            run_file: "o2".into(),
            workspace: "/gone".into(),
            new_findings: 0,
            incomplete: Some("the workspace is not at its recorded path any more".into()),
        },
    ];
    let text = render_review(
        &listing,
        &orphans,
        &[crate::runtime::review_ops::Kept {
            run_file: "r3".into(),
            workspace: "/busy".into(),
        }],
    );
    let at = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("{needle}\n{text}"))
    };
    assert!(at("Interrupted run in /w checked: 2 new findings") > at("/w/x"));
    assert!(!text.contains("Interrupted run in /gone"), "{text}");
    assert!(
        text.contains("Interrupted run in /busy left as it is: its workspace is still in use"),
        "{text}"
    );
    assert!(
        at("Live runs: 2") > at("Interrupted run in /w checked"),
        "{text}"
    );
}
