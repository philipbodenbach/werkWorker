//! `ww sandbox review [--accept PATH | --accept-id ID]` on macOS and Linux: lists the findings
//! of the post-run check of every workspace (settling interrupted runs first) or marks them as
//! reviewed (a pending check is dropped by its id). The
//! text is made by `werk_worker::runtime::review_render`; the store work by `review_ops`.
use crate::cli_sandbox_setup::ReviewArgs;
use std::os::fd::BorrowedFd;
use std::path::Path;
use werk_worker::{
    Result, WorkerError,
    runtime::{
        attach_notes::sanitize_full,
        launch_scan::OwnedRecord,
        review_guard::Settings,
        review_ops, review_render,
        review_store::{DirState, RunFile},
    },
};

/// The liveness check of the backend for the workspace of an interrupted run (M6): `true` while
/// processes of the run may still be alive.
fn workspace_busy(run: &RunFile) -> bool {
    #[cfg(target_os = "macos")]
    {
        werk_worker::runtime::macos_workspace_free(&run.workspace, run.root.dev, run.root.ino)
            .is_err()
    }
    // Linux: the run file records the start-time stamps of the run's bubblewrap and of its
    // namespace init (single backend and tree backend, before any payload runs; design 15.1),
    // and the store treats a run as live while a recorded process with such a stamp exists.
    // Bubblewrap alone proves nothing: it leaves as soon as the payload exits, and only the
    // init's exit takes every remaining process of the PID namespace with it (a process of
    // the tree backend's systemd scope descends from that namespace too). The orphans
    // reaching this callback are therefore runs whose init is gone, and with it everything
    // that ran in the namespace. Nothing more is left to ask.
    #[cfg(not(target_os = "macos"))]
    {
        let _ = run;
        false
    }
}

/// What `ww sandbox review` was asked to do.
pub(crate) enum Action<'a> {
    /// List (settling interrupted runs first).
    List,
    /// `--accept <path>`: the path as listed (or a path relative to the current folder).
    AcceptPath(&'a str),
    /// `--accept-id <id>`.
    AcceptId(&'a str),
}

/// The whole command against one store; `busy` is the backend's liveness check.
pub(crate) fn run_review(
    settings: &Settings,
    action: Action<'_>,
    busy: &dyn Fn(&RunFile) -> bool,
) -> Result<String> {
    // Reading and accepting create nothing: a missing store has nothing to review. A store
    // folder that holds files but no lock file is damaged (design 12.4): it is opened with
    // create, which makes the lock file and tightens the modes, and then works as usual.
    let opened = match settings.dir_state()? {
        DirState::Damaged(_) => Some(settings.open_store()?),
        _ => settings.open_existing_store()?,
    };
    let Some(store) = opened else {
        return match action {
            Action::List => Ok(review_render::render_review(
                &review_ops::Listing::default(),
                &[],
                &[],
            )),
            Action::AcceptPath(path) => Err(WorkerError::new(
                "review_not_found",
                format!(
                    "{} is not inside a workspace with findings in the review store",
                    review_render::escape_display(path)
                ),
            )),
            Action::AcceptId(id) => Err(WorkerError::new(
                "review_not_found",
                format!(
                    "There is no finding or pending check with id {} in the review store",
                    sanitize_full(id)
                ),
            )),
        };
    };
    let scan =
        |root: BorrowedFd<'_>, path: &Path, owned: &[OwnedRecord]| settings.scan(root, path, owned);
    match action {
        Action::List => {
            // Interrupted runs are settled first, like a launch does; a workspace the backend
            // reports busy keeps its run file.
            let settlement = review_ops::process_orphans_unless_busy(&store, &scan, busy)?;
            let listing = review_ops::list_all(&store)?;
            Ok(review_render::render_review(
                &listing,
                &settlement.reports,
                &settlement.kept,
            ))
        }
        Action::AcceptPath(raw) => {
            // The path as listed; when nothing matches and it is relative, relative to the
            // current folder.
            let first = review_ops::accept_path(&store, raw, &scan);
            let accepted = match first {
                Err(error) if error.code == "review_not_found" && !raw.starts_with('/') => {
                    match std::path::absolute(raw) {
                        Ok(absolute) => {
                            review_ops::accept_path(&store, &absolute.to_string_lossy(), &scan)
                                .map_err(|e| {
                                    if e.code == "review_not_found" {
                                        error.clone()
                                    } else {
                                        e
                                    }
                                })
                        }
                        Err(_) => Err(error),
                    }
                }
                other => other,
            }?;
            Ok(review_render::render_accepted(&accepted))
        }
        Action::AcceptId(id) => Ok(match review_ops::accept_id(&store, id, &scan)? {
            review_ops::Reviewed::Findings(accepted) => review_render::render_accepted(&accepted),
            review_ops::Reviewed::Dropped(dropped) => review_render::render_dropped(&dropped),
        }),
    }
}

pub async fn review(args: &ReviewArgs, _plain: bool) -> Result<()> {
    let accept = args
        .accept
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let accept_id = args.accept_id.clone();
    let text = tokio::task::spawn_blocking(move || -> Result<String> {
        let settings = Settings::standard()?;
        let action = match (&accept, &accept_id) {
            (Some(path), None) => Action::AcceptPath(path),
            (None, Some(id)) => Action::AcceptId(id),
            _ => Action::List,
        };
        run_review(&settings, action, &workspace_busy)
    })
    .await
    .map_err(|e| WorkerError::new("internal", e.to_string()))??;
    println!("{}", text.trim_end());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use werk_worker::runtime::review_guard::begin_blocking;

    struct Env {
        tmp: tempfile::TempDir,
        root: std::path::PathBuf,
        store: std::path::PathBuf,
    }

    impl Env {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let root = base.join("ws");
            std::fs::create_dir(&root).unwrap();
            Self {
                store: base.join("state").join("sandbox-review"),
                root,
                tmp,
            }
        }
        fn settings(&self) -> Settings {
            let mut settings = Settings::at(&self.store);
            settings.hard_dirs = Some(Vec::new());
            settings
        }
        /// A run that created `.vscode`; `finish` decides whether its check ran.
        fn run_creating_vscode(&self, finish: bool) {
            let handle = std::fs::File::open(&self.root).unwrap();
            let (_, guard) =
                begin_blocking(&self.settings(), handle.as_fd(), &self.root, true, false).unwrap();
            std::fs::create_dir(self.root.join(".vscode")).unwrap();
            if finish {
                guard.finish_blocking();
            } else {
                let name = guard.run_file_name().to_owned();
                drop(guard);
                self.wait_for_orphan(&name);
            }
        }
        /// Waits (at most 2 s, in 20 ms steps) until the run file reads as an orphan: another
        /// test thread that forks can hold a copy of the descriptor, and with it the flock,
        /// until it execs.
        fn wait_for_orphan(&self, name: &str) {
            use werk_worker::runtime::review_store::Probe;
            let store = self.settings().open_store().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                let locked = store.lock().unwrap();
                let seen = match store.probe_run(&locked, name).unwrap() {
                    Probe::Orphan(_) | Probe::Gone => return,
                    Probe::Live(_) => "live",
                    Probe::Claimed(_) => "claimed",
                    Probe::Broken(_) => "broken",
                };
                drop(locked);
                assert!(
                    std::time::Instant::now() < deadline,
                    "the run file {name} still reads as {seen} 2 s after its guard was dropped"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        fn review(&self, accept: Option<&Path>, busy: bool) -> Result<String> {
            let path = accept.map(|p| p.to_string_lossy().into_owned());
            let action = path.as_deref().map_or(Action::List, Action::AcceptPath);
            run_review(&self.settings(), action, &move |_| busy)
        }
        fn review_id(&self, id: &str) -> Result<String> {
            run_review(&self.settings(), Action::AcceptId(id), &|_| false)
        }
    }

    fn text(result: Result<String>) -> String {
        result.unwrap_or_else(|e| panic!("{}: {}", e.code, e.message))
    }

    #[test]
    fn an_empty_store_has_nothing_to_review() {
        let env = Env::new();
        assert!(text(env.review(None, false)).starts_with("Nothing to review: "));
        let _ = &env.tmp;
    }

    #[test]
    fn a_finding_is_listed_and_accepted_by_its_full_path() {
        let env = Env::new();
        env.run_creating_vscode(true);
        let listed = text(env.review(None, false));
        let full = format!("{}/.vscode", env.root.display());
        assert!(listed.contains(&format!("  {full} (new")), "{listed}");
        assert!(
            listed.contains("ww sandbox review --accept <path>")
                && listed.contains("ww sandbox review --accept-id <id>"),
            "{listed}"
        );
        let done = text(env.review(Some(Path::new(&full)), false));
        assert!(done.contains(&full) && done.contains("1 finding"), "{done}");
        assert!(text(env.review(None, false)).starts_with("Nothing to review: "));
    }

    #[test]
    fn the_listing_shows_an_id_that_accepts_exactly_that_finding() {
        let env = Env::new();
        env.run_creating_vscode(true);
        let listed = text(env.review(None, false));
        let id = listed
            .lines()
            .find(|l| l.contains("/.vscode (new"))
            .and_then(|l| l.rsplit_once(" id "))
            .map(|(_, id)| id.trim().to_owned())
            .unwrap_or_else(|| panic!("{listed}"));
        assert_eq!(id.len(), 12, "{listed}");
        assert!(listed.contains("--accept-id <id>"), "{listed}");
        let done = text(env.review_id(&id));
        assert!(done.starts_with("Reviewed 1 finding in "), "{done}");
        assert!(
            done.contains(&format!("  {}/.vscode (new)", env.root.display())),
            "{done}"
        );
        assert!(text(env.review(None, false)).starts_with("Nothing to review: "));
        let again = env.review_id(&id).unwrap_err();
        assert_eq!(again.code, "review_not_found");
    }

    #[test]
    fn a_name_with_a_bidi_character_is_accepted_by_what_the_listing_prints() {
        let env = Env::new();
        let handle = std::fs::File::open(&env.root).unwrap();
        let (_, guard) =
            begin_blocking(&env.settings(), handle.as_fd(), &env.root, true, false).unwrap();
        std::fs::create_dir_all(env.root.join("a\u{202e}b/.vscode")).unwrap();
        std::fs::create_dir_all(env.root.join("a\u{202d}b/.vscode")).unwrap();
        guard.finish_blocking();
        let listed = text(env.review(None, false));
        assert!(
            !listed.contains('\u{202e}') && !listed.contains('\u{202d}'),
            "{listed:?}"
        );
        let shown = format!("{}/a\\u{{202d}}b/.vscode", env.root.display());
        assert!(listed.contains(&format!("  {shown} (")), "{listed}");
        text(env.review(Some(Path::new(&shown)), false));
        let shown = format!("{}/a\\u{{202e}}b/.vscode", env.root.display());
        text(env.review(Some(Path::new(&shown)), false));
        assert!(text(env.review(None, false)).starts_with("Nothing to review: "));
    }

    #[test]
    fn an_unresolvable_gitfile_is_refused_with_the_way_to_fix_it() {
        let env = Env::new();
        std::fs::create_dir(env.root.join("sub")).unwrap();
        std::fs::write(env.root.join("sub/.git"), "gitdir: ../nowhere\n").unwrap();
        let handle = std::fs::File::open(&env.root).unwrap();
        let refused = begin_blocking(&env.settings(), handle.as_fd(), &env.root, true, false);
        assert_eq!(refused.err().unwrap().code, "sandbox_review_required");
        let full = format!("{}/sub/.git", env.root.display());
        let error = env.review(Some(Path::new(&full)), false).unwrap_err();
        assert_eq!(error.code, "review_unresolved");
        assert!(
            error.message.contains("fix the `gitdir:` line"),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_pending_check_is_dropped_by_its_id_once_its_folder_is_gone() {
        let env = Env::new();
        env.run_creating_vscode(false);
        let moved = env.root.with_file_name("ws-moved");
        std::fs::rename(&env.root, &moved).unwrap();
        let listed = text(env.review(None, false));
        let id = listed
            .lines()
            .find(|l| l.contains("(id "))
            .and_then(|l| l.split_once("(id "))
            .and_then(|(_, rest)| rest.split_once(','))
            .map(|(id, _)| id.to_owned())
            .unwrap_or_else(|| panic!("{listed}"));
        let done = text(env.review_id(&id));
        assert!(done.starts_with("Dropped the pending check "), "{done}");
        assert!(text(env.review(None, false)).starts_with("Nothing to review: "));
    }

    #[test]
    fn accept_reports_the_error_codes() {
        let env = Env::new();
        env.run_creating_vscode(true);
        let unknown = format!("{}/nope", env.root.display());
        let error = env.review(Some(Path::new(&unknown)), false).unwrap_err();
        assert_eq!(error.code, "review_not_found");
        let outside = env.review(Some(Path::new("/definitely/elsewhere")), false);
        assert_eq!(outside.unwrap_err().code, "review_not_found");
    }

    #[test]
    fn accept_refuses_a_link_that_is_still_in_place() {
        let env = Env::new();
        std::os::unix::fs::symlink("elsewhere", env.root.join(".vscode")).unwrap();
        let handle = std::fs::File::open(&env.root).unwrap();
        let refused = begin_blocking(&env.settings(), handle.as_fd(), &env.root, true, false);
        assert_eq!(refused.err().unwrap().code, "sandbox_review_required");
        let full = format!("{}/.vscode", env.root.display());
        let error = env.review(Some(Path::new(&full)), false).unwrap_err();
        assert_eq!(error.code, "review_unresolved");
    }

    #[test]
    fn an_orphan_is_settled_and_reported_after_the_list() {
        let env = Env::new();
        env.run_creating_vscode(false);
        let out = text(env.review(None, false));
        assert!(out.contains("/.vscode (new"), "{out}");
        assert!(out.contains("checked: 1 new finding"), "{out}");
    }

    #[test]
    fn a_busy_workspace_keeps_its_orphan_and_the_output_says_so() {
        let env = Env::new();
        env.run_creating_vscode(false);
        let out = text(env.review(None, true));
        assert!(out.starts_with("Nothing to review: "), "{out}");
        assert!(out.contains("left as it is"), "{out}");
        // Free again: now it is settled.
        assert!(text(env.review(None, false)).contains("/.vscode (new"));
    }

    #[test]
    fn a_live_run_is_counted_as_information() {
        let env = Env::new();
        let handle = std::fs::File::open(&env.root).unwrap();
        let (_, guard) =
            begin_blocking(&env.settings(), handle.as_fd(), &env.root, true, false).unwrap();
        let out = text(env.review(None, false));
        assert!(out.contains("Live runs: 1"), "{out}");
        guard.finish_blocking();
    }

    #[test]
    fn a_pending_check_is_listed_with_the_reason_of_this_attempt() {
        let env = Env::new();
        env.run_creating_vscode(false);
        let moved = env.root.with_file_name("ws-moved");
        std::fs::rename(&env.root, &moved).unwrap();
        let out = text(env.review(None, false));
        assert!(!out.starts_with("Nothing to review"), "{out}");
        assert!(out.contains("Pending checks"), "{out}");
        assert!(out.contains(&env.root.display().to_string()), "{out}");
        assert!(out.contains("not at its recorded path"), "{out}");
        // The run file stays (the folder is only moved), and the next listing says so again.
        let again = text(env.review(None, false));
        assert!(again.contains("Pending checks"), "{again}");
        // A busy backend keeps it as it is and does not make it a review item.
        let busy = text(env.review(None, true));
        assert!(busy.starts_with("Nothing to review: "), "{busy}");
        assert!(busy.contains("left as it is"), "{busy}");
    }

    #[test]
    fn a_pointer_finding_is_listed_and_accepted_by_its_workspace_path() {
        let env = Env::new();
        env.run_creating_vscode(true);
        let moved = env.root.with_file_name("ws-old");
        std::fs::rename(&env.root, &moved).unwrap();
        std::fs::create_dir(&env.root).unwrap();
        let handle = std::fs::File::open(&env.root).unwrap();
        let refused = begin_blocking(&env.settings(), handle.as_fd(), &env.root, true, false);
        assert_eq!(refused.err().unwrap().code, "sandbox_review_required");
        let listed = text(env.review(None, false));
        assert!(listed.contains("(earlier folder"), "{listed}");
        assert!(
            listed.contains(&format!("  {} (earlier folder", env.root.display())),
            "{listed}"
        );
        let done = text(env.review(Some(&env.root), false));
        assert!(done.contains("1 finding"), "{done}");
        assert!(begin_blocking(&env.settings(), handle.as_fd(), &env.root, true, false).is_ok());
        // The moved folder's own finding is still listed, as an earlier folder with a relative
        // path (never a full path that looks like it is inside the folder that is there now).
        let after = text(env.review(None, false));
        assert!(after.contains("earlier folder at "), "{after}");
        assert!(after.contains("\n  .vscode (new"), "{after}");
        assert!(
            !after.contains(&format!("{}/.vscode", env.root.display())),
            "{after}"
        );
    }

    #[test]
    fn a_store_folder_without_a_lock_file_is_repaired_and_listed() {
        let env = Env::new();
        env.run_creating_vscode(true);
        std::fs::remove_file(env.store.join(".lock")).unwrap();
        let listed = text(env.review(None, false));
        assert!(listed.contains("/.vscode (new"), "{listed}");
        assert!(env.store.join(".lock").exists(), "repaired");
    }

    #[test]
    fn a_missing_store_is_not_created_by_the_review_command() {
        let env = Env::new();
        assert!(text(env.review(None, false)).starts_with("Nothing to review: "));
        let error = env.review(Some(&env.root), false).unwrap_err();
        assert_eq!(error.code, "review_not_found");
        assert!(!env.store.exists());
        assert!(!env.store.parent().unwrap().exists());
    }
}
