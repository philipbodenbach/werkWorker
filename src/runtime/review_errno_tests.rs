//! Tests of design 14.3 item 4 with the errno seam (`review_store::seam`): which errors of the
//! file system make a file of the store broken (permission errors) and which refuse the step
//! and keep the file (EMFILE, ENFILE, ENOMEM, EIO, ...), for records and run files, on the
//! first and the second read alike. The seam fails the same way for root and for a user, so no
//! test here returns early as root.
use super::*;
use crate::runtime::review_guard::test_support::{Env, code, has, message};
use crate::runtime::review_ops::{
    DropReason, accept_id, drop_pending, finding_id, list_all, process_orphans_all,
};
use crate::runtime::review_store::seam::inject;

// Not EINTR: `Read` retries an interrupted read by itself, so a persistent injected one never ends.
const STORE_ERRORS: [i32; 4] = [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::EIO];

fn run_files(env: &Env) -> Vec<String> {
    env.files()
        .into_iter()
        .filter(|n| n.contains(".run-"))
        .collect()
}

fn scan_of(
    env: &Env,
) -> impl Fn(BorrowedFd<'_>, &Path, &[OwnedRecord]) -> Result<ScanOutcome> + '_ {
    move |root, path, owned| env.settings().scan(root, path, owned)
}

/// A workspace with the stored finding `.vscode`; returns the name of its record file.
fn with_finding(env: &Env) -> String {
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.finish_blocking();
    env.key().record_name()
}

fn orphan(env: &Env) -> String {
    let (_, guard) = env.begin(true, false).unwrap();
    guard.abandon()
}

#[test]
fn a_record_that_cannot_be_opened_for_a_system_reason_refuses_and_stays() {
    let env = Env::new();
    let record = with_finding(&env);
    for errno in STORE_ERRORS.into_iter().chain([libc::EINTR, libc::EAGAIN]) {
        let _error = inject(format!("open:{record}"), errno);
        assert_eq!(
            code(env.begin(true, false)),
            "sandbox_review_store_unusable",
            "errno {errno}"
        );
        assert_eq!(
            code(list_all(&env.store())),
            "sandbox_review_store_unusable"
        );
        assert!(env.store_dir.join(&record).exists(), "errno {errno}: kept");
    }
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert!(has(&env, ".vscode", "new"), "the record is as it was");
}

#[test]
fn a_record_that_cannot_be_read_for_a_system_reason_refuses_and_stays() {
    let env = Env::new();
    let record = with_finding(&env);
    for errno in STORE_ERRORS {
        let _error = inject(format!("read:{record}"), errno);
        assert_eq!(
            code(env.begin(true, false)),
            "sandbox_review_store_unusable",
            "errno {errno}"
        );
        assert!(env.store_dir.join(&record).exists());
    }
    // The accept deletes a record only when it is unreadable for good: an error of the file
    // system refuses it and keeps the file.
    let listing = list_all(&env.store()).unwrap();
    let id = finding_id(&listing.workspaces[0].key, "new", ".vscode");
    let scan = scan_of(&env);
    {
        let _error = inject(format!("read:{record}"), libc::EIO);
        let error = accept_id(&env.store(), &id, &scan).expect_err("refused");
        assert_eq!(error.code, "sandbox_review_store_unusable");
    }
    assert!(
        env.store_dir.join(&record).exists(),
        "an error of the file system does not make the accept delete the record"
    );
    assert!(has(&env, ".vscode", "new"));
}

#[test]
fn a_permission_error_on_a_record_makes_it_unreadable() {
    let env = Env::new();
    let record = with_finding(&env);
    for (point, errno) in [
        (format!("open:{record}"), libc::EACCES),
        (format!("open:{record}"), libc::EPERM),
        (format!("read:{record}"), libc::EACCES),
        (format!("read:{record}"), libc::EPERM),
    ] {
        let _error = inject(point.clone(), errno);
        let listing = list_all(&env.store()).unwrap();
        assert!(
            listing.workspaces[0].unreadable,
            "{point} errno {errno}: {listing:?}"
        );
        assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
        assert!(env.store_dir.join(&record).exists());
    }
}

#[test]
fn a_run_file_that_cannot_be_opened_for_a_system_reason_refuses_and_stays() {
    let env = Env::new();
    let name = orphan(&env);
    for errno in STORE_ERRORS {
        let _error = inject(format!("open:{name}"), errno);
        let store = env.store();
        let error = env.begin(true, false).err().expect("refused");
        assert_eq!(error.code, "sandbox_review_store_unusable", "errno {errno}");
        assert!(error.message.contains(&name), "{}", error.message);
        assert_eq!(code(list_all(&store)), "sandbox_review_store_unusable");
        assert_eq!(
            code(drop_pending(&store, &name)),
            "sandbox_review_store_unusable"
        );
        assert_eq!(run_files(&env), vec![name.clone()], "errno {errno}: kept");
    }
    // Without the error the orphan is settled (nothing changed) and the launch goes on.
    assert!(env.begin(true, false).is_ok());
}

#[test]
fn a_permission_error_on_a_run_file_makes_it_broken_and_droppable() {
    let env = Env::new();
    let name = orphan(&env);
    {
        let _error = inject(format!("open:{name}"), libc::EACCES);
        let listing = list_all(&env.store()).unwrap();
        assert!(listing.runs[0].broken, "{listing:?}");
        assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
        assert_eq!(run_files(&env), vec![name.clone()]);
        let dropped = drop_pending(&env.store(), &name).unwrap();
        assert_eq!(dropped.reason, DropReason::Broken);
    }
    assert!(run_files(&env).is_empty());
    assert!(env.begin(true, false).is_ok());
}

#[test]
fn a_run_file_that_cannot_be_read_for_a_system_reason_refuses_and_stays_on_both_reads() {
    let env = Env::new();
    let name = orphan(&env);
    // An orphan is read once after its lock was taken (the check for processes it recorded).
    for errno in STORE_ERRORS {
        let _error = inject(format!("read:{name}"), errno);
        let error = env.begin(true, false).err().expect("refused");
        assert_eq!(error.code, "sandbox_review_store_unusable", "errno {errno}");
        assert_eq!(run_files(&env), vec![name.clone()], "errno {errno}: kept");
    }
    // The content of a live run is the first read of the probe.
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    {
        let _error = inject(format!("read:{name}"), libc::EIO);
        assert_eq!(
            code(list_all(&env.store())),
            "sandbox_review_store_unusable"
        );
    }
    {
        let _error = inject(format!("read:{name}"), libc::EACCES);
        let listing = list_all(&env.store()).unwrap();
        assert!(
            listing.runs[0].live && listing.runs[0].broken,
            "{listing:?}"
        );
    }
    guard.finish_blocking();
    assert!(run_files(&env).is_empty());
}

#[test]
fn a_settlement_that_cannot_read_an_orphan_keeps_it() {
    let env = Env::new();
    let name = orphan(&env);
    let _error = inject(format!("read:{name}"), libc::EIO);
    let error = process_orphans_all(&env.store(), &scan_of(&env)).expect_err("refused");
    assert_eq!(error.code, "sandbox_review_store_unusable");
    assert_eq!(run_files(&env), vec![name]);
}

// ---- The chmod tests of design 12.2 with the seam: they also fail as root --------------------------

#[test]
fn a_folder_that_is_there_but_cannot_be_opened_is_not_gone_even_as_root() {
    use crate::runtime::review_ops::drop_pending;
    let env = Env::new();
    let name = orphan(&env);
    let store = env.store();
    let root = env.root.to_string_lossy().into_owned();
    let denied = inject(format!("open_folder:{root}"), libc::EACCES);
    let error = drop_pending(&store, &name).unwrap_err();
    assert_eq!(error.code, "review_unresolved");
    assert!(
        error.message.contains("fix this first") && error.message.contains("cannot be opened"),
        "{}",
        error.message
    );
    let reports = process_orphans_all(&store, &scan_of(&env)).unwrap();
    let why = reports[0].incomplete.clone().expect("the check is pending");
    assert!(why.contains("cannot be opened"), "{why}");
    assert!(!why.contains("not at its recorded path"), "{why}");
    assert_eq!(run_files(&env).len(), 1);
    drop(denied);
    assert!(
        process_orphans_all(&store, &scan_of(&env)).unwrap()[0]
            .incomplete
            .is_none()
    );
}

#[test]
fn a_path_that_cannot_be_examined_is_not_gone_either_even_as_root() {
    let env = Env::new();
    let name = orphan(&env);
    let store = env.store();
    let root = env.root.to_string_lossy().into_owned();
    let _denied = inject(format!("lstat:{root}"), libc::EACCES);
    let error = drop_pending(&store, &name).unwrap_err();
    assert_eq!(error.code, "review_unresolved");
    assert!(
        error.message.contains("fix this first") && error.message.contains("cannot be examined"),
        "{}",
        error.message
    );
    let reports = process_orphans_all(&store, &scan_of(&env)).unwrap();
    let why = reports[0].incomplete.clone().expect("pending");
    assert!(why.contains("cannot be examined"), "{why}");
    assert!(!why.contains("not at its recorded path"), "{why}");
    assert_eq!(run_files(&env).len(), 1);
    let _ = message::<()>;
}

// ---- M-8: an fstat error of an open store file is a store error ------------------------------------

#[test]
fn an_fstat_error_of_an_open_store_file_refuses_and_keeps_the_file() {
    let env = Env::new();
    let record = with_finding(&env);
    for errno in STORE_ERRORS {
        let _error = inject(format!("fstat:{record}"), errno);
        assert_eq!(
            code(env.begin(true, false)),
            "sandbox_review_store_unusable",
            "errno {errno}"
        );
        assert!(env.store_dir.join(&record).exists(), "errno {errno}: kept");
    }
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert!(has(&env, ".vscode", "new"), "the record is as it was");
}

#[test]
fn an_fstat_error_of_an_open_run_file_is_not_a_damaged_run_file() {
    let env = Env::new();
    let name = orphan(&env);
    let _error = inject(format!("fstat:{name}"), libc::EIO);
    let error = process_orphans_all(&env.store(), &scan_of(&env)).expect_err("refused");
    assert_eq!(error.code, "sandbox_review_store_unusable");
    assert_eq!(run_files(&env), vec![name]);
}
