//! Unelevated tests: temporary folders and synthetic SIDs only. Nothing here needs
//! administrator rights; the privileged entry points are covered through `Context`.
use super::super::test_cleanup;
use super::*;

const ACCOUNT: &str = "S-1-5-21-111-222-333-1001";
const PACKAGE: &str = "S-1-15-2-1-2-3-4-5-6-7";
const WRITER: &str = "S-1-5-21-111-222-333-1003";
const OTHER: &str = "S-1-5-21-111-222-333-2001";

struct Fixture {
    _outer: test_cleanup::ScratchDir,
    root: PathBuf,
    project: PathBuf,
    ctx: Context,
    host: String,
}

fn sids(host: &str) -> SandboxSids {
    SandboxSids {
        host: host.into(),
        account: ACCOUNT.into(),
        package: PACKAGE.into(),
        writer: WRITER.into(),
    }
}

fn manifest(host: &str, workspace: &Path, root: &Path) -> ProvisionManifest {
    ProvisionManifest {
        schema_version: SCHEMA,
        host_sid: host.into(),
        username: "wwbox_0123456789ab".into(),
        user_sid: ACCOUNT.into(),
        appcontainer_sid: PACKAGE.into(),
        writer_sid: WRITER.into(),
        workspace: workspace.to_path_buf(),
        private_temp: root.join("temp"),
        runner: PathBuf::new(),
        runner_sha256: String::new(),
        toolchain_roots: Vec::new(),
        installed_toolchain_hashes: BTreeMap::new(),
        toolchain_environment: BTreeMap::new(),
        network_sublayer_key: uuid::Uuid::new_v4().to_string(),
        network_sublayer_weight: 1,
        network_filter_keys: Vec::new(),
        session_id: 1,
        credential_file: SECRET_FILE.into(),
        attachments: Vec::new(),
        network_proxy: None,
    }
}

fn fixture() -> Fixture {
    fixture_with(true)
}

/// A fixture whose scratch root (the parent of the project) has a DACL without
/// SE_DACL_AUTO_INHERITED, like the user's Temp tree on the GitHub windows-2022 runner: the
/// objects created below it inherit their entries (flag ID) but carry no AI control bit.
fn legacy_fixture() -> Fixture {
    fixture_with(false)
}

/// Rewrites the DACL of `path` with the same entries and the AI control bit cleared.
fn clear_auto_inherited(path: &Path) {
    let file = open_object(path, true).unwrap();
    let security = read_security(&file).unwrap();
    let control = security.control & !SE_DACL_AUTO_INHERITED;
    let aces = security.aces.as_deref().unwrap();
    write_dacl(&file, aces, control, security.revision, None).unwrap();
    let after = read_security(&file).unwrap();
    assert_eq!(
        after.control & SE_DACL_AUTO_INHERITED,
        0,
        "{}",
        path.display()
    );
}

fn fixture_with(auto_inherited: bool) -> Fixture {
    let outer = test_cleanup::scratch_dir();
    if !auto_inherited {
        clear_auto_inherited(outer.path());
    }
    let host = current_sid().unwrap();
    let root = outer.path().join("runtime");
    let project = outer.path().join("project");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::create_dir_all(project.join(".git").join("hooks")).unwrap();
    std::fs::create_dir_all(project.join(".github").join("workflows")).unwrap();
    std::fs::write(project.join("src").join("main.rs"), b"fn main() {}").unwrap();
    std::fs::write(project.join("Cargo.toml"), b"[package]").unwrap();
    std::fs::write(project.join(".git").join("config"), b"[core]").unwrap();
    std::fs::write(project.join(".git").join("hooks").join("pre-commit"), b"#").unwrap();
    std::fs::write(
        project.join(".github").join("workflows").join("ci.yml"),
        b"on:",
    )
    .unwrap();
    std::fs::write(project.join(".env"), b"SECRET=1").unwrap();
    std::fs::write(project.join("src").join("deploy.PEM"), b"key").unwrap();
    let trusted = format!("O:{host}D:P(A;OICI;FA;;;{host})");
    let ctx = Context::new(
        std::fs::canonicalize(&root).unwrap(),
        sids(&host),
        Locations::default(),
        trusted,
    );
    let manifest = manifest(&host, &outer.path().join("primary"), &ctx.root);
    write_trusted(
        &ctx.root.join("provisioning.json"),
        &serde_json::to_vec_pretty(&manifest).unwrap(),
        &ctx.trusted_sddl,
    )
    .unwrap();
    Fixture {
        _outer: outer,
        root,
        project,
        ctx,
        host,
    }
}

/// What the CI runner (an elevated administrator, default owner BUILTIN\Administrators) needs:
/// everything the fixtures create belongs to the user, as it does for a real user.
#[test]
fn objects_made_by_the_fixtures_are_owned_by_the_user() {
    let dir = test_cleanup::scratch_dir();
    let file = dir.path().join("f");
    std::fs::write(&file, b"x").unwrap();
    let host = current_sid().unwrap();
    for path in [dir.path(), file.as_path()] {
        let owner = read_security(&open_object(path, false).unwrap())
            .unwrap()
            .owner;
        assert_eq!(owner, host, "{}", path.display());
    }
}

type Summary = Vec<(u8, u8, u32, String)>;
fn summary(path: &Path) -> Summary {
    let security = read_security(&open_object(path, false).unwrap()).unwrap();
    security
        .aces
        .unwrap()
        .iter()
        .map(|a| (a.kind, a.flags, a.mask, a.sid.clone()))
        .collect()
}
/// Diagnostics for CI: control bits, protected/auto-inherited flags and SDDL of each path.
/// Never panics; an unreadable object is reported as an error text.
fn sddl_report(paths: &[&Path]) -> String {
    let mut out = String::new();
    for p in paths {
        let line = match open_object(p, false).and_then(|f| read_security(&f)) {
            Ok(s) => format!(
                "{} control={:#06x} protected={} auto_inherited={} sddl={}",
                p.display(),
                s.control,
                s.control & SE_DACL_PROTECTED != 0,
                s.control & SE_DACL_AUTO_INHERITED != 0,
                sddl_of(&s.bytes).unwrap_or_else(|e| format!("<sddl error: {e:?}>")),
            ),
            Err(e) => format!("{} <unreadable: {e:?}>", p.display()),
        };
        out.push_str("\n  ");
        out.push_str(&line);
    }
    out
}
fn descriptor(path: &Path) -> Vec<u8> {
    read_security(&open_object(path, false).unwrap())
        .unwrap()
        .bytes
}
fn manifest_on_disk(f: &Fixture) -> ProvisionManifest {
    serde_json::from_slice(&std::fs::read(f.root.join("provisioning.json")).unwrap()).unwrap()
}

/// Adds explicit entries of a pretend user to an object (as a user would have).
fn add_user_ace(path: &Path, kind: u8, mask: u32) {
    // Changing the inheritable entries of a folder freezes its children that are not
    // auto-inherited (see `mark_auto_inherited`); a user's tool (Explorer) propagates instead.
    if path.is_dir() {
        for entry in std::fs::read_dir(path).unwrap() {
            let child = open_object(&entry.unwrap().path(), true).unwrap();
            mark_auto_inherited(&child).unwrap();
        }
    }
    let file = open_object(path, true).unwrap();
    let security = read_security(&file).unwrap();
    let mut aces = security.aces.unwrap();
    let ace = Ace::new(kind, if path.is_dir() { OI | CI } else { 0 }, mask, OTHER).unwrap();
    if kind == DENY_ACE {
        insert_explicit_deny(&mut aces, ace);
    } else {
        insert_explicit_allow(&mut aces, ace);
    }
    write_dacl(&file, &aces, security.control, security.revision, None).unwrap();
}

fn has(summary: &Summary, kind: u8, sid: &str) -> bool {
    summary.iter().any(|(k, _, _, s)| *k == kind && s == sid)
}

#[test]
fn location_rules_follow_the_decisions() {
    let locations = Locations {
        user_profile: Some(PathBuf::from(r"C:\Users\me")),
        app_data: vec![PathBuf::from(r"C:\Users\me\AppData\Roaming")],
        system: vec![
            PathBuf::from(r"C:\Windows"),
            PathBuf::from(r"C:\Program Files"),
            PathBuf::from(r"C:\ProgramData"),
        ],
        sandbox: vec![
            PathBuf::from(r"C:\Users\me\AppData\Local\werkWorker\sandbox\runtime-1"),
            PathBuf::from(r"C:\Users\wwbox_0123456789ab"),
        ],
        primary_workspace: Some(PathBuf::from(r"C:\Users\me\werkworker-workspace")),
        attached: vec![PathBuf::from(r"D:\other-project")],
    };
    let refused = |path: &str| {
        let error = check_location(Path::new(path), &locations).unwrap_err();
        assert_eq!(error.code, "attach_refused", "{path}");
    };
    for path in [
        r"C:\",
        r"C:\\",
        r"\\server\share\project",
        r"\\?\UNC\server\share\project",
        r"relative\project",
        r"C:\Users\me",
        r"C:\Users\me\AppData\Local\thing",
        r"C:\Users\me\AppData",
        r"C:\Users\me\.ssh",
        r"C:\Users\me\.ssh\keys",
        r"C:\Users\me\.aws",
        r"C:\Users\me\.gnupg",
        r"D:\work\.ssh",
        r"C:\Users",
        r"C:\Windows\Temp",
        r"C:\Program Files\App",
        r"C:\ProgramData\x",
        r"C:\Users\me\AppData\Local\werkWorker\sandbox\runtime-1\x",
        r"C:\Users\wwbox_0123456789ab\AppData",
        r"C:\Users\me\werkworker-workspace",
        r"C:\Users\me\werkworker-workspace\sub",
        r"D:\other-project\sub",
        r"D:\Browser\User Data\Default",
    ] {
        refused(path);
    }
    for path in [
        r"C:\Users\me\code\project",
        r"C:\Users\me\project",
        r"D:\repos\app",
        r"\\?\C:\Users\me\code\verbatim",
    ] {
        check_location(Path::new(path), &locations).unwrap_or_else(|e| panic!("{path}: {e}"));
    }
}

#[test]
fn deny_list_defaults_and_project_extension() {
    let list = DenyList::default();
    // Every entry of the platform-neutral table, folders and files, in table order.
    let table: Vec<String> = crate::protected_paths::builtin_entries()
        .iter()
        .map(|(path, _)| path.replace('/', "\\"))
        .collect();
    assert_eq!(list.write, table);
    assert_eq!(list.nested, table);
    assert_eq!(
        table,
        [
            ".werkworker",
            ".git",
            ".husky",
            ".vscode",
            r".github\workflows",
            ".idea",
            ".devcontainer",
            ".pre-commit-config.yaml",
            r".cargo\config.toml",
            r".cargo\config",
            "rust-toolchain.toml",
            "rust-toolchain",
            ".npmrc",
            ".yarnrc.yml",
            ".yarnrc",
            ".pnpmfile.cjs",
        ]
    );
    assert_eq!(list.secret, [".env*", "*.pem", "*.key"]);
    assert!(list.secret_matches(".env") && list.secret_matches(".ENV.local"));
    // The three documentation templates are no secrets, in any case, exactly as in
    // `protected_paths::is_secret_name`; `.env*` names next to them still are.
    for template in [".env.example", ".ENV.Sample", ".env.template"] {
        assert!(!list.secret_matches(template), "{template}");
        assert!(
            !crate::protected_paths::is_secret_name(template),
            "{template}"
        );
    }
    for name in [
        ".env",
        ".env.local",
        ".envrc",
        ".env.example.bak",
        ".ENV.PRODUCTION",
    ] {
        assert!(list.secret_matches(name), "{name}");
        assert_eq!(
            list.secret_matches(name),
            crate::protected_paths::is_secret_name(name),
            "{name}"
        );
    }
    assert!(list.secret_matches("a.pem") && list.secret_matches("Id.KEY"));
    assert!(!list.secret_matches("env.txt") && !list.secret_matches("key.txt"));
    let extended = DenyList::parse_extension(
        "# project\nscripts/release # inline\nwrite docs\\private\nsecret *.pfx\nsecret credentials.json\n.git\n",
    )
    .unwrap();
    assert!(extended.write.contains(&r"scripts\release".to_string()));
    assert!(extended.write.contains(&r"docs\private".to_string()));
    assert_eq!(extended.write.iter().filter(|p| *p == ".git").count(), 1);
    assert!(extended.secret_matches("a.pfx") && extended.secret_matches("credentials.json"));
    // A pattern of the project's own is not touched by the template exception.
    let own = DenyList::parse_extension("secret .env.example").unwrap();
    assert!(own.secret_matches(".env.example"));
    // A project's own `.env*` line is a raw pattern and hides the three templates too; only the
    // built-in pattern keeps the exception (design 18.7, M-5). The line is no duplicate of the
    // built-in one, but a repeat of the project's own line is.
    let raw = DenyList::parse_extension("secret .env*\n").unwrap();
    for template in [".env.example", ".ENV.Sample", ".env.template"] {
        assert!(raw.secret_matches(template), "{template}");
    }
    assert!(raw.secret_matches(".env.local") && raw.secret_matches("a.pem"));
    assert_eq!(raw.secret, [".env*", "*.pem", "*.key", ".env*"]);
    let twice = DenyList::parse_extension("secret .env*\nsecret .ENV*\nsecret *.pem\n").unwrap();
    assert_eq!(twice.secret, [".env*", "*.pem", "*.key", ".env*"]);
    for template in [".env.example", ".ENV.Sample", ".env.template"] {
        assert!(!DenyList::default().secret_matches(template), "{template}");
    }
    // The built-in pattern is marked explicitly, not by its position (design 18.8, m5): the
    // order of `secret` does not change what the two kinds of `.env*` line do.
    let mut reordered = DenyList::default();
    reordered.secret.reverse();
    reordered.secret.sort();
    for template in [".env.example", ".ENV.Sample", ".env.template"] {
        assert!(!reordered.secret_matches(template), "{template}");
    }
    assert!(reordered.secret_matches(".env.local"));
    let mut raw_reordered = DenyList::parse_extension("secret .env*\n").unwrap();
    raw_reordered.secret.reverse();
    for template in [".env.example", ".ENV.Sample", ".env.template"] {
        assert!(raw_reordered.secret_matches(template), "{template}");
    }
    for bad in [
        "..\\x",
        "C:\\x",
        "a/../b",
        "write a*b",
        "secret a*b*",
        "secret dir/file",
        "secret **",
        "/abs",
    ] {
        assert!(DenyList::parse_extension(bad).is_err(), "{bad}");
    }
}

#[test]
fn preflight_counts_finds_deny_targets_and_never_follows_links() {
    let f = fixture();
    let outside = test_cleanup::scratch_dir();
    std::fs::write(outside.path().join("big.txt"), b"x").unwrap();
    let link = f.project.join("link");
    let status = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&link)
        .arg(outside.path())
        .output()
        .unwrap();
    assert!(status.status.success());
    let mut ticks = 0;
    let result = preflight_tree(&f.project, &DenyList::default(), &mut |_| ticks += 1).unwrap();
    assert!(ticks >= 1);
    assert_eq!(result.links, 1, "{result:?}");
    // src, .git, .git\hooks, .github, .github\workflows
    assert_eq!(result.directories, 5);
    // main.rs, deploy.PEM, Cargo.toml, config, pre-commit, ci.yml, .env
    assert_eq!(result.files, 7);
    let targets: Vec<(&str, bool, bool)> = result
        .deny
        .iter()
        .map(|t| (t.path.as_str(), t.dir, t.secret))
        .collect();
    assert!(targets.contains(&(".git", true, false)));
    assert!(targets.contains(&(r".github\workflows", true, false)));
    assert!(targets.contains(&(".env", false, true)));
    assert!(targets.contains(&(r"src\deploy.PEM", false, true)));
    assert!(!targets.iter().any(|t| t.0.contains("big.txt")));
    std::fs::remove_dir(&link).unwrap();
}

#[test]
fn volume_and_object_checks_accept_a_local_ntfs_folder() {
    let f = fixture();
    check_volume(&std::fs::canonicalize(&f.project).unwrap()).unwrap();
    let (_, file) = prepare_target(&f.ctx, &f.project).unwrap();
    assert!(file.metadata().unwrap().is_dir());
    // Not owned by the host: refused.
    let mut other = fixture();
    other.ctx.sids.host = OTHER.into();
    let error = prepare_target(&other.ctx, &other.project).err().unwrap();
    assert_eq!(error.code, "attach_refused");
    assert!(error.message.contains("owned by"), "{error}");
}

/// Precondition of the attach tests: a fresh fixture inherits everything from its parent (no
/// protected DACL, every entry of a non-root object inherited). The CI runner (an elevated
/// administrator) showed protected objects and explicit entries, which makes attach skip or
/// convert them; this fails first, with the descriptors, instead of 13 attach tests.
#[test]
fn fixture_objects_inherit_their_entries_and_are_not_protected() {
    let f = fixture();
    let p = &f.project;
    let paths = [
        p.clone(),
        p.join("src"),
        p.join("src").join("main.rs"),
        p.join(".git"),
        p.join(".git").join("config"),
        p.join("Cargo.toml"),
    ];
    let refs: Vec<&Path> = paths.iter().map(|x| x.as_path()).collect();
    let mut all = refs.clone();
    all.push(p.parent().unwrap());
    let report = sddl_report(&all);
    for (i, path) in paths.iter().enumerate() {
        let security = read_security(&open_object(path, false).unwrap()).unwrap();
        assert_eq!(
            security.control & SE_DACL_PROTECTED,
            0,
            "{} is protected:{report}",
            path.display()
        );
        if i > 0 {
            for ace in security.aces.as_deref().unwrap_or_default() {
                assert!(
                    ace.flags & INH != 0,
                    "{} has an explicit entry (flags {:#x}, sid {}):{report}",
                    path.display(),
                    ace.flags,
                    ace.sid
                );
            }
        }
    }
}

fn attach_merges_into_the_existing_dacl_and_places_denies_on(f: Fixture) {
    // User entries that must survive: an allow on the root, a deny on a child.
    add_user_ace(&f.project, 0, 0x1f01ff);
    add_user_ace(&f.project.join("Cargo.toml"), DENY_ACE, 0x2);
    let root_before = summary(&f.project);
    let child_before = summary(&f.project.join("src").join("main.rs"));
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert!(!report.resumed && !report.already_attached);
    assert!(report.deny_targets.contains(&".git".to_string()));

    // Root: every earlier entry is still there, in order, with ours added as explicit
    // inheritable allows; the DACL was not protected.
    let root_after = summary(&f.project);
    for entry in &root_before {
        assert!(root_after.contains(entry), "{entry:?} lost");
    }
    for sid in [ACCOUNT, PACKAGE, WRITER] {
        let ace = root_after
            .iter()
            .find(|(k, _, _, s)| *k == 0 && s == sid)
            .unwrap_or_else(|| panic!("{sid} missing"));
        assert_eq!(ace.1, OI | CI);
        assert_eq!(ace.2, SANDBOX_MODIFY);
    }
    let control = read_security(&open_object(&f.project, false).unwrap())
        .unwrap()
        .control;
    assert_eq!(control & SE_DACL_PROTECTED, 0, "never protect the DACL");

    // Child file: its earlier entries stay, ours are inherited.
    let child_after = summary(&f.project.join("src").join("main.rs"));
    for entry in &child_before {
        assert!(child_after.contains(entry));
    }
    for sid in [ACCOUNT, PACKAGE, WRITER] {
        let ace = child_after
            .iter()
            .find(|(k, _, _, s)| *k == 0 && s == sid)
            .unwrap_or_else(|| {
                panic!(
                    "{sid} missing on src/main.rs: {child_after:?}{}",
                    sddl_report(&[
                        &f.project,
                        &f.project.join("src"),
                        &f.project.join("src").join("main.rs"),
                    ])
                )
            });
        assert_eq!(ace.1, INH);
    }
    // The user's own deny on Cargo.toml stays in front.
    let cargo = summary(&f.project.join("Cargo.toml"));
    assert_eq!(cargo[0], (DENY_ACE, 0, 0x2, OTHER.to_string()));

    // .git: explicit inheritable deny for all three SIDs, in front of the allows.
    let git = summary(&f.project.join(".git"));
    let leading: Vec<_> = git.iter().take_while(|e| e.0 == DENY_ACE).collect();
    assert_eq!(leading.len(), 3, "{git:?}");
    for sid in [ACCOUNT, PACKAGE, WRITER] {
        assert!(
            leading
                .iter()
                .any(|e| e.3 == sid && e.1 == OI | CI && e.2 == DENY_WRITE_DIR)
        );
    }
    // Below .git: inherited denies sit before inherited allows (canonical order).
    for child in [".git\\config", ".git\\hooks", ".git\\hooks\\pre-commit"] {
        let list = summary(&f.project.join(child));
        let first_allow_inherited = list
            .iter()
            .position(|e| e.0 == 0 && e.1 & INH != 0)
            .unwrap();
        let last_deny = list.iter().rposition(|e| e.0 == DENY_ACE).unwrap();
        assert!(last_deny < first_allow_inherited, "{child}: {list:?}");
        for sid in [ACCOUNT, PACKAGE, WRITER] {
            assert!(has(&list, DENY_ACE, sid), "{child} missing deny for {sid}");
        }
    }
    // .github\workflows protected; .github itself only against delete/rename (not inherited).
    assert!(has(
        &summary(&f.project.join(".github").join("workflows")),
        DENY_ACE,
        ACCOUNT
    ));
    assert!(
        summary(&f.project.join(".github"))
            .iter()
            .filter(|e| e.0 == DENY_ACE)
            .all(|e| e.1 == 0 && e.2 == ANCESTOR_DENY)
    );
    assert!(has(
        &summary(&f.project.join(".github").join("workflows").join("ci.yml")),
        DENY_ACE,
        WRITER
    ));
    // Secrets: explicit read+write deny on the files only.
    for secret in [".env", r"src\deploy.PEM"] {
        let list = summary(&f.project.join(secret));
        let ace = list
            .iter()
            .find(|e| e.0 == DENY_ACE && e.3 == PACKAGE)
            .unwrap();
        assert_eq!(ace.1, 0);
        assert_eq!(ace.2, DENY_WRITE_FILE | DENY_READ);
    }
    assert!(!has(
        &summary(&f.project.join("src").join("main.rs")),
        DENY_ACE,
        ACCOUNT
    ));
    // The Low label is on the root and on every descendant that is not protected.
    let root_label = read_label(&open_object(&f.project, false).unwrap()).unwrap();
    assert_eq!(root_label.aces.len(), 1);
    assert!(is_low_label(&root_label.aces[0]) && root_label.aces[0].flags == OI | CI);
    for child in ["src", "src\\main.rs"] {
        let label = read_label(&open_object(&f.project.join(child), false).unwrap()).unwrap();
        assert!(
            label.aces.len() == 1 && is_low_label(&label.aces[0]),
            "{child}"
        );
        assert_ne!(label.aces[0].flags & INH, 0, "{child}");
    }
    // Protected paths and secrets stay Medium: the sandbox cannot write them anyway.
    for child in [".git\\config", ".env"] {
        assert!(label_bytes(&f.project.join(child)).is_empty(), "{child}");
    }
    assert_eq!(report.label_skipped, 0);

    // Journal and manifest agree; the journal is host-only.
    let manifest = manifest_on_disk(&f);
    assert_eq!(manifest.schema_version, SCHEMA);
    assert_eq!(manifest.attachments.len(), 1);
    let entry = &manifest.attachments[0];
    assert_eq!(entry.state, AttachmentState::Attached);
    assert!(entry.deny_paths.contains(&".env".to_string()));
    let journal = read_journal_file(&f.ctx.journal_path(&entry.id)).unwrap();
    assert_eq!(journal.status, AttachmentState::Attached);
    assert_eq!(journal.volume_serial, entry.volume_serial);
    assert_eq!(journal.added_aces.len(), 3);
    assert!(!journal.original_sddl.is_empty() && !journal.original_descriptor.is_empty());
    // Attaching again changes nothing.
    let again = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert!(again.already_attached);
    assert_eq!(manifest_on_disk(&f).attachments.len(), 1);
}

#[test]
fn journal_is_written_before_the_first_acl_change_and_resume_completes() {
    let f = fixture();
    let original = descriptor(&f.project);
    let manifest_path = f.root.join("provisioning.json");
    let good = std::fs::read(&manifest_path).unwrap();
    // A manifest that cannot be updated stops the attach after the journal, before any ACL.
    write_trusted(&manifest_path, b"{ not json", &f.ctx.trusted_sddl).unwrap();
    assert!(attach_with(&f.ctx, &f.project, &DenyList::default(), false).is_err());
    assert_eq!(descriptor(&f.project), original, "no ACL changed yet");
    let journals: Vec<_> = std::fs::read_dir(&f.root)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("attachment-"))
        .collect();
    assert_eq!(journals.len(), 1);
    let journal = read_journal_file(&journals[0].path()).unwrap();
    assert_eq!(journal.status, AttachmentState::Attaching);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&journal.original_descriptor)
            .unwrap(),
        original
    );
    // Fix the manifest: the next attach resumes the same journal.
    write_trusted(&manifest_path, &good, &f.ctx.trusted_sddl).unwrap();
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert!(report.resumed);
    assert_eq!(report.id, journal.id);
    assert!(has(&summary(&f.project), 0, ACCOUNT));
    // A crash in the middle (journal says attaching, ACLs partly applied) resumes too, and the
    // original descriptor of the journal is never replaced by the already changed one.
    let mut crashed = read_journal_file(&f.ctx.journal_path(&report.id)).unwrap();
    crashed.status = AttachmentState::Attaching;
    f.ctx.write_journal(&crashed).unwrap();
    let again = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert!(again.resumed);
    let finished = read_journal_file(&f.ctx.journal_path(&report.id)).unwrap();
    assert_eq!(finished.status, AttachmentState::Attached);
    assert_eq!(finished.original_descriptor, crashed.original_descriptor);
}

#[test]
fn large_folders_need_confirmation_and_the_hard_limit_is_fixed() {
    assert_eq!(CONFIRM_OBJECTS, 100_000);
    assert_eq!(HARD_LIMIT_OBJECTS, 1_000_000);
    let f = fixture();
    // The confirmation gate itself (without creating 100k files): the flag is honoured.
    let plan_error = WorkerError::new("attach_confirmation_required", "x");
    assert_eq!(plan_error.code, "attach_confirmation_required");
    assert!(attach_with(&f.ctx, &f.project, &DenyList::default(), true).is_ok());
}

fn detach_restores_the_root_exactly_and_strips_only_the_sandbox_sids_on(f: Fixture) {
    add_user_ace(&f.project, 0, 0x1f01ff);
    add_user_ace(&f.project.join("src").join("main.rs"), 0, 0x1200a9);
    let root_bytes = descriptor(&f.project);
    let files = [
        "Cargo.toml",
        "src",
        "src\\main.rs",
        ".git",
        ".git\\config",
        ".git\\hooks\\pre-commit",
        ".env",
        ".github\\workflows\\ci.yml",
    ];
    let before: Vec<Summary> = files.iter().map(|p| summary(&f.project.join(p))).collect();
    // The sandbox creates a file (inherits our entries) before the folder is detached.
    std::fs::write(f.project.join("src").join("generated.rs"), b"x").unwrap();
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert_ne!(descriptor(&f.project), root_bytes);

    let detached = detach_with(&f.ctx, &f.project).unwrap();
    assert!(detached.root_restored_exactly, "{detached:?}");
    assert!(
        detached.journal_removed && detached.problems.is_empty(),
        "{detached:?}"
    );
    assert_eq!(
        descriptor(&f.project),
        root_bytes,
        "byte-identical root descriptor"
    );
    for (path, old) in files.iter().zip(before) {
        let now = summary(&f.project.join(path));
        assert!(
            !now.iter()
                .any(|e| [ACCOUNT, PACKAGE, WRITER].contains(&e.3.as_str())),
            "{path} still has sandbox entries: {now:?}"
        );
        assert_eq!(now, old, "{path} differs from before attaching{}", {
            let full = f.project.join(path);
            sddl_report(&[&full, full.parent().unwrap()])
        });
    }
    assert!(!has(
        &summary(&f.project.join("src").join("generated.rs")),
        0,
        ACCOUNT
    ));
    // The user's own entries survived everywhere.
    assert!(has(&summary(&f.project), 0, OTHER));
    assert!(has(
        &summary(&f.project.join("src").join("main.rs")),
        0,
        OTHER
    ));
    assert!(manifest_on_disk(&f).attachments.is_empty());
    assert!(!f.ctx.journal_path(&report.id).exists());
    // Idempotent: nothing left to do, and a second detach says so.
    assert!(detach_with(&f.ctx, &f.project).is_err());
    // The folder works as a plain folder again.
    std::fs::write(f.project.join("new.txt"), b"x").unwrap();
}

#[test]
fn detach_resumes_from_a_journal_left_in_the_detaching_state() {
    let f = fixture();
    let root_bytes = descriptor(&f.project);
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    // Crash half way: strip only part of the tree by hand, mark the journal as detaching.
    let file = open_object(&f.project.join("src").join("main.rs"), true).unwrap();
    strip_object(&file, &f.ctx.sids).unwrap();
    let mut journal = read_journal_file(&f.ctx.journal_path(&report.id)).unwrap();
    journal.status = AttachmentState::Detaching;
    f.ctx.write_journal(&journal).unwrap();
    let done = detach_with(&f.ctx, &f.project).unwrap();
    assert!(done.root_restored_exactly && done.journal_removed);
    assert_eq!(descriptor(&f.project), root_bytes);
}

#[test]
fn detach_refuses_a_replaced_folder_and_a_foreign_journal() {
    let f = fixture();
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    // A different folder under the same name (identity differs): nothing is touched.
    let moved = f.project.with_file_name("project-moved");
    std::fs::rename(&f.project, &moved).unwrap();
    std::fs::create_dir(&f.project).unwrap();
    let before = descriptor(&f.project);
    let error = detach_with(&f.ctx, &f.project).unwrap_err();
    assert_eq!(error.code, "attach_identity_mismatch");
    assert!(error.message.contains("SDDL"));
    assert_eq!(descriptor(&f.project), before);
    assert!(f.ctx.journal_path(&report.id).exists(), "journal kept");
    // The original comes back and detaches normally.
    std::fs::remove_dir(&f.project).unwrap();
    std::fs::rename(&moved, &f.project).unwrap();
    // A journal of another sandbox account is not used.
    let mut foreign = Context::new(
        f.ctx.root.clone(),
        sids(&f.host),
        Locations::default(),
        f.ctx.trusted_sddl.clone(),
    );
    foreign.sids.account = OTHER.into();
    assert_eq!(
        detach_with(&foreign, &f.project).unwrap_err().code,
        "detach_failed"
    );
    assert!(
        detach_with(&f.ctx, &f.project)
            .unwrap()
            .root_restored_exactly
    );
}

#[test]
fn deleted_folder_detaches_by_removing_the_journal_only() {
    let f = fixture();
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    std::fs::remove_dir_all(&f.project).unwrap();
    let journal = read_journal_file(&f.ctx.journal_path(&report.id)).unwrap();
    let done = detach_journal(&f.ctx, &mut journal.clone()).unwrap();
    assert!(done.folder_missing && done.journal_removed);
    assert!(manifest_on_disk(&f).attachments.is_empty());
}

#[test]
fn reown_decision_hands_only_sandbox_owned_objects_to_the_host() {
    let s = sids("S-1-5-21-9-9-9-500");
    assert!(needs_reown(ACCOUNT, &s) && needs_reown(WRITER, &s) && needs_reown(PACKAGE, &s));
    assert!(!needs_reown("S-1-5-21-9-9-9-500", &s));
    assert!(
        !needs_reown("S-1-5-32-544", &s),
        "Administrators-owned stays"
    );
    assert!(!needs_reown(OTHER, &s));
    // Applying it to an object the host already owns is a no-op.
    let f = fixture();
    let file = open_object(&f.project.join("Cargo.toml"), true).unwrap();
    assert_eq!(strip_object(&file, &f.ctx.sids).unwrap(), (false, false));
}

fn entry_of(f: &Fixture) -> Attachment {
    manifest_on_disk(f).attachments[0].clone()
}

#[test]
fn launch_verification_checks_the_real_folder_not_the_manifest() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let manifest = manifest_on_disk(&f);
    let entry = entry_of(&f);
    let root = f.ctx.root.clone();
    let verify = |manifest: &ProvisionManifest, entry: &Attachment| {
        check_attachment(&root, manifest, entry, &f.host, &mut Vec::new())
    };
    verify(&manifest, &entry).unwrap();
    assert!(attachment_admits(
        &root.join("provisioning.json"),
        &f.project
    ));
    assert!(
        list_attachments(&root.join("provisioning.json"))
            .iter()
            .all(|i| i.health == AttachmentHealth::Attached)
    );

    // Forged entry for a folder that never had real rights.
    let forged_dir = f.project.with_file_name("forged");
    std::fs::create_dir(&forged_dir).unwrap();
    let mut forged = entry.clone();
    forged.path = forged_dir.clone();
    assert_eq!(
        verify(&manifest, &forged).unwrap_err().health,
        AttachmentHealth::Drift
    );
    let mut with_forged = manifest.clone();
    with_forged.attachments.push(forged);
    write_trusted(
        &root.join("provisioning.json"),
        &serde_json::to_vec(&with_forged).unwrap(),
        &f.ctx.trusted_sddl,
    )
    .unwrap();
    assert!(!attachment_admits(
        &root.join("provisioning.json"),
        &forged_dir
    ));
    assert!(attachment_admits(
        &root.join("provisioning.json"),
        &f.project
    ));

    // Forged id, state or identity in the manifest.
    let mut other_id = entry.clone();
    other_id.id = "aaaaaaaaaaaa".into();
    assert_eq!(
        verify(&manifest, &other_id).unwrap_err().health,
        AttachmentHealth::Drift
    );
    let mut bad_identity = entry.clone();
    bad_identity.file_id = "00".repeat(16);
    assert!(verify(&manifest, &bad_identity).is_err());
    let mut traversal = entry.clone();
    traversal.id = "..\\..\\evil".into();
    assert!(verify(&manifest, &traversal).is_err());
    // Another account's SIDs do not match the journal.
    let mut other_account = manifest.clone();
    other_account.user_sid = OTHER.into();
    assert!(verify(&other_account, &entry).is_err());

    // Journal not attached yet: pending.
    let mut journal = read_journal_file(&f.ctx.journal_path(&entry.id)).unwrap();
    journal.status = AttachmentState::Attaching;
    f.ctx.write_journal(&journal).unwrap();
    assert_eq!(
        verify(&manifest, &entry).unwrap_err().health,
        AttachmentHealth::JournalPending
    );
    journal.status = AttachmentState::Attached;
    f.ctx.write_journal(&journal).unwrap();
    verify(&manifest, &entry).unwrap();

    // A deny entry that disappeared: partial.
    let git = open_object(&f.project.join(".git"), true).unwrap();
    let security = read_security(&git).unwrap();
    let kept: Vec<Ace> = security
        .aces
        .unwrap()
        .into_iter()
        .filter(|a| a.kind != DENY_ACE)
        .collect();
    write_dacl(&git, &kept, security.control, security.revision, None).unwrap();
    drop(git);
    assert_eq!(
        verify(&manifest, &entry).unwrap_err().health,
        AttachmentHealth::Partial
    );
    assert!(!attachment_admits(
        &root.join("provisioning.json"),
        &f.project
    ));
    // A recreated .git (identity differs, no deny): refused as well.
    // The journal itself must be host-only: a journal other principals can write is not trusted.
    set_acl(
        &f.ctx.journal_path(&entry.id),
        &format!("O:{}D:P(A;;FA;;;{})(A;;FW;;;WD)", f.host, f.host),
    )
    .unwrap();
    assert!(verify(&manifest, &entry).is_err());
}

#[test]
fn launch_verification_rejects_root_drift() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let manifest = manifest_on_disk(&f);
    let entry = entry_of(&f);
    // The user removes the sandbox entries from the root: drift.
    let file = open_object(&f.project, true).unwrap();
    let security = read_security(&file).unwrap();
    let kept: Vec<Ace> = security
        .aces
        .unwrap()
        .into_iter()
        .filter(|a| a.sid != WRITER)
        .collect();
    write_dacl(&file, &kept, security.control, security.revision, None).unwrap();
    drop(file);
    let fault =
        check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap_err();
    assert_eq!(fault.health, AttachmentHealth::Drift);
    assert!(!attachment_admits(
        &f.ctx.root.join("provisioning.json"),
        &f.project
    ));
    // And a junction in place of the folder is never accepted.
    let moved = f.project.with_file_name("moved");
    std::fs::rename(&f.project, &moved).unwrap();
    let status = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&f.project)
        .arg(&moved)
        .output()
        .unwrap();
    assert!(status.status.success());
    assert!(check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).is_err());
    std::fs::remove_dir(&f.project).unwrap();
}

#[test]
fn host_config_accepts_the_primary_workspace_or_a_verified_attachment() {
    use crate::native_host_config::{HostConfig, outside_provisioned_workspace};
    use crate::runtime::WindowsProcessTreeConfig;
    let f = fixture();
    let primary = f.root.with_file_name("primary");
    std::fs::create_dir_all(&primary).unwrap();
    let manifest_path = f.root.join("provisioning.json");
    let config = HostConfig {
        windows_process_tree: Some(WindowsProcessTreeConfig {
            provisioning: manifest_path.clone(),
        }),
        process_limits: None,
        ..Default::default()
    };
    let other = f.project.with_file_name("elsewhere");
    std::fs::create_dir_all(&other).unwrap();
    // Before attaching, the project is outside the provisioned workspace.
    assert_eq!(
        outside_provisioned_workspace(&config, &f.project),
        Some(primary.clone())
    );
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert_eq!(outside_provisioned_workspace(&config, &primary), None);
    assert_eq!(outside_provisioned_workspace(&config, &f.project), None);
    // Other folders stay outside, and an unverifiable attachment does not count.
    assert_eq!(
        outside_provisioned_workspace(&config, &other),
        Some(primary.clone())
    );
    let mut manifest = manifest_on_disk(&f);
    manifest.attachments.push(Attachment {
        id: "bbbbbbbbbbbb".into(),
        path: other.clone(),
        volume_serial: 1,
        file_id: "00".repeat(16),
        deny_paths: Vec::new(),
        state: AttachmentState::Attached,
    });
    write_trusted(
        &manifest_path,
        &serde_json::to_vec(&manifest).unwrap(),
        &f.ctx.trusted_sddl,
    )
    .unwrap();
    assert_eq!(
        outside_provisioned_workspace(&config, &other),
        Some(primary)
    );
}

#[test]
fn schema_five_manifests_without_attachments_still_parse() {
    let host = current_sid().unwrap();
    let directory = test_cleanup::scratch_dir();
    let mut value =
        serde_json::to_value(manifest(&host, directory.path(), directory.path())).unwrap();
    value["schema_version"] = 5.into();
    value.as_object_mut().unwrap().remove("attachments");
    let parsed: ProvisionManifest = serde_json::from_value(value).unwrap();
    assert!(parsed.attachments.is_empty());
    assert!((MIN_SCHEMA..=SCHEMA).contains(&parsed.schema_version));
    // Without attachments the key is not written, so older readers keep working.
    let json = serde_json::to_string(&parsed).unwrap();
    assert!(!json.contains("attachments"));
}

#[test]
fn removal_detaches_every_journalled_folder_and_reports_what_is_stuck() {
    let f = fixture();
    let second = f.project.with_file_name("second");
    std::fs::create_dir_all(second.join(".git")).unwrap();
    std::fs::write(second.join("a.txt"), b"x").unwrap();
    let originals = (descriptor(&f.project), descriptor(&second));
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    attach_with(&f.ctx, &second, &DenyList::default(), false).unwrap();
    assert_eq!(manifest_on_disk(&f).attachments.len(), 2);
    // One folder was replaced behind our back: it is reported as stuck, the other is detached.
    let moved = second.with_file_name("second-moved");
    std::fs::rename(&second, &moved).unwrap();
    std::fs::create_dir(&second).unwrap();
    let results = detach_all(&f.ctx);
    assert_eq!(results.len(), 2);
    let stuck: Vec<_> = results.iter().filter(|(_, r)| r.is_err()).collect();
    assert_eq!(stuck.len(), 1);
    assert_eq!(stuck[0].0, plain(&std::fs::canonicalize(&second).unwrap()));
    assert_eq!(descriptor(&f.project), originals.0);
    assert_eq!(
        journal_paths(&f.ctx.root).len(),
        1,
        "the stuck journal stays"
    );
    // Put the original back: the second pass succeeds and nothing remains.
    std::fs::remove_dir(&second).unwrap();
    std::fs::rename(&moved, &second).unwrap();
    assert!(detach_all(&f.ctx).iter().all(|(_, r)| r.is_ok()));
    assert_eq!(descriptor(&second), originals.1);
    assert!(journal_paths(&f.ctx.root).is_empty());
    assert!(manifest_on_disk(&f).attachments.is_empty());
}

#[test]
fn deny_list_errors_name_the_line_but_never_echo_the_text() {
    let error = DenyList::parse_extension("ok\n..\\TOPSECRETTEXT").unwrap_err();
    assert!(error.message.contains("Line 2"), "{error}");
    assert!(!error.message.contains("TOPSECRETTEXT"), "{error}");
    let error = DenyList::parse_extension("secret a*b*TOPSECRETTEXT").unwrap_err();
    assert!(!error.message.contains("TOPSECRETTEXT"), "{error}");
    // A link is not read as a list.
    let dir = test_cleanup::scratch_dir();
    let file = dir.path().join("list.txt");
    std::fs::write(&file, "write docs").unwrap();
    assert!(DenyList::from_file(Some(&file)).is_ok());
}

/// The label entries of an object, byte for byte.
fn label_bytes(path: &Path) -> Vec<Vec<u8>> {
    let label = read_label(&open_object(path, false).unwrap()).unwrap();
    label.aces.into_iter().map(|a| a.bytes).collect()
}

fn journal_records_the_original_label_and_detach_restores_it_byte_identically_on(f: Fixture) {
    let (root_before, label_before) = (descriptor(&f.project), label_bytes(&f.project));
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let journal = read_journal_file(&f.ctx.journal_path(&report.id)).unwrap();
    assert!(journal.label_added);
    let saved = base64::engine::general_purpose::STANDARD
        .decode(&journal.original_label)
        .unwrap();
    assert!(!saved.is_empty() && saved_label(&saved).unwrap().0.is_empty());
    assert_ne!(label_bytes(&f.project), label_before);
    let done = detach_with(&f.ctx, &f.project).unwrap();
    assert!(
        done.root_restored_exactly && done.labels_removed > 0,
        "{done:?}"
    );
    assert_eq!(descriptor(&f.project), root_before);
    assert_eq!(
        label_bytes(&f.project),
        label_before,
        "SACL label restored exactly"
    );
    for child in ["src", "src\\main.rs", ".env"] {
        let label = read_label(&open_object(&f.project.join(child), false).unwrap()).unwrap();
        assert!(label.aces.is_empty(), "{child}");
    }
}

fn objects_with_their_own_label_are_skipped_and_reported_not_overridden_on(f: Fixture) {
    // A Medium label on src: explicit, so attach must leave it and everything below it.
    let src = f.project.join("src");
    let file = open_object(&src, true).unwrap();
    let medium = Ace::new(LABEL_ACE, OI | CI, LABEL_NO_WRITE_UP, "S-1-16-8192").unwrap();
    write_label(&file, &[medium], 0).unwrap();
    drop(file);
    let before = label_bytes(&src);
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert!(report.label_skipped >= 2, "{report:?}{}", {
        let mut paths = vec![f.project.clone()];
        if let Ok(rd) = std::fs::read_dir(&f.project) {
            paths.extend(rd.flatten().map(|e| e.path()));
        }
        let refs: Vec<&Path> = paths.iter().map(|x| x.as_path()).collect();
        sddl_report(&refs)
    });
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("own integrity label"))
    );
    assert_eq!(label_bytes(&src), before);
    let below = read_label(&open_object(&src.join("main.rs"), false).unwrap()).unwrap();
    assert!(below.aces.is_empty());
    // Detach leaves the user's own label alone.
    detach_with(&f.ctx, &f.project).unwrap();
    assert_eq!(label_bytes(&src), before);
    // A root with a foreign label is refused outright.
    let file = open_object(&f.project, true).unwrap();
    let medium = Ace::new(LABEL_ACE, OI | CI, LABEL_NO_WRITE_UP, "S-1-16-8192").unwrap();
    write_label(&file, &[medium], 0).unwrap();
    drop(file);
    let error = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_refused");
}

#[test]
fn launch_verification_rejects_a_missing_low_label() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let (manifest, entry) = (manifest_on_disk(&f), entry_of(&f));
    check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap();
    let file = open_object(&f.project, true).unwrap();
    write_label(&file, &[], 0).unwrap();
    drop(file);
    let fault =
        check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap_err();
    assert_eq!(fault.health, AttachmentHealth::Drift);
    assert!(
        fault.message.contains("Low integrity label"),
        "{}",
        fault.message
    );
    assert!(!attachment_admits(
        &f.ctx.root.join("provisioning.json"),
        &f.project
    ));
}

// ---------------------------------------------------------------------------------------
// Review R0 fixes: hard links, ancestors, depth, placeholders, .werkworker, label journal
// ---------------------------------------------------------------------------------------

const SANDBOX: [&str; 3] = [ACCOUNT, PACKAGE, WRITER];
fn is_sandbox(sid: &str) -> bool {
    SANDBOX.contains(&sid)
}
/// (flags, mask) of the explicit and inherited deny entries of the three sandbox SIDs.
fn sandbox_denies(path: &Path) -> Vec<(u8, u32)> {
    summary(path)
        .into_iter()
        .filter(|e| e.0 == DENY_ACE && is_sandbox(&e.3))
        .map(|e| (e.1, e.2))
        .collect()
}
fn only_journal(f: &Fixture) -> AttachJournal {
    let mut found: Vec<AttachJournal> = std::fs::read_dir(&f.root)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("attachment-"))
        .map(|e| read_journal_file(&e.path()).unwrap())
        .collect();
    assert_eq!(found.len(), 1);
    found.remove(0)
}
fn drop_denies(path: &Path, keep: impl Fn(&Ace) -> Option<Ace>) {
    let file = open_object(path, true).unwrap();
    let security = read_security(&file).unwrap();
    let aces: Vec<Ace> = security
        .aces
        .clone()
        .unwrap()
        .iter()
        .filter_map(|a| {
            if a.kind == DENY_ACE {
                keep(a)
            } else {
                Some(a.clone())
            }
        })
        .collect();
    write_dacl(&file, &aces, security.control, security.revision, None).unwrap();
}

#[test]
fn hard_linked_files_are_skipped_counted_listed_and_never_modified() {
    let f = fixture();
    let outside = test_cleanup::scratch_dir();
    let store = outside.path().join("store.txt");
    std::fs::write(&store, b"shared").unwrap();
    std::fs::hard_link(&store, f.project.join("src").join("linked.txt")).unwrap();
    let key_store = outside.path().join("store.key");
    std::fs::write(&key_store, b"k").unwrap();
    std::fs::hard_link(&key_store, f.project.join("hl.key")).unwrap();
    std::fs::write(f.project.join("plain.txt"), b"x").unwrap();
    let (store_acl, store_label) = (descriptor(&store), label_bytes(&store));

    let pre = preflight_tree(&f.project, &DenyList::default(), &mut |_| {}).unwrap();
    assert_eq!(pre.hardlinks_skipped, 2, "{pre:?}");
    assert!(pre.hardlink_files.iter().any(|p| p == r"src\linked.txt"));
    assert!(
        !pre.deny.iter().any(|t| t.path == "hl.key"),
        "a hard-linked file is never a deny target (it is never modified)"
    );
    assert!(
        pre.warnings.iter().any(|w| w.contains(r"src\linked.txt")
            && w.contains("not writable by the sandbox (hard link)"))
    );

    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert_eq!(report.hardlinks_skipped, 2, "{report:?}");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("not writable by the sandbox (hard link)"))
    );
    assert_eq!(
        descriptor(&store),
        store_acl,
        "the shared descriptor is untouched"
    );
    assert_eq!(label_bytes(&store), store_label);
    let linked = f.project.join("src").join("linked.txt");
    assert!(!summary(&linked).iter().any(|e| is_sandbox(&e.3)));
    assert!(label_bytes(&linked).is_empty());
    assert!(has(&summary(&f.project.join("plain.txt")), 0, ACCOUNT));

    // Detach never ADDS anything to them, but takes sandbox access away: the payload can
    // give a file a second name, and an entry that appeared on the shared descriptor later
    // must not outlive the detach. Other entries, the label and the owner stay.
    let file = open_object(&store, true).unwrap();
    let security = read_security(&file).unwrap();
    let mut aces = security.aces.clone().unwrap();
    insert_explicit_allow(&mut aces, Ace::new(0, 0, SANDBOX_MODIFY, ACCOUNT).unwrap());
    insert_explicit_allow(&mut aces, Ace::new(0, 0, 0x1200a9, OTHER).unwrap());
    // A deny of another attached folder on the same shared descriptor must survive.
    insert_explicit_deny(&mut aces, Ace::new(DENY_ACE, 0, 0x2, PACKAGE).unwrap());
    write_dacl(&file, &aces, security.control, security.revision, None).unwrap();
    drop(file);
    let others_before: Summary = summary(&store)
        .into_iter()
        .filter(|e| !(e.0 == 0 && is_sandbox(&e.3)))
        .collect();
    assert!(has(&others_before, DENY_ACE, PACKAGE));
    let owner_before = read_security(&open_object(&store, false).unwrap())
        .unwrap()
        .owner;
    let done = detach_with(&f.ctx, &f.project).unwrap();
    assert_eq!(done.hardlinks_skipped, 2, "{done:?}");
    assert!(
        !summary(&store).iter().any(|e| e.0 == 0 && is_sandbox(&e.3)),
        "grants are gone"
    );
    assert_eq!(summary(&store), others_before, "denies and others stay");
    assert_eq!(done.hardlinks_stripped, 1, "{done:?}");
    assert!(
        !done.problems.iter().any(|p| p.contains("hl.key")),
        "a file with nothing removed is not reported: {done:?}"
    );
    assert_eq!(label_bytes(&store), store_label);
    assert_eq!(
        read_security(&open_object(&store, false).unwrap())
            .unwrap()
            .owner,
        owner_before
    );
    assert!(
        done.problems.iter().any(|p| p.contains(r"src\linked.txt")
            && p.contains("has several names; sandbox entries removed, label left")),
        "{done:?}"
    );
    assert!(!has(&summary(&f.project.join("plain.txt")), 0, ACCOUNT));
}

#[test]
fn ancestors_of_protected_paths_deny_delete_and_dac_but_allow_creating_files() {
    let f = fixture();
    let git = f.project.join("pkgs").join("a").join(".git");
    std::fs::create_dir_all(&git).unwrap();
    std::fs::write(git.join("config"), b"[core]").unwrap();
    let github_before = summary(&f.project.join(".github"));
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    for dir in [".github", "pkgs", r"pkgs\a"] {
        let denies = sandbox_denies(&f.project.join(dir));
        assert_eq!(denies.len(), 3, "{dir}: {denies:?}");
        for (flags, mask) in denies {
            assert_eq!(flags, 0, "{dir}: ancestor denies are not inherited");
            assert_eq!(mask, ANCESTOR_DENY, "{dir}");
            assert_eq!(
                mask & (0x2 | 0x4 | 0x40),
                0,
                "adding children stays allowed"
            );
        }
    }
    for target in [".git", r".github\workflows", r"pkgs\a\.git"] {
        let denies = sandbox_denies(&f.project.join(target));
        assert_eq!(denies.len(), 3, "{target}");
        for (_, mask) in denies {
            assert_eq!(
                mask & ANCESTOR_DENY,
                ANCESTOR_DENY,
                "{target} denies delete, write-dac and write-owner"
            );
        }
    }
    // An ordinary pre-existing folder only gets the delete deny.
    assert!(
        sandbox_denies(&f.project.join("src"))
            .iter()
            .all(|(flags, mask)| *flags == 0 && *mask == DIR_DENY)
    );
    assert!(only_journal(&f).ancestors_denied);
    // Creating a file below an ancestor still works (and is not denied by the ACL).
    std::fs::write(f.project.join(".github").join("CODEOWNERS"), b"x").unwrap();

    // Launch verification notices a lost ancestor entry.
    let (manifest, entry) = (manifest_on_disk(&f), entry_of(&f));
    check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap();
    drop_denies(&f.project.join("pkgs"), |_| None);
    let fault =
        check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap_err();
    assert_eq!(fault.health, AttachmentHealth::Partial, "{}", fault.message);

    // Detach removes exactly what was added.
    std::fs::remove_file(f.project.join(".github").join("CODEOWNERS")).unwrap();
    detach_with(&f.ctx, &f.project).unwrap();
    assert_eq!(summary(&f.project.join(".github")), github_before);
    assert!(sandbox_denies(&f.project.join("pkgs").join("a")).is_empty());
}

#[test]
fn protected_names_match_at_every_depth_and_missing_root_ones_become_placeholders() {
    let f = fixture();
    let p = &f.project;
    std::fs::create_dir_all(
        p.join("projA")
            .join(".git")
            .join("modules")
            .join("m")
            .join(".git"),
    )
    .unwrap();
    std::fs::create_dir_all(p.join("projA").join(".github").join("workflows")).unwrap();
    std::fs::write(
        p.join("projA")
            .join(".github")
            .join("workflows")
            .join("x.yml"),
        b"on:",
    )
    .unwrap();
    std::fs::create_dir_all(p.join("deep").join("a").join(".VSCODE")).unwrap();
    let pre = preflight_tree(p, &DenyList::default(), &mut |_| {}).unwrap();
    let paths: Vec<String> = pre.deny.iter().map(|t| t.path.clone()).collect();
    for wanted in [r"projA\.git", r"projA\.github\workflows", r"deep\a\.VSCODE"] {
        assert!(
            paths.iter().any(|x| x == wanted),
            "{wanted} missing: {paths:?}"
        );
    }
    assert!(!paths.iter().any(|x| x == r"projA\.github"));
    assert!(
        !paths.iter().any(|x| x.contains("modules")),
        "no duplicate inside a protected folder: {paths:?}"
    );
    // Folder entries only, in table order; `.git` and `.github\workflows` exist in the fixture.
    assert_eq!(
        pre.to_create,
        [".werkworker", ".husky", ".vscode", ".idea", ".devcontainer"],
        "{pre:?}"
    );
    assert!(
        pre.warnings
            .iter()
            .any(|w| w.contains(".husky") && w.contains("placeholder, removed on detach if empty"))
    );

    let report = attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    for placeholder in [".werkworker", ".vscode", ".husky", ".idea", ".devcontainer"] {
        let path = p.join(placeholder);
        assert!(path.is_dir(), "{placeholder} must exist");
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
        assert_eq!(sandbox_denies(&path).len(), 3, "{placeholder}");
        assert!(report.deny_targets.contains(&placeholder.to_string()));
    }
    for nested in [r"projA\.git", r"deep\a\.VSCODE"] {
        assert_eq!(sandbox_denies(&p.join(nested)).len(), 3, "{nested}");
    }
    let journal = only_journal(&f);
    assert_eq!(
        journal.created_placeholders,
        [".werkworker", ".husky", ".vscode", ".idea", ".devcontainer"]
    );

    let done = detach_with(&f.ctx, p).unwrap();
    assert_eq!(done.placeholders_removed, 5, "{done:?}");
    assert!(done.problems.is_empty(), "{done:?}");
    assert!(!p.join(".werkworker").exists() && !p.join(".husky").exists());
    assert!(p.join(".git").exists() && p.join("projA").join(".git").exists());
}

#[test]
fn a_placeholder_that_is_no_longer_empty_stays_and_is_reported() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    std::fs::write(f.project.join(".husky").join("pre-commit"), b"#").unwrap();
    let done = detach_with(&f.ctx, &f.project).unwrap();
    assert!(f.project.join(".husky").join("pre-commit").exists());
    assert!(!f.project.join(".vscode").exists());
    // Five folder placeholders, one of them is no longer empty.
    assert_eq!(done.placeholders_removed, 4, "{done:?}");
    assert!(done.journal_removed);
    assert!(
        done.problems
            .iter()
            .any(|p| p.contains(".husky") && p.contains("not empty")),
        "{done:?}"
    );
    // The leftover is the user's folder now: no sandbox entry remains on it.
    assert!(sandbox_denies(&f.project.join(".husky")).is_empty());
}

#[test]
fn a_missing_github_folder_is_created_together_with_workflows_and_removed_again() {
    let f = fixture();
    let other = f.project.with_file_name("plainproj");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("a.txt"), b"x").unwrap();
    let before = descriptor(&other);
    attach_with(&f.ctx, &other, &DenyList::default(), false).unwrap();
    assert!(other.join(".github").join("workflows").is_dir());
    assert_eq!(
        sandbox_denies(&other.join(".github").join("workflows")).len(),
        3
    );
    assert_eq!(sandbox_denies(&other.join(".github")).len(), 3);
    assert!(other.join(".git").is_dir() && other.join(".werkworker").is_dir());
    let done = detach_with(&f.ctx, &other).unwrap();
    assert!(done.problems.is_empty(), "{done:?}");
    for name in [".github", ".git", ".vscode", ".husky", ".werkworker"] {
        assert!(!other.join(name).exists(), "{name}");
    }
    assert_eq!(descriptor(&other), before);
}

#[test]
fn werkworker_is_unreadable_and_unwritable_at_any_depth() {
    let f = fixture();
    let p = &f.project;
    std::fs::create_dir_all(p.join(".werkworker")).unwrap();
    std::fs::write(p.join(".werkworker").join("secrets.json"), b"{}").unwrap();
    std::fs::create_dir_all(p.join("sub").join(".werkworker")).unwrap();
    std::fs::write(
        p.join("sub").join(".werkworker").join("werk-config.json"),
        b"{}",
    )
    .unwrap();
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let wanted = DENY_WRITE_DIR | DENY_READ;
    for dir in [".werkworker", r"sub\.werkworker"] {
        let denies = sandbox_denies(&p.join(dir));
        assert_eq!(denies.len(), 3, "{dir}");
        for (flags, mask) in denies {
            assert_eq!(flags, OI | CI);
            assert_eq!(mask & wanted, wanted, "{dir}: read and write denied");
        }
    }
    for file in [
        r".werkworker\secrets.json",
        r"sub\.werkworker\werk-config.json",
    ] {
        let denies = sandbox_denies(&p.join(file));
        assert_eq!(denies.len(), 3, "{file}");
        assert!(
            denies.iter().all(|(_, m)| m & DENY_READ == DENY_READ),
            "{file}"
        );
    }
    assert!(
        only_journal(&f)
            .deny_targets
            .iter()
            .any(|t| t.path == ".werkworker" && t.dir && t.secret)
    );
    // Launch verification: losing the read part of the protection is noticed.
    let (manifest, entry) = (manifest_on_disk(&f), entry_of(&f));
    check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap();
    drop_denies(&p.join(".werkworker"), |a| {
        is_sandbox(&a.sid).then(|| Ace::new(DENY_ACE, a.flags, DENY_WRITE_DIR, &a.sid).unwrap())
    });
    let fault =
        check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap_err();
    assert_eq!(fault.health, AttachmentHealth::Partial);
}

#[test]
fn the_label_intent_is_journalled_before_the_label_is_written() {
    // Crash right before the label write: the journal already says the label is added.
    let f = fixture();
    let label_before = label_bytes(&f.project);
    CRASH_AT.with(|c| c.set(Some("before_label")));
    let error = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap_err();
    CRASH_AT.with(|c| c.set(None));
    assert!(error.message.contains("injected"), "{error}");
    let journal = only_journal(&f);
    assert!(
        journal.label_added,
        "intent must be on disk before the write"
    );
    assert_eq!(
        label_bytes(&f.project),
        label_before,
        "label not yet written"
    );
    // Detach decides from the journal and restores the original.
    assert!(detach_with(&f.ctx, &f.project).unwrap().journal_removed);
    assert_eq!(label_bytes(&f.project), label_before);

    // Crash right after it: detach leaves no Low label behind.
    let g = fixture();
    let label_before = label_bytes(&g.project);
    CRASH_AT.with(|c| c.set(Some("after_label")));
    attach_with(&g.ctx, &g.project, &DenyList::default(), false).unwrap_err();
    CRASH_AT.with(|c| c.set(None));
    assert_ne!(label_bytes(&g.project), label_before);
    assert!(only_journal(&g).label_added);
    detach_with(&g.ctx, &g.project).unwrap();
    assert_eq!(label_bytes(&g.project), label_before);
    // A resumed attach after a crash completes and keeps the mark.
    CRASH_AT.with(|c| c.set(Some("before_label")));
    attach_with(&g.ctx, &g.project, &DenyList::default(), false).unwrap_err();
    CRASH_AT.with(|c| c.set(None));
    let report = attach_with(&g.ctx, &g.project, &DenyList::default(), false).unwrap();
    assert!(report.resumed);
    assert!(only_journal(&g).label_added);
}

#[test]
fn a_users_own_low_labelled_folder_keeps_its_inherited_labels_on_detach() {
    let f = fixture();
    let low = f.project.join("lowdir");
    std::fs::create_dir_all(&low).unwrap();
    std::fs::write(low.join("child.txt"), b"x").unwrap();
    let own = Ace::new(LABEL_ACE, OI | CI, LABEL_NO_WRITE_UP, LOW_LABEL).unwrap();
    write_label(&open_object(&low, true).unwrap(), &[own], 0).unwrap();
    let inherited = Ace::new(LABEL_ACE, INH, LABEL_NO_WRITE_UP, LOW_LABEL).unwrap();
    let child = low.join("child.txt");
    write_label(&open_object(&child, true).unwrap(), &[inherited], 0).unwrap();
    let (low_before, child_before) = (label_bytes(&low), label_bytes(&child));
    assert_eq!(child_before.len(), 1);

    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert_eq!(only_journal(&f).prelabelled, ["lowdir"]);
    assert_eq!(label_bytes(&child), child_before);
    assert_eq!(label_bytes(&low), low_before);
    detach_with(&f.ctx, &f.project).unwrap();
    assert_eq!(label_bytes(&low), low_before);
    assert_eq!(label_bytes(&child), child_before, "the user's labels stay");
    assert!(label_bytes(&f.project.join("src").join("main.rs")).is_empty());
}

#[test]
fn no_label_is_written_inside_deny_targets_on_secrets_or_below_protected_dacls() {
    let f = fixture();
    let locked = f.project.join("locked");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::write(locked.join("f.txt"), b"x").unwrap();
    let file = open_object(&locked, true).unwrap();
    let security = read_security(&file).unwrap();
    write_dacl(
        &file,
        &security.aces.clone().unwrap(),
        security.control | SE_DACL_PROTECTED,
        security.revision,
        None,
    )
    .unwrap();
    drop(file);
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    for path in [
        ".git",
        r".git\config",
        r".git\hooks\pre-commit",
        r".github\workflows",
        r".github\workflows\ci.yml",
        ".env",
        r"src\deploy.PEM",
        "locked",
        r"locked\f.txt",
    ] {
        assert!(label_bytes(&f.project.join(path)).is_empty(), "{path}");
    }
    for path in ["src", r"src\main.rs", "Cargo.toml", ".github"] {
        assert_eq!(label_bytes(&f.project.join(path)).len(), 1, "{path}");
    }
}

#[test]
fn journals_written_before_these_fixes_still_load_and_verify() {
    let f = fixture();
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let path = f.ctx.journal_path(&report.id);
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for key in ["created_placeholders", "prelabelled", "ancestors_denied"] {
        assert!(
            value.as_object_mut().unwrap().remove(key).is_some(),
            "{key}"
        );
    }
    write_trusted(
        &path,
        &serde_json::to_vec(&value).unwrap(),
        &f.ctx.trusted_sddl,
    )
    .unwrap();
    let journal = read_journal_file(&path).unwrap();
    assert!(
        journal.created_placeholders.is_empty()
            && journal.prelabelled.is_empty()
            && !journal.ancestors_denied
    );
    // An old attachment lacks the R0 protections: it does not verify, and says what to do.
    let (manifest, entry) = (manifest_on_disk(&f), entry_of(&f));
    let fault =
        check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap_err();
    assert_eq!(fault.health, AttachmentHealth::Partial);
    assert!(
        fault.message.contains("attached by an older version")
            && fault.message.contains("ww sandbox detach")
            && fault.message.contains("ww sandbox attach"),
        "{}",
        fault.message
    );
    assert!(!attachment_admits(
        &f.ctx.root.join("provisioning.json"),
        &f.project
    ));
    let error =
        verify_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap_err();
    assert_eq!(error.code, "attachment_invalid");
    // It can still be detached.
    assert!(detach_with(&f.ctx, &f.project).unwrap().journal_removed);
}

// ---------------------------------------------------------------------------------------
// Review R0 fix round 1
// ---------------------------------------------------------------------------------------

#[test]
fn nothing_below_node_modules_is_protected_by_name_but_secrets_still_are() {
    let f = fixture();
    let p = &f.project;
    let pkg = p.join("node_modules").join("pkg");
    std::fs::create_dir_all(pkg.join(".github").join("workflows")).unwrap();
    std::fs::create_dir_all(pkg.join(".git")).unwrap();
    std::fs::write(pkg.join(".env"), b"S=1").unwrap();
    let pre = preflight_tree(p, &DenyList::default(), &mut |_| {}).unwrap();
    let paths: Vec<&str> = pre.deny.iter().map(|t| t.path.as_str()).collect();
    assert!(
        !paths
            .iter()
            .any(|x| x.contains(".git") && x.contains("node_modules")),
        "{paths:?}"
    );
    assert!(paths.contains(&r"node_modules\pkg\.env"), "{paths:?}");
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    for dir in [r"node_modules\pkg", r"node_modules\pkg\.github"] {
        assert!(
            sandbox_denies(&p.join(dir)).is_empty(),
            "{dir} must stay deletable for npm"
        );
    }
    // node_modules itself is a pre-existing folder: it could be renamed to `.git` otherwise.
    assert!(
        sandbox_denies(&p.join("node_modules"))
            .iter()
            .all(|(flags, mask)| *flags == 0 && *mask == DIR_DENY)
    );
    assert!(
        sandbox_denies(&pkg.join(".env"))
            .iter()
            .all(|(_, m)| m & DENY_READ == DENY_READ)
    );
    // The built-in names keep working outside node_modules.
    assert_eq!(sandbox_denies(&p.join(".git")).len(), 3);
}

#[test]
fn the_manifest_shows_a_short_summary_and_oversized_deny_lists_are_refused() {
    let many: Vec<DenyTarget> = (0..4000)
        .map(|i| DenyTarget {
            path: format!(r"p{i}\.git"),
            dir: true,
            secret: false,
        })
        .collect();
    let shown = deny_summary(&many);
    assert_eq!(shown.len(), MANIFEST_DENY_SHOWN + 1);
    assert_eq!(shown.last().unwrap(), "... and 3980 more");
    assert_eq!(deny_summary(&many[..3]).len(), 3);
    assert!(check_deny_budget(&many).is_ok());
    let long: Vec<DenyTarget> = (0..3000)
        .map(|i| DenyTarget {
            path: format!(r"{}\{i}\.git", "d".repeat(200)),
            dir: true,
            secret: false,
        })
        .collect();
    let error = check_deny_budget(&long).unwrap_err();
    assert_eq!(error.code, "attach_refused");
    // An old manifest with a full list still parses.
    let entry: Attachment = serde_json::from_str(
        r#"{"id":"aaaaaaaaaaaa","path":"C:/p","volume_serial":1,"file_id":"00","deny_paths":[".git",".env"],"state":"attached"}"#,
    )
    .unwrap();
    assert_eq!(entry.deny_paths.len(), 2);
}

#[test]
fn too_many_nested_protected_folders_refuse_without_blaming_secret_patterns() {
    let f = fixture();
    for i in 0..=MAX_DENY_TARGETS {
        std::fs::create_dir_all(f.project.join(format!("r{i}")).join(".git")).unwrap();
    }
    let error = preflight_tree(&f.project, &DenyList::default(), &mut |_| {}).unwrap_err();
    assert_eq!(error.code, "attach_refused");
    assert!(
        error.message.contains("protected paths") && !error.message.contains("secret patterns"),
        "{error}"
    );
}

#[test]
fn placeholders_are_owned_by_the_user() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    for name in [".husky", ".vscode", ".werkworker"] {
        let owner = read_security(&open_object(&f.project.join(name), false).unwrap())
            .unwrap()
            .owner;
        assert_eq!(owner, f.host, "{name}");
    }
}

#[test]
fn placeholders_exist_with_denies_before_the_sandbox_gets_any_right() {
    let f = fixture();
    CRASH_AT.with(|c| c.set(Some("after_placeholders")));
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap_err();
    CRASH_AT.with(|c| c.set(None));
    // The attach failed before any grant: the root has no sandbox entry, the placeholders are
    // already there, owned by the user and denied.
    assert!(!summary(&f.project).iter().any(|e| is_sandbox(&e.3)));
    for name in [".husky", ".vscode", ".werkworker"] {
        let dir = f.project.join(name);
        assert_eq!(sandbox_denies(&dir).len(), 3, "{name}");
        assert_eq!(
            read_security(&open_object(&dir, false).unwrap())
                .unwrap()
                .owner,
            f.host
        );
    }
    // Resuming keeps them (still empty, still the user's) and finishes.
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert!(report.resumed);
    assert_eq!(sandbox_denies(&f.project.join(".husky")).len(), 3);
}

#[test]
fn a_resumed_attach_refuses_placeholders_that_are_not_empty_or_not_the_users() {
    let f = fixture();
    CRASH_AT.with(|c| c.set(Some("after_placeholders")));
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap_err();
    CRASH_AT.with(|c| c.set(None));
    // Something the sandbox might have created inside: refused, named, nothing handed over.
    std::fs::write(f.project.join(".husky").join("pre-commit"), b"#").unwrap();
    let error = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_placeholder");
    assert!(
        error.message.contains(".husky") && error.message.contains("not empty"),
        "{error}"
    );
    std::fs::remove_file(f.project.join(".husky").join("pre-commit")).unwrap();
    // A folder of another owner is refused as well (the expected owner differs here).
    let targets = only_journal(&f).deny_targets;
    let wrong_host = SandboxSids {
        host: OTHER.into(),
        ..sids(&f.host)
    };
    let error = create_placeholder(&f.project, ".husky", OTHER, &targets, &wrong_host).unwrap_err();
    assert_eq!(error.code, "attach_placeholder");
    assert!(error.message.contains(".husky") && error.message.contains("not owned"));
    // A file or link where the folder was is refused.
    let _ = std::fs::remove_dir_all(f.project.join(".werkworker"));
    std::fs::write(f.project.join(".werkworker"), b"x").unwrap();
    let error =
        create_placeholder(&f.project, ".werkworker", &f.host, &targets, &f.ctx.sids).unwrap_err();
    assert_eq!(error.code, "attach_placeholder");
}

#[test]
fn a_users_deny_file_path_below_node_modules_keeps_its_ancestor_protection() {
    let f = fixture();
    std::fs::create_dir_all(f.project.join("node_modules").join("pkg").join("keep")).unwrap();
    let deny = DenyList::parse_extension(r"write node_modules\pkg\keep").unwrap();
    attach_with(&f.ctx, &f.project, &deny, false).unwrap();
    for dir in ["node_modules", r"node_modules\pkg"] {
        assert_eq!(sandbox_denies(&f.project.join(dir)).len(), 3, "{dir}");
    }
}

#[test]
fn links_in_the_way_of_protected_paths_are_reported_as_not_protected() {
    let f = fixture();
    let other = f.project.with_file_name("linkproj");
    let target = f.project.with_file_name("linktarget");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    let status = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(other.join(".vscode"))
        .arg(&target)
        .output()
        .unwrap();
    assert!(status.status.success());
    let pre = preflight_tree(&other, &DenyList::default(), &mut |_| {}).unwrap();
    assert!(
        pre.warnings
            .iter()
            .any(|w| w.contains(".vscode") && w.contains("NOT protected")),
        "{:?}",
        pre.warnings
    );
    std::fs::remove_dir(other.join(".vscode")).unwrap();
}

#[test]
fn the_budget_covers_prelabelled_folders_too() {
    let targets: Vec<DenyTarget> = Vec::new();
    let many: Vec<String> = (0..2000)
        .map(|i| format!(r"{}\{i}", "d".repeat(300)))
        .collect();
    assert!(check_journal_budget(&targets, &many[..10]).is_ok());
    assert_eq!(
        check_journal_budget(&targets, &many).unwrap_err().code,
        "attach_refused"
    );
    // Preflight finds the user's own Low-labelled folders.
    let f = fixture();
    let low = f.project.join("lowdir");
    std::fs::create_dir_all(&low).unwrap();
    let own = Ace::new(LABEL_ACE, OI | CI, LABEL_NO_WRITE_UP, LOW_LABEL).unwrap();
    write_label(&open_object(&low, true).unwrap(), &[own], 0).unwrap();
    let pre = preflight_tree(&f.project, &DenyList::default(), &mut |_| {}).unwrap();
    assert_eq!(pre.prelabelled, ["lowdir"]);
}

#[test]
fn sandbox_created_arming_names_are_not_handed_over_on_detach() {
    for (path, arming) in [
        (".git", true),
        (r"sub\.git\config", true),
        (r"a\.HUSKY\pre-commit", true),
        (r".vscode\tasks.json", true),
        (r"x\.werkworker", true),
        ("src", false),
        (r"src\main.rs", false),
        (".gitignore", false),
        (".github", false),
        // The other entries of the table, files and multi-component ones included.
        (r".github\workflows", true),
        (r"a\.github\workflows\ci.yml", true),
        (r"x\.IDEA\workspace.xml", true),
        (".devcontainer", true),
        (".npmrc", true),
        (r"sub\.cargo\config.toml", true),
        (r".cargo\config", true),
        ("rust-toolchain", true),
        (r"d\.pre-commit-config.yaml", true),
        (".yarnrc.yml", true),
        (".pnpmfile.cjs", true),
        (".cargo", false),
        (r".cargo\registry", false),
        (".npmrc.bak", false),
    ] {
        assert_eq!(arming_path(Path::new(path)), arming, "{path}");
    }
    // With keep_owner the owner decision is reported, not applied (owner = host here, so the
    // object is not sandbox-owned and nothing is flagged either way).
    let f = fixture();
    let file = open_object(&f.project.join("Cargo.toml"), true).unwrap();
    assert_eq!(
        strip_with(&file, &f.ctx.sids, true).unwrap(),
        (false, false, false, false)
    );
    let clean = detach_with(&f.ctx, &f.project);
    assert!(clean.is_err(), "not attached");
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let done = detach_with(&f.ctx, &f.project).unwrap();
    assert_eq!(done.left_sandbox_owned, 0);
}

#[test]
fn a_file_in_the_way_of_a_protected_path_is_warned_about_and_detach_reports_odd_placeholders() {
    let f = fixture();
    let other = f.project.with_file_name("oddproj");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join(".github"), b"i am a file").unwrap();
    let pre = preflight_tree(&other, &DenyList::default(), &mut |_| {}).unwrap();
    assert!(
        pre.warnings
            .iter()
            .any(|w| w.contains(r".github\workflows") && w.contains("NOT protected")),
        "{:?}",
        pre.warnings
    );
    attach_with(&f.ctx, &other, &DenyList::default(), false).unwrap();
    // A placeholder replaced by a file is reported, not silently skipped.
    let husky = other.join(".husky");
    std::fs::remove_dir(&husky).unwrap();
    std::fs::write(&husky, b"x").unwrap();
    let done = detach_with(&f.ctx, &other).unwrap();
    assert!(
        done.problems
            .iter()
            .any(|p| p.contains(".husky") && p.contains("no longer a plain folder")),
        "{done:?}"
    );
}

#[test]
fn a_users_low_label_with_only_one_inherit_flag_is_recorded_too() {
    let f = fixture();
    let low = f.project.join("lowoi");
    std::fs::create_dir_all(&low).unwrap();
    let own = Ace::new(LABEL_ACE, OI, LABEL_NO_WRITE_UP, LOW_LABEL).unwrap();
    write_label(&open_object(&low, true).unwrap(), &[own], 0).unwrap();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert_eq!(only_journal(&f).prelabelled, ["lowoi"]);
}

#[test]
fn resuming_after_placeholders_works_when_github_was_itself_a_placeholder() {
    // No .github and no .git: `.github` and `.github\workflows` are both placeholders.
    let f = fixture();
    let bare = f.project.with_file_name("bareproj");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::write(bare.join("a.txt"), b"x").unwrap();
    CRASH_AT.with(|c| c.set(Some("after_placeholders")));
    attach_with(&f.ctx, &bare, &DenyList::default(), false).unwrap_err();
    CRASH_AT.with(|c| c.set(None));
    assert!(bare.join(".github").join("workflows").is_dir());
    let report = attach_with(&f.ctx, &bare, &DenyList::default(), false).unwrap();
    assert!(report.resumed, "{report:?}");
    assert_eq!(sandbox_denies(&bare.join(".github")).len(), 3);
    assert_eq!(
        sandbox_denies(&bare.join(".github").join("workflows")).len(),
        3
    );
    // A file the user put into the guard-only folder is fine; a leaf placeholder with content
    // is still refused.
    let done = detach_with(&f.ctx, &bare).unwrap();
    // .git, .werkworker, .husky, .vscode, .github, .github\workflows, .idea, .devcontainer.
    assert_eq!(done.placeholders_removed, 8, "{done:?}");
    assert!(!bare.join(".github").exists());
}

#[test]
fn emptiness_is_checked_on_the_object_that_was_opened() {
    let dir = test_cleanup::scratch_dir();
    let a = dir.path().join("a");
    std::fs::create_dir(&a).unwrap();
    let handle = open_object(&a, false).unwrap();
    assert!(dir_is_empty(&a, &handle).unwrap());
    std::fs::write(a.join("f"), b"x").unwrap();
    assert!(!dir_is_empty(&a, &handle).unwrap());
    // Another folder (or a junction to it) in place of the opened one is refused.
    let b = dir.path().join("b");
    std::fs::create_dir(&b).unwrap();
    assert!(dir_is_empty(&b, &handle).is_err());
}

#[test]
fn a_privilege_that_was_not_assigned_is_not_counted_as_enabled() {
    assert!(privilege_enabled(true, 0));
    assert!(!privilege_enabled(true, 1300), "ERROR_NOT_ALL_ASSIGNED");
    assert!(!privilege_enabled(false, 0));
}

#[test]
fn only_attach_requires_the_restore_privilege() {
    // Attach gives new placeholders a foreign owner and needs SeRestorePrivilege.
    assert!(require_privilege(Elevated::Attach, true).is_ok());
    let error = require_privilege(Elevated::Attach, false).unwrap_err();
    assert_eq!(error.code, "attach_privilege");
    // Detach (the documented rollback) keeps working best effort without it.
    assert!(require_privilege(Elevated::Detach, true).is_ok());
    assert!(require_privilege(Elevated::Detach, false).is_ok());
}

// ---------------------------------------------------------------------------------------
// Review R3: renaming user folders into protected names (G1) and repository metadata the
// user creates after the attach (G2)
// ---------------------------------------------------------------------------------------

use scan::{ScanLimits, ScanMode, ScanOutcome, scan_protected_names, scan_protected_names_with};

const DELETE_RIGHT: u32 = 0x10000;

fn mk(path: &Path) {
    std::fs::create_dir_all(path).unwrap();
}

fn junction(link: &Path, target: &Path) {
    let made = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(made.status.success());
}

fn existing_directories_get_a_non_inheritable_delete_deny_and_new_ones_do_not_on(f: Fixture) {
    let p = &f.project;
    mk(&p.join("src").join("inner"));
    mk(&p.join("node_modules").join("pkg").join("deep"));
    mk(&p.join("sub"));
    let src_before = summary(&p.join("src"));
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    assert!(only_journal(&f).dirs_delete_denied);
    for dir in ["src", r"src\inner", "sub", "node_modules"] {
        let denies = sandbox_denies(&p.join(dir));
        assert_eq!(denies.len(), 3, "{dir}: {denies:?}");
        for (flags, mask) in denies {
            assert_eq!(flags, 0, "{dir}: not inherited");
            assert_eq!(mask, DELETE_RIGHT, "{dir}: only delete (rename) is denied");
        }
    }
    // The root cannot be renamed either; below node_modules and files are exempt.
    let root_denies = sandbox_denies(p);
    assert_eq!(root_denies.len(), 3, "{root_denies:?}");
    assert!(
        root_denies
            .iter()
            .all(|(flags, mask)| *flags == 0 && *mask == DELETE_RIGHT)
    );
    for exempt in [
        r"node_modules\pkg",
        r"node_modules\pkg\deep",
        r"src\main.rs",
        "Cargo.toml",
    ] {
        assert!(
            sandbox_denies(&p.join(exempt)).is_empty(),
            "{exempt:?} must carry no delete deny"
        );
    }
    // Protected targets keep their own (inheritable) denies and gain no extra entries.
    assert_eq!(sandbox_denies(&p.join(".git")).len(), 3);
    assert_eq!(sandbox_denies(&p.join(".git").join("hooks")).len(), 3);
    // A directory created after the attach only inherits the allow.
    mk(&p.join("src").join("made-later"));
    assert!(sandbox_denies(&p.join("src").join("made-later")).is_empty());
    // Attaching again (resume) does not add the entries twice.
    let mut journal = only_journal(&f);
    journal.status = AttachmentState::Attaching;
    f.ctx.write_journal(&journal).unwrap();
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    assert_eq!(sandbox_denies(&p.join("src")).len(), 3);

    // Detach removes them again (they are ordinary sandbox-SID entries).
    std::fs::remove_dir(p.join("src").join("made-later")).unwrap();
    let done = detach_with(&f.ctx, p).unwrap();
    assert!(done.problems.is_empty(), "{done:?}");
    assert_eq!(summary(&p.join("src")), src_before);
    for dir in ["src", r"src\inner", "sub", "node_modules"] {
        assert!(
            !summary(&p.join(dir)).iter().any(|e| is_sandbox(&e.3)),
            "{dir}"
        );
    }
}

#[test]
fn a_journal_without_the_directory_deny_flag_does_not_verify() {
    let f = fixture();
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let (manifest, entry) = (manifest_on_disk(&f), entry_of(&f));
    check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap();
    let mut journal = read_journal_file(&f.ctx.journal_path(&report.id)).unwrap();
    journal.dirs_delete_denied = false;
    f.ctx.write_journal(&journal).unwrap();
    let fault =
        check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap_err();
    assert_eq!(fault.health, AttachmentHealth::Partial);
    assert!(
        fault.message.contains("attached by an older version")
            && fault.message.contains("ww sandbox detach"),
        "{}",
        fault.message
    );
}

#[test]
fn a_journal_without_the_owner_check_flag_does_not_verify() {
    let f = fixture();
    let report = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    // A fresh attach ran the check and says so.
    assert!(only_journal(&f).owners_checked);
    let (manifest, entry) = (manifest_on_disk(&f), entry_of(&f));
    check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap();
    let mut journal = read_journal_file(&f.ctx.journal_path(&report.id)).unwrap();
    journal.owners_checked = false;
    f.ctx.write_journal(&journal).unwrap();
    let fault =
        check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap_err();
    assert_eq!(fault.health, AttachmentHealth::Partial);
    assert!(
        fault.message.contains("attached by an older version")
            && fault.message.contains("ww sandbox detach")
            && fault.message.contains("ww sandbox attach"),
        "{}",
        fault.message
    );
    // A journal from a version that never wrote the key loads with the flag off.
    let path = f.ctx.journal_path(&report.id);
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(
        value
            .as_object_mut()
            .unwrap()
            .remove("owners_checked")
            .is_some()
    );
    write_trusted(
        &path,
        &serde_json::to_vec(&value).unwrap(),
        &f.ctx.trusted_sddl,
    )
    .unwrap();
    assert!(!read_journal_file(&path).unwrap().owners_checked);
    // A resumed attach runs the check again and sets the flag.
    let mut resumed = read_journal_file(&path).unwrap();
    resumed.status = AttachmentState::Attaching;
    f.ctx.write_journal(&resumed).unwrap();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert!(only_journal(&f).owners_checked);
    check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap();
}

#[test]
fn a_repository_folder_the_sandbox_made_reaches_the_user_with_the_safe_directory_warning() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("cargo-new").join(".git"));
    let root = std::fs::canonicalize(p).unwrap();
    let journal = only_journal(&f);
    let (notes, _) = compare_and_record(
        &f.ctx.root,
        &root,
        &playing_sandbox(&f),
        &journal.id,
        &journal.deny_targets,
        &Default::default(),
    )
    .unwrap();
    let notes = notes.into_lines();
    let shown = plain(&root.join("cargo-new").join(".git"))
        .display()
        .to_string();
    let note = notes
        .iter()
        .find(|n| n.ends_with(&shown))
        .unwrap_or_else(|| panic!("{notes:?}"));
    // The warning comes before the path, so a line cut at the end keeps it.
    let before_path = note.strip_suffix(&shown).unwrap();
    assert!(
        before_path.starts_with("never add this repository folder to safe.directory")
            && before_path.contains("the sandbox made it and can still change it")
            && before_path.contains("Delete it, or clone it yourself")
            && before_path.len() < 200,
        "{note}"
    );
    // Inert and not blocking: no finding was recorded.
    assert!(read_findings(&f.ctx.root, &journal.id).is_empty());
}

fn deny_dir(path: &str) -> DenyTarget {
    DenyTarget {
        path: path.into(),
        dir: true,
        secret: false,
    }
}

fn deny_file(path: &str) -> DenyTarget {
    DenyTarget {
        dir: false,
        ..deny_dir(path)
    }
}

#[test]
fn the_attach_owner_check_refuses_what_the_sandbox_owns_and_names_it() {
    let f = fixture();
    let p = &f.project;
    let root = std::fs::canonicalize(p).unwrap();
    // The real owner plays the sandbox account: every object below is "owned by the sandbox".
    let sandbox = playing_sandbox(&f);
    mk(&p.join("x").join(".vscode"));
    std::fs::write(p.join("x").join(".npmrc"), b"x").unwrap();
    mk(&p.join("x").join("cargo-new").join(".git"));
    mk(&p.join("y"));
    std::fs::write(p.join("y").join(".git"), b"gitdir: ../z").unwrap();
    mk(&p.join("node_modules").join("pkg").join(".vscode"));
    mk(&p.join("node_modules").join("pkg").join(".werkworker"));
    std::fs::write(p.join("src").join("secret.pem"), b"k").unwrap();
    let check = |targets: &[DenyTarget]| {
        scan::check_owners_with(
            &root,
            targets,
            &sandbox,
            &scan::owner_of,
            scan::Unreadable::Refuse,
        )
    };
    let before = summary(p);
    // A folder, a file and a gitfile (a FILE named `.git`) that the sandbox owns can only be
    // deleted: the attach is refused, naming the object and the way out.
    for (target, shown) in [
        (deny_dir(r"x\.vscode"), r"x\.vscode"),
        (deny_file(r"x\.npmrc"), r"x\.npmrc"),
        (deny_file(r"y\.git"), r"y\.git"),
        (
            deny_dir(r"node_modules\pkg\.werkworker"),
            r"pkg\.werkworker",
        ),
    ] {
        let error = check(&[target]).unwrap_err();
        assert_eq!(error.code, "attach_sandbox_object", "{shown}: {error}");
        assert!(
            error.message.contains(shown)
                && error.message.contains("written by the sandbox")
                && error.message.contains("attach again")
                && error.message.contains(r#"`move "<path>" "<that folder>"`"#)
                && error.message.contains("Never take ownership")
                && !error.message.contains("takeown"),
            "{shown}: {error}"
        );
    }
    // Nothing was changed by the check.
    assert_eq!(summary(p), before);
    // A `.git` FOLDER stays inert, below a dependency tree the other names stay exempt, and a
    // secret or project entry is no table name.
    for target in [
        deny_dir(r"x\cargo-new\.git"),
        deny_dir(r"node_modules\pkg\.vscode"),
        deny_file(r"src\secret.pem"),
        deny_dir(r"x"),
    ] {
        check(std::slice::from_ref(&target)).unwrap_or_else(|e| panic!("{}: {e}", target.path));
    }
    // The inert repository folder is returned, so attach can warn about it.
    let checked = check(&[deny_dir(r"x\cargo-new\.git")]).unwrap();
    assert_eq!(checked.inert_git.len(), 1, "{checked:?}");
    assert!(
        checked.inert_git[0].ends_with(r"x\cargo-new\.git"),
        "{checked:?}"
    );
    assert!(check(&[deny_dir(r"x")]).unwrap().inert_git.is_empty());
    // A target that does not exist yet (a placeholder) has no owner to judge.
    check(&[deny_dir(".idea")]).unwrap();
    // Several objects: the first is named, the others counted.
    let error = check(&[deny_dir(r"x\.vscode"), deny_file(r"x\.npmrc")]).unwrap_err();
    assert!(error.message.contains("1 more object(s)"), "{error}");
}

#[test]
fn the_attach_owner_check_looks_inside_target_folders_of_the_user() {
    let f = fixture();
    let p = &f.project;
    let root = std::fs::canonicalize(p).unwrap();
    mk(&p.join("x").join(".vscode").join("sub"));
    std::fs::write(p.join("x").join(".vscode").join("tasks.json"), b"{}").unwrap();
    std::fs::write(
        p.join("x").join(".vscode").join("sub").join("deep.json"),
        b"{}",
    )
    .unwrap();
    mk(&p.join("x").join(".vscode").join("repo").join(".git"));
    // The folders are the user's; the files named here are the sandbox's (an unelevated test
    // cannot make objects of two owners, so the owner lookup is given).
    let sandbox_files: std::cell::RefCell<Vec<&str>> = Default::default();
    let owner = |path: &Path| -> Option<String> {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let theirs = sandbox_files.borrow().contains(&name.as_str());
        Some(if theirs {
            ACCOUNT.into()
        } else {
            f.host.clone()
        })
    };
    let run = |targets: &[DenyTarget]| {
        scan::check_owners_with(
            &root,
            targets,
            &f.ctx.sids,
            &owner,
            scan::Unreadable::Refuse,
        )
    };
    let target = [deny_dir(r"x\.vscode")];
    run(&target).unwrap();
    // A file of the sandbox inside: refused, named, with the way out.
    sandbox_files.borrow_mut().push("tasks.json");
    let error = run(&target).unwrap_err();
    assert_eq!(error.code, "attach_sandbox_object", "{error}");
    assert!(
        error.message.contains(r"x\.vscode\tasks.json")
            && error.message.contains("written by the sandbox")
            && error.message.contains("attach again"),
        "{error}"
    );
    // Deeper down too.
    sandbox_files.borrow_mut().clear();
    sandbox_files.borrow_mut().push("deep.json");
    let error = run(&target).unwrap_err();
    assert!(error.message.contains("deep.json"), "{error}");
    // A `.git` folder of the sandbox inside stays inert (neither refused nor entered).
    sandbox_files.borrow_mut().clear();
    sandbox_files.borrow_mut().push(".git");
    let checked = run(&target).unwrap();
    assert_eq!(checked.inert_git.len(), 1, "{checked:?}");
    assert!(
        checked.inert_git[0].ends_with(r"x\.vscode\repo\.git"),
        "{checked:?}"
    );
    // A target below a walked folder is covered by that walk (reported once).
    sandbox_files.borrow_mut().clear();
    sandbox_files.borrow_mut().push("deep.json");
    let error = run(&[deny_dir(r"x\.vscode\sub"), deny_dir(r"x\.vscode")]).unwrap_err();
    assert!(!error.message.contains("more object(s)"), "{error}");
}

/// A lookup that makes every object whose path has a `.vscode` component the sandbox's, and
/// every other object the user's.
fn sandbox_vscode_lookup(host: &str) -> OwnerLookup {
    let host = host.to_owned();
    Box::new(move |path: &Path| {
        let theirs = path
            .components()
            .any(|c| c.as_os_str().eq_ignore_ascii_case(".vscode"));
        Some(if theirs { ACCOUNT.into() } else { host.clone() })
    })
}

#[test]
fn a_link_inside_a_target_folder_refuses_the_attach_whoever_owns_it() {
    let f = fixture();
    let p = &f.project;
    let root = std::fs::canonicalize(p).unwrap();
    mk(&p.join("elsewhere"));
    mk(&p.join("x").join(".vscode"));
    junction(
        &p.join("x").join(".vscode").join("tasks"),
        &p.join("elsewhere"),
    );
    let target = [deny_dir(r"x\.vscode")];
    // The folder is the user's, Administrators' or another account's: the link refuses either
    // way, with its own text and the `rmdir` way out.
    for owner in [f.host.as_str(), ADMINISTRATORS_SID, OTHER] {
        let owner = owner.to_owned();
        let lookup = move |_: &Path| Some(owner.clone());
        let error = scan::check_owners_with(
            &root,
            &target,
            &f.ctx.sids,
            &lookup,
            scan::Unreadable::Refuse,
        )
        .unwrap_err();
        assert_eq!(error.code, "attach_sandbox_object", "{error}");
        let link = plain(&root.join("x").join(".vscode").join("tasks"))
            .display()
            .to_string();
        // The path is data (once, at the start); the command holds the literal placeholder, and
        // the kind comes from the junction's attributes (design 19.1).
        assert!(
            error.message.contains(&format!(
                "{link} is a link inside protected configuration. Delete the link itself: in Command Prompt run `rmdir \"<path>\"` with the path named here (this removes only the link, not what it points to). Never use `rmdir /s`, `del` on a folder link, or PowerShell `Remove-Item` on a link: these can delete what the link points to. Then attach again"
            )),
            "{error}"
        );
        assert!(
            !error.message.contains(&format!("\"{link}\"")) && !error.message.contains("`del \""),
            "no command holds the path: {error}"
        );
        assert!(!error.message.contains("written by the sandbox"), "{error}");
    }
    // A link is never inert, not even one named `.git` (a `.git` folder of the sandbox is).
    std::fs::remove_dir(p.join("x").join(".vscode").join("tasks")).unwrap();
    junction(
        &p.join("x").join(".vscode").join(".git"),
        &p.join("elsewhere"),
    );
    let user = by_host(f.host.clone());
    let error =
        scan::check_owners_with(&root, &target, &f.ctx.sids, &user, scan::Unreadable::Refuse)
            .unwrap_err();
    assert!(
        error
            .message
            .contains("is a link inside protected configuration")
            && error.message.contains(r"x\.vscode\.git"),
        "{error}"
    );
    // Nothing is refused for a folder without links.
    std::fs::remove_dir(p.join("x").join(".vscode").join(".git")).unwrap();
    scan::check_owners_with(&root, &target, &f.ctx.sids, &user, scan::Unreadable::Refuse).unwrap();
    // A target that is itself a link is skipped, as step 4 skips it ("is a link: NOT
    // protected"): no refusal here.
    std::fs::remove_dir(p.join("x").join(".vscode")).unwrap();
    junction(&p.join("x").join(".vscode"), &p.join("elsewhere"));
    scan::check_owners_with(&root, &target, &f.ctx.sids, &user, scan::Unreadable::Refuse).unwrap();
}

fn by_host(host: String) -> impl Fn(&Path) -> Option<String> {
    move |_: &Path| Some(host.clone())
}

#[test]
fn an_owner_that_cannot_be_read_has_its_own_wording_and_the_dry_run_defers_it() {
    let f = fixture();
    let p = &f.project;
    let root = std::fs::canonicalize(p).unwrap();
    mk(&p.join("x").join(".vscode"));
    std::fs::write(p.join("x").join(".vscode").join("tasks.json"), b"{}").unwrap();
    let host = f.host.clone();
    let lookup = move |path: &Path| -> Option<String> {
        (path.file_name().unwrap() != "tasks.json").then(|| host.clone())
    };
    let target = [deny_dir(r"x\.vscode")];
    let error = scan::check_owners_with(
        &root,
        &target,
        &f.ctx.sids,
        &lookup,
        scan::Unreadable::Refuse,
    )
    .unwrap_err();
    assert_eq!(error.code, "attach_sandbox_object", "{error}");
    assert!(
        error.message.contains(r"x\.vscode\tasks.json cannot be read, so werkWorker cannot check who wrote it: fix its permissions or delete it, then attach again"),
        "{error}"
    );
    assert!(!error.message.contains("written by the sandbox"), "{error}");
    // The unelevated dry run cannot tell: it reports the object, and the administrator step
    // checks again.
    let checked = scan::check_owners_with(
        &root,
        &target,
        &f.ctx.sids,
        &lookup,
        scan::Unreadable::Defer,
    )
    .unwrap();
    assert_eq!(checked.unread.len(), 1, "{checked:?}");
    assert!(
        checked.unread[0].ends_with(r"x\.vscode\tasks.json"),
        "{checked:?}"
    );
}

#[test]
fn an_attach_refused_by_the_owner_check_changes_nothing_and_names_the_object() {
    let mut f = fixture();
    mk(&f.project.join("x").join(".vscode"));
    std::fs::write(
        f.project.join("x").join(".vscode").join("tasks.json"),
        b"{}",
    )
    .unwrap();
    f.ctx.owner_lookup = Some(sandbox_vscode_lookup(&f.host));
    let p = f.project.clone();
    let (root_before, x_before, vscode_before) = (
        summary(&p),
        summary(&p.join("x")),
        summary(&p.join("x").join(".vscode")),
    );
    let manifest_before = std::fs::read(f.root.join("provisioning.json")).unwrap();
    let error = attach_with(&f.ctx, &p, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_sandbox_object", "{error}");
    assert!(error.message.contains(r"x\.vscode"), "{error}");
    assert!(error.message.contains("written by the sandbox"), "{error}");
    // Nothing was attached or recorded: same permissions, no journal, same manifest.
    assert_eq!(summary(&p), root_before);
    assert_eq!(summary(&p.join("x")), x_before);
    assert_eq!(summary(&p.join("x").join(".vscode")), vscode_before);
    let journals: Vec<_> = std::fs::read_dir(&f.ctx.root)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("attachment-"))
        .collect();
    assert!(journals.is_empty(), "{journals:?}");
    assert_eq!(
        std::fs::read(f.root.join("provisioning.json")).unwrap(),
        manifest_before
    );
    // With the real owners (the user's) the same attach works.
    f.ctx.owner_lookup = None;
    attach_with(&f.ctx, &p, &DenyList::default(), false).unwrap();
}

#[test]
fn the_dry_run_shows_the_refusal_the_attach_would_give() {
    let f = fixture();
    let p = &f.project;
    mk(&p.join("x").join(".vscode"));
    let manifest = manifest_on_disk(&f);
    let plan = |lookup: OwnerLookup| {
        let mut ctx = Context::new(
            f.ctx.root.clone(),
            SandboxSids::from_manifest(&manifest),
            Locations::default(),
            f.ctx.trusted_sddl.clone(),
        );
        ctx.owner_lookup = Some(lookup);
        plan_attachment_in(
            ctx,
            &manifest,
            &f.host,
            p,
            &DenyList::default(),
            &mut |_| {},
        )
    };
    let error = plan(sandbox_vscode_lookup(&f.host)).unwrap_err();
    assert_eq!(error.code, "attach_sandbox_object", "{error}");
    assert!(error.message.contains(r"x\.vscode"), "{error}");
    // An owner the unelevated step cannot read is not a refusal: the plan says who checks.
    let planned = plan(Box::new(|_| None)).unwrap();
    assert!(
        planned.preflight.warnings.iter().any(|w| {
            w.contains(r"x\.vscode") && w.contains("checked again by the administrator step")
        }),
        "{:?}",
        planned.preflight.warnings
    );
}

#[test]
fn an_attach_warns_about_each_repository_folder_the_sandbox_made_and_doctor_names_them() {
    let mut f = fixture();
    let p = f.project.clone();
    // The sandbox owns the `.git` folder of the project (the injected owner), which stays inert.
    let host = f.host.clone();
    f.ctx.owner_lookup = Some(Box::new(move |path: &Path| {
        let git = path.file_name().is_some_and(|n| n == ".git");
        Some(if git { ACCOUNT.into() } else { host.clone() })
    }));
    let report = attach_with(&f.ctx, &p, &DenyList::default(), false).unwrap();
    let shown = plain(&std::fs::canonicalize(&p).unwrap().join(".git"))
        .display()
        .to_string();
    let note = report
        .warnings
        .iter()
        .find(|w| w.ends_with(&shown))
        .unwrap_or_else(|| panic!("{:?}", report.warnings));
    assert!(
        note.starts_with("never add this repository folder to safe.directory"),
        "{note}"
    );
    // Doctor and status: every known `.git` target the sandbox owns, from the owner alone.
    let canonical = std::fs::canonicalize(&p).unwrap();
    let targets = only_journal(&f).deny_targets;
    assert!(known_sandbox_git_notes(&canonical, &targets, &f.ctx.sids).is_empty());
    let notes = known_sandbox_git_notes(&canonical, &targets, &playing_sandbox(&f));
    assert!(
        notes.iter().any(|n| n.ends_with(&shown)),
        "{notes:?} {shown}"
    );
}

#[test]
fn the_receipt_lists_findings_first_then_repository_notes_then_report_only_notes() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let journal = only_journal(&f);
    let root = std::fs::canonicalize(p).unwrap();
    // A repository folder the sandbox made (inert) and a bare-shaped one (report only, owned by
    // the sandbox) next to a finding.
    let as_sandbox = playing_sandbox(&f);
    mk(&p.join("cargo-new").join(".git"));
    bare_shape(&p.join("mirror"));
    mk(&p.join("loose").join(".vscode"));
    let (notes, _) = compare_and_record(
        &f.ctx.root,
        &root,
        &as_sandbox,
        &journal.id,
        &journal.deny_targets,
        &Default::default(),
    )
    .unwrap();
    let notes = notes.into_lines();
    let position = |needle: &str| notes.iter().position(|n| n.contains(needle));
    let (finding, git) = (
        position("review it with `ww sandbox review`"),
        position("safe.directory"),
    );
    let report_only = position("it does not block further runs");
    assert!(finding.is_some() && git.is_some(), "{notes:?}");
    assert!(finding < git, "{notes:?}");
    if let Some(report_only) = report_only {
        assert!(git < Some(report_only), "{notes:?}");
    }
}

fn scan_of(f: &Fixture, mode: ScanMode, limits: ScanLimits) -> Result<ScanOutcome> {
    let known = only_journal(f).deny_targets;
    scan_protected_names(
        &std::fs::canonicalize(&f.project).unwrap(),
        &f.ctx.sids,
        &known,
        mode,
        limits,
        false,
    )
}

#[test]
fn new_host_owned_repository_metadata_is_protected_at_every_depth() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    // The user clones a repository and creates editor and hook folders after the attach.
    let repo = p.join("sub").join("proj");
    mk(&repo.join(".git").join("hooks"));
    std::fs::write(repo.join(".git").join("config"), b"[core]").unwrap();
    std::fs::write(repo.join(".git").join("hooks").join("pre-commit"), b"#").unwrap();
    mk(&repo.join(".git").join("modules").join("m").join(".git"));
    mk(&p.join("a").join("b").join("c").join("d").join(".vscode"));
    mk(&p.join("tools").join(".husky"));
    mk(&p.join("x").join(".github").join("workflows"));
    std::fs::write(
        p.join("x").join(".github").join("workflows").join("ci.yml"),
        b"on:",
    )
    .unwrap();
    mk(&p.join("gf"));
    std::fs::write(p.join("gf").join(".git"), b"gitdir: ../elsewhere").unwrap();
    // Below node_modules nothing counts.
    mk(&p.join("node_modules").join("pkg").join(".git"));

    let outcome = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    let mut found = outcome.protected.clone();
    found.sort();
    assert_eq!(
        found,
        [
            r"a\b\c\d\.vscode",
            r"gf\.git",
            r"sub\proj\.git",
            r"tools\.husky",
            r"x\.github\workflows",
        ],
        "{outcome:?}"
    );
    assert!(outcome.sandbox_owned.is_empty() && outcome.foreign.is_empty());
    for dir in [
        r"sub\proj\.git",
        r"a\b\c\d\.vscode",
        r"tools\.husky",
        r"x\.github\workflows",
    ] {
        let denies = sandbox_denies(&p.join(dir));
        assert_eq!(denies.len(), 3, "{dir}: {denies:?}");
        assert!(
            denies
                .iter()
                .all(|(flags, mask)| *flags == OI | CI && *mask == DENY_WRITE_DIR),
            "{dir}: {denies:?}"
        );
    }
    // The gitfile is a file: file-style deny, not inherited.
    let gitfile = sandbox_denies(&p.join("gf").join(".git"));
    assert_eq!(gitfile.len(), 3);
    assert!(
        gitfile
            .iter()
            .all(|(f, m)| *f == 0 && *m == DENY_WRITE_FILE)
    );
    // Contents below received inherited denies.
    assert!(has(
        &summary(&repo.join(".git").join("config")),
        DENY_ACE,
        ACCOUNT
    ));
    assert!(has(
        &summary(&repo.join(".git").join("hooks").join("pre-commit")),
        DENY_ACE,
        WRITER
    ));
    // The directories above cannot be renamed or deleted.
    for ancestor in [
        "sub",
        r"sub\proj",
        "a",
        r"a\b\c\d",
        "tools",
        "x",
        r"x\.github",
        "gf",
    ] {
        let denies = sandbox_denies(&p.join(ancestor));
        assert_eq!(denies.len(), 3, "{ancestor}: {denies:?}");
        assert!(
            denies
                .iter()
                .all(|(flags, mask)| *flags == 0 && *mask == ANCESTOR_DENY),
            "{ancestor}"
        );
    }
    // Below node_modules nothing was touched.
    assert!(sandbox_denies(&p.join("node_modules").join("pkg").join(".git")).is_empty());

    // A second scan has nothing left to protect, and launch verification still passes.
    let again = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    assert!(again.protected.is_empty(), "{again:?}");
    let (manifest, entry) = (manifest_on_disk(&f), entry_of(&f));
    check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap();

    // Detach strips everything the scan added, too.
    let done = detach_with(&f.ctx, p).unwrap();
    assert!(done.problems.is_empty(), "{done:?}");
    for path in [
        r"sub\proj\.git",
        r"sub\proj\.git\config",
        r"sub\proj\.git\hooks",
        "sub",
        r"sub\proj",
        r"a\b\c\d\.vscode",
        "tools",
        r"x\.github",
        r"x\.github\workflows",
        r"gf\.git",
    ] {
        assert!(
            !summary(&p.join(path)).iter().any(|e| is_sandbox(&e.3)),
            "{path} still has sandbox entries"
        );
    }
}

#[test]
fn the_scan_does_not_follow_reparse_points() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let outside = test_cleanup::scratch_dir();
    mk(&outside.path().join(".git"));
    mk(&outside.path().join("deeper").join(".vscode"));
    let link = p.join("link");
    junction(&link, outside.path());
    // A link NAMED like protected metadata is not followed or changed either.
    mk(&p.join("proj2"));
    let named = p.join("proj2").join(".git");
    junction(&named, outside.path());
    // An ordinary link is skipped; one named like protected metadata refuses the launch (it is
    // never followed, never protected and never blessed).
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(error.message.contains(r"proj2\.git"), "{error}");
    // Report mode lists it as foreign, with where it leads.
    let report = scan_of(&f, ScanMode::Report, ScanLimits::default()).unwrap();
    assert_eq!(report.foreign, [r"proj2\.git"], "{report:?}");
    assert_eq!(report.link_targets.len(), 1, "{report:?}");
    assert!(report.protected.is_empty() && report.unprotected.is_empty());
    for untouched in [
        outside.path().join(".git"),
        outside.path().join("deeper"),
        outside.path().join("deeper").join(".vscode"),
        p.join("proj2"),
    ] {
        assert!(sandbox_denies(&untouched).is_empty(), "{untouched:?}");
    }
    std::fs::remove_dir(&named).unwrap();
    // Without the named junction the plain one is simply skipped.
    scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    std::fs::remove_dir(&link).unwrap();
}

#[test]
fn a_hard_linked_file_with_a_protected_name_refuses_the_launch() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("sub"));
    std::fs::hard_link(p.join("Cargo.toml"), p.join("sub").join(".git")).unwrap();
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe");
    assert!(error.message.contains(r"sub\.git"), "{error}");
    let report = scan_of(&f, ScanMode::Report, ScanLimits::default()).unwrap();
    assert_eq!(report.foreign, [r"sub\.git"]);
}

#[test]
fn a_new_git_folder_with_a_link_inside_is_not_blessed() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let outside = test_cleanup::scratch_dir();
    mk(&p.join("sub").join(".git").join("objects"));
    std::fs::write(p.join("sub").join(".git").join("config"), b"[core]").unwrap();
    junction(&p.join("sub").join(".git").join("hooks"), outside.path());
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(error.message.contains(r"sub\.git"), "{error}");
    // Nothing was written on the object itself, so the next scan looks again.
    assert!(sandbox_denies(&p.join("sub").join(".git")).is_empty());
    std::fs::remove_dir(p.join("sub").join(".git").join("hooks")).unwrap();
    scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    assert_eq!(sandbox_denies(&p.join("sub").join(".git")).len(), 3);
}

#[test]
fn the_limit_is_deterministic_and_the_refusal_names_the_largest_folder() {
    let limits = ScanLimits::default();
    assert_eq!(limits.entries, 1_000_000);
    assert!(
        limits.time >= std::time::Duration::from_secs(30),
        "no tight wall clock"
    );
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("target").join("debug"));
    for i in 0..30 {
        std::fs::write(p.join("target").join("debug").join(format!("f{i}")), b"x").unwrap();
    }
    let few = ScanLimits {
        entries: 20,
        ..ScanLimits::default()
    };
    let error = scan_of(&f, ScanMode::Protect, few).unwrap_err();
    assert_eq!(error.code, "attach_scan_limit");
    assert!(
        error.message.contains("`target`") && error.message.contains("largest"),
        "{error}"
    );
}

#[test]
fn a_folder_that_looks_like_a_bare_repository_is_protected_like_dot_git() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let bare = p.join("mirror.git");
    mk(&bare.join("objects"));
    mk(&bare.join("refs"));
    std::fs::write(bare.join("HEAD"), b"ref: refs/heads/main").unwrap();
    std::fs::write(bare.join("config"), b"[core]").unwrap();
    let outcome = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    assert_eq!(outcome.protected, ["mirror.git"], "{outcome:?}");
    assert_eq!(sandbox_denies(&bare).len(), 3);
    assert!(has(&summary(&bare.join("config")), DENY_ACE, ACCOUNT));
    assert!(scan::bare_repository_shaped(&bare));
    assert!(!scan::bare_repository_shaped(&p.join("src")));
}

// ---------------------------------------------------------------------------------------
// Post-run scan, findings and review
// ---------------------------------------------------------------------------------------

/// The launch scan of the whole provisioning (every attached folder).
fn pre_run(f: &Fixture, after_activity: bool) -> Result<PreRun> {
    pre_run_scan(&f.ctx.root, &manifest_on_disk(f), &f.host, after_activity)
}
fn post_run(f: &Fixture, pre: &PreRun) -> Vec<String> {
    post_run_scan(&f.ctx.root, &manifest_on_disk(f), &pre.folders)
        .unwrap()
        .into_lines()
}
/// The one scan-pending marker of the provisioning.
fn marker_of(f: &Fixture) -> PathBuf {
    f.ctx.root.join("scan-pending.json")
}
/// Whether the marker says a check after a run is owed (after a clean run it stays, closed,
/// with every folder's last known state).
fn marker_is_open(f: &Fixture) -> bool {
    std::fs::read(marker_of(f)).is_ok_and(|bytes| {
        serde_json::from_slice::<serde_json::Value>(&bytes).is_ok_and(|v| v["open"] == true)
    })
}

#[test]
fn the_post_run_scan_finds_what_a_run_made_and_blocks_the_next_launch_until_reviewed() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    // Legitimate: a repository the user cloned before the run (protected by the pre-run
    // scan) and a git dependency below node_modules that was already there.
    mk(&p.join("clone").join(".git").join("hooks"));
    mk(&p.join("node_modules").join("dep").join(".git"));
    let pre = pre_run(&f, false).unwrap();
    assert_eq!(pre.notes.len(), 1, "{pre:?}");
    assert!(pre.notes[0].starts_with("protected new configuration"));
    assert!(post_run(&f, &pre).is_empty());
    assert!(
        !f.ctx
            .root
            .join(format!("findings-{}.json", entry_of(&f).id))
            .exists()
    );

    // During the run the sandbox (by elimination: anything unprotected and unknown):
    // (i) renames a user file to a gitfile, (iv) fills a pre-existing folder with a bare
    // repository, (ii) hard-links a user file as a protected name, (iii) makes a junction,
    // and plants a new .git below node_modules.
    mk(&p.join("sub"));
    std::fs::write(p.join("sub").join(".git"), b"gitdir: ../src").unwrap();
    mk(&p.join("src").join("objects"));
    mk(&p.join("src").join("refs"));
    std::fs::write(p.join("src").join("HEAD"), b"ref: refs/heads/main").unwrap();
    mk(&p.join("hl"));
    std::fs::hard_link(p.join("Cargo.toml"), p.join("hl").join(".vscode")).unwrap();
    let outside = test_cleanup::scratch_dir();
    mk(&p.join("jl"));
    junction(&p.join("jl").join(".husky"), outside.path());
    mk(&p.join("node_modules").join("dep2").join(".git"));
    let notes = post_run(&f, &pre);
    let text = notes.join("\n");
    for needle in [
        r"sub\.git",
        r"project\src (bare",
        r"hl\.vscode",
        r"jl\.husky",
        r"dep2\.git",
    ] {
        assert!(text.contains(needle), "{needle} missing in\n{text}");
    }
    assert!(
        notes.iter().all(|n| n.contains(
            "the sandbox created repository/config metadata that your own git or editor could run"
        ) && n.contains("review it")),
        "{text}"
    );
    // Not findings: the protected clone and the baseline entry.
    assert!(
        !text.contains(r"clone\.git") && !text.contains(r"node_modules\dep\.git"),
        "{text}"
    );
    let manifest_path = f.ctx.root.join("provisioning.json");
    assert_eq!(list_findings(&manifest_path).len(), 5, "{text}");

    // The next launch is refused with the paths named, before anything is scanned or run.
    let error = pre_run(&f, false).unwrap_err();
    assert_eq!(error.code, "attach_findings_pending");
    assert!(error.message.contains("ww sandbox review"), "{error}");

    // Review: accepting a host-owned object protects it; links are only cleared.
    let gitfile = std::fs::canonicalize(p).unwrap().join("sub").join(".git");
    let done = accept_finding(&manifest_path, &gitfile).unwrap();
    assert!(done.contains("can no longer change it"), "{done}");
    assert_eq!(sandbox_denies(&p.join("sub").join(".git")).len(), 3);
    assert_eq!(list_findings(&manifest_path).len(), 4);
    assert_eq!(
        accept_finding(&manifest_path, &gitfile).unwrap_err().code,
        "review_not_found"
    );
    // Removing the links, then accepting what is left, allows the next launch.
    std::fs::remove_dir(p.join("jl").join(".husky")).unwrap();
    std::fs::remove_file(p.join("hl").join(".vscode")).unwrap();
    for finding in list_findings(&manifest_path) {
        accept_finding(&manifest_path, &finding.path).unwrap();
    }
    assert!(list_findings(&manifest_path).is_empty());
    pre_run(&f, false).unwrap();
}

#[test]
fn what_the_scan_protects_during_a_lease_is_reported_as_possibly_sandbox_written() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("clone").join(".git"));
    let pre = pre_run(&f, true).unwrap();
    assert_eq!(pre.notes.len(), 1);
    assert!(
        pre.notes[0].contains("created while the sandbox was running")
            && pre.notes[0].contains("may contain content the sandbox wrote")
            && pre.notes[0].contains(r"clone\.git"),
        "{pre:?}"
    );
    assert_eq!(sandbox_denies(&p.join("clone").join(".git")).len(), 3);
}

#[test]
fn detach_keeps_junction_targets_and_clears_the_findings_file() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("target-dir"));
    mk(&p.join("sub"));
    junction(&p.join("sub").join(".git"), &p.join("target-dir"));
    let id = entry_of(&f).id;
    write_findings(
        &f.ctx.root,
        &id,
        &[Finding {
            path: "x".into(),
            kind: "k".into(),
            owner: "you".into(),
            ..Default::default()
        }],
    )
    .unwrap();
    let done = detach_with(&f.ctx, p).unwrap();
    assert!(
        done.problems
            .iter()
            .any(|m| m.contains("target of a link named like protected configuration")),
        "{done:?}"
    );
    assert!(done.problems.iter().any(|m| m.contains(r"sub\.git")));
    assert!(!findings_path(&f.ctx.root, &id).exists());
    std::fs::remove_dir(p.join("sub").join(".git")).unwrap();
}

#[test]
fn the_scan_refuses_when_it_cannot_finish_within_its_limits() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    for i in 0..20 {
        mk(&p.join(format!("d{i}")));
    }
    let few = ScanLimits {
        entries: 5,
        ..ScanLimits::default()
    };
    let error = scan_of(&f, ScanMode::Protect, few).unwrap_err();
    assert_eq!(error.code, "attach_scan_limit", "{error}");
    let none = ScanLimits {
        time: std::time::Duration::ZERO,
        ..ScanLimits::default()
    };
    let error = scan_of(&f, ScanMode::Protect, none).unwrap_err();
    assert_eq!(error.code, "attach_scan_limit", "{error}");
    // Report mode refuses too (the caller decides what a refusal means).
    assert_eq!(
        scan_of(&f, ScanMode::Report, few).unwrap_err().code,
        "attach_scan_limit"
    );
    // The default limits cover a normal folder; node_modules is not even listed.
    mk(&p.join("node_modules"));
    for i in 0..50 {
        std::fs::write(p.join("node_modules").join(format!("f{i}")), b"x").unwrap();
    }
    let outcome = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    assert!(outcome.entries < 50, "{outcome:?}");
}

#[test]
fn metadata_owned_by_the_sandbox_is_listed_and_foreign_metadata_is_refused() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let root = std::fs::canonicalize(p).unwrap();
    mk(&p.join("sub").join(".git"));
    // The real owner of the new folder plays the sandbox account (a sandbox-created folder
    // cannot be made without elevation) while some other SID is the host.
    let mut as_sandbox = f.ctx.sids.clone();
    as_sandbox.host = OTHER.into();
    as_sandbox.account = f.host.clone();
    let known = only_journal(&f).deny_targets;
    let outcome = scan_protected_names(
        &root,
        &as_sandbox,
        &known,
        ScanMode::Protect,
        ScanLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(outcome.sandbox_owned, [r"sub\.git"], "{outcome:?}");
    assert!(outcome.protected.is_empty());
    assert!(
        sandbox_denies(&p.join("sub").join(".git")).is_empty(),
        "left as it is"
    );
    // Owned by neither the host nor the sandbox: the launch is refused and the path named.
    let mut stranger = f.ctx.sids.clone();
    stranger.host = OTHER.into();
    let error = scan_protected_names(
        &root,
        &stranger,
        &known,
        ScanMode::Protect,
        ScanLimits::default(),
        false,
    )
    .unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe");
    assert!(error.message.contains(r"sub\.git"), "{error}");
    // Report mode (detach, doctor) records instead of refusing.
    let report = scan_protected_names(
        &root,
        &stranger,
        &known,
        ScanMode::Report,
        ScanLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(report.foreign, [r"sub\.git"]);
}

#[test]
fn report_mode_changes_nothing_and_detach_reports_unprotected_host_metadata() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("later").join(".git"));
    let report = scan_of(&f, ScanMode::Report, ScanLimits::default()).unwrap();
    assert_eq!(report.unprotected, [r"later\.git"], "{report:?}");
    assert!(report.protected.is_empty());
    assert!(sandbox_denies(&p.join("later").join(".git")).is_empty());
    assert!(sandbox_denies(&p.join("later")).is_empty());

    let done = detach_with(&f.ctx, p).unwrap();
    assert_eq!(done.unprotected_metadata, [r"later\.git"], "{done:?}");
    assert!(
        done.problems
            .iter()
            .any(|m| m.contains(r"later\.git") && m.contains("review")),
        "{done:?}"
    );
    assert!(done.journal_removed);
}

#[test]
fn launch_verification_notices_a_lost_rename_protection_on_the_root() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let (manifest, entry) = (manifest_on_disk(&f), entry_of(&f));
    check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap();
    drop_denies(&f.project, |_| None);
    let fault =
        check_attachment(&f.ctx.root, &manifest, &entry, &f.host, &mut Vec::new()).unwrap_err();
    assert_eq!(fault.health, AttachmentHealth::Partial, "{}", fault.message);
    assert!(fault.message.contains("ww sandbox detach"));
}

// ---------------------------------------------------------------------------------------
// Host-side defence: project settings the sandbox could have written
// ---------------------------------------------------------------------------------------

const ADMINS: &str = "S-1-5-32-544";
const SYSTEM_SID: &str = "S-1-5-18";

fn attached_sids(f: &Fixture) -> SandboxSids {
    f.ctx.sids.clone()
}

#[test]
fn project_settings_are_read_from_a_werkworker_the_user_administrators_or_system_own() {
    assert!(trusted_owner("S-1-5-21-1-2-3-1000", "S-1-5-21-1-2-3-1000"));
    assert!(
        trusted_owner(ADMINS, "S-1-5-21-1-2-3-1000"),
        "elevated shell"
    );
    assert!(trusted_owner(SYSTEM_SID, "S-1-5-21-1-2-3-1000"));
    assert!(!trusted_owner(OTHER, "S-1-5-21-1-2-3-1000"));
    assert!(!trusted_owner(ACCOUNT, "S-1-5-21-1-2-3-1000"));

    let f = fixture();
    let p = &f.project;
    // No folder, or the user's own files: fine.
    project_metadata_trusted_for(p, &f.host, &AttachedState::No).unwrap();
    mk(&p.join(".werkworker"));
    std::fs::write(p.join(".werkworker").join("werk-config.json"), b"{}").unwrap();
    project_metadata_trusted_for(p, &f.host, &AttachedState::No).unwrap();
    // Owned by an account werkWorker cannot place: refused, naming the object and its owner
    // by label (not the raw SID), and leading with deleting it unless the user made it.
    let error = project_metadata_trusted_for(p, OTHER, &AttachedState::No).unwrap_err();
    assert_eq!(error.code, "project_untrusted", "{error}");
    assert!(
        error.message.contains(".werkworker") && error.message.contains("owned by"),
        "{error}"
    );
    assert!(!error.message.contains(&f.host), "no raw SID: {error}");
    let text = error.message.to_lowercase();
    let delete = text
        .find("if you did not create it yourself, delete it")
        .expect("delete first");
    assert!(
        text.find("takeown").is_none_or(|takeown| delete < takeown),
        "{error}"
    );
    // A link in the way is refused.
    let outside = test_cleanup::scratch_dir();
    std::fs::remove_dir_all(p.join(".werkworker")).unwrap();
    junction(&p.join(".werkworker"), outside.path());
    assert_eq!(
        project_metadata_trusted_for(p, &f.host, &AttachedState::No)
            .unwrap_err()
            .code,
        "project_untrusted"
    );
    std::fs::remove_dir(p.join(".werkworker")).unwrap();
}

#[test]
fn inside_an_attached_folder_the_werkworker_folder_must_carry_the_sandbox_deny() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let sids = attached_sids(&f);
    // The placeholder attach made is the user's and denied.
    project_metadata_trusted_for(p, &f.host, &AttachedState::Yes(sids.clone())).unwrap();
    std::fs::write(p.join(".werkworker").join("werk-config.json"), b"{}").unwrap();
    project_metadata_trusted_for(p, &f.host, &AttachedState::Yes(sids.clone())).unwrap();
    // Without the explicit deny the folder could have been written by the payload.
    drop_denies(&p.join(".werkworker"), |_| None);
    let error =
        project_metadata_trusted_for(p, &f.host, &AttachedState::Yes(sids.clone())).unwrap_err();
    assert_eq!(error.code, "project_untrusted");
    assert!(error.message.contains("lacks the sandbox deny"), "{error}");
    assert!(error.message.contains("ww sandbox detach"), "{error}");
    assert!(!error.message.to_lowercase().contains("delete"), "{error}");
    // Not an attachment (no manifest entry): the deny is not required.
    project_metadata_trusted_for(p, &f.host, &AttachedState::No).unwrap();
}

// ---------------------------------------------------------------------------------------
// Review R3 round 2
// ---------------------------------------------------------------------------------------

fn bare_shape(dir: &Path) {
    mk(&dir.join("objects"));
    mk(&dir.join("refs"));
    std::fs::write(dir.join("HEAD"), b"ref: refs/heads/main").unwrap();
}

#[test]
fn the_attached_root_itself_is_judged_for_the_bare_repository_shape() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    // The sandbox writes HEAD/objects/refs/config at the root: git skips the empty .git
    // placeholder and opens the root as a bare repository.
    bare_shape(p);
    std::fs::write(p.join("config"), b"[core]").unwrap();
    let notes = post_run(&f, &pre);
    assert!(
        notes.iter().any(|n| n.contains("bare git repository")),
        "{notes:?}"
    );
    let manifest_path = f.ctx.root.join("provisioning.json");
    let listed = list_findings(&manifest_path);
    let root = std::fs::canonicalize(p).unwrap();
    assert!(
        listed.iter().any(|i| norm(&i.path) == norm(&root)),
        "{listed:?}"
    );
    // The next launch is refused, and so is a pre-run scan that finds the root shaped.
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
    // Accepting "." while the folder still looks like a repository is refused (the next launch
    // would only refuse again); the finding stays.
    let error = accept_finding(&manifest_path, &root).unwrap_err();
    assert_eq!(error.code, "review_unresolved", "{error}");
    assert!(error.message.contains("HEAD"), "{error}");
    assert_eq!(list_findings(&manifest_path).len(), 1);
    // Still shaped: the pre-run scan itself refuses to bless or run in such a root.
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(error.message.contains("attached folder itself"), "{error}");
    // Once it is removed, accepting "." by the folder's own path (no trailing `\.`) only clears.
    std::fs::remove_file(p.join("HEAD")).unwrap();
    std::fs::remove_file(p.join("config")).unwrap();
    std::fs::remove_dir(p.join("objects")).unwrap();
    std::fs::remove_dir(p.join("refs")).unwrap();
    accept_finding(&manifest_path, &root).unwrap();
    assert!(list_findings(&manifest_path).is_empty());
    assert_eq!(
        sandbox_denies(p)
            .iter()
            .filter(|(_, m)| *m != DELETE_RIGHT)
            .count(),
        0
    );
    pre_run(&f, false).unwrap();
}

#[test]
fn link_members_count_toward_the_bare_shape_and_are_findings() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    let outside = test_cleanup::scratch_dir();
    mk(&p.join("sub").join("refs"));
    std::fs::write(p.join("sub").join("HEAD"), b"ref: refs/heads/x").unwrap();
    junction(&p.join("sub").join("objects"), outside.path());
    assert!(scan::bare_repository_shaped(&p.join("sub")));
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(error.message.contains("sub"), "{error}");
    let text = post_run(&f, &pre).join("\n");
    assert!(text.contains(r"sub\objects"), "the link member: {text}");
    assert!(text.contains("link"), "{text}");
    std::fs::remove_dir(p.join("sub").join("objects")).unwrap();
}

#[test]
fn sandbox_owned_table_names_block_except_git_folders_shapes_and_dependency_trees() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    // `cargo new` makes a .git folder: inert. The table names below block the next launch.
    mk(&p.join("cargo-new").join(".git"));
    mk(&p.join("x").join(".vscode"));
    mk(&p.join("y").join(".github").join("workflows"));
    mk(&p.join("z"));
    std::fs::write(p.join("z").join(".npmrc"), b"registry=x").unwrap();
    mk(&p.join("w").join(".cargo"));
    std::fs::write(p.join("w").join(".cargo").join("config.toml"), b"[build]").unwrap();
    mk(&p.join("v").join(".idea"));
    // Below dependency trees (any case) nothing changes: reported, never blocking.
    mk(&p.join("node_modules").join("pkg").join(".vscode"));
    mk(&p
        .join("venv")
        .join("Lib")
        .join("Site-Packages")
        .join("pkg")
        .join(".idea"));
    mk(&p
        .join("venv")
        .join("Lib")
        .join("dist-packages")
        .join("pkg")
        .join(".github")
        .join("workflows"));
    // A bare-repository shape is no table name: reported only.
    bare_shape(&p.join("mirror"));
    // The real owner plays the sandbox account.
    let mut as_sandbox = f.ctx.sids.clone();
    as_sandbox.host = OTHER.into();
    as_sandbox.account = f.host.clone();
    let root = std::fs::canonicalize(p).unwrap();
    let known = only_journal(&f).deny_targets;
    let none = Default::default();
    let result =
        scan::post_run_scan(&root, &as_sandbox, &known, &none, ScanLimits::default()).unwrap();
    let mut blocking: Vec<&str> = result.findings.iter().map(|f| f.path.as_str()).collect();
    blocking.sort();
    assert_eq!(
        blocking,
        [
            r"v\.idea",
            r"w\.cargo\config.toml",
            r"x\.vscode",
            r"y\.github\workflows",
            r"z\.npmrc"
        ],
        "{result:?}"
    );
    assert_eq!(result.sandbox_git, [r"cargo-new\.git"]);
    let mut reported: Vec<&str> = result.report_only.iter().map(|(p, _)| p.as_str()).collect();
    reported.sort();
    assert_eq!(
        reported,
        [
            r"mirror",
            r"node_modules\pkg\.vscode",
            r"venv\Lib\Site-Packages\pkg\.idea",
            r"venv\Lib\dist-packages\pkg\.github\workflows",
        ],
        "{result:?}"
    );
    // A check that cannot finish blocks like a finding.
    let limited = ScanLimits {
        entries: 3,
        ..ScanLimits::default()
    };
    assert!(scan::post_run_scan(&root, &f.ctx.sids, &known, &none, limited).is_err());
}

#[test]
fn table_files_are_protected_when_they_exist_get_no_placeholder_and_follow_the_dependency_rule() {
    let f = fixture();
    let p = &f.project;
    std::fs::write(p.join(".npmrc"), b"registry=x").unwrap();
    std::fs::write(p.join(".pre-commit-config.yaml"), b"repos: []").unwrap();
    mk(&p.join("sub").join(".cargo"));
    std::fs::write(p.join("sub").join(".cargo").join("config.toml"), b"[build]").unwrap();
    std::fs::write(p.join("rust-toolchain.toml"), b"[toolchain]").unwrap();
    // Templates are no secrets; other `.env*` files are.
    std::fs::write(p.join(".env.example"), b"A=").unwrap();
    std::fs::write(p.join(".env.local"), b"A=1").unwrap();
    // Dependency trees of any spelling: nested names are exempt, secrets still apply.
    mk(&p.join("venv").join("Lib").join("SITE-PACKAGES").join("pkg"));
    for name in [".npmrc", ".pnpmfile.cjs"] {
        std::fs::write(
            p.join("venv")
                .join("Lib")
                .join("SITE-PACKAGES")
                .join("pkg")
                .join(name),
            b"x",
        )
        .unwrap();
    }
    mk(&p
        .join("venv")
        .join("Lib")
        .join("SITE-PACKAGES")
        .join("pkg")
        .join(".github")
        .join("workflows"));
    std::fs::write(
        p.join("venv")
            .join("Lib")
            .join("SITE-PACKAGES")
            .join("pkg")
            .join("cacert.pem"),
        b"x",
    )
    .unwrap();
    let pre = preflight_tree(p, &DenyList::default(), &mut |_| {}).unwrap();
    let targets: Vec<(&str, bool, bool)> = pre
        .deny
        .iter()
        .map(|t| (t.path.as_str(), t.dir, t.secret))
        .collect();
    for wanted in [
        (".npmrc", false, false),
        (".pre-commit-config.yaml", false, false),
        (r"sub\.cargo\config.toml", false, false),
        ("rust-toolchain.toml", false, false),
        (".env.local", false, true),
        (r"venv\Lib\SITE-PACKAGES\pkg\cacert.pem", false, true),
    ] {
        assert!(targets.contains(&wanted), "{wanted:?} missing: {targets:?}");
    }
    assert!(
        !targets.iter().any(|t| t.0 == ".env.example"),
        "{targets:?}"
    );
    assert!(
        !targets
            .iter()
            .any(|t| t.0.contains("SITE-PACKAGES") && !t.0.ends_with("cacert.pem")),
        "nothing by name below a dependency tree: {targets:?}"
    );
    // Only folder entries get placeholders; no file entry and no `.cargo` folder is made.
    for name in pre.to_create.iter() {
        assert!(
            crate::protected_paths::builtin_entry_ending(name)
                == Some(crate::protected_paths::EntryKind::Dir),
            "{name} is no folder entry: {:?}",
            pre.to_create
        );
    }
    assert!(
        !pre.to_create.iter().any(|d| d.contains(".cargo")),
        "{pre:?}"
    );
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    for file in [
        ".npmrc",
        ".pre-commit-config.yaml",
        "rust-toolchain.toml",
        r"sub\.cargo\config.toml",
    ] {
        assert_eq!(sandbox_denies(&p.join(file)).len(), 3, "{file}");
    }
    assert!(sandbox_denies(&p.join(".env.example")).is_empty());
    for absent in [
        ".yarnrc",
        ".yarnrc.yml",
        ".pnpmfile.cjs",
        "rust-toolchain",
        ".cargo",
    ] {
        assert!(!p.join(absent).exists(), "{absent} must not be created");
    }
    // The file entries need no ancestor placeholder, and detach leaves them as they were.
    detach_with(&f.ctx, p).unwrap();
    assert!(sandbox_denies(&p.join(".npmrc")).is_empty());
    assert!(p.join(".npmrc").is_file());
}

#[test]
fn a_new_table_name_or_link_is_judged_at_the_next_start_of_an_existing_attachment() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    // The user adds a file entry after the attach: the pre-run scan protects it (user-owned).
    std::fs::write(p.join(".npmrc"), b"registry=x").unwrap();
    let outcome = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    assert!(
        outcome.protected.contains(&".npmrc".to_string()),
        "{outcome:?}"
    );
    assert_eq!(sandbox_denies(&p.join(".npmrc")).len(), 3);
    // A link named like a new entry refuses the start until it is removed.
    let outside = test_cleanup::scratch_dir();
    mk(&p.join("sub"));
    junction(&p.join("sub").join(".idea"), outside.path());
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(error.message.contains(r"sub\.idea"), "{error}");
    std::fs::remove_dir(p.join("sub").join(".idea")).unwrap();
    scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    // The same for a link named like a file entry.
    std::fs::write(outside.path().join("target"), b"x").unwrap();
    junction(&p.join("sub").join(".npmrc"), outside.path());
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(error.message.contains(r"sub\.npmrc"), "{error}");
    std::fs::remove_dir(p.join("sub").join(".npmrc")).unwrap();
}

#[test]
fn an_attachment_inside_protected_data_is_refused_with_the_codes_of_the_other_platforms() {
    let f = fixture();
    let parent = f.project.with_file_name("inside");
    for (folder, code) in [
        (".vscode", "sandbox_scan_unsafe"),
        (".IDEA", "sandbox_scan_unsafe"),
        (".git", "sandbox_scan_unsafe"),
        (".werkworker", "sandbox_workspace_holds_ww_state"),
    ] {
        let dir = parent.join(folder).join("app");
        mk(&dir);
        let error = prepare_target(&f.ctx, &dir).err().unwrap();
        assert_eq!(error.code, code, "{folder}: {error}");
    }
    // The last component of a multi-component entry counts as well.
    let dir = parent.join(".github");
    mk(&dir);
    assert_eq!(
        prepare_target(&f.ctx, &dir).err().unwrap().code,
        "sandbox_scan_unsafe"
    );
    // werkWorker's own folders are `sandbox_workspace_holds_ww_state`, existing or not.
    for hard in crate::protected_paths::user_hard_dirs() {
        assert_eq!(
            check_not_inside_protected(&hard.join("workspace"))
                .unwrap_err()
                .code,
            "sandbox_workspace_holds_ww_state",
            "{}",
            hard.display()
        );
    }
    // Neighbours with similar names stay attachable.
    let ok = parent.join(".cargo-home").join("app");
    mk(&ok);
    assert!(prepare_target(&f.ctx, &ok).is_ok());
}

// ---------------------------------------------------------------------------------------
// Fix round P5a: the findings of the review of T5 (design 18)
// ---------------------------------------------------------------------------------------

/// Paths (relative) of the findings a post-run scan returned, sorted.
fn finding_paths(result: &scan::PostRun) -> Vec<String> {
    let mut paths: Vec<String> = result.findings.iter().map(|f| f.path.clone()).collect();
    paths.sort();
    paths
}

#[test]
fn a_link_named_like_the_first_part_of_an_entry_refuses_the_start_and_keeps_its_target() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    // The attack of review I-1: `x\config.toml` plus a junction `.cargo` -> `x`.
    mk(&p.join("sub").join("x"));
    std::fs::write(p.join("sub").join("x").join("config.toml"), b"[build]").unwrap();
    junction(&p.join("sub").join(".cargo"), &p.join("sub").join("x"));
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(error.message.contains(r"sub\.cargo"), "{error}");
    // Report mode (detach, doctor): listed, and its target stays owned by the sandbox.
    let report = scan_of(&f, ScanMode::Report, ScanLimits::default()).unwrap();
    assert_eq!(report.foreign, [r"sub\.cargo"], "{report:?}");
    let target = norm(&std::fs::canonicalize(p.join("sub").join("x")).unwrap());
    assert!(
        report.link_targets.iter().any(|t| norm(t) == target),
        "{report:?}"
    );
    std::fs::remove_dir(p.join("sub").join(".cargo")).unwrap();
    scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    // The first part of `.github\workflows` counts too, in any spelling the fold equates.
    for name in [".github", ".GITHUB", ".g\u{131}thub"] {
        junction(&p.join("sub").join(name), &p.join("sub").join("x"));
        let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
        assert_eq!(error.code, "attach_metadata_unsafe", "{name}: {error}");
        std::fs::remove_dir(p.join("sub").join(name)).unwrap();
    }
    // A name that is no first part is no concern, and a link below a dependency tree is not
    // judged (it only enters the baseline).
    junction(&p.join("sub").join(".cargo-home"), &p.join("sub").join("x"));
    mk(&p.join("node_modules").join("pkg"));
    junction(
        &p.join("node_modules").join("pkg").join(".cargo"),
        &p.join("sub").join("x"),
    );
    let root = std::fs::canonicalize(p).unwrap();
    let known = only_journal(&f).deny_targets;
    let deep = scan_protected_names(
        &root,
        &f.ctx.sids,
        &known,
        ScanMode::Protect,
        ScanLimits::default(),
        true,
    )
    .unwrap();
    assert!(deep.refusals.is_empty(), "{deep:?}");
    assert!(
        deep.baseline.contains_key(r"node_modules\pkg\.cargo"),
        "{deep:?}"
    );
    std::fs::remove_dir(p.join("sub").join(".cargo-home")).unwrap();
    std::fs::remove_dir(p.join("node_modules").join("pkg").join(".cargo")).unwrap();
}

#[test]
fn a_junction_named_like_the_first_part_of_an_entry_made_during_a_run_is_a_finding() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("node_modules").join("pkg"));
    let pre = pre_run(&f, false).unwrap();
    mk(&p.join("sub").join("x"));
    junction(&p.join("sub").join(".github"), &p.join("sub").join("x"));
    junction(&p.join("sub").join(".cargo"), &p.join("sub").join("x"));
    junction(
        &p.join("node_modules").join("pkg").join(".github"),
        &p.join("sub").join("x"),
    );
    let root = std::fs::canonicalize(p).unwrap();
    let known = only_journal(&f).deny_targets;
    let baseline = pre.folders[0].baseline.clone();
    let result =
        scan::post_run_scan(&root, &f.ctx.sids, &known, &baseline, ScanLimits::default()).unwrap();
    assert_eq!(
        finding_paths(&result),
        [r"sub\.cargo", r"sub\.github"],
        "{result:?}"
    );
    assert!(
        result
            .findings
            .iter()
            .all(|f| f.kind == "link named like protected configuration"),
        "{result:?}"
    );
    // A link below a dependency tree is not judged.
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.path.contains("node_modules"))
    );
    for link in [
        p.join("sub").join(".github"),
        p.join("sub").join(".cargo"),
        p.join("node_modules").join("pkg").join(".github"),
    ] {
        std::fs::remove_dir(link).unwrap();
    }
}

#[test]
fn detach_keeps_a_link_named_like_the_first_part_of_an_entry_and_its_target() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("target-dir"));
    mk(&p.join("sub"));
    junction(&p.join("sub").join(".cargo"), &p.join("target-dir"));
    let done = detach_with(&f.ctx, p).unwrap();
    assert!(
        done.problems
            .iter()
            .any(|m| m.contains("target of a link named like protected configuration")),
        "{done:?}"
    );
    assert!(done.problems.iter().any(|m| m.contains(r"sub\.cargo")));
    // The decision for the link itself is the one for the table names.
    assert!(arming_link(Path::new(r"sub\.cargo")));
    assert!(arming_link(Path::new(r"sub\.GitHub")));
    assert!(arming_link(Path::new(r"sub\.vscode")));
    assert!(!arming_link(Path::new(r"sub\.cargo-home")));
    assert!(!arming_path(Path::new(r"sub\.cargo")));
    std::fs::remove_dir(p.join("sub").join(".cargo")).unwrap();
}

/// The manifest as the user sees it with the real user playing the sandbox account: objects
/// the test makes are then "owned by the sandbox" (an unelevated test cannot make real ones).
fn manifest_playing_sandbox(f: &Fixture) -> ProvisionManifest {
    let mut m = manifest_on_disk(f);
    m.host_sid = OTHER.into();
    m.user_sid = f.host.clone();
    m
}

fn finding_at(relative: &str) -> Finding {
    Finding {
        path: relative.into(),
        kind: "protected configuration".into(),
        owner: "the sandbox".into(),
        ..Default::default()
    }
}

#[test]
fn accepting_an_object_with_a_table_name_that_the_sandbox_owns_is_refused_until_it_is_deleted() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let m = manifest_playing_sandbox(&f);
    let entry = m.attachments[0].clone();
    let try_accept =
        |relative: &str| retry_protection(&f.ctx.root, &m, &entry, &f.host, &finding_at(relative));
    mk(&p.join("sub"));
    std::fs::write(p.join("sub").join(".npmrc"), b"node-options=x").unwrap();
    mk(&p.join("sub").join(".vscode"));
    std::fs::write(p.join("sub").join(".git"), b"gitdir: ../x").unwrap();
    mk(&p.join("sub").join("cargo-new").join(".git"));
    mk(&p.join("node_modules").join("pkg"));
    std::fs::write(p.join("node_modules").join("pkg").join(".npmrc"), b"x").unwrap();
    mk(&p.join("node_modules").join("pkg").join(".werkworker"));
    // A file, a folder and a gitfile (a FILE named `.git`) can only be deleted.
    for (relative, command) in [
        (r"sub\.npmrc", "del"),
        (r"sub\.vscode", "rmdir /s /q"),
        (r"sub\.git", "del"),
        (r"node_modules\pkg\.werkworker", "rmdir /s /q"),
    ] {
        let error = try_accept(relative).unwrap_err();
        assert_eq!(error.code, "review_unresolved", "{relative}: {error}");
        assert!(
            error.message.contains("written by the sandbox")
                && error.message.contains(command)
                && error.message.contains("Recreate it yourself")
                && error.message.contains("accept again")
                // The way out of design 18.9: move it, never take ownership, never use it.
                && error.message.contains(r#"`move "<path>" "<that folder>"`"#)
                && error.message.contains("Never take ownership of it or of anything inside it")
                && !error.message.contains("takeown")
                && error.message.contains("never use its content"),
            "{relative}: {error}"
        );
    }
    // A `.git` FOLDER stays inert; below a dependency tree the other names stay exempt.
    for relative in [r"sub\cargo-new\.git", r"node_modules\pkg\.npmrc"] {
        let done = try_accept(relative).unwrap();
        if relative.ends_with(".git") {
            assert!(
                done.contains("git does not open a repository folder"),
                "{relative}: {done}"
            );
        } else {
            // Exempt below a dependency tree: nothing to say, as for the `Other` owner.
            assert!(done.is_empty(), "{relative}: {done}");
        }
    }
    // End to end: the finding stays while the object is there, and an object that is gone
    // accepts as before.
    write_trusted(
        &f.ctx.root.join("provisioning.json"),
        &serde_json::to_vec_pretty(&m).unwrap(),
        &f.ctx.trusted_sddl,
    )
    .unwrap();
    let id = entry.id.clone();
    write_findings(
        &f.ctx.root,
        &id,
        &[finding_at(r"sub\.npmrc"), finding_at(r"sub\gone\.npmrc")],
    )
    .unwrap();
    let manifest_path = f.ctx.root.join("provisioning.json");
    let root = std::fs::canonicalize(p).unwrap();
    let error = accept_finding(&manifest_path, &root.join("sub").join(".npmrc")).unwrap_err();
    assert_eq!(error.code, "review_unresolved", "{error}");
    assert_eq!(list_findings(&manifest_path).len(), 1);
    std::fs::remove_file(p.join("sub").join(".npmrc")).unwrap();
    assert!(list_findings(&manifest_path).is_empty());
}

#[test]
fn a_start_is_refused_while_the_sandbox_owns_an_object_with_a_table_name() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let root = std::fs::canonicalize(p).unwrap();
    let known = only_journal(&f).deny_targets;
    let sandbox = playing_sandbox(&f);
    let scan = |mode, deep| {
        scan_protected_names(&root, &sandbox, &known, mode, ScanLimits::default(), deep)
    };
    // Inert or exempt: a `.git` folder, a bare shape, names below dependency trees.
    mk(&p.join("cargo-new").join(".git"));
    bare_shape(&p.join("mirror"));
    mk(&p.join("node_modules").join("pkg").join(".vscode"));
    std::fs::write(p.join("node_modules").join("pkg").join(".npmrc"), b"x").unwrap();
    let ok = scan(ScanMode::Protect, true).unwrap();
    assert!(ok.refusals.is_empty(), "{ok:?}");
    // A `.vscode` the sandbox made refuses every start, with the way out.
    mk(&p.join("x").join(".vscode"));
    let error = scan(ScanMode::Protect, false).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(
        error.message.contains(r"x\.vscode")
            && error.message.contains("written by the sandbox")
            && error.message.contains("rmdir /s /q")
            && error.message.contains("del")
            && error.message.contains("start again")
            // A recreated object is accepted first: the finding stays while the path exists.
            && error.message.contains("recreated it, accept it first with `ww sandbox review --accept-id <id>`")
            && error.message.contains(r#"`move "<path>" "<that folder>"`"#)
            && !error.message.contains("takeown"),
        "{error}"
    );
    let outcome = scan::scan_recording(
        &root,
        &sandbox,
        &known,
        ScanMode::Protect,
        ScanLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(outcome.refusals.len(), 1, "{outcome:?}");
    assert_eq!(outcome.refusals[0].finding.path, r"x\.vscode");
    assert_eq!(outcome.refusals[0].finding.owner, "the sandbox");
    // Report mode only lists it.
    let report = scan(ScanMode::Report, false).unwrap();
    assert!(
        report.refusals.is_empty() && report.foreign.is_empty(),
        "{report:?}"
    );
    assert!(
        report.sandbox_owned.contains(&r"x\.vscode".to_string()),
        "{report:?}"
    );
    // A file entry and a gitfile too; deleting them ends the refusal.
    std::fs::remove_dir(p.join("x").join(".vscode")).unwrap();
    std::fs::write(p.join("x").join(".npmrc"), b"x").unwrap();
    assert!(scan(ScanMode::Protect, false).is_err());
    std::fs::remove_file(p.join("x").join(".npmrc")).unwrap();
    std::fs::write(p.join("x").join(".git"), b"gitdir: ../cargo-new").unwrap();
    assert!(scan(ScanMode::Protect, false).is_err());
    std::fs::remove_file(p.join("x").join(".git")).unwrap();
    assert!(scan(ScanMode::Protect, false).unwrap().refusals.is_empty());
}

#[test]
fn werkworker_is_protected_below_dependency_trees_for_the_user_and_refused_for_the_sandbox() {
    let f = fixture();
    let p = &f.project;
    let pkg = p.join("node_modules").join("pkg");
    mk(&pkg.join(".werkworker"));
    std::fs::write(pkg.join(".werkworker").join("werk-config.json"), b"{}").unwrap();
    mk(&pkg.join(".vscode"));
    let pre = preflight_tree(p, &DenyList::default(), &mut |_| {}).unwrap();
    let paths: Vec<&str> = pre.deny.iter().map(|t| t.path.as_str()).collect();
    assert!(
        paths.contains(&r"node_modules\pkg\.werkworker"),
        "{paths:?}"
    );
    assert!(
        !paths.contains(&r"node_modules\pkg\.vscode"),
        "the other names stay exempt (the root placeholder `.vscode` is always a target): {paths:?}"
    );
    assert!(!exempt_below_tree(true, r"node_modules\pkg\.WerkWorker"));
    assert!(exempt_below_tree(true, r"node_modules\pkg\.vscode"));
    assert!(!exempt_below_tree(false, r"src\.vscode"));
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    // Read and write are denied for the sandbox, as outside a dependency tree.
    let wanted = DENY_WRITE_DIR | DENY_READ;
    let denies = sandbox_denies(&pkg.join(".werkworker"));
    assert_eq!(denies.len(), 3, "{denies:?}");
    for (_, mask) in denies {
        assert_eq!(mask & wanted, wanted);
    }
    assert!(sandbox_denies(&pkg.join(".vscode")).is_empty());
    assert!(
        only_journal(&f)
            .deny_targets
            .iter()
            .any(|t| t.path == r"node_modules\pkg\.werkworker" && t.dir && t.secret)
    );
    // A `.werkworker` the sandbox owns below the tree refuses the start; the user's does not.
    let root = std::fs::canonicalize(p).unwrap();
    let known = only_journal(&f).deny_targets;
    let sandbox = playing_sandbox(&f);
    mk(&p.join("node_modules").join("other").join(".werkworker"));
    mk(&p.join("node_modules").join("other").join(".vscode"));
    let error = scan_protected_names(
        &root,
        &sandbox,
        &known,
        ScanMode::Protect,
        ScanLimits::default(),
        true,
    )
    .unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(
        error.message.contains(r"other\.werkworker") && !error.message.contains(".vscode"),
        "{error}"
    );
    // During a run: sandbox-made `.werkworker` below the tree blocks, `.vscode` is only listed.
    let none = Default::default();
    let result =
        scan::post_run_scan(&root, &sandbox, &known, &none, ScanLimits::default()).unwrap();
    assert_eq!(
        finding_paths(&result),
        [r"node_modules\other\.werkworker"],
        "{result:?}"
    );
    assert!(
        result
            .report_only
            .iter()
            .any(|(path, _)| path == r"node_modules\other\.vscode"),
        "{result:?}"
    );
}

#[test]
fn an_entry_behind_a_link_gets_no_access_entry_and_nothing_outside_the_folder_changes() {
    let f = fixture();
    let p = &f.project;
    let outside = test_cleanup::scratch_dir();
    std::fs::write(outside.path().join("config.toml"), b"[build]").unwrap();
    std::fs::write(outside.path().join("extra"), b"x").unwrap();
    junction(&p.join(".cargo"), outside.path());
    let before = descriptor(&outside.path().join("config.toml"));
    // The shared helper: parents are checked, the last component is not (unless asked).
    assert_eq!(
        link_in_path(p, r".cargo\config.toml", false),
        PathLink::Link
    );
    assert_eq!(link_in_path(p, ".cargo", false), PathLink::Clear);
    assert_eq!(link_in_path(p, ".cargo", true), PathLink::Link);
    assert_eq!(link_in_path(p, r"src\main.rs", true), PathLink::Clear);
    assert_eq!(link_in_path(p, r"missing\x", true), PathLink::Clear);
    // A component that fails with something other than NotFound cannot be checked (a NUL in a
    // name is refused by std before the system call, whatever the system).
    assert_eq!(link_in_path(p, "a\0b\\x", true), PathLink::Unchecked);
    // Built-in and project-defined entries alike: warned about, never resolved.
    let deny = DenyList::parse_extension(".cargo\\extra\n").unwrap();
    let pre = preflight_tree(p, &deny, &mut |_| {}).unwrap();
    for entry in [r".cargo\config.toml", r".cargo\extra"] {
        assert!(
            pre.warnings
                .iter()
                .any(|w| w.starts_with(entry) && w.contains("lies behind a link: NOT protected")),
            "{entry}: {:?}",
            pre.warnings
        );
        assert!(!pre.deny.iter().any(|t| t.path == entry), "{:?}", pre.deny);
    }
    let report = attach_with(&f.ctx, p, &deny, false).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("lies behind a link")),
        "{:?}",
        report.warnings
    );
    assert_eq!(descriptor(&outside.path().join("config.toml")), before);
    assert!(sandbox_denies(&outside.path().join("config.toml")).is_empty());
    assert!(sandbox_denies(&outside.path().join("extra")).is_empty());
    assert!(
        only_journal(&f)
            .deny_targets
            .iter()
            .all(|t| !t.path.starts_with(".cargo")),
        "{:?}",
        only_journal(&f).deny_targets
    );
    // The launch check still opens entries without a link and refuses one behind a link.
    let canonical = std::fs::canonicalize(p).unwrap();
    assert!(open_below(&canonical, ".git").unwrap().is_some());
    assert!(open_below(&canonical, "nothing\\here").unwrap().is_none());
    assert!(
        open_below(&canonical, r".cargo\config.toml")
            .err()
            .is_some_and(|fault| fault.message.contains("is now a link"))
    );
    std::fs::remove_dir(p.join(".cargo")).unwrap();
}

#[test]
fn built_in_names_in_their_folded_spellings_are_protected_like_the_ascii_ones() {
    let f = fixture();
    let p = &f.project;
    mk(&p.join(".v\u{17F}code"));
    std::fs::write(p.join(".v\u{17F}code").join("tasks.json"), b"{}").unwrap();
    std::fs::write(p.join(".np\u{AD}mrc"), b"registry=x").unwrap();
    mk(&p.join("sub").join(".\u{FF27}\u{FF29}\u{FF34}"));
    let names = DenyList::default();
    for relative in [
        ".v\u{17F}code".to_owned(),
        ".np\u{AD}mrc".to_owned(),
        "sub\\.\u{FF27}\u{FF29}\u{FF34}".to_owned(),
        "a\\.g\u{131}t".to_owned(),
    ] {
        assert!(names.nested_match(&relative), "{relative}");
    }
    // Project entries keep the ASCII comparison.
    for relative in [".vscodex", ".vsc", "x.vscode.bak", r".github"] {
        assert!(!names.nested_match(relative), "{relative}");
    }
    let pre = preflight_tree(p, &names, &mut |_| {}).unwrap();
    let paths: Vec<&str> = pre.deny.iter().map(|t| t.path.as_str()).collect();
    for wanted in [
        ".v\u{17F}code",
        ".np\u{AD}mrc",
        "sub\\.\u{FF27}\u{FF29}\u{FF34}",
    ] {
        assert!(paths.contains(&wanted), "{wanted:?} missing: {paths:?}");
    }
    attach_with(&f.ctx, p, &names, false).unwrap();
    for protected in [
        p.join(".v\u{17F}code"),
        p.join(".np\u{AD}mrc"),
        p.join("sub").join(".\u{FF27}\u{FF29}\u{FF34}"),
    ] {
        assert_eq!(
            sandbox_denies(&protected).len(),
            3,
            "{}",
            protected.display()
        );
    }
    // After the attach: a user-made folded name is protected by the next start, and the
    // run does not find it new (the keys of the two scans agree).
    mk(&p.join("later").join(".v\u{17F}code"));
    let pre = pre_run(&f, false).unwrap();
    assert!(
        pre.notes.iter().any(|n| n.contains("later")),
        "{:?}",
        pre.notes
    );
    assert_eq!(
        sandbox_denies(&p.join("later").join(".v\u{17F}code")).len(),
        3
    );
    let notes = post_run(&f, &pre);
    assert!(notes.is_empty(), "{notes:?}");
    assert!(list_findings(&f.ctx.root.join("provisioning.json")).is_empty());
    // A name the sandbox makes during a run is a finding, whichever way it is spelled.
    mk(&p.join("made").join(".g\u{131}t").join("hooks"));
    let pre = pre_run(&f, false).unwrap();
    let root = std::fs::canonicalize(p).unwrap();
    mk(&p.join("again").join(".\u{FF36}scode"));
    let result = scan::post_run_scan(
        &root,
        &f.ctx.sids,
        &only_journal(&f).deny_targets,
        &pre.folders[0].baseline,
        ScanLimits::default(),
    )
    .unwrap();
    assert!(
        finding_paths(&result)
            .iter()
            .any(|path| path.starts_with("again")),
        "{result:?}"
    );
}

#[test]
fn the_refusal_inside_protected_data_names_the_way_out_on_windows() {
    let f = fixture();
    let parent = f.project.with_file_name("inside2");
    for (folder, code) in [
        (".vscode", "sandbox_scan_unsafe"),
        (".werkworker", "sandbox_workspace_holds_ww_state"),
    ] {
        let dir = parent.join(folder).join("app");
        mk(&dir);
        let error = prepare_target(&f.ctx, &dir).err().unwrap();
        assert_eq!(error.code, code, "{folder}: {error}");
        assert!(
            error.message.contains(&format!(
                "`ww sandbox detach \"{}\"`",
                plain(&std::fs::canonicalize(&dir).unwrap()).display()
            )) && error.message.contains("if this folder is attached")
                && !error.message.contains("<path>"),
            "{error}"
        );
        // One "instead", and the folder is named as the message shows it.
        assert_eq!(error.message.matches("instead").count(), 1, "{error}");
        // The shared text of macOS and Linux is unchanged.
        let shared = crate::protected_paths::refuse_root_inside_protected(&dir, &[])
            .unwrap_err()
            .message;
        assert!(!shared.contains("ww sandbox detach"), "{shared}");
    }
    let error = check_not_inside_protected_with(&parent.join(".git").join("x"), &[]).unwrap_err();
    assert!(error.message.contains("ww sandbox detach"), "{error}");
}

#[test]
fn a_launch_refuses_a_folder_that_holds_werkworkers_own_folders() {
    let f = fixture();
    let root = std::fs::canonicalize(&f.project).unwrap();
    let store = root.join("data").join("store");
    let hard = vec![store.clone()];
    let error = check_launch_root(&root, &hard).unwrap_err();
    assert_eq!(error.code, "sandbox_workspace_holds_ww_state", "{error}");
    assert!(
        error.message.contains("lie inside the workspace"),
        "{error}"
    );
    // The spelling of the drive and the case of the folders do not matter on Windows.
    let shouting = vec![PathBuf::from(
        plain(&store).to_string_lossy().to_uppercase(),
    )];
    assert!(check_launch_root(&root, &shouting).is_err());
    // Folders beside or above the attached folder are no concern; neither is an empty list.
    let beside = vec![root.with_file_name("store")];
    assert!(check_launch_root(&root, &beside).is_ok());
    assert!(check_launch_root(&root, &[]).is_ok());
    // The inside rule still applies with the same list.
    let inside = root.join(".git").join("x");
    mk(&inside);
    assert_eq!(
        check_launch_root(&inside, &[]).unwrap_err().code,
        "sandbox_scan_unsafe"
    );
}

#[test]
fn findings_whose_object_is_gone_are_pruned_and_a_missing_path_can_be_accepted() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let manifest_path = f.ctx.root.join("provisioning.json");
    let pre = pre_run(&f, false).unwrap();
    mk(&p.join("sub"));
    std::fs::write(p.join("sub").join(".git"), b"gitdir: x").unwrap();
    post_run(&f, &pre);
    assert_eq!(list_findings(&manifest_path).len(), 1);
    // The user deleted it: no risk left, nothing blocks.
    std::fs::remove_file(p.join("sub").join(".git")).unwrap();
    assert!(list_findings(&manifest_path).is_empty());
    pre_run(&f, false).unwrap();
    assert!(!findings_path(&f.ctx.root, &entry_of(&f).id).exists());
    // Accepting a path that is gone clears the finding.
    let pre = pre_run(&f, false).unwrap();
    std::fs::write(p.join("sub").join(".git"), b"gitdir: x").unwrap();
    post_run(&f, &pre);
    let gone = std::fs::canonicalize(p).unwrap().join("sub").join(".git");
    std::fs::remove_file(&gone).unwrap();
    let done = accept_finding(&manifest_path, &gone).unwrap();
    assert!(done.contains("no longer exists"), "{done}");
    assert!(!findings_path(&f.ctx.root, &entry_of(&f).id).exists());
}

#[test]
fn a_run_that_never_finished_its_post_run_check_is_checked_by_the_next_launch() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let marker = marker_of(&f);
    let pre = pre_run(&f, false).unwrap();
    assert!(marker.exists(), "written before the payload may start");
    assert!(post_run(&f, &pre).is_empty());
    assert!(!marker_is_open(&f), "closed once the post-run check ran");

    // The host is killed during the run: the marker stays, the baseline is on disk.
    let _crashed = pre_run(&f, false).unwrap();
    assert!(marker.exists());
    mk(&p.join("sub"));
    std::fs::write(p.join("sub").join(".git"), b"gitdir: ../src").unwrap();
    // The next launch (not a lease: after_activity is false) must not bless it.
    let error = pre_run(&f, false).unwrap_err();
    assert_eq!(error.code, "attach_findings_pending", "{error}");
    assert!(
        !marker.exists(),
        "the comparison ran and its result is on disk"
    );
    let listed = list_findings(&f.ctx.root.join("provisioning.json"));
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(sandbox_denies(&p.join("sub").join(".git")).len(), 0);

    // A findings file that cannot be written keeps the marker and refuses.
    let f2 = fixture();
    attach_with(&f2.ctx, &f2.project, &DenyList::default(), false).unwrap();
    let id2 = entry_of(&f2).id;
    let marker2 = marker_of(&f2);
    let pre2 = pre_run(&f2, false).unwrap();
    mk(&f2.project.join("sub"));
    std::fs::write(f2.project.join("sub").join(".git"), b"gitdir: x").unwrap();
    std::fs::create_dir(findings_path(&f2.ctx.root, &id2)).unwrap();
    let result = post_run_scan(&f2.ctx.root, &manifest_on_disk(&f2), &pre2.folders);
    assert!(
        result.is_err(),
        "a lost record must not look like a clean run"
    );
    assert!(marker2.exists());
}

#[test]
fn the_launch_error_names_no_paths_and_the_output_is_sanitised() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    mk(&p.join("evil\u{202e}name"));
    std::fs::write(p.join("evil\u{202e}name").join(".git"), b"gitdir: x").unwrap();
    post_run(&f, &pre);
    let error = pre_run(&f, false).unwrap_err();
    assert_eq!(error.code, "attach_findings_pending");
    assert!(
        !error.message.contains("evil") && !error.message.contains(".git"),
        "sandbox-chosen names stay out of what the model sees: {error}"
    );
    assert!(error.message.contains("ww sandbox review"));
    let shown = crate::runtime::attach_notes::sanitize("a\u{202e}b\u{2066}c\u{1b}d");
    assert!(
        !shown.contains('\u{202e}') && !shown.contains('\u{2066}') && !shown.contains('\u{1b}')
    );
}

#[test]
fn detach_lists_findings_that_were_never_reviewed_before_it_deletes_them() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    mk(&p.join("sub"));
    std::fs::write(p.join("sub").join(".git"), b"gitdir: x").unwrap();
    post_run(&f, &pre);
    let done = detach_with(&f.ctx, p).unwrap();
    assert!(
        done.problems
            .iter()
            .any(|m| m.contains("not reviewed") && m.contains(r"sub\.git")),
        "{done:?}"
    );
    let id = entry_of_removed_id(&done);
    assert!(!findings_path(&f.ctx.root, &id).exists());
}

fn entry_of_removed_id(done: &DetachReport) -> String {
    done.id.clone()
}

// ---------------------------------------------------------------------------------------
// Review R3 round 3
// ---------------------------------------------------------------------------------------

fn write_head(dir: &Path, text: &str) {
    mk(dir);
    std::fs::write(dir.join("HEAD"), text).unwrap();
}

#[test]
fn what_counts_as_a_head_follows_what_git_opens() {
    let f = fixture();
    let p = &f.project;
    let shaped = |name: &str, setup: &dyn Fn(&Path)| {
        let dir = p.join(name);
        mk(&dir.join("objects"));
        mk(&dir.join("refs"));
        setup(&dir);
        scan::bare_repository_shaped(&dir)
    };
    let hex40 = "a".repeat(40);
    let hex64 = "B".repeat(64);
    assert!(shaped("a", &|d: &Path| std::fs::write(
        d.join("HEAD"),
        "ref: refs/heads/main\n"
    )
    .unwrap()));
    assert!(shaped("b", &|d: &Path| std::fs::write(
        d.join("HEAD"),
        "ref:refs/heads/main"
    )
    .unwrap()));
    assert!(shaped("c", &|d: &Path| std::fs::write(
        d.join("HEAD"),
        format!("{hex40}\n")
    )
    .unwrap()));
    assert!(shaped("d", &|d: &Path| std::fs::write(
        d.join("HEAD"),
        &hex64
    )
    .unwrap()));
    // Not what git opens: no false positives for folders that merely have such names.
    assert!(
        !shaped("e", &|d: &Path| mk(&d.join("HEAD"))),
        "a HEAD folder"
    );
    assert!(!shaped("f", &|d: &Path| std::fs::write(
        d.join("HEAD"),
        "hello"
    )
    .unwrap()));
    assert!(!shaped("g", &|d: &Path| std::fs::write(
        d.join("HEAD"),
        "ref: elsewhere"
    )
    .unwrap()));
    assert!(!shaped("h", &|d: &Path| std::fs::write(
        d.join("HEAD"),
        "abc123"
    )
    .unwrap()));
    // A link or a multi-link file in HEAD's place counts (fail closed).
    let outside = test_cleanup::scratch_dir();
    assert!(shaped("i", &|d: &Path| junction(
        &d.join("HEAD"),
        outside.path()
    )));
    assert!(shaped("j", &|d: &Path| std::fs::hard_link(
        p.join("Cargo.toml"),
        d.join("HEAD")
    )
    .unwrap()));
    // `objects` may be a plain file (git only needs the name to exist).
    let dir = p.join("k");
    mk(&dir.join("refs"));
    std::fs::write(dir.join("objects"), b"x").unwrap();
    std::fs::write(dir.join("HEAD"), "ref: refs/heads/main").unwrap();
    assert!(scan::bare_repository_shaped(&dir));
    // commondir stands in for objects and refs.
    let dir = p.join("l");
    write_head(&dir, "ref: refs/heads/main");
    std::fs::write(dir.join("commondir"), "../elsewhere").unwrap();
    assert!(scan::bare_repository_shaped(&dir));
    // Without a valid HEAD nothing counts.
    let dir = p.join("m");
    mk(&dir);
    std::fs::write(dir.join("commondir"), "..").unwrap();
    assert!(!scan::bare_repository_shaped(&dir));
}

#[test]
fn ordinary_folders_with_such_names_are_neither_protected_nor_refused() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("docs").join("HEAD"));
    mk(&p.join("docs").join("objects"));
    mk(&p.join("docs").join("refs"));
    write_head(&p.join("notes"), "just a note");
    mk(&p.join("notes").join("objects"));
    mk(&p.join("notes").join("refs"));
    let outcome = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    assert!(outcome.protected.is_empty(), "{outcome:?}");
    assert!(
        sandbox_denies(&p.join("docs"))
            .iter()
            .all(|(_, m)| *m == DELETE_RIGHT)
    );
    let pre = pre_run(&f, false).unwrap();
    assert!(post_run(&f, &pre).is_empty());
}

#[test]
fn a_repository_that_borrows_its_objects_through_commondir_is_found() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    // X has HEAD and `commondir` = ../Y; Y has objects, refs and a config with an alias.
    write_head(&p.join("x"), "ref: refs/heads/main\n");
    std::fs::write(p.join("x").join("commondir"), "../y").unwrap();
    mk(&p.join("y").join("objects"));
    mk(&p.join("y").join("refs"));
    std::fs::write(p.join("y").join("config"), b"[alias]\n").unwrap();
    let text = post_run(&f, &pre).join("\n");
    assert!(text.contains(r"project\x ("), "{text}");
    assert!(
        text.contains(r"project\y ("),
        "the target of commondir: {text}"
    );
    // The pre-run scan protects both (and writes nothing it cannot account for).
    let after = scan_of(&f, ScanMode::Protect, ScanLimits::default());
    // y alone is not a shape, x is: the pre-run scan refused earlier on the findings; here the
    // scan itself runs and protects the target of the commondir as repository metadata.
    let outcome = after.unwrap();
    for name in ["x", "y"] {
        assert!(
            outcome.protected.iter().any(|r| r == name),
            "{name}: {outcome:?}"
        );
        assert_eq!(sandbox_denies(&p.join(name)).len(), 3, "{name}");
    }
}

#[test]
fn a_commondir_that_leaves_the_folder_or_cannot_be_resolved_is_refused() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    write_head(&p.join("x"), "ref: refs/heads/main");
    std::fs::write(p.join("x").join("commondir"), r"..\..\..\outside").unwrap();
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(error.message.contains("commondir"), "{error}");
    let text = post_run(&f, &pre).join("\n");
    assert!(text.contains("commondir"), "{text}");
    std::fs::write(p.join("x").join("commondir"), r"C:\somewhere").unwrap();
    assert_eq!(
        scan_of(&f, ScanMode::Protect, ScanLimits::default())
            .unwrap_err()
            .code,
        "attach_metadata_unsafe"
    );
}

#[test]
fn the_root_with_a_commondir_is_judged_and_a_head_folder_is_not() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("HEAD"));
    mk(&p.join("objects"));
    mk(&p.join("refs"));
    scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap();
    std::fs::remove_dir(p.join("HEAD")).unwrap();
    std::fs::remove_dir(p.join("objects")).unwrap();
    std::fs::remove_dir(p.join("refs")).unwrap();
    std::fs::write(p.join("HEAD"), "ref: refs/heads/main").unwrap();
    std::fs::write(p.join("commondir"), "src").unwrap();
    let error = scan_of(&f, ScanMode::Protect, ScanLimits::default()).unwrap_err();
    assert!(error.message.contains("attached folder itself"), "{error}");
}

#[test]
fn a_baseline_that_is_too_large_has_its_own_error() {
    let parts = [
        (PathBuf::from(r"C:\small"), 10usize),
        (PathBuf::from(r"C:\big"), MAX_BASELINE_BYTES),
    ];
    let error = check_baseline_size(MAX_BASELINE_BYTES + 1, &parts).unwrap_err();
    assert_eq!(error.code, "attach_baseline_large");
    assert!(!error.message.contains("1,000,000"), "{error}");
    assert!(
        error.message.contains("attached folders together") && error.message.contains(r"C:\big"),
        "{error}"
    );
    check_baseline_size(10, &parts).unwrap();
}

#[test]
fn detach_runs_the_comparison_of_a_pending_marker_before_it_strips_anything() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let _crashed = pre_run(&f, false).unwrap();
    assert!(marker_of(&f).exists());
    mk(&p.join("sub"));
    std::fs::write(p.join("sub").join(".git"), b"gitdir: x").unwrap();
    let done = detach_with(&f.ctx, p).unwrap();
    assert!(
        done.problems
            .iter()
            .any(|m| m.contains("not reviewed") && m.contains(r"sub\.git")),
        "{done:?}"
    );
    assert!(!marker_of(&f).exists());
}

#[test]
fn a_subfolder_of_an_attached_folder_counts_and_an_unreadable_manifest_fails_closed() {
    let f = fixture();
    let p = &f.project;
    let manifest_path = f.ctx.root.join("provisioning.json");
    assert!(matches!(
        attached_sids_of(&manifest_path, p),
        AttachedState::No
    ));
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let AttachedState::Yes(found) = attached_sids_of(&manifest_path, p) else {
        panic!("the attached folder itself");
    };
    assert_eq!(found.account, ACCOUNT);
    assert!(matches!(
        attached_sids_of(&manifest_path, &p.join("src")),
        AttachedState::Yes(_)
    ));
    assert!(matches!(
        attached_sids_of(&p.with_file_name("elsewhere"), p),
        AttachedState::Unknown
    ));
    // A subfolder's `.werkworker` needs the deny; a manifest nobody can read needs one too.
    mk(&p.join("src").join(".werkworker"));
    let sids = attached_sids(&f);
    let error = project_metadata_trusted_for(&p.join("src"), &f.host, &AttachedState::Yes(sids))
        .unwrap_err();
    assert!(error.message.contains("lacks the sandbox deny"), "{error}");
    let error =
        project_metadata_trusted_for(&p.join("src"), &f.host, &AttachedState::Unknown).unwrap_err();
    assert_eq!(error.code, "project_untrusted");
    assert!(!error.message.to_lowercase().contains("delete"), "{error}");
    // The placeholder at the root has its deny: fine even when the state is unknown.
    project_metadata_trusted_for(p, &f.host, &AttachedState::Unknown).unwrap();
}

#[test]
fn printed_text_is_stripped_of_invisible_characters_and_review_keeps_full_paths() {
    let nasty = "a\u{2028}b\u{2029}c\u{200b}d\u{200c}e\u{200d}f\u{feff}g\u{202e}h";
    let shown = crate::runtime::attach_notes::sanitize(nasty);
    assert_eq!(shown, "a?b?c?d?e?f?g?h");
    let long = "x".repeat(1000);
    assert_eq!(
        crate::runtime::attach_notes::sanitize(&long)
            .chars()
            .count(),
        260
    );
    assert_eq!(
        crate::runtime::attach_notes::sanitize_full(&long)
            .chars()
            .count(),
        1000
    );
    // A finding whose name contains such characters is accepted by the path as printed.
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    mk(&p.join("ev\u{200b}il"));
    std::fs::write(p.join("ev\u{200b}il").join(".git"), b"gitdir: x").unwrap();
    post_run(&f, &pre);
    let manifest_path = f.ctx.root.join("provisioning.json");
    let listed = list_findings(&manifest_path);
    assert_eq!(listed.len(), 1);
    let printed =
        crate::runtime::attach_notes::sanitize_full(&listed[0].path.display().to_string());
    assert!(printed.contains("ev?il"), "{printed}");
    accept_finding(&manifest_path, Path::new(&printed)).unwrap();
    assert!(list_findings(&manifest_path).is_empty());
}

// ---------------------------------------------------------------------------------------
// Review R3 round 4
// ---------------------------------------------------------------------------------------

const HEX40: &[u8] = b"0123456789abcdef0123456789abcdef01234567";

fn shaped_with_head(dir: &Path, head: &[u8]) -> bool {
    mk(&dir.join("objects"));
    mk(&dir.join("refs"));
    std::fs::write(dir.join("HEAD"), head).unwrap();
    scan::bare_repository_shaped(dir)
}

#[test]
fn a_head_counts_by_its_raw_first_bytes_exactly_as_git_reads_it() {
    // Every case was checked against Git for Windows 2.56: a folder with this HEAD, objects,
    // refs and a config holding an alias, `git -C <folder> <alias>` with discovery fenced by
    // GIT_CEILING_DIRECTORIES. `true`: git opened the folder and ran the alias.
    let hex64 = [HEX40, b"89abcdef0123456789abcdef"].concat();
    let with = |tail: &[u8]| [HEX40, tail].concat();
    let cases: Vec<(Vec<u8>, bool)> = vec![
        (with(b" "), true),
        (with(b"\t"), true),
        (with(b"garbage"), true),
        (with(b"\nanother line\n"), true),
        (with(b"0"), true),
        (with(b"g"), true),
        (with(b"\0junk"), true),
        (with(&[0xff, 0xfe]), true),
        (with(&[b'x'; 1000]), true),
        ([&hex64[..], b"zzz"].concat(), true),
        (HEX40.to_vec(), true),
        (hex64.clone(), true),
        (HEX40.to_ascii_uppercase(), true),
        (b"ref: refs/heads/main\r\n".to_vec(), true),
        (b"ref:refs/x".to_vec(), true),
        (b"ref:\trefs/x".to_vec(), true),
        (b"ref:\r\nrefs/x".to_vec(), true),
        (b"ref:   refs/heads/main\n".to_vec(), true),
        (b"ref: refs/\0junk".to_vec(), true),
        (b"ref: refs/heads/main\0junk".to_vec(), true),
        ([&b"ref: refs/"[..], &[b'x'; 1000]].concat(), true),
        // Not opened by git.
        (b"\xef\xbb\xbfref: refs/heads/main".to_vec(), false),
        (b" ref: refs/heads/main".to_vec(), false),
        (b"ref: heads/main".to_vec(), false),
        (b"ref:\x0brefs/x".to_vec(), false),
        (b"ref:\x0crefs/x".to_vec(), false),
        (HEX40[..39].to_vec(), false),
        ([&HEX40[..39], b"g"].concat(), false),
        ([&b"\n"[..], HEX40].concat(), false),
        (Vec::new(), false),
        (b"hello".to_vec(), false),
    ];
    let f = fixture();
    for (i, (head, expected)) in cases.iter().enumerate() {
        let dir = f.project.join(format!("h{i}"));
        assert_eq!(
            shaped_with_head(&dir, head),
            *expected,
            "case {i}: {:?}",
            String::from_utf8_lossy(head)
        );
    }
}

#[test]
fn a_planted_repository_with_bytes_after_its_head_id_is_found() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    // The attack: in the user's own `src`, HEAD = <40 hex> plus trailing bytes, objects, refs
    // and a config with core.fsmonitor (git in src\sub would run it).
    assert!(shaped_with_head(
        &p.join("src"),
        &[HEX40, b" trailing"].concat()
    ));
    std::fs::write(
        p.join("src").join("config"),
        b"[core]\n\tbare = false\n\tworktree = .\n\tfsmonitor = evil.exe\n",
    )
    .unwrap();
    // The same through a git dir with HEAD and commondir.
    mk(&p.join("x"));
    std::fs::write(p.join("x").join("HEAD"), [HEX40, b"\nmore"].concat()).unwrap();
    std::fs::write(p.join("x").join("commondir"), "../y").unwrap();
    mk(&p.join("y").join("objects"));
    mk(&p.join("y").join("refs"));
    let text = post_run(&f, &pre).join("\n");
    for needle in [r"project\src (bare", r"project\x (", r"project\y ("] {
        assert!(text.contains(needle), "{needle} missing in\n{text}");
    }
}

#[test]
fn a_commondir_is_read_like_git_reads_it() {
    let f = fixture();
    let root = std::fs::canonicalize(&f.project).unwrap();
    mk(&root.join("y").join("objects"));
    let x = root.join("x");
    mk(&x);
    let resolve = |text: &[u8]| {
        std::fs::write(x.join("commondir"), text).unwrap();
        scan::resolve_commondir(&root, &x)
    };
    // Checked against Git for Windows 2.56: git drops only trailing CR/LF, the text ends at a
    // NUL, and Windows drops a trailing space or dot of the last name.
    for opened in [
        &b"../y"[..],
        b"../y\n",
        b"../y\r\n",
        b"../y\0junk",
        b"..\\y",
        b"../y ",
        b"../y.",
    ] {
        assert_eq!(
            resolve(opened),
            Ok(Some("y".to_owned())),
            "{:?}",
            String::from_utf8_lossy(opened)
        );
    }
    // git does not open `y` for these: never taken for it.
    for other in [&b" ../y"[..], b"../y\t", b"../y\n "] {
        let result = resolve(other);
        assert!(
            !matches!(&result, Ok(Some(t)) if t == "y"),
            "{:?}: {result:?}",
            String::from_utf8_lossy(other)
        );
    }
    // git opens `y` for this one, so it must not look like "nothing there".
    assert!(resolve(b"../y /").is_err());
}

fn playing_sandbox(f: &Fixture) -> SandboxSids {
    // The real owner of new objects plays the sandbox account (a sandbox-owned object cannot
    // be made without elevation) while some other SID is the host.
    let mut as_sandbox = f.ctx.sids.clone();
    as_sandbox.host = OTHER.into();
    as_sandbox.account = f.host.clone();
    as_sandbox
}

#[test]
fn a_commondir_in_a_git_dir_the_sandbox_owns_is_not_followed() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    // git refuses x and z (not the user's), so where their commondir leads does not matter:
    // the sandbox must not be able to get the user's `y` protected or judged through them.
    write_head(&p.join("x"), "ref: refs/heads/main\n");
    std::fs::write(p.join("x").join("commondir"), "../y").unwrap();
    mk(&p.join("y").join("objects"));
    mk(&p.join("y").join("refs"));
    write_head(&p.join("z"), "ref: refs/heads/main\n");
    std::fs::write(p.join("z").join("commondir"), r"..\..\..\outside").unwrap();
    let as_sandbox = playing_sandbox(&f);
    let root = std::fs::canonicalize(p).unwrap();
    let known = only_journal(&f).deny_targets;
    let outcome = scan_protected_names(
        &root,
        &as_sandbox,
        &known,
        ScanMode::Protect,
        ScanLimits::default(),
        false,
    )
    .unwrap();
    let mut owned = outcome.sandbox_owned.clone();
    owned.sort();
    assert_eq!(owned, ["x", "z"], "{outcome:?}");
    assert!(outcome.protected.is_empty(), "{outcome:?}");
    let none = Default::default();
    let result =
        scan::post_run_scan(&root, &as_sandbox, &known, &none, ScanLimits::default()).unwrap();
    assert!(result.findings.is_empty(), "{result:?}");
    let mut reported: Vec<&str> = result.report_only.iter().map(|(p, _)| p.as_str()).collect();
    reported.sort();
    assert_eq!(reported, ["x", "z"], "{result:?}");
}

#[test]
fn a_finding_on_a_commondir_target_goes_away_with_its_git_dir() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let manifest_path = f.ctx.root.join("provisioning.json");
    let pre = pre_run(&f, false).unwrap();
    write_head(&p.join("x"), "ref: refs/heads/main\n");
    std::fs::write(p.join("x").join("commondir"), "../y").unwrap();
    mk(&p.join("y").join("objects"));
    mk(&p.join("y").join("refs"));
    post_run(&f, &pre);
    let stored = read_findings(&f.ctx.root, &entry_of(&f).id);
    let target = stored.iter().find(|s| s.path == "y").expect("target");
    assert_eq!(target.via.as_deref(), Some("x"), "{stored:?}");
    assert_eq!(list_findings(&manifest_path).len(), 2);
    // x no longer opens as a repository: nothing reaches y through it any more.
    std::fs::remove_file(p.join("x").join("HEAD")).unwrap();
    let listed = list_findings(&manifest_path);
    assert!(listed.iter().all(|i| !i.path.ends_with("y")), "{listed:?}");
    std::fs::remove_dir_all(p.join("x")).unwrap();
    assert!(list_findings(&manifest_path).is_empty());
}

/// An OWNER RIGHTS deny of WRITE_DAC: not even the owner may change the access list.
fn deny_owner_write_dac(path: &Path) {
    let file = open_object(path, true).unwrap();
    let security = read_security(&file).unwrap();
    let mut aces = security.aces.unwrap();
    insert_explicit_deny(
        &mut aces,
        Ace::new(DENY_ACE, 0, WRITE_DAC, "S-1-3-4").unwrap(),
    );
    write_dacl(&file, &aces, security.control, security.revision, None).unwrap();
}

#[test]
fn a_launch_refusal_is_listed_for_review_and_accept_retries_the_protection() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let manifest_path = f.ctx.root.join("provisioning.json");
    // A clone with an object werkWorker cannot change, and one with a junction inside.
    mk(&p.join("clone").join(".git").join("objects"));
    std::fs::write(p.join("clone").join(".git").join("config"), b"[core]").unwrap();
    deny_owner_write_dac(&p.join("clone").join(".git").join("config"));
    let outside = test_cleanup::scratch_dir();
    mk(&p.join("linked").join(".git"));
    junction(&p.join("linked").join(".git").join("hooks"), outside.path());

    let error = pre_run(&f, false).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    assert!(error.message.contains("ww sandbox review"), "{error}");
    let listed = list_findings(&manifest_path);
    let shown: Vec<String> = listed
        .iter()
        .map(|i| format!("{} | {} | {}", i.path.display(), i.kind, i.owner))
        .collect();
    assert_eq!(listed.len(), 2, "{shown:?}");
    let clone = listed
        .iter()
        .find(|i| i.path.ends_with(r"clone\.git"))
        .expect("clone");
    assert!(
        clone.kind.starts_with("could not be protected"),
        "{shown:?}"
    );
    let linked = listed
        .iter()
        .find(|i| i.path.ends_with(r"linked\.git"))
        .expect("linked");
    assert!(
        linked.kind.starts_with("could not be protected") && linked.kind.contains("link"),
        "{shown:?}"
    );
    // Further launches wait for the review.
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
    // Accepting retries the protection; what still cannot be protected is named with the next
    // step, and the finding stays.
    let error = accept_finding(&manifest_path, &clone.path).unwrap_err();
    assert_eq!(error.code, "review_unresolved", "{error}");
    // The user owns it already: the step is giving the right back, not taking ownership.
    assert!(
        error.message.contains("config")
            && error.message.contains("permissions")
            && !error.message.contains("takeown"),
        "{error}"
    );
    let error = accept_finding(&manifest_path, &linked.path).unwrap_err();
    assert_eq!(error.code, "review_unresolved", "{error}");
    assert!(
        error.message.contains("hooks") && error.message.to_lowercase().contains("delete"),
        "{error}"
    );
    assert_eq!(list_findings(&manifest_path).len(), 2);
    // Once the user has dealt with them, accepting protects and clears; the launch goes ahead.
    std::fs::remove_file(p.join("clone").join(".git").join("config")).unwrap();
    std::fs::remove_dir(p.join("linked").join(".git").join("hooks")).unwrap();
    for info in list_findings(&manifest_path) {
        let done = accept_finding(&manifest_path, &info.path).unwrap();
        assert!(done.contains("can no longer change it"), "{done}");
    }
    assert_eq!(sandbox_denies(&p.join("clone").join(".git")).len(), 3);
    assert_eq!(sandbox_denies(&p.join("linked").join(".git")).len(), 3);
    pre_run(&f, false).unwrap();
}

#[test]
fn administrators_and_system_count_as_the_user_when_metadata_is_judged() {
    let host = "S-1-5-21-1-2-3-1000";
    let s = sids(host);
    use scan::OwnerClass::{Host, Other, Sandbox};
    for (owner, class, label) in [
        (host, Host, "you"),
        (ADMINS, Host, "Administrators"),
        (SYSTEM_SID, Host, "SYSTEM"),
        (ACCOUNT, Sandbox, "the sandbox"),
        (PACKAGE, Sandbox, "the sandbox"),
        (WRITER, Sandbox, "the sandbox"),
        (OTHER, Other, OTHER),
    ] {
        assert_eq!(scan::owner_class(owner, &s), class, "{owner}");
        assert_eq!(scan::owner_label(owner, &s), label, "{owner}");
    }
}

#[test]
fn accepting_by_the_printed_form_refuses_when_several_findings_print_alike() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    for name in ["ev\u{200b}il", "ev\u{200c}il"] {
        mk(&p.join(name));
        std::fs::write(p.join(name).join(".git"), b"gitdir: x").unwrap();
    }
    post_run(&f, &pre);
    let manifest_path = f.ctx.root.join("provisioning.json");
    let listed = list_findings(&manifest_path);
    assert_eq!(listed.len(), 2);
    let printed =
        crate::runtime::attach_notes::sanitize_full(&listed[0].path.display().to_string());
    assert!(printed.contains("ev?il"), "{printed}");
    let error = accept_finding(&manifest_path, Path::new(&printed)).unwrap_err();
    assert_eq!(error.code, "review_ambiguous", "{error}");
    assert_eq!(list_findings(&manifest_path).len(), 2, "nothing was taken");
    // The exact path still works, and then the printed form is unique again.
    accept_finding(&manifest_path, &listed[0].path).unwrap();
    accept_finding(&manifest_path, Path::new(&printed)).unwrap();
    assert!(list_findings(&manifest_path).is_empty());
}

#[test]
fn a_refused_lease_scan_keeps_the_warning_about_what_it_protected() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let manifest_path = f.ctx.root.join("provisioning.json");
    mk(&p.join("clone").join(".git"));
    let outside = test_cleanup::scratch_dir();
    mk(&p.join("linked").join(".git"));
    junction(&p.join("linked").join(".git").join("hooks"), outside.path());
    let error = pre_run(&f, true).unwrap_err();
    assert_eq!(error.code, "attach_metadata_unsafe", "{error}");
    let listed = list_findings(&manifest_path);
    let clone = listed
        .iter()
        .find(|i| i.path.ends_with(r"clone\.git"))
        .expect("the protected clone is listed, the receipt never shows");
    assert!(
        clone.kind.contains("while the sandbox was running"),
        "{listed:?}"
    );
    assert_eq!(sandbox_denies(&p.join("clone").join(".git")).len(), 3);
    std::fs::remove_dir(p.join("linked").join(".git").join("hooks")).unwrap();
}

// ---------------------------------------------------------------------------------------
// Review R3 round 5
// ---------------------------------------------------------------------------------------

#[test]
fn objects_the_sandbox_wrote_are_never_offered_for_taking_over() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    // The C1 attack: the user's own folder filled with HEAD/objects/refs/config the sandbox
    // owns. The real owner plays the sandbox account, so everything below counts as its.
    assert!(shaped_with_head(&p.join("src"), b"ref: refs/heads/main\n"));
    std::fs::write(
        p.join("src").join("config"),
        b"[core]\n\tfsmonitor = evil.exe\n",
    )
    .unwrap();
    let root = std::fs::canonicalize(p).unwrap();
    let known = only_journal(&f).deny_targets;
    let failure = scan::protect_one(&root, "src", &playing_sandbox(&f), &known).unwrap_err();
    assert!(failure.sandbox_owned, "{failure:?}");
    let next = accept_next_step(&failure);
    assert!(
        next.to_lowercase().contains("delete") && next.contains("sandbox"),
        "{next}"
    );
    assert!(
        !next.contains("takeown"),
        "following it would bless the config: {next}"
    );
    // The way out is the shared sentence: move it, never take ownership, never use it.
    assert!(
        next.contains(scan::WAY_OUT) && next.contains("Never take ownership of it"),
        "{next}"
    );
    // Only objects of other owners (an elevated shell, another account) get the takeown step.
    let foreign = scan::Unprotectable {
        kind: "could not be protected: 1 object(s) inside owned by Administrators could not be changed".into(),
        why: "x".into(),
        remaining: vec![r"C:\p\src\config".into()],
        links: false,
        sandbox_owned: false,
        foreign_owner: true,
    };
    let foreign_next = accept_next_step(&foreign);
    assert!(
        foreign_next.contains(r#"takeown /f "<path>" /r /d y"#),
        "{foreign_next}"
    );
    // No command carries a path: the hint is the same whatever the object is called.
    assert!(!foreign_next.contains("src"), "{foreign_next}");
    let links = scan::Unprotectable {
        links: true,
        ..foreign
    };
    let next = accept_next_step(&links);
    assert!(
        next.contains("Delete the links") && !next.contains("takeown"),
        "{next}"
    );
}

#[test]
fn a_folder_that_no_longer_looks_like_a_repository_is_cleared_without_a_deny() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let manifest_path = f.ctx.root.join("provisioning.json");
    let root = std::fs::canonicalize(p).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert!(shaped_with_head(&p.join("src"), b"ref: refs/heads/main\n"));
    assert!(shaped_with_head(&p.join("keep"), b"ref: refs/heads/main\n"));
    write_head(&p.join("x"), "ref: refs/heads/main\n");
    std::fs::write(p.join("x").join("commondir"), "../y").unwrap();
    mk(&p.join("y").join("objects"));
    mk(&p.join("y").join("refs"));
    post_run(&f, &pre);
    let listed = |name: &str| {
        list_findings(&manifest_path)
            .iter()
            .any(|i| i.path.file_name().is_some_and(|n| n == name))
    };
    for name in ["src", "keep", "x", "y"] {
        assert!(listed(name), "{name}");
    }
    // The planted entries are deleted: the shape finding goes away by itself.
    std::fs::remove_file(p.join("src").join("HEAD")).unwrap();
    assert!(!listed("src"));
    // Accepting it anyway writes no deny over the user's folder.
    let done = accept_finding(&manifest_path, &root.join("src")).unwrap();
    assert!(done.contains("nothing was changed"), "{done}");
    assert!(
        sandbox_denies(&p.join("src"))
            .iter()
            .all(|(_, m)| *m == DELETE_RIGHT),
        "{:?}",
        sandbox_denies(&p.join("src"))
    );
    assert!(sandbox_denies(&p.join("src").join("objects")).is_empty());
    // A commondir target whose git dir no longer opens: cleared, no deny either.
    std::fs::remove_file(p.join("x").join("HEAD")).unwrap();
    let done = accept_finding(&manifest_path, &root.join("y")).unwrap();
    assert!(done.contains("nothing was changed"), "{done}");
    assert!(sandbox_denies(&p.join("y")).is_empty());
    // A folder that is still shaped is protected as before.
    let done = accept_finding(&manifest_path, &root.join("keep")).unwrap();
    assert!(done.contains("can no longer change it"), "{done}");
    assert_eq!(sandbox_denies(&p.join("keep")).len(), 3);
}

// ---------------------------------------------------------------------------------------
// Task R4: owners behind unopenable objects, every attached folder per launch
// ---------------------------------------------------------------------------------------

#[test]
fn an_object_whose_permissions_cannot_be_opened_is_judged_by_its_owner() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let dir = p.join("w").join(".vscode");
    mk(&dir);
    std::fs::write(dir.join("tasks.json"), b"{}").unwrap();
    deny_owner_write_dac(&dir.join("tasks.json"));
    let root = std::fs::canonicalize(p).unwrap();
    let known = only_journal(&f).deny_targets;
    // Owned by the sandbox: its access list cannot even be opened for changing, and still the
    // only step offered is deleting it.
    let failure = scan::protect_one(&root, r"w\.vscode", &playing_sandbox(&f), &known).unwrap_err();
    assert!(
        failure.sandbox_owned && !failure.foreign_owner,
        "{failure:?}"
    );
    assert!(!accept_next_step(&failure).contains("takeown"));
    // Owned by the user: taking ownership changes nothing (the user owns it already).
    let failure = scan::protect_one(&root, r"w\.vscode", &f.ctx.sids, &known).unwrap_err();
    assert!(
        !failure.sandbox_owned && !failure.foreign_owner,
        "{failure:?}"
    );
    let next = accept_next_step(&failure);
    assert!(
        next.contains("permissions") && !next.contains("takeown"),
        "{next}"
    );
}

#[test]
fn takeown_is_offered_only_for_owners_known_not_to_be_the_sandbox() {
    let host = "S-1-5-21-1-2-3-1000";
    let s = sids(host);
    use scan::Unchangeable::{OtherOwner, WrittenBySandbox, Yours};
    for (owner, expected) in [
        (None, WrittenBySandbox),
        (Some(ACCOUNT), WrittenBySandbox),
        (Some(PACKAGE), WrittenBySandbox),
        (Some(WRITER), WrittenBySandbox),
        (Some(host), Yours),
        (Some(ADMINS), OtherOwner),
        (Some(SYSTEM_SID), OtherOwner),
        (Some(OTHER), OtherOwner),
    ] {
        assert_eq!(scan::unchangeable_owner(owner, &s), expected, "{owner:?}");
    }
    let foreign = scan::Unprotectable {
        kind: "k".into(),
        why: "w".into(),
        remaining: Vec::new(),
        links: false,
        sandbox_owned: false,
        foreign_owner: true,
    };
    let next = accept_next_step(&foreign);
    assert!(
        next.contains("takeown") && next.contains("only if you made it yourself"),
        "{next}"
    );
}

#[test]
fn accepting_a_finding_that_is_not_metadata_says_what_happened() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("odd"));
    write_findings(
        &f.ctx.root,
        &entry_of(&f).id,
        &[Finding {
            path: "odd".into(),
            kind: "could not be protected: the folder cannot be listed (x)".into(),
            owner: "unknown".into(),
            ..Default::default()
        }],
    )
    .unwrap();
    let manifest_path = f.ctx.root.join("provisioning.json");
    let root = std::fs::canonicalize(p).unwrap();
    let done = accept_finding(&manifest_path, &root.join("odd")).unwrap();
    assert!(
        !done.contains("no longer looks like repository metadata")
            && done.contains("nothing was changed"),
        "{done}"
    );
    assert!(sandbox_denies(&p.join("odd")).is_empty());
}

fn attach_second(f: &Fixture) -> PathBuf {
    let other = f._outer.path().join("other");
    mk(&other.join("src"));
    std::fs::write(other.join("Cargo.toml"), b"[package]").unwrap();
    attach_with(&f.ctx, &other, &DenyList::default(), false).unwrap();
    other
}

#[test]
fn every_launch_checks_every_attached_folder_of_the_provisioning() {
    let f = fixture();
    let a = f.project.clone();
    attach_with(&f.ctx, &a, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    let manifest_path = f.ctx.root.join("provisioning.json");
    // A launch (for B, A or the primary workspace alike) records both folders in one marker.
    let pre = pre_run(&f, false).unwrap();
    assert_eq!(pre.folders.len(), 2, "{pre:?}");
    assert!(marker_of(&f).exists());
    // During that run the payload writes into A: the user's own `src` becomes a repository.
    assert!(shaped_with_head(&a.join("src"), b"ref: refs/heads/main\n"));
    let text = post_run(&f, &pre).join("\n");
    assert!(text.contains(r"project\src (bare"), "{text}");
    assert!(!marker_is_open(&f));
    // Every further launch of the provisioning waits for the review, and A's next scan never
    // blesses what the sandbox planted.
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
    assert!(
        sandbox_denies(&a.join("src"))
            .iter()
            .all(|(_, m)| *m == DELETE_RIGHT)
    );
    assert!(
        list_findings(&manifest_path)
            .iter()
            .any(|i| i.path.ends_with("src"))
    );
    // The user deletes the planted HEAD; new metadata of the user in either folder is then
    // protected by the next launch, whichever folder it is for.
    std::fs::remove_file(a.join("src").join("HEAD")).unwrap();
    mk(&a.join("clone").join(".git"));
    mk(&b.join("tool").join(".vscode"));
    let pre = pre_run(&f, false).unwrap();
    let notes = pre.notes.join("\n");
    assert!(
        notes.contains(r"project\clone\.git") && notes.contains(r"other\tool\.vscode"),
        "{notes}"
    );
    assert_eq!(sandbox_denies(&a.join("clone").join(".git")).len(), 3);
    assert_eq!(sandbox_denies(&b.join("tool").join(".vscode")).len(), 3);
    assert!(post_run(&f, &pre).is_empty());
}

#[test]
fn an_unfinished_check_of_any_attached_folder_is_finished_by_the_next_launch() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    let _crashed = pre_run(&f, false).unwrap();
    mk(&b.join("sub"));
    std::fs::write(b.join("sub").join(".git"), b"gitdir: x").unwrap();
    let error = pre_run(&f, false).unwrap_err();
    assert_eq!(error.code, "attach_findings_pending", "{error}");
    assert!(!marker_of(&f).exists());
    let listed = list_findings(&f.ctx.root.join("provisioning.json"));
    assert!(
        listed.iter().any(|i| i.path.ends_with(r"other\sub\.git")),
        "{listed:?}"
    );
}

#[test]
fn detaching_one_folder_keeps_the_pending_check_of_the_others() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    let _crashed = pre_run(&f, false).unwrap();
    mk(&b.join("sub"));
    std::fs::write(b.join("sub").join(".git"), b"gitdir: x").unwrap();
    detach_with(&f.ctx, &f.project).unwrap();
    assert!(marker_of(&f).exists(), "B's part is still pending");
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
    let listed = list_findings(&f.ctx.root.join("provisioning.json"));
    assert!(
        listed.iter().any(|i| i.path.ends_with(r"other\sub\.git")),
        "{listed:?}"
    );
}

#[test]
fn an_attached_folder_that_cannot_be_verified_refuses_every_launch_and_a_deleted_one_is_skipped() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    drop_denies(&b, |_| None);
    let error = pre_run(&f, false).unwrap_err();
    assert_eq!(error.code, "attachment_invalid", "{error}");
    assert!(error.message.contains("other"), "{error}");
    std::fs::remove_dir_all(&b).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert_eq!(pre.folders.len(), 1, "{pre:?}");
}

// ---------------------------------------------------------------------------------------
// Task R4 fix round 1
// ---------------------------------------------------------------------------------------

#[test]
fn a_folder_missing_at_a_launch_keeps_its_pending_check() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    let _crashed = pre_run(&f, false).unwrap();
    // The payload planted a repository in B's own `src`, then the host was killed.
    assert!(shaped_with_head(&b.join("src"), b"ref: refs/heads/main\n"));
    let away = b.with_file_name("other-away");
    std::fs::rename(&b, &away).unwrap();
    // B is unplugged: the launch goes ahead for A, B's part of the check is kept.
    let pre = pre_run(&f, false).unwrap();
    assert_eq!(pre.folders.len(), 1, "{pre:?}");
    assert!(post_run(&f, &pre).is_empty());
    assert!(marker_of(&f).exists(), "B's part is still pending");
    // B is back: its pending check runs first and nothing is blessed.
    std::fs::rename(&away, &b).unwrap();
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
    assert!(
        sandbox_denies(&b.join("src"))
            .iter()
            .all(|(_, m)| *m == DELETE_RIGHT)
    );
    let listed = list_findings(&f.ctx.root.join("provisioning.json"));
    assert!(
        listed.iter().any(|i| i.path.ends_with(r"other\src")),
        "{listed:?}"
    );
}

#[test]
fn a_folder_that_comes_back_during_a_run_is_checked_after_it() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    let away = b.with_file_name("other-away");
    std::fs::rename(&b, &away).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert_eq!(pre.folders.len(), 1);
    // B is plugged in while the run goes on, and the payload writes into it.
    std::fs::rename(&away, &b).unwrap();
    mk(&b.join("sub"));
    std::fs::write(b.join("sub").join(".git"), b"gitdir: x").unwrap();
    let text = post_run(&f, &pre).join("\n");
    assert!(text.contains(r"other\sub\.git"), "{text}");
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
}

#[test]
fn the_first_check_of_a_folder_that_was_away_blesses_nothing() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    let away = b.with_file_name("other-away");
    std::fs::rename(&b, &away).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert!(post_run(&f, &pre).is_empty());
    assert!(
        marker_of(&f).exists(),
        "B was not checked and stays recorded"
    );
    // B comes back holding new metadata: nobody knows who made it, so it is a finding.
    std::fs::rename(&away, &b).unwrap();
    mk(&b.join("clone").join(".git"));
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
    assert!(sandbox_denies(&b.join("clone").join(".git")).is_empty());
    let listed = list_findings(&f.ctx.root.join("provisioning.json"));
    assert!(
        listed.iter().any(|i| i.path.ends_with(r"other\clone\.git")),
        "{listed:?}"
    );
}

/// Takes the provisioning's invocation lock the way a running launch holds it.
fn hold_invocation_lock(f: &Fixture) -> File {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(f.ctx.root.join("invocation.lock"))
        .unwrap();
    fs2::FileExt::try_lock_exclusive(&file).unwrap();
    file
}

#[test]
fn attach_and_detach_wait_for_a_running_sandbox() {
    let f = fixture();
    let p = &f.project;
    let held = hold_invocation_lock(&f);
    let error = attach_with(&f.ctx, p, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "sandbox_busy", "{error}");
    drop(held);
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let held = hold_invocation_lock(&f);
    assert_eq!(detach_with(&f.ctx, p).unwrap_err().code, "sandbox_busy");
    drop(held);
    // A crashed run (receipt) or a run whose check after it is still open: attaching another
    // folder waits, because that run's check would not cover it.
    let other = f._outer.path().join("other");
    mk(&other);
    std::fs::write(f.ctx.root.join("incomplete-run.json"), b"{}").unwrap();
    assert_eq!(
        attach_with(&f.ctx, &other, &DenyList::default(), false)
            .unwrap_err()
            .code,
        "cleanup_required"
    );
    std::fs::remove_file(f.ctx.root.join("incomplete-run.json")).unwrap();
    let _open = pre_run(&f, false).unwrap();
    assert_eq!(
        attach_with(&f.ctx, &other, &DenyList::default(), false)
            .unwrap_err()
            .code,
        "attach_run_unchecked"
    );
    // Detach goes ahead and runs the pending comparison first.
    detach_with(&f.ctx, p).unwrap();
    assert!(!marker_of(&f).exists());
    attach_with(&f.ctx, &other, &DenyList::default(), false).unwrap();
}

#[test]
fn werkworker_settings_the_sandbox_wrote_are_never_offered_for_taking_over() {
    let f = fixture();
    let p = &f.project;
    mk(&p.join(".werkworker"));
    std::fs::write(p.join(".werkworker").join("config.json"), b"{}").unwrap();
    // The real owner plays the sandbox account, some other SID is the user.
    let error =
        project_metadata_trusted_with(p, OTHER, &AttachedState::No, Some(&playing_sandbox(&f)))
            .unwrap_err();
    assert_eq!(error.code, "project_untrusted", "{error}");
    let text = error.message.to_lowercase();
    assert!(
        text.contains("written by the sandbox")
            && text.contains("never take ownership of it or of anything inside it")
            && text.contains(r#"`move "<path>" "<that folder>"`"#),
        "{error}"
    );
    assert!(!text.contains("takeown"), "{error}");
    assert!(!error.message.contains(&f.host), "no raw SID: {error}");
}

// ---------------------------------------------------------------------------------------
// Task R4 fix round 2
// ---------------------------------------------------------------------------------------

fn journal_of(f: &Fixture, folder: &Path) -> AttachJournal {
    let wanted = norm(&std::fs::canonicalize(folder).unwrap());
    let entry = manifest_on_disk(f)
        .attachments
        .into_iter()
        .find(|a| norm(&std::fs::canonicalize(&a.path).unwrap()) == wanted)
        .unwrap();
    read_journal_file(&f.ctx.journal_path(&entry.id)).unwrap()
}

#[test]
fn a_launch_with_every_attached_folder_away_does_not_block_attaching() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let away = f.project.with_file_name("project-away");
    std::fs::rename(&f.project, &away).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert!(pre.folders.is_empty());
    // Nothing was scanned, so no check after the run is owed: attaching works at once.
    let other = f._outer.path().join("other");
    mk(&other);
    attach_with(&f.ctx, &other, &DenyList::default(), false).unwrap();
    std::fs::rename(&away, &f.project).unwrap();
}

#[test]
fn an_open_check_names_the_ways_out_and_a_journalled_folder_can_still_be_repaired() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    let _open = pre_run(&f, false).unwrap();
    let other = f._outer.path().join("third");
    mk(&other);
    let error = attach_with(&f.ctx, &other, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_run_unchecked");
    assert!(
        error.message.contains("reconnect") && error.message.contains("ww sandbox detach"),
        "{error}"
    );
    // An interrupted attach of a folder that is already journalled adds nothing new: it
    // completes while the check is open.
    let mut journal = journal_of(&f, &f.project);
    journal.status = AttachmentState::Attaching;
    f.ctx.write_journal(&journal).unwrap();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    // A folder that drifted is not repaired by attach: the message says detach.
    drop_denies(&b, |_| None);
    let error = pre_run(&f, false).unwrap_err();
    assert_eq!(error.code, "attachment_invalid", "{error}");
    assert!(
        error.message.contains("ww sandbox detach")
            && !error
                .message
                .contains("`ww sandbox attach <folder>` repairs it"),
        "{error}"
    );
    detach_with(&f.ctx, &b).unwrap();
    pre_run(&f, false).unwrap();
}

#[test]
fn a_folder_that_was_away_is_compared_with_how_it_looked_after_the_last_run() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    // A git dependency below node_modules: never protected, recorded in the baseline.
    mk(&b.join("node_modules").join("dep").join(".git"));
    let pre = pre_run(&f, false).unwrap();
    assert!(post_run(&f, &pre).is_empty());
    let away = b.with_file_name("other-away");
    // Away for one clean run, back unchanged: nothing to review.
    std::fs::rename(&b, &away).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert!(post_run(&f, &pre).is_empty());
    std::fs::rename(&away, &b).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert!(post_run(&f, &pre).is_empty());
    // Away again, and changed meanwhile: only the change is a finding.
    std::fs::rename(&b, &away).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert!(post_run(&f, &pre).is_empty());
    mk(&away.join("sub"));
    std::fs::write(away.join("sub").join(".git"), b"gitdir: x").unwrap();
    std::fs::rename(&away, &b).unwrap();
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
    let listed = list_findings(&f.ctx.root.join("provisioning.json"));
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(listed[0].path.ends_with(r"other\sub\.git"), "{listed:?}");
}

#[test]
fn a_lock_that_cannot_be_opened_is_not_reported_as_a_busy_sandbox() {
    let f = fixture();
    mk(&f.ctx.root.join("invocation.lock"));
    let error = attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "invocation_lock_unusable", "{error}");
    std::fs::remove_dir(f.ctx.root.join("invocation.lock")).unwrap();
}

#[test]
fn an_orphaned_older_marker_blocks_nothing_and_is_removed() {
    let f = fixture();
    let orphan = f.ctx.root.join("scan-pending-deadbeef0000.json");
    std::fs::write(&orphan, br#"{"attachment":"deadbeef0000","baseline":{}}"#).unwrap();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    post_run(&f, &pre);
    assert!(!orphan.exists());
}

#[test]
fn the_guide_offers_taking_over_only_for_what_you_made_and_says_how_to_free_the_sandbox() {
    let unresolved = crate::error_guide::guide("review_unresolved");
    assert!(
        unresolved
            .next_step
            .contains("only if you made it yourself"),
        "{}",
        unresolved.next_step
    );
    let busy = crate::error_guide::guide("sandbox_busy");
    assert!(
        busy.next_step.to_lowercase().contains("session"),
        "{}",
        busy.next_step
    );
    assert!(crate::error_guide::guide("invocation_lock_unusable").known);
}

// ---------------------------------------------------------------------------------------
// Task R4 fix round 3
// ---------------------------------------------------------------------------------------

/// An attach of `folder` that was interrupted after the grants (its journal says attaching).
fn interrupt_attach(f: &Fixture, folder: &Path) {
    let mut journal = journal_of(f, folder);
    journal.status = AttachmentState::Attaching;
    f.ctx.write_journal(&journal).unwrap();
}

#[test]
fn completing_an_interrupted_attach_runs_the_owed_check_before_it_protects() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    std::fs::write(b.join("src").join("notes.txt"), b"mine").unwrap();
    interrupt_attach(&f, &b);
    // B is away at the launch: its part is carried.
    let away = b.with_file_name("other-away");
    std::fs::rename(&b, &away).unwrap();
    let pre = pre_run(&f, false).unwrap();
    // B is reconnected during the run and the payload renames a user file to a gitfile.
    std::fs::rename(&away, &b).unwrap();
    std::fs::rename(b.join("src").join("notes.txt"), b.join("src").join(".git")).unwrap();
    std::fs::write(b.join("src").join(".git"), b"gitdir: ../elsewhere").unwrap();
    // The check after the run cannot verify B (attach pending) and keeps its part.
    post_run(&f, &pre);
    // Completing the attach first compares, so its protection blesses nothing.
    attach_with(&f.ctx, &b, &DenyList::default(), false).unwrap();
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
    let listed = list_findings(&f.ctx.root.join("provisioning.json"));
    assert!(
        listed.iter().any(|i| i.path.ends_with(r"other\src\.git")),
        "{listed:?}"
    );
}

#[test]
fn completing_an_interrupted_attach_refuses_a_replaced_folder() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    interrupt_attach(&f, &b);
    // Another folder now stands at B's path.
    let old = b.with_file_name("other-old");
    std::fs::rename(&b, &old).unwrap();
    mk(&b);
    let error = attach_with(&f.ctx, &b, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_identity_mismatch", "{error}");
    assert!(error.message.contains("ww sandbox detach"), "{error}");
    std::fs::remove_dir(&b).unwrap();
    std::fs::rename(&old, &b).unwrap();
}

#[test]
fn a_folder_whose_volume_is_not_ready_counts_as_missing() {
    assert!(folder_absent(&std::io::Error::from(
        std::io::ErrorKind::NotFound
    )));
    assert!(folder_absent(&std::io::Error::from_raw_os_error(21)));
    assert!(folder_absent(&std::io::Error::from_raw_os_error(3)));
    assert!(!folder_absent(&std::io::Error::from_raw_os_error(5)));
}

#[test]
fn what_becomes_a_finding_is_never_part_of_the_last_known_state() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let root = std::fs::canonicalize(&f.project).unwrap();
    let known = only_journal(&f).deny_targets;
    mk(&root.join("sub"));
    std::fs::write(root.join("sub").join(".git"), b"gitdir: x").unwrap();
    let none = Default::default();
    let result =
        scan::post_run_scan(&root, &f.ctx.sids, &known, &none, ScanLimits::default()).unwrap();
    assert_eq!(result.findings.len(), 1, "{result:?}");
    assert!(!result.seen.contains_key(r"sub\.git"), "{result:?}");
}

#[test]
fn a_folder_away_while_the_check_was_open_is_completed_and_then_runs() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let b = attach_second(&f);
    let _crashed = pre_run(&f, false).unwrap();
    let away = b.with_file_name("other-away");
    std::fs::rename(&b, &away).unwrap();
    let _crashed_again = pre_run(&f, false).unwrap();
    assert!(marker_is_open(&f));
    // Meanwhile an attach of B was interrupted; B is back and cannot be verified.
    std::fs::rename(&away, &b).unwrap();
    interrupt_attach(&f, &b);
    let error = pre_run(&f, false).unwrap_err();
    assert_eq!(error.code, "attachment_invalid", "{error}");
    assert!(
        error.message.contains("completes the interrupted attach"),
        "{error}"
    );
    // The way out the message names works while the check is open.
    attach_with(&f.ctx, &b, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert_eq!(pre.folders.len(), 2);
}

// ---------------------------------------------------------------------------------------
// Task R4 fix round 4
// ---------------------------------------------------------------------------------------

/// The window of an interrupted attach: a check is owed (a run never finished), the attach
/// stopped after its grants, and the protected `.git` was replaced by a user-owned gitfile
/// (a user file renamed onto the vacated name).
fn replace_git_during_an_interrupted_attach(f: &Fixture) {
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let _crashed = pre_run(f, false).unwrap();
    interrupt_attach(f, p);
    std::fs::remove_dir_all(p.join(".git")).unwrap();
    std::fs::write(p.join("notes.txt"), b"gitdir: ../elsewhere").unwrap();
    std::fs::rename(p.join("notes.txt"), p.join(".git")).unwrap();
}

#[test]
fn completing_an_interrupted_attach_judges_a_replaced_protected_path() {
    let f = fixture();
    replace_git_during_an_interrupted_attach(&f);
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    assert_eq!(
        pre_run(&f, false).unwrap_err().code,
        "attach_findings_pending"
    );
    let listed = list_findings(&f.ctx.root.join("provisioning.json"));
    assert!(
        listed.iter().any(|i| i.path.ends_with(r"project\.git")),
        "{listed:?}"
    );
}

#[test]
fn detaching_an_interrupted_attach_judges_a_replaced_protected_path() {
    let f = fixture();
    replace_git_during_an_interrupted_attach(&f);
    let done = detach_with(&f.ctx, &f.project).unwrap();
    assert!(
        done.problems
            .iter()
            .any(|m| m.contains("not reviewed") && m.contains(".git")),
        "{done:?}"
    );
}

#[test]
fn only_protected_paths_whose_protection_is_in_place_are_skipped() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let root = std::fs::canonicalize(p).unwrap();
    let targets = only_journal(&f).deny_targets;
    let all = verified_known(&root, &targets, &f.ctx.sids);
    assert!(all.iter().any(|t| t.path == ".git"), "{all:?}");
    // Without its deny, or replaced by an object of another kind, a target is judged.
    drop_denies(&p.join(".git"), |_| None);
    assert!(
        !verified_known(&root, &targets, &f.ctx.sids)
            .iter()
            .any(|t| t.path == ".git")
    );
}

// ---------------------------------------------------------------------------------------
// Final fix wave: one pre-run scan per payload, cheap admissions
// ---------------------------------------------------------------------------------------

/// What every tool call's admission does in the attached folders (no walk).
fn admission(f: &Fixture) -> Result<()> {
    admission_check(&f.ctx.root, &manifest_on_disk(f), &f.host)
}

#[test]
fn admitting_tool_calls_neither_walks_nor_opens_the_marker() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert!(post_run(&f, &pre).is_empty());
    // The user clones a repository between two runs while tool calls are admitted.
    mk(&p.join("clone").join(".git"));
    for _ in 0..5 {
        admission(&f).unwrap();
    }
    assert!(!marker_is_open(&f), "admissions open no check");
    assert!(
        sandbox_denies(&p.join("clone").join(".git")).is_empty(),
        "admissions walk nothing"
    );
    assert!(list_findings(&f.ctx.root.join("provisioning.json")).is_empty());
    // The next payload's single pre-run scan protects it as the user's and says so.
    let pre = pre_run(&f, false).unwrap();
    assert!(
        pre.notes
            .iter()
            .any(|n| { n.starts_with("protected new configuration") && n.contains(r"clone\.git") }),
        "{pre:?}"
    );
    assert_eq!(sandbox_denies(&p.join("clone").join(".git")).len(), 3);
    assert!(post_run(&f, &pre).is_empty());
}

#[test]
fn an_admission_compares_a_marker_left_open_by_a_crash_first() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let _crashed = pre_run(&f, false).unwrap();
    mk(&p.join("sub"));
    std::fs::write(p.join("sub").join(".git"), b"gitdir: x").unwrap();
    let error = admission(&f).unwrap_err();
    assert_eq!(error.code, "attach_findings_pending", "{error}");
    assert!(
        !marker_is_open(&f),
        "the comparison ran and closed the check"
    );
    let listed = list_findings(&f.ctx.root.join("provisioning.json"));
    assert!(
        listed.iter().any(|i| i.path.ends_with(r"sub\.git")),
        "{listed:?}"
    );
}

#[test]
fn a_payload_that_never_started_closes_the_check_it_opened() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let _pre = pre_run(&f, false).unwrap();
    assert!(marker_is_open(&f));
    // Refused after the scan and before the payload existed (a busy port, say).
    abandon_pre_run(&f.ctx.root, &manifest_on_disk(&f)).unwrap();
    assert!(!marker_is_open(&f));
    // What the user makes afterwards is the user's: no finding, protected by the next scan.
    mk(&p.join("clone").join(".git"));
    admission(&f).unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert!(
        pre.notes.iter().any(|n| n.contains(r"clone\.git")),
        "{pre:?}"
    );
    assert!(list_findings(&f.ctx.root.join("provisioning.json")).is_empty());
}

#[test]
fn reviewing_waits_for_a_running_sandbox() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let pre = pre_run(&f, false).unwrap();
    mk(&p.join("sub"));
    std::fs::write(p.join("sub").join(".git"), b"gitdir: x").unwrap();
    post_run(&f, &pre);
    let manifest_path = f.ctx.root.join("provisioning.json");
    let gitfile = std::fs::canonicalize(p).unwrap().join("sub").join(".git");
    let held = hold_invocation_lock(&f);
    assert_eq!(
        accept_finding(&manifest_path, &gitfile).unwrap_err().code,
        "sandbox_busy"
    );
    drop(held);
    accept_finding(&manifest_path, &gitfile).unwrap();
}

/// `update_manifest` must never relabel a manifest's schema: the schema selects the WFP condition
/// bytes that removal compares, so a relabelled old provisioning could no longer be removed.
#[test]
fn updating_the_manifest_keeps_its_schema_and_network_option() {
    let f = fixture();
    let proxy = NetworkProxyManifest {
        ports: ProxyPorts {
            start: 47820,
            end: 47829,
        },
        permit_filter_keys: Vec::new(),
        loopback_exempt: true,
        tree: PathBuf::new(),
        ca_bundle_sha256: String::new(),
    };
    // (schema on disk, network option, schema afterwards)
    for (before, networked, after) in [
        (5, false, 6),
        (6, false, 6),
        (7, true, 7),
        (GIT_OLD_SCHEMA, false, GIT_OLD_SCHEMA),
        (GIT_OLD_NETWORK_SCHEMA, true, GIT_OLD_NETWORK_SCHEMA),
        (CRASH_OLD_SCHEMA, false, CRASH_OLD_SCHEMA),
        (CRASH_OLD_NETWORK_SCHEMA, true, CRASH_OLD_NETWORK_SCHEMA),
        (CONSOLE_POLICY_OLD_SCHEMA, false, CONSOLE_POLICY_OLD_SCHEMA),
        (
            CONSOLE_POLICY_OLD_NETWORK_SCHEMA,
            true,
            CONSOLE_POLICY_OLD_NETWORK_SCHEMA,
        ),
        (SCHEMA, false, SCHEMA),
        (LEGACY_NETWORK_SCHEMA, true, LEGACY_NETWORK_SCHEMA),
        (UDP_PROBE_OLD_SCHEMA, true, UDP_PROBE_OLD_SCHEMA),
        (
            PROXY_AUTH_OLD_NETWORK_SCHEMA,
            true,
            PROXY_AUTH_OLD_NETWORK_SCHEMA,
        ),
        (NETWORK_SCHEMA, true, NETWORK_SCHEMA),
    ] {
        let mut m = manifest_on_disk(&f);
        m.schema_version = before;
        m.network_proxy = networked.then(|| proxy.clone());
        write_trusted(
            &f.ctx.root.join("provisioning.json"),
            &serde_json::to_vec_pretty(&m).unwrap(),
            &f.ctx.trusted_sddl,
        )
        .unwrap();
        f.ctx.update_manifest(|_| {}).unwrap();
        let read = manifest_on_disk(&f);
        assert_eq!(read.schema_version, after, "schema {before}");
        assert_eq!(read.network_proxy.is_some(), networked, "schema {before}");
    }
}

#[test]
fn attaching_to_an_older_provisioning_is_refused_but_detaching_is_not() {
    let f = fixture();
    let mut m = manifest_on_disk(&f);
    for schema in [5, 6, 7] {
        m.schema_version = schema;
        let error = require_attachable_schema(&m, Elevated::Attach).unwrap_err();
        assert_eq!(
            error.code, "sandbox_reprovision_required",
            "schema {schema}"
        );
        require_attachable_schema(&m, Elevated::Detach).unwrap();
    }
    m.schema_version = LEGACY_NETWORK_SCHEMA;
    let error = require_attachable_schema(&m, Elevated::Attach).unwrap_err();
    assert_eq!(error.code, "sandbox_reprovision_required");
    require_attachable_schema(&m, Elevated::Detach).unwrap();
    m.schema_version = UDP_PROBE_OLD_SCHEMA;
    let error = require_attachable_schema(&m, Elevated::Attach).unwrap_err();
    assert_eq!(error.code, "sandbox_reprovision_required");
    assert!(error.message.contains("schema 10"), "{}", error.message);
    require_attachable_schema(&m, Elevated::Detach).unwrap();
    for schema in [GIT_OLD_SCHEMA, GIT_OLD_NETWORK_SCHEMA] {
        m.schema_version = schema;
        let error = require_attachable_schema(&m, Elevated::Attach).unwrap_err();
        assert_eq!(error.code, "sandbox_reprovision_required");
        assert!(
            error.message.contains("cannot pass git settings"),
            "{}",
            error.message
        );
        require_attachable_schema(&m, Elevated::Detach).unwrap();
    }
    for schema in [CRASH_OLD_SCHEMA, CRASH_OLD_NETWORK_SCHEMA] {
        m.schema_version = schema;
        let error = require_attachable_schema(&m, Elevated::Attach).unwrap_err();
        assert_eq!(error.code, "sandbox_reprovision_required");
        assert!(
            error.message.contains("error dialog on your desktop"),
            "{}",
            error.message
        );
        require_attachable_schema(&m, Elevated::Detach).unwrap();
    }
    m.schema_version = PROXY_AUTH_OLD_NETWORK_SCHEMA;
    let error = require_attachable_schema(&m, Elevated::Attach).unwrap_err();
    assert_eq!(error.code, "sandbox_reprovision_required");
    assert!(error.message.contains("schema 15"), "{}", error.message);
    require_attachable_schema(&m, Elevated::Detach).unwrap();
    for schema in [CONSOLE_POLICY_OLD_SCHEMA, CONSOLE_POLICY_OLD_NETWORK_SCHEMA] {
        m.schema_version = schema;
        let error = require_attachable_schema(&m, Elevated::Attach).unwrap_err();
        assert_eq!(error.code, "sandbox_reprovision_required");
        assert!(
            error.message.contains("single-process limit"),
            "{}",
            error.message
        );
        require_attachable_schema(&m, Elevated::Detach).unwrap();
    }
    for schema in [SCHEMA, NETWORK_SCHEMA] {
        m.schema_version = schema;
        require_attachable_schema(&m, Elevated::Attach).unwrap();
        require_attachable_schema(&m, Elevated::Detach).unwrap();
    }
}

// ---------------------------------------------------------------------------------------
// Parent-folder entries (LT6, F13). Every ancestor changed here lives in the test's own
// temporary tree: the context's scope is `Below` that tree.
// ---------------------------------------------------------------------------------------

/// A fixture whose projects sit two levels below the temporary tree: `<outer>\a\b\<name>`.
struct Nested {
    f: Fixture,
    outer: PathBuf,
    a: PathBuf,
    b: PathBuf,
}

fn nested() -> Nested {
    let mut f = fixture();
    let outer = std::fs::canonicalize(f._outer.path()).unwrap();
    let a = outer.join("a");
    let b = a.join("b");
    std::fs::create_dir_all(&b).unwrap();
    std::fs::create_dir_all(a.join("sibling")).unwrap();
    std::fs::create_dir_all(b.join("sibling")).unwrap();
    std::fs::rename(&f.project, b.join("p1")).unwrap();
    f.project = b.join("p1");
    f.ctx.ancestors = AncestorScope::Below(outer.clone());
    Nested { f, outer, a, b }
}

fn second_project(n: &Nested) -> PathBuf {
    let p2 = n.b.join("p2");
    std::fs::create_dir_all(p2.join("src")).unwrap();
    std::fs::write(p2.join("Cargo.toml"), b"[package]").unwrap();
    p2
}

/// The explicit, non-inheritable entries of exactly the parent-folder shape on a directory.
fn ancestor_entries(path: &Path) -> Vec<(u8, u8, u32, String)> {
    summary(path)
        .into_iter()
        .filter(|(kind, flags, mask, sid)| {
            *kind == 0
                && *flags == 0
                && *mask == ancestors::ANCESTOR_RIGHTS
                && (sid == ACCOUNT || sid == PACKAGE)
        })
        .collect()
}

#[test]
fn attach_adds_the_metadata_only_entries_to_the_parents_and_detach_restores_them_exactly() {
    let n = nested();
    let before = [
        &n.outer,
        &n.a,
        &n.b,
        &n.a.join("sibling"),
        &n.b.join("sibling"),
    ]
    .map(|p| descriptor(p));
    let report = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert_eq!(
        report.ancestor_grants,
        [
            plain(&n.a).display().to_string(),
            plain(&n.b).display().to_string()
        ]
    );
    let journal = only_journal(&n.f);
    assert_eq!(journal.ancestor_grants.len(), 2);
    for grant in &journal.ancestor_grants {
        assert_eq!(grant.sids, [ACCOUNT, PACKAGE]);
        assert_eq!(ancestor_entries(&grant.path).len(), 2, "{:?}", grant.path);
    }
    // Only the two parents changed: the folder above them and their other children did not.
    assert_eq!(descriptor(&n.outer), before[0]);
    assert_ne!(descriptor(&n.a), before[1]);
    assert_ne!(descriptor(&n.b), before[2]);
    assert_eq!(descriptor(&n.a.join("sibling")), before[3]);
    assert_eq!(descriptor(&n.b.join("sibling")), before[4]);
    let text = std::fs::read_to_string(n.f.ctx.journal_path(&journal.id)).unwrap();
    assert!(text.contains("ancestor_grants"));
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert_eq!(report.ancestors_removed.len(), 2, "{:?}", report.problems);
    assert!(report.ancestors_kept.is_empty());
    assert_eq!(descriptor(&n.a), before[1]);
    assert_eq!(descriptor(&n.b), before[2]);
    assert_eq!(descriptor(&n.outer), before[0]);
    assert!(ancestor_entries(&n.a).is_empty() && ancestor_entries(&n.b).is_empty());
}

#[test]
fn a_journal_without_the_grant_field_still_detaches_as_before() {
    let mut n = nested();
    // Scope off: nothing is added, and the field is not even written.
    n.f.ctx.ancestors = AncestorScope::Off;
    let before = descriptor(&n.b);
    let report = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert!(report.ancestor_grants.is_empty());
    let journal = only_journal(&n.f);
    let text = std::fs::read_to_string(n.f.ctx.journal_path(&journal.id)).unwrap();
    assert!(!text.contains("ancestor_grants"), "{text}");
    let parsed: AttachJournal = serde_json::from_str(&text).unwrap();
    assert!(parsed.ancestor_grants.is_empty());
    assert_eq!(descriptor(&n.b), before);
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert!(report.ancestors_removed.is_empty() && report.ancestors_kept.is_empty());
    assert!(report.journal_removed);
}

#[test]
fn two_attachments_share_a_parent_entry_and_the_last_detach_removes_it() {
    let n = nested();
    let p2 = second_project(&n);
    let original_b = descriptor(&n.b);
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let with_first = descriptor(&n.b);
    let second = attach_with(&n.f.ctx, &p2, &DenyList::default(), false).unwrap();
    // The second records the shared entries too and adds no duplicate.
    assert_eq!(second.ancestor_grants.len(), 2);
    assert_eq!(descriptor(&n.b), with_first);
    assert_eq!(ancestor_entries(&n.b).len(), 2);
    // Detaching one keeps the entries and says so.
    let first = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert!(
        first.ancestors_removed.is_empty(),
        "{:?}",
        first.ancestors_removed
    );
    assert_eq!(first.ancestors_kept.len(), 2);
    assert_eq!(ancestor_entries(&n.b).len(), 2);
    // The last one removes them and the original descriptor is back.
    let last = detach_with(&n.f.ctx, &p2).unwrap();
    assert_eq!(last.ancestors_removed.len(), 2, "{:?}", last.problems);
    assert!(last.ancestors_kept.is_empty());
    assert_eq!(descriptor(&n.b), original_b);
}

/// Simulates an earlier attach that could not set the entry on `parent`: the entry is gone from
/// the folder and from the journal's record (a failed apply is dropped from it).
fn lose_parent_entry(n: &Nested, parent: &Path) {
    let file = open_object(parent, true).unwrap();
    let security = read_security(&file).unwrap();
    let aces: Vec<Ace> = security
        .aces
        .clone()
        .unwrap()
        .iter()
        .filter(|a| !(a.mask == ancestors::ANCESTOR_RIGHTS && a.flags == 0 && a.kind == 0))
        .cloned()
        .collect();
    write_dacl(&file, &aces, security.control, security.revision, None).unwrap();
    let (serial, file_id) = identity(&file).unwrap();
    let mut journal = only_journal(&n.f);
    journal
        .ancestor_grants
        .retain(|g| (g.volume_serial, &g.file_id) != (serial, &file_id));
    n.f.ctx.write_journal(&journal).unwrap();
}

/// What `Locations::from_manifest` records for the attachments (the rest of its environment
/// would refuse a temp folder), so a repeated attach sees the folder in `locations.attached`.
fn record_attached(n: &mut Nested) {
    let manifest = manifest_on_disk(&n.f);
    n.f.ctx.locations.attached = manifest
        .attachments
        .iter()
        .map(|a| a.path.clone())
        .collect();
    assert!(!n.f.ctx.locations.attached.is_empty());
}

#[test]
fn an_attached_folder_passes_the_location_check_only_as_itself() {
    let locations = Locations {
        primary_workspace: Some(PathBuf::from(r"C:\Users\me\werkworker-workspace")),
        attached: vec![PathBuf::from(r"D:\work\proj")],
        ..Locations::default()
    };
    for path in [r"D:\work\proj", r"d:\WORK\proj\", r"\\?\D:\work\proj"] {
        check_location(Path::new(path), &locations).unwrap_or_else(|e| panic!("{path}: {e}"));
    }
    for path in [
        r"D:\work\proj\sub",
        r"D:\work",
        r"C:\Users\me\werkworker-workspace",
        r"C:\Users\me\werkworker-workspace\sub",
        r"C:\Users\me",
    ] {
        let error = check_location(Path::new(path), &locations).unwrap_err();
        assert_eq!(error.code, "attach_refused", "{path}");
    }
    // The primary workspace stays refused even when it is also listed as attached.
    let both = Locations {
        attached: vec![PathBuf::from(r"C:\Users\me\werkworker-workspace")],
        ..locations
    };
    let error = check_location(Path::new(r"C:\Users\me\werkworker-workspace"), &both).unwrap_err();
    assert_eq!(error.code, "attach_refused");
}

#[test]
fn a_repeated_attach_works_when_the_manifest_lists_the_folder() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let again = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert!(again.already_attached && again.ancestors_added.is_empty());
    assert_eq!(again.warnings, ["Already attached; nothing was changed"]);
    // A missing parent entry is retried through the same path.
    lose_parent_entry(&n, &n.b);
    let retry = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert_eq!(retry.ancestors_added, [plain(&n.b).display().to_string()]);
    // A folder next to it that overlaps it is still refused.
    let inner = n.f.project.join("src");
    let error = attach_with(&n.f.ctx, &inner, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_refused");
}

#[test]
fn a_replaced_folder_at_an_attached_path_gets_no_entries_on_repeat() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    lose_parent_entry(&n, &n.b);
    let mut journal = only_journal(&n.f);
    journal.file_id = format!("{}00", journal.file_id);
    n.f.ctx.write_journal(&journal).unwrap();
    let again = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert!(again.already_attached && again.ancestors_added.is_empty());
    assert!(ancestor_entries(&n.b).is_empty());
}

#[test]
fn only_a_complete_attachment_is_planned_as_a_retry() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let canonical = std::fs::canonicalize(&n.f.project).unwrap();
    let manifest = manifest_on_disk(&n.f);
    let plan = |n: &Nested| recorded_as_attached(&n.f.ctx, &manifest, &canonical);
    assert!(plan(&n).unwrap(), "attached: only a retry");
    // An unrelated folder is a new attach.
    let other = std::fs::canonicalize(&n.b).unwrap();
    assert!(!recorded_as_attached(&n.f.ctx, &manifest, &other).unwrap());
    // Interrupted attach and detach in progress (manifest and journal agree on the state).
    let mut journal = only_journal(&n.f);
    journal.status = AttachmentState::Attaching;
    n.f.ctx.write_journal(&journal).unwrap();
    assert!(
        !plan(&n).unwrap(),
        "attaching: counted and confirmed as a new attach"
    );
    journal.status = AttachmentState::Detaching;
    n.f.ctx.write_journal(&journal).unwrap();
    assert_eq!(plan(&n).unwrap_err().code, "attach_pending");
    // A recorded folder without a journal is refused before the administrator prompt.
    std::fs::remove_file(n.f.ctx.journal_path(&journal.id)).unwrap();
    assert_eq!(plan(&n).unwrap_err().code, "attach_journal_missing");
}

fn sandbox_entries(path: &Path) -> usize {
    summary(path)
        .iter()
        .filter(|(_, _, _, sid)| [ACCOUNT, PACKAGE, WRITER].contains(&sid.as_str()))
        .count()
}

#[test]
fn detach_without_a_journal_strips_every_sandbox_entry_and_keeps_user_entries() {
    let mut n = nested();
    add_user_ace(&n.f.project, 0, 0x1200a9);
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let paths = [
        n.f.project.clone(),
        n.f.project.join("src"),
        n.f.project.join("src").join("main.rs"),
        n.f.project.join(".git"),
        n.f.project.join(".git").join("config"),
    ];
    for path in &paths {
        assert!(sandbox_entries(path) > 0, "{}", path.display());
    }
    assert!(
        paths
            .iter()
            .any(|p| summary(p).iter().any(|(k, _, _, _)| *k == DENY_ACE)),
        "the attach put deny entries on protected paths"
    );
    let id = only_journal(&n.f).id;
    std::fs::remove_file(n.f.ctx.journal_path(&id)).unwrap();
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert!(report.journal_missing && !report.journal_removed);
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("original permissions could not be restored")),
        "{:?}",
        report.problems
    );
    for path in &paths {
        assert_eq!(sandbox_entries(path), 0, "{}", path.display());
    }
    // The user's own entry stays; the record is gone.
    assert!(has(&summary(&n.f.project), 0, OTHER));
    assert!(manifest_on_disk(&n.f).attachments.is_empty());
    // The folder is clean now: a second detach says it is not attached, a fresh attach works.
    n.f.ctx.locations.attached.clear();
    assert_eq!(
        detach_with(&n.f.ctx, &n.f.project).unwrap_err().code,
        "detach_failed"
    );
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
}

#[test]
fn a_failed_strip_keeps_the_record() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let id = only_journal(&n.f).id;
    std::fs::remove_file(n.f.ctx.journal_path(&id)).unwrap();
    // A folder the host itself may not list cannot be walked: its content is not stripped.
    let sealed = n.f.project.join("src");
    let file = open_object(&sealed, true).unwrap();
    let security = read_security(&file).unwrap();
    let mut aces = security.aces.clone().unwrap();
    insert_explicit_deny(&mut aces, Ace::new(DENY_ACE, 0, 0x1, &n.f.host).unwrap());
    write_dacl(&file, &aces, security.control, security.revision, None).unwrap();
    let error = detach_with(&n.f.ctx, &n.f.project).unwrap_err();
    assert_eq!(error.code, "detach_failed");
    assert!(
        error.message.contains("the record was kept"),
        "{}",
        error.message
    );
    assert_eq!(manifest_on_disk(&n.f).attachments.len(), 1);
    // Repeating it works once nothing blocks.
    write_dacl(
        &file,
        &security.aces.clone().unwrap(),
        security.control,
        security.revision,
        None,
    )
    .unwrap();
    drop(file);
    detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert!(manifest_on_disk(&n.f).attachments.is_empty());
    assert_eq!(sandbox_entries(&n.f.project.join("src").join("main.rs")), 0);
}

#[test]
fn detach_with_an_unreadable_journal_names_it_and_strips_the_entries() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let id = only_journal(&n.f).id;
    let journal_file = n.f.ctx.journal_path(&id);
    std::fs::write(&journal_file, b"{ not json").unwrap();
    // Attach points at the same route before any prompt.
    // The refusal names the journal file.
    let error = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_journal_missing");
    assert!(
        error.message.contains(&journal_file.display().to_string()),
        "{}",
        error.message
    );
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert!(report.journal_missing);
    let text = report.problems.join("\n");
    assert!(text.contains("was kept as"), "{text}");
    // The journal is never deleted: it moved out of the `attachment-*.json` pattern.
    assert!(!journal_file.exists());
    let kept: Vec<_> = std::fs::read_dir(&n.f.ctx.root)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("attachment-{id}.unreadable-"))
        })
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(std::fs::read(kept[0].path()).unwrap(), b"{ not json");
    assert!(journal_paths(&n.f.ctx.root).is_empty());
    assert_eq!(sandbox_entries(&n.f.project), 0);
    assert!(manifest_on_disk(&n.f).attachments.is_empty());
}

#[test]
fn only_a_parse_or_schema_failure_makes_a_journal_unusable() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let journal = only_journal(&n.f);
    let file = n.f.ctx.journal_path(&journal.id);
    assert!(matches!(classify_journal(&file), JournalFile::Readable));
    // A wrong schema or an unknown field (version skew) is unusable, not "gone".
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let original = std::fs::read(&file).unwrap();
    value["schema"] = serde_json::json!(9999);
    std::fs::write(&file, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(matches!(classify_journal(&file), JournalFile::Unparsable));
    value["schema"] = serde_json::json!(journal.schema);
    value["from_a_newer_build"] = serde_json::json!(1);
    std::fs::write(&file, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(matches!(classify_journal(&file), JournalFile::Unparsable));
    std::fs::write(&file, &original).unwrap();
    // A read error (here a sharing violation) is transient: detach refuses and keeps everything.
    let locked = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&file)
        .unwrap();
    assert!(matches!(classify_journal(&file), JournalFile::Io(_)));
    let error = detach_with(&n.f.ctx, &n.f.project).unwrap_err();
    assert_eq!(error.code, "detach_failed");
    assert!(sandbox_entries(&n.f.project) > 0);
    drop(locked);
    assert!(matches!(
        classify_journal(&n.f.ctx.root.join("attachment-000000000000.json")),
        JournalFile::Missing
    ));
}

#[test]
fn a_folder_inside_a_live_attachment_is_not_cleaned_as_unrecorded() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let inner = n.f.project.join("src");
    assert!(sandbox_entries(&inner) > 0, "inherited entries are there");
    let before = descriptor(&inner);
    let error = detach_with(&n.f.ctx, &inner).unwrap_err();
    assert_eq!(error.code, "detach_failed");
    assert!(error.message.contains("overlaps"), "{}", error.message);
    assert_eq!(descriptor(&inner), before);
    assert_eq!(manifest_on_disk(&n.f).attachments.len(), 1);
}

#[test]
fn a_renamed_attached_folder_is_refused_and_its_journal_stays() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let moved = n.b.join("p1-moved");
    std::fs::rename(&n.f.project, &moved).unwrap();
    let error = detach_with(&n.f.ctx, &moved).unwrap_err();
    assert_eq!(error.code, "attach_identity_mismatch");
    assert!(
        error.message.contains("recorded as attached at")
            && error.message.contains("Rename or move it back to")
            && !error.message.contains("on the recorded path"),
        "{}",
        error.message
    );
    assert!(sandbox_entries(&moved) > 0);
    assert_eq!(journal_paths(&n.f.ctx.root).len(), 1);
    assert_eq!(manifest_on_disk(&n.f).attachments.len(), 1);
}

/// The identity of a folder that existed below `base` and was deleted again.
fn gone_identity(base: &Path) -> (u64, String) {
    let dir = base.join("deleted-again");
    std::fs::create_dir(&dir).unwrap();
    let found = identity(&open_object(&dir, false).unwrap()).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    found
}

#[test]
fn a_folder_is_found_by_its_identity_after_a_move_and_known_gone_after_a_delete() {
    let outer = test_cleanup::scratch_dir();
    let base = std::fs::canonicalize(outer.path()).unwrap();
    let old = base.join("old");
    std::fs::create_dir(&old).unwrap();
    let (serial, id) = identity(&open_object(&old, false).unwrap()).unwrap();
    let new = base.join("sub").join("new");
    std::fs::create_dir(base.join("sub")).unwrap();
    std::fs::rename(&old, &new).unwrap();
    match whereabouts(&old, serial, &id) {
        Whereabouts::Moved(now) => assert_eq!(norm(&now), norm(&new)),
        other => panic!("{other:?}"),
    }
    // Another volume serial or a broken identity cannot be told.
    assert!(matches!(
        whereabouts(&old, serial ^ 1, &id),
        Whereabouts::Unknown(_)
    ));
    assert!(matches!(
        whereabouts(&old, serial, "zz"),
        Whereabouts::Unknown(_)
    ));
    std::fs::remove_dir(&new).unwrap();
    assert_eq!(whereabouts(&old, serial, &id), Whereabouts::Gone);
}

#[test]
fn detach_of_the_recorded_path_of_a_moved_folder_keeps_its_journal_and_record() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let journal_before = std::fs::read(n.f.ctx.journal_path(&only_journal(&n.f).id)).unwrap();
    let moved = n.a.join("p1-moved");
    std::fs::rename(&n.f.project, &moved).unwrap();
    let manifest_path = n.f.ctx.manifest_path();
    for error in [
        detach_with(&n.f.ctx, &n.f.project).unwrap_err(),
        // The same refusal before the administrator prompt.
        journal_less_reason(&manifest_path, &n.f.project)
            .err()
            .unwrap(),
    ] {
        assert_eq!(error.code, "attach_identity_mismatch");
        assert!(
            error.message.contains(&plain(&moved).display().to_string())
                && error.message.contains("Rename or move it back to")
                && error
                    .message
                    .contains("the journal and the record were kept"),
            "{}",
            error.message
        );
    }
    // Nothing was written: the journal (still `attached`), the record and the entries stay.
    let id = only_journal(&n.f).id;
    assert_eq!(
        std::fs::read(n.f.ctx.journal_path(&id)).unwrap(),
        journal_before
    );
    assert_eq!(manifest_on_disk(&n.f).attachments.len(), 1);
    assert!(sandbox_entries(&moved) > 0);
    // Another folder at the recorded path: the refusal says where the attached one is now.
    std::fs::create_dir(&n.f.project).unwrap();
    let error = detach_with(&n.f.ctx, &n.f.project).unwrap_err();
    assert_eq!(error.code, "attach_identity_mismatch");
    assert!(
        error
            .message
            .contains(&format!("is now at {}", plain(&moved).display())),
        "{}",
        error.message
    );
    std::fs::remove_dir(&n.f.project).unwrap();
    // The named step works: moved back, it detaches normally.
    std::fs::rename(&moved, &n.f.project).unwrap();
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert!(report.journal_removed && !report.folder_missing);
    assert_eq!(sandbox_entries(&n.f.project), 0);
}

#[test]
fn a_moved_folder_without_a_journal_keeps_its_record_too() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    std::fs::remove_file(n.f.ctx.journal_path(&only_journal(&n.f).id)).unwrap();
    let moved = n.a.join("p1-moved");
    std::fs::rename(&n.f.project, &moved).unwrap();
    let error = detach_with(&n.f.ctx, &n.f.project).unwrap_err();
    assert_eq!(error.code, "attach_identity_mismatch");
    assert!(
        error.message.contains("the record was kept"),
        "{}",
        error.message
    );
    assert_eq!(
        journal_less_reason(&n.f.ctx.manifest_path(), &n.f.project)
            .err()
            .unwrap()
            .code,
        "attach_identity_mismatch"
    );
    assert_eq!(manifest_on_disk(&n.f).attachments.len(), 1);
    assert!(sandbox_entries(&moved) > 0);
    // `ww sandbox remove` refuses the same way instead of dropping it.
    let results = detach_all(&n.f.ctx);
    assert!(results.iter().all(|(_, r)| r.is_err()), "{results:?}");
    assert_eq!(manifest_on_disk(&n.f).attachments.len(), 1);
}

#[test]
fn a_missing_folder_whose_volume_cannot_be_checked_keeps_its_journal() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    std::fs::remove_dir_all(&n.f.project).unwrap();
    // Recorded on another volume (a drive that is not connected now).
    let mut journal = only_journal(&n.f);
    journal.volume_serial ^= 1;
    n.f.ctx.write_journal(&journal).unwrap();
    let error = detach_journal(&n.f.ctx, &mut journal.clone()).unwrap_err();
    assert_eq!(error.code, "detach_failed");
    assert!(
        error.message.contains("cannot be checked")
            && error.message.contains("--keep-unrestorable-attachments"),
        "{}",
        error.message
    );
    assert_eq!(only_journal(&n.f).status, AttachmentState::Attached);
    assert_eq!(manifest_on_disk(&n.f).attachments.len(), 1);
}

#[test]
fn inherited_sandbox_entries_name_the_parent_folder_that_passes_them_on() {
    let n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    // The project's journal and record are lost: it is a leftover that passes its entries on.
    std::fs::remove_file(n.f.ctx.journal_path(&only_journal(&n.f).id)).unwrap();
    n.f.ctx.update_manifest(|m| m.attachments.clear()).unwrap();
    let created = n.f.project.join("made-later");
    std::fs::create_dir(&created).unwrap();
    let existing = n.f.project.join("src");
    let named = format!("ww sandbox detach \"{}\"", plain(&n.f.project).display());
    for inner in [&created, &existing] {
        assert!(sandbox_entries(inner) > 0);
        let before = descriptor(inner);
        let error = attach_with(&n.f.ctx, inner, &DenyList::default(), false).unwrap_err();
        assert_eq!(error.code, "attach_sandbox_entries");
        assert!(
            error.message.contains(&named) && error.message.contains("inherits"),
            "{}",
            error.message
        );
        // Detach of the inner folder names the same parent instead of "not attached".
        let error = detach_with(&n.f.ctx, inner).unwrap_err();
        assert_eq!(error.code, "detach_failed");
        assert!(error.message.contains(&named), "{}", error.message);
        assert_eq!(descriptor(inner), before);
    }
    // The named step works: the entries are gone below it too, and the parent attaches again.
    detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert_eq!(sandbox_entries(&created), 0);
    assert_eq!(sandbox_entries(&existing), 0);
    no_sandbox_entries_refusal(attach_with(&n.f.ctx, &created, &DenyList::default(), false));
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
}

/// After a detach without journal only the Low label it cannot undo may still be in the way
/// of an attach (documented); the sandbox entries no longer are.
fn no_sandbox_entries_refusal(result: Result<AttachReport>) {
    if let Err(error) = result {
        assert!(
            error.code == "attach_refused" && error.message.contains("integrity label"),
            "{error}"
        );
    }
}

#[test]
fn a_folder_inside_a_live_attachment_gets_the_overlap_reason_both_ways() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let created = n.f.project.join("made-later");
    std::fs::create_dir(&created).unwrap();
    assert!(!explicit_sandbox_entry(
        &read_security(&open_object(&created, false).unwrap())
            .unwrap()
            .aces
            .unwrap(),
        &n.f.ctx.sids
    ));
    let attach = attach_with(&n.f.ctx, &created, &DenyList::default(), false).unwrap_err();
    assert_eq!(attach.code, "attach_refused");
    let detach = detach_with(&n.f.ctx, &created).unwrap_err();
    assert_eq!(detach.code, "detach_failed");
    for message in [&attach.message, &detach.message] {
        assert!(message.contains("overlaps"), "{message}");
    }
}

#[test]
fn stale_inherited_entries_of_a_folder_moved_out_are_removed_by_its_own_detach() {
    let n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let created = n.f.project.join("made-later");
    std::fs::create_dir(&created).unwrap();
    let out = n.a.join("moved-out");
    std::fs::rename(&created, &out).unwrap();
    assert!(
        sandbox_entries(&out) > 0,
        "a move keeps the inherited entries"
    );
    let error = attach_with(&n.f.ctx, &out, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_sandbox_entries");
    assert!(
        error
            .message
            .contains(&format!("ww sandbox detach \"{}\"", plain(&out).display())),
        "{}",
        error.message
    );
    let report = detach_with(&n.f.ctx, &out).unwrap();
    assert!(report.journal_missing);
    assert_eq!(sandbox_entries(&out), 0);
    // The live attachment is untouched, and the folder attaches now.
    assert!(sandbox_entries(&n.f.project) > 0);
    assert_eq!(journal_paths(&n.f.ctx.root).len(), 1);
    no_sandbox_entries_refusal(attach_with(&n.f.ctx, &out, &DenyList::default(), false));
}

#[test]
fn only_an_explicit_sandbox_entry_counts_as_a_leftover() {
    let sids = sids("S-1-5-21-1-2-3-1000");
    let explicit = Ace::new(0, OI | CI, 0x1f01ff, ACCOUNT).unwrap();
    let inherited = Ace::new(0, OI | CI | INH, 0x1f01ff, ACCOUNT).unwrap();
    assert!(explicit_sandbox_entry(&[explicit], &sids));
    assert!(!explicit_sandbox_entry(&[inherited], &sids));
}

#[test]
fn a_parent_entry_that_cannot_be_removed_keeps_the_record() {
    let n = nested();
    // The identity of a folder that existed on this volume and was deleted: detach checks that
    // a missing folder was not moved elsewhere.
    let (volume_serial, file_id) = gone_identity(&n.outer);
    let entry = |path: PathBuf| Attachment {
        id: "0123456789ab".into(),
        path,
        volume_serial,
        file_id: file_id.clone(),
        deny_paths: Vec::new(),
        state: AttachmentState::Attached,
    };
    // A parent that carries the entry but cannot be opened for writing keeps the record, and
    // the message names exactly that parent with the manual command.
    let sealed = n.outer.join("sealed");
    std::fs::create_dir(&sealed).unwrap();
    {
        let file = open_object(&sealed, true).unwrap();
        let security = read_security(&file).unwrap();
        let mut aces = security.aces.clone().unwrap();
        for sid in [ACCOUNT, PACKAGE] {
            insert_explicit_allow(
                &mut aces,
                Ace::new(0, 0, ancestors::ANCESTOR_RIGHTS, sid).unwrap(),
            );
        }
        write_dacl(&file, &aces, security.control, security.revision, None).unwrap();
    }
    deny_owner_write_dac(&sealed);
    let error = detach_without_journal(&n.f.ctx, &entry(sealed.join("p")), false).unwrap_err();
    assert_eq!(error.code, "detach_failed");
    assert!(
        error.message.contains("parent folder entries could not be"),
        "{}",
        error.message
    );
    assert!(error.message.contains("icacls"), "{}", error.message);
    assert!(error.message.contains("sealed"), "{}", error.message);
    assert_eq!(ancestor_entries(&sealed).len(), 2);
    // A file at a parent position (the folder that got the entry was replaced) carries nothing
    // of the sandbox's: noted, never a failure that a repeat could not get past.
    let blocker = n.outer.join("blocker");
    std::fs::write(&blocker, b"x").unwrap();
    n.f.ctx
        .update_manifest(|m| m.attachments.push(entry(blocker.join("p"))))
        .unwrap();
    let report = detach_without_journal(&n.f.ctx, &entry(blocker.join("p")), false).unwrap();
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("blocker") && p.contains("no longer a plain folder")),
        "{:?}",
        report.problems
    );
    assert!(manifest_on_disk(&n.f).attachments.is_empty());
    // One that no longer exists has nothing to clean.
    n.f.ctx
        .update_manifest(|m| m.attachments.push(entry(n.outer.join("gone").join("p"))))
        .unwrap();
    let report =
        detach_without_journal(&n.f.ctx, &entry(n.outer.join("gone").join("p")), false).unwrap();
    assert!(report.folder_missing && report.ancestors_removed.is_empty());
    assert!(manifest_on_disk(&n.f).attachments.is_empty());
}

#[test]
fn a_parent_another_journal_vouches_for_is_never_opened_for_writing() {
    let n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert_eq!(ancestor_entries(&n.b).len(), 2);
    // Neither parent may be opened for writing: the live attachment's journal vouches for both,
    // so the journal-less record beside it is detached without touching them.
    deny_owner_write_dac(&n.a);
    deny_owner_write_dac(&n.b);
    let (volume_serial, file_id) = gone_identity(&n.outer);
    let entry = Attachment {
        id: "0123456789ab".into(),
        path: n.b.join("gone"),
        volume_serial,
        file_id,
        deny_paths: Vec::new(),
        state: AttachmentState::Attached,
    };
    let report = detach_without_journal(&n.f.ctx, &entry, false).unwrap();
    assert!(report.ancestors_removed.is_empty());
    assert_eq!(report.ancestors_kept.len(), 2, "{:?}", report.problems);
    assert_eq!(ancestor_entries(&n.a).len(), 2);
    assert_eq!(ancestor_entries(&n.b).len(), 2);
}

#[test]
fn detach_without_a_journal_lists_the_findings_it_removes() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let id = only_journal(&n.f).id;
    write_findings(
        &n.f.ctx.root,
        &id,
        &[Finding {
            path: "x".into(),
            kind: "k".into(),
            owner: "you".into(),
            ..Default::default()
        }],
    )
    .unwrap();
    std::fs::remove_file(n.f.ctx.journal_path(&id)).unwrap();
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("was not reviewed")),
        "{:?}",
        report.problems
    );
    assert!(!findings_path(&n.f.ctx.root, &id).exists());
}

#[test]
fn a_fresh_attach_refuses_a_folder_that_still_carries_sandbox_entries() {
    let n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    // The journal and the record are gone, the entries stay.
    let id = only_journal(&n.f).id;
    std::fs::remove_file(n.f.ctx.journal_path(&id)).unwrap();
    n.f.ctx.update_manifest(|m| m.attachments.clear()).unwrap();
    let error = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_sandbox_entries");
    assert!(journal_paths(&n.f.ctx.root).is_empty());
    // Detach removes them (no record, but the folder holds the sandbox's entries) ...
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert!(report.journal_missing);
    assert_eq!(sandbox_entries(&n.f.project), 0);
    // ... after which the attach is accepted, and detach of a clean folder is refused.
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert_eq!(
        detach_with(&n.f.ctx, &n.f.project).unwrap_err().code,
        "detach_failed"
    );
}

#[test]
fn removal_strips_a_journal_less_record_instead_of_ignoring_it() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let id = only_journal(&n.f).id;
    std::fs::remove_file(n.f.ctx.journal_path(&id)).unwrap();
    let results = detach_all(&n.f.ctx);
    assert_eq!(results.len(), 1);
    assert!(results[0].1.is_ok(), "{results:?}");
    assert_eq!(sandbox_entries(&n.f.project), 0);
    assert!(manifest_on_disk(&n.f).attachments.is_empty());
}

#[test]
fn the_removal_context_takes_the_parent_entries_of_a_journal_less_record() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    assert_eq!(ancestor_entries(&n.a).len(), 2);
    assert_eq!(ancestor_entries(&n.b).len(), 2);
    let id = only_journal(&n.f).id;
    std::fs::remove_file(n.f.ctx.journal_path(&id)).unwrap();
    // Built exactly as `ww sandbox remove` builds it. Its scope covers every parent (here also
    // the real ones above the temporary tree, which carry no entry of these synthetic SIDs and
    // are only read). Only the location rules and the file ACL are the fixture's: the real
    // ones refuse a temporary folder below AppData and need an administrator to write.
    let pin = Pinned::open(&n.f.ctx.root, "provisioning root").unwrap();
    let mut removal = Context::from_verified_for_removal(&pin, &manifest_on_disk(&n.f)).unwrap();
    assert_eq!(removal.ancestors, AncestorScope::All);
    removal.locations = n.f.ctx.locations.clone();
    removal.trusted_sddl = n.f.ctx.trusted_sddl.clone();
    let results = detach_all(&removal);
    assert_eq!(results.len(), 1);
    let report = results[0].1.as_ref().unwrap();
    assert_eq!(report.ancestors_removed.len(), 2, "{:?}", report.problems);
    assert!(ancestor_entries(&n.a).is_empty());
    assert!(ancestor_entries(&n.b).is_empty());
    assert_eq!(sandbox_entries(&n.f.project), 0);
    assert!(manifest_on_disk(&n.f).attachments.is_empty());
}

#[test]
fn a_recorded_attachment_without_a_journal_is_never_attached_over() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let before = descriptor(&n.f.project);
    std::fs::remove_file(n.f.ctx.journal_path(&only_journal(&n.f).id)).unwrap();
    let error = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap_err();
    assert_eq!(error.code, "attach_journal_missing");
    assert_eq!(descriptor(&n.f.project), before);
    assert!(journal_paths(&n.f.ctx.root).is_empty());
}

#[test]
fn a_repeated_attach_with_every_parent_entry_in_place_changes_nothing() {
    let n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let before = (descriptor(&n.a), descriptor(&n.b), descriptor(&n.f.project));
    let journal_before = std::fs::read(n.f.ctx.journal_path(&only_journal(&n.f).id)).unwrap();
    let again = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert!(again.already_attached && again.ancestors_added.is_empty());
    assert_eq!(again.warnings, ["Already attached; nothing was changed"]);
    assert_eq!(
        before,
        (descriptor(&n.a), descriptor(&n.b), descriptor(&n.f.project))
    );
    let journal_after = std::fs::read(n.f.ctx.journal_path(&only_journal(&n.f).id)).unwrap();
    assert_eq!(journal_before, journal_after);
}

#[test]
fn a_repeated_attach_adds_only_the_missing_parent_entry_and_detach_removes_it() {
    let n = nested();
    let (original_a, original_b) = (descriptor(&n.a), descriptor(&n.b));
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let with_a = descriptor(&n.a);
    let project = descriptor(&n.f.project);
    lose_parent_entry(&n, &n.b);
    assert_eq!(descriptor(&n.b), original_b);
    assert_eq!(only_journal(&n.f).ancestor_grants.len(), 1);
    let again = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert!(!again.already_attached, "{:?}", again.warnings);
    assert_eq!(again.ancestors_added, [plain(&n.b).display().to_string()]);
    assert_eq!(again.ancestor_grants.len(), 2);
    // Only the missing entry was set; the other parent and the folder itself are untouched.
    assert_eq!(ancestor_entries(&n.b).len(), 2);
    assert_eq!(descriptor(&n.a), with_a);
    assert_eq!(descriptor(&n.f.project), project);
    // It is journalled, so detach takes it away again and restores the originals.
    let journal = only_journal(&n.f);
    assert_eq!(journal.ancestor_grants.len(), 2);
    assert_eq!(journal.status, AttachmentState::Attached);
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert_eq!(report.ancestors_removed.len(), 2, "{:?}", report.problems);
    assert_eq!(descriptor(&n.a), original_a);
    assert_eq!(descriptor(&n.b), original_b);
    // A further repeat is a no-op once everything is there.
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let steady = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert!(steady.already_attached);
}

#[test]
fn a_recorded_but_absent_parent_entry_is_written_again_without_a_duplicate_record() {
    let n = nested();
    let (original_a, original_b) = (descriptor(&n.a), descriptor(&n.b));
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let with_a = descriptor(&n.a);
    // The journal still records b, but the entry is gone from the folder (killed tool, icacls).
    let file = open_object(&n.b, true).unwrap();
    let security = read_security(&file).unwrap();
    let aces: Vec<Ace> = security
        .aces
        .clone()
        .unwrap()
        .iter()
        .filter(|a| !(a.mask == ancestors::ANCESTOR_RIGHTS && a.flags == 0 && a.kind == 0))
        .cloned()
        .collect();
    write_dacl(&file, &aces, security.control, security.revision, None).unwrap();
    drop(file);
    assert!(ancestor_entries(&n.b).is_empty());
    assert_eq!(only_journal(&n.f).ancestor_grants.len(), 2);
    let again = attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    assert_eq!(again.ancestors_added, [plain(&n.b).display().to_string()]);
    assert_eq!(ancestor_entries(&n.b).len(), 2);
    assert_eq!(descriptor(&n.a), with_a);
    let journal = only_journal(&n.f);
    assert_eq!(journal.ancestor_grants.len(), 2, "no duplicate record");
    for grant in &journal.ancestor_grants {
        assert_eq!(grant.sids, [ACCOUNT, PACKAGE]);
    }
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert_eq!(report.ancestors_removed.len(), 2, "{:?}", report.problems);
    assert_eq!(descriptor(&n.a), original_a);
    assert_eq!(descriptor(&n.b), original_b);
}

#[test]
fn remove_detaches_every_attachment_and_leaves_no_parent_entry() {
    let n = nested();
    let p2 = second_project(&n);
    let (original_a, original_b) = (descriptor(&n.a), descriptor(&n.b));
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    attach_with(&n.f.ctx, &p2, &DenyList::default(), false).unwrap();
    let results = detach_all(&n.f.ctx);
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|(_, r)| r.is_ok()), "{results:?}");
    assert!(journal_paths(&n.f.ctx.root).is_empty());
    assert_eq!(descriptor(&n.a), original_a);
    assert_eq!(descriptor(&n.b), original_b);
    assert!(ancestor_entries(&n.a).is_empty() && ancestor_entries(&n.b).is_empty());
}

#[test]
fn a_replaced_or_vanished_parent_is_reported_and_never_touched() {
    let n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let mut journal = only_journal(&n.f);
    // A directory that is not the one that got the entry (same path, other identity) ...
    let replaced = n.a.join("replaced");
    std::fs::create_dir_all(&replaced).unwrap();
    let before = descriptor(&replaced);
    let (serial, file_id) = identity(&open_object(&replaced, false).unwrap()).unwrap();
    journal.ancestor_grants.push(ancestors::AncestorGrant {
        path: replaced.clone(),
        volume_serial: serial,
        file_id: format!("{file_id}00"),
        sids: vec![ACCOUNT.into(), PACKAGE.into()],
    });
    // ... and one that no longer exists.
    let gone = n.a.join("gone");
    journal.ancestor_grants.push(ancestors::AncestorGrant {
        path: gone.clone(),
        volume_serial: serial,
        file_id,
        sids: vec![PACKAGE.into()],
    });
    n.f.ctx.write_journal(&journal).unwrap();
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert_eq!(report.ancestors_removed.len(), 2, "{:?}", report.problems);
    assert_eq!(descriptor(&replaced), before);
    let text = report.problems.join("\n");
    assert!(
        text.contains("replaced or moved") && text.contains(&replaced.display().to_string()),
        "{text}"
    );
    assert!(
        text.contains("no longer exists") && text.contains(&gone.display().to_string()),
        "{text}"
    );
    assert!(report.journal_removed);
}

/// A scope of `Off` (every unit test's default) changes no parent at all.
#[test]
fn nothing_outside_the_scope_is_ever_changed() {
    let mut n = nested();
    let before = descriptor(&n.a);
    n.f.ctx.ancestors = AncestorScope::Off;
    let (planned, warnings) = ancestors::plan(&n.f.ctx, &n.f.project, "x", &[], true);
    assert!(planned.is_empty() && warnings.is_empty());
    assert_eq!(descriptor(&n.a), before);
}

/// Native cell: the entry on a temporary tree is exact (principal, rights, not inheritable),
/// only the target's descriptor changes, and removal restores it byte for byte.
#[test]
#[ignore = "native: changes the permissions of temporary folders"]
fn native_parent_entry_is_exact_local_and_restored_byte_for_byte() {
    let mut n = nested();
    let child = n.b.join("sibling");
    let (before_b, before_child, before_a) =
        (descriptor(&n.b), descriptor(&child), descriptor(&n.a));
    // A journal of an attachment that added nothing, to hand to `remove`.
    n.f.ctx.ancestors = AncestorScope::Off;
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let mut journal = only_journal(&n.f);
    n.f.ctx.ancestors = AncestorScope::Below(n.outer.clone());
    let (planned, warnings) = ancestors::plan(&n.f.ctx, &n.f.project, &journal.id, &[], true);
    assert!(warnings.is_empty(), "{warnings:?}");
    // Planning changes nothing.
    assert_eq!(descriptor(&n.b), before_b);
    let grants: Vec<_> = planned
        .into_iter()
        .filter(|g| g.path == plain(&n.b))
        .collect();
    assert_eq!(grants.len(), 1);
    let (applied, failed) = ancestors::apply(&grants);
    assert!(failed.is_empty(), "{failed:?}");
    assert_eq!(applied, grants);
    // Exactly one explicit, non-inheritable allow per principal with exactly the three rights.
    let added: Vec<_> = summary(&n.b)
        .into_iter()
        .filter(|e| e.3 == ACCOUNT || e.3 == PACKAGE)
        .collect();
    assert_eq!(added.len(), 2, "{added:?}");
    for sid in [ACCOUNT, PACKAGE] {
        assert!(
            added.contains(&(0, 0, ancestors::ANCESTOR_RIGHTS, sid.to_owned())),
            "{sid}: {added:?}"
        );
    }
    // Applying again changes nothing; children and the folder above are untouched.
    let once = descriptor(&n.b);
    ancestors::apply(&grants);
    assert_eq!(descriptor(&n.b), once);
    assert_eq!(descriptor(&child), before_child);
    assert_eq!(descriptor(&n.a), before_a);
    journal.ancestor_grants = grants;
    let removal = ancestors::remove(&n.f.ctx, &journal);
    assert_eq!(removal.removed, [plain(&n.b)], "{:?}", removal.problems);
    assert_eq!(descriptor(&n.b), before_b);
    assert_eq!(descriptor(&child), before_child);
    assert_eq!(descriptor(&n.a), before_a);
}

#[test]
fn run_probe_sees_a_held_invocation_lock_without_taking_it() {
    let f = fixture();
    let lock = f.ctx.root.join("invocation.lock");
    let _ = std::fs::remove_file(&lock);
    // No lock file: nothing can be running.
    assert_eq!(run_active(&f.ctx.root), Some(false));
    // An empty, unlocked file (the state of an idle provisioning).
    std::fs::write(&lock, b"").unwrap();
    assert_eq!(run_active(&f.ctx.root), Some(false));
    // Held the way a launch or a session holds it.
    let held = hold_invocation_lock(&f);
    assert_eq!(run_active(&f.ctx.root), Some(true));
    // The probe took nothing: the holder's lock is intact and nothing was left behind.
    assert_eq!(run_active(&f.ctx.root), Some(true));
    drop(held);
    assert_eq!(run_active(&f.ctx.root), Some(false));
    // Probing never blocks a lock taken right after it.
    let again = hold_invocation_lock(&f);
    drop(again);
    // Not an ordinary file: unknown, not a guess.
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    assert_eq!(run_active(&f.ctx.root), None);
    std::fs::remove_dir(&lock).unwrap();
}

#[test]
fn removal_takes_the_invocation_lock_and_is_refused_while_a_run_holds_it() {
    let f = fixture();
    let _ = std::fs::remove_file(f.ctx.root.join("invocation.lock"));
    // No lock file: nothing can be running, nothing to hold.
    assert!(
        hold_invocation_lock_for_removal(&f.ctx.root)
            .unwrap()
            .is_none()
    );
    let held = hold_invocation_lock(&f);
    let error = hold_invocation_lock_for_removal(&f.ctx.root).unwrap_err();
    assert_eq!(error.code, "sandbox_busy", "{error}");
    assert!(error.message.contains("removing the sandbox is refused"));
    // Attach and detach keep their own wording.
    let error = super::hold_invocation_lock(&f.ctx.root).unwrap_err();
    assert!(
        error
            .message
            .contains("attaching or detaching a folder waits")
    );
    drop(held);
    // Free: the removal holds it (a second taker is refused) until it drops it, which it
    // must do before deleting the runtime folder.
    let lock = hold_invocation_lock_for_removal(&f.ctx.root)
        .unwrap()
        .unwrap();
    assert_eq!(
        hold_invocation_lock_for_removal(&f.ctx.root)
            .unwrap_err()
            .code,
        "sandbox_busy"
    );
    drop(lock);
    hold_invocation_lock_for_removal(&f.ctx.root)
        .unwrap()
        .unwrap();
}

#[test]
fn a_damaged_lock_file_never_blocks_the_removal_but_still_blocks_attach() {
    let f = fixture();
    let lock = f.ctx.root.join("invocation.lock");
    let _ = std::fs::remove_file(&lock);
    // A folder at the lock path: nothing can hold it, the removal goes ahead.
    std::fs::create_dir(&lock).unwrap();
    assert!(
        hold_invocation_lock_for_removal(&f.ctx.root)
            .unwrap()
            .is_none()
    );
    check_invocation_lock_for_removal(&f.ctx.root).unwrap();
    // Attach and detach still fail closed.
    assert_eq!(
        super::hold_invocation_lock(&f.ctx.root).unwrap_err().code,
        "invocation_lock_unusable"
    );
    std::fs::remove_dir(&lock).unwrap();
    // A junction (a reparse point) at the lock path is not followed: the target stays as it
    // is, and the removal is not blocked.
    let target = f._outer.path().join("junction-target");
    std::fs::create_dir(&target).unwrap();
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&lock)
        .arg(&target)
        .output()
        .is_ok_and(|o| o.status.success());
    if made {
        assert!(
            hold_invocation_lock_for_removal(&f.ctx.root)
                .unwrap()
                .is_none()
        );
        check_invocation_lock_for_removal(&f.ctx.root).unwrap();
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
        std::fs::remove_dir(&lock).unwrap();
    }
    // A plain file held by a run: busy. Free: held by the removal.
    let held = hold_invocation_lock(&f);
    assert_eq!(
        hold_invocation_lock_for_removal(&f.ctx.root)
            .unwrap_err()
            .code,
        "sandbox_busy"
    );
    drop(held);
    assert!(
        hold_invocation_lock_for_removal(&f.ctx.root)
            .unwrap()
            .is_some()
    );
}

#[test]
fn the_lock_guides_name_steps_that_work() {
    let unusable = crate::error_guide::guide("invocation_lock_unusable");
    assert!(unusable.known && unusable.next_step.contains("still works"));
    let denied = crate::error_guide::guide("invocation_lock_denied");
    assert!(denied.known && denied.next_step.contains("owner and permissions"));
    // The removal-specific message is not the generic one and names the file and the fix.
    let f = fixture();
    let lock = f.ctx.root.join("invocation.lock");
    let _ = std::fs::remove_file(&lock);
    std::fs::write(&lock, b"").unwrap();
    // Without a way to deny access here, only the plain-file path is exercised: it opens.
    assert!(check_invocation_lock_for_removal(&f.ctx.root).is_ok());
}

// ---------------------------------------------------------------------------------------
// Entries of every kind and links inside the tree: a sandbox that creates an object chooses
// its first descriptor itself (no WRITE_DAC needed), so detach judges every entry by its
// trustees and takes links' own entries away too.
// ---------------------------------------------------------------------------------------

/// Puts the DACL of an SDDL string on one object, opened as itself (never followed).
fn set_dacl_sddl(path: &Path, sddl: &str) {
    let sd = super::super::descriptor(sddl).unwrap();
    let file = open_object(path, true).unwrap();
    let written =
        unsafe { SetKernelObjectSecurity(file.as_raw_handle(), DACL_SECURITY_INFORMATION, sd.0) };
    assert_ne!(written, 0, "{sddl}: {}", std::io::Error::last_os_error());
}

/// Every entry as (kind, trustees), in stored order.
fn trustees_of(path: &Path) -> Vec<(u8, Vec<String>)> {
    read_security(&open_object(path, false).unwrap())
        .unwrap()
        .aces
        .unwrap()
        .into_iter()
        .map(|a| {
            (
                a.kind,
                a.trustees.expect("every entry here has a known layout"),
            )
        })
        .collect()
}

fn names_a_sandbox_sid(entries: &[(u8, Vec<String>)]) -> bool {
    entries.iter().any(|(_, t)| {
        t.iter()
            .any(|s| [ACCOUNT, PACKAGE, WRITER].contains(&s.as_str()))
    })
}

/// What a sandbox could give a file it creates: conditional (callback) allow and deny entries,
/// object entries and a callback object entry, for all three principals, next to the user's
/// own entries (one of them conditional too). Without a GUID the system stores an object
/// entry as a plain one, so these carry one.
fn planted_sddl(host: &str) -> String {
    let when = "(Member_of {SID(BA)})";
    let guid = "bf967aba-0de6-11d0-a285-00aa003049e2";
    format!(
        "D:(A;;FA;;;{host})(XA;;FA;;;{ACCOUNT};{when})(OA;;FA;{guid};;{PACKAGE})(XD;;FW;;;{WRITER};{when})(ZA;;FA;{guid};;{WRITER};{when})(OD;;FW;{guid};;{ACCOUNT})(A;;FR;;;{OTHER})(XA;;FR;;;{OTHER};{when})"
    )
}

fn sid_bytes(text: &str) -> Vec<u8> {
    let parts: Vec<u64> = text[2..].split('-').map(|p| p.parse().unwrap()).collect();
    let mut bytes = vec![parts[0] as u8, (parts.len() - 2) as u8];
    bytes.extend_from_slice(&parts[1].to_be_bytes()[2..]);
    for sub in &parts[2..] {
        bytes.extend_from_slice(&(*sub as u32).to_le_bytes());
    }
    bytes
}

fn raw_ace(kind: u8, body: &[u8]) -> Vec<u8> {
    let size = (4 + body.len()) as u16;
    let mut raw = vec![kind, 0];
    raw.extend_from_slice(&size.to_le_bytes());
    raw.extend_from_slice(body);
    raw
}

#[test]
fn the_trustees_of_every_entry_layout_are_found_and_unknown_layouts_are_not_guessed() {
    let sid = sid_bytes(ACCOUNT);
    let mask = 0x1f01ffu32.to_le_bytes();
    let plain = [&mask[..], &sid].concat();
    for kind in [0u8, 1, 2, 3, 17, 19] {
        assert_eq!(
            trustee_offsets(&raw_ace(kind, &plain)),
            Some(vec![8]),
            "{kind}"
        );
    }
    // Callback forms carry application data after the SID.
    let callback = [&mask[..], &sid, b"artx\x00\x00\x00\x00"].concat();
    for kind in [9u8, 10, 13, 14] {
        assert_eq!(
            trustee_offsets(&raw_ace(kind, &callback)),
            Some(vec![8]),
            "{kind}"
        );
    }
    // Object forms: the SID follows the GUIDs the flags announce.
    let guid = [7u8; 16];
    for (flags, guids, at) in [(0u32, 0, 12), (1, 1, 28), (2, 1, 28), (3, 2, 44)] {
        let mut body = [&mask[..], &flags.to_le_bytes()].concat();
        for _ in 0..guids {
            body.extend_from_slice(&guid);
        }
        body.extend_from_slice(&sid);
        for kind in [5u8, 6, 7, 8, 11, 12, 15, 16] {
            assert_eq!(
                trustee_offsets(&raw_ace(kind, &body)),
                Some(vec![at]),
                "{kind} {flags}"
            );
        }
    }
    // Compound: server and client SID.
    let other = sid_bytes(OTHER);
    let compound = [&mask[..], &[1, 0, 0, 0], &sid, &other].concat();
    assert_eq!(
        trustee_offsets(&raw_ace(4, &compound)),
        Some(vec![12, 12 + sid.len()])
    );
    // Unknown types, unknown object flags and entries too short for their SID are not judged.
    assert_eq!(trustee_offsets(&raw_ace(22, &plain)), None);
    assert_eq!(trustee_offsets(&raw_ace(0xff, &plain)), None);
    let bad_flags = [&mask[..], &4u32.to_le_bytes(), &sid].concat();
    assert_eq!(trustee_offsets(&raw_ace(5, &bad_flags)), None);
    assert_eq!(
        trustee_offsets(&raw_ace(0, &plain[..plain.len() - 1])),
        None
    );
    assert_eq!(
        trustee_offsets(&raw_ace(4, &compound[..compound.len() - 4])),
        None
    );
    let mut wrong_size = raw_ace(0, &plain);
    wrong_size[2] += 4;
    assert_eq!(trustee_offsets(&wrong_size), None);
}

#[test]
fn entries_of_every_kind_naming_the_sandbox_go_on_detach_and_the_users_stay() {
    let f = fixture();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    // Made by the sandbox while attached, with a descriptor of its own choosing.
    let planted = f.project.join("src").join("build.rs");
    std::fs::write(&planted, b"fn main() {}").unwrap();
    set_dacl_sddl(&planted, &planted_sddl(&f.host));
    let before = trustees_of(&planted);
    assert!(names_a_sandbox_sid(&before), "{before:?}");
    for kind in [9, 5, 10, 11, 6] {
        assert!(before.iter().any(|(k, _)| *k == kind), "{kind}: {before:?}");
    }
    let control = read_security(&open_object(&planted, false).unwrap())
        .unwrap()
        .control;
    detach_with(&f.ctx, &f.project).unwrap();
    let after = trustees_of(&planted);
    assert!(!names_a_sandbox_sid(&after), "{after:?}");
    // Exactly the user's entries are left, in their order, with their kinds.
    let users: Vec<_> = before
        .into_iter()
        .filter(|(_, t)| !names_a_sandbox_sid(&[(0, t.clone())]))
        .collect();
    assert_eq!(after, users);
    assert!(after.contains(&(9, vec![OTHER.to_owned()])), "{after:?}");
    let now = read_security(&open_object(&planted, false).unwrap())
        .unwrap()
        .control;
    assert_eq!(
        now & (SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED),
        control & (SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED)
    );
}

#[test]
fn entries_of_every_kind_go_on_the_journal_less_route_too() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let planted = n.f.project.join("Cargo.toml");
    set_dacl_sddl(&planted, &planted_sddl(&n.f.host));
    assert!(names_a_sandbox_sid(&trustees_of(&planted)));
    std::fs::remove_file(n.f.ctx.journal_path(&only_journal(&n.f).id)).unwrap();
    let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
    assert!(report.journal_missing);
    let after = trustees_of(&planted);
    assert!(!names_a_sandbox_sid(&after), "{after:?}");
    assert!(after.contains(&(9, vec![OTHER.to_owned()])), "{after:?}");
    assert!(after.contains(&(0, vec![OTHER.to_owned()])), "{after:?}");
}

#[test]
fn a_hard_linked_file_loses_every_kind_of_grant_but_keeps_its_denies() {
    let f = fixture();
    let file = f.project.join("shared.txt");
    std::fs::write(&file, b"x").unwrap();
    set_dacl_sddl(&file, &planted_sddl(&f.host));
    assert!(
        strip_sandbox_aces(&open_object(&file, true).unwrap(), &f.ctx.sids)
            .unwrap()
            .0
    );
    let after = trustees_of(&file);
    // The deny forms stay (another attached name may rely on them); every grant form went.
    let sandbox: Vec<u8> = after
        .iter()
        .filter(|(_, t)| names_a_sandbox_sid(&[(0, t.clone())]))
        .map(|(kind, _)| *kind)
        .collect();
    assert_eq!(sandbox, [10, 6], "{after:?}");
    assert!(after.contains(&(9, vec![OTHER.to_owned()])), "{after:?}");
}

#[test]
fn links_inside_the_folder_lose_their_own_sandbox_entries_and_their_target_is_untouched() {
    for journal_less in [false, true] {
        let mut n = nested();
        let target = n.outer.join("elsewhere");
        mk(&target);
        set_dacl_sddl(
            &target,
            &format!("D:(A;OICI;FA;;;{})(A;OICI;FA;;;{ACCOUNT})", n.f.host),
        );
        let target_before = descriptor(&target);
        attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
        record_attached(&mut n);
        // A junction the sandbox made inside the folder, with entries of its own choosing.
        let link = n.f.project.join("src").join("out");
        junction(&link, &target);
        let when = "(Member_of {SID(BA)})";
        set_dacl_sddl(
            &link,
            &format!(
                "D:(A;;FA;;;{})(A;OICI;FA;;;{ACCOUNT})(XA;;FA;;;{PACKAGE};{when})(A;;FA;;;{WRITER})(A;;FR;;;{OTHER})",
                n.f.host
            ),
        );
        assert!(names_a_sandbox_sid(&trustees_of(&link)));
        if journal_less {
            std::fs::remove_file(n.f.ctx.journal_path(&only_journal(&n.f).id)).unwrap();
        }
        let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
        assert_eq!(report.journal_missing, journal_less);
        assert!(report.links_skipped >= 1, "{report:?}");
        let after = trustees_of(&link);
        assert!(!names_a_sandbox_sid(&after), "{journal_less}: {after:?}");
        assert!(after.contains(&(0, vec![OTHER.to_owned()])), "{after:?}");
        assert!(after.contains(&(0, vec![n.f.host.clone()])), "{after:?}");
        // Still a link, never followed: the target keeps exactly its descriptor.
        let metadata = std::fs::symlink_metadata(&link).unwrap();
        assert!(is_link(metadata.file_attributes()));
        assert_eq!(descriptor(&target), target_before, "{journal_less}");
        // A sandbox-owned link is judged by its own owner (here the test user plays the
        // sandbox): left owned when it must be kept, as inside repository metadata.
        let as_sandbox = playing_sandbox(&n.f);
        let file = open_object(&link, true).unwrap();
        let (_, reowned, left_owned, _) = strip_with(&file, &as_sandbox, true).unwrap();
        assert!(!reowned && left_owned);
    }
}

#[test]
fn an_entry_whose_layout_is_unknown_is_reported_never_skipped() {
    let mut odd = Ace::new(0, 0, 0x1f01ff, ACCOUNT).unwrap();
    // A layout the parser does not know: whatever SID it might name, it is not judged.
    odd.trustees = None;
    let error = require_judgeable(&[Ace::new(0, 0, 0x1f01ff, OTHER).unwrap(), odd]).unwrap_err();
    assert!(
        error.message.contains("cannot be read"),
        "{}",
        error.message
    );
}

#[test]
fn attach_planning_refuses_a_provisioning_that_cannot_launch_before_counting() {
    let f = fixture();
    for schema in [
        7,
        PROXY_AUTH_OLD_NETWORK_SCHEMA,
        CONSOLE_POLICY_OLD_SCHEMA,
        CONSOLE_POLICY_OLD_NETWORK_SCHEMA,
    ] {
        let mut m = manifest_on_disk(&f);
        m.schema_version = schema;
        write_trusted(
            &f.ctx.root.join("provisioning.json"),
            &serde_json::to_vec_pretty(&m).unwrap(),
            &f.ctx.trusted_sddl,
        )
        .unwrap();
        let mut counted = 0;
        let error = plan_attachment(
            &f.ctx.root.join("provisioning.json"),
            &f.project,
            &DenyList::default(),
            &mut |n| counted = n,
        )
        .unwrap_err();
        assert_eq!(
            error.code, "sandbox_reprovision_required",
            "schema {schema}"
        );
        assert_eq!(counted, 0, "nothing counted for schema {schema}");
    }
}

#[test]
fn a_repeated_attach_plans_only_the_parents_whose_entry_is_missing() {
    let n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let pending_now = |n: &Nested| {
        let journal = only_journal(&n.f);
        ancestors::pending(
            &n.f.ctx,
            &n.f.project,
            &journal.id,
            &journal.ancestor_grants,
        )
    };
    // Every entry in place: the preview names no parent (its own journal is not "another's").
    let (due, warnings) = pending_now(&n);
    assert!(
        due.is_empty() && warnings.is_empty(),
        "{due:?} {warnings:?}"
    );
    lose_parent_entry(&n, &n.b);
    let (due, _) = pending_now(&n);
    assert_eq!(due, [plain(&n.b)]);
}

#[test]
fn a_deny_file_on_a_repeated_attach_is_refused_never_ignored() {
    let f = fixture();
    refuse_deny_file_when_attached(&f.ctx, &f.project).unwrap();
    attach_with(&f.ctx, &f.project, &DenyList::default(), false).unwrap();
    let error = refuse_deny_file_when_attached(&f.ctx, &f.project).unwrap_err();
    assert_eq!(error.code, "attach_refused");
    for needle in [
        "already attached",
        "would be ignored",
        "ww sandbox detach",
        "--deny-file",
    ] {
        assert!(
            error.message.contains(needle),
            "{needle}: {}",
            error.message
        );
    }
}

#[test]
fn removal_routes_name_restore_strip_and_set_aside_journals() {
    let mut n = nested();
    attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
    let p2 = second_project(&n);
    attach_with(&n.f.ctx, &p2, &DenyList::default(), false).unwrap();
    record_attached(&mut n);
    let kept = journal_of(&n.f, &n.f.project);
    let lost = journal_of(&n.f, &p2);
    std::fs::remove_file(n.f.ctx.journal_path(&lost.id)).unwrap();
    let aside =
        n.f.ctx
            .root
            .join(format!("attachment-{}.unreadable-1", lost.id));
    std::fs::write(&aside, b"{ not json").unwrap();
    let routes = removal_routes(&n.f.ctx.root);
    assert_eq!(routes.restored, [plain(&n.f.project)]);
    assert_eq!(routes.stripped, [plain(&p2)]);
    assert_eq!(routes.set_aside_journals, [aside]);
    assert_eq!(
        saved_sddl_of(&n.f.ctx.root, &n.f.project),
        Some(kept.original_sddl)
    );
    assert_eq!(saved_sddl_of(&n.f.ctx.root, &p2), None);
}

// ---------------------------------------------------------------------------------------
// Objects the sandbox created with permissions only for itself: detach removes its entries,
// the DACL is empty afterwards, and detach says so (informational, never a failure).
// ---------------------------------------------------------------------------------------

fn sandbox_only_sddl() -> String {
    format!("D:P(A;;FA;;;{ACCOUNT})(A;;FA;;;{PACKAGE})(A;;FA;;;{WRITER})")
}

fn emptied_notes(report: &DetachReport) -> Vec<&String> {
    report
        .problems
        .iter()
        .filter(|p| p.contains("no permission entries") && !p.contains(" more objects"))
        .collect()
}

/// A file as an object the sandbox made: `sddl` is put on it through a handle opened while the
/// user still had access (the unelevated test process cannot open an object whose DACL names
/// nobody but the sandbox; the elevated detach opens it with backup semantics).
fn handle_with_dacl(path: &Path, sddl: &str) -> File {
    std::fs::write(path, b"x").unwrap();
    let file = open_object(path, true).unwrap();
    let sd = super::super::descriptor(sddl).unwrap();
    let written =
        unsafe { SetKernelObjectSecurity(file.as_raw_handle(), DACL_SECURITY_INFORMATION, sd.0) };
    assert_ne!(written, 0, "{sddl}: {}", std::io::Error::last_os_error());
    file
}

#[test]
fn an_object_left_with_no_permission_entries_is_reported_by_the_strip() {
    let f = fixture();
    let host = f.host.clone();
    let dir = f.project.join("src");
    // Only sandbox entries: nothing is kept, the owner can reset it.
    let only = handle_with_dacl(&dir.join("only.txt"), &sandbox_only_sddl());
    assert_eq!(
        strip_with(&only, &f.ctx.sids, false).unwrap(),
        (true, false, false, true)
    );
    assert!(trustees_of_handle(&only).is_empty());
    // An entry for the user stays: not reported.
    let kept = handle_with_dacl(
        &dir.join("kept.txt"),
        &format!("D:P(A;;FA;;;{host})(A;;FA;;;{ACCOUNT})"),
    );
    assert_eq!(
        strip_with(&kept, &f.ctx.sids, false).unwrap(),
        (true, false, false, false)
    );
    // Nothing of the sandbox: untouched, not reported.
    let untouched = handle_with_dacl(&dir.join("untouched.txt"), &format!("D:P(A;;FA;;;{host})"));
    assert_eq!(
        strip_with(&untouched, &f.ctx.sids, false).unwrap(),
        (false, false, false, false)
    );
    // Already empty and untouched by detach: not reported.
    let empty = handle_with_dacl(&dir.join("empty.txt"), "D:P");
    assert_eq!(
        strip_with(&empty, &f.ctx.sids, false).unwrap(),
        (false, false, false, false)
    );
    // A hard-linked file (shared descriptor): reported the same way.
    let shared = handle_with_dacl(&dir.join("shared.txt"), &sandbox_only_sddl());
    assert_eq!(
        strip_sandbox_aces(&shared, &f.ctx.sids).unwrap(),
        (true, Some(Emptied::Host))
    );
    let shared_kept = handle_with_dacl(
        &dir.join("shared-kept.txt"),
        &format!("D:P(A;;FA;;;{host})(A;;FA;;;{ACCOUNT})"),
    );
    assert_eq!(
        strip_sandbox_aces(&shared_kept, &f.ctx.sids).unwrap(),
        (true, None)
    );
}

fn trustees_of_handle(file: &File) -> Vec<String> {
    read_security(file)
        .unwrap()
        .aces
        .unwrap_or_default()
        .into_iter()
        .flat_map(|a| a.trustees.unwrap_or_default())
        .collect()
}

#[test]
fn a_link_left_with_no_permission_entries_is_counted_with_its_path() {
    let f = fixture();
    let target = f.project.join("src");
    let link = f.project.join("lnk");
    junction(&link, &target);
    let file = open_object(&link, true).unwrap();
    let sd = super::super::descriptor(&sandbox_only_sddl()).unwrap();
    assert_ne!(
        unsafe { SetKernelObjectSecurity(file.as_raw_handle(), DACL_SECURITY_INFORMATION, sd.0) },
        0
    );
    let mut stats = WalkStats::default();
    strip_link_object(
        &link,
        Path::new("lnk"),
        &file,
        &f.ctx.sids,
        false,
        false,
        &mut stats,
    )
    .unwrap();
    assert_eq!(stats.emptied, 1);
    assert_eq!(stats.links_stripped, 1);
    assert!(stats.emptied_notes[0].0.ends_with("lnk"), "{stats:?}");
    assert_eq!(stats.emptied_notes[0].1, Emptied::Link);
}

#[test]
fn the_emptied_objects_are_listed_with_the_icacls_command_and_the_rest_counted() {
    let mut stats = WalkStats::default();
    for i in 0..MAX_NOTES + 3 {
        stats.emptied(
            Path::new(&format!(r"\\?\C:\work\p1\sandbox-{i}.txt")),
            Emptied::Host,
        );
    }
    let mut report = DetachReport::default();
    add_emptied_results(&mut report, &stats);
    let notes = emptied_notes(&report);
    assert_eq!(notes.len(), MAX_NOTES, "{:?}", report.problems);
    assert_eq!(
        notes[0].as_str(),
        "C:\\work\\p1\\sandbox-0.txt: it had permissions only for the sandbox and now has no permission entries, so it cannot be opened (it can still be deleted). You own it: give it the folder's normal permissions (Explorer: Properties > Security > Advanced > Enable inheritance, or run icacls with /reset on that file in a terminal)"
    );
    assert!(
        report.problems.iter().any(|p| p
            .starts_with("3 more objects had permissions only for the sandbox")
            && !p.contains("icacls \"")),
        "{:?}",
        report.problems
    );
    // No such object: no note.
    let mut quiet = DetachReport::default();
    add_emptied_results(&mut quiet, &WalkStats::default());
    assert!(quiet.problems.is_empty());
}

#[test]
fn detach_reports_nothing_for_objects_that_keep_an_entry_for_the_user() {
    for journal_less in [false, true] {
        let mut n = nested();
        attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
        record_attached(&mut n);
        let host = n.f.host.clone();
        let kept = n.f.project.join("kept.txt");
        let untouched = n.f.project.join("untouched.txt");
        for file in [&kept, &untouched] {
            std::fs::write(file, b"x").unwrap();
        }
        set_dacl_sddl(&kept, &format!("D:P(A;;FA;;;{host})(A;;FA;;;{ACCOUNT})"));
        set_dacl_sddl(&untouched, &format!("D:P(A;;FA;;;{host})"));
        if journal_less {
            std::fs::remove_file(n.f.ctx.journal_path(&only_journal(&n.f).id)).unwrap();
        }
        let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
        assert_eq!(report.journal_missing, journal_less);
        assert!(emptied_notes(&report).is_empty(), "{:?}", report.problems);
        assert!(!trustees_of(&kept).is_empty());
        assert!(!trustees_of(&untouched).is_empty());
    }
}

fn info(folder: &str, path: &str, kind: &str) -> FindingInfo {
    FindingInfo {
        folder: PathBuf::from(folder),
        path: PathBuf::from(path),
        kind: kind.into(),
        owner: "you".into(),
    }
}

#[test]
fn accept_id_takes_exactly_the_one_finding_with_that_id() {
    let listed = vec![
        info(r"C:\p", r"C:\p\a\.git", "gitfile"),
        info(r"C:\p", r"C:\p\$(calc)\.git", "gitfile"),
        info(r"C:\q", r"C:\q\a\.git", "gitfile"),
    ];
    // The id is the one the listing prints; case and spaces around it do not matter.
    let id = listed[1].id();
    assert_eq!(id.len(), 12);
    assert_eq!(
        id,
        crate::runtime::attach_notes::finding_id(r"C:\p", r"C:\p\$(calc)\.git", "gitfile")
    );
    assert_eq!(
        finding_for_id(&listed, &format!("  {}\n", id.to_uppercase())).unwrap(),
        PathBuf::from(r"C:\p\$(calc)\.git")
    );
    // No match: refused, with the way to list again (the code macOS and Linux use).
    let error = finding_for_id(&listed, "000000000000").unwrap_err();
    assert_eq!(error.code, "review_not_found");
    assert!(error.message.contains("List the findings again"), "{error}");
    assert_eq!(
        finding_for_id(&[], &id).unwrap_err().code,
        "review_not_found"
    );
    // Two findings with one id (the same folder, path and kind): refused.
    let twice = vec![listed[0].clone(), listed[0].clone()];
    let error = finding_for_id(&twice, &listed[0].id()).unwrap_err();
    assert_eq!(error.code, "review_ambiguous", "{error}");
    // The path alone is not enough: the folder and the kind are part of the id.
    assert_ne!(listed[0].id(), listed[2].id());
    assert_ne!(listed[0].id(), info(r"C:\p", r"C:\p\a\.git", "link").id());
}

#[test]
fn the_receipt_lists_the_findings_of_both_scans_before_every_note() {
    let post = ScanLines {
        findings: vec!["finding 1".into(), "finding 2".into()],
        repository: vec!["repository note".into()],
        report_only: vec!["report-only note".into()],
    };
    let pre_run: Vec<String> = (0..25).map(|i| format!("pre-run note {i}")).collect();
    let lines = post.receipt(pre_run, Vec::new());
    // Within the 20 lines a receipt keeps, both findings are there, ahead of every note.
    assert_eq!(&lines[..2], ["finding 1", "finding 2"]);
    assert_eq!(lines[2], "pre-run note 0");
    // The rest keeps the order of design 18.9: repository notes, then report-only notes.
    let at = |needle: &str| lines.iter().position(|l| l == needle).unwrap();
    assert!(at("pre-run note 24") < at("repository note"));
    assert!(at("repository note") < at("report-only note"));
    assert_eq!(lines.len(), 29);
}

#[test]
fn no_note_contains_a_command_with_a_path_chosen_by_the_sandbox() {
    for name in [
        "C:\\proj\\$(saps calc).txt",
        "C:\\proj\\back`tick.txt",
        "C:\\proj\\100%.txt",
        "C:\\proj\\a;b.txt",
        "C:\\proj\\q\u{201c}x\u{201d}.txt",
        "C:\\proj\\bidi\u{202e}txt.exe",
        "C:\\proj\\ctl\u{1b}[0m.txt",
        "C:\\proj\\plain.txt",
        "C:\\proj\\dot.",
    ] {
        for kind in [Emptied::Host, Emptied::Sandbox, Emptied::Link] {
            let note = emptied_note(name, kind);
            assert!(!note.contains("icacls \""), "{note}");
            assert!(!note.contains("takeown /f"), "{note}");
            assert!(!note.contains("/reset\""), "{note}");
            assert!(!note.chars().any(|c| c.is_control()), "{note:?}");
            // The path is data at the start of the note; the rest does not repeat it.
            let advice = note.split_once(": ").unwrap().1;
            assert!(!advice.contains("proj"), "{note}");
        }
    }
    // The host advice is generic; the sandbox-owned one needs an elevated terminal; neither says
    // that nobody can delete the object.
    let host = emptied_note("C:\\p\\a.txt", Emptied::Host);
    assert!(
        host.contains("You own it") && host.contains("Enable inheritance"),
        "{host}"
    );
    let owned = emptied_note("C:\\p\\a.txt", Emptied::Sandbox);
    assert!(
        owned.contains("elevated terminal")
            && owned.contains("takeown on that file without /r")
            && !owned.contains("You own it")
            && !owned.contains("/r /"),
        "{owned}"
    );
    // A file with a table name gets the way out of D-impl-134: delete it, recreate it yourself,
    // never takeown (design 19.2). A table name below a dependency tree is no such file.
    for table in [
        r"C:\p\sub\.npmrc",
        r"C:\p\.cargo\config.toml",
        r"C:\p\.git",
        r"C:\p\.vscode",
    ] {
        let note = emptied_note(table, Emptied::Sandbox);
        assert!(
            note.starts_with(&format!("{table}: ")) && note.contains(scan::WAY_OUT),
            "{note}"
        );
        assert!(
            note.contains("Recreate it yourself if you need it")
                && note.contains("do not take it over")
                && !note.contains("takeown /f")
                && !note.contains("elevated terminal")
                && !note.contains("icacls"),
            "{note}"
        );
    }
    let below = emptied_note(r"C:\p\node_modules\x\.npmrc", Emptied::Sandbox);
    assert!(
        below.contains("elevated terminal") && !below.contains("Recreate it yourself"),
        "{below}"
    );
    for kind in [Emptied::Host, Emptied::Sandbox, Emptied::Link] {
        assert!(!emptied_note("C:\\p\\a.txt", kind).contains("nobody can delete"));
    }
}

#[test]
fn a_link_gets_no_reset_advice_whoever_owns_it() {
    let link = emptied_note("C:\\p\\out", Emptied::Link);
    assert!(link.contains("a link created by the sandbox"), "{link}");
    assert!(link.contains("do not reset it"), "{link}");
    assert!(link.contains("delete the link"), "{link}");
    for word in ["icacls", "takeown", "Enable inheritance", "You own it"] {
        assert!(!link.contains(word), "{link}");
    }
}

#[test]
fn names_that_most_windows_tools_misread_are_flagged() {
    for (path, odd) in [
        ("C:\\p\\name.", true),
        ("C:\\p\\name ", true),
        ("C:\\p\\...", true),
        ("C:\\p\\ . ", true),
        ("C:\\p\\name.txt", false),
        ("C:\\p\\.gitignore", false),
        ("C:\\p\\dir.d\\file", false),
        ("C:\\p\\dir.\\file", false),
        ("C:\\p\\name.\\", true),
        ("", false),
    ] {
        assert_eq!(odd_final_name(path), odd, "{path:?}");
        let note = emptied_note(path, Emptied::Host);
        assert_eq!(
            note.contains("its name ends with a dot or a space, which most Windows tools ignore"),
            odd,
            "{note}"
        );
    }
}

#[test]
fn only_an_allow_entry_for_the_object_itself_counts_as_access() {
    let host = "S-1-5-21-1-2-3-1000";
    let allow = Ace::new(0, 0, 0x1f01ff, host).unwrap();
    let inherit_only = Ace::new(0, 0x08 | 0x03, 0x1f01ff, host).unwrap();
    let deny = Ace::new(DENY_ACE, 0, 0x1, host).unwrap();
    assert!(!grants_access_to_itself(&[]));
    assert!(!grants_access_to_itself(std::slice::from_ref(&deny)));
    assert!(!grants_access_to_itself(&[
        inherit_only.clone(),
        deny.clone()
    ]));
    assert!(grants_access_to_itself(&[deny, inherit_only, allow]));
    // A zero access mask grants nothing.
    let zero = Ace::new(0, 0, 0, host).unwrap();
    assert!(!grants_access_to_itself(&[zero]));
    // CREATOR OWNER and CREATOR GROUP never apply to the object they sit on.
    for placeholder in ["S-1-3-0", "S-1-3-1"] {
        let ace = Ace::new(0, 0, 0x1f01ff, placeholder).unwrap();
        assert!(!grants_access_to_itself(&[ace]), "{placeholder}");
    }
    // OWNER RIGHTS still counts (conservative), like any ordinary trustee.
    let owner_rights = Ace::new(0, 0, 0x1f01ff, "S-1-3-4").unwrap();
    assert!(grants_access_to_itself(&[owner_rights]));
    let everyone = Ace::new(0, 0, 0x1, "S-1-1-0").unwrap();
    assert!(grants_access_to_itself(&[everyone]));
}

#[test]
fn the_owner_decides_between_the_two_notes() {
    let host = "S-1-5-21-1-2-3-1000";
    let sids = sids(host);
    let deny = Ace::new(DENY_ACE, 0, 0x1, host).unwrap();
    let allow = Ace::new(0, 0, 0x1f01ff, host).unwrap();
    // Host-owned: the user can reset it. Sandbox-owned (a shared descriptor is never reowned):
    // the user cannot.
    assert_eq!(emptied_outcome(&[], host, &sids), Some(Emptied::Host));
    assert_eq!(
        emptied_outcome(&[deny], ACCOUNT, &sids),
        Some(Emptied::Sandbox)
    );
    assert_eq!(emptied_outcome(&[], PACKAGE, &sids), Some(Emptied::Sandbox));
    assert_eq!(emptied_outcome(&[], WRITER, &sids), Some(Emptied::Sandbox));
    assert_eq!(emptied_outcome(&[allow], ACCOUNT, &sids), None);
}

#[test]
fn a_shared_object_owned_by_a_sandbox_principal_is_reported_as_sandbox_owned() {
    let mut stats = WalkStats::default();
    stats.emptied(Path::new(r"C:\work\a.txt"), Emptied::Sandbox);
    stats.emptied(Path::new(r"C:\work\b.txt"), Emptied::Host);
    stats.emptied(Path::new(r"C:\work\c"), Emptied::Link);
    let mut report = DetachReport::default();
    add_emptied_results(&mut report, &stats);
    assert!(
        report.problems[0].contains("still owned by the sandbox account"),
        "{:?}",
        report.problems
    );
    assert!(!report.problems[0].contains("You own it"));
    assert!(
        report.problems[1].contains("You own it"),
        "{:?}",
        report.problems
    );
    assert!(
        report.problems[2].contains("do not reset it"),
        "{:?}",
        report.problems
    );
}

// The walk-level positive case. An unelevated test process cannot open an object whose DACL
// names only a principal outside its token, so the "sandbox" account of this fixture is the
// token's own LOCAL group (S-1-2-0): a file whose only entry is for it can be opened by the
// production walk (Full control includes WRITE_DAC and WRITE_OWNER), detach strips the entry
// and must say that nobody can open the file now.
const IN_TOKEN: &str = "S-1-2-0";

/// A handle that asks for READ_CONTROL only.
fn read_control_only(path: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .unwrap()
}

#[test]
fn detach_lists_objects_left_with_no_permission_entries_on_both_routes() {
    for journal_less in [false, true] {
        let mut n = nested();
        attach_with(&n.f.ctx, &n.f.project, &DenyList::default(), false).unwrap();
        record_attached(&mut n);
        let only = n.f.project.join("only.txt");
        let kept = n.f.project.join("kept.txt");
        for file in [&only, &kept] {
            std::fs::write(file, b"x").unwrap();
        }
        set_dacl_sddl(&only, &format!("D:P(A;;FA;;;{IN_TOKEN})"));
        set_dacl_sddl(
            &kept,
            &format!("D:P(A;;FA;;;{IN_TOKEN})(A;;FA;;;{})", n.f.host),
        );
        let reader = read_control_only(&only);
        // The sandbox account of this detach is the in-token group (a full attach with it would
        // deny the test process itself).
        let mut journal = only_journal(&n.f);
        if journal_less {
            std::fs::remove_file(n.f.ctx.journal_path(&journal.id)).unwrap();
        } else {
            journal.account_sid = IN_TOKEN.into();
            n.f.ctx.write_journal(&journal).unwrap();
        }
        n.f.ctx.sids.account = IN_TOKEN.into();
        let report = detach_with(&n.f.ctx, &n.f.project).unwrap();
        assert_eq!(report.journal_missing, journal_less);
        let notes = emptied_notes(&report);
        assert_eq!(notes.len(), 1, "{:?}", report.problems);
        let note = notes[0];
        assert!(note.contains("only.txt: it had permissions only"), "{note}");
        assert!(!note.contains("icacls \""), "{note}");
        assert!(!note.contains(r"\\?\"), "{note}");
        // Nobody can open it now; the handle taken before detach still reads its descriptor.
        assert!(trustees_of_handle(&reader).is_empty());
        // The file that keeps the user's entry is not listed.
        assert_eq!(trustees_of(&kept).len(), 1);
    }
}

// The same scenarios below a folder whose permissions are not auto-inherited (the user's Temp
// tree on the GitHub runner): see `mark_auto_inherited`.

#[test]
fn attach_merges_into_the_existing_dacl_and_places_denies() {
    attach_merges_into_the_existing_dacl_and_places_denies_on(fixture());
}

#[test]
fn attach_merges_into_the_existing_dacl_and_places_denies_below_a_tree_that_is_not_auto_inherited()
{
    attach_merges_into_the_existing_dacl_and_places_denies_on(legacy_fixture());
}

#[test]
fn detach_restores_the_root_exactly_and_strips_only_the_sandbox_sids() {
    detach_restores_the_root_exactly_and_strips_only_the_sandbox_sids_on(fixture());
}

#[test]
fn detach_restores_the_root_exactly_and_strips_only_the_sandbox_sids_below_a_tree_that_is_not_auto_inherited()
 {
    detach_restores_the_root_exactly_and_strips_only_the_sandbox_sids_on(legacy_fixture());
}

#[test]
fn existing_directories_get_a_non_inheritable_delete_deny_and_new_ones_do_not() {
    existing_directories_get_a_non_inheritable_delete_deny_and_new_ones_do_not_on(fixture());
}

#[test]
fn existing_directories_get_a_non_inheritable_delete_deny_and_new_ones_do_not_below_a_tree_that_is_not_auto_inherited()
 {
    existing_directories_get_a_non_inheritable_delete_deny_and_new_ones_do_not_on(legacy_fixture());
}

#[test]
fn journal_records_the_original_label_and_detach_restores_it_byte_identically() {
    journal_records_the_original_label_and_detach_restores_it_byte_identically_on(fixture());
}

#[test]
fn journal_records_the_original_label_and_detach_restores_it_byte_identically_below_a_tree_that_is_not_auto_inherited()
 {
    journal_records_the_original_label_and_detach_restores_it_byte_identically_on(legacy_fixture());
}

#[test]
fn objects_with_their_own_label_are_skipped_and_reported_not_overridden() {
    objects_with_their_own_label_are_skipped_and_reported_not_overridden_on(fixture());
}

#[test]
fn objects_with_their_own_label_are_skipped_and_reported_not_overridden_below_a_tree_that_is_not_auto_inherited()
 {
    objects_with_their_own_label_are_skipped_and_reported_not_overridden_on(legacy_fixture());
}

/// The kernel rule behind the runner failures, pinned: a write that changes the inheritable
/// entries of a folder freezes its non-auto-inherited direct children (protected, explicit
/// copies). Attach and detach must not leave that behind.
#[test]
fn attach_and_detach_work_below_a_folder_whose_permissions_are_not_auto_inherited() {
    let f = legacy_fixture();
    let p = &f.project;
    let paths = [
        p.join("src"),
        p.join("src").join("main.rs"),
        p.join(".git"),
        p.join(".git").join("config"),
        p.join("Cargo.toml"),
        p.join(".env"),
    ];
    let before: Vec<Summary> = paths.iter().map(|x| summary(x)).collect();
    let refs: Vec<&Path> = paths.iter().map(|x| x.as_path()).collect();
    let report = attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let state = sddl_report(&refs);
    assert_eq!(report.protected_skipped, 0, "{state}");
    for path in &paths {
        let security = read_security(&open_object(path, false).unwrap()).unwrap();
        assert_eq!(
            security.control & SE_DACL_PROTECTED,
            0,
            "{}{state}",
            path.display()
        );
        let now = summary(path);
        for sid in [ACCOUNT, PACKAGE, WRITER] {
            assert!(
                now.iter()
                    .any(|(k, fl, _, s)| *k == 0 && s == sid && fl & INH != 0),
                "{} lacks the inherited entry of {sid}{state}",
                path.display()
            );
        }
    }
    // Labels: everywhere except below the protected paths (.git, .env) that get none.
    for path in [&paths[0], &paths[1], &paths[4]] {
        assert!(
            !read_label(&open_object(path, false).unwrap())
                .unwrap()
                .aces
                .is_empty(),
            "{} has no label{state}",
            path.display()
        );
    }
    detach_with(&f.ctx, p).unwrap();
    for (path, was) in paths.iter().zip(&before) {
        let security = read_security(&open_object(path, false).unwrap()).unwrap();
        assert_eq!(
            security.control & SE_DACL_PROTECTED,
            0,
            "{}",
            path.display()
        );
        assert_eq!(
            &summary(path),
            was,
            "{}{}",
            path.display(),
            sddl_report(&refs)
        );
    }
}

// ---------------------------------------------------------------------------------------
// Secret files made after the attach (design 19.9, D-impl-146)
// ---------------------------------------------------------------------------------------

/// The scan of the launch for secret files: the attachment's recorded names, deep, with the
/// given sandbox SIDs.
fn secret_scan(f: &Fixture, sids: &SandboxSids, mode: ScanMode) -> Result<ScanOutcome> {
    let journal = only_journal(f);
    let names = DenyList::recorded_names(&journal.secret_patterns, journal.raw_env_secret);
    scan_protected_names_with(
        &std::fs::canonicalize(&f.project).unwrap(),
        sids,
        &journal.deny_targets,
        mode,
        ScanLimits::default(),
        true,
        Some(&names),
    )
}

/// Whether every sandbox SID has the explicit secret deny (read and write) on a file.
fn has_secret_deny(f: &Fixture, path: &Path) -> bool {
    let mask = DenyTarget {
        path: String::new(),
        dir: false,
        secret: true,
    }
    .mask();
    let entries = summary(path);
    f.ctx.sids.all().iter().all(|sid| {
        entries
            .iter()
            .any(|(k, fl, m, s)| *k == DENY_ACE && s == sid && m & mask == mask && fl & 0x10 == 0)
    })
}

#[test]
fn a_secret_file_made_after_the_attach_gets_the_secret_deny_at_the_next_protect_scan() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("cfg"));
    for name in [".env", ".env.local", "server.key", "ca.PEM"] {
        std::fs::write(p.join("cfg").join(name), b"SECRET=1").unwrap();
    }
    // The three templates and an ordinary file stay free.
    for name in [".env.example", ".env.sample", ".env.template", "notes.txt"] {
        std::fs::write(p.join("cfg").join(name), b"x").unwrap();
    }
    let sids = f.ctx.sids.clone();
    let secrets = [".env", ".env.local", "server.key", "ca.PEM"];
    // Report mode lists them and changes nothing (test 7).
    let before: Vec<_> = std::fs::read_dir(p.join("cfg"))
        .unwrap()
        .map(|e| summary(&e.unwrap().path()))
        .collect();
    let report = secret_scan(&f, &sids, ScanMode::Report).unwrap();
    let mut listed = report.secrets_unprotected.clone();
    listed.sort();
    assert_eq!(
        listed,
        [
            r"cfg\.env",
            r"cfg\.env.local",
            r"cfg\ca.PEM",
            r"cfg\server.key"
        ],
        "{report:?}"
    );
    assert!(report.secrets_protected.is_empty(), "{report:?}");
    let after: Vec<_> = std::fs::read_dir(p.join("cfg"))
        .unwrap()
        .map(|e| summary(&e.unwrap().path()))
        .collect();
    assert_eq!(before, after);
    for name in secrets {
        assert!(!has_secret_deny(&f, &p.join("cfg").join(name)), "{name}");
    }
    // Protect mode protects exactly those, for every sandbox SID.
    let outcome = secret_scan(&f, &sids, ScanMode::Protect).unwrap();
    let mut done = outcome.secrets_protected.clone();
    done.sort();
    assert_eq!(done, listed, "{outcome:?}");
    assert!(outcome.refusals.is_empty() && outcome.secrets_noted.is_empty());
    for name in secrets {
        let path = p.join("cfg").join(name);
        assert!(has_secret_deny(&f, &path), "{name}");
        assert_eq!(sandbox_denies(&path).len(), 3, "{name}");
    }
    for name in [".env.example", ".env.sample", ".env.template", "notes.txt"] {
        assert!(
            !has_secret_deny(&f, &p.join("cfg").join(name)),
            "{name} must stay free"
        );
    }
    // Nothing is new the second time, and the folder above gets no ancestor guard.
    let again = secret_scan(&f, &sids, ScanMode::Protect).unwrap();
    assert!(again.secrets_protected.is_empty(), "{again:?}");
    assert!(
        !summary(&p.join("cfg"))
            .iter()
            .any(|(k, fl, m, _)| *k == DENY_ACE
                && fl & 0x10 == 0
                && m & ANCESTOR_DENY == ANCESTOR_DENY),
        "{:?}",
        summary(&p.join("cfg"))
    );
}

#[test]
fn a_project_secret_env_line_protects_the_templates_after_the_attach() {
    let f = fixture();
    let p = &f.project;
    let deny = DenyList::parse_extension("secret .env*\nsecret *.token\n").unwrap();
    attach_with(&f.ctx, p, &deny, false).unwrap();
    let journal = only_journal(&f);
    assert!(journal.raw_env_secret);
    assert!(journal.secret_patterns.iter().any(|s| s == "*.token"));
    std::fs::write(p.join(".env.example"), b"KEY=").unwrap();
    std::fs::write(p.join("a.token"), b"t").unwrap();
    let outcome = secret_scan(&f, &f.ctx.sids.clone(), ScanMode::Protect).unwrap();
    let mut done = outcome.secrets_protected.clone();
    done.sort();
    assert_eq!(done, [".env.example", "a.token"], "{outcome:?}");
    assert!(has_secret_deny(&f, &p.join(".env.example")));
}

#[test]
fn a_journal_without_recorded_patterns_uses_the_built_in_ones() {
    let f = fixture();
    let p = &f.project;
    // The default list records no patterns (the fields are left out of the journal). Every
    // journal of this version carries `owners_checked`, so an older werkWorker refuses it
    // either way.
    let report = attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let path = f.ctx.journal_path(&report.id);
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(value.get("secret_patterns").is_none() && value.get("raw_env_secret").is_none());
    let journal = only_journal(&f);
    assert!(journal.secret_patterns.is_empty() && !journal.raw_env_secret);
    std::fs::write(p.join("a.token"), b"t").unwrap();
    std::fs::write(p.join("b.pem"), b"k").unwrap();
    let outcome = secret_scan(&f, &f.ctx.sids.clone(), ScanMode::Protect).unwrap();
    assert_eq!(outcome.secrets_protected, ["b.pem"], "{outcome:?}");
    assert!(!has_secret_deny(&f, &p.join("a.token")));
    // A recorded list that holds no usable name (`*`) is not taken for "every file".
    let names = DenyList::recorded_names(&["*".to_owned(), String::new()], false);
    assert_eq!(names.secret, DenyList::default().secret);
}

#[test]
fn a_sandbox_owned_secret_file_is_left_alone_without_refusal_or_finding() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    std::fs::write(p.join("made.pem"), b"x").unwrap();
    std::fs::write(p.join(".env.prod"), b"x").unwrap();
    let as_sandbox = playing_sandbox(&f);
    let outcome = secret_scan(&f, &as_sandbox, ScanMode::Protect).unwrap();
    assert!(outcome.secrets_protected.is_empty(), "{outcome:?}");
    assert!(outcome.secrets_noted.is_empty(), "{outcome:?}");
    assert!(outcome.refusals.is_empty(), "{outcome:?}");
    assert!(outcome.unprotected.is_empty() && outcome.foreign.is_empty());
    assert!(!has_secret_deny(&f, &p.join(".env.prod")));
}

#[test]
fn a_multi_link_or_foreign_secret_file_is_noted_not_protected_and_does_not_refuse() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    std::fs::write(p.join("two.pem"), b"k").unwrap();
    std::fs::hard_link(p.join("two.pem"), p.join("alias.txt")).unwrap();
    let outcome = secret_scan(&f, &f.ctx.sids.clone(), ScanMode::Protect).unwrap();
    assert!(outcome.refusals.is_empty() && outcome.secrets_protected.is_empty());
    assert_eq!(
        outcome.secrets_noted,
        [("two.pem".to_owned(), scan::SECRET_MULTI_LINK)],
        "{outcome:?}"
    );
    assert!(!has_secret_deny(&f, &p.join("two.pem")));
    // The start is not refused: the launch scan returns Ok and the receipt names the file.
    let pre = pre_run(&f, false).unwrap();
    assert!(
        pre.secrets
            .iter()
            .any(|n| n.starts_with("secret file NOT protected")
                && n.contains("several names")
                && n.ends_with("two.pem")),
        "{:?}",
        pre.secrets
    );
    // A file of another owner: neither the user's nor the sandbox's.
    std::fs::write(p.join("other.key"), b"k").unwrap();
    let mut stranger = f.ctx.sids.clone();
    stranger.host = OTHER.into();
    let outcome = secret_scan(&f, &stranger, ScanMode::Protect).unwrap();
    assert!(outcome.refusals.is_empty() && outcome.secrets_protected.is_empty());
    assert!(
        outcome
            .secrets_noted
            .contains(&("other.key".to_owned(), scan::SECRET_OTHER_OWNER)),
        "{outcome:?}"
    );
    assert!(!has_secret_deny(&f, &p.join("other.key")));
}

#[test]
fn secret_files_below_dependency_trees_and_protected_folders_are_protected_and_links_ignored() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("node_modules").join("x"));
    std::fs::write(p.join("node_modules").join("x").join(".env"), b"k").unwrap();
    std::fs::write(p.join("node_modules").join("x").join(".env.example"), b"k").unwrap();
    std::fs::write(p.join(".git").join("leaked.key"), b"k").unwrap();
    // A junction with a secret name is no file; what it leads to is never touched.
    let outside = test_cleanup::scratch_dir();
    let before = summary(outside.path());
    junction(&p.join("linked.pem"), outside.path());
    let outcome = secret_scan(&f, &f.ctx.sids.clone(), ScanMode::Protect).unwrap();
    let mut done = outcome.secrets_protected.clone();
    done.sort();
    assert_eq!(
        done,
        [r".git\leaked.key", r"node_modules\x\.env"],
        "{outcome:?}"
    );
    assert!(outcome.refusals.is_empty(), "{outcome:?}");
    assert!(has_secret_deny(
        &f,
        &p.join("node_modules").join("x").join(".env")
    ));
    assert!(!has_secret_deny(
        &f,
        &p.join("node_modules").join("x").join(".env.example")
    ));
    assert!(has_secret_deny(&f, &p.join(".git").join("leaked.key")));
    assert_eq!(summary(outside.path()), before);
}

#[test]
fn the_receipt_names_a_protected_secret_file_after_the_findings() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    mk(&p.join("clone").join(".git").join("hooks"));
    std::fs::write(p.join(".env.late"), b"k").unwrap();
    let pre = pre_run(&f, false).unwrap();
    let shown = plain(&std::fs::canonicalize(p).unwrap().join(".env.late"))
        .display()
        .to_string();
    // The table notes and the secret lines travel apart.
    assert_eq!(pre.notes.len(), 1, "{:?}", pre.notes);
    assert!(
        pre.notes[0].starts_with("protected new configuration"),
        "{:?}",
        pre.notes
    );
    assert_eq!(
        pre.secrets,
        [format!(
            "protected new secret file (the sandbox can neither read nor change it): {shown}"
        )]
    );
    // A finding of the run comes before every note, the secret line after all of them.
    mk(&p.join("sub"));
    std::fs::write(p.join("sub").join(".git"), b"gitdir: ../src").unwrap();
    let post = post_run_scan(&f.ctx.root, &manifest_on_disk(&f), &pre.folders).unwrap();
    let lines = post.receipt(pre.notes.clone(), pre.secrets.clone());
    assert!(lines[0].contains(r"sub\.git"), "{lines:?}");
    assert!(lines.last().unwrap().contains(".env.late"), "{lines:?}");
}

#[test]
fn detach_removes_the_secret_deny_of_a_file_made_after_the_attach() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    std::fs::write(p.join(".env.late"), b"k").unwrap();
    let pre = pre_run(&f, false).unwrap();
    assert!(
        pre.secrets.iter().any(|n| n.contains(".env.late")),
        "{:?}",
        pre.secrets
    );
    assert!(has_secret_deny(&f, &p.join(".env.late")));
    let detached = detach_with(&f.ctx, p).unwrap();
    assert!(detached.journal_removed, "{detached:?}");
    assert!(sandbox_denies(&p.join(".env.late")).is_empty());
    assert!(sandbox_denies(&p.join(".env")).is_empty());
}

/// The scan of the launch with explicit limits, with or without the secret names.
fn secret_scan_limited(
    f: &Fixture,
    sids: &SandboxSids,
    limits: ScanLimits,
    with_secrets: bool,
) -> Result<ScanOutcome> {
    let journal = only_journal(f);
    let names = DenyList::recorded_names(&journal.secret_patterns, journal.raw_env_secret);
    scan_protected_names_with(
        &std::fs::canonicalize(&f.project).unwrap(),
        sids,
        &journal.deny_targets,
        ScanMode::Protect,
        limits,
        true,
        with_secrets.then_some(&names),
    )
}

/// Denies listing a folder to `sid` (the folder's own entries stay) and returns the access list
/// from before, for [`restore_acl`].
fn deny_listing(path: &Path, sid: &str) -> Vec<Ace> {
    let file = open_object(path, true).unwrap();
    let security = read_security(&file).unwrap();
    let before = security.aces.clone().unwrap();
    let mut aces = before.clone();
    insert_explicit_deny(&mut aces, Ace::new(DENY_ACE, 0, 0x1, sid).unwrap());
    write_dacl(&file, &aces, security.control, security.revision, None).unwrap();
    before
}

fn restore_acl(path: &Path, aces: &[Ace]) {
    let file = open_object(path, true).unwrap();
    let security = read_security(&file).unwrap();
    write_dacl(&file, aces, security.control, security.revision, None).unwrap();
}

#[test]
fn a_listing_failure_in_a_secret_only_folder_is_a_note_and_never_a_refusal() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let locked = p.join(".git").join("locked");
    mk(&locked);
    let before = deny_listing(&locked, &f.host);
    let outcome = secret_scan(&f, &f.ctx.sids.clone(), ScanMode::Protect);
    restore_acl(&locked, &before);
    let outcome = outcome.unwrap();
    assert!(outcome.refusals.is_empty(), "{outcome:?}");
    assert!(outcome.secrets_limit.is_none(), "{outcome:?}");
    assert_eq!(
        outcome.secrets_unchecked,
        [(r".git\locked".to_owned(), "the folder cannot be listed")],
        "{outcome:?}"
    );
    // The receipt names the folder, as a secret line that comes under "NOT checked".
    let shown = secret_receipt(&std::fs::canonicalize(p).unwrap(), &outcome);
    assert_eq!(shown.not_checked.len(), 1, "{shown:?}");
    assert!(
        shown.not_checked[0].starts_with("secret files below this folder were NOT checked")
            && shown.not_checked[0].ends_with(r".git\locked"),
        "{shown:?}"
    );
    assert!(shown.not_protected.is_empty() && shown.protected.is_empty());
}

#[test]
fn a_budget_that_runs_out_in_the_secret_only_phase_is_one_note_while_the_table_phase_still_refuses()
{
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let sids = f.ctx.sids.clone();
    // What the table walk alone counts (the journal targets are not entered without secrets).
    let table = secret_scan_limited(&f, &sids, ScanLimits::default(), false)
        .unwrap()
        .entries;
    let all = secret_scan_limited(&f, &sids, ScanLimits::default(), true)
        .unwrap()
        .entries;
    assert!(all > table + 2, "{all} {table}");
    // The table walk fits exactly; the secret-only walk (`.git`, `.github`) runs out.
    let limits = ScanLimits {
        entries: table + 1,
        ..ScanLimits::default()
    };
    let outcome = secret_scan_limited(&f, &sids, limits, true).unwrap();
    assert!(outcome.refusals.is_empty(), "{outcome:?}");
    let (first, left) = outcome.secrets_limit.clone().expect("a limit note");
    assert!(first.starts_with(".git"), "{first}");
    assert!(left >= 1, "{left}");
    assert!(outcome.secrets_unchecked.is_empty(), "{outcome:?}");
    let shown = secret_receipt(&std::fs::canonicalize(p).unwrap(), &outcome);
    assert_eq!(shown.not_checked.len(), 1, "{shown:?}");
    assert!(
        shown.not_checked[0].starts_with(&format!(
            "secret files were NOT all checked (the check reached its limit); {left} folder(s) left, the first: "
        )),
        "{shown:?}"
    );
    // The same budget one short of the table walk still refuses, as before.
    let limits = ScanLimits {
        entries: table - 1,
        ..ScanLimits::default()
    };
    let error = secret_scan_limited(&f, &sids, limits, true).unwrap_err();
    assert_eq!(error.code, "attach_scan_limit", "{error}");
    let error = secret_scan_limited(&f, &sids, limits, false).unwrap_err();
    assert_eq!(error.code, "attach_scan_limit", "{error}");
}

#[test]
fn a_host_owned_secret_file_inside_a_sandbox_owned_git_folder_gets_no_deny_and_no_note() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    // The journal's own `.git` and a clone made later, both "owned by the sandbox" for this
    // scan (the real owner plays the sandbox): the inert `.git` of design 18.2 is not entered.
    let clone_git = p.join("clone").join(".git");
    mk(&clone_git);
    let mut locked = Vec::new();
    for dir in [p.join(".git"), clone_git.clone()] {
        std::fs::write(dir.join("x.key"), b"k").unwrap();
        mk(&dir.join("locked"));
        locked.push((
            dir.join("locked"),
            deny_listing(&dir.join("locked"), &f.host),
        ));
    }
    let as_sandbox = playing_sandbox(&f);
    let outcome = secret_scan(&f, &as_sandbox, ScanMode::Protect);
    for (path, before) in &locked {
        restore_acl(path, before);
    }
    let outcome = outcome.unwrap();
    assert!(outcome.refusals.is_empty(), "{outcome:?}");
    assert!(outcome.secrets_protected.is_empty(), "{outcome:?}");
    assert!(outcome.secrets_noted.is_empty(), "{outcome:?}");
    assert!(outcome.secrets_unchecked.is_empty(), "{outcome:?}");
    assert!(outcome.secrets_limit.is_none(), "{outcome:?}");
    assert!(!has_secret_deny(&f, &p.join(".git").join("x.key")));
    assert!(!has_secret_deny(&f, &clone_git.join("x.key")));
}

#[test]
fn the_receipt_order_is_findings_table_notes_repository_report_only_then_secret_lines() {
    let post = ScanLines {
        findings: vec!["finding".into()],
        repository: vec!["repository note".into()],
        report_only: vec!["report-only note".into()],
    };
    let lines = post.receipt(
        vec!["table note".into()],
        vec!["secret one".into(), "secret two".into()],
    );
    assert_eq!(
        lines,
        [
            "finding",
            "table note",
            "repository note",
            "report-only note",
            "secret one",
            "secret two"
        ]
    );
}

#[test]
fn a_two_name_secret_file_below_node_modules_gets_no_note_and_outside_it_still_does() {
    let f = fixture();
    let p = &f.project;
    attach_with(&f.ctx, p, &DenyList::default(), false).unwrap();
    let inside = p.join("node_modules").join("pkg");
    mk(&inside);
    std::fs::write(inside.join("two.pem"), b"k").unwrap();
    std::fs::hard_link(inside.join("two.pem"), inside.join("alias.txt")).unwrap();
    std::fs::write(p.join("outside.pem"), b"k").unwrap();
    std::fs::hard_link(p.join("outside.pem"), p.join("alias.txt")).unwrap();
    let outcome = secret_scan(&f, &f.ctx.sids.clone(), ScanMode::Protect).unwrap();
    assert!(outcome.refusals.is_empty(), "{outcome:?}");
    assert_eq!(
        outcome.secrets_noted,
        [("outside.pem".to_owned(), scan::SECRET_MULTI_LINK)],
        "{outcome:?}"
    );
    assert!(!has_secret_deny(&f, &inside.join("two.pem")));
}
