use super::*;
use crate::protected_paths::Class;
use std::collections::BTreeSet;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    handle: std::fs::File,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let handle = std::fs::File::open(&root).unwrap();
    Fixture {
        _dir: dir,
        root,
        handle,
    }
}

impl Fixture {
    fn file(&self, rel: &str, content: &str) {
        let path = self.root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    fn dir(&self, rel: &str) {
        std::fs::create_dir_all(self.root.join(rel)).unwrap();
    }
    fn link(&self, rel: &str, target: &str) {
        let path = self.root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(target, path).unwrap();
    }
    fn hard(&self, from: &str, to: &str) {
        let path = self.root.join(to);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::hard_link(self.root.join(from), path).unwrap();
    }
    fn scan_with(
        &self,
        limits: ScanLimits,
        owned: &[OwnedRecord],
        hard_dirs: &[PathBuf],
    ) -> crate::core::Result<ScanOutcome> {
        scan_with(
            self.handle.as_fd(),
            &self.root,
            limits,
            owned,
            hard_dirs,
            None,
        )
    }
    fn scan(&self) -> ScanOutcome {
        self.scan_with(ScanLimits::default(), &[], &[]).unwrap()
    }
    fn meta(&self, rel: &str) -> std::fs::Metadata {
        std::fs::symlink_metadata(self.root.join(rel)).unwrap()
    }
}

fn pairs(objects: &[ScanObject]) -> BTreeSet<(String, Class)> {
    objects.iter().map(|o| (o.path.clone(), o.class)).collect()
}
fn expect(items: &[(&str, Class)]) -> BTreeSet<(String, Class)> {
    items.iter().map(|(p, c)| ((*p).to_owned(), *c)).collect()
}
fn ancestor_paths(plan: &LaunchPlan) -> BTreeSet<String> {
    plan.ancestors.iter().map(|a| a.path.clone()).collect()
}
fn finding_paths(findings: &[Finding]) -> BTreeSet<(String, FindingKind)> {
    findings.iter().map(|f| (f.path.clone(), f.kind)).collect()
}
fn finding(path: &str, kind: FindingKind) -> (String, FindingKind) {
    (path.to_owned(), kind)
}
fn code(result: crate::core::Result<ScanOutcome>) -> String {
    result.expect_err("the scan should refuse").code
}
fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Puts a folder's permissions back when it goes out of scope, so the temp folder can go.
struct Restore(PathBuf);
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

#[test]
fn every_class_is_recorded_at_any_depth_with_its_identity() {
    let f = fixture();
    for dir in [
        ".werkworker",
        "a/b/.werkworker",
        ".git",
        "sub/.git",
        ".husky",
        ".vscode",
        ".github/workflows",
        ".idea",
        "deep/er/.devcontainer",
    ] {
        f.dir(dir);
    }
    for file in [
        ".pre-commit-config.yaml",
        ".cargo/config.toml",
        "x/.cargo/config",
        "rust-toolchain.toml",
        "rust-toolchain",
        ".npmrc",
        "deep/er/.npmrc",
        ".yarnrc.yml",
        ".yarnrc",
        ".pnpmfile.cjs",
        ".env",
        "a/.env.local",
        "k.pem",
        "d/k.key",
        // Not protected.
        ".env.example",
        ".env.sample",
        ".env.template",
        "plain.txt",
        ".github/other.yml",
        "workflows/ci.yml",
        "config.toml",
    ] {
        f.file(file, "x");
    }
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            (".werkworker", Class::WwState),
            ("a/b/.werkworker", Class::WwState),
            (".git", Class::Repository),
            ("sub/.git", Class::Repository),
            (".husky", Class::AutoRun),
            (".vscode", Class::AutoRun),
            (".github/workflows", Class::AutoRun),
            (".idea", Class::AutoRun),
            ("deep/er/.devcontainer", Class::AutoRun),
            (".pre-commit-config.yaml", Class::AutoRun),
            (".cargo/config.toml", Class::AutoRun),
            ("x/.cargo/config", Class::AutoRun),
            ("rust-toolchain.toml", Class::AutoRun),
            ("rust-toolchain", Class::AutoRun),
            (".npmrc", Class::AutoRun),
            ("deep/er/.npmrc", Class::AutoRun),
            (".yarnrc.yml", Class::AutoRun),
            (".yarnrc", Class::AutoRun),
            (".pnpmfile.cjs", Class::AutoRun),
            (".env", Class::Secret),
            ("a/.env.local", Class::Secret),
            ("k.pem", Class::Secret),
            ("d/k.key", Class::Secret),
        ])
    );
    assert!(outcome.plan.extra_repository.is_empty());
    assert!(outcome.plan.secret_link_targets.is_empty());
    for object in &outcome.plan.objects {
        let meta = f.meta(&object.path);
        assert_eq!((object.dev, object.ino), (meta.dev(), meta.ino()));
        assert_eq!(object.nlink, meta.nlink());
        assert_eq!(object.size, meta.size());
        assert_eq!(
            object.ctime_ns,
            meta.ctime() * 1_000_000_000 + meta.ctime_nsec()
        );
        assert!(!object.in_dependency_tree, "{}", object.path);
        let want = if meta.is_dir() {
            ObjectKind::Dir
        } else {
            ObjectKind::File
        };
        assert_eq!(object.kind, want, "{}", object.path);
    }
    assert_eq!(
        ancestor_paths(&outcome.plan),
        [
            "a", "a/b", "sub", ".github", "deep", "deep/er", ".cargo", "x", "x/.cargo", "d"
        ]
        .iter()
        .map(|p| (*p).to_owned())
        .collect()
    );
    for ancestor in &outcome.plan.ancestors {
        let meta = f.meta(&ancestor.path);
        assert_eq!((ancestor.dev, ancestor.ino), (meta.dev(), meta.ino()));
    }
    assert_eq!(outcome.plan.walked_entries, count_entries(&f.root));
}

fn count_entries(root: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            // The walk does not enter this one.
            total += 1;
            let is_dir = entry.file_type().unwrap().is_dir();
            let skip = matches!(name.to_str(), Some(".werkworker"));
            if is_dir && !skip {
                stack.push(entry.path());
            }
        }
    }
    total
}

#[test]
fn a_folder_named_like_a_secret_and_a_secret_name_on_a_folder_are_not_secrets() {
    let f = fixture();
    f.file(".env/lib/python/site.py", "x");
    f.file("Keynote.key/Contents/x.txt", "x");
    f.dir("certs.pem");
    let outcome = f.scan();
    assert_eq!(outcome.plan.objects, vec![]);
    assert_eq!(outcome.findings, vec![]);
}

#[test]
fn contents_of_protected_folders_are_walked_for_secrets_and_ww_state_only_and_ww_state_is_not_entered()
 {
    let f = fixture();
    f.file(".git/config", "x");
    f.file(".git/.env", "x");
    f.file(".werkworker/.env", "x");
    f.file(".vscode/.env", "x");
    f.file(".vscode/.husky/x", "x");
    f.file(".vscode/.werkworker/x", "x");
    let outcome = f.scan();
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            (".git", Class::Repository),
            (".git/.env", Class::Secret),
            (".werkworker", Class::WwState),
            (".vscode", Class::AutoRun),
            (".vscode/.env", Class::Secret),
            (".vscode/.werkworker", Class::WwState),
        ])
    );
}

#[test]
fn dependency_trees_exempt_names_but_record_secrets_and_ww_state() {
    let f = fixture();
    for dir in [
        "node_modules/p/.husky",
        "node_modules/p/.git",
        "node_modules/p/.github/workflows",
        "node_modules/p/.werkworker",
        "NODE_MODULES/q/.vscode",
        "lib/python3/site-packages/s/.idea",
        "lib/dist-packages/.devcontainer",
        // A bare shape in a dependency tree is not recorded.
        "node_modules/p/bare/objects",
        "node_modules/p/bare/refs",
    ] {
        f.dir(dir);
    }
    f.file("node_modules/p/bare/HEAD", "ref: refs/heads/main\n");
    for file in [
        "node_modules/p/.npmrc",
        "node_modules/p/.env",
        "node_modules/p/cert.pem",
        "lib/python3/site-packages/s/.env.local",
        "lib/dist-packages/k.key",
    ] {
        f.file(file, "x");
    }
    f.link("node_modules/p/.vscode", "/nonexistent");
    f.link("node_modules/p/.github2", "x");
    f.link("node_modules/.cargo", "x");
    f.file("node_modules/p/multi", "x");
    f.hard("node_modules/p/multi", "node_modules/p/.yarnrc");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            ("node_modules/p/.werkworker", Class::WwState),
            ("node_modules/p/.env", Class::Secret),
            ("node_modules/p/cert.pem", Class::Secret),
            ("lib/python3/site-packages/s/.env.local", Class::Secret),
            ("lib/dist-packages/k.key", Class::Secret),
        ])
    );
    assert!(outcome.plan.extra_repository.is_empty());
    assert!(outcome.plan.objects.iter().all(|o| o.in_dependency_tree));
}

#[test]
fn owned_secret_records_exempt_matching_files_in_dependency_trees_only() {
    let f = fixture();
    f.file("node_modules/p/.env", "x");
    f.file("node_modules/p/other.pem", "x");
    f.file("node_modules/p/third.key", "x");
    f.file(".env", "x");
    let record = |rel: &str| {
        let meta = f.meta(rel);
        OwnedRecord {
            path: rel.to_owned(),
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_ns: meta.ctime() * 1_000_000_000 + meta.ctime_nsec(),
        }
    };
    let mut wrong_ctime = record("node_modules/p/other.pem");
    wrong_ctime.ctime_ns += 1;
    let mut wrong_ino = record("node_modules/p/third.key");
    wrong_ino.ino += 1;
    let owned = [
        record("node_modules/p/.env"),
        wrong_ctime,
        wrong_ino,
        // Outside a dependency tree nothing is attributed.
        record(".env"),
    ];
    let outcome = f.scan_with(ScanLimits::default(), &owned, &[]).unwrap();
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            ("node_modules/p/other.pem", Class::Secret),
            ("node_modules/p/third.key", Class::Secret),
            (".env", Class::Secret),
        ])
    );
    // Only the record that exempted a file is reported as matched (the stale ones are not).
    assert_eq!(outcome.matched_owned, vec![record("node_modules/p/.env")]);
}

#[test]
fn links_named_like_metadata_are_findings_and_never_followed() {
    let f = fixture();
    f.dir("real");
    f.file("real/.env", "x");
    for name in [
        ".git",
        ".husky",
        ".vscode",
        ".idea",
        ".devcontainer",
        ".werkworker",
        ".npmrc",
        "rust-toolchain.toml",
        "a/.vscode",
        ".github",
        ".cargo",
        "b/.github",
        "b/.cargo",
    ] {
        f.link(name, "real");
    }
    f.link("harmless", "real");
    f.link("workflows", "real");
    let outcome = f.scan();
    let want: BTreeSet<_> = [
        ".git",
        ".husky",
        ".vscode",
        ".idea",
        ".devcontainer",
        ".werkworker",
        ".npmrc",
        "rust-toolchain.toml",
        "a/.vscode",
        ".github",
        ".cargo",
        "b/.github",
        "b/.cargo",
    ]
    .iter()
    .map(|p| finding(p, FindingKind::LinkNamedLikeMetadata))
    .collect();
    assert_eq!(finding_paths(&outcome.findings), want);
    assert!(outcome.findings.iter().all(|f| !f.reason.is_empty()));
    let git = outcome.findings.iter().find(|f| f.path == ".git").unwrap();
    assert_eq!(git.class, Some(Class::Repository));
    let github = outcome
        .findings
        .iter()
        .find(|f| f.path == ".github")
        .unwrap();
    assert_eq!(github.class, None);
    // Only the real folder's secret is recorded: no link was followed.
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[("real/.env", Class::Secret)])
    );
}

#[test]
fn a_multi_link_file_with_a_protected_name_is_a_finding_and_not_recorded() {
    let f = fixture();
    f.file("origin.txt", "x");
    f.hard("origin.txt", ".npmrc");
    f.hard("origin.txt", "sub/.pre-commit-config.yaml");
    f.hard("origin.txt", ".github");
    f.hard("origin.txt", ".cargo");
    f.file(".yarnrc", "single");
    let outcome = f.scan();
    assert_eq!(
        finding_paths(&outcome.findings),
        [".npmrc", "sub/.pre-commit-config.yaml", ".github", ".cargo"]
            .iter()
            .map(|p| finding(p, FindingKind::MultiLinkNamedLikeMetadata))
            .collect()
    );
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[(".yarnrc", Class::AutoRun)])
    );
}

#[test]
fn every_hard_link_of_a_secret_is_recorded_too() {
    let f = fixture();
    f.file(".env", "x");
    f.hard(".env", "copy.txt");
    f.hard(".env", "deep/er/alias");
    f.hard(".env", "node_modules/m/alias");
    f.file("unrelated", "x");
    f.hard("unrelated", "unrelated2");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            (".env", Class::Secret),
            ("copy.txt", Class::Secret),
            ("deep/er/alias", Class::Secret),
            ("node_modules/m/alias", Class::Secret),
        ])
    );
    let in_tree: Vec<_> = outcome
        .plan
        .objects
        .iter()
        .filter(|o| o.in_dependency_tree)
        .map(|o| o.path.as_str())
        .collect();
    assert_eq!(in_tree, vec!["node_modules/m/alias"]);
    for object in &outcome.plan.objects {
        assert_eq!(object.nlink, 4);
    }
}

#[test]
fn the_target_of_a_secret_named_link_is_recorded_when_it_lies_inside() {
    let f = fixture();
    f.file("config/prod.txt", "x");
    f.link(".env", "config/prod.txt");
    f.link("sub/.env.local", "../config/prod.txt");
    f.link("abs.pem", f.root.join("config/prod.txt").to_str().unwrap());
    f.link("out.key", "/etc/hosts");
    f.link("dangling.pem", "missing");
    f.dir("a_folder");
    f.link("dir.pem", "a_folder");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(outcome.plan.objects, vec![]);
    assert_eq!(
        pairs(&outcome.plan.secret_link_targets),
        expect(&[("config/prod.txt", Class::Secret)])
    );
    let meta = f.meta("config/prod.txt");
    let target = &outcome.plan.secret_link_targets[0];
    assert_eq!((target.dev, target.ino), (meta.dev(), meta.ino()));
    assert_eq!(target.kind, ObjectKind::File);
    assert!(ancestor_paths(&outcome.plan).contains("config"));
}

#[test]
fn bare_shapes_are_recorded_as_repository_objects_and_walked_for_secrets() {
    let f = fixture();
    f.file("repo.git/HEAD", "ref: refs/heads/main\n");
    f.dir("repo.git/objects");
    f.dir("repo.git/refs");
    f.file("repo.git/.env", "x");
    f.file("hex.git/HEAD", "0123456789abcdef0123456789abcdef01234567");
    f.dir("hex.git/objects");
    f.dir("hex.git/refs");
    f.file("wt/HEAD", "ref: refs/heads/main\n");
    f.file("wt/commondir", "../common\n");
    f.dir("common");
    // Not shapes: HEAD that git rejects, a missing member.
    f.file("junk/HEAD", "hello");
    f.dir("junk/objects");
    f.dir("junk/refs");
    f.file("partial/HEAD", "ref: refs/heads/main\n");
    f.dir("partial/objects");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[
            ("repo.git", Class::Repository),
            ("hex.git", Class::Repository),
            ("wt", Class::Repository),
            ("common", Class::Repository),
        ])
    );
    // The bare shape is walked, but only secrets inside it are recorded.
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[("repo.git/.env", Class::Secret)])
    );
    assert!(ancestor_paths(&outcome.plan).contains("repo.git"));
    let wt = outcome
        .plan
        .extra_repository
        .iter()
        .find(|o| o.path == "wt")
        .unwrap();
    assert_eq!(wt.kind, ObjectKind::Dir);
    assert_eq!(wt.ino, f.meta("wt").ino());
}

#[test]
fn a_shaped_root_is_recorded_and_the_walk_continues() {
    let f = fixture();
    f.file("HEAD", "ref: refs/heads/main\n");
    f.dir("objects");
    f.dir("refs");
    f.file(".env", "x");
    let outcome = f.scan();
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[(".", Class::Repository)])
    );
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[(".env", Class::Secret)])
    );
    let root_meta = std::fs::metadata(&f.root).unwrap();
    assert_eq!(outcome.plan.extra_repository[0].ino, root_meta.ino());
}

#[test]
fn a_link_in_a_shaped_folder_counts_as_a_member_and_is_a_finding() {
    let f = fixture();
    f.dir("x/objects");
    f.dir("x/refs");
    f.link("x/HEAD", "/nonexistent");
    f.dir("y/objects");
    f.link("y/refs", "../x/refs");
    f.file("y/HEAD", "ref: refs/heads/main\n");
    f.file("z/HEAD", "ref: refs/heads/main\n");
    f.dir("z/objects");
    f.link("z/commondir", "../x");
    let outcome = f.scan();
    assert_eq!(
        finding_paths(&outcome.findings),
        [
            finding("x/HEAD", FindingKind::LinkInRepositoryShape),
            finding("y/refs", FindingKind::LinkInRepositoryShape),
            finding("z/commondir", FindingKind::LinkInRepositoryShape),
            // A commondir that is a link is not followed either.
            finding("z/commondir", FindingKind::UnresolvableCommondir),
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[
            ("x", Class::Repository),
            ("y", Class::Repository),
            ("z", Class::Repository)
        ])
    );
}

#[test]
fn a_head_with_several_names_or_that_cannot_be_read_still_makes_a_shape() {
    let f = fixture();
    f.file("origin", "hello");
    f.hard("origin", "m/HEAD");
    f.dir("m/objects");
    f.dir("m/refs");
    f.file("u/HEAD", "ref: refs/heads/main\n");
    f.dir("u/objects");
    f.dir("u/refs");
    let head = f.root.join("u/HEAD");
    let _restore = Restore(head.clone());
    if !is_root() {
        std::fs::set_permissions(&head, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    f.dir("d/HEAD");
    f.dir("d/objects");
    f.dir("d/refs");
    let outcome = f.scan();
    // `origin` is another name of the HEAD of a shaped folder: protected too (design 13.5 M5).
    let mut want = vec![("m", Class::Repository), ("origin", Class::Repository)];
    if !is_root() {
        want.push(("u", Class::Repository));
    }
    assert_eq!(pairs(&outcome.plan.extra_repository), expect(&want));
}

#[test]
fn gitfile_targets_inside_the_root_are_recorded_outside_are_ignored() {
    let f = fixture();
    let outside = tempfile::tempdir().unwrap();
    f.dir("store/proj.git");
    f.file("proj/.git", "gitdir: ../store/proj.git\n");
    f.dir(".git/worktrees/sub");
    f.file("sub/.git", "gitdir: ../.git/worktrees/sub\n");
    f.file(
        "elsewhere/.git",
        &format!("gitdir: {}\n", outside.path().display()),
    );
    f.file(
        "abs/.git",
        &format!("gitdir: {}\n", f.root.join("store/proj.git").display()),
    );
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            ("proj/.git", Class::Repository),
            (".git", Class::Repository),
            ("sub/.git", Class::Repository),
            ("elsewhere/.git", Class::Repository),
            ("abs/.git", Class::Repository),
        ])
    );
    let proj_git = outcome
        .plan
        .objects
        .iter()
        .find(|o| o.path == "proj/.git")
        .unwrap();
    assert_eq!(proj_git.kind, ObjectKind::File);
    // The target inside the root and outside a recorded `.git` folder, once; the one inside
    // `.git` is covered by that folder.
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[("store/proj.git", Class::Repository)])
    );
    assert!(ancestor_paths(&outcome.plan).contains("store"));
}

#[test]
fn commondir_targets_inside_the_root_are_recorded_outside_are_ignored() {
    let f = fixture();
    let outside = tempfile::tempdir().unwrap();
    f.dir("main/gitdata");
    for (name, text) in [
        ("w1", "../main/gitdata".to_owned()),
        ("w2", format!("{}", outside.path().display())),
        ("w3", "../../x".to_owned()),
    ] {
        f.file(&format!("{name}/HEAD"), "ref: refs/heads/main\n");
        f.file(&format!("{name}/commondir"), &text);
    }
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[
            ("w1", Class::Repository),
            ("w2", Class::Repository),
            ("w3", Class::Repository),
            ("main/gitdata", Class::Repository),
        ])
    );
}

#[test]
fn an_unresolvable_gitfile_or_commondir_is_a_finding() {
    let f = fixture();
    f.file("garbage/.git", "hello world\n");
    f.file("empty/.git", "");
    f.file("big/.git", &format!("gitdir: {}", "a".repeat(5000)));
    f.file("missing/.git", "gitdir: ../nowhere\n");
    f.file("binary/.git", "gitdir: \u{0}\n");
    f.file("c1/HEAD", "ref: refs/heads/main\n");
    f.file("c1/commondir", "../nothere");
    f.file("c2/HEAD", "ref: refs/heads/main\n");
    f.file("c2/commondir", "");
    f.file("c3/HEAD", "ref: refs/heads/main\n");
    f.dir("c3/commondir");
    let outcome = f.scan();
    let want: BTreeSet<_> = [
        finding("garbage/.git", FindingKind::UnresolvableGitfile),
        finding("empty/.git", FindingKind::UnresolvableGitfile),
        finding("big/.git", FindingKind::UnresolvableGitfile),
        finding("missing/.git", FindingKind::UnresolvableGitfile),
        finding("binary/.git", FindingKind::UnresolvableGitfile),
        finding("c1/commondir", FindingKind::UnresolvableCommondir),
        finding("c2/commondir", FindingKind::UnresolvableCommondir),
        finding("c3/commondir", FindingKind::UnresolvableCommondir),
    ]
    .into_iter()
    .collect();
    assert_eq!(finding_paths(&outcome.findings), want);
    // The gitfiles themselves stay recorded.
    assert!(
        outcome
            .plan
            .objects
            .iter()
            .any(|o| o.path == "garbage/.git" && o.kind == ObjectKind::File)
    );
}

#[test]
fn another_device_below_the_root_is_refused() {
    let f = fixture();
    f.file("a/b/file.txt", "x");
    f.dir("mount");
    let run = |at: &'static str| {
        scan_with(
            f.handle.as_fd(),
            &f.root,
            ScanLimits::default(),
            &[],
            &[],
            Some(&move |rel: &str, dev| if rel == at { dev + 1 } else { dev }),
        )
    };
    assert_eq!(code(run("mount")), "sandbox_scan_unsafe");
    assert_eq!(code(run("a/b")), "sandbox_scan_unsafe");
    // A file on another device is refused too (a file bind-mounted over a file).
    assert_eq!(code(run("a/b/file.txt")), "sandbox_scan_unsafe");
    assert!(run("not-there").is_ok());
}

#[test]
fn an_unsearchable_folder_is_skipped_only_when_the_user_does_not_own_it() {
    // The decision, with an injected owner (no root needed).
    assert!(unsearchable_is_skipped(1001, 501));
    assert!(!unsearchable_is_skipped(501, 501));
}

#[test]
fn a_user_owned_folder_without_search_permission_is_refused() {
    if is_root() {
        eprintln!("skipped: root can search every folder");
        return;
    }
    let f = fixture();
    f.file("closed/.git/config", "x");
    f.file("open/.env", "x");
    let _guard = Restore(f.root.join("closed"));
    std::fs::set_permissions(
        f.root.join("closed"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let error = f
        .scan_with(ScanLimits::default(), &[], &[])
        .expect_err("a folder the user owns but cannot search is refused");
    assert_eq!(error.code, "sandbox_scan_unsafe");
    assert!(error.message.contains("closed"), "{}", error.message);
    assert!(error.message.contains("chmod u+x"), "{}", error.message);
}

#[test]
fn a_folder_that_is_searchable_but_not_listable_is_refused() {
    if is_root() {
        eprintln!("skipped: root can list every folder");
        return;
    }
    let f = fixture();
    f.file("blind/.env", "x");
    let _guard = Restore(f.root.join("blind"));
    std::fs::set_permissions(f.root.join("blind"), std::fs::Permissions::from_mode(0o100)).unwrap();
    assert_eq!(
        code(f.scan_with(ScanLimits::default(), &[], &[])),
        "sandbox_scan_unsafe"
    );
}

#[test]
fn recorded_paths_and_ancestors_with_control_characters_are_refused() {
    for bad in ["\n", "\u{1b}", "\u{7f}", "\t"] {
        let f = fixture();
        f.file(&format!("d{bad}x/.env"), "x");
        assert_eq!(
            code(f.scan_with(ScanLimits::default(), &[], &[])),
            "sandbox_scan_unsafe",
            "ancestor {bad:?}"
        );
        let f = fixture();
        f.file(&format!(".env{bad}x"), "x");
        assert_eq!(
            code(f.scan_with(ScanLimits::default(), &[], &[])),
            "sandbox_scan_unsafe",
            "object {bad:?}"
        );
    }
    // Unrecorded names may hold anything.
    let f = fixture();
    f.file("odd\nname/plain.txt", "x");
    assert_eq!(f.scan().plan.objects, vec![]);
}

#[test]
fn a_recorded_path_that_is_not_utf8_is_refused() {
    let f = fixture();
    let bad = std::ffi::OsStr::from_bytes(b"d\xff");
    if std::fs::create_dir(f.root.join(bad)).is_err() {
        eprintln!("skipped: this file system refuses names that are not UTF-8");
        return;
    }
    std::fs::write(f.root.join(bad).join(".env"), "x").unwrap();
    assert_eq!(
        code(f.scan_with(ScanLimits::default(), &[], &[])),
        "sandbox_scan_unsafe"
    );
}

#[test]
fn the_entry_limit_refuses_with_scan_limit() {
    let f = fixture();
    for n in 0..5 {
        f.file(&format!("d/f{n}"), "x");
    }
    f.file("top", "x");
    // 1 (d) + 5 + 1 (top) = 7 entries.
    let limits = |entries| ScanLimits {
        entries,
        ..ScanLimits::default()
    };
    let ok = f.scan_with(limits(7), &[], &[]).unwrap();
    assert_eq!(ok.plan.walked_entries, 7);
    assert_eq!(code(f.scan_with(limits(6), &[], &[])), "sandbox_scan_limit");
}

#[test]
fn the_recorded_object_limit_refuses_with_scan_limit() {
    let f = fixture();
    for n in 0..3 {
        f.file(&format!(".env{n}"), "x");
    }
    let limits = |objects| ScanLimits {
        objects,
        ..ScanLimits::default()
    };
    assert_eq!(
        f.scan_with(limits(3), &[], &[]).unwrap().plan.objects.len(),
        3
    );
    assert_eq!(code(f.scan_with(limits(2), &[], &[])), "sandbox_scan_limit");
}

#[test]
fn too_deep_a_tree_refuses_with_scan_limit() {
    let f = fixture();
    f.dir("a/b/c/d");
    let limits = |depth| ScanLimits {
        depth,
        ..ScanLimits::default()
    };
    assert!(f.scan_with(limits(4), &[], &[]).is_ok());
    assert_eq!(code(f.scan_with(limits(3), &[], &[])), "sandbox_scan_limit");
}

#[test]
fn ww_state_at_or_below_the_root_refuses_before_any_walk() {
    let f = fixture();
    f.dir("state/werk-worker");
    let other = tempfile::tempdir().unwrap();
    let inside = f.root.join("state/werk-worker");
    assert_eq!(
        code(f.scan_with(ScanLimits::default(), &[], std::slice::from_ref(&inside))),
        "sandbox_workspace_holds_ww_state"
    );
    // Not yet created: still refused (it would be created there).
    assert_eq!(
        code(f.scan_with(
            ScanLimits::default(),
            &[],
            &[f.root.join("later/werk-worker")]
        )),
        "sandbox_workspace_holds_ww_state"
    );
    assert_eq!(
        code(f.scan_with(ScanLimits::default(), &[], std::slice::from_ref(&f.root))),
        "sandbox_workspace_holds_ww_state"
    );
    // Before the walk: a limit that would fail the walk does not change the code.
    let tiny = ScanLimits {
        entries: 0,
        ..ScanLimits::default()
    };
    assert_eq!(
        code(f.scan_with(tiny, &[], &[inside])),
        "sandbox_workspace_holds_ww_state"
    );
    assert!(
        f.scan_with(
            ScanLimits::default(),
            &[],
            &[
                other.path().to_path_buf(),
                f.root.parent().unwrap().join("x")
            ]
        )
        .is_ok()
    );
}

#[test]
fn the_public_scan_uses_the_hard_directories_of_the_user() {
    let f = fixture();
    let outcome = scan(f.handle.as_fd(), &f.root, ScanLimits::default(), &[]).unwrap();
    assert_eq!(outcome.plan.objects, vec![]);
}

#[test]
fn a_root_path_that_is_not_the_descriptor_is_refused() {
    let f = fixture();
    let other = tempfile::tempdir().unwrap();
    let result = scan_with(
        f.handle.as_fd(),
        &std::fs::canonicalize(other.path()).unwrap(),
        ScanLimits::default(),
        &[],
        &[],
        None,
    );
    assert_eq!(code(result), "sandbox_scan_unsafe");
}

#[test]
fn directory_links_are_not_followed_and_the_result_is_deterministic() {
    let f = fixture();
    f.file("real/.env", "x");
    f.link("link", "real");
    f.link("loop", ".");
    for n in 0..20 {
        f.file(&format!("z{n}/.npmrc"), "x");
    }
    let one = f.scan();
    let two = f.scan();
    assert_eq!(one, two);
    assert!(one.plan.objects.iter().all(|o| !o.path.starts_with("link")));
    assert!(one.plan.objects.iter().any(|o| o.path == "real/.env"));
    assert_eq!(one.findings, vec![]);
}

#[test]
fn the_plan_and_findings_round_trip_through_json() {
    let f = fixture();
    f.file(".env", "x");
    f.link(".git", "x");
    let outcome = f.scan();
    let plan: LaunchPlan =
        serde_json::from_str(&serde_json::to_string(&outcome.plan).unwrap()).unwrap();
    assert_eq!(plan, outcome.plan);
    let findings: Vec<Finding> =
        serde_json::from_str(&serde_json::to_string(&outcome.findings).unwrap()).unwrap();
    assert_eq!(findings, outcome.findings);
}

#[test]
fn the_name_prefilter_admits_every_name_of_the_table() {
    for (entry, _) in protected_paths::builtin_entries() {
        match entry.split_once('/') {
            // The second part is judged together with the name of its folder.
            Some((first, second)) => {
                assert!(may_be_protected(first), "{first}");
                assert!(
                    classify_entry(Some(first), second, false).is_some(),
                    "{entry}"
                );
            }
            None => assert!(may_be_protected(entry), "{entry}"),
        }
    }
    for name in [
        ".env",
        ".ENV.local",
        "a.pem",
        "A.KEY",
        "Rust-Toolchain.toml",
        ".\u{fb00}",
    ] {
        assert!(may_be_protected(name), "{name}");
    }
    for name in ["plain.txt", "src", "README.md", "workflows"] {
        assert!(!may_be_protected(name), "{name}");
    }
    // The prefilter never hides a name the matcher protects.
    for name in [
        "plain.txt",
        "src",
        "x.pem",
        "x.PEM",
        "rust-toolchain",
        "Cargo.toml",
    ] {
        if protected_paths::classify(name).is_some() {
            assert!(may_be_protected(name), "{name}");
        }
    }
}

#[test]
fn a_name_with_an_invisible_character_is_recorded_like_the_name_it_folds_to() {
    let f = fixture();
    f.dir(".g\u{200e}it");
    f.file(".en\u{200f}v", "x");
    let outcome = f.scan();
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            (".g\u{200e}it", Class::Repository),
            (".en\u{200f}v", Class::Secret),
        ])
    );
}

// ---------------------------------------------------------------------------------------
// F2, F3: gitdir and commondir targets are resolved without following links

/// A workspace `<outer>/ws` with a link `<outer>/alias` pointing at it.
fn nested_fixture() -> (Fixture, PathBuf) {
    let outer = tempfile::tempdir().unwrap();
    let outer_path = std::fs::canonicalize(outer.path()).unwrap();
    let root = outer_path.join("ws");
    std::fs::create_dir(&root).unwrap();
    symlink(&root, outer_path.join("alias")).unwrap();
    let handle = std::fs::File::open(&root).unwrap();
    (
        Fixture {
            _dir: outer,
            root,
            handle,
        },
        outer_path,
    )
}

#[test]
fn a_gitdir_through_a_link_inside_the_root_is_a_finding() {
    let f = fixture();
    f.dir("sub/real.git");
    f.link("lnk", "sub");
    f.file("proj/.git", "gitdir: ../lnk/real.git\n");
    f.file("direct/.git", "gitdir: ../sub/real.git\n");
    // The last component is a link.
    f.link("end.git", "sub/real.git");
    f.file("last/.git", "gitdir: ../end.git\n");
    let outcome = f.scan();
    assert_eq!(
        finding_paths(&outcome.findings),
        [
            finding("proj/.git", FindingKind::UnresolvableGitfile),
            finding("last/.git", FindingKind::UnresolvableGitfile),
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[("sub/real.git", Class::Repository)])
    );
}

#[test]
fn dot_dot_after_a_folder_name_is_a_finding_and_leading_dot_dot_is_followed() {
    let f = fixture();
    f.dir("a/lnk");
    f.dir("b");
    f.file(".git/HEAD", "x");
    f.dir(".git/modules/x");
    f.file("c/.git", "gitdir: ../a/lnk/../b\n");
    f.file("sub/.git", "gitdir: ../.git/modules/x\n");
    f.dir("store/y.git");
    f.file("sub2/.git", "gitdir: ../store/y.git\n");
    f.file("sub3/.git", "gitdir: ./../store/./y.git\n");
    let outcome = f.scan();
    assert_eq!(
        finding_paths(&outcome.findings),
        [finding("c/.git", FindingKind::UnresolvableGitfile)]
            .into_iter()
            .collect()
    );
    // Covered by the recorded `.git`: nothing extra for it; the store folder once.
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[("store/y.git", Class::Repository)])
    );
    let reason = &outcome.findings[0].reason;
    assert!(reason.contains("`..` after a folder name"), "{reason}");
}

#[test]
fn an_absolute_gitdir_through_an_alias_link_outside_the_root_is_a_finding() {
    let (f, outer) = nested_fixture();
    f.dir("store/x.git");
    f.file(
        "p/.git",
        &format!("gitdir: {}\n", outer.join("alias/store/x.git").display()),
    );
    f.file(
        "q/.git",
        &format!("gitdir: {}\n", f.root.join("store/x.git").display()),
    );
    let outcome = f.scan();
    assert_eq!(
        finding_paths(&outcome.findings),
        [finding("p/.git", FindingKind::UnresolvableGitfile)]
            .into_iter()
            .collect()
    );
    let reason = &outcome.findings[0].reason;
    assert!(
        reason.contains("reaches the workspace through a link outside it"),
        "{reason}"
    );
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[("store/x.git", Class::Repository)])
    );
}

#[test]
fn a_missing_gitdir_inside_the_root_is_a_finding_and_one_outside_is_ignored() {
    let f = fixture();
    let outside = tempfile::tempdir().unwrap();
    f.file("m/.git", "gitdir: ../nowhere\n");
    f.file("m2/.git", &format!("gitdir: {}/none\n", f.root.display()));
    f.file(
        "o/.git",
        &format!("gitdir: {}/none\n", outside.path().display()),
    );
    let outcome = f.scan();
    assert_eq!(
        finding_paths(&outcome.findings),
        [
            finding("m/.git", FindingKind::UnresolvableGitfile),
            finding("m2/.git", FindingKind::UnresolvableGitfile),
        ]
        .into_iter()
        .collect()
    );
    let reason = &outcome.findings[0].reason;
    assert!(
        reason.contains("does not exist or passes through a link"),
        "{reason}"
    );
}

#[test]
fn commondir_targets_follow_the_same_link_rules() {
    let (f, outer) = nested_fixture();
    f.dir("main/data");
    f.dir("sub");
    f.link("lnk", "main");
    let cases = [
        ("ok", "../main/data".to_owned()),
        ("link", "../lnk/data".to_owned()),
        ("dots", "../main/../main/data".to_owned()),
        ("gone", "../main/missing".to_owned()),
        (
            "alias",
            format!("{}", outer.join("alias/main/data").display()),
        ),
        ("lit", format!("{}", f.root.join("main/data").display())),
        ("away", format!("{}", outer.join("elsewhere").display())),
    ];
    for (name, text) in &cases {
        f.file(&format!("w-{name}/HEAD"), "ref: refs/heads/main\n");
        f.file(&format!("w-{name}/commondir"), text);
    }
    let outcome = f.scan();
    assert_eq!(
        finding_paths(&outcome.findings),
        [
            finding("w-link/commondir", FindingKind::UnresolvableCommondir),
            finding("w-dots/commondir", FindingKind::UnresolvableCommondir),
            finding("w-gone/commondir", FindingKind::UnresolvableCommondir),
            finding("w-alias/commondir", FindingKind::UnresolvableCommondir),
        ]
        .into_iter()
        .collect()
    );
    assert!(
        pairs(&outcome.plan.extra_repository)
            .contains(&("main/data".to_owned(), Class::Repository))
    );
}

#[test]
fn a_commondir_with_a_nul_byte_is_a_finding() {
    let f = fixture();
    f.dir("main/data");
    f.file("w/HEAD", "ref: refs/heads/main\n");
    f.dir("w/objects");
    f.dir("w/refs");
    std::fs::write(f.root.join("w/commondir"), b"../main/data\0../elsewhere").unwrap();
    f.file("v/HEAD", "ref: refs/heads/main\n");
    std::fs::write(f.root.join("v/commondir"), b"\0").unwrap();
    let outcome = f.scan();
    assert_eq!(
        finding_paths(&outcome.findings),
        [
            finding("w/commondir", FindingKind::UnresolvableCommondir),
            finding("v/commondir", FindingKind::UnresolvableCommondir),
        ]
        .into_iter()
        .collect()
    );
}

// ---------------------------------------------------------------------------------------
// F4: links named like werkWorker state

#[test]
fn a_link_named_like_ww_state_is_a_finding_everywhere_and_never_recorded() {
    let f = fixture();
    f.dir("real");
    f.dir(".vscode");
    f.dir("node_modules/p");
    f.dir("lib/dist-packages/q");
    f.link("node_modules/p/.werkworker", "../../real");
    f.link(".vscode/.werkworker", "../real");
    f.link("lib/dist-packages/q/.WerkWorker", "../../../real");
    f.link(".werkworker", "real");
    f.dir(".git");
    f.link(".git/.werkworker", "../real");
    let outcome = f.scan();
    assert_eq!(
        finding_paths(&outcome.findings),
        [
            finding(
                "node_modules/p/.werkworker",
                FindingKind::LinkNamedLikeMetadata
            ),
            finding(".vscode/.werkworker", FindingKind::LinkNamedLikeMetadata),
            finding(
                "lib/dist-packages/q/.WerkWorker",
                FindingKind::LinkNamedLikeMetadata
            ),
            finding(".werkworker", FindingKind::LinkNamedLikeMetadata),
            finding(".git/.werkworker", FindingKind::LinkNamedLikeMetadata),
        ]
        .into_iter()
        .collect()
    );
    assert!(
        outcome
            .plan
            .objects
            .iter()
            .all(|o| o.class != Class::WwState),
        "{:?}",
        outcome.plan.objects
    );
}

// ---------------------------------------------------------------------------------------
// F5: a workspace inside protected data

fn protected_root(f: &Fixture, rel: &str) -> Fixture {
    f.dir(rel);
    let root = f.root.join(rel);
    let handle = std::fs::File::open(&root).unwrap();
    Fixture {
        _dir: tempfile::tempdir().unwrap(),
        root,
        handle,
    }
}

#[test]
fn a_workspace_inside_protected_folders_is_refused_with_the_right_code() {
    let base = fixture();
    for (rel, want) in [
        ("r/.git/hooks", "sandbox_scan_unsafe"),
        ("r/.github/workflows/x", "sandbox_scan_unsafe"),
        ("r/.github", "sandbox_scan_unsafe"),
        ("r/.cargo", "sandbox_scan_unsafe"),
        ("r/.vscode", "sandbox_scan_unsafe"),
        ("r/.VSCODE/x", "sandbox_scan_unsafe"),
        ("r/.werkworker/x", "sandbox_workspace_holds_ww_state"),
        ("r/.werkworker", "sandbox_workspace_holds_ww_state"),
    ] {
        let f = protected_root(&base, rel);
        assert_eq!(
            code(f.scan_with(ScanLimits::default(), &[], &[])),
            want,
            "{rel}"
        );
    }
    for rel in ["r2/.github/x", "r2/.cargo/registry", "r2/rust-toolchain/x"] {
        let f = protected_root(&base, rel);
        assert!(
            f.scan_with(ScanLimits::default(), &[], &[]).is_ok(),
            "{rel}"
        );
    }
}

#[test]
fn a_workspace_inside_a_hard_directory_is_refused_as_ww_state() {
    let base = fixture();
    let f = protected_root(&base, "state/werk-worker/ws");
    let hard = [base.root.join("state/werk-worker")];
    assert_eq!(
        code(f.scan_with(ScanLimits::default(), &[], &hard)),
        "sandbox_workspace_holds_ww_state"
    );
    // The hard directory itself as workspace is refused as before.
    let g = protected_root(&base, "state/werk-worker");
    assert_eq!(
        code(g.scan_with(ScanLimits::default(), &[], &hard)),
        "sandbox_workspace_holds_ww_state"
    );
}

// ---------------------------------------------------------------------------------------
// F7: repository metadata is walked, in the relaxed mode

#[test]
fn a_git_folder_is_walked_and_records_secrets_hard_links_and_ww_state_only() {
    let f = fixture();
    f.file(".git/config", "x");
    f.file(".git/x.key", "x");
    f.file(".git/modules/m/.env", "x");
    f.file(".git/hooks/pre-commit", "x");
    f.dir(".git/.werkworker/deep");
    f.file(".git/.werkworker/deep/.env", "x");
    // Nothing else is recorded inside: a nested protected folder, a shape, links.
    f.file(".git/.vscode/tasks.json", "x");
    f.file(".git/.npmrc", "x");
    f.link(".git/.husky", "hooks");
    f.link(".git/.github", "hooks");
    f.file(".git/inner/HEAD", "ref: refs/heads/main\n");
    f.dir(".git/inner/objects");
    f.dir(".git/inner/refs");
    // A hard link of a secret inside `.git`.
    f.file("key.pem", "x");
    f.hard("key.pem", ".git/copy.txt");
    // A secret-named link inside `.git` is resolved.
    f.link(".git/l.key", "../key.pem");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            (".git", Class::Repository),
            (".git/x.key", Class::Secret),
            (".git/modules/m/.env", Class::Secret),
            (".git/.werkworker", Class::WwState),
            ("key.pem", Class::Secret),
            (".git/copy.txt", Class::Secret),
        ])
    );
    assert_eq!(outcome.plan.extra_repository, vec![]);
    let ancestors = ancestor_paths(&outcome.plan);
    assert!(ancestors.contains(".git"));
    assert!(ancestors.contains(".git/modules/m"));
    // `.werkworker` inside `.git` is not entered.
    assert!(
        !outcome
            .plan
            .objects
            .iter()
            .any(|o| o.path.starts_with(".git/.werkworker/"))
    );
    // The walk enters `.git` and, to examine its entries only, the `.werkworker` inside it
    // (`deep` and `.env`, design 15.4); nothing inside is recorded.
    assert_eq!(
        outcome.plan.walked_entries,
        count_entries(&f.root) + 2,
        "the walk enters `.git` and examines the entries of its `.werkworker`"
    );
}

#[test]
fn a_bare_shape_is_walked_like_a_git_folder() {
    let f = fixture();
    f.file("bare/HEAD", "ref: refs/heads/main\n");
    f.dir("bare/objects");
    f.dir("bare/refs");
    f.file("bare/deep/cert.pem", "x");
    f.dir("bare/.werkworker");
    f.file("bare/.werkworker/.env", "x");
    f.file("bare/.vscode/x", "x");
    f.file("bare/nested/HEAD", "ref: refs/heads/main\n");
    f.dir("bare/nested/objects");
    f.dir("bare/nested/refs");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            ("bare/deep/cert.pem", Class::Secret),
            ("bare/.werkworker", Class::WwState),
        ])
    );
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[("bare", Class::Repository)])
    );
    let ancestors = ancestor_paths(&outcome.plan);
    assert!(ancestors.contains("bare") && ancestors.contains("bare/deep"));
}

// ---------------------------------------------------------------------------------------
// F8

#[test]
fn the_dependency_folder_list_is_the_shared_constant() {
    assert_eq!(
        protected_paths::DEPENDENCY_DIRS,
        ["node_modules", "site-packages", "dist-packages"]
    );
    let f = fixture();
    f.file("Dist-Packages/p/.env", "x");
    f.dir("Dist-Packages/p/.vscode");
    let outcome = f.scan();
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[("Dist-Packages/p/.env", Class::Secret)])
    );
    assert!(outcome.plan.objects[0].in_dependency_tree);
}

// ---------------------------------------------------------------------------------------
// Review P3 (I3, M5, M6): design 13.3 and 13.5

#[test]
fn no_dependency_tree_starts_inside_a_repository_or_auto_run_folder() {
    let f = fixture();
    // A submodule named like a dependency folder: its git dir is under `.git/modules`.
    f.file(".git/modules/third_party/node_modules/foo/config", "x");
    f.file(".git/modules/third_party/node_modules/foo/.env", "x");
    f.file(".git/worktrees/site-packages/config.worktree", "x");
    f.file(".github/workflows/node_modules/x/y", "x");
    f.file(".vscode/dist-packages/z", "x");
    // A bare shape and a gitfile target follow the same rule.
    f.file("bare/HEAD", "ref: refs/heads/main\n");
    f.dir("bare/objects");
    f.dir("bare/refs");
    f.dir("bare/node_modules/q");
    // A real dependency tree outside any protected folder is untouched.
    f.file("node_modules/p/.env", "x");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    let extra = pairs(&outcome.plan.extra_repository);
    for dir in [
        ".git/modules/third_party/node_modules",
        ".git/worktrees/site-packages",
        ".github/workflows/node_modules",
        ".vscode/dist-packages",
        "bare/node_modules",
    ] {
        assert!(
            extra.contains(&(dir.to_owned(), Class::Repository)),
            "{dir} is protected: {extra:?}"
        );
    }
    for object in &outcome.plan.extra_repository {
        assert!(!object.in_dependency_tree, "{object:?}");
        assert_eq!(object.kind, ObjectKind::Dir, "{object:?}");
    }
    // A secret in there is not inside a dependency tree: never an owned record.
    let secret = outcome
        .plan
        .objects
        .iter()
        .find(|o| o.path == ".git/modules/third_party/node_modules/foo/.env")
        .expect("the secret is recorded");
    assert!(!secret.in_dependency_tree);
    // The real tree keeps its exemption and is not protected by name.
    assert!(
        outcome
            .plan
            .objects
            .iter()
            .any(|o| o.path == "node_modules/p/.env" && o.in_dependency_tree)
    );
    assert!(
        !extra
            .iter()
            .any(|(path, _)| path == "node_modules" || path.starts_with("node_modules/"))
    );
    // Ancestors of the protected folders are recorded (R8).
    let ancestors = ancestor_paths(&outcome.plan);
    assert!(
        ancestors.contains(".git/modules/third_party"),
        "{ancestors:?}"
    );
}

#[test]
fn a_dependency_folder_in_a_dependency_tree_inside_a_repository_stays_one_object() {
    // A nested dependency folder below the protected one is not recorded again.
    let f = fixture();
    f.dir(".git/modules/a/node_modules/b/node_modules/c");
    let outcome = f.scan();
    let paths: Vec<&str> = outcome
        .plan
        .extra_repository
        .iter()
        .map(|o| o.path.as_str())
        .collect();
    assert_eq!(paths, vec![".git/modules/a/node_modules"]);
}

#[test]
fn dependency_folder_names_are_compared_with_the_apfs_fold() {
    let f = fixture();
    // Long s, Kelvin sign and the st ligature all fold to the dependency names.
    f.file("node_moduleſ/p/.env", "x");
    f.dir("node_moduleſ/p/.git");
    f.file("lib/diﬆ-packages/q/.env", "x");
    f.dir("lib/ſite-packages/r/.vscode");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[
            ("node_moduleſ/p/.env", Class::Secret),
            ("lib/diﬆ-packages/q/.env", Class::Secret),
        ])
    );
    assert!(outcome.plan.objects.iter().all(|o| o.in_dependency_tree));
    assert!(outcome.plan.extra_repository.is_empty());
}

#[test]
fn the_other_names_of_a_file_inside_a_protected_folder_are_protected_too() {
    let f = fixture();
    f.file(".git/config", "[core]\n");
    f.hard(".git/config", "notes.txt");
    f.hard(".git/config", "deep/er/alias");
    f.hard(".git/config", "node_modules/m/alias");
    f.file(".github/workflows/ci.yml", "x");
    f.hard(".github/workflows/ci.yml", "ci-copy.yml");
    // Another name inside the same protected folder needs no slot of its own.
    f.hard(".git/config", ".git/config2");
    f.file("plain", "x");
    f.hard("plain", "plain2");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.extra_repository),
        expect(&[
            ("notes.txt", Class::Repository),
            ("deep/er/alias", Class::Repository),
            ("node_modules/m/alias", Class::Repository),
            ("ci-copy.yml", Class::Repository),
        ])
    );
    let ancestors = ancestor_paths(&outcome.plan);
    assert!(ancestors.contains("deep/er") && ancestors.contains("node_modules/m"));
}

#[test]
fn the_other_names_of_a_file_inside_werkworker_are_secrets_without_reading_anything() {
    let f = fixture();
    f.file(".werkworker/werk-config.json", "{}");
    f.hard(".werkworker/werk-config.json", "notes.txt");
    f.hard(".werkworker/werk-config.json", "deep/er/alias");
    f.hard(".werkworker/werk-config.json", "node_modules/m/alias");
    // A nested state folder, a file nested inside the state folder and a state file.
    f.file("sub/.werkworker/inner/state.db", "x");
    f.hard("sub/.werkworker/inner/state.db", "sub/copy.db");
    // A state file inside a protected folder (not a finding there) with another name.
    f.file(".git/.werkworker", "FILESTATE");
    f.hard(".git/.werkworker", "c/state-copy");
    // Files with several names that touch no state stay unrecorded; so does a second name
    // inside the state folder itself.
    f.file("plain", "x");
    f.hard("plain", "plain2");
    f.hard(".werkworker/werk-config.json", ".werkworker/second");
    let outcome = f.scan();
    assert_eq!(outcome.findings, vec![]);
    let secrets: BTreeSet<&str> = outcome
        .plan
        .objects
        .iter()
        .filter(|o| o.class == Class::Secret)
        .map(|o| o.path.as_str())
        .collect();
    assert_eq!(
        secrets,
        BTreeSet::from([
            "notes.txt",
            "deep/er/alias",
            "node_modules/m/alias",
            "sub/copy.db",
            "c/state-copy",
        ])
    );
    // The state folders and the state file themselves are recorded as before, and nothing
    // inside a state folder is recorded.
    assert_eq!(
        pairs(&outcome.plan.objects)
            .into_iter()
            .filter(|(_, class)| *class == Class::WwState)
            .collect::<BTreeSet<_>>(),
        expect(&[
            (".werkworker", Class::WwState),
            ("sub/.werkworker", Class::WwState),
            (".git/.werkworker", Class::WwState),
        ])
    );
    assert!(outcome.plan.extra_repository.is_empty());
}

#[test]
fn entries_inside_werkworker_count_against_the_walk_limit_and_odd_ones_never_refuse() {
    let f = fixture();
    f.file(".werkworker/a/b/c/leaf", "x");
    f.file(".werkworker/a/other", "x");
    // Without the state folder's own entries the walk is tiny: root holds one name.
    let tight = ScanLimits {
        entries: 3,
        ..ScanLimits::default()
    };
    assert_eq!(
        code(f.scan_with(tight, &[], &[])),
        "sandbox_scan_limit",
        "the entries inside .werkworker are walked and counted"
    );
    // A link inside a state folder is no reason to refuse.
    let g = fixture();
    g.file(".werkworker/ok", "x");
    g.link(".werkworker/link", "/etc/hosts");
    g.dir(".werkworker/closed");
    g.dir(".werkworker/closed/inner");
    let outcome = g.scan();
    assert_eq!(outcome.findings, vec![]);
    assert_eq!(
        pairs(&outcome.plan.objects),
        expect(&[(".werkworker", Class::WwState)])
    );
}

// ---- M-1 (design 16.5): inside `.werkworker` only ENOENT, an identity change and another device
// are skipped; everything else fails closed like the normal walk ------------------------------------

#[test]
fn an_unsearchable_folder_inside_werkworker_refuses_the_launch_like_the_normal_walk() {
    if is_root() {
        eprintln!("skipped: root can search every folder");
        return;
    }
    // The normal walk refuses a user-owned folder without search permission ...
    let normal = fixture();
    normal.file("sub/.env", "x");
    let _normal = Restore(normal.root.join("sub"));
    std::fs::set_permissions(
        normal.root.join("sub"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let normal_error = normal
        .scan_with(ScanLimits::default(), &[], &[])
        .expect_err("refused");
    // ... and so does the same folder inside `.werkworker`: a hard link to a state file could
    // hide behind it.
    let f = fixture();
    f.file(".werkworker/sub/werk-config.json", "{}");
    f.hard(".werkworker/sub/werk-config.json", "notes.txt");
    let _restore = Restore(f.root.join(".werkworker/sub"));
    std::fs::set_permissions(
        f.root.join(".werkworker/sub"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let error = f
        .scan_with(ScanLimits::default(), &[], &[])
        .expect_err("a state folder the host made unsearchable refuses the launch");
    assert_eq!(error.code, normal_error.code);
    assert_eq!(error.code, "sandbox_scan_unsafe");
    assert!(error.message.contains("sub"), "{}", error.message);
}

#[test]
fn a_folder_inside_werkworker_that_cannot_be_listed_refuses_the_launch() {
    if is_root() {
        eprintln!("skipped: root can list every folder");
        return;
    }
    let f = fixture();
    f.file(".werkworker/blind/state.db", "x");
    let _restore = Restore(f.root.join(".werkworker/blind"));
    // Searchable but not listable.
    std::fs::set_permissions(
        f.root.join(".werkworker/blind"),
        std::fs::Permissions::from_mode(0o100),
    )
    .unwrap();
    assert_eq!(
        code(f.scan_with(ScanLimits::default(), &[], &[])),
        "sandbox_scan_unsafe"
    );
}

#[test]
fn a_folder_that_vanishes_inside_werkworker_is_skipped() {
    let f = fixture();
    f.file(".werkworker/keep/state.db", "x");
    f.hard(".werkworker/keep/state.db", "notes.txt");
    f.dir(".werkworker/gone/inner");
    let root = f.root.clone();
    // The folder is listed, then removed before the walk enters it.
    let hook = move |path: &str, dev: u64| {
        if path == ".werkworker/gone" {
            std::fs::remove_dir(root.join(".werkworker/gone/inner")).unwrap();
            std::fs::remove_dir(root.join(".werkworker/gone")).unwrap();
        }
        dev
    };
    let outcome = scan_with(
        f.handle.as_fd(),
        &f.root,
        ScanLimits::default(),
        &[],
        &[],
        Some(&hook),
    )
    .expect("a vanished entry is skipped");
    assert_eq!(outcome.findings, vec![]);
    assert!(
        outcome
            .plan
            .objects
            .iter()
            .any(|o| o.path == "notes.txt" && o.class == Class::Secret),
        "the rest of the state folder was still examined"
    );
}
