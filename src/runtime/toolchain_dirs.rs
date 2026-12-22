//! Validation of the opt-in toolchain directories of the macOS process-tree profile
//! (`macos_toolchain_dirs` in the trusted host file, design D31/D32).
//!
//! Each directory is granted read and exec inside the tree profile, so the list is host-owned
//! trusted input that fails closed. It is an allowlist: after canonicalisation a directory must
//! be equal to or below one of [`ALLOWED_ROOTS`] (component-wise, never a text prefix). Volume
//! aliases of the same data (`/System/Volumes/...`, `/.nofollow`, `/.resolve`, `/.vol`) and
//! the places of user data are refused explicitly as well ([`REFUSED_ROOTS`], defence in depth),
//! and nothing inside the home directory (from `$HOME` and from the account database) is ever
//! grantable. The workspace is only known at run time and is checked by
//! [`check_against_workspace`]. The functions here are platform independent (the file may be
//! read on any system); only the macOS tree profile consumes the result.
use crate::core::{Result, WorkerError};
use std::path::{Path, PathBuf};

/// Most directories that may be saved (one profile parameter slot each).
pub const MAX_TOOLCHAIN_DIRS: usize = 16;

/// The only places a toolchain directory may live (canonical, component-wise comparison).
pub const ALLOWED_ROOTS: [&str; 6] = [
    "/opt",
    "/usr/local",
    "/nix",
    "/Applications",
    "/Library/Developer",
    "/Library/Java",
];

/// Refused even if a future edit of [`ALLOWED_ROOTS`] would allow them: aliases of the data
/// volume and the places that hold user data or per-run state.
pub const REFUSED_ROOTS: [&str; 8] = [
    "/System/Volumes",
    "/.nofollow",
    "/.resolve",
    "/.vol",
    "/Users",
    "/private/var",
    "/private/tmp",
    "/Volumes",
];

/// The subset of [`REFUSED_ROOTS`] that are pure aliases of other paths; no profile parameter
/// may name them (the profile compares text, so an alias would dodge a deny or a check).
const ALIAS_ROOTS: [&str; 4] = ["/System/Volumes", "/.nofollow", "/.resolve", "/.vol"];

/// True if `path` is, or lies below, a volume alias path.
pub fn is_volume_alias(path: &Path) -> bool {
    ALIAS_ROOTS.iter().any(|root| path.starts_with(root))
}

struct Policy {
    roots: Vec<PathBuf>,
    refused: Vec<PathBuf>,
}

impl Policy {
    fn production() -> Policy {
        Policy {
            roots: ALLOWED_ROOTS.iter().map(PathBuf::from).collect(),
            refused: REFUSED_ROOTS.iter().map(PathBuf::from).collect(),
        }
    }

    /// The production policy; with the test registry filled (tests only) the registered roots
    /// are allowed in addition and the whole refusal list (`REFUSED_ROOTS`, not only the
    /// aliases) is cleared for this process, so that temporary directories (which live under
    /// `/private/var`) can stand in for `/opt`. The registry is never cleared again, so a test
    /// that relies on `REFUSED_ROOTS` must use `Policy::production()` directly, never `current()`.
    fn current() -> Policy {
        #[cfg(any(test, feature = "test-support"))]
        {
            let extra = test_roots()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if !extra.is_empty() {
                let mut policy = Policy::production();
                policy.roots.extend(extra);
                policy.refused.clear();
                return policy;
            }
        }
        Policy::production()
    }
}

#[cfg(any(test, feature = "test-support"))]
fn test_roots() -> &'static std::sync::Mutex<Vec<PathBuf>> {
    static ROOTS: std::sync::OnceLock<std::sync::Mutex<Vec<PathBuf>>> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Test support: also allow `root` (canonicalised) for every later validation of this process
/// and stop applying every refused root (`REFUSED_ROOTS`). The hook exists in binaries built
/// with the `test-support` feature, which includes the test binaries `cargo test` puts in
/// `target/`; no build or packaging script enables the feature and no runtime switch reaches
/// the hook, but it is internal and unsupported.
#[cfg(any(test, feature = "test-support"))]
pub fn allow_root_for_tests(root: &Path) {
    let real = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut roots = test_roots().lock().unwrap_or_else(|e| e.into_inner());
    if !roots.contains(&real) {
        roots.push(real);
    }
}

/// Test support: validate against exactly `roots` (no production roots, no alias refusal).
#[cfg(any(test, feature = "test-support"))]
pub fn validate_with_roots(
    dirs: &[PathBuf],
    roots: &[PathBuf],
    home: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let policy = Policy {
        roots: roots.to_vec(),
        refused: Vec::new(),
    };
    validate_policy(dirs, &policy, home)
}

fn invalid(message: impl Into<String>) -> WorkerError {
    WorkerError::new("invalid_sandbox_config", message)
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// The home directory of the effective user from the account database (not the environment).
#[cfg(unix)]
pub(super) fn account_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buffer = vec![0u8; 16 * 1024];
    // SAFETY: an all-zero passwd is a valid out-parameter; getpwuid_r fills it and the buffer.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the stated length for the duration of the call.
    let rc = unsafe {
        libc::getpwuid_r(
            libc::geteuid(),
            &mut pwd,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
        return None;
    }
    // SAFETY: pw_dir points to a NUL-terminated string inside `buffer`, alive here.
    let dir = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) };
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes()));
    path.is_absolute().then_some(path)
}

/// Without an account database to ask (the toolchain folders are a macOS setting): no home.
#[cfg(not(unix))]
fn account_home() -> Option<PathBuf> {
    None
}

/// The canonical home directories no toolchain folder may equal: `$HOME` and the account
/// database home (they differ when `$HOME` is unset or points elsewhere). A home that cannot be
/// resolved is left out, because no existing toolchain can equal it. The Linux process-tree
/// profile uses it (macOS validates through [`validate`]).
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(super) fn home_dirs(
    env_home: Option<std::ffi::OsString>,
    account: Option<PathBuf>,
) -> Vec<PathBuf> {
    let mut homes = Vec::new();
    for candidate in [env_home.map(PathBuf::from), account].into_iter().flatten() {
        if let Ok(real) = std::fs::canonicalize(candidate)
            && !homes.contains(&real)
        {
            homes.push(real);
        }
    }
    homes
}

/// [`home_dirs`] for this process: the environment and the account database.
#[cfg(target_os = "linux")]
pub(super) fn current_home_dirs() -> Vec<PathBuf> {
    home_dirs(std::env::var_os("HOME"), account_home())
}

/// Validate `dirs` against the production policy; the home directories come from `$HOME` and
/// from the account database. See [`validate_in`].
pub fn validate(dirs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from);
    validate_in(dirs, home.as_deref())
}

/// The canonical, sorted, duplicate-free list for `dirs`, or an error naming the first
/// offender. `home` (usually `$HOME`) and the account database home are both kept out. An
/// empty list is valid without any home; a non-empty one needs at least one resolvable home
/// (otherwise it fails closed).
pub fn validate_in(dirs: &[PathBuf], home: Option<&Path>) -> Result<Vec<PathBuf>> {
    validate_policy(dirs, &Policy::current(), home)
}

fn validate_policy(dirs: &[PathBuf], policy: &Policy, home: Option<&Path>) -> Result<Vec<PathBuf>> {
    if dirs.is_empty() {
        return Ok(Vec::new());
    }
    if dirs.len() > MAX_TOOLCHAIN_DIRS {
        return Err(invalid(format!(
            "macos_toolchain_dirs lists {} directories; at most {MAX_TOOLCHAIN_DIRS} are allowed",
            dirs.len()
        )));
    }
    // Both homes, as configured and canonical.
    let mut homes: Vec<PathBuf> = Vec::new();
    for candidate in [home.map(Path::to_path_buf), account_home()]
        .into_iter()
        .flatten()
        .filter(|path| path.is_absolute())
    {
        if let Ok(real) = std::fs::canonicalize(&candidate) {
            homes.push(real);
        }
        homes.push(candidate);
    }
    if homes.is_empty() {
        return Err(invalid(
            "macos_toolchain_dirs needs a resolvable home directory ($HOME or the account entry)",
        ));
    }
    let mut out: Vec<PathBuf> = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let shown = dir.display();
        if !dir.is_absolute() {
            return Err(invalid(format!(
                "macos_toolchain_dirs: {shown} is not an absolute path"
            )));
        }
        let real = std::fs::canonicalize(dir).map_err(|_| {
            invalid(format!(
                "macos_toolchain_dirs: {shown} does not exist or cannot be resolved"
            ))
        })?;
        if !real.is_dir() {
            return Err(invalid(format!(
                "macos_toolchain_dirs: {shown} is not a directory"
            )));
        }
        // Seatbelt compares the text: only a UTF-8 path without NUL means what the profile says.
        if real.to_str().is_none_or(|text| text.contains('\0')) {
            return Err(invalid(format!(
                "macos_toolchain_dirs: {shown} is not a UTF-8 path"
            )));
        }
        if real == Path::new("/") {
            return Err(invalid("macos_toolchain_dirs must not contain \"/\""));
        }
        if homes
            .iter()
            .any(|home| real.starts_with(home) || home.starts_with(&real))
        {
            return Err(invalid(format!(
                "macos_toolchain_dirs: {shown} is inside the home directory or one of its ancestors; refused"
            )));
        }
        if let Some(root) = policy.refused.iter().find(|root| real.starts_with(root)) {
            return Err(invalid(format!(
                "macos_toolchain_dirs: {shown} resolves to {}, below the refused root {} (a volume alias or a place of user data); refused",
                real.display(),
                root.display()
            )));
        }
        if !policy.roots.iter().any(|root| real.starts_with(root)) {
            let allowed: Vec<String> = policy
                .roots
                .iter()
                .map(|r| r.display().to_string())
                .collect();
            return Err(invalid(format!(
                "macos_toolchain_dirs: {shown} resolves to {}, which is not below an allowed toolchain root ({}); refused",
                real.display(),
                allowed.join(", ")
            )));
        }
        out.push(real);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Setup-time check: no directory may overlap `forbidden` (the job directory area).
pub fn check_against_areas(dirs: &[PathBuf], forbidden: &[&Path]) -> Result<()> {
    check_against(dirs, None, forbidden)
}

/// Run-time check: no directory may be, contain or lie inside the workspace (the workspace has
/// its own grants), nor overlap `forbidden` (the job directory area).
pub fn check_against_workspace(
    dirs: &[PathBuf],
    workspace: &Path,
    forbidden: &[&Path],
) -> Result<()> {
    check_against(dirs, Some(workspace), forbidden)
}

fn check_against(dirs: &[PathBuf], workspace: Option<&Path>, forbidden: &[&Path]) -> Result<()> {
    for dir in dirs {
        if workspace.is_some_and(|workspace| overlaps(dir, workspace)) {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                format!(
                    "The toolchain directory {} overlaps the workspace; refused",
                    dir.display()
                ),
            ));
        }
        if forbidden.iter().any(|area| overlaps(dir, area)) {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                format!(
                    "The toolchain directory {} overlaps the job directory area; refused",
                    dir.display()
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tree {
        _dir: tempfile::TempDir,
        root: PathBuf,
        home: PathBuf,
    }

    fn tree() -> Tree {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let home = root.join("home");
        for sub in ["home/.ssh", "home/tools/bin", "opt/brew"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
        }
        std::fs::write(root.join("opt/file"), "x").unwrap();
        Tree {
            _dir: dir,
            root,
            home,
        }
    }

    /// The homes a Linux toolchain may not equal are `$HOME` and the account database home, each
    /// canonical: one of them alone is enough, and `$HOME` that is unset, empty or missing does
    /// not hide the other.
    #[cfg(unix)]
    #[test]
    fn home_dirs_hold_the_account_home_even_without_home() {
        let t = tree();
        let account = t.home.clone();
        let elsewhere = t.root.join("opt/brew");
        let os = |p: &Path| Some(p.as_os_str().to_owned());
        assert_eq!(
            home_dirs(None, Some(account.clone())),
            vec![account.clone()]
        );
        assert_eq!(
            home_dirs(os(Path::new("")), Some(account.clone())),
            vec![account.clone()]
        );
        assert_eq!(
            home_dirs(os(&t.root.join("missing")), Some(account.clone())),
            vec![account.clone()]
        );
        assert_eq!(
            home_dirs(os(&elsewhere), Some(account.clone())),
            vec![elsewhere.clone(), account.clone()]
        );
        // The same folder twice (a link to it, for example) is listed once.
        let link = t.root.join("home-link");
        std::os::unix::fs::symlink(&account, &link).unwrap();
        assert_eq!(home_dirs(os(&link), Some(account.clone())), vec![account]);
        assert!(home_dirs(None, None).is_empty());
    }

    /// The roots of the fake machine: its `opt` stands in for `/opt`.
    fn roots(t: &Tree) -> Vec<PathBuf> {
        vec![t.root.join("opt")]
    }

    fn refused(t: &Tree, dirs: &[PathBuf]) -> String {
        validate_with_roots(dirs, &roots(t), Some(&t.home))
            .expect_err("accepted")
            .message
    }

    #[test]
    fn the_production_list_is_exactly_this() {
        assert_eq!(
            ALLOWED_ROOTS,
            [
                "/opt",
                "/usr/local",
                "/nix",
                "/Applications",
                "/Library/Developer",
                "/Library/Java"
            ]
        );
        for root in ALLOWED_ROOTS {
            assert!(Path::new(root).is_absolute());
            assert!(
                !REFUSED_ROOTS
                    .iter()
                    .any(|refused| Path::new(root).starts_with(refused)),
                "{root} is refused and allowed"
            );
        }
        for alias in [
            "/System/Volumes/Data/x",
            "/.nofollow/a",
            "/.resolve",
            "/.vol/1",
        ] {
            assert!(is_volume_alias(Path::new(alias)), "{alias}");
        }
        for plain in ["/Users/a", "/opt/homebrew", "/System/Library", "/.volx"] {
            assert!(!is_volume_alias(Path::new(plain)), "{plain}");
        }
    }

    #[test]
    fn the_validation_table() {
        let t = tree();
        let r = |p: &str| t.root.join(p);
        let cases: Vec<(PathBuf, &str)> = vec![
            (PathBuf::from("relative/dir"), "not an absolute"),
            (PathBuf::new(), "not an absolute"),
            (r("opt/missing"), "does not exist"),
            (r("opt/file"), "not a directory"),
            (PathBuf::from("/"), "must not contain \"/\""),
            (t.home.clone(), "inside the home directory"),
            (t.root.clone(), "inside the home directory"),
            (r("home/.ssh"), "inside the home directory"),
            (r("home/tools"), "inside the home directory"),
            (r("home/.ssh/.."), "inside the home directory"),
            // Outside every allowed root.
            (r("opt/.."), "inside the home directory"),
            (PathBuf::from("/usr"), "not below an allowed"),
            (PathBuf::from("/etc"), "not below an allowed"),
        ];
        for (dir, expected) in cases {
            let message = refused(&t, std::slice::from_ref(&dir));
            assert!(message.contains(expected), "{}: {message}", dir.display());
        }
        // Accepted: below the allowed root, canonical, sorted, deduplicated.
        let ok = validate_with_roots(
            &[r("opt/brew"), r("opt/brew/../brew"), r("opt")],
            &roots(&t),
            Some(&t.home),
        )
        .unwrap();
        assert_eq!(ok, vec![r("opt"), r("opt/brew")]);
    }

    #[test]
    fn the_component_wise_comparison_is_not_a_text_prefix() {
        let t = tree();
        std::fs::create_dir_all(t.root.join("optional/x")).unwrap();
        let message = refused(&t, &[t.root.join("optional/x")]);
        assert!(message.contains("not below an allowed"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_allowed_root_is_resolved_and_refused() {
        let t = tree();
        let link = t.root.join("opt/ssh-link");
        std::os::unix::fs::symlink(t.root.join("home/.ssh"), &link).unwrap();
        assert!(refused(&t, &[link]).contains("inside the home directory"));
        // A link to a good directory is stored as its canonical target.
        let good = t.root.join("opt/brew-link");
        std::os::unix::fs::symlink(t.root.join("opt/brew"), &good).unwrap();
        assert_eq!(
            validate_with_roots(&[good], &roots(&t), Some(&t.home)).unwrap(),
            vec![t.root.join("opt/brew")]
        );
    }

    /// The production policy against the real machine: the aliases and the places of user
    /// data named in the review are all refused.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_production_policy_refuses_aliases_and_user_data() {
        let me = account_home().expect("account home");
        let mut cases: Vec<(PathBuf, &str)> = vec![
            (
                PathBuf::from("/System/Volumes/Data"),
                "below the refused root /System/Volumes ",
            ),
            (
                PathBuf::from("/.nofollow/Users"),
                "below the refused root /.nofollow ",
            ),
            (
                PathBuf::from("/.resolve"),
                "below the refused root /.resolve ",
            ),
            (PathBuf::from("/.vol"), "below the refused root /.vol "),
            (PathBuf::from("/Users"), "inside the home directory"),
            (PathBuf::from("/usr/lib"), "not below an allowed"),
        ];
        let data = Path::new("/System/Volumes/Data").join(me.strip_prefix("/").unwrap());
        for sub in [
            ".ssh",
            ".cargo",
            ".local/state",
            "Library/Application Support",
        ] {
            cases.push((me.join(sub), "inside the home directory"));
            cases.push((data.join(sub), "below the refused root /System/Volumes "));
        }
        for (dir, expected) in cases {
            if !dir.exists() {
                continue;
            }
            let message = validate_policy(
                std::slice::from_ref(&dir),
                &Policy::production(),
                std::env::var_os("HOME").map(PathBuf::from).as_deref(),
            )
            .expect_err(&format!("{} accepted", dir.display()))
            .message;
            assert!(message.contains(expected), "{}: {message}", dir.display());
        }
        // A temporary directory (under /private/var/folders) is not grantable either.
        let temp = tempfile::tempdir().unwrap();
        let message = validate_policy(
            &[temp.path().to_path_buf()],
            &Policy::production(),
            Some(Path::new("/nonexistent-home")),
        )
        .unwrap_err()
        .message;
        assert!(
            message.contains("below the refused root /private/var "),
            "{message}"
        );
    }

    #[test]
    fn the_refusal_names_the_matching_root() {
        let t = tree();
        std::fs::create_dir_all(t.root.join("opt/secret/inner")).unwrap();
        std::fs::create_dir_all(t.root.join("opt/other")).unwrap();
        let policy = Policy {
            roots: roots(&t),
            refused: vec![t.root.join("opt/other"), t.root.join("opt/secret")],
        };
        let message = validate_policy(&[t.root.join("opt/secret/inner")], &policy, Some(&t.home))
            .unwrap_err()
            .message;
        let expected = format!(
            "below the refused root {} ",
            t.root.join("opt/secret").display()
        );
        assert!(message.contains(&expected), "{message}");
        assert!(
            !message.contains(&t.root.join("opt/other").display().to_string()),
            "{message}"
        );
    }

    #[test]
    fn the_list_is_bounded_canonical_sorted_and_without_duplicates() {
        let t = tree();
        let dirs: Vec<PathBuf> = (0..=MAX_TOOLCHAIN_DIRS)
            .map(|i| {
                let path = t.root.join(format!("opt/d{i}"));
                std::fs::create_dir_all(&path).unwrap();
                path
            })
            .collect();
        let ok = |d: &[PathBuf]| validate_with_roots(d, &roots(&t), Some(&t.home));
        assert!(ok(&dirs[..MAX_TOOLCHAIN_DIRS]).is_ok());
        assert!(refused(&t, &dirs).contains("at most 16"));
        let again = [
            t.root.join("opt/d1"),
            t.root.join("opt/d0"),
            t.root.join("opt/../opt/d1"),
        ];
        assert_eq!(
            ok(&again).unwrap(),
            vec![t.root.join("opt/d0"), t.root.join("opt/d1")]
        );
        assert!(validate_in(&[], None).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_or_relative_home_still_has_the_account_home() {
        // $HOME is not the only source: the account database always supplies one.
        let t = tree();
        let dir = [t.root.join("opt/brew")];
        assert!(validate_with_roots(&dir, &roots(&t), None).is_ok());
        assert!(validate_with_roots(&dir, &roots(&t), Some(Path::new("relative"))).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_paths_are_refused() {
        use std::os::unix::ffi::OsStringExt;
        let t = tree();
        let name = std::ffi::OsString::from_vec(vec![b'b', 0xff]);
        let odd = t.root.join("opt").join(name);
        if std::fs::create_dir(&odd).is_ok() {
            assert!(refused(&t, &[odd]).contains("UTF-8"));
        }
    }

    #[test]
    fn the_workspace_and_the_job_area_may_not_overlap() {
        let t = tree();
        let brew = t.root.join("opt/brew");
        let area = t.root.join("jobs");
        let check = |dirs: &[PathBuf], ws: &Path| check_against_workspace(dirs, ws, &[&area]);
        assert!(check(std::slice::from_ref(&brew), &t.root.join("ws")).is_ok());
        for ws in [
            brew.clone(),
            brew.join("sub"),
            t.root.join("opt"),
            PathBuf::from("/"),
        ] {
            let error = check(std::slice::from_ref(&brew), &ws).unwrap_err();
            assert!(error.message.contains("workspace"), "{}", ws.display());
        }
        for dir in [area.clone(), area.join("x"), t.root.clone()] {
            let error = check(&[dir], &t.root.join("elsewhere")).unwrap_err();
            assert!(
                error.message.contains("job directory area") || error.message.contains("workspace"),
                "{}",
                error.message
            );
        }
    }
}
