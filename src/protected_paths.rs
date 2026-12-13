//! Platform-neutral protection of workspace metadata (design B0).
//!
//! One component-based matcher decides which workspace-relative targets the file tools may
//! not touch (hard tier) or may touch only after a one-time approval (step-up tier).
use std::path::{Path, PathBuf};

/// How strongly a target is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Refused, no approval possible.
    Hard { read: bool, write: bool },
    /// Writes need a one-time approval that no remembered grant, path grant or
    /// `ToolPermission::Allow` can satisfy.
    StepUp,
}

/// Built-in protected directories (relative, `/`-separated) with their tier. This table is the
/// single source of truth; the Windows deny list derives its built-in entries from it.
const BUILTIN: [(&str, Tier); 5] = [
    (
        ".git",
        Tier::Hard {
            read: false,
            write: true,
        },
    ),
    (
        ".werkworker",
        Tier::Hard {
            read: true,
            write: true,
        },
    ),
    (".vscode", Tier::StepUp),
    (".husky", Tier::StepUp),
    (".github/workflows", Tier::StepUp),
];
/// `.env*` files are step-up protected, except these documentation templates.
const ENV_ALLOWED: [&str; 3] = [".env.example", ".env.sample", ".env.template"];
/// File-name pattern of the secret files the Windows deny list hides.
pub const ENV_SECRET_PATTERN: &str = ".env*";

/// Built-in protected directories, in the order the Windows deny list uses.
pub fn builtin_nested() -> [&'static str; 5] {
    BUILTIN.map(|(name, _)| name)
}

const HARD_BOTH: Tier = Tier::Hard {
    read: true,
    write: true,
};

/// Path components after dropping empty and "." parts, lower-cased (ASCII).
/// Append the comparison fold of one char: Unicode lower-casing plus the compatibility
/// look-alikes of ASCII letters that case- and normalization-insensitive file systems or
/// NFKC would equate (Kelvin sign, long s, dotless/dotted i, ligatures, full-width and
/// circled letters, mathematical alphanumerics). `unicode-normalization` is not a
/// dependency of this crate, so these ranges are spelled out.
fn fold_char(c: char, out: &mut String) {
    let letter = |base: char, offset: u32| char::from_u32(base as u32 + offset).unwrap_or(c);
    match c {
        '\u{131}' | '\u{130}' => out.push('i'),
        '\u{17F}' => out.push('s'),
        '\u{212A}' => out.push('k'),
        '\u{FB00}' => out.push_str("ff"),
        '\u{FB01}' => out.push_str("fi"),
        '\u{FB02}' => out.push_str("fl"),
        '\u{FB03}' => out.push_str("ffi"),
        '\u{FB04}' => out.push_str("ffl"),
        '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
        // Zero-width, soft-hyphen and directional format characters are ignorable (HFS+
        // ignores U+200C-U+200F, U+202A-U+202E and U+206A-U+206F in names).
        '\u{AD}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'
        | '\u{206A}'..='\u{206F}'
        | '\u{FEFF}' => {}
        '\u{FF01}'..='\u{FF5E}' => fold_char(char::from_u32(c as u32 - 0xFEE0).unwrap_or(c), out),
        '\u{24B6}'..='\u{24CF}' => out.push(letter('a', c as u32 - 0x24B6)),
        '\u{24D0}'..='\u{24E9}' => out.push(letter('a', c as u32 - 0x24D0)),
        '\u{1D400}'..='\u{1D6A3}' => {
            let index = (c as u32 - 0x1D400) % 52;
            out.push(letter('a', if index < 26 { index } else { index - 26 }));
        }
        c => out.extend(c.to_lowercase()),
    }
}

fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        fold_char(c, &mut out);
    }
    out
}

/// A non-ASCII component whose fold is plain ASCII name characters could be a spelling of
/// a protected name that the exact comparison missed (it starts with a dot or with the stem of
/// one); such components are refused outright. Other non-ASCII names are ordinary.
fn ascii_lookalike(original: &str, folded: &str) -> bool {
    const STEMS: [&str; 8] = [
        "git",
        "werkworker",
        "werk-worker",
        "vscode",
        "husky",
        "github",
        "workflows",
        "env",
    ];
    !original.is_ascii()
        && !folded.is_empty()
        && folded.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
        && (folded.starts_with('.') || STEMS.iter().any(|stem| folded.starts_with(stem)))
}

/// Path components after dropping empty and "." parts (original spelling).
fn raw_components(path: &str) -> Vec<&str> {
    path.split(['/', '\\'])
        .filter(|c| !c.is_empty() && *c != ".")
        .collect()
}

/// Path components after dropping empty and "." parts, folded for comparison.
fn components(path: &str) -> Vec<String> {
    raw_components(path).into_iter().map(fold).collect()
}

/// Stems of the protected names (without the leading dot) an 8.3 short name may abbreviate.
fn short_name_stems() -> Vec<String> {
    let mut stems: Vec<String> = BUILTIN
        .iter()
        .flat_map(|(name, _)| name.split('/'))
        .map(|part| part.trim_start_matches('.').to_owned())
        .collect();
    stems.push("env".into());
    // Final names of the hard directories under the user profile (the 8.3 form of
    // `werk-worker` is `WERK-W~1`; `werkWorker` and `werkworker` share the `werkworker` stem).
    stems.push("werk-worker".into());
    stems.push("werkworker".into());
    stems
}

/// `<prefix>~<digit>...` where the prefix abbreviates a protected name (`WERKWO~1`).
fn is_short_name(component: &str) -> bool {
    let bytes = component.as_bytes();
    let Some(at) = bytes
        .windows(2)
        .position(|w| w[0] == b'~' && w[1].is_ascii_digit())
    else {
        return false;
    };
    let stem = component[..at].trim_start_matches('.');
    !stem.is_empty() && short_name_stems().iter().any(|s| s.starts_with(stem))
}

fn stronger(a: Option<Tier>, b: Tier) -> Option<Tier> {
    Some(match (a, b) {
        (None, b) => b,
        (Some(Tier::StepUp), b) => b,
        (Some(a), Tier::StepUp) => a,
        (
            Some(Tier::Hard {
                read: r1,
                write: w1,
            }),
            Tier::Hard {
                read: r2,
                write: w2,
            },
        ) => Tier::Hard {
            read: r1 || r2,
            write: w1 || w2,
        },
    })
}

/// Lexical classification of a workspace-relative path. `windows_aliases` additionally
/// refuses components that look like 8.3 short names (`~<digit>`); it is a flag so the
/// matcher is testable everywhere.
pub fn protected_target(path: &str, windows_aliases: bool) -> Option<Tier> {
    let raw = raw_components(path);
    let parts: Vec<String> = raw.iter().map(|c| fold(c)).collect();
    let mut found = None;
    let mut covered = vec![false; parts.len()];
    for (i, part) in parts.iter().enumerate() {
        if windows_aliases && is_short_name(part) {
            found = stronger(found, HARD_BOTH);
        }
        let mut matched = covered[i];
        for (name, tier) in BUILTIN {
            let want: Vec<&str> = name.split('/').collect();
            if parts.len() >= i + want.len()
                && parts[i..i + want.len()]
                    .iter()
                    .map(String::as_str)
                    .eq(want.iter().copied())
            {
                found = stronger(found, tier);
                matched = true;
                covered[i..i + want.len()].fill(true);
            }
        }
        if part.starts_with(".env") {
            matched = true;
            if !ENV_ALLOWED.contains(&part.as_str()) {
                found = stronger(found, Tier::StepUp);
            }
        }
        if !matched && ascii_lookalike(raw[i], part) {
            found = stronger(found, HARD_BOTH);
        }
    }
    found
}

/// Like [`protected_target`] plus hard directories (user settings, data and state roots)
/// that lie under `root` (compared component-wise against the canonical root).
pub fn protected_in_workspace(
    path: &str,
    root: &Path,
    hard_dirs: &[PathBuf],
    windows_aliases: bool,
) -> Option<Tier> {
    let mut found = protected_target(path, windows_aliases);
    let root = canonical_lenient(root);
    let root = path_components(&root);
    let wanted = components(path);
    for dir in hard_dirs {
        let dir = path_components(&canonical_lenient(dir));
        if dir.len() >= root.len()
            && dir[..root.len()] == root[..]
            && wanted.starts_with(&dir[root.len()..])
        {
            found = stronger(found, HARD_BOTH);
        }
    }
    found
}

/// True when `path` lies under `root` after canonicalizing the deepest existing ancestor of
/// both and comparing components (case folded like the matcher). `root` itself counts.
pub fn is_under_workspace(path: &Path, root: &Path) -> bool {
    let root = path_components(&canonical_lenient(root));
    let path = path_components(&canonical_lenient(path));
    path.len() >= root.len() && path[..root.len()] == root[..]
}

fn path_components(p: &Path) -> Vec<String> {
    p.components()
        .map(|c| fold(&c.as_os_str().to_string_lossy()))
        .collect()
}

/// Canonicalize the deepest existing ancestor and re-append the missing tail.
fn canonical_lenient(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut current = path;
    loop {
        if let Ok(real) = std::fs::canonicalize(current) {
            return tail.iter().rev().fold(real, |acc, part| acc.join(part));
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_owned());
                current = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Directories the file tools may never touch when they lie under the workspace: the user
/// settings directory and werkWorker's data and state roots. Pure so it is testable.
pub fn hard_dirs_from(
    windows: bool,
    appdata: Option<std::ffi::OsString>,
    xdg_config: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    xdg_data: Option<std::ffi::OsString>,
    xdg_state: Option<std::ffi::OsString>,
    local_appdata: Option<std::ffi::OsString>,
) -> Vec<PathBuf> {
    let nonempty = |v: Option<std::ffi::OsString>| v.filter(|v| !v.is_empty()).map(PathBuf::from);
    let (appdata, xdg_config, home) = (nonempty(appdata), nonempty(xdg_config), nonempty(home));
    let (xdg_data, xdg_state, local_appdata) = (
        nonempty(xdg_data),
        nonempty(xdg_state),
        nonempty(local_appdata),
    );
    let mut dirs = Vec::new();
    if windows {
        dirs.extend(appdata.map(|p| p.join("werkworker")));
        if let Some(local) = local_appdata {
            dirs.push(local.join("werk-worker"));
            dirs.push(local.join("werkWorker").join("fetch"));
            dirs.push(local.join("werkWorker").join("sandbox"));
        }
    } else {
        dirs.extend(
            xdg_config
                .or_else(|| home.clone().map(|h| h.join(".config")))
                .map(|p| p.join("werkworker")),
        );
        dirs.extend(
            xdg_data
                .or_else(|| home.clone().map(|h| h.join(".local/share")))
                .map(|p| p.join("werk-worker")),
        );
        dirs.extend(
            xdg_state
                .or_else(|| home.map(|h| h.join(".local/state")))
                .map(|p| p.join("werk-worker")),
        );
    }
    dirs
}

static STORE_DIRS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Register a configured (`--store`) session store: its database files, owner lock and
/// artifact directory are hard directories when they lie under a workspace.
pub fn add_store_hard_dirs(store: &Path) {
    let store = if store.is_absolute() {
        store.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(store)
    };
    let sibling = |suffix: &str| {
        let mut name = store.clone().into_os_string();
        name.push(suffix);
        PathBuf::from(name)
    };
    let mut paths = vec![
        store.clone(),
        sibling("-wal"),
        sibling("-shm"),
        sibling("-journal"),
        store.with_extension("owner.lock"),
        store.parent().unwrap_or(Path::new(".")).join("artifacts"),
    ];
    // A poisoned lock still holds valid data: recover it so the dirs stay protected.
    let mut known = STORE_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    paths.retain(|p| !known.contains(p));
    known.extend(paths);
}

/// [`hard_dirs_from`] for the current process environment plus the configured store.
pub fn user_hard_dirs() -> Vec<PathBuf> {
    let mut dirs = env_hard_dirs();
    let known = STORE_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    dirs.extend(known.iter().cloned());
    dirs
}

fn env_hard_dirs() -> Vec<PathBuf> {
    let var = |n: &str| std::env::var_os(n);
    hard_dirs_from(
        cfg!(windows),
        var("APPDATA"),
        var("XDG_CONFIG_HOME"),
        var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }),
        var("XDG_DATA_HOME"),
        var("XDG_STATE_HOME"),
        var("LOCALAPPDATA"),
    )
}

/// Decides which entries recursive discovery (list/search/find) must skip: every entry whose
/// workspace-relative path has a hard read tier, including the user's settings, data and
/// state directories when they lie under the workspace (for example a home directory used
/// as the workspace). Built once per discovery run.
pub struct DiscoveryFilter {
    /// Hard directories under the canonical root, as folded components relative to it.
    hard_rel: Vec<Vec<String>>,
}

impl DiscoveryFilter {
    pub fn new(root: &Path) -> Self {
        Self::with_dirs(root, &user_hard_dirs())
    }

    pub fn with_dirs(root: &Path, hard_dirs: &[PathBuf]) -> Self {
        let root = path_components(&canonical_lenient(root));
        let hard_rel = hard_dirs
            .iter()
            .filter_map(|dir| {
                let dir = path_components(&canonical_lenient(dir));
                (dir.len() >= root.len() && dir[..root.len()] == root[..])
                    .then(|| dir[root.len()..].to_vec())
            })
            .collect();
        Self { hard_rel }
    }

    /// True when the workspace-relative `child` must not show up in discovery.
    pub fn hides(&self, child: &str) -> bool {
        if matches!(
            protected_target(child, cfg!(windows)),
            Some(Tier::Hard { read: true, .. })
        ) {
            return true;
        }
        let wanted = components(child);
        self.hard_rel.iter().any(|dir| wanted.starts_with(dir))
    }
}

/// Refuse hard-tier targets for the given access. Used in prepare and execute of the file tools.
pub fn refuse_hard(path: &str, root: &Path, write: bool) -> crate::core::Result<()> {
    let tier = protected_in_workspace(path, root, &user_hard_dirs(), cfg!(windows));
    match tier {
        Some(Tier::Hard { read, write: w }) if (write && w) || (!write && read) => {
            Err(protected_error())
        }
        _ => Ok(()),
    }
}

/// The error every hard refusal reports.
pub fn protected_error() -> crate::core::WorkerError {
    crate::core::WorkerError::new(
        "protected_path",
        "This path holds werkWorker or repository metadata and is not accessible to file tools",
    )
}

/// True when the (workspace-relative) path is classified as step-up by the matcher.
pub fn needs_step_up_target(path: &str) -> bool {
    protected_target(path, cfg!(windows)) == Some(Tier::StepUp)
}

/// True when the prepared write targets a step-up path (needs a one-time approval).
pub fn needs_step_up(tool: &str, args: &serde_json::Value) -> bool {
    matches!(tool, "files.write" | "files.edit" | "files.insert")
        && args.get("path").and_then(|p| p.as_str()).is_some_and(|p| {
            let p = crate::policy::workspace_path(p).unwrap_or(p);
            needs_step_up_target(p)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HARD_RW: Option<Tier> = Some(Tier::Hard {
        read: true,
        write: true,
    });
    const HARD_W: Option<Tier> = Some(Tier::Hard {
        read: false,
        write: true,
    });

    #[test]
    fn werkworker_is_hard_for_read_and_write_in_every_spelling() {
        for p in [
            ".werkworker/werk-config.json",
            ".WerkWorker/x",
            "./.werkworker/x",
            ".//werkworker".replace("/werk", "/.werk").as_str(),
            "a//./.werkworker//x",
            "sub/dir/.WERKWORKER",
        ] {
            assert_eq!(protected_target(p, false), HARD_RW, "{p}");
        }
    }

    #[test]
    fn git_is_hard_write_at_any_depth() {
        for p in [
            ".git/config",
            "sub/.git/config",
            "./SUB/.GIT/hooks/pre-commit",
            ".Git",
        ] {
            assert_eq!(protected_target(p, false), HARD_W, "{p}");
        }
    }

    #[test]
    fn step_up_list() {
        for p in [
            ".husky/pre-commit",
            ".vscode/tasks.json",
            "x/.VSCODE/settings.json",
            ".github/workflows/ci.yml",
            "a/.GitHub/Workflows/x.yml",
            ".env",
            ".env.local",
            "sub/.ENV.production",
        ] {
            assert_eq!(protected_target(p, false), Some(Tier::StepUp), "{p}");
        }
    }

    #[test]
    fn ordinary_metadata_files_stay_writable() {
        for p in [
            ".gitignore",
            ".gitattributes",
            ".gitmodules",
            ".github/dependabot.yml",
            ".github/ISSUE_TEMPLATE/a.md",
            ".env.example",
            ".env.sample",
            ".env.template",
            "sub/.ENV.EXAMPLE",
            "src/main.rs",
            "workflows/ci.yml",
            "werkworker/x",
        ] {
            assert_eq!(protected_target(p, false), None, "{p}");
        }
    }

    #[test]
    fn windows_short_names_are_refused_only_with_the_flag() {
        assert_eq!(protected_target("WERKWO~1/x", true), HARD_RW);
        assert_eq!(protected_target("sub/GIT~2/config", true), HARD_RW);
        assert_eq!(protected_target("WERKWO~1/x", false), None);
        assert_eq!(protected_target("a~b/x", true), None);
    }

    #[test]
    fn hard_beats_step_up() {
        assert_eq!(protected_target(".git/.env", false), HARD_W);
        assert_eq!(protected_target(".env/.werkworker/x", false), HARD_RW);
    }

    #[test]
    fn hard_dirs_inside_the_workspace_are_hard_for_the_whole_subtree() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let dirs = vec![root.join(".config/werkworker")];
        for p in [
            "./.CONFIG/werkworker//config.json",
            ".config/werkworker/native-sandbox.json",
            ".config/werkworker",
            ".config/werkworker/sub/deep",
        ] {
            assert_eq!(
                protected_in_workspace(p, &root, &dirs, false),
                HARD_RW,
                "{p}"
            );
        }
        for p in [".config", ".config/other.json", ".config/werkworkers/x"] {
            assert_eq!(protected_in_workspace(p, &root, &dirs, false), None, "{p}");
        }
        let outside = vec![std::path::PathBuf::from("/definitely/elsewhere/werkworker")];
        assert_eq!(
            protected_in_workspace(".config/werkworker/config.json", &root, &outside, false),
            None
        );
    }

    #[test]
    fn user_roots_cover_config_data_and_state_dirs() {
        let o = |s: &str| Some(std::ffi::OsString::from(s));
        let dirs = hard_dirs_from(false, None, None, o("/h"), None, None, None);
        assert_eq!(
            dirs,
            [
                "/h/.config/werkworker",
                "/h/.local/share/werk-worker",
                "/h/.local/state/werk-worker"
            ]
            .map(std::path::PathBuf::from)
        );
        let dirs = hard_dirs_from(false, None, o("/c"), o("/h"), o("/d"), o("/s"), None);
        assert_eq!(
            dirs,
            ["/c/werkworker", "/d/werk-worker", "/s/werk-worker"].map(std::path::PathBuf::from)
        );
        let dirs = hard_dirs_from(true, o("/ad"), None, o("/h"), None, None, o("/la"));
        assert!(dirs.contains(&std::path::PathBuf::from("/ad/werkworker")));
        assert!(dirs.contains(&std::path::PathBuf::from("/la/werk-worker")));
    }

    #[test]
    fn home_as_workspace_protects_settings_data_and_state() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let o = |p: &Path| Some(p.as_os_str().to_owned());
        let dirs = hard_dirs_from(false, None, None, o(&home), None, None, None);
        for p in [
            ".config/werkworker/config.json",
            ".config/werkworker/native-sandbox.json",
            ".local/share/werk-worker/tools/x",
            ".local/state/werk-worker/sessions.sqlite",
        ] {
            assert_eq!(
                protected_in_workspace(p, &home, &dirs, false),
                HARD_RW,
                "{p}"
            );
        }
        assert_eq!(
            protected_in_workspace("notes.txt", &home, &dirs, false),
            None
        );
    }

    #[test]
    fn unicode_lookalikes_of_protected_names_are_matched() {
        for p in [
            ".wer\u{212A}worker/x",
            ".\u{FF57}erkworker/x",
            ".werkw\u{FF4F}rker/x",
        ] {
            assert_eq!(protected_target(p, false), HARD_RW, "{p}");
        }
        for p in [
            ".g\u{131}t/config",
            ".G\u{130}T/config",
            "sub/.\u{FF47}it/x",
        ] {
            assert_eq!(protected_target(p, false), HARD_W, "{p}");
        }
        for p in [
            ".v\u{17F}code/tasks.json",
            ".hu\u{17F}ky/pre-commit",
            ".github/work\u{FB02}ows/ci.yml",
            ".G\u{130}THUB/workflows/ci.yml",
            ".\u{FF45}nv.local",
        ] {
            assert_eq!(protected_target(p, false), Some(Tier::StepUp), "{p}");
        }
        // Harmless non-ASCII names stay writable.
        for p in ["\u{E4}\u{F6}\u{FC}.txt", "caf\u{E9}/x", ".gitignore"] {
            assert_eq!(protected_target(p, false), None, "{p}");
        }
    }

    #[test]
    fn hfs_ignorable_format_characters_do_not_hide_protected_names() {
        // HFS+ ignores U+200E/F, U+202A-U+202E and U+206A-U+206F in names.
        assert_eq!(protected_target(".g\u{200E}it/config", false), HARD_W);
        assert_eq!(protected_target(".g\u{206F}it/config", false), HARD_W);
        assert_eq!(protected_target(".e\u{200E}nv", false), Some(Tier::StepUp));
        assert_eq!(protected_target("\u{202E}.werkworker/x", false), HARD_RW);
        assert_eq!(protected_target("re\u{200E}port.md", false), None);
    }

    #[test]
    fn short_names_need_a_prefix_of_a_protected_name() {
        for p in [
            "WERKWO~1/x",
            "werkworker~1",
            "GIT~1/config",
            "VSCODE~1/a",
            "HUSKY~2/a",
            "GITHUB~1/WORKFL~1/ci.yml",
            "ENV~1",
            "G~1/x",
        ] {
            assert_eq!(protected_target(p, true), HARD_RW, "{p}");
        }
        for p in [
            "notes~1.txt",
            "report~2/x",
            "a~b/x",
            "x/~1",
            "gitx~1",
            "readme~1.md",
        ] {
            assert_eq!(protected_target(p, true), None, "{p}");
        }
        assert_eq!(protected_target("WERKWO~1/x", false), None);
    }

    #[test]
    fn ordinary_non_ascii_names_stay_usable_and_only_possible_spellings_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let filter = DiscoveryFilter::with_dirs(root.path(), &[]);
        for n in [
            "k\u{131}lavuz.md",
            "\u{130}zmir.csv",
            "\u{FB01}nal.txt",
            "\u{FF11}\u{FF12}\u{FF13}.txt",
            "re\u{200B}port.md",
            "sub/k\u{131}lavuz.md",
        ] {
            assert_eq!(protected_target(n, false), None, "{n}");
            assert!(!filter.hides(n), "{n}");
        }
        for n in [
            ".\u{FF47}\u{FF49}\u{FF54}",
            "\u{200B}.git",
            ".g\u{131}t",
            "\u{FF57}\u{FF45}\u{FF52}\u{FF4B}\u{FF57}\u{FF4F}\u{FF52}\u{FF4B}\u{FF45}\u{FF52}",
            ".\u{FB01}le",
        ] {
            assert!(
                matches!(protected_target(n, false), Some(Tier::Hard { .. })),
                "{n}"
            );
        }
        assert_eq!(
            protected_target(".\u{FF45}\u{FF4E}\u{FF56}", false),
            Some(Tier::StepUp)
        );
    }

    #[test]
    fn discovery_hides_werkworker_in_every_spelling_but_not_other_dot_names() {
        let root = tempfile::tempdir().unwrap();
        let filter = DiscoveryFilter::with_dirs(root.path(), &[]);
        for n in [
            ".werkworker",
            ".WerkWorker",
            ".wer\u{212A}worker",
            "a/.werkworker",
        ] {
            assert!(filter.hides(n), "{n}");
        }
        for n in [".git", ".github", ".env", "src", ".gitignore", "a/.config"] {
            assert!(!filter.hides(n), "{n}");
        }
    }

    #[test]
    fn discovery_hides_hard_dirs_under_the_root_only() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let dirs = vec![
            root.join(".config/werkworker"),
            root.join(".local/state/werk-worker"),
            std::path::PathBuf::from("/definitely/elsewhere/werkworker"),
        ];
        let filter = DiscoveryFilter::with_dirs(&root, &dirs);
        for n in [
            ".config/werkworker",
            ".CONFIG/werkworker/x/y",
            ".local/state/werk-worker/s.sqlite",
        ] {
            assert!(filter.hides(n), "{n}");
        }
        for n in [".config", ".config/other", ".local/state", "werkworker"] {
            assert!(!filter.hides(n), "{n}");
        }
    }

    #[test]
    fn windows_roots_include_the_fetch_and_sandbox_folders() {
        let o = |s: &str| Some(std::ffi::OsString::from(s));
        let dirs = hard_dirs_from(true, o("/ad"), None, o("/h"), None, None, o("/la"));
        for want in ["/la/werkWorker/fetch", "/la/werkWorker/sandbox"] {
            assert!(dirs.contains(&std::path::PathBuf::from(want)), "{want}");
        }
    }

    #[test]
    fn windows_short_names_of_the_hard_dir_names_are_refused() {
        for p in ["WERK-W~1/x", "WERKWO~1/fetch", "sub/WERK-W~1"] {
            assert_eq!(protected_target(p, true), HARD_RW, "{p}");
        }
        assert_eq!(protected_target("WERK-W~1/x", false), None);
    }

    #[test]
    fn a_custom_store_location_is_a_hard_dir() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        add_store_hard_dirs(&root.join("data/custom.sqlite"));
        let dirs = user_hard_dirs();
        for p in [
            "data/custom.sqlite",
            "data/custom.sqlite-wal",
            "data/custom.sqlite-shm",
            "data/custom.owner.lock",
            "data/artifacts/a/b",
        ] {
            assert_eq!(
                protected_in_workspace(p, &root, &dirs, false),
                HARD_RW,
                "{p}"
            );
        }
        for p in ["data", "data/other.txt", "data/artifacts2"] {
            assert_eq!(protected_in_workspace(p, &root, &dirs, false), None, "{p}");
        }
    }

    #[test]
    fn builtin_deny_entries_derive_from_the_same_table() {
        assert_eq!(
            builtin_nested(),
            [
                ".git",
                ".werkworker",
                ".vscode",
                ".husky",
                ".github/workflows"
            ]
        );
        assert_eq!(ENV_SECRET_PATTERN, ".env*");
    }
}
