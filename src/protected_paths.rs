//! Platform-neutral protection of workspace metadata (design P, section 1).
//!
//! One component-based matcher decides, per access (read, write), whether a workspace-relative
//! target is free, needs a one-time approval, or is refused for the file tools.
use std::path::{Path, PathBuf};

/// How a single access (read or write) to a target is treated. Ordered: `Free < OneTime <
/// Refused`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    /// No restriction.
    Free,
    /// Needs a one-time approval that no remembered grant, path grant or
    /// `ToolPermission::Allow` can satisfy.
    OneTime,
    /// Refused, no approval possible.
    Refused,
}

/// Protection of one target for both accesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    pub read: Access,
    pub write: Access,
}

impl Protection {
    pub const FREE: Self = Self::new(Access::Free, Access::Free);
    /// Refused for reads and writes.
    pub const REFUSED: Self = Self::new(Access::Refused, Access::Refused);

    pub const fn new(read: Access, write: Access) -> Self {
        Self { read, write }
    }

    /// The stricter of the two, per access.
    pub fn combine(self, other: Self) -> Self {
        Self::new(self.read.max(other.read), self.write.max(other.write))
    }

    /// The level of one access.
    pub fn access(self, write: bool) -> Access {
        if write { self.write } else { self.read }
    }
}

/// Why a target is protected.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// werkWorker's own state (`.werkworker`, settings, data and state directories).
    WwState,
    /// Repository metadata (`.git`).
    Repository,
    /// Files and directories other tools run by themselves (hooks, tasks, build config).
    AutoRun,
    /// Secret files (`.env*`, `*.pem`, `*.key`).
    Secret,
}

/// What a built-in name normally is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    File,
}

/// Version of the protected-path table; bump on every table change.
pub const POLICY_VERSION: u32 = 1;

/// Built-in protected names (relative, `/`-separated, matched at any depth as consecutive
/// components) in table order. This table is the single source of truth. Secret files are
/// not names but a pattern on the last component, see [`is_secret_name`].
const TABLE: [(&str, EntryKind, Class); 16] = [
    (".werkworker", EntryKind::Dir, Class::WwState),
    (".git", EntryKind::Dir, Class::Repository),
    (".husky", EntryKind::Dir, Class::AutoRun),
    (".vscode", EntryKind::Dir, Class::AutoRun),
    (".github/workflows", EntryKind::Dir, Class::AutoRun),
    (".idea", EntryKind::Dir, Class::AutoRun),
    (".devcontainer", EntryKind::Dir, Class::AutoRun),
    (".pre-commit-config.yaml", EntryKind::File, Class::AutoRun),
    (".cargo/config.toml", EntryKind::File, Class::AutoRun),
    (".cargo/config", EntryKind::File, Class::AutoRun),
    ("rust-toolchain.toml", EntryKind::File, Class::AutoRun),
    ("rust-toolchain", EntryKind::File, Class::AutoRun),
    (".npmrc", EntryKind::File, Class::AutoRun),
    (".yarnrc.yml", EntryKind::File, Class::AutoRun),
    (".yarnrc", EntryKind::File, Class::AutoRun),
    (".pnpmfile.cjs", EntryKind::File, Class::AutoRun),
];

/// Protection of a table class.
fn class_protection(class: Class) -> Protection {
    match class {
        Class::WwState => Protection::REFUSED,
        Class::Repository => Protection::new(Access::Free, Access::Refused),
        Class::AutoRun => Protection::new(Access::Free, Access::OneTime),
        Class::Secret => Protection::new(Access::OneTime, Access::OneTime),
    }
}

/// `.env*` files are secrets, except these documentation templates.
const ENV_ALLOWED: [&str; 3] = [".env.example", ".env.sample", ".env.template"];
/// File-name pattern of the secret files the Windows deny list hides.
pub const ENV_SECRET_PATTERN: &str = ".env*";

/// The built-in names of the classes `WwState`, `Repository` and `AutoRun`, in table order,
/// with what each normally is.
pub fn builtin_entries() -> &'static [(&'static str, EntryKind)] {
    static ENTRIES: std::sync::OnceLock<Vec<(&'static str, EntryKind)>> =
        std::sync::OnceLock::new();
    ENTRIES.get_or_init(|| TABLE.iter().map(|(name, kind, _)| (*name, *kind)).collect())
}

/// True when a file with this name (the last path component) is a secret: it starts with
/// `.env` (except the three templates) or ends with `.pem` or `.key`, compared after the
/// usual fold.
pub fn is_secret_name(name: &str) -> bool {
    let folded = fold(name);
    env_name(&folded) || folded.ends_with(".pem") || folded.ends_with(".key")
}

/// True when a file name matches the built-in `.env*` pattern: it starts with `.env`
/// (compared after the usual fold) and is not one of the three documentation templates. The
/// Windows deny list uses this for its `.env*` pattern, so every platform treats `.env.example`,
/// `.env.sample` and `.env.template` alike.
pub fn matches_env_pattern(name: &str) -> bool {
    env_name(&fold(name))
}

fn env_name(folded: &str) -> bool {
    folded.starts_with(".env") && !ENV_ALLOWED.contains(&folded)
}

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
    const STEMS: [&str; 9] = [
        "git",
        "werkworker",
        "werk-worker",
        "vscode",
        "husky",
        "github",
        "workflows",
        "env",
        "rust-toolchain",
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
    let mut stems: Vec<String> = TABLE
        .iter()
        .flat_map(|(name, _, _)| name.split('/'))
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

fn combine_opt(a: Option<Protection>, b: Protection) -> Option<Protection> {
    Some(a.map_or(b, |a| a.combine(b)))
}

/// Lexical classification of a workspace-relative path: the combined protection and the class
/// that contributes the strictest write (then read) protection (the first one on a tie).
/// `windows_aliases` additionally refuses components that look like 8.3 short names
/// (`~<digit>`); it is a flag so the matcher is testable everywhere. Only the last component
/// can make a path a secret; whether that component is a directory cannot be seen here.
pub fn classify_with(path: &str, windows_aliases: bool) -> Option<(Class, Protection)> {
    classify_inner(path, windows_aliases, false)
}

/// [`classify_with`]; `last_is_dir` states that the object the path names is a directory,
/// which is never a secret.
fn classify_inner(
    path: &str,
    windows_aliases: bool,
    last_is_dir: bool,
) -> Option<(Class, Protection)> {
    let raw = raw_components(path);
    let parts: Vec<String> = raw.iter().map(|c| fold(c)).collect();
    let mut found: Option<Protection> = None;
    let mut best: Option<(Class, Protection)> = None;
    let mut add = |class: Class, protection: Protection, found: &mut Option<Protection>| {
        *found = combine_opt(*found, protection);
        let key = |p: Protection| (p.write, p.read);
        if best.is_none_or(|(_, b)| key(protection) > key(b)) {
            best = Some((class, protection));
        }
    };
    let mut covered = vec![false; parts.len()];
    for (i, part) in parts.iter().enumerate() {
        if windows_aliases && is_short_name(part) {
            add(Class::WwState, Protection::REFUSED, &mut found);
        }
        let mut matched = covered[i];
        for (name, _, class) in TABLE {
            let want: Vec<&str> = name.split('/').collect();
            if parts.len() >= i + want.len()
                && parts[i..i + want.len()]
                    .iter()
                    .map(String::as_str)
                    .eq(want.iter().copied())
            {
                add(class, class_protection(class), &mut found);
                matched = true;
                covered[i..i + want.len()].fill(true);
            }
        }
        if part.starts_with(".env") {
            matched = true;
        }
        if i + 1 == parts.len() && !last_is_dir && is_secret_name(raw[i]) {
            matched = true;
            add(Class::Secret, class_protection(Class::Secret), &mut found);
        }
        if !matched && ascii_lookalike(raw[i], part) {
            add(Class::WwState, Protection::REFUSED, &mut found);
        }
    }
    best.zip(found).map(|((class, _), total)| (class, total))
}

/// [`classify_with`] with the aliases of the current platform.
pub fn classify(rel: &str) -> Option<(Class, Protection)> {
    classify_with(rel, cfg!(windows))
}

/// Lexical protection of a workspace-relative path (see [`classify_with`]).
pub fn protected_target(path: &str, windows_aliases: bool) -> Option<Protection> {
    classify_with(path, windows_aliases).map(|(_, protection)| protection)
}

/// [`protected_target`] for the name an object really has on disk: a directory is never a
/// secret.
pub fn protected_on_disk(path: &str, windows_aliases: bool, is_dir: bool) -> Option<Protection> {
    classify_inner(path, windows_aliases, is_dir).map(|(_, protection)| protection)
}

/// Like [`protected_target`] plus hard directories (user settings, data and state roots)
/// that lie under `root` (compared component-wise against the canonical root).
pub fn protected_in_workspace(
    path: &str,
    root: &Path,
    hard_dirs: &[PathBuf],
    windows_aliases: bool,
) -> Option<Protection> {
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
            found = combine_opt(found, Protection::REFUSED);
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

/// Whether a folder name is a dependency folder, compared with the same fold as the protected
/// names (APFS and Seatbelt equate `node_moduleſ` and `diﬆ-packages` with the ASCII names).
pub(crate) fn is_dependency_dir_name(name: &str) -> bool {
    DEPENDENCY_DIRS.contains(&fold(name).as_str())
}

/// Folder names whose contents are dependencies (package managers install them, so names
/// and shapes below them are not protected; secrets and werkWorker state still are). One list
/// for the launch scans of every platform.
pub(crate) const DEPENDENCY_DIRS: [&str; 3] = ["node_modules", "site-packages", "dist-packages"];

/// True when a path relative to a workspace (`/` or `\` separated) lies below a dependency
/// folder: one of its components before the last is a dependency folder name (the fold of
/// [`is_dependency_dir_name`]). `Lib\site-packages` itself is not below one, but
/// `Lib\SITE-PACKAGES\pkg\.github\workflows` is. The Windows attach scan uses this to keep the
/// names of the table exempt inside dependency trees; the file tools use it for files with
/// several names (design 19.6).
pub(crate) fn inside_dependency_tree(relative: &str) -> bool {
    let parts = components(relative);
    parts
        .split_last()
        .is_some_and(|(_, dirs)| dirs.iter().any(|c| DEPENDENCY_DIRS.contains(&c.as_str())))
}

/// What the relative path names when it ENDS with a built-in entry (consecutive components, at
/// any depth, `/` or `\` separated, folded like the matcher): `Dir` for `x\.github\workflows`,
/// `File` for `.cargo\config.toml`, `None` for `.github` alone or an ordinary path.
#[cfg(any(windows, test))]
pub(crate) fn builtin_entry_ending(relative: &str) -> Option<EntryKind> {
    table_entry_ending(relative).map(|(kind, _)| kind)
}

/// The class of the built-in entry the relative path ENDS with (same matching as
/// [`builtin_entry_ending`]): `WwState` for `.werkworker`, `Repository` for `.git`, `AutoRun`
/// for every other entry, `None` for an ordinary path. The Windows scans use it to tell the
/// `.git` folder (inert when the sandbox owns it) and `.werkworker` (protected below
/// dependency trees too) from the other names.
pub(crate) fn builtin_class_ending(relative: &str) -> Option<Class> {
    table_entry_ending(relative).map(|(_, class)| class)
}

fn table_entry_ending(relative: &str) -> Option<(EntryKind, Class)> {
    let parts = components(relative);
    TABLE.iter().find_map(|(name, kind, class)| {
        let want: Vec<&str> = name.split('/').collect();
        parts
            .iter()
            .map(String::as_str)
            .rev()
            .take(want.len())
            .eq(want.iter().copied().rev())
            .then_some((*kind, *class))
    })
}

/// True when a built-in name at this relative path is exempt from protection because it lies
/// below a dependency tree ([`inside_dependency_tree`]): only `Repository` and `AutoRun` names
/// are exempt there. `.werkworker` (class `WwState`) is protected at any depth, as on macOS and
/// Linux (design 18.4). A path that ends in no built-in name counts as exempt below a tree.
pub(crate) fn exempt_in_dependency_tree(relative: &str) -> bool {
    inside_dependency_tree(relative) && builtin_class_ending(relative) != Some(Class::WwState)
}

/// True when the relative path is, or lies below, a folder named like a `Repository` entry of
/// the table (`.git`), at any depth, with the folding and the separators of the matcher.
pub(crate) fn inside_repository_dir(relative: &str) -> bool {
    let parts = components(relative);
    TABLE
        .iter()
        .filter(|(_, _, class)| *class == Class::Repository)
        .any(|(name, _, _)| {
            let want: Vec<&str> = name.split('/').collect();
            parts
                .windows(want.len())
                .any(|window| window.iter().map(String::as_str).eq(want.iter().copied()))
        })
}

/// Whether the file tools may return the content of a regular file that has more than one name
/// (design 19.6), judged by the NAME the path requests. They may when:
/// - the name needs a one-time approval for this access (`write` picks the access), because the
///   user approved exactly this name;
/// - the path lies inside a repository folder (`.git`) or a dependency tree, where hard links
///   are routine (object stores, package caches).
///
/// Any other name is Free: another name of the same file may be a protected file (a secret),
/// so the content is not returned.
pub fn several_names_allowed(path: &str, root: &Path, write: bool) -> bool {
    workspace_protection(path, root).access(write) == Access::OneTime
        || inside_repository_dir(path)
        || exempt_in_dependency_tree(path)
}

/// Reads a workspace file whose content or hash goes to the model or into a comparison the model
/// can see (design 19.12, D-impl-151): the verification files of a check, the entry of a browser
/// page, the observed files of a run. A protected file (werkWorker state, a secret, anything the
/// file tools refuse to read) is refused with `protected_path`, and so is a file with several
/// names under a Free name (another name of it may be a secret): its hash would confirm a
/// guessed secret offline. Otherwise it reads as the file tools do.
pub async fn read_unprotected(
    workspace: &crate::runtime::Workspace,
    path: &str,
    max: usize,
) -> crate::core::Result<Vec<u8>> {
    if access_in_workspace(path, &workspace.path, false) != Access::Free {
        return Err(crate::core::WorkerError::new(
            "protected_path",
            format!(
                "{path} is a protected file (werkWorker state or a secret): its content cannot be read or hashed here"
            ),
        ));
    }
    workspace
        .read_with(
            path,
            max,
            several_names_allowed(path, &workspace.path, false),
        )
        .await
}

/// The refusal for a file with several names requested under a Free name.
pub fn several_names_error() -> crate::core::WorkerError {
    crate::core::WorkerError::new(
        "protected_path",
        "This file has several names (hard links) and may be a protected file, such as a secret, under another name; file tools do not return its content",
    )
}

/// True when a single name (one path component) is the FIRST part of a multi-component built-in
/// entry (`.github` of `.github/workflows`, `.cargo` of `.cargo/config.toml`), compared with the
/// same fold as the matcher. A link with such a name is judged like a link with a table name,
/// as `launch_scan` does on macOS and Linux: the sandbox could make `x\config.toml` and a
/// junction `.cargo` -> `x`. A name with a path separator is never one.
#[cfg(any(windows, test))]
pub(crate) fn is_first_component_name(name: &str) -> bool {
    if name.contains(['/', '\\']) {
        return false;
    }
    let folded = fold(name);
    TABLE.iter().any(|(entry, _, _)| {
        entry
            .split_once('/')
            .is_some_and(|(first, _)| first == folded)
    })
}

/// True when the relative path is, or lies below, an object named like a built-in entry
/// (consecutive components at any depth, folded like the matcher). `.github` alone does not
/// count, `.github\workflows\ci.yml` does. Detach keeps such objects owned by the sandbox.
#[cfg(any(windows, test))]
pub(crate) fn at_or_below_builtin_entry(relative: &str) -> bool {
    let parts = components(relative);
    TABLE.iter().any(|(name, _, _)| {
        let want: Vec<&str> = name.split('/').collect();
        parts
            .windows(want.len())
            .any(|window| window.iter().map(String::as_str).eq(want.iter().copied()))
    })
}

/// D-impl-76 as an error for the sandbox backends: `Ok` unless the workspace root lies inside
/// protected data ([`root_inside_protected`]). A root at or below `.werkworker` or one of
/// `hard_dirs` (werkWorker's settings, data, state and store folders) is
/// `sandbox_workspace_holds_ww_state`; a root inside any other protected folder is
/// `sandbox_scan_unsafe`. The Windows attach uses it; the texts are those of the macOS and
/// Linux launch scan.
pub fn refuse_root_inside_protected(root: &Path, hard_dirs: &[PathBuf]) -> crate::core::Result<()> {
    let shown = crate::runtime::attach_notes::sanitize_full;
    match root_inside_protected(root, hard_dirs) {
        None => Ok(()),
        Some((Class::WwState, what)) => Err(crate::core::WorkerError::new(
            "sandbox_workspace_holds_ww_state",
            format!(
                "the workspace {} lies inside werkWorker's own settings, data or state ({}); \
                 open the project folder instead",
                shown(&root.to_string_lossy()),
                shown(&what)
            ),
        )),
        Some((_, what)) => Err(crate::core::WorkerError::new(
            "sandbox_scan_unsafe",
            format!(
                "The workspace cannot be verified completely: the workspace {} lies inside {}, \
                 which is protected as a whole; open the project folder instead",
                shown(&root.to_string_lossy()),
                shown(&what)
            ),
        )),
    }
}

/// The reverse of D-impl-76 (design 18.5): `Err(sandbox_workspace_holds_ww_state)` when any of
/// `hard_dirs` (werkWorker's settings, data, state and store folders; a configured `--store`
/// and its siblings included) lies at or below the workspace root, because a sandbox with that
/// root could then reach them. The text is the one of the macOS and Linux launch scan. Both
/// sides are canonicalized leniently and compared component-wise with the shared fold, so case
/// differences (Windows) and a `\\?\` prefix on only one side do not matter.
pub fn refuse_root_holding_hard_dirs(
    root: &Path,
    hard_dirs: &[PathBuf],
) -> crate::core::Result<()> {
    let shown = crate::runtime::attach_notes::sanitize_full;
    let root_components = plain_components(root);
    for dir in hard_dirs {
        let dir_components = plain_components(dir);
        if dir_components.len() >= root_components.len()
            && dir_components[..root_components.len()] == root_components[..]
        {
            return Err(crate::core::WorkerError::new(
                "sandbox_workspace_holds_ww_state",
                format!(
                    "werkWorker's own settings, data or state ({}) lie inside the workspace {}",
                    shown(&dir.to_string_lossy()),
                    shown(&root.to_string_lossy())
                ),
            ));
        }
    }
    Ok(())
}

/// Canonical, folded components without a Windows verbatim prefix (`\\?\C:` and `C:` agree).
fn plain_components(path: &Path) -> Vec<String> {
    without_verbatim_prefix(path_components(&canonical_lenient(path)))
}

/// Drops a leading `\\?\` of the first (folded) component: `\\?\c:` becomes `c:`.
fn without_verbatim_prefix(mut parts: Vec<String>) -> Vec<String> {
    if let Some(first) = parts.first_mut()
        && let Some(rest) = first.strip_prefix(r"\\?\")
    {
        *first = rest.to_owned();
    }
    parts
}

/// Whether the workspace root itself lies inside protected data, so that the policy (which
/// only covers paths below the root) would not protect it. The root is canonicalized
/// leniently and compared component-wise with `fold`. Returns the class and the offending
/// component or folder for display when:
/// - a component, or two consecutive components, equals a folder entry of the table (`.git`,
///   `.werkworker`, `.github/workflows`, ...); file entries never match;
/// - the last component is the first part of a multi-component entry (`.github`, `.cargo`);
/// - the root lies at or below one of `hard_dirs` (class `WwState`).
///
/// The ASCII look-alike rule is not used: the names are the user's own folders, and `fold`
/// already equates real case variants. `WwState` wins over the other classes.
pub fn root_inside_protected(root: &Path, hard_dirs: &[PathBuf]) -> Option<(Class, String)> {
    let canonical = canonical_lenient(root);
    let raw: Vec<String> = canonical
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let folded: Vec<String> = raw.iter().map(|c| fold(c)).collect();
    let mut found: Option<(Class, String)> = None;
    let mut note = |class: Class, what: String| {
        let better = match &found {
            None => true,
            Some((have, _)) => class == Class::WwState && *have != Class::WwState,
        };
        if better {
            found = Some((class, what));
        }
    };
    for dir in hard_dirs {
        let dir_components = path_components(&canonical_lenient(dir));
        if dir_components.len() <= folded.len()
            && folded[..dir_components.len()] == dir_components[..]
        {
            note(Class::WwState, dir.to_string_lossy().into_owned());
        }
    }
    for (name, kind, class) in TABLE {
        let want: Vec<&str> = name.split('/').collect();
        if kind == EntryKind::Dir {
            for at in 0..folded.len() {
                if folded.len() >= at + want.len()
                    && folded[at..at + want.len()]
                        .iter()
                        .map(String::as_str)
                        .eq(want.iter().copied())
                {
                    note(class, raw[at..at + want.len()].join("/"));
                }
            }
        }
        if want.len() > 1 && folded.last().is_some_and(|last| last == want[0]) {
            note(class, raw[raw.len() - 1].clone());
        }
    }
    found
}

/// Directories the file tools may never touch when they lie under the workspace: the user
/// settings directory and werkWorker's data and state roots. Pure so it is testable.
///
/// Since design D-H1 every place that decides where werkWorker stores a file uses
/// [`crate::user_dirs`], which ignores an empty or a relative `XDG_*` value, so the code paths
/// agree. This function still covers the UNION of every spelling, as defense in depth, because
/// over-protecting is safe and under-protecting after a change of the resolver is not (the
/// coverage test in this file compares every folder a resolver result gives with this list):
/// the folder below the value as given (an empty or relative value is made absolute against
/// the current directory, as an older version of the code paths did) and, when the value is
/// unset, empty or relative, the folder below the default (`~/.config`, `~/.local/share`,
/// `~/.local/state`). An absolute value gives exactly one folder.
///
/// On Windows the config and state folders come from `%APPDATA%` and `%LOCALAPPDATA%`. The data
/// home follows `XDG_DATA_HOME` and `HOME` there too (a Git-Bash habit that the resolver
/// keeps), so `windows_home` is `HOME`; `home` is `USERPROFILE` on Windows and `HOME` on Unix,
/// where `windows_home` is not used.
#[allow(clippy::too_many_arguments)]
pub fn hard_dirs_from(
    windows: bool,
    appdata: Option<std::ffi::OsString>,
    xdg_config: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    xdg_data: Option<std::ffi::OsString>,
    xdg_state: Option<std::ffi::OsString>,
    local_appdata: Option<std::ffi::OsString>,
    windows_home: Option<std::ffi::OsString>,
) -> Vec<PathBuf> {
    let nonempty = |v: Option<std::ffi::OsString>| v.filter(|v| !v.is_empty()).map(PathBuf::from);
    let cwd = std::env::current_dir().ok();
    let absolute = |path: PathBuf| match &cwd {
        Some(cwd) if !path.is_absolute() => cwd.join(path),
        _ => path,
    };
    // The folders below one `XDG_*` value as given and below its default.
    let union = |xdg: Option<std::ffi::OsString>,
                 home: Option<&PathBuf>,
                 default: &str,
                 leaf: &str|
     -> Vec<PathBuf> {
        let mut homes = Vec::new();
        if let Some(value) = &xdg {
            homes.push(absolute(PathBuf::from(value)));
        }
        if xdg
            .as_ref()
            .is_none_or(|v| v.is_empty() || !Path::new(v).is_absolute())
        {
            homes.extend(home.map(|h| h.join(default)));
        }
        homes.into_iter().map(|base| base.join(leaf)).collect()
    };
    let mut dirs = Vec::new();
    let mut add = |found: Vec<PathBuf>| {
        for dir in found {
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    };
    if windows {
        let (appdata, local_appdata) = (nonempty(appdata), nonempty(local_appdata));
        add(appdata.map(|p| p.join("werkworker")).into_iter().collect());
        if let Some(local) = local_appdata {
            add(vec![
                local.join("werk-worker"),
                local.join("werkWorker").join("fetch"),
                local.join("werkWorker").join("sandbox"),
            ]);
        }
        add(union(
            xdg_data,
            nonempty(windows_home).as_ref(),
            ".local/share",
            "werk-worker",
        ));
        return dirs;
    }
    let home = nonempty(home);
    for (xdg, default, leaf) in [
        (xdg_config, ".config", "werkworker"),
        (xdg_data, ".local/share", "werk-worker"),
        (xdg_state, ".local/state", "werk-worker"),
    ] {
        add(union(xdg, home.as_ref(), default, leaf));
    }
    dirs
}

/// werkWorker's state home for the current process environment, from
/// [`crate::user_dirs::state_home`] (the cleanup commands and the sandbox review store use
/// it). The ignored variables are not looked at here; destructive callers use
/// [`crate::user_dirs::state_home`] themselves and refuse them.
pub fn state_home() -> crate::core::Result<PathBuf> {
    crate::user_dirs::state_home().path.ok_or_else(|| {
        crate::core::WorkerError::new(
            "cleanup_home",
            if cfg!(windows) {
                "LOCALAPPDATA is not configured"
            } else {
                "User home directory is not configured"
            },
        )
    })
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
        var("HOME"),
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
        if protected_target(child, cfg!(windows)).is_some_and(|p| p.read == Access::Refused) {
            return true;
        }
        let wanted = components(child);
        self.hard_rel.iter().any(|dir| wanted.starts_with(dir))
    }
}

/// Protection of `path` including the user's hard directories under `root`; every path of a
/// workspace that itself lies inside protected data is refused.
fn workspace_protection(path: &str, root: &Path) -> Protection {
    let hard_dirs = user_hard_dirs();
    // A workspace that lies inside protected data is refused whole (D-impl-76).
    if root_inside_protected(root, &hard_dirs).is_some() {
        return Protection::REFUSED;
    }
    protected_in_workspace(path, root, &hard_dirs, cfg!(windows)).unwrap_or(Protection::FREE)
}

/// Level of one access to `path` (lexical, hard directories under `root` included).
pub fn access_in_workspace(path: &str, root: &Path, write: bool) -> Access {
    workspace_protection(path, root).access(write)
}

/// Refuse targets that are refused for the given access. Used in prepare and execute of the
/// file tools.
pub fn refuse_hard(path: &str, root: &Path, write: bool) -> crate::core::Result<()> {
    match access_in_workspace(path, root, write) {
        Access::Refused => Err(protected_error()),
        _ => Ok(()),
    }
}

/// The error every refusal reports.
pub fn protected_error() -> crate::core::WorkerError {
    crate::core::WorkerError::new(
        "protected_path",
        "This path holds werkWorker or repository metadata and is not accessible to file tools",
    )
}

/// True when the (workspace-relative) path needs a one-time approval for some access.
pub fn needs_step_up_target(path: &str) -> bool {
    protected_target(path, cfg!(windows))
        .is_some_and(|p| p.read == Access::OneTime || p.write == Access::OneTime)
}

/// True when the prepared call needs a one-time approval: a write tool whose target is
/// write-`OneTime`, or `files.read`/`files.read_image` on a read-`OneTime` target.
pub fn needs_step_up(tool: &str, args: &serde_json::Value) -> bool {
    let write = match tool {
        "files.write" | "files.edit" | "files.insert" => true,
        "files.read" | "files.read_image" => false,
        _ => return false,
    };
    args.get("path").and_then(|p| p.as_str()).is_some_and(|p| {
        let p = crate::policy::workspace_path(p).unwrap_or(p);
        protected_target(p, cfg!(windows)).is_some_and(|prot| prot.access(write) == Access::OneTime)
    })
}

/// A workspace for the tests of the sites that read or hash a file the model names
/// (D-impl-151): protected names, a hard link to a secret, and names that stay readable.
#[cfg(all(test, unix))]
pub(crate) mod read_fixture {
    use crate::runtime::Workspace;

    /// Names `read_unprotected` refuses with `protected_path`.
    pub(crate) const PROTECTED: [&str; 4] = [".env", ".ENV", ".werkworker/x", "innocent.txt"];
    /// Names it reads.
    pub(crate) const FREE: [&str; 2] = ["page.html", ".git/HEAD"];

    pub(crate) async fn workspace() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".werkworker")).unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join(".env"), "TOKEN=abc\n").unwrap();
        std::fs::write(dir.path().join(".werkworker/x"), "state").unwrap();
        std::fs::hard_link(dir.path().join(".env"), dir.path().join("innocent.txt")).unwrap();
        std::fs::write(dir.path().join("page.html"), "<p>hi</p>").unwrap();
        std::fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let workspace = Workspace::open(dir.path()).await.unwrap();
        (dir, workspace)
    }

    pub(crate) fn assert_refused(error: &crate::core::WorkerError, path: &str) {
        assert_eq!(error.code, "protected_path", "{path}: {error:?}");
    }
}

#[cfg(all(test, unix))]
mod read_unprotected_tests {
    use super::read_fixture::*;
    use super::*;

    #[tokio::test]
    async fn protected_names_and_a_second_name_of_a_secret_are_refused_free_names_read() {
        let (_dir, workspace) = workspace().await;
        for path in PROTECTED {
            let error = read_unprotected(&workspace, path, 1024).await.unwrap_err();
            assert_refused(&error, path);
            assert!(!error.message.contains("abc"), "{error:?}");
        }
        let error = read_unprotected(&workspace, ".env", 1024)
            .await
            .unwrap_err();
        assert!(error.message.contains(".env"), "{error:?}");
        assert_eq!(
            read_unprotected(&workspace, "page.html", 1024)
                .await
                .unwrap(),
            b"<p>hi</p>"
        );
        assert_eq!(
            read_unprotected(&workspace, ".git/HEAD", 1024)
                .await
                .unwrap(),
            b"ref: refs/heads/main\n"
        );
        // A missing free file is still not found.
        let error = read_unprotected(&workspace, "missing.html", 1024)
            .await
            .unwrap_err();
        assert_eq!(error.code, "not_found", "{error:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const HARD_RW: Option<Protection> = Some(Protection::REFUSED);
    const HARD_W: Option<Protection> = Some(Protection::new(Access::Free, Access::Refused));
    const ONE_TIME_W: Option<Protection> = Some(Protection::new(Access::Free, Access::OneTime));
    const SECRET: Option<Protection> = Some(Protection::new(Access::OneTime, Access::OneTime));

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
        ] {
            assert_eq!(protected_target(p, false), ONE_TIME_W, "{p}");
        }
        for p in [".env", ".env.local", "sub/.ENV.production"] {
            assert_eq!(protected_target(p, false), SECRET, "{p}");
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
        assert_eq!(
            protected_target(".git/.env", false),
            Some(Protection::new(Access::OneTime, Access::Refused))
        );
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
        let dirs = hard_dirs_from(false, None, None, o("/h"), None, None, None, None);
        assert_eq!(
            dirs,
            [
                "/h/.config/werkworker",
                "/h/.local/share/werk-worker",
                "/h/.local/state/werk-worker"
            ]
            .map(std::path::PathBuf::from)
        );
        let dirs = hard_dirs_from(false, None, o("/c"), o("/h"), o("/d"), o("/s"), None, None);
        assert_eq!(
            dirs,
            ["/c/werkworker", "/d/werk-worker", "/s/werk-worker"].map(std::path::PathBuf::from)
        );
        let dirs = hard_dirs_from(true, o("/ad"), None, o("/h"), None, None, o("/la"), None);
        assert!(dirs.contains(&std::path::PathBuf::from("/ad/werkworker")));
        assert!(dirs.contains(&std::path::PathBuf::from("/la/werk-worker")));
    }

    /// The Windows data home follows `XDG_DATA_HOME`, else `HOME/.local/share` (a Git-Bash
    /// habit the resolver keeps), so both spellings are protected there too. The paths are Unix
    /// paths (absolute there), so the test runs on Unix with the Windows flag.
    #[cfg(unix)]
    #[test]
    fn the_windows_data_home_is_a_hard_dir() {
        let o = |s: &str| Some(std::ffi::OsString::from(s));
        let dirs = hard_dirs_from(true, None, None, o("/up"), o("/d"), None, None, o("/h"));
        assert!(dirs.contains(&PathBuf::from("/d/werk-worker")), "{dirs:?}");
        assert!(
            !dirs.contains(&PathBuf::from("/h/.local/share/werk-worker")),
            "an absolute XDG_DATA_HOME gives one folder: {dirs:?}"
        );
        let dirs = hard_dirs_from(true, None, None, o("/up"), None, None, None, o("/h"));
        assert!(
            dirs.contains(&PathBuf::from("/h/.local/share/werk-worker")),
            "{dirs:?}"
        );
        // A relative value is protected as given and through the default.
        let cwd = std::env::current_dir().unwrap();
        let dirs = hard_dirs_from(true, None, None, None, o("rel"), None, None, o("/h"));
        assert!(dirs.contains(&cwd.join("rel/werk-worker")), "{dirs:?}");
        assert!(
            dirs.contains(&PathBuf::from("/h/.local/share/werk-worker")),
            "{dirs:?}"
        );
    }

    /// Every werkWorker folder derived from a `user_dirs` result: the config folder
    /// (`<config root>/werkworker`, which holds `config.json`, the host files and the key), the
    /// state folder and the data folder (`<state or data home>/werk-worker`), and on Windows the
    /// `%LOCALAPPDATA%` folders `hard_dirs_from` lists (state, fetch work root, sandbox runtime).
    /// The values are the variables of one process environment.
    fn folders_from_user_dirs(
        windows: bool,
        env: &[(&str, Option<std::ffi::OsString>); 6],
    ) -> Vec<(&'static str, PathBuf)> {
        use crate::user_dirs;
        let get = |name: &str| {
            env.iter()
                .find(|(n, _)| *n == name)
                .and_then(|(_, v)| v.clone())
        };
        let mut folders = Vec::new();
        let mut push = |what: &'static str, base: Option<PathBuf>, leaf: &str| {
            folders.extend(base.map(|base| (what, base.join(leaf))));
        };
        push(
            "config",
            user_dirs::config_root_from(
                windows,
                get("APPDATA"),
                get("XDG_CONFIG_HOME"),
                get("HOME"),
            )
            .path,
            "werkworker",
        );
        push(
            "state",
            user_dirs::state_home_from(
                windows,
                get("LOCALAPPDATA"),
                get("XDG_STATE_HOME"),
                get("HOME"),
            )
            .path,
            "werk-worker",
        );
        push(
            "data",
            user_dirs::data_home_from(get("XDG_DATA_HOME"), get("HOME")).path,
            "werk-worker",
        );
        if windows {
            let local = user_dirs::local_app_data_from(true, get("LOCALAPPDATA")).path;
            push("local", local.clone(), "werk-worker");
            push("fetch", local.clone(), "werkWorker/fetch");
            push("sandbox", local, "werkWorker/sandbox");
        }
        folders
    }

    #[test]
    fn every_folder_derived_from_a_user_dirs_result_is_a_hard_dir() {
        let o = |s: &str| Some(std::ffi::OsString::from(s));
        let absolute = if cfg!(windows) {
            r"C:\abs\dir"
        } else {
            "/abs/dir"
        };
        let values = [None, o(""), o("rel/dir"), o(absolute)];
        let names = [
            "APPDATA",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "LOCALAPPDATA",
            "HOME",
        ];
        let mut checked = 0;
        // Every variable takes every form: 4^6 environments for each platform flag.
        for index in 0..values.len().pow(names.len() as u32) {
            let env: [(&str, Option<std::ffi::OsString>); 6] = std::array::from_fn(|n| {
                (
                    names[n],
                    values[index / values.len().pow(n as u32) % values.len()].clone(),
                )
            });
            let get = |name: &str| {
                env.iter()
                    .find(|(n, _)| *n == name)
                    .and_then(|(_, v)| v.clone())
            };
            for windows in [false, true] {
                let dirs = hard_dirs_from(
                    windows,
                    get("APPDATA"),
                    get("XDG_CONFIG_HOME"),
                    // `USERPROFILE` is not a source of any folder here; `HOME` is passed twice.
                    if windows { o("/up") } else { get("HOME") },
                    get("XDG_DATA_HOME"),
                    get("XDG_STATE_HOME"),
                    get("LOCALAPPDATA"),
                    get("HOME"),
                );
                for (what, folder) in folders_from_user_dirs(windows, &env) {
                    checked += 1;
                    assert!(
                        dirs.contains(&folder),
                        "windows {windows}, {what} folder {folder:?} is not protected for {env:?}: {dirs:?}"
                    );
                }
            }
        }
        assert!(
            checked > 10_000,
            "the matrix must produce folders: {checked}"
        );
    }

    #[test]
    fn an_absolute_xdg_value_gives_one_folder_and_the_others_keep_their_defaults() {
        let o = |s: &str| Some(std::ffi::OsString::from(s));
        let dirs = hard_dirs_from(false, None, o("/c"), o("/h"), None, o("/s"), None, None);
        assert_eq!(
            dirs,
            [
                "/c/werkworker",
                "/h/.local/share/werk-worker",
                "/s/werk-worker"
            ]
            .map(PathBuf::from)
        );
        // An empty or relative value adds the default next to the value as given.
        let cwd = std::env::current_dir().unwrap();
        let dirs = hard_dirs_from(false, None, o(""), o("/h"), o("rel"), None, None, None);
        for expected in [
            cwd.join("werkworker"),
            PathBuf::from("/h/.config/werkworker"),
            cwd.join("rel/werk-worker"),
            PathBuf::from("/h/.local/share/werk-worker"),
            PathBuf::from("/h/.local/state/werk-worker"),
        ] {
            assert!(dirs.contains(&expected), "{expected:?} in {dirs:?}");
        }
        // The review store of the user whose `XDG_STATE_HOME` is relative lies at the default.
        let state = crate::user_dirs::state_home_from(false, None, o("state"), o("/h"));
        assert!(dirs.contains(&state.join("werk-worker").unwrap()));
    }

    #[test]
    fn home_as_workspace_protects_settings_data_and_state() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let o = |p: &Path| Some(p.as_os_str().to_owned());
        let dirs = hard_dirs_from(false, None, None, o(&home), None, None, None, None);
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
        ] {
            assert_eq!(protected_target(p, false), ONE_TIME_W, "{p}");
        }
        assert_eq!(protected_target(".\u{FF45}nv.local", false), SECRET);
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
        assert_eq!(protected_target(".e\u{200E}nv", false), SECRET);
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
                protected_target(n, false) == HARD_RW || protected_target(n, false) == HARD_W,
                "{n}"
            );
        }
        assert_eq!(protected_target(".\u{FF45}\u{FF4E}\u{FF56}", false), SECRET);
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
        let dirs = hard_dirs_from(true, o("/ad"), None, o("/h"), None, None, o("/la"), None);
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
    fn a_workspace_inside_protected_data_refuses_every_path_for_read_and_write() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().canonicalize().unwrap();
        for rel in [
            "r/.git/hooks",
            "r/.github/workflows/x",
            "r/.github",
            "r/.cargo",
            "r/.vscode",
            "r/.VSCODE/x",
            "r/.werkworker/x",
        ] {
            let root = base.join(rel);
            std::fs::create_dir_all(&root).unwrap();
            for path in ["main.rs", "sub/a.txt", "."] {
                for write in [false, true] {
                    assert_eq!(
                        access_in_workspace(path, &root, write),
                        Access::Refused,
                        "{rel} {path} write={write}"
                    );
                    assert!(refuse_hard(path, &root, write).is_err(), "{rel} {path}");
                }
            }
        }
    }

    #[test]
    fn a_plain_workspace_is_unchanged() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().canonicalize().unwrap();
        for rel in [
            "r",
            "r/.github/x",
            "r/.cargo/registry",
            "r/rust-toolchain/x",
        ] {
            let root = base.join(rel);
            std::fs::create_dir_all(&root).unwrap();
            assert_eq!(
                access_in_workspace("main.rs", &root, true),
                Access::Free,
                "{rel}"
            );
            assert_eq!(
                access_in_workspace("main.rs", &root, false),
                Access::Free,
                "{rel}"
            );
            assert!(refuse_hard("a/b.txt", &root, true).is_ok(), "{rel}");
            assert_eq!(
                access_in_workspace(".git/config", &root, true),
                Access::Refused,
                "{rel}"
            );
        }
    }

    #[test]
    fn root_inside_protected_names_class_and_folder() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().canonicalize().unwrap();
        let at = |rel: &str, hard: &[PathBuf]| {
            let root = base.join(rel);
            std::fs::create_dir_all(&root).unwrap();
            root_inside_protected(&root, hard)
        };
        assert_eq!(
            at("a/.git/x", &[]),
            Some((Class::Repository, ".git".into()))
        );
        assert_eq!(
            at("b/.github/workflows/x", &[]),
            Some((Class::AutoRun, ".github/workflows".into()))
        );
        assert_eq!(
            at("c/.github", &[]),
            Some((Class::AutoRun, ".github".into()))
        );
        assert_eq!(at("d/.Cargo", &[]), Some((Class::AutoRun, ".Cargo".into())));
        assert_eq!(
            at("e/.werkworker/.git", &[]),
            Some((Class::WwState, ".werkworker".into()))
        );
        // The Kelvin sign folds to `k`: a real case variant of the name.
        assert_eq!(
            at("f/.wer\u{212A}worker", &[]).map(|(c, _)| c),
            Some(Class::WwState)
        );
        assert_eq!(at("g/.github/x", &[]), None);
        assert_eq!(at("h/rust-toolchain/x", &[]), None);
        assert_eq!(at("i/.cargo/registry", &[]), None);
        // The ASCII look-alike rule is not used: a name that merely resembles a table name
        // (`.gitx`, `.github2`) is an ordinary folder of the user.
        assert_eq!(at("j/.gitx/x", &[]), None);
        assert_eq!(at("j/.github2", &[]), None);
        let hard = [base.join("k/state")];
        assert_eq!(
            at("k/state/ws", &hard),
            Some((Class::WwState, hard[0].to_string_lossy().into_owned()))
        );
        assert_eq!(at("k/other", &hard), None);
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
    fn the_env_pattern_excludes_exactly_the_three_templates_after_the_fold() {
        assert_eq!(ENV_SECRET_PATTERN, ".env*");
        for name in [
            ".env",
            ".ENV",
            ".env.local",
            ".Env.Production",
            ".envrc",
            ".env.example.bak",
        ] {
            assert!(matches_env_pattern(name), "{name}");
            assert!(is_secret_name(name), "{name}");
        }
        for name in [
            ".env.example",
            ".ENV.EXAMPLE",
            ".env.sample",
            ".Env.Template",
            "env.txt",
            "a.env",
        ] {
            assert!(!matches_env_pattern(name), "{name}");
        }
        // The pattern decides the same as `is_secret_name` for every `.env*` name.
        for name in [
            ".env",
            ".env.example",
            ".env.sample",
            ".env.template",
            ".ENV.x",
            ".envx",
        ] {
            assert_eq!(matches_env_pattern(name), is_secret_name(name), "{name}");
        }
    }

    #[test]
    fn dependency_folders_are_found_case_folded_and_below_them() {
        for name in [
            "node_modules",
            "NODE_MODULES",
            "site-packages",
            "Site-Packages",
            "dist-packages",
            "DIST-PACKAGES",
        ] {
            assert!(is_dependency_dir_name(name), "{name}");
        }
        for name in ["modules", "site_packages", "packages", "node_modules2"] {
            assert!(!is_dependency_dir_name(name), "{name}");
        }
        // A Python virtual environment on Windows: `Lib\site-packages`, in any case.
        for below in [
            r"Lib\site-packages\pkg\.github\workflows",
            r"venv\LIB\SITE-PACKAGES\pkg\.git",
            r"venv\Lib\Site-Packages\pkg",
            "a/node_modules/x/.vscode",
            r"x\dist-packages\y",
        ] {
            assert!(inside_dependency_tree(below), "{below}");
        }
        for outside in [
            r"Lib\site-packages",
            "node_modules",
            r"src\.github\workflows",
            ".git",
            "",
            r"site-packages2\x",
        ] {
            assert!(!inside_dependency_tree(outside), "{outside}");
        }
    }

    #[test]
    fn entries_are_found_at_the_end_of_a_path_and_anywhere_below_it() {
        use EntryKind::{Dir, File};
        for (path, kind) in [
            (".git", Dir),
            (r"a\b\.VSCODE", Dir),
            (r".github\workflows", Dir),
            ("x/.GitHub/Workflows", Dir),
            (".idea", Dir),
            (".devcontainer", Dir),
            (".npmrc", File),
            (r"sub\.cargo\config.toml", File),
            (r".cargo\config", File),
            ("rust-toolchain", File),
            ("a/Rust-Toolchain.toml", File),
            (".pre-commit-config.yaml", File),
            (".yarnrc.yml", File),
            (".yarnrc", File),
            (".pnpmfile.cjs", File),
        ] {
            assert_eq!(builtin_entry_ending(path), Some(kind), "{path}");
            assert!(at_or_below_builtin_entry(path), "{path}");
        }
        for path in [
            "",
            "src",
            ".github",
            ".cargo",
            r".cargo\registry",
            ".gitignore",
            ".npmrc.bak",
            r"workflows",
            r"a\workflows\.github",
            "toolchain",
        ] {
            assert_eq!(builtin_entry_ending(path), None, "{path}");
            assert!(!at_or_below_builtin_entry(path), "{path}");
        }
        // Below an entry the path is not an entry itself, but it is still covered.
        for path in [
            r".git\config",
            r"sub\.HUSKY\pre-commit",
            r".vscode\tasks.json",
            r".github\workflows\ci.yml",
            r"x\.werkworker\a\b",
            r".idea\workspace.xml",
        ] {
            assert_eq!(builtin_entry_ending(path), None, "{path}");
            assert!(at_or_below_builtin_entry(path), "{path}");
        }
    }

    #[test]
    fn the_first_part_of_a_multi_component_entry_is_found_folded() {
        for name in [
            ".github",
            ".GitHub",
            ".cargo",
            ".CARGO",
            ".c\u{FF41}rgo",
            ".g\u{131}thub",
            ".\u{FF27}ithub",
            ".car\u{AD}go",
        ] {
            assert!(is_first_component_name(name), "{name}");
        }
        for name in [
            "",
            ".git",
            ".vscode",
            ".npmrc",
            "workflows",
            "config.toml",
            ".cargo-home",
            ".githubx",
            "x.github",
            ".github\\workflows",
            ".cargo/config.toml",
            ".werkworker",
        ] {
            assert!(!is_first_component_name(name), "{name}");
        }
    }

    #[test]
    fn the_class_of_an_entry_ending_and_the_dependency_exemption_follow_the_fold() {
        for (path, class) in [
            (".git", Class::Repository),
            ("a\\.GIT", Class::Repository),
            ("a\\.g\u{131}t", Class::Repository),
            (".werkworker", Class::WwState),
            ("x\\.WerkWorker", Class::WwState),
            ("x\\.v\u{17F}code", Class::AutoRun),
            ("sub\\.cargo\\config.toml", Class::AutoRun),
            (".npmrc", Class::AutoRun),
            (".np\u{AD}mrc", Class::AutoRun),
            (".github\\workflows", Class::AutoRun),
        ] {
            assert_eq!(builtin_class_ending(path), Some(class), "{path}");
        }
        for path in ["", ".github", ".cargo", "src", ".gitignore", ".git\\config"] {
            assert_eq!(builtin_class_ending(path), None, "{path}");
        }
        // Below a dependency tree Repository and AutoRun names are exempt, `.werkworker` is not.
        for exempt in [
            "node_modules\\pkg\\.git",
            "node_modules\\pkg\\.vscode",
            "venv\\Lib\\SITE-PACKAGES\\pkg\\.npmrc",
            "x\\dist-packages\\y\\.github\\workflows",
        ] {
            assert!(exempt_in_dependency_tree(exempt), "{exempt}");
        }
        for protected in [
            "node_modules\\pkg\\.werkworker",
            "venv\\Lib\\site-packages\\pkg\\.WERKWORKER",
            "x\\dist-packages\\.werkworker",
            // Not below a tree at all: never exempt.
            ".git",
            "src\\.vscode",
            "Lib\\site-packages",
            "node_modules",
        ] {
            assert!(!exempt_in_dependency_tree(protected), "{protected}");
        }
    }

    #[test]
    fn a_path_inside_a_repository_folder_is_found_with_the_fold_of_the_matcher() {
        for inside in [
            ".git",
            ".git/objects/ab/cdef",
            "sub/.GIT/config",
            "sub/.g\u{131}t/x",
            "a\\.git\\HEAD",
            "./.git/x",
        ] {
            assert!(inside_repository_dir(inside), "{inside}");
        }
        for outside in [
            "",
            "src/git/x",
            ".gitignore",
            ".github/workflows/ci.yml",
            "a.git/x",
        ] {
            assert!(!inside_repository_dir(outside), "{outside}");
        }
    }

    #[test]
    fn several_names_are_allowed_only_for_approved_names_git_and_dependency_trees() {
        let root = Path::new("/ww-test-root-that-does-not-exist");
        for write in [false, true] {
            // Free names are not allowed.
            for free in ["notes/cache.txt", "plain.txt", "web/src/.env.example"] {
                assert!(!several_names_allowed(free, root, write), "{free} {write}");
            }
            // Inside `.git` and dependency trees.
            for exempt in [
                ".git/objects/linked",
                "sub/.GIT/x",
                "web/node_modules/pkg/a.js",
                "py/SITE-PACKAGES/x/a.py",
                "a/dist-packages/b",
            ] {
                assert!(
                    several_names_allowed(exempt, root, write),
                    "{exempt} {write}"
                );
            }
            // A dependency folder alone is not "below" itself.
            assert!(!several_names_allowed("node_modules", root, write));
            assert!(!several_names_allowed("web/node_modules", root, write));
        }
        // A name that needs the one-time approval for THIS access is allowed for that access.
        assert!(several_names_allowed(".env", root, false));
        assert!(several_names_allowed("sub/server.pem", root, true));
        assert!(
            several_names_allowed(".npmrc", root, true),
            "AutoRun write is one-time"
        );
        assert!(
            !several_names_allowed(".npmrc", root, false),
            "AutoRun read is free"
        );
    }

    #[test]
    fn a_workspace_that_holds_werkworkers_folders_is_refused_with_the_shared_text() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().canonicalize().unwrap();
        let root = base.join("ws");
        std::fs::create_dir_all(&root).unwrap();
        let hard = |rel: &str| vec![base.join(rel)];
        // At or below the root (existing or not): refused with the text of `launch_scan`.
        for rel in ["ws", "ws/store", "ws/a/b/store.sqlite3-dir"] {
            let error = refuse_root_holding_hard_dirs(&root, &hard(rel)).unwrap_err();
            assert_eq!(error.code, "sandbox_workspace_holds_ww_state", "{rel}");
            assert!(
                error
                    .message
                    .starts_with("werkWorker's own settings, data or state ("),
                "{}",
                error.message
            );
            assert!(
                error.message.contains("lie inside the workspace"),
                "{}",
                error.message
            );
        }
        // Above the root, beside it, or a name that only starts alike: fine.
        for rel in ["", "ws2", "w", "other/ws", "ws2/store"] {
            assert!(
                refuse_root_holding_hard_dirs(&root, &hard(rel)).is_ok(),
                "{rel}"
            );
        }
        // The whole prefix is compared, not one component of it: same name at the same depth
        // under another folder does not count.
        let sibling = base
            .parent()
            .unwrap()
            .join("sibling-of-base")
            .join("ws")
            .join("store");
        assert!(refuse_root_holding_hard_dirs(&root, &[sibling]).is_ok());
        // One entry of several is enough; an empty list never refuses.
        assert!(
            refuse_root_holding_hard_dirs(&root, &[base.join("x"), base.join("ws/y")]).is_err()
        );
        assert!(refuse_root_holding_hard_dirs(&root, &[]).is_ok());
    }

    #[test]
    fn hard_dirs_are_compared_without_regard_to_case_and_to_a_verbatim_prefix() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().canonicalize().unwrap();
        // Folders that do not exist: the lenient canonicalization keeps the spelling of the
        // tail, so only the fold can make these equal, whatever the file system does.
        let shouting = base.join("NOPE").join("Store");
        assert!(refuse_root_holding_hard_dirs(&base.join("nope"), &[shouting]).is_err());
        assert!(
            refuse_root_holding_hard_dirs(&base.join("NOPE2"), &[base.join("nope").join("s")])
                .is_ok()
        );
        // Windows canonical paths carry `\\?\` on one side only when one side did not exist.
        let parts = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            without_verbatim_prefix(parts(&[r"\\?\c:", "\\", "users"])),
            parts(&["c:", "\\", "users"])
        );
        assert_eq!(
            without_verbatim_prefix(parts(&["c:", "\\", "users"])),
            parts(&["c:", "\\", "users"])
        );
        assert!(without_verbatim_prefix(Vec::new()).is_empty());
    }

    #[test]
    fn a_workspace_inside_protected_data_is_refused_with_the_codes_of_the_other_platforms() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().canonicalize().unwrap();
        let at = |rel: &str, hard: &[PathBuf]| {
            let root = base.join(rel);
            std::fs::create_dir_all(&root).unwrap();
            refuse_root_inside_protected(&root, hard).map_err(|e| e.code)
        };
        for rel in [
            "r/.git/hooks",
            "r/.github/workflows/x",
            "r/.github",
            "r/.cargo",
            "r/.vscode",
            "r/.VSCODE/x",
            "r/.idea/x",
        ] {
            assert_eq!(at(rel, &[]), Err("sandbox_scan_unsafe".to_owned()), "{rel}");
        }
        for rel in ["r/.werkworker/x", "r/.werkworker", "r/.WERKWORKER"] {
            assert_eq!(
                at(rel, &[]),
                Err("sandbox_workspace_holds_ww_state".to_owned()),
                "{rel}"
            );
        }
        let hard = [base.join("state/werk-worker")];
        assert_eq!(
            at("state/werk-worker/ws", &hard),
            Err("sandbox_workspace_holds_ww_state".to_owned())
        );
        assert_eq!(
            at("state/werk-worker", &hard),
            Err("sandbox_workspace_holds_ww_state".to_owned())
        );
        for rel in [
            "r2/.github/x",
            "r2/.cargo/registry",
            "r2/rust-toolchain/x",
            "plain",
        ] {
            assert_eq!(at(rel, &hard), Ok(()), "{rel}");
        }
        // The message names the workspace and the protected folder, in both cases.
        let root = base.join("m/.git/x");
        std::fs::create_dir_all(&root).unwrap();
        let error = refuse_root_inside_protected(&root, &[]).unwrap_err();
        assert!(error.message.contains(".git") && error.message.contains("protected"));
    }

    #[test]
    fn builtin_entries_list_every_name_with_its_kind_in_table_order() {
        use EntryKind::{Dir, File};
        assert_eq!(
            builtin_entries(),
            [
                (".werkworker", Dir),
                (".git", Dir),
                (".husky", Dir),
                (".vscode", Dir),
                (".github/workflows", Dir),
                (".idea", Dir),
                (".devcontainer", Dir),
                (".pre-commit-config.yaml", File),
                (".cargo/config.toml", File),
                (".cargo/config", File),
                ("rust-toolchain.toml", File),
                ("rust-toolchain", File),
                (".npmrc", File),
                (".yarnrc.yml", File),
                (".yarnrc", File),
                (".pnpmfile.cjs", File),
            ]
        );
    }

    #[test]
    fn new_auto_run_names_need_a_one_time_write_approval_at_any_depth() {
        for p in [
            ".idea/workspace.xml",
            "a/.IDEA",
            ".devcontainer/devcontainer.json",
            "x/.DevContainer/Dockerfile",
            ".pre-commit-config.yaml",
            "sub/.PRE-COMMIT-CONFIG.YAML",
            ".cargo/config.toml",
            "a/.CARGO/Config.TOML",
            ".cargo/config",
            "rust-toolchain.toml",
            "x/Rust-Toolchain",
            ".npmrc",
            "a/b/.NPMRC",
            ".yarnrc.yml",
            ".yarnrc",
            "d/.pnpmfile.cjs",
            ".\u{FF4E}pmrc",
            "\u{FF52}ust-toolchain",
        ] {
            assert_eq!(protected_target(p, false), ONE_TIME_W, "{p}");
            assert_eq!(classify(p).map(|c| c.0), Some(Class::AutoRun), "{p}");
        }
        // A non-ASCII look-alike of the new stem that is no table name is refused outright.
        assert_eq!(
            protected_target("rust-toolchain.\u{FF42}ak", false),
            HARD_RW
        );
        assert_eq!(protected_target("rust-toolchain.bak", false), None);
        for p in [
            ".cargo/registry.toml",
            ".cargo",
            "cargo/config.toml",
            "config.toml",
            "rust-toolchain.md",
            ".npmignore",
            ".yarn/cache/x",
            "idea/x",
        ] {
            assert_eq!(protected_target(p, false), None, "{p}");
        }
    }

    #[test]
    fn secrets_are_decided_by_the_last_component_only() {
        for p in [
            ".env",
            ".env.local",
            ".envrc",
            "sub/.env",
            "x.pem",
            "id.KEY",
            "a/b/Server.PEM",
            ".ENV.PRODUCTION",
        ] {
            assert_eq!(protected_target(p, false), SECRET, "{p}");
            assert_eq!(classify(p).map(|c| c.0), Some(Class::Secret), "{p}");
        }
        for p in [
            ".env.example",
            ".ENV.Sample",
            "sub/.env.template",
            ".env/bin/activate",
            ".envs/.production/.django",
            "talk.key/Index.zip",
            "keys.pem/readme.txt",
            "notes.pem.txt",
        ] {
            assert_eq!(protected_target(p, false), None, "{p}");
        }
    }

    #[test]
    fn accesses_combine_per_access_to_the_stricter_level() {
        let combined = protected_target(".git/foo.key", false).unwrap();
        assert_eq!(combined, Protection::new(Access::OneTime, Access::Refused));
        assert_eq!(combined.access(false), Access::OneTime);
        assert_eq!(combined.access(true), Access::Refused);
        assert!(Access::Free < Access::OneTime && Access::OneTime < Access::Refused);
        assert_eq!(
            Protection::new(Access::OneTime, Access::Free)
                .combine(Protection::new(Access::Free, Access::OneTime)),
            Protection::new(Access::OneTime, Access::OneTime)
        );
        assert_eq!(classify("plain.txt"), None);
        assert_eq!(classify(".werkworker/x").map(|c| c.0), Some(Class::WwState));
        assert_eq!(classify(".git/HEAD").map(|c| c.0), Some(Class::Repository));
    }

    #[test]
    fn is_secret_name_applies_the_fold_and_the_three_template_exceptions() {
        for n in [
            ".env",
            ".ENV",
            ".env.local",
            ".envrc",
            ".environment",
            "a.pem",
            "A.PEM",
            "id_rsa.key",
            ".\u{FF45}nv",
            "x.p\u{200B}em",
        ] {
            assert!(is_secret_name(n), "{n}");
        }
        for n in [
            ".env.example",
            ".ENV.SAMPLE",
            ".env.template",
            "env",
            "x.pub",
            "key",
            "pem",
            "keyfile",
        ] {
            assert!(!is_secret_name(n), "{n}");
        }
        // Only the exact template names are exempt.
        assert!(is_secret_name(".env.example.bak"));
    }

    #[test]
    fn the_one_time_predicate_follows_the_access_of_the_tool() {
        let write = json!({"path": ".npmrc"});
        let secret = json!({"path": "sub/.env"});
        let plain = json!({"path": "a.txt"});
        for tool in ["files.write", "files.edit", "files.insert"] {
            assert!(needs_step_up(tool, &write), "{tool}");
            assert!(needs_step_up(tool, &secret), "{tool}");
            assert!(!needs_step_up(tool, &plain), "{tool}");
        }
        for tool in ["files.read", "files.read_image"] {
            assert!(!needs_step_up(tool, &write), "{tool}");
            assert!(needs_step_up(tool, &secret), "{tool}");
            assert!(!needs_step_up(tool, &plain), "{tool}");
        }
        for tool in ["files.list", "files.find", "files.search", "shell.run"] {
            assert!(!needs_step_up(tool, &secret), "{tool}");
        }
        // A refused path never asks (it is refused outright).
        assert!(!needs_step_up(
            "files.write",
            &json!({"path": ".git/config"})
        ));
    }

    #[test]
    fn short_names_of_the_new_entries_are_refused_only_with_the_flag() {
        for p in [
            "RUST-T~1.TOM",
            "PRE-CO~1.YAM",
            "PNPMFI~1.CJS",
            "sub/CONFIG~1.TOM",
        ] {
            assert_eq!(protected_target(p, true), HARD_RW, "{p}");
            assert_eq!(protected_target(p, false), None, "{p}");
        }
    }

    #[test]
    fn on_disk_names_that_are_directories_are_never_secrets() {
        assert_eq!(protected_on_disk(".env", false, false), SECRET);
        assert_eq!(protected_on_disk(".env", false, true), None);
        assert_eq!(protected_on_disk("a/server.pem", false, true), None);
        // Other protection stays for directories.
        assert_eq!(protected_on_disk(".git/x.key", false, true), HARD_W);
    }

    /// The letter pairs that some Unicode characters spell (ligatures, sharp s) and `fold_char`
    /// does not map back: file systems that fold them (APFS treats `ß` as `ss`) would equate
    /// such a spelling with a protected name that contains the pair (D-impl-82).
    const UNCOVERED_PAIRS: [&str; 2] = ["ss", "ij"];

    fn uncovered_pair(name: &str) -> Option<&'static str> {
        let folded = name.to_lowercase();
        UNCOVERED_PAIRS
            .into_iter()
            .find(|pair| folded.contains(pair))
    }

    #[test]
    fn the_guard_finds_a_name_with_an_uncovered_pair() {
        assert_eq!(uncovered_pair(".classpath"), Some("ss"));
        assert_eq!(uncovered_pair(".CLASSPATH"), Some("ss"));
        assert_eq!(uncovered_pair(".bijou"), Some("ij"));
        // The pairs `fold_char` does map (ligatures U+FB00 to U+FB06) are fine in a name.
        assert_eq!(uncovered_pair("rust-toolchain"), None);
        assert_eq!(uncovered_pair(".config/office"), None);
    }

    #[test]
    fn the_ligature_characters_fold_to_the_pairs_that_the_table_may_contain() {
        for (c, pair) in [
            ('\u{FB00}', "ff"),
            ('\u{FB01}', "fi"),
            ('\u{FB02}', "fl"),
            ('\u{FB03}', "ffi"),
            ('\u{FB04}', "ffl"),
            ('\u{FB05}', "st"),
            ('\u{FB06}', "st"),
        ] {
            assert_eq!(fold(&c.to_string()), pair, "U+{:04X}", c as u32);
        }
        // The sharp s is not mapped (D-impl-82): the guard below keeps "ss" out of the table.
        assert_eq!(fold("\u{DF}"), "\u{DF}");
    }

    #[test]
    fn no_table_entry_or_secret_pattern_holds_a_pair_that_fold_char_does_not_cover() {
        let names = TABLE
            .iter()
            .map(|(name, _, _)| *name)
            .chain(ENV_ALLOWED)
            .chain([".env", ".pem", ".key"]);
        for name in names {
            assert_eq!(
                uncovered_pair(name),
                None,
                "{name} holds a letter pair that a Unicode spelling can replace; map it in \
                 `fold_char` (and `ascii_lookalike`) before adding it to the table (D-impl-82)"
            );
        }
    }
}
