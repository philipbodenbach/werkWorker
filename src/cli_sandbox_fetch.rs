//! `ww sandbox fetch`: the hardened "load outside, build offline" step for the Windows
//! process-tree sandbox.
//!
//! Builds in the sandbox run offline against a private cargo home (`{private_temp}\cargo`).
//! This command fills that cache. It runs the real toolchain `cargo fetch --locked` as the
//! host user, but never with project code and never with project or user configuration:
//!
//! 1. `Cargo.lock` is required and every package source must be crates.io or an https git
//!    host on the allowlist (default: github.com). Anything else is refused up front.
//! 2. Only `Cargo.lock` and the `Cargo.toml` of the workspace members and path dependencies
//!    are copied (plus empty target stubs that cargo insists on) into a fresh temporary
//!    folder. Sources, build scripts and `.cargo` are never copied.
//! 3. cargo runs in that folder with a scrubbed environment and the sandbox cache as its
//!    `CARGO_HOME`. The temporary folder has no `.cargo/config` in any ancestor; the cache
//!    has no cargo configuration or credentials and no links.
//! 4. The temporary folder is deleted; only counts are recorded.
#![cfg_attr(not(windows), allow(dead_code))]
use clap::Args;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};
use werk_worker::{Result, WorkerError};

#[derive(Clone, Debug, Args)]
pub struct FetchArgs {
    /// Project folder whose dependencies are loaded (default: the current folder). It must be
    /// the sandbox workspace or an attached project folder.
    #[arg(long, value_name = "DIR")]
    pub workspace: Option<PathBuf>,
    /// Check everything and show the plan without downloading or changing anything.
    #[arg(long)]
    pub dry_run: bool,
    /// Do not ask for confirmation (also confirms removing a cargo configuration that was
    /// found in the sandbox cache).
    #[arg(long, short = 'y')]
    pub yes: bool,
}

const CRATES_IO_SOURCES: [&str; 3] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
    "sparse+https://index.crates.io",
];
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
const MAX_LOCK_BYTES: u64 = 16 << 20;
const MAX_MANIFESTS: usize = 1000;
const MAX_LISTED: usize = 12;
const OUTPUT_TAIL_BYTES: usize = 8192;
const FETCH_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const STUB: &[u8] = b"// werkWorker fetch stub: project sources are never copied\n";
const RECEIPT_FILE: &str = "fetch-receipt.json";
/// Files cargo reads from `CARGO_HOME` that change where it connects or how it signs in.
const CARGO_HOME_SETTINGS: [&str; 4] = ["config.toml", "config", "credentials.toml", "credentials"];

fn refuse(message: impl Into<String>) -> WorkerError {
    WorkerError::new("fetch_refused", message)
}

// ---------------------------------------------------------------------------------------
// Cargo.lock validation and text cleaning
// ---------------------------------------------------------------------------------------

/// Format and bidirectional control characters (Unicode Cf) that could disguise text.
fn is_format_char(c: char) -> bool {
    matches!(
        c as u32,
        0xAD | 0x61C
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Cleaned for display: format characters removed, other control characters blanked.
pub fn clean_text(text: &str) -> String {
    text.chars()
        .filter(|c| !is_format_char(*c))
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockSummary {
    pub packages: usize,
    pub crates_io: usize,
    pub path: usize,
}

impl LockSummary {
    /// Packages that need a download.
    pub fn external(&self) -> usize {
        self.crates_io
    }
}

fn describe_refused_source(source: &str) -> &'static str {
    let lower = source.to_ascii_lowercase();
    let rest = lower.strip_prefix("git+").unwrap_or(&lower);
    if lower.starts_with("registry+") || lower.starts_with("sparse+") {
        "alternative registry"
    } else if rest.starts_with("ssh://") || rest.starts_with("git@") {
        "ssh"
    } else if rest.starts_with("http://") {
        "plain http"
    } else if rest.starts_with("file:") {
        "file URL"
    } else if lower.starts_with("git+") {
        "git dependency"
    } else {
        "unsupported source"
    }
}

fn cap_list(mut lines: Vec<String>) -> String {
    let extra = lines.len().saturating_sub(MAX_LISTED);
    lines.truncate(MAX_LISTED);
    let mut out: String = lines
        .iter()
        .map(|l| format!("\n  - {}", clean_text(l)))
        .collect();
    if extra > 0 {
        out.push_str(&format!("\n  - ... and {extra} more"));
    }
    out
}

const ALLOWED_SOURCES_TEXT: &str = "Allowed: crates.io and local path dependencies. Git dependencies are not supported by `ww sandbox fetch` yet; vendor them or use path dependencies.";

/// Validate every package source of a `Cargo.lock`. Nothing is run or downloaded.
pub fn check_lockfile(text: &str) -> Result<LockSummary> {
    let value: toml::Value =
        toml::from_str(text).map_err(|e| refuse(format!("Cargo.lock is not valid TOML: {e}")))?;
    let mut summary = LockSummary::default();
    let mut offenders = Vec::new();
    let unused = value
        .get("patch")
        .and_then(|p| p.get("unused"))
        .and_then(toml::Value::as_array);
    let packages = value.get("package").and_then(toml::Value::as_array);
    for package in packages.into_iter().chain(unused).flatten() {
        summary.packages += 1;
        let name = package
            .get("name")
            .and_then(toml::Value::as_str)
            .unwrap_or("?");
        let version = package
            .get("version")
            .and_then(toml::Value::as_str)
            .unwrap_or("?");
        let Some(source) = package.get("source").and_then(toml::Value::as_str) else {
            summary.path += 1;
            continue;
        };
        if CRATES_IO_SOURCES.contains(&source) {
            summary.crates_io += 1;
        } else {
            offenders.push(format!(
                "{name} {version}: {source} ({})",
                describe_refused_source(source)
            ));
        }
    }
    if offenders.is_empty() {
        return Ok(summary);
    }
    Err(refuse(format!(
        "Cargo.lock lists {} package(s) from sources that `ww sandbox fetch` does not load:{}\n{ALLOWED_SOURCES_TEXT} Nothing was downloaded.",
        offenders.len(),
        cap_list(offenders),
    )))
}

fn is_crates_io_key(key: &str) -> bool {
    key == "crates-io"
        || key == "https://github.com/rust-lang/crates.io-index"
        || key == "https://index.crates.io/"
        || key == "https://index.crates.io"
}

const FORBIDDEN_DEPENDENCY_KEYS: [&str; 3] = ["git", "registry", "registry-index"];

const DEPENDENCY_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
    "dev_dependencies",
    "build_dependencies",
];

/// The manifest itself and each `[target.*]` table: all hold dependency tables.
fn dependency_scopes(manifest: &toml::Value) -> Vec<&toml::Value> {
    let mut scopes = vec![manifest];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        scopes.extend(targets.values());
    }
    scopes
}

/// Dependency declarations that name a git or alternative-registry source anywhere in a
/// manifest: every dependency table, `[workspace.dependencies]`, `[patch]` and `[replace]`.
fn manifest_offenders(manifest: &toml::Value, location: &str) -> Vec<String> {
    let mut found = Vec::new();
    let check = |label: &str, table: &toml::Value, found: &mut Vec<String>| {
        let Some(table) = table.as_table() else {
            return;
        };
        for (name, entry) in table {
            let Some(entry) = entry.as_table() else {
                continue;
            };
            for key in FORBIDDEN_DEPENDENCY_KEYS {
                if entry.contains_key(key) {
                    found.push(format!(
                        "{location}: {label} `{name}` uses `{key}` (git and alternative registries are not supported)"
                    ));
                }
            }
        }
    };
    for scope in dependency_scopes(manifest) {
        for table in DEPENDENCY_TABLES {
            if let Some(value) = scope.get(table) {
                check(table, value, &mut found);
            }
        }
    }
    if let Some(value) = manifest
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
    {
        check("workspace.dependencies", value, &mut found);
    }
    if let Some(patch) = manifest.get("patch").and_then(toml::Value::as_table) {
        for (key, entries) in patch {
            if !is_crates_io_key(key) {
                found.push(format!(
                    "{location}: [patch.\"{key}\"] names a source that is not crates.io"
                ));
            }
            check("patch", entries, &mut found);
        }
    }
    if let Some(value) = manifest.get("replace") {
        check("replace", value, &mut found);
    }
    found
}

/// Names a manifest declares: (required = non-optional, non-dev; all = everything).
fn declared_dependencies(
    manifest: &toml::Value,
    workspace: &toml::Table,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut required, mut all) = (BTreeSet::new(), BTreeSet::new());
    for scope in dependency_scopes(manifest) {
        for table in DEPENDENCY_TABLES {
            let Some(entries) = scope.get(table).and_then(toml::Value::as_table) else {
                continue;
            };
            let dev = table.starts_with("dev");
            for (key, entry) in entries {
                let spec = entry.as_table();
                let inherited = spec
                    .and_then(|t| t.get("workspace"))
                    .and_then(toml::Value::as_bool)
                    == Some(true);
                let renamed = |t: Option<&toml::Table>| {
                    t.and_then(|t| t.get("package"))
                        .and_then(toml::Value::as_str)
                        .map(str::to_owned)
                };
                let name = renamed(spec)
                    .or_else(|| {
                        inherited
                            .then(|| renamed(workspace.get(key).and_then(toml::Value::as_table)))
                            .flatten()
                    })
                    .unwrap_or_else(|| key.clone());
                let optional = spec
                    .and_then(|t| t.get("optional"))
                    .and_then(toml::Value::as_bool)
                    == Some(true);
                if !dev && !optional {
                    required.insert(name.clone());
                }
                all.insert(name);
            }
        }
    }
    (required, all)
}

/// The manifests and `Cargo.lock` must agree: a package of the workspace needs a lock entry
/// whose dependency names contain every required dependency and nothing undeclared. Then
/// `--locked` has nothing to resolve beyond what the lock already names.
fn agreement_offenders(lock: &toml::Value, manifests: &[(PathBuf, toml::Value)]) -> Vec<String> {
    let workspace = manifests
        .iter()
        .find(|(dir, _)| dir.as_os_str().is_empty())
        .and_then(|(_, m)| m.get("workspace")?.get("dependencies")?.as_table())
        .cloned()
        .unwrap_or_default();
    let packages: Vec<&toml::Value> = lock
        .get("package")
        .and_then(toml::Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let mut found = Vec::new();
    for (dir, manifest) in manifests {
        let Some(name) = manifest
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        else {
            continue;
        };
        let shown = if dir.as_os_str().is_empty() {
            name.to_owned()
        } else {
            format!("{name} ({})", dir.display())
        };
        let entries: Vec<&&toml::Value> = packages
            .iter()
            .filter(|p| {
                p.get("name").and_then(toml::Value::as_str) == Some(name)
                    && p.get("source").is_none()
            })
            .collect();
        if entries.is_empty() {
            found.push(format!("{shown}: no entry in Cargo.lock"));
            continue;
        }
        let locked: BTreeSet<String> = entries
            .iter()
            .filter_map(|p| p.get("dependencies").and_then(toml::Value::as_array))
            .flatten()
            .filter_map(toml::Value::as_str)
            .map(|d| d.split(' ').next().unwrap_or(d).to_owned())
            .collect();
        let (required, all) = declared_dependencies(manifest, &workspace);
        let missing: Vec<&String> = required.difference(&locked).collect();
        let extra: Vec<&String> = locked.difference(&all).collect();
        if !missing.is_empty() {
            found.push(format!(
                "{shown}: declares dependencies missing from Cargo.lock: {}",
                missing
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !extra.is_empty() {
            found.push(format!(
                "{shown}: Cargo.lock lists dependencies the manifest no longer declares: {}",
                extra
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    found
}

// ---------------------------------------------------------------------------------------
// Link and path helpers
// ---------------------------------------------------------------------------------------

fn is_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn key_of(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

fn is_dot_cargo(name: &std::ffi::OsStr) -> bool {
    name.eq_ignore_ascii_case(".cargo")
}

/// Join a manifest-relative `rel` onto `base` without leaving the workspace: no absolute
/// paths, no drive or stream syntax, `..` only while it stays inside, never `.cargo`.
fn join_inside(base: &Path, rel: &str, what: &str) -> Result<PathBuf> {
    let outside = || {
        refuse(format!(
            "{what} `{rel}` leaves the workspace folder; `ww sandbox fetch` only loads projects that keep their manifests inside the workspace."
        ))
    };
    if rel.is_empty() || rel.starts_with(['/', '\\']) {
        return Err(outside());
    }
    let mut parts: Vec<std::ffi::OsString> = base
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            _ => None,
        })
        .collect();
    for piece in rel.split(['/', '\\']) {
        match piece {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(outside());
                }
            }
            piece => {
                if piece.contains([':', '<', '>', '"', '|', '?', '*'])
                    || piece.ends_with(['.', ' '])
                    || is_dot_cargo(std::ffi::OsStr::new(piece))
                {
                    return Err(refuse(format!(
                        "{what} `{rel}` contains a name that is never copied (`{piece}`)."
                    )));
                }
                parts.push(piece.into());
            }
        }
    }
    Ok(parts.iter().collect())
}

/// Resolve `rel_dir` below `root`, refusing links and non-directories on the way.
fn existing_dir(root: &Path, rel_dir: &Path) -> Result<PathBuf> {
    let mut current = root.to_path_buf();
    for component in rel_dir.components() {
        current.push(component);
        let meta = fs::symlink_metadata(&current).map_err(|_| {
            refuse(format!(
                "{} does not exist (declared by a manifest).",
                current.display()
            ))
        })?;
        if is_reparse(&meta) || !meta.is_dir() {
            return Err(refuse(format!(
                "{} is a link or not a folder; links are never followed.",
                current.display()
            )));
        }
    }
    Ok(current)
}

fn read_regular(path: &Path, max: u64, what: &str) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| refuse(format!("{what} {} does not exist.", path.display())))?;
    if is_reparse(&meta) || !meta.is_file() {
        return Err(refuse(format!(
            "{what} {} is a link or not an ordinary file.",
            path.display()
        )));
    }
    if meta.len() > max {
        return Err(refuse(format!("{what} {} is too large.", path.display())));
    }
    Ok(fs::read(path)?)
}

// ---------------------------------------------------------------------------------------
// Copy plan: which manifests are needed, which stubs cargo requires
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyPlan {
    /// Workspace-relative directories whose `Cargo.toml` is copied ("" is the root).
    pub dirs: Vec<PathBuf>,
    /// Workspace-relative empty target stubs created next to those manifests.
    pub stubs: Vec<PathBuf>,
    /// The validated `Cargo.lock` bytes.
    pub lock: Vec<u8>,
    /// The validated manifest bytes by directory.
    pub manifests: BTreeMap<PathBuf, Vec<u8>>,
}

impl CopyPlan {
    pub fn manifests(&self) -> usize {
        self.dirs.len()
    }
}

fn collect_paths(table: Option<&toml::Value>, out: &mut Vec<String>) {
    if let Some(table) = table.and_then(toml::Value::as_table) {
        for entry in table.values() {
            if let Some(path) = entry.get("path").and_then(toml::Value::as_str) {
                out.push(path.to_owned());
            }
        }
    }
}

/// `path = ...` values of every dependency, patch and replace entry of a manifest.
fn path_dependencies(manifest: &toml::Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut tables = |scope: &toml::Value| {
        for name in DEPENDENCY_TABLES {
            collect_paths(scope.get(name), &mut out);
        }
    };
    tables(manifest);
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            tables(target);
        }
    }
    collect_paths(
        manifest
            .get("workspace")
            .and_then(|w| w.get("dependencies")),
        &mut out,
    );
    collect_paths(manifest.get("replace"), &mut out);
    if let Some(patch) = manifest.get("patch").and_then(toml::Value::as_table) {
        for registry in patch.values() {
            collect_paths(Some(registry), &mut out);
        }
    }
    out
}

fn wildcard_match(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|i| wildcard_match(rest, &name[i..])),
        Some((b'?', rest)) => !name.is_empty() && wildcard_match(rest, &name[1..]),
        Some((c, rest)) => name.first() == Some(c) && wildcard_match(rest, &name[1..]),
    }
}

/// Workspace member directories (relative to the root) declared by one `[workspace]` table.
fn workspace_members(root: &Path, dir: &Path, workspace: &toml::Value) -> Result<Vec<PathBuf>> {
    let strings = |key: &str| -> Vec<String> {
        workspace
            .get(key)
            .and_then(toml::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let excluded: BTreeSet<String> = strings("exclude")
        .iter()
        .filter_map(|e| join_inside(dir, e, "workspace exclude").ok())
        .map(|p| key_of(&p))
        .collect();
    let mut members = Vec::new();
    for pattern in strings("members") {
        if pattern.contains(['[', '{']) {
            return Err(refuse(format!(
                "Workspace member pattern `{pattern}` uses glob syntax that `ww sandbox fetch` does not support; list the members explicitly or use `*`."
            )));
        }
        let wild = pattern.contains(['*', '?']);
        let mut frontier = vec![dir.to_path_buf()];
        for piece in pattern.split(['/', '\\']) {
            let mut next = Vec::new();
            for current in &frontier {
                if piece.contains(['*', '?']) {
                    let base = existing_dir(root, current)?;
                    let mut names: Vec<String> = fs::read_dir(&base)?
                        .flatten()
                        .filter(|e| e.metadata().is_ok_and(|m| m.is_dir() && !is_reparse(&m)))
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .filter(|n| {
                            !is_dot_cargo(std::ffi::OsStr::new(n))
                                && wildcard_match(piece.as_bytes(), n.as_bytes())
                        })
                        .collect();
                    names.sort();
                    next.extend(names.into_iter().map(|n| current.join(n)));
                } else {
                    next.push(join_inside(current, piece, "workspace member")?);
                }
            }
            frontier = next;
        }
        for member in frontier {
            if excluded.contains(&key_of(&member)) {
                continue;
            }
            // A glob may match folders that are no packages (cargo skips them too).
            if wild
                && !fs::symlink_metadata(root.join(&member).join("Cargo.toml"))
                    .is_ok_and(|m| m.is_file() && !is_reparse(&m))
            {
                continue;
            }
            members.push(member);
        }
    }
    Ok(members)
}

fn safe_target_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Target files cargo checks for while loading a manifest (explicit `path = ...` targets
/// are not checked, but inferred ones are).
fn stubs_for(dir: &Path, manifest: &toml::Value) -> Result<Vec<PathBuf>> {
    if manifest.get("package").is_none() {
        return Ok(Vec::new());
    }
    let mut stubs = Vec::new();
    if manifest
        .get("lib")
        .and_then(|l| l.get("path"))
        .and_then(toml::Value::as_str)
        .is_none()
    {
        stubs.push(dir.join("src").join("lib.rs"));
    }
    for (section, folder) in [
        ("bin", "src/bin"),
        ("example", "examples"),
        ("test", "tests"),
        ("bench", "benches"),
    ] {
        let Some(targets) = manifest.get(section).and_then(toml::Value::as_array) else {
            continue;
        };
        for target in targets {
            if target.get("path").and_then(toml::Value::as_str).is_some() {
                continue;
            }
            let Some(name) = target.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            if !safe_target_name(name) {
                return Err(refuse(format!(
                    "{} declares a {section} target with an unusual name `{name}`.",
                    dir.join("Cargo.toml").display()
                )));
            }
            stubs.push(dir.join(folder).join(format!("{name}.rs")));
        }
    }
    Ok(stubs)
}

/// Derive the copy set from the manifests: the root, its workspace members and every path
/// dependency, recursively. Every manifest and the lock are read exactly once; the returned
/// bytes are the validated ones and are what `materialize` writes.
pub fn plan_copy(root: &Path, lock: Vec<u8>) -> Result<CopyPlan> {
    let lock_value: toml::Value = toml::from_str(&String::from_utf8_lossy(&lock))
        .map_err(|e| refuse(format!("Cargo.lock is not valid TOML: {e}")))?;
    let mut seen = BTreeSet::new();
    let mut parsed: Vec<(PathBuf, toml::Value)> = Vec::new();
    let mut manifests = BTreeMap::new();
    let mut stubs = BTreeSet::new();
    let mut offenders = Vec::new();
    let mut queue = VecDeque::from([PathBuf::new()]);
    while let Some(dir) = queue.pop_front() {
        if !seen.insert(key_of(&dir)) {
            continue;
        }
        if seen.len() > MAX_MANIFESTS {
            return Err(refuse(format!(
                "More than {MAX_MANIFESTS} manifests; `ww sandbox fetch` refuses such large workspaces."
            )));
        }
        let folder = existing_dir(root, &dir)?;
        let shown = if dir.as_os_str().is_empty() {
            "Cargo.toml".to_owned()
        } else {
            format!("{}\\Cargo.toml", dir.display())
        };
        let bytes = read_regular(&folder.join("Cargo.toml"), MAX_MANIFEST_BYTES, "Manifest")?;
        let manifest: toml::Value = toml::from_str(&String::from_utf8_lossy(&bytes))
            .map_err(|e| refuse(format!("{shown} is not valid TOML: {e}")))?;
        offenders.extend(manifest_offenders(&manifest, &shown));
        for path in path_dependencies(&manifest) {
            queue.push_back(join_inside(
                &dir,
                &path,
                &format!("Path dependency of {shown}"),
            )?);
        }
        // A package that names its workspace root must name one inside the copy.
        if let Some(workspace) = manifest
            .get("package")
            .and_then(|p| p.get("workspace"))
            .and_then(toml::Value::as_str)
        {
            queue.push_back(join_inside(
                &dir,
                workspace,
                &format!("package.workspace of {shown}"),
            )?);
        }
        if let Some(workspace) = manifest.get("workspace") {
            queue.extend(workspace_members(root, &dir, workspace)?);
        }
        stubs.extend(stubs_for(&dir, &manifest)?);
        manifests.insert(dir.clone(), bytes);
        parsed.push((dir, manifest));
    }
    if !offenders.is_empty() {
        return Err(refuse(format!(
            "Cargo.toml declares sources that `ww sandbox fetch` does not load:{}\n{ALLOWED_SOURCES_TEXT} Nothing was downloaded.",
            cap_list(offenders),
        )));
    }
    let mismatches = agreement_offenders(&lock_value, &parsed);
    if !mismatches.is_empty() {
        return Err(refuse(format!(
            "Cargo.lock and the manifests disagree, so `cargo fetch --locked` would have to resolve versions:{}\nUpdate Cargo.lock yourself (for example `cargo generate-lockfile`), then run this command again. Nothing was downloaded.",
            cap_list(mismatches),
        )));
    }
    Ok(CopyPlan {
        dirs: manifests.keys().cloned().collect(),
        stubs: stubs.into_iter().collect(),
        lock,
        manifests,
    })
}

pub fn read_lockfile(root: &Path) -> Result<Vec<u8>> {
    let path = root.join("Cargo.lock");
    if fs::symlink_metadata(&path).is_err() {
        return Err(refuse(
            "Cargo.lock is required: `ww sandbox fetch` uses `cargo fetch --locked` and never resolves versions. Create it yourself first (for example `cargo generate-lockfile` in this folder), then run this command again.",
        ));
    }
    read_regular(&path, MAX_LOCK_BYTES, "Lock file")
}

/// The project as validated: the lock summary and the exact bytes to copy.
#[derive(Debug)]
pub struct Project {
    pub summary: LockSummary,
    pub copy: CopyPlan,
}

/// Read `Cargo.lock` and every needed manifest once and validate those bytes.
pub fn load_project(root: &Path) -> Result<Project> {
    let lock = read_lockfile(root)?;
    let text =
        String::from_utf8(lock.clone()).map_err(|_| refuse("Cargo.lock is not valid UTF-8."))?;
    let summary = check_lockfile(&text)?;
    let copy = plan_copy(root, lock)?;
    Ok(Project { summary, copy })
}

/// Write the copy set below `dest` from the validated bytes in memory: Cargo.lock, the
/// manifests and the empty stubs. Nothing is read from the project here.
pub fn materialize(plan: &CopyPlan, dest: &Path) -> Result<()> {
    let put = |relative: &Path, bytes: &[u8]| -> Result<()> {
        let target = dest.join(relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(target, bytes)?;
        Ok(())
    };
    put(Path::new("Cargo.lock"), &plan.lock)?;
    for (dir, bytes) in &plan.manifests {
        put(&dir.join("Cargo.toml"), bytes)?;
    }
    for stub in &plan.stubs {
        put(stub, STUB)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Where cargo may run and what the cache may contain
// ---------------------------------------------------------------------------------------

/// Cargo discovers `.cargo/config(.toml)` and a parent workspace `Cargo.toml` in every
/// ancestor of its working directory. The temporary copy must not see any.
pub fn cargo_discovery_in_ancestors(start: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for ancestor in start.ancestors() {
        for relative in [
            ".cargo/config.toml",
            ".cargo/config",
            "Cargo.toml",
            "rust-toolchain",
            "rust-toolchain.toml",
        ] {
            let candidate = ancestor.join(relative);
            if fs::symlink_metadata(&candidate).is_ok() {
                found.push(candidate);
            }
        }
    }
    found
}

/// Cargo configuration and credential files inside the cache. The sandbox account can write
/// there, so none may exist when the host user runs cargo.
pub fn cargo_home_settings(home: &Path) -> Vec<PathBuf> {
    CARGO_HOME_SETTINGS
        .iter()
        .map(|name| home.join(name))
        .filter(|path| fs::symlink_metadata(path).is_ok())
        .collect()
}

/// Links (junctions, symbolic links and other reparse points) anywhere in the cache: the
/// sandbox account could have planted one to redirect the host user's writes.
pub fn find_links(root: &Path, limit: usize) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if is_reparse(&meta) {
                found.push(entry.path());
                if found.len() >= limit {
                    return found;
                }
            } else if meta.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    found
}

/// The cache must be exactly `{private_temp}\cargo`, inside the private temp, and not a link.
/// No reparse point may sit on the way from the cache up to the sandbox profile root (the
/// parent of `AppData`): a junction there would redirect everything below it.
pub fn check_no_links_above(cargo_home: &Path) -> Result<()> {
    let mut levels = Vec::new();
    let mut found_root = false;
    for ancestor in cargo_home.ancestors() {
        levels.push(ancestor);
        if ancestor
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("AppData"))
        {
            levels.extend(ancestor.parent());
            found_root = true;
            break;
        }
    }
    if !found_root {
        levels.truncate(3);
    }
    for level in levels {
        if fs::symlink_metadata(level).is_ok_and(|m| is_reparse(&m)) {
            return Err(refuse(format!(
                "{} on the way to the sandbox cargo cache is a link; refusing to use the cache.",
                level.display()
            )));
        }
    }
    Ok(())
}

pub fn verify_cargo_home(private_temp: &Path, cargo_home: &Path) -> Result<()> {
    check_no_links_above(cargo_home)?;
    if cargo_home != private_temp.join("cargo") {
        return Err(refuse(format!(
            "The sandbox cargo cache {} is not {{private temp}}\\cargo.",
            cargo_home.display()
        )));
    }
    let temp_meta = fs::symlink_metadata(private_temp).map_err(|_| {
        refuse(format!(
            "The sandbox private temp {} does not exist.",
            private_temp.display()
        ))
    })?;
    if is_reparse(&temp_meta) || !temp_meta.is_dir() {
        return Err(refuse(format!(
            "The sandbox private temp {} is a link or not a folder.",
            private_temp.display()
        )));
    }
    match fs::symlink_metadata(cargo_home) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(meta) => {
            if is_reparse(&meta) || !meta.is_dir() {
                return Err(refuse(format!(
                    "The sandbox cargo cache {} is a link or not a folder.",
                    cargo_home.display()
                )));
            }
            if !fs::canonicalize(cargo_home)?.starts_with(fs::canonicalize(private_temp)?) {
                return Err(refuse(format!(
                    "The sandbox cargo cache {} resolves to a place outside the private temp.",
                    cargo_home.display()
                )));
            }
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Downloaded `.crate` archives.
    pub crates: u64,
    /// Cloned git repositories.
    pub git_sources: u64,
    pub files: u64,
    pub bytes: u64,
}

pub fn cache_stats(home: &Path) -> CacheStats {
    let mut stats = CacheStats::default();
    let mut pending = vec![home.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if is_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                pending.push(entry.path());
            } else {
                stats.files += 1;
                stats.bytes += meta.len();
                if entry
                    .path()
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("crate"))
                {
                    stats.crates += 1;
                }
            }
        }
    }
    if let Ok(entries) = fs::read_dir(home.join("git").join("db")) {
        stats.git_sources = entries.flatten().count() as u64;
    }
    stats
}

// ---------------------------------------------------------------------------------------
// The cargo process
// ---------------------------------------------------------------------------------------

/// Variables the host user's environment may pass through (case-insensitive): where Windows
/// lives and how to reach the network. Everything else, notably every `CARGO_*`, `RUSTC*`
/// and `RUSTFLAGS` variable, is dropped.
const PASSTHROUGH: [&str; 11] = [
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "TEMP",
    "TMP",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// Complete environment of the cargo process.
pub fn scrubbed_environment(
    host: impl IntoIterator<Item = (String, String)>,
    cargo_home: &Path,
    tool_dir: &Path,
    rustc: Option<&Path>,
    home_dir: &Path,
) -> Vec<(String, String)> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut system_root = None;
    for (name, value) in host {
        let upper = name.to_ascii_uppercase();
        if upper == "SYSTEMROOT" {
            system_root = Some(value.clone());
        }
        if PASSTHROUGH.contains(&upper.as_str()) && !value.contains('\0') {
            out.insert(name, value);
        }
    }
    let mut path = vec![tool_dir.to_string_lossy().into_owned()];
    if let Some(root) = &system_root {
        path.push(format!(r"{root}\System32"));
        path.push(root.clone());
    }
    let home = home_dir.to_string_lossy().into_owned();
    let fixed = [
        ("PATH", path.join(";")),
        ("CARGO_HOME", cargo_home.to_string_lossy().into_owned()),
        ("CARGO_NET_GIT_FETCH_WITH_CLI", "false".to_owned()),
        ("CARGO_TERM_COLOR", "never".to_owned()),
        ("CARGO_TERM_PROGRESS_WHEN", "never".to_owned()),
        ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
        ("GIT_TERMINAL_PROMPT", "0".to_owned()),
        // Neither cargo nor libgit2 may read the user's git or cargo settings.
        ("HOME", home.clone()),
        ("USERPROFILE", home.clone()),
        ("PROGRAMDATA", home.clone()),
        ("ALLUSERSPROFILE", home.clone()),
        ("APPDATA", home.clone()),
        ("LOCALAPPDATA", home),
    ];
    for (name, value) in fixed {
        out.insert(name.to_owned(), value);
    }
    if let Some(rustc) = rustc {
        out.insert("RUSTC".to_owned(), rustc.to_string_lossy().into_owned());
    }
    out.into_iter().collect()
}

#[derive(Debug)]
pub struct RunOutcome {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    /// Last part of the combined output, control characters removed.
    pub tail: String,
}

/// Keep the last `cap` bytes of everything read into a shared buffer.
fn read_tail(mut reader: impl Read, cap: usize, kept: std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    let mut buffer = [0u8; 4096];
    while let Ok(n) = reader.read(&mut buffer) {
        if n == 0 {
            break;
        }
        let Ok(mut kept) = kept.lock() else {
            break;
        };
        kept.extend_from_slice(&buffer[..n]);
        if kept.len() > cap * 2 {
            let excess = kept.len() - cap;
            kept.drain(..excess);
        }
    }
}

/// Stop the process and everything it started.
fn kill_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let _ = std::process::Command::new(Path::new(&root).join("System32").join("taskkill.exe"))
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0800_0000)
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run `program` with exactly `env`, a timeout and bounded output capture.
pub fn run_bounded(
    program: &Path,
    args: &[&str],
    cwd: &Path,
    env: &[(String, String)],
    timeout: Duration,
    cap: usize,
) -> std::io::Result<RunOutcome> {
    use std::sync::{Arc, Mutex};
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = command.spawn()?;
    let captured: Vec<Arc<Mutex<Vec<u8>>>> = (0..2).map(|_| Arc::default()).collect();
    let mut readers = Vec::new();
    if let Some(pipe) = child.stderr.take() {
        let kept = captured[0].clone();
        readers.push(std::thread::spawn(move || read_tail(pipe, cap, kept)));
    }
    if let Some(pipe) = child.stdout.take() {
        let kept = captured[1].clone();
        readers.push(std::thread::spawn(move || read_tail(pipe, cap, kept)));
    }
    let started = Instant::now();
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (Some(status), false);
        }
        if started.elapsed() >= timeout {
            kill_tree(&mut child);
            break (None, true);
        }
        std::thread::sleep(Duration::from_millis(40));
    };
    // A leftover grandchild may keep a pipe open: wait briefly, never forever.
    let grace = Instant::now();
    while readers.iter().any(|r| !r.is_finished()) && grace.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut bytes = Vec::new();
    for kept in &captured {
        bytes.extend(kept.lock().map(|k| k.clone()).unwrap_or_default());
    }
    let text = clean_text(&String::from_utf8_lossy(&bytes));
    let tail = {
        let trimmed = text.trim();
        let start = trimmed.len().saturating_sub(cap);
        let start = (start..=trimmed.len())
            .find(|i| trimmed.is_char_boundary(*i))
            .unwrap_or(trimmed.len());
        trimmed[start..].to_owned()
    };
    Ok(RunOutcome {
        success: status.is_some_and(|s| s.success()),
        exit_code: status.and_then(|s| s.code()),
        timed_out,
        tail,
    })
}

/// A fresh `ww-fetch-<uuid>` folder that is removed again, also when the fetch fails.
pub struct TempCopy {
    path: PathBuf,
    removed: bool,
}

impl TempCopy {
    /// The folder is created with a host-only, protected security descriptor.
    pub fn create(parent: &Path, host_sid: &str) -> Result<Self> {
        let path = parent.join(format!("ww-fetch-{}", uuid::Uuid::new_v4().simple()));
        create_private_dir(&path, host_sid)?;
        Ok(Self {
            path,
            removed: false,
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn remove(mut self) -> Result<()> {
        fs::remove_dir_all(&self.path).map_err(|e| {
            WorkerError::new(
                "fetch_cleanup_failed",
                format!(
                    "The temporary folder {} could not be removed: {e}. It contains only copies of manifests; delete it yourself.",
                    self.path.display()
                ),
            )
        })?;
        self.removed = true;
        Ok(())
    }
}

impl Drop for TempCopy {
    fn drop(&mut self) {
        if !self.removed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

// ---------------------------------------------------------------------------------------
// Host-only staging, scan and merge
// ---------------------------------------------------------------------------------------

#[cfg(windows)]
fn icacls_exe() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    Path::new(&root).join("System32").join("icacls.exe")
}

/// Trustees of a folder's DACL and whether it is protected (no inherited entries), read from
/// the SDDL that `icacls /save` writes (the file lives inside the folder and is deleted).
#[cfg(windows)]
pub fn dacl_principals(dir: &Path) -> Result<(bool, Vec<String>)> {
    let (protected, aces) = dacl_aces(dir, dir)?;
    Ok((protected, aces.into_iter().map(|a| a.trustee).collect()))
}

/// Entries of a folder's DACL. The scratch file of `icacls /save` is written into `scratch`,
/// which must be a folder only the host user can use.
#[cfg(windows)]
pub fn dacl_aces(dir: &Path, scratch: &Path) -> Result<(bool, Vec<Ace>)> {
    use std::os::windows::process::CommandExt;
    let file = scratch.join(format!(".ww-acl-{}.txt", uuid::Uuid::new_v4().simple()));
    let status = std::process::Command::new(icacls_exe())
        .arg(dir)
        .arg("/save")
        .arg(&file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(0x0800_0000)
        .status();
    let bytes = fs::read(&file);
    let _ = fs::remove_file(&file);
    if !status.is_ok_and(|s| s.success()) {
        return Err(refuse(format!(
            "Cannot read the access list of {}.",
            dir.display()
        )));
    }
    let bytes = bytes?;
    // icacls writes UTF-16LE, with or without a byte order mark.
    let utf16 = bytes.starts_with(&[0xFF, 0xFE]) || bytes.get(1) == Some(&0);
    let text = if utf16 {
        let skip = if bytes.starts_with(&[0xFF, 0xFE]) {
            2
        } else {
            0
        };
        let units: Vec<u16> = bytes[skip..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    parse_aces(&text)
        .ok_or_else(|| refuse(format!("Cannot read the access list of {}.", dir.display())))
}

/// One entry of a DACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ace {
    pub allow: bool,
    /// Only passed on to children, does not apply to the folder itself.
    pub inherit_only: bool,
    pub rights: String,
    pub trustee: String,
}

/// Trustees of the `D:` part of an SDDL string (and its protected flag).
#[cfg(test)]
pub fn parse_dacl(sddl: &str) -> Option<(bool, Vec<String>)> {
    let (protected, aces) = parse_aces(sddl)?;
    Some((protected, aces.into_iter().map(|a| a.trustee).collect()))
}

/// The `D:` part of an SDDL string: protected flag and entries.
pub fn parse_aces(sddl: &str) -> Option<(bool, Vec<Ace>)> {
    // The first line of `icacls /save` output is the folder name; the SDDL follows.
    let body = if sddl.starts_with("D:") {
        sddl
    } else {
        sddl.split_once('\n').map_or(sddl, |(_, rest)| rest)
    };
    let start = body.find("D:")?;
    let dacl = &body[start + 2..];
    let dacl = dacl.split("S:").next().unwrap_or(dacl);
    let flags = dacl.split('(').next().unwrap_or("");
    let mut aces = Vec::new();
    for ace in dacl.split('(').skip(1) {
        let fields: Vec<&str> = ace.split(')').next().unwrap_or("").split(';').collect();
        aces.push(Ace {
            allow: *fields.first()? == "A",
            inherit_only: fields.get(1)?.contains("IO"),
            rights: (*fields.get(2)?).to_owned(),
            trustee: fields.get(5)?.trim().to_owned(),
        });
    }
    Some((flags.contains('P'), aces))
}

/// The fixed place of the work folders: `%LOCALAPPDATA%\werkWorker\fetch`, created and
/// verified host-only by `ww` itself. TEMP is deliberately not used: other tools and accounts
/// may hold write access there.
pub fn default_fetch_root() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(|base| PathBuf::from(base).join("werkWorker").join("fetch"))
        .unwrap_or_else(|| std::env::temp_dir().join("werkWorker-fetch"))
}

/// SID text of the owner of `dir`, read from an open handle with `GetSecurityInfo`.
#[cfg(windows)]
pub fn owner_sid(dir: &Path) -> Result<String> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT},
            OWNER_SECURITY_INFORMATION,
        },
    };
    let fail = || refuse(format!("Cannot read the owner of {}.", dir.display()));
    let handle = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS: open a directory
        .open(dir)?;
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || owner.is_null() {
        return Err(fail());
    }
    let mut text = std::ptr::null_mut();
    let converted = unsafe { ConvertSidToStringSidW(owner, &mut text) };
    if converted == 0 {
        unsafe { LocalFree(descriptor) };
        return Err(fail());
    }
    let mut length = 0;
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    unsafe {
        LocalFree(text.cast());
        LocalFree(descriptor);
    }
    Ok(sid)
}

/// The owner must be the host user or SYSTEM: an owner can always rewrite the access list.
pub fn verify_owner(dir: &Path, host_sid: &str) -> Result<()> {
    #[cfg(windows)]
    {
        let owner = owner_sid(dir)?;
        if owner != host_sid && owner != "S-1-5-18" {
            return Err(refuse(format!(
                "{} is owned by {owner}, not by the host user.",
                dir.display()
            )));
        }
    }
    #[cfg(not(windows))]
    let _ = (dir, host_sid);
    Ok(())
}

/// Create `path` (the parent must exist) with a protected security descriptor given at
/// creation time: owner and full control for the host user, full control for SYSTEM, nothing
/// inherited from the parent.
#[cfg(windows)]
fn create_private_dir(path: &Path, host_sid: &str) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::CreateDirectoryW,
    };
    let sddl: Vec<u16> = format!("O:{host_sid}D:P(A;OICI;FA;;;{host_sid})(A;OICI;FA;;;SY)")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor = std::ptr::null_mut();
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(refuse(
            "Cannot build the security descriptor for the fetch folder.",
        ));
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
    let error = std::io::Error::last_os_error();
    unsafe { LocalFree(descriptor) };
    if created == 0 {
        return Err(error.into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn create_private_dir(path: &Path, _: &str) -> Result<()> {
    Ok(fs::create_dir(path)?)
}

/// Make sure the fetch work root exists and is host-only and protected. A root that is a
/// link, not a folder, or whose access list drifted is removed (links are unlinked, never
/// followed) and created again.
pub fn ensure_fetch_root(root: &Path, host_sid: &str) -> Result<()> {
    if let Some(parent) = root.parent() {
        fs::create_dir_all(parent)?;
    }
    for _ in 0..2 {
        match fs::symlink_metadata(root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_private_dir(root, host_sid)?;
                #[cfg(windows)]
                verify_dacl(root, &[host_sid, "SY", "S-1-5-18"], true)?;
                verify_owner(root, host_sid)?;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
            Ok(meta) if is_reparse(&meta) => {
                fs::remove_dir(root).or_else(|_| fs::remove_file(root))?;
            }
            Ok(meta) if !meta.is_dir() => fs::remove_file(root)?,
            Ok(_) => {
                #[cfg(windows)]
                if verify_dacl(root, &[host_sid, "SY", "S-1-5-18"], true).is_err()
                    || verify_owner(root, host_sid).is_err()
                {
                    fs::remove_dir_all(root)?;
                    continue;
                }
                return Ok(());
            }
        }
    }
    Err(refuse(format!(
        "Cannot create a private fetch folder at {}.",
        root.display()
    )))
}

/// Remove `ww-fetch-*` folders older than `max_age` (a crashed run leaves nothing permanent).
pub fn remove_stale(root: &Path, max_age: Duration) -> usize {
    let mut removed = 0;
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with("ww-fetch-") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age >= max_age);
        if !old {
            continue;
        }
        let path = entry.path();
        let gone = if is_reparse(&meta) {
            fs::remove_dir(&path).or_else(|_| fs::remove_file(&path))
        } else {
            fs::remove_dir_all(&path)
        };
        removed += usize::from(gone.is_ok());
    }
    removed
}

/// Removes the default work root `...\werkWorker\fetch` when nothing is in it any more, and
/// its parent `...\werkWorker` when that is empty too. Any other folder, and anything with
/// content, stays. `remove_dir` fails on a non-empty folder, so nothing is deleted by force.
pub fn tidy_fetch_root(root: &Path) {
    let is_default = root.file_name().is_some_and(|n| n == "fetch")
        && root
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n == "werkWorker");
    if is_default
        && fs::remove_dir(root).is_ok()
        && let Some(parent) = root.parent()
    {
        let _ = fs::remove_dir(parent);
    }
}

/// Work folders older than this are leftovers of a crashed run.
const STALE_AFTER: Duration = Duration::from_secs(24 * 3600);

/// Create the three working folders inside the private root and check that root and children
/// are host-only. The root must already be restricted (`restrict_to_host`); children inherit.
pub fn prepare_work_tree(root: &Path, host_sid: &str) -> Result<(PathBuf, PathBuf, PathBuf)> {
    let work = (root.join("ws"), root.join("home"), root.join("cargo-home"));
    for dir in [&work.0, &work.1, &work.2] {
        create_private_dir(dir, host_sid)?;
    }
    for dir in [root, &work.0, &work.1, &work.2] {
        #[cfg(windows)]
        verify_dacl(dir, &[host_sid, "SY", "S-1-5-18"], dir == root)?;
        verify_owner(dir, host_sid)?;
    }
    Ok(work)
}

/// Refuse unless the DACL lists only `allowed` trustees (and, when asked, is protected).
#[cfg(windows)]
pub fn verify_dacl(dir: &Path, allowed: &[&str], require_protected: bool) -> Result<()> {
    let (protected, trustees) = dacl_principals(dir)?;
    if (require_protected && !protected)
        || trustees.is_empty()
        || trustees.iter().any(|t| !allowed.contains(&t.as_str()))
    {
        return Err(refuse(format!(
            "{} is not accessible to the host user alone (found: {}).",
            dir.display(),
            trustees.join(", ")
        )));
    }
    Ok(())
}

/// Grant only the host user and SYSTEM access to `dir`; no sandbox identity, no inheritance.
#[cfg(windows)]
pub fn restrict_to_host(dir: &Path, host_sid: &str) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let grant = |sid: &str| format!("*{sid}:(OI)(CI)F");
    let status = std::process::Command::new(icacls_exe())
        .arg(dir)
        .args(["/inheritance:r", "/grant:r"])
        .arg(grant(host_sid))
        .arg(grant("S-1-5-18"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(0x0800_0000)
        .status();
    if !status.is_ok_and(|s| s.success()) {
        return Err(refuse(format!(
            "Cannot restrict {} to the host user.",
            dir.display()
        )));
    }
    verify_dacl(dir, &[host_sid, "SY", "S-1-5-18"], true)
}

#[cfg(not(windows))]
pub fn restrict_to_host(_: &Path, _: &str) -> Result<()> {
    Ok(())
}

/// One entry of the staging tree that may be copied into the sandbox cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedEntry {
    pub relative: PathBuf,
    pub dir: bool,
}

/// cargo's own bookkeeping files (lock files and the global cache database): never copied.
const STAGING_TOP_FILES: [&str; 2] = [".package-cache", ".global-cache"];
const STAGING_REGISTRY_DIRS: [&str; 3] = ["cache", "index", "src"];

/// Scan the staging cargo home after the run: no links, no configuration or credentials,
/// nothing but `registry/{cache,index,src}` (plus cargo's own lock files, which are skipped).
pub fn scan_staging(staging: &Path) -> Result<Vec<StagedEntry>> {
    scan_staging_limited(staging, MAX_STAGED_BYTES, MAX_STAGED_FILES)
}

/// Staged downloads above these totals are refused (a runaway or hostile download).
const MAX_STAGED_BYTES: u64 = 4 << 30;
const MAX_STAGED_FILES: u64 = 200_000;

pub fn scan_staging_limited(
    staging: &Path,
    max_bytes: u64,
    max_files: u64,
) -> Result<Vec<StagedEntry>> {
    struct Totals {
        bytes: u64,
        files: u64,
    }
    fn walk(
        base: &Path,
        relative: &Path,
        out: &mut Vec<StagedEntry>,
        totals: &mut Totals,
        limits: (u64, u64),
    ) -> Result<()> {
        let mut entries: Vec<fs::DirEntry> = fs::read_dir(base.join(relative))?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let child = relative.join(&name);
            let shown = clean_text(&child.display().to_string());
            let meta = entry.metadata()?;
            if is_reparse(&meta) {
                return Err(refuse(format!(
                    "The download folder contains a link ({shown}); nothing was copied into the sandbox cache."
                )));
            }
            let depth = child.components().count();
            let top = depth == 1;
            let allowed = if top {
                (meta.is_dir() && name == "registry")
                    || (meta.is_file() && STAGING_TOP_FILES.iter().any(|f| name.starts_with(f)))
            } else if depth == 2 && relative == Path::new("registry") {
                (meta.is_dir() && STAGING_REGISTRY_DIRS.contains(&name.as_str()))
                    || (meta.is_file() && name == "CACHEDIR.TAG")
            } else {
                meta.is_dir() || meta.is_file()
            };
            if !allowed {
                let why = if top && CARGO_HOME_SETTINGS.contains(&name.as_str()) {
                    "cargo configuration or credentials"
                } else {
                    "unexpected entry"
                };
                return Err(refuse(format!(
                    "The download folder contains {why} ({shown}); nothing was copied into the sandbox cache."
                )));
            }
            if meta.is_dir() {
                out.push(StagedEntry {
                    relative: child.clone(),
                    dir: true,
                });
                walk(base, &child, out, totals, limits)?;
            } else if !top {
                totals.bytes = totals.bytes.saturating_add(meta.len());
                totals.files += 1;
                if totals.bytes > limits.0 || totals.files > limits.1 {
                    return Err(refuse(format!(
                        "The download folder is larger than allowed (more than {} MiB or {} files); nothing was copied into the sandbox cache.",
                        limits.0 >> 20,
                        limits.1
                    )));
                }
                out.push(StagedEntry {
                    relative: child,
                    dir: false,
                });
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    let mut totals = Totals { bytes: 0, files: 0 };
    walk(
        staging,
        Path::new(""),
        &mut out,
        &mut totals,
        (max_bytes, max_files),
    )?;
    Ok(out)
}

/// Copy the scanned entries into the sandbox cache file by file: directories are created
/// (never reused through a link), files are created fresh, links are never followed.
pub fn merge_into_cache(staging: &Path, cache: &Path, entries: &[StagedEntry]) -> Result<()> {
    let canonical_cache = fs::canonicalize(cache)?;
    for entry in entries {
        let dest = cache.join(&entry.relative);
        match fs::symlink_metadata(&dest) {
            Ok(meta) if is_reparse(&meta) => {
                return Err(refuse(format!(
                    "{} in the sandbox cache is a link; refusing to copy through it.",
                    dest.display()
                )));
            }
            Ok(meta) if entry.dir => {
                if !meta.is_dir() {
                    return Err(refuse(format!(
                        "{} in the sandbox cache is not a folder.",
                        dest.display()
                    )));
                }
            }
            Ok(meta) => {
                if !meta.is_file() {
                    return Err(refuse(format!(
                        "{} in the sandbox cache is not an ordinary file.",
                        dest.display()
                    )));
                }
                fs::remove_file(&dest)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if entry.dir {
                    fs::create_dir(&dest)?;
                }
            }
            Err(error) => return Err(error.into()),
        }
        if entry.dir {
            verify_dir_identity(&dest, &canonical_cache.join(&entry.relative))?;
        } else {
            let mut source = fs::File::open(staging.join(&entry.relative))?;
            let mut target = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)?;
            std::io::copy(&mut source, &mut target)?;
        }
    }
    Ok(())
}

/// Open the directory and compare the path the OS reports for the open handle with the
/// path we expect: a redirect that the metadata checks missed shows up here.
pub fn verify_dir_identity(dir: &Path, expected: &Path) -> Result<()> {
    #[cfg(windows)]
    let actual = {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
        let handle = fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS: open a directory
            .open(dir)?;
        let mut buffer = vec![0u16; 32_768];
        let length = unsafe {
            GetFinalPathNameByHandleW(
                handle.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                0,
            )
        } as usize;
        if length == 0 || length >= buffer.len() {
            return Err(refuse(format!(
                "Cannot determine the real location of {}.",
                dir.display()
            )));
        }
        PathBuf::from(String::from_utf16_lossy(&buffer[..length]))
    };
    #[cfg(not(windows))]
    let actual = fs::canonicalize(dir)?;
    if key_of(&actual) != key_of(expected) {
        return Err(refuse(format!(
            "{} in the sandbox cache resolves to {} instead of the expected place; nothing more was copied.",
            dir.display(),
            actual.display()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Plan, checks, execution
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct FetchPlan {
    pub workspace: PathBuf,
    pub private_temp: PathBuf,
    pub cargo_home: PathBuf,
    pub cargo_exe: PathBuf,
    /// Provisioned toolchain roots: cargo must be inside one (never a rustup proxy).
    pub toolchain_roots: Vec<PathBuf>,
    pub rustc: Option<PathBuf>,
    /// Where `fetch-receipt.json` goes (the provisioning folder); `None` skips the receipt.
    pub receipt_dir: Option<PathBuf>,
    /// SID of the host user: the only identity (besides SYSTEM) that may see the staging folder.
    pub host_sid: String,
    /// Folder that holds the temporary copy (the user's temp folder).
    pub temp_root: PathBuf,
    pub timeout: Duration,
    #[cfg(test)]
    pub skip_ancestor_check: bool,
}

impl FetchPlan {
    pub fn new(
        workspace: PathBuf,
        private_temp: PathBuf,
        cargo_exe: PathBuf,
        toolchain_roots: Vec<PathBuf>,
        rustc: Option<PathBuf>,
        receipt_dir: Option<PathBuf>,
        host_sid: String,
    ) -> Self {
        Self {
            cargo_home: private_temp.join("cargo"),
            workspace,
            private_temp,
            cargo_exe,
            toolchain_roots,
            rustc,
            receipt_dir,
            host_sid,
            temp_root: default_fetch_root(),
            timeout: FETCH_TIMEOUT,
            #[cfg(test)]
            skip_ancestor_check: false,
        }
    }
}

/// Everything verified before anything is changed.
#[derive(Clone, Debug)]
pub struct Checked {
    pub summary: LockSummary,
    /// Number of `Cargo.toml` files that would be copied.
    pub manifests: usize,
    /// Cargo settings or credentials found in the cache (must be removed first).
    pub home_settings: Vec<PathBuf>,
    /// The project has its own `.cargo` folder, which `fetch` deliberately ignores.
    pub project_cargo_settings: bool,
    pub cache: CacheStats,
}

/// The cargo binary must be the real toolchain binary inside a provisioned toolchain root,
/// not a rustup proxy (`~/.cargo/bin`) or anything else on the PATH.
pub fn verify_toolchain_cargo(exe: &Path, roots: &[PathBuf]) -> Result<()> {
    let components: Vec<_> = exe.components().collect();
    let in_cargo_bin = components.windows(2).any(|pair| {
        matches!((pair[0], pair[1]), (Component::Normal(a), Component::Normal(b))
            if is_dot_cargo(a) && b.eq_ignore_ascii_case("bin"))
    });
    let named = exe
        .file_stem()
        .is_some_and(|s| s.eq_ignore_ascii_case("cargo"));
    let meta = fs::symlink_metadata(exe).ok();
    if in_cargo_bin
        || !named
        || !roots.iter().any(|root| exe.starts_with(root))
        || !meta.is_some_and(|m| m.is_file() && !is_reparse(&m))
    {
        return Err(refuse(format!(
            "{} is not the cargo binary of the provisioned toolchain (rustup proxies are not used).",
            exe.display()
        )));
    }
    Ok(())
}

fn check_ancestors(plan: &FetchPlan) -> Result<()> {
    #[cfg(test)]
    if plan.skip_ancestor_check {
        return Ok(());
    }
    let found = cargo_discovery_in_ancestors(&plan.temp_root);
    if found.is_empty() {
        return Ok(());
    }
    Err(refuse(format!(
        "The fetch work folder {} has ancestors where cargo or rustup would pick up configuration, a toolchain file or a parent workspace:{}\nRemove or move those files (they apply to every folder below them) and run the command again.",
        plan.temp_root.display(),
        cap_list(found.iter().map(|p| p.display().to_string()).collect())
    )))
}

fn check_cache(plan: &FetchPlan) -> Result<Vec<PathBuf>> {
    verify_cargo_home(&plan.private_temp, &plan.cargo_home)?;
    let links = find_links(&plan.cargo_home, MAX_LISTED + 1);
    if !links.is_empty() {
        return Err(refuse(format!(
            "The sandbox cargo cache contains links, which could redirect downloads:{}\nRemove the cache with `ww data purge --kind sandbox-cargo-cache --all` (or `ww sandbox remove`) and run this command again.",
            cap_list(links.iter().map(|p| p.display().to_string()).collect())
        )));
    }
    Ok(cargo_home_settings(&plan.cargo_home))
}

/// Read-only validation of the cargo binary, the cache, the temp location, `Cargo.lock` and
/// the manifests.
pub fn check(plan: &FetchPlan) -> Result<Checked> {
    verify_toolchain_cargo(&plan.cargo_exe, &plan.toolchain_roots)?;
    let home_settings = check_cache(plan)?;
    check_ancestors(plan)?;
    let project = load_project(&plan.workspace)?;
    Ok(Checked {
        summary: project.summary,
        manifests: project.copy.manifests(),
        home_settings,
        project_cargo_settings: fs::symlink_metadata(plan.workspace.join(".cargo")).is_ok(),
        cache: cache_stats(&plan.cargo_home),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchReport {
    pub packages: usize,
    pub crates_downloaded: u64,
    pub cache: CacheStats,
    pub cache_path: PathBuf,
    /// Why the receipt could not be written, if it could not.
    pub receipt_note: Option<String>,
}

fn failure_message(outcome: &RunOutcome, timeout: Duration) -> String {
    let status = if outcome.timed_out {
        format!("timed out after {} minutes", timeout.as_secs() / 60)
    } else {
        outcome.exit_code.map_or("was stopped".to_owned(), |c| {
            format!("exited with code {c}")
        })
    };
    let mut message = format!("cargo fetch {status}.");
    if !outcome.tail.is_empty() {
        message.push_str(&format!("\nLast output:\n{}", outcome.tail));
    }
    if outcome.tail.contains("lock file needs to be updated") {
        message.push_str(
            "\nCargo.lock does not match the manifests. Update it yourself (for example `cargo generate-lockfile`), then run this command again.",
        );
    }
    message.push_str(
        "\nThe temporary folder was removed; nothing in the project or the sandbox cache changed.",
    );
    message
}

/// Fetch for real. The caller holds the provisioning's invocation lock. `remove_settings`
/// confirms deleting cargo settings found in the cache.
///
/// cargo never writes into the sandbox-writable cache: it fills a host-only staging folder,
/// which is scanned and then copied into the cache without following links.
pub fn execute(
    plan: &FetchPlan,
    remove_settings: bool,
    host_env: Vec<(String, String)>,
) -> Result<FetchReport> {
    verify_toolchain_cargo(&plan.cargo_exe, &plan.toolchain_roots)?;
    // Re-check what the sandbox account could have changed since `check`.
    check_cache(plan)?;
    check_ancestors(plan)?;
    for path in cargo_home_settings(&plan.cargo_home) {
        if !remove_settings {
            return Err(refuse(format!(
                "The sandbox cargo cache holds a cargo setting or credential file ({}). The sandbox could have written it; remove it (confirm when asked, or pass --yes) and run again.",
                path.display()
            )));
        }
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_file() || is_reparse(&meta) {
            return Err(refuse(format!(
                "{} is not an ordinary file; remove it yourself.",
                path.display()
            )));
        }
        fs::remove_file(&path)?;
    }
    fs::create_dir_all(&plan.cargo_home)?;
    verify_cargo_home(&plan.private_temp, &plan.cargo_home)?;
    // Read the project exactly once, now that the lock is held; these bytes are copied.
    let project = load_project(&plan.workspace)?;
    let before = cache_stats(&plan.cargo_home);
    // The fetch root is created and verified host-only by ww itself (never TEMP); stale
    // leftovers of crashed runs go. Each run gets its own protected folder below it.
    ensure_fetch_root(&plan.temp_root, &plan.host_sid)?;
    remove_stale(&plan.temp_root, STALE_AFTER);
    let temp = TempCopy::create(&plan.temp_root, &plan.host_sid)?;
    restrict_to_host(temp.path(), &plan.host_sid)?;
    let (workdir, home_dir, staging) = prepare_work_tree(temp.path(), &plan.host_sid)?;
    materialize(&project.copy, &workdir)?;
    let tool_dir = plan
        .cargo_exe
        .parent()
        .ok_or_else(|| refuse("The cargo executable has no folder."))?;
    let env = scrubbed_environment(
        host_env,
        &staging,
        tool_dir,
        plan.rustc.as_deref(),
        &home_dir,
    );
    let outcome = run_bounded(
        &plan.cargo_exe,
        &["fetch", "--locked", "--color", "never"],
        &workdir,
        &env,
        plan.timeout,
        OUTPUT_TAIL_BYTES,
    )
    .map_err(|e| {
        WorkerError::new(
            "fetch_failed",
            format!("Cannot start {}: {e}", plan.cargo_exe.display()),
        )
    })?;
    if !outcome.success {
        return Err(WorkerError::new(
            "fetch_failed",
            failure_message(&outcome, plan.timeout),
        ));
    }
    let entries = scan_staging(&staging)?;
    // The sandbox cannot run now (lock held), but verify the destination again anyway.
    if !check_cache(plan)?.is_empty() {
        return Err(refuse(
            "The sandbox cargo cache holds cargo settings; nothing was copied.",
        ));
    }
    merge_into_cache(&staging, &plan.cargo_home, &entries)?;
    temp.remove()?;
    let after = cache_stats(&plan.cargo_home);
    let mut report = FetchReport {
        packages: project.summary.packages,
        crates_downloaded: after.crates.saturating_sub(before.crates),
        cache: after,
        cache_path: plan.cargo_home.clone(),
        receipt_note: None,
    };
    if let Some(dir) = &plan.receipt_dir
        && let Err(error) = write_receipt(dir, &report, &project.summary, &plan.host_sid)
    {
        report.receipt_note = Some(error.message);
    }
    Ok(report)
}

/// Counts only: no names, versions, URLs or paths of dependencies.
pub fn receipt_json(report: &FetchReport, summary: &LockSummary, completed: &str) -> String {
    serde_json::json!({
        "version": 1,
        "completed_utc": completed,
        "packages": summary.packages,
        "crates_io_packages": summary.crates_io,
        "path_packages": summary.path,
        "crates_downloaded": report.crates_downloaded,
        "cache_files": report.cache.files,
        "cache_bytes": report.cache.bytes,
    })
    .to_string()
}

/// Write the receipt into the provisioning folder: it must be a plain folder that only the
/// host user, SYSTEM and administrators can use; the file is created new and renamed.
fn write_receipt(
    dir: &Path,
    report: &FetchReport,
    summary: &LockSummary,
    host_sid: &str,
) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if is_reparse(&meta) || !meta.is_dir() {
        return Err(refuse(format!(
            "Receipt not written: {} is a link or not a folder.",
            dir.display()
        )));
    }
    #[cfg(windows)]
    verify_dacl(
        dir,
        &[host_sid, "SY", "BA", "S-1-5-18", "S-1-5-32-544"],
        false,
    )
    .map_err(|e| refuse(format!("Receipt not written: {}", e.message)))?;
    #[cfg(not(windows))]
    let _ = host_sid;
    let completed = crate::cli_sandbox_setup::format_utc(std::time::SystemTime::now());
    let text = receipt_json(report, summary, &completed);
    let temporary = dir.join(format!(
        "{RECEIPT_FILE}.{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    let target = dir.join(RECEIPT_FILE);
    if let Ok(existing) = fs::symlink_metadata(&target)
        && (is_reparse(&existing) || !existing.is_file())
    {
        let _ = fs::remove_file(&temporary);
        return Err(refuse(
            "Receipt not written: the receipt path is not an ordinary file.",
        ));
    }
    fs::rename(&temporary, &target)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------

fn size(bytes: u64) -> String {
    crate::cli_sandbox_setup::human_size(bytes)
}

pub fn render_preview(plan: &FetchPlan, checked: &Checked) -> String {
    let s = &checked.summary;
    let mut out = String::from("werkWorker: load dependencies for the process sandbox\n\n");
    out.push_str(&format!("Project       {}\n", plan.workspace.display()));
    out.push_str(&format!(
        "Sandbox cache {} ({} in {} files)\n",
        plan.cargo_home.display(),
        size(checked.cache.bytes),
        checked.cache.files
    ));
    out.push_str(&format!("Cargo         {}\n", plan.cargo_exe.display()));
    let sources = format!("{} from crates.io, {} local", s.crates_io, s.path);
    out.push_str(&format!("Packages      {} ({sources})\n", s.packages));
    out.push_str(&format!(
        "Copies        Cargo.lock and {} Cargo.toml file(s) into a new temporary folder below {} (removed afterwards). No sources, build scripts or .cargo folders are copied.\n",
        checked.manifests,
        plan.temp_root.display()
    ));
    out.push_str("Runs          `cargo fetch --locked` as your user in that folder, with a cleaned environment and without running any project code. It writes to a host-only staging folder; the result is scanned and then copied into the sandbox cache.\n");
    out.push_str(&format!(
        "Network       {}\n",
        if s.crates_io > 0 {
            "index.crates.io, static.crates.io"
        } else {
            "none needed"
        }
    ));
    out.push_str("Sources       crates.io and path dependencies only (git dependencies are not supported yet)\n");
    if checked.project_cargo_settings {
        out.push_str("Note          The project has a .cargo folder; it is ignored here (never copied or read).\n");
    }
    for path in &checked.home_settings {
        out.push_str(&format!(
            "Found         {} in the sandbox cache: cargo settings or credentials there are not trusted. They are removed after you confirm.\n",
            path.display()
        ));
    }
    out
}

pub fn render_report(report: &FetchReport) -> String {
    let mut out = String::from("Dependencies loaded for the sandbox\n\n");
    out.push_str(&format!(
        "Downloaded    {} crate(s) ({} package(s) in Cargo.lock)\n",
        report.crates_downloaded, report.packages
    ));
    out.push_str(&format!(
        "Cache         {} ({} in {} files)\n",
        report.cache_path.display(),
        size(report.cache.bytes),
        report.cache.files
    ));
    if let Some(note) = &report.receipt_note {
        out.push_str(&format!("Note          {}\n", clean_text(note)));
    }
    out.push_str("Temporary copy removed.\nNext step: run the command again in the sandbox.\n");
    out
}

// ---------------------------------------------------------------------------------------
// Command (Windows)
// ---------------------------------------------------------------------------------------

#[cfg(not(windows))]
pub async fn fetch(_: &FetchArgs, _plain: bool) -> Result<()> {
    Err(WorkerError::new(
        "sandbox_setup_unsupported",
        "`ww sandbox fetch` exists only for the Windows process sandbox.",
    ))
}

#[cfg(windows)]
pub use windows::fetch;

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::cli_sandbox_setup::{confirm, windows::tree_manifest};
    use werk_worker::runtime::windows_provision::{self, Provisioning};

    fn plan_for(
        provisioning: &Provisioning,
        manifest_path: &Path,
        workspace: PathBuf,
    ) -> Result<FetchPlan> {
        let manifest = &provisioning.manifest;
        let env = &manifest.toolchain_environment;
        let cargo_home = env
            .get("CARGO_HOME")
            .map(PathBuf::from)
            .ok_or_else(|| refuse("The provisioning has no CARGO_HOME for the sandbox."))?;
        if cargo_home != manifest.private_temp.join("cargo") {
            return Err(refuse(
                "The provisioned CARGO_HOME is not {private temp}\\cargo.",
            ));
        }
        let cargo_exe = env
            .get("PATH")
            .into_iter()
            .flat_map(|p| p.split(';'))
            .map(|dir| Path::new(dir).join("cargo.exe"))
            .find(|exe| verify_toolchain_cargo(exe, &manifest.toolchain_roots).is_ok())
            .ok_or_else(|| {
                refuse("The provisioned toolchain has no cargo.exe; run `ww sandbox doctor`.")
            })?;
        Ok(FetchPlan::new(
            workspace,
            manifest.private_temp.clone(),
            cargo_exe,
            manifest.toolchain_roots.clone(),
            env.get("RUSTC").map(PathBuf::from),
            manifest_path.parent().map(Path::to_path_buf),
            manifest.host_sid.clone(),
        ))
    }

    fn run(args: &FetchArgs) -> Result<()> {
        let workspace = match &args.workspace {
            Some(dir) => dir.clone(),
            None => std::env::current_dir()?,
        };
        let workspace = std::path::absolute(&workspace).unwrap_or(workspace);
        let manifest_path = tree_manifest()?;
        // The existing launch verification decides whether this folder is the provisioned
        // workspace or a verified attachment.
        let provisioning = windows_provision::load(&manifest_path, &workspace).map_err(|e| {
            refuse(format!(
                "{} is not the sandbox workspace or a verified attached folder, or the sandbox is not usable: {}",
                workspace.display(),
                e.message
            ))
        })?;
        let plan = plan_for(
            &provisioning,
            &manifest_path,
            provisioning.workspace.clone(),
        )?;
        let checked = check(&plan)?;
        // Without a way to confirm, fail before the preview is printed.
        if !args.dry_run && checked.summary.external() > 0 {
            crate::cli_sandbox_setup::require_confirmation_path(args.yes)?;
        }
        print!("{}", render_preview(&plan, &checked));
        if args.dry_run {
            println!("\nDry run: nothing was downloaded or changed.");
            return Ok(());
        }
        if checked.summary.external() == 0 {
            println!("\nNothing to load: Cargo.lock lists no packages from crates.io.");
            return Ok(());
        }
        if !args.yes {
            println!();
            if !confirm("Load these dependencies into the sandbox cache now?")? {
                return Err(WorkerError::new(
                    "cancelled",
                    "Cancelled; nothing was changed.",
                ));
            }
        }
        // No sandbox run may use the cache while it is filled.
        provisioning.try_lock_invocation()?;
        // A crashed earlier run leaves a receipt; the cache is not touched until it is resolved.
        provisioning.require_confirmed_cleanup()?;
        let result = execute(&plan, true, std::env::vars().collect());
        // The work folder is empty again, whether the fetch worked or not.
        tidy_fetch_root(&plan.temp_root);
        let report = result?;
        println!("\n{}", render_report(&report));
        Ok(())
    }

    pub async fn fetch(args: &FetchArgs, _plain: bool) -> Result<()> {
        let args = args.clone();
        tokio::task::spawn_blocking(move || run(&args))
            .await
            .map_err(|e| WorkerError::new("internal", e.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRATES: &str = "registry+https://github.com/rust-lang/crates.io-index";

    fn write(root: &Path, relative: &str, text: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// A lock file: (name, dependency names, source).
    fn lock_pkgs(packages: &[(&str, &[&str], Option<&str>)]) -> String {
        let mut text = String::from("version = 4\n");
        for (name, deps, source) in packages {
            text.push_str(&format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n"
            ));
            if let Some(source) = source {
                text.push_str(&format!("source = \"{source}\"\n"));
            }
            if !deps.is_empty() {
                let list: Vec<String> = deps.iter().map(|d| format!("\"{d}\"")).collect();
                text.push_str(&format!("dependencies = [{}]\n", list.join(", ")));
            }
        }
        text
    }

    fn lock(sources: &[(&str, Option<&str>)]) -> String {
        let packages: Vec<(&str, &[&str], Option<&str>)> =
            sources.iter().map(|(n, s)| (*n, &[][..], *s)).collect();
        lock_pkgs(&packages)
    }

    fn fixture_lock() -> String {
        lock_pkgs(&[
            ("a", &["serde", "shared", "w"], None),
            ("one", &[], None),
            ("shared", &[], None),
            ("w", &[], None),
            ("serde", &[], Some(CRATES)),
        ])
    }

    fn junction(link: &Path, target: &Path) {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let native = |p: &Path| p.to_string_lossy().replace('/', "\\");
            let out = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(native(link))
                .arg(native(target))
                .creation_flags(0x0800_0000)
                .output()
                .unwrap();
            assert!(out.status.success(), "mklink failed");
        }
        #[cfg(not(windows))]
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    fn host_sid() -> String {
        #[cfg(windows)]
        {
            let out = std::process::Command::new("whoami")
                .args(["/user", "/fo", "csv", "/nh"])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.trim()
                .rsplit('"')
                .nth(1)
                .unwrap_or_default()
                .to_owned()
        }
        #[cfg(not(windows))]
        "S-1-0-0".to_owned()
    }

    /// A fake provisioned toolchain: returns (cargo path, root).
    fn fake_toolchain(base: &Path) -> (PathBuf, PathBuf) {
        let root = base.join("toolchain");
        fs::create_dir_all(root.join("bin")).unwrap();
        let exe = root.join("bin").join("cargo.exe");
        fs::write(&exe, "x").unwrap();
        (exe, root)
    }

    fn plan_in(project: &Path, private_temp: PathBuf, scratch: &Path) -> FetchPlan {
        let (exe, root) = fake_toolchain(scratch);
        let mut plan = FetchPlan::new(
            project.to_path_buf(),
            private_temp,
            exe,
            vec![root],
            None,
            None,
            host_sid(),
        );
        plan.temp_root = scratch.join("temp");
        fs::create_dir_all(&plan.temp_root).unwrap();
        // Like a real private temp folder: only the host user and SYSTEM.
        restrict_to_host(&plan.temp_root, &plan.host_sid).unwrap();
        plan.skip_ancestor_check = true;
        plan
    }

    #[test]
    fn lockfile_sources_are_validated() {
        let ok = lock(&[
            ("app", None),
            ("a", Some(CRATES)),
            ("b", Some("sparse+https://index.crates.io/")),
        ]);
        let summary = check_lockfile(&ok).unwrap();
        assert_eq!(
            (summary.packages, summary.crates_io, summary.path),
            (3, 2, 1)
        );
        for (source, reason) in [
            ("registry+https://my.registry/index", "alternative registry"),
            ("sparse+https://my.registry/index/", "alternative registry"),
            ("git+ssh://git@github.com/o/r", "ssh"),
            ("git+git@github.com:o/r", "ssh"),
            ("git+http://github.com/o/r", "plain http"),
            ("git+file:///c:/repo", "file URL"),
            ("git+https://gitlab.com/o/r", "git dependency"),
            (
                "git+https://github.com/o/r?branch=x#0123456789abcdef",
                "git dependency",
            ),
            ("file:///c:/x", "file URL"),
            ("path+file:///c:/x", "unsupported source"),
        ] {
            let message = check_lockfile(&lock(&[("bad", Some(source))]))
                .unwrap_err()
                .message;
            assert!(message.contains(source), "{message}");
            assert!(message.contains(reason), "{source}: {message}");
            assert!(message.contains("Nothing was downloaded"));
        }
        let message = check_lockfile(&lock(&[("g", Some("git+https://github.com/o/r"))]))
            .unwrap_err()
            .message;
        assert!(
            message.contains("not supported by `ww sandbox fetch` yet")
                && message.contains("vendor them or use path dependencies"),
            "{message}"
        );
        assert!(check_lockfile("not toml [").is_err());
        let unused = format!(
            "{}\n[[patch.unused]]\nname = \"z\"\nversion = \"1.0.0\"\nsource = \"git+ssh://h/r\"\n",
            lock(&[])
        );
        assert!(check_lockfile(&unused).is_err());
    }

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fixture_at(dir.path());
        dir
    }

    fn fixture_at(r: &Path) {
        write(
            r,
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\", \"tools/one\"]\nexclude = [\"crates/skip\"]\n\n[workspace.dependencies]\nshared = { path = \"vendor/shared\" }\n",
        );
        write(r, "Cargo.lock", &fixture_lock());
        write(
            r,
            "crates/a/Cargo.toml",
            "[package]\nname=\"a\"\nversion=\"0.1.0\"\n[dependencies]\nshared.workspace = true\nserde = \"1\"\n[target.'cfg(windows)'.dependencies]\nw = { path = \"../../deps/w\" }\n[[bin]]\nname = \"abin\"\n[[example]]\nname = \"ex\"\n[[test]]\nname = \"t\"\npath = \"tests/custom.rs\"\n",
        );
        write(r, "crates/a/build.rs", "fn main(){ SENTINEL_BUILD }");
        write(r, "crates/a/src/lib.rs", "SENTINEL_SOURCE");
        write(r, "crates/a/.cargo/config.toml", "SENTINEL_CONFIG");
        write(
            r,
            "crates/skip/Cargo.toml",
            "[package]\nname=\"skip\"\nversion=\"0.1.0\"\n",
        );
        write(r, "crates/notapackage/readme.txt", "x");
        write(
            r,
            "tools/one/Cargo.toml",
            "[package]\nname=\"one\"\nversion=\"0.1.0\"\n[lib]\npath = \"x/y.rs\"\n",
        );
        write(
            r,
            "vendor/shared/Cargo.toml",
            "[package]\nname=\"shared\"\nversion=\"0.1.0\"\n",
        );
        write(r, "vendor/shared/build.rs", "SENTINEL_BUILD");
        write(
            r,
            "deps/w/Cargo.toml",
            "[package]\nname=\"w\"\nversion=\"0.1.0\"\n",
        );
        write(
            r,
            "deps/unrelated/Cargo.toml",
            "[package]\nname=\"unrelated\"\nversion=\"0.1.0\"\n",
        );
        write(r, ".cargo/config.toml", "SENTINEL_ROOT_CONFIG");
        write(r, "src/main.rs", "SENTINEL_MAIN");
        write(r, ".env", "SECRET=1");
    }

    fn files_below(root: &Path) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(dir).unwrap().flatten() {
                if entry.path().is_dir() {
                    pending.push(entry.path());
                } else {
                    out.insert(
                        entry
                            .path()
                            .strip_prefix(root)
                            .unwrap()
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }
        out
    }

    #[test]
    fn copy_set_contains_only_manifests_lock_and_stubs_from_the_validated_bytes() {
        let project = fixture();
        let loaded = load_project(project.path()).unwrap();
        let plan = &loaded.copy;
        let dirs: Vec<String> = plan
            .dirs
            .iter()
            .map(|d| d.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(
            dirs,
            ["", "crates/a", "deps/w", "tools/one", "vendor/shared"],
            "root, matching members (not excluded, not non-packages), path dependencies"
        );
        // Read once: changes made after validation do not reach the copy.
        let original = fs::read(project.path().join("crates/a/Cargo.toml")).unwrap();
        write(
            project.path(),
            "crates/a/Cargo.toml",
            "[package]\nname=\"a\"\n[dependencies]\nevil = { git = \"https://x.example/e\" }\n",
        );
        write(project.path(), "Cargo.lock", "garbage");
        let dest = tempfile::tempdir().unwrap();
        materialize(plan, dest.path()).unwrap();
        assert_eq!(
            fs::read(dest.path().join("crates/a/Cargo.toml")).unwrap(),
            original
        );
        assert_eq!(
            fs::read_to_string(dest.path().join("Cargo.lock")).unwrap(),
            fixture_lock()
        );
        let copied = files_below(dest.path());
        let expected: BTreeSet<String> = [
            "Cargo.lock",
            "Cargo.toml",
            "crates/a/Cargo.toml",
            "crates/a/src/lib.rs",
            "crates/a/src/bin/abin.rs",
            "crates/a/examples/ex.rs",
            "deps/w/Cargo.toml",
            "deps/w/src/lib.rs",
            "tools/one/Cargo.toml",
            "vendor/shared/Cargo.toml",
            "vendor/shared/src/lib.rs",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(copied, expected);
        for name in &copied {
            let text = fs::read_to_string(dest.path().join(name)).unwrap();
            assert!(!text.contains("SENTINEL"), "{name}");
        }
        assert!(!copied.iter().any(|n| n.contains(".cargo")
            || n.contains("build.rs")
            || n.ends_with("main.rs")
            || n.contains(".env")));
    }

    #[test]
    fn manifest_paths_must_stay_inside_and_never_name_dot_cargo() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "Cargo.lock", &lock(&[("a", None)]));
        let head = "[package]\nname=\"a\"\nversion=\"0.1.0\"\n";
        write(
            r,
            "Cargo.toml",
            &format!("{head}[dependencies]\nx = {{ path = \"../outside\" }}\n"),
        );
        let message = load_project(r).unwrap_err().message;
        assert!(message.contains("leaves the workspace"), "{message}");
        write(
            r,
            "Cargo.toml",
            &format!("{head}[dependencies]\nx = {{ path = \"C:/abs\" }}\n"),
        );
        assert!(load_project(r).is_err());
        write(
            r,
            "Cargo.toml",
            &format!("{head}[dependencies]\nx = {{ path = \".cargo/x\" }}\n"),
        );
        assert!(
            load_project(r)
                .unwrap_err()
                .message
                .contains("never copied")
        );
        // package.workspace must point inside the copy.
        write(
            r,
            "Cargo.toml",
            &format!("{head}workspace = \"../elsewhere\"\n"),
        );
        let message = load_project(r).unwrap_err().message;
        assert!(
            message.contains("package.workspace") && message.contains("leaves the workspace"),
            "{message}"
        );
        write(r, "Cargo.toml", "[workspace]\nmembers = [\"m[1]\"]\n");
        assert!(load_project(r).unwrap_err().message.contains("glob"));
        write(r, "Cargo.toml", "[workspace]\nmembers = [\"missing\"]\n");
        assert!(load_project(r).is_err());
        write(r, "Cargo.toml", "this is = not toml [");
        assert!(load_project(r).is_err());
        fs::remove_file(r.join("Cargo.toml")).unwrap();
        assert!(load_project(r).is_err());
        fs::remove_file(r.join("Cargo.lock")).unwrap();
        assert!(
            read_lockfile(r)
                .unwrap_err()
                .message
                .contains("Cargo.lock is required")
        );
    }

    #[test]
    fn git_and_registry_dependencies_in_any_manifest_form_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(
            r,
            "Cargo.lock",
            &lock_pkgs(&[("a", &["foo"], None), ("foo", &[], None)]),
        );
        write(
            r,
            "foo/Cargo.toml",
            "[package]\nname=\"foo\"\nversion=\"0.1.0\"\n",
        );
        let head = "[package]\nname=\"a\"\nversion=\"0.1.0\"\n";
        for (extra, needle) in [
            (
                "[dependencies]\nfoo = { path = \"foo\", git = \"https://github.com/o/foo\" }\n",
                "`git`",
            ),
            (
                "[dependencies.foo]\npath = \"foo\"\ngit = \"https://github.com/o/foo\"\n",
                "`git`",
            ),
            (
                "[dependencies]\nfoo = { path = \"foo\", registry = \"alt\" }\n",
                "`registry`",
            ),
            (
                "[dependencies]\nfoo = { path = \"foo\", registry-index = \"https://x/\" }\n",
                "`registry-index`",
            ),
            (
                "[dev-dependencies]\nfoo = { path = \"foo\", git = \"https://github.com/o/foo\" }\n",
                "dev-dependencies",
            ),
            (
                "[build-dependencies]\nfoo = { path = \"foo\", git = \"https://github.com/o/foo\" }\n",
                "build-dependencies",
            ),
            (
                "[target.'cfg(unix)'.dependencies]\nfoo = { path = \"foo\", git = \"https://github.com/o/foo\" }\n",
                "`git`",
            ),
            (
                "[dependencies]\nrenamed = { package = \"foo\", path = \"foo\", git = \"https://github.com/o/foo\" }\n",
                "`renamed`",
            ),
            (
                "[workspace]\n[workspace.dependencies]\nfoo = { path = \"foo\", git = \"https://github.com/o/foo\" }\n",
                "workspace.dependencies",
            ),
            (
                "[dependencies]\nfoo = { path = \"foo\" }\n[patch.crates-io]\nfoo = { git = \"https://github.com/o/foo\" }\n",
                "patch",
            ),
            (
                "[dependencies]\nfoo = { path = \"foo\" }\n[patch.\"https://github.com/o/bar\"]\nfoo = { path = \"foo\" }\n",
                "not crates.io",
            ),
            (
                "[dependencies]\nfoo = { path = \"foo\" }\n[patch.crates-io]\nfoo = { registry = \"alt\", version = \"1\" }\n",
                "`registry`",
            ),
            (
                "[dependencies]\nfoo = { path = \"foo\" }\n[replace]\n\"foo:1.0.0\" = { git = \"https://evil.example/foo\" }\n",
                "replace",
            ),
        ] {
            write(r, "Cargo.toml", &format!("{head}{extra}"));
            let message = load_project(r).unwrap_err().message;
            assert!(message.contains(needle), "{extra}: {message}");
            assert!(message.contains("Nothing was downloaded"), "{message}");
        }
        // Path patches on crates.io are fine.
        write(
            r,
            "Cargo.toml",
            &format!(
                "{head}[dependencies]\nfoo = {{ path = \"foo\" }}\n[patch.crates-io]\nfoo = {{ path = \"foo\" }}\n"
            ),
        );
        assert!(load_project(r).is_ok());
    }

    #[test]
    fn lock_and_manifests_must_agree() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let manifest = "[package]\nname=\"a\"\nversion=\"0.1.0\"\n[dependencies]\nserde = \"1\"\nopt = { version = \"1\", optional = true }\n[dev-dependencies]\ntempfile = \"3\"\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n";
        write(r, "Cargo.toml", manifest);
        let serde = ("serde", &[][..], Some(CRATES));
        let all = lock_pkgs(&[
            (
                "a",
                &[
                    "libc",
                    "serde",
                    "tempfile 3.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
                ],
                None,
            ),
            serde,
        ]);
        write(r, "Cargo.lock", &all);
        assert!(
            load_project(r).is_ok(),
            "complete lock (optional dep may be absent)"
        );
        // A dependency added to the manifest but not to the lock.
        let missing = lock_pkgs(&[("a", &["serde"], None), serde]);
        write(r, "Cargo.lock", &missing);
        let message = load_project(r).unwrap_err().message;
        assert!(
            message.contains("missing from Cargo.lock: libc"),
            "{message}"
        );
        assert!(
            message.contains("`cargo fetch --locked` would have to resolve"),
            "{message}"
        );
        // A dependency removed from the manifest but still in the lock.
        let extra = lock_pkgs(&[("a", &["libc", "serde", "tempfile", "gone"], None), serde]);
        write(r, "Cargo.lock", &extra);
        let message = load_project(r).unwrap_err().message;
        assert!(message.contains("no longer declares: gone"), "{message}");
        // A package without a lock entry.
        write(r, "Cargo.lock", &lock_pkgs(&[serde]));
        assert!(
            load_project(r)
                .unwrap_err()
                .message
                .contains("no entry in Cargo.lock")
        );
        // Renamed dependencies count under their real package name.
        write(
            r,
            "Cargo.toml",
            "[package]\nname=\"a\"\nversion=\"0.1.0\"\n[dependencies]\nalias = { package = \"serde\", version = \"1\" }\n",
        );
        write(
            r,
            "Cargo.lock",
            &lock_pkgs(&[("a", &["serde"], None), serde]),
        );
        assert!(load_project(r).is_ok());
    }

    #[test]
    fn ancestor_cargo_and_toolchain_configuration_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("a/b/c");
        fs::create_dir_all(&deep).unwrap();
        let in_scope = |found: Vec<PathBuf>| {
            found
                .into_iter()
                .filter(|p| p.starts_with(dir.path()))
                .count()
        };
        assert_eq!(in_scope(cargo_discovery_in_ancestors(&deep)), 0);
        write(dir.path(), "a/.cargo/config.toml", "x");
        assert_eq!(in_scope(cargo_discovery_in_ancestors(&deep)), 1);
        write(dir.path(), "a/b/.cargo/config", "x");
        write(dir.path(), "Cargo.toml", "[workspace]");
        assert_eq!(in_scope(cargo_discovery_in_ancestors(&deep)), 3);
        write(dir.path(), "a/rust-toolchain", "stable");
        write(dir.path(), "a/b/rust-toolchain.toml", "[toolchain]");
        assert_eq!(in_scope(cargo_discovery_in_ancestors(&deep)), 5);
    }

    #[test]
    fn cargo_must_be_the_provisioned_toolchain_binary() {
        let dir = tempfile::tempdir().unwrap();
        let (exe, root) = fake_toolchain(dir.path());
        assert!(verify_toolchain_cargo(&exe, std::slice::from_ref(&root)).is_ok());
        // Not inside a provisioned root.
        assert!(verify_toolchain_cargo(&exe, &[dir.path().join("other")]).is_err());
        // A rustup proxy location, even when under a root.
        let proxy = dir.path().join("home/.cargo/bin");
        fs::create_dir_all(&proxy).unwrap();
        fs::write(proxy.join("cargo.exe"), "x").unwrap();
        assert!(
            verify_toolchain_cargo(&proxy.join("cargo.exe"), &[dir.path().to_path_buf()]).is_err()
        );
        // Wrong name, missing file.
        fs::write(root.join("bin/rustc.exe"), "x").unwrap();
        assert!(
            verify_toolchain_cargo(&root.join("bin/rustc.exe"), std::slice::from_ref(&root))
                .is_err()
        );
        assert!(verify_toolchain_cargo(&root.join("bin/nothing.exe"), &[root]).is_err());
    }

    #[test]
    fn cargo_home_settings_and_links_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("cargo");
        fs::create_dir_all(home.join("registry")).unwrap();
        assert!(cargo_home_settings(&home).is_empty());
        for name in ["config.toml", "config", "credentials.toml", "credentials"] {
            write(&home, name, "x");
        }
        assert_eq!(cargo_home_settings(&home).len(), 4);
        assert!(find_links(&home, 5).is_empty());
    }

    #[test]
    fn environment_is_scrubbed() {
        let host = [
            ("PATH", r"C:\Users\me\.cargo\bin"),
            ("CARGO_HOME", r"C:\Users\me\.cargo"),
            ("CARGO_NET_OFFLINE", "true"),
            ("CARGO_REGISTRIES_X_TOKEN", "secret"),
            ("RUSTFLAGS", "-Z evil"),
            ("RUSTC_WRAPPER", "sccache"),
            ("RUSTC", "other"),
            ("GIT_SSH_COMMAND", "x"),
            ("SystemRoot", r"C:\Windows"),
            ("https_proxy", "http://proxy:8080"),
            ("TEMP", r"C:\t"),
            ("APPDATA", r"C:\a"),
            ("PROGRAMDATA", r"C:\pd"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()));
        let env: BTreeMap<String, String> = scrubbed_environment(
            host,
            Path::new(r"C:\staging\cargo-home"),
            Path::new(r"C:\tc\bin"),
            Some(Path::new(r"C:\tc\bin\rustc.exe")),
            Path::new(r"C:\tmp\home"),
        )
        .into_iter()
        .collect();
        assert_eq!(env["CARGO_HOME"], r"C:\staging\cargo-home");
        assert_eq!(env["CARGO_NET_GIT_FETCH_WITH_CLI"], "false");
        assert_eq!(env["GIT_TERMINAL_PROMPT"], "0");
        assert_eq!(env["RUSTC"], r"C:\tc\bin\rustc.exe");
        assert_eq!(env["PATH"], r"C:\tc\bin;C:\Windows\System32;C:\Windows");
        for name in [
            "HOME",
            "USERPROFILE",
            "PROGRAMDATA",
            "ALLUSERSPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
        ] {
            assert_eq!(env[name], r"C:\tmp\home", "{name}");
        }
        assert_eq!(env["https_proxy"], "http://proxy:8080");
        assert!(!env.contains_key("CARGO_NET_OFFLINE"));
        assert!(!env.contains_key("CARGO_REGISTRIES_X_TOKEN"));
        assert!(!env.contains_key("RUSTFLAGS") && !env.contains_key("RUSTC_WRAPPER"));
        assert!(!env.contains_key("GIT_SSH_COMMAND"));
        let cargo: Vec<_> = env.keys().filter(|k| k.starts_with("CARGO_")).collect();
        assert_eq!(
            cargo,
            [
                "CARGO_HOME",
                "CARGO_NET_GIT_FETCH_WITH_CLI",
                "CARGO_TERM_COLOR",
                "CARGO_TERM_PROGRESS_WHEN"
            ]
        );
    }

    #[test]
    fn display_text_loses_format_and_control_characters() {
        let hostile = "ok\u{202E}gnp.exe\u{2066}x\u{200B}y\u{FEFF}\u{7}z\u{E0041}\nline";
        assert_eq!(clean_text(hostile), "okgnp.exexy z\nline");
        let listed = cap_list(vec!["a\u{202E}b".to_owned()]);
        assert_eq!(listed, "\n  - ab");
    }

    #[test]
    fn empty_default_fetch_root_and_parent_are_tidied_but_nothing_else() {
        let base = tempfile::tempdir().unwrap();
        let parent = base.path().join("werkWorker");
        let root = parent.join("fetch");
        fs::create_dir_all(&root).unwrap();
        // Content in the root: untouched.
        fs::create_dir(root.join("ww-fetch-x")).unwrap();
        tidy_fetch_root(&root);
        assert!(root.join("ww-fetch-x").is_dir());
        fs::remove_dir(root.join("ww-fetch-x")).unwrap();
        // A sibling in the parent: only the root goes.
        fs::create_dir(parent.join("sandbox")).unwrap();
        tidy_fetch_root(&root);
        assert!(!root.exists() && parent.join("sandbox").is_dir());
        // Empty root and parent both go.
        fs::remove_dir(parent.join("sandbox")).unwrap();
        fs::create_dir(&root).unwrap();
        tidy_fetch_root(&root);
        assert!(!parent.exists());
        // Any other folder name is never removed.
        let other = base.path().join("temp");
        fs::create_dir(&other).unwrap();
        tidy_fetch_root(&other);
        assert!(other.is_dir());
    }

    #[test]
    fn dry_run_text_names_the_plan() {
        let project = fixture();
        let sandbox = tempfile::tempdir().unwrap();
        let temp = sandbox.path().join("Temp");
        fs::create_dir_all(temp.join("cargo")).unwrap();
        write(&temp, "cargo/config.toml", "x");
        let scratch = tempfile::tempdir().unwrap();
        let plan = plan_in(project.path(), temp, scratch.path());
        let checked = check(&plan).unwrap();
        let text = render_preview(&plan, &checked);
        for needle in [
            "5 (1 from crates.io, 4 local)",
            "Cargo.lock and 5 Cargo.toml file(s)",
            "No sources, build scripts or .cargo folders are copied",
            "cargo fetch --locked",
            "host-only staging folder",
            "index.crates.io, static.crates.io",
            "git dependencies are not supported yet",
            "The project has a .cargo folder",
            "config.toml in the sandbox cache",
        ] {
            assert!(text.contains(needle), "{needle}\n{text}");
        }
        assert!(project.path().join("crates/a/build.rs").exists());
        assert_eq!(
            fs::read_dir(&plan.temp_root).unwrap().count(),
            0,
            "no temp folder"
        );
    }

    #[test]
    fn check_refuses_a_temp_folder_below_cargo_or_toolchain_files() {
        let project = fixture();
        let sandbox = tempfile::tempdir().unwrap();
        let temp = sandbox.path().join("Temp");
        fs::create_dir_all(&temp).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        for file in [
            ".cargo/config.toml",
            "rust-toolchain.toml",
            "rust-toolchain",
        ] {
            let base = tempfile::tempdir().unwrap();
            write(base.path(), file, "x");
            let mut plan = plan_in(project.path(), temp.clone(), scratch.path());
            plan.skip_ancestor_check = false;
            plan.temp_root = base.path().join("tmp");
            let error = check(&plan).unwrap_err();
            assert_eq!(error.code, "fetch_refused");
            assert!(
                error.message.contains(file.rsplit('/').next().unwrap())
                    && error.message.contains("has ancestors"),
                "{}",
                error.message
            );
            assert!(!plan.temp_root.exists(), "nothing created");
        }
    }

    #[test]
    fn cache_location_is_verified() {
        let dir = tempfile::tempdir().unwrap();
        let temp = dir.path().join("Temp");
        fs::create_dir_all(&temp).unwrap();
        assert!(verify_cargo_home(&temp, &temp.join("cargo")).is_ok());
        assert!(verify_cargo_home(&temp, &dir.path().join("cargo")).is_err());
        assert!(verify_cargo_home(&temp, &temp.join("other")).is_err());
        assert!(
            verify_cargo_home(
                &dir.path().join("missing"),
                &dir.path().join("missing/cargo")
            )
            .is_err()
        );
        fs::create_dir(temp.join("cargo")).unwrap();
        assert!(verify_cargo_home(&temp, &temp.join("cargo")).is_ok());
        fs::remove_dir(temp.join("cargo")).unwrap();
        write(&temp, "cargo", "a file");
        assert!(verify_cargo_home(&temp, &temp.join("cargo")).is_err());
    }

    #[test]
    fn a_link_anywhere_above_the_cache_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir_all(real.join("pkg/AC/Temp/cargo")).unwrap();
        fs::create_dir_all(dir.path().join("profile/AppData/Local")).unwrap();
        let packages = dir.path().join("profile/AppData/Local/Packages");
        junction(&packages, &real);
        let temp = packages.join("pkg/AC/Temp");
        let error = verify_cargo_home(&temp, &temp.join("cargo")).unwrap_err();
        assert!(error.message.contains("is a link"), "{}", error.message);
        // The profile root itself counts too.
        let other = dir.path().join("other");
        fs::create_dir_all(other.join("AppData/Local/Packages/pkg/AC/Temp/cargo")).unwrap();
        let root_link = dir.path().join("rootlink");
        junction(&root_link, &other);
        let temp = root_link.join("AppData/Local/Packages/pkg/AC/Temp");
        assert!(verify_cargo_home(&temp, &temp.join("cargo")).is_err());
        // Remove the junctions first so cleanup never follows them.
        let _ = fs::remove_dir(&packages);
        let _ = fs::remove_dir(&root_link);
    }

    #[cfg(windows)]
    #[test]
    fn the_fetch_root_is_created_host_only_and_repaired_when_it_drifts() {
        let dir = tempfile::tempdir().unwrap();
        let sid = host_sid();
        let root = dir.path().join("werkWorker/fetch");
        ensure_fetch_root(&root, &sid).unwrap();
        let (protected, trustees) = dacl_principals(&root).unwrap();
        assert!(protected);
        assert!(
            trustees.iter().all(|t| *t == sid || t == "SY"),
            "{trustees:?}"
        );
        // The work folders below inherit host-only access.
        let temp = TempCopy::create(&root, &sid).unwrap();
        restrict_to_host(temp.path(), &sid).unwrap();
        let (ws, ..) =
            prepare_work_tree(temp.path(), &sid).unwrap_or_else(|e| panic!("{}", e.message));
        assert!(
            dacl_principals(&ws)
                .unwrap()
                .1
                .iter()
                .all(|t| *t == sid || t == "SY")
        );
        drop(temp);
        // A drifted access list (someone else got write access) is repaired by re-creating it.
        write(&root, "ww-fetch-old/file", "x");
        let status = std::process::Command::new(icacls_exe())
            .arg(&root)
            .args(["/grant", "*S-1-5-11:(OI)(CI)M"])
            .output()
            .unwrap();
        assert!(status.status.success());
        assert!(verify_dacl(&root, &[sid.as_str(), "SY"], true).is_err());
        ensure_fetch_root(&root, &sid).unwrap();
        assert!(verify_dacl(&root, &[sid.as_str(), "SY"], true).is_ok());
        assert!(!root.join("ww-fetch-old").exists());
        // A link in its place is unlinked, never followed.
        let target = tempfile::tempdir().unwrap();
        write(target.path(), "keep.txt", "x");
        let link_root = dir.path().join("linked");
        junction(&link_root, target.path());
        ensure_fetch_root(&link_root, &sid).unwrap();
        assert!(target.path().join("keep.txt").exists());
        assert!(!is_reparse(&fs::symlink_metadata(&link_root).unwrap()));
        assert!(verify_dacl(&link_root, &[sid.as_str(), "SY"], true).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn the_owner_of_work_folders_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let sid = host_sid();
        let private = dir.path().join("private");
        create_private_dir(&private, &sid).unwrap();
        assert_eq!(owner_sid(&private).unwrap(), sid);
        assert!(verify_owner(&private, &sid).is_ok());
        // An owner that is neither the expected host user nor SYSTEM is a mismatch.
        assert!(verify_owner(&private, "S-1-5-18").is_err());
        assert!(verify_owner(&private, "S-1-1-0").is_err());
        // Something owned by Administrators or another account is refused: the system folder
        // C:\Windows is owned by TrustedInstaller.
        let windows = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap();
        assert!(verify_owner(&windows, &sid).is_err());
        assert!(owner_sid(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn stale_work_folders_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "ww-fetch-aaa/x/y.txt", "x");
        write(dir.path(), "ww-fetch-bbb/z.txt", "x");
        write(dir.path(), "unrelated/keep.txt", "x");
        // Nothing is older than a day: nothing goes.
        assert_eq!(remove_stale(dir.path(), STALE_AFTER), 0);
        assert!(dir.path().join("ww-fetch-aaa").exists());
        // With no age limit every `ww-fetch-*` folder goes, other entries stay.
        assert_eq!(remove_stale(dir.path(), Duration::ZERO), 2);
        assert!(!dir.path().join("ww-fetch-aaa").exists());
        assert!(!dir.path().join("ww-fetch-bbb").exists());
        assert!(dir.path().join("unrelated/keep.txt").exists());
    }

    #[cfg(windows)]
    #[test]
    fn the_private_root_and_every_working_folder_are_host_only() {
        let dir = tempfile::tempdir().unwrap();
        let sid = host_sid();
        let temp = TempCopy::create(dir.path(), &sid).unwrap();
        restrict_to_host(temp.path(), &sid).unwrap();
        let (ws, home, staging) = prepare_work_tree(temp.path(), &sid).unwrap();
        for folder in [temp.path(), ws.as_path(), home.as_path(), staging.as_path()] {
            let (_, trustees) = dacl_principals(folder).unwrap();
            assert!(
                trustees
                    .iter()
                    .all(|t| *t == sid || t == "SY" || t == "S-1-5-18"),
                "{}: {trustees:?}",
                folder.display()
            );
        }
        assert!(dacl_principals(temp.path()).unwrap().0, "root is protected");
        // A folder that inherited foreign entries is refused.
        let open = dir.path().join("open");
        fs::create_dir(&open).unwrap();
        let _ = std::process::Command::new(icacls_exe())
            .arg(&open)
            .args(["/grant", "*S-1-5-11:(OI)(CI)M"])
            .output();
        assert!(verify_dacl(&open, &[sid.as_str(), "SY"], false).is_err());
    }

    #[test]
    fn staged_size_and_count_are_capped() {
        let staging = tempfile::tempdir().unwrap();
        write(staging.path(), "registry/cache/idx/a.crate", "0123456789");
        write(staging.path(), "registry/cache/idx/b.crate", "0123456789");
        assert!(scan_staging_limited(staging.path(), 100, 10).is_ok());
        let by_bytes = scan_staging_limited(staging.path(), 15, 10).unwrap_err();
        assert!(
            by_bytes.message.contains("larger than allowed"),
            "{}",
            by_bytes.message
        );
        let by_files = scan_staging_limited(staging.path(), 100, 1).unwrap_err();
        assert!(by_files.message.contains("larger than allowed"));
    }

    #[test]
    fn directory_identity_is_compared_with_the_handle_path() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(base.join("a/b")).unwrap();
        fs::create_dir(base.join("other")).unwrap();
        assert!(verify_dir_identity(&base.join("a/b"), &base.join("a/b")).is_ok());
        let error = verify_dir_identity(&base.join("a/b"), &base.join("other")).unwrap_err();
        assert!(
            error.message.contains("instead of the expected place"),
            "{}",
            error.message
        );
        // A junction resolves to its target, which differs from the path used to reach it.
        junction(&base.join("link"), &base.join("other"));
        assert!(verify_dir_identity(&base.join("link"), &base.join("link")).is_err());
        let _ = fs::remove_dir(base.join("link"));
    }

    #[test]
    fn sddl_trustees_are_parsed() {
        let sddl =
            "\nname\n D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)S:(ML;OICI;NW;;;LW)\n";
        let (protected, trustees) = parse_dacl(sddl).unwrap();
        assert!(protected);
        assert_eq!(trustees, ["SY", "S-1-5-21-1-2-3-1001"]);
        let (protected, trustees) = parse_dacl("D:AI(A;OICIID;FA;;;BA)").unwrap();
        assert!(!protected);
        assert_eq!(trustees, ["BA"]);
        assert!(parse_dacl("no acl").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn staging_is_restricted_to_the_host_user_and_system() {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("cargo-home");
        fs::create_dir(&staging).unwrap();
        let sid = host_sid();
        restrict_to_host(&staging, &sid).unwrap();
        let (protected, mut trustees) = dacl_principals(&staging).unwrap();
        trustees.sort();
        trustees.dedup();
        assert!(protected, "no inherited entries");
        assert!(trustees.contains(&sid));
        assert!(
            trustees
                .iter()
                .all(|t| *t == sid || t == "SY" || t == "S-1-5-18"),
            "{trustees:?}"
        );
        // Files created inside inherit the same restriction (no sandbox identity).
        write(&staging, "registry/x.txt", "x");
        assert!(
            dacl_principals(&staging.join("registry"))
                .unwrap()
                .1
                .iter()
                .all(|t| *t == sid || t == "SY")
        );
        // A folder that keeps the inherited entries is not host-only.
        let open = dir.path().join("open");
        fs::create_dir(&open).unwrap();
        assert!(verify_dacl(&open, &[sid.as_str(), "SY"], true).is_err());
        // The scratch file of the check is gone.
        assert_eq!(fs::read_dir(&staging).unwrap().count(), 1);
    }

    #[test]
    fn staging_is_scanned_and_merged_without_following_links() {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        write(&staging, "registry/cache/idx/a-1.0.0.crate", "crate");
        write(&staging, "registry/index/idx/.cache/a", "index");
        write(&staging, "registry/src/idx/a-1.0.0/Cargo.toml", "[package]");
        write(&staging, ".package-cache", "lock");
        let entries = scan_staging(&staging).unwrap();
        assert!(
            entries
                .iter()
                .all(|e| !e.relative.ends_with(".package-cache"))
        );
        assert!(
            entries
                .iter()
                .any(|e| e.dir && e.relative.ends_with("registry"))
        );
        assert_eq!(entries.iter().filter(|e| !e.dir).count(), 3);
        let cache = dir.path().join("cache");
        fs::create_dir(&cache).unwrap();
        merge_into_cache(&staging, &cache, &entries).unwrap();
        assert_eq!(files_below(&cache).len(), 3);
        // Merging again replaces files in place.
        write(&staging, "registry/cache/idx/a-1.0.0.crate", "newer");
        merge_into_cache(&staging, &cache, &scan_staging(&staging).unwrap()).unwrap();
        assert_eq!(
            fs::read_to_string(cache.join("registry/cache/idx/a-1.0.0.crate")).unwrap(),
            "newer"
        );

        // Planted configuration, credentials, unexpected entries: refused.
        for (path, needle) in [
            ("config.toml", "cargo configuration or credentials"),
            ("credentials.toml", "cargo configuration or credentials"),
            ("config", "cargo configuration or credentials"),
            ("git/db/x", "unexpected entry"),
            ("bin/tool.exe", "unexpected entry"),
            ("registry/config.toml", "unexpected entry"),
            ("registry/other/x", "unexpected entry"),
        ] {
            let bad = tempfile::tempdir().unwrap();
            write(bad.path(), "registry/cache/idx/a.crate", "c");
            write(bad.path(), path, "x");
            let message = scan_staging(bad.path()).unwrap_err().message;
            assert!(message.contains(needle), "{path}: {message}");
        }
        // A link in staging.
        let bad = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        write(bad.path(), "registry/cache/idx/a.crate", "c");
        junction(&bad.path().join("registry/src"), outside.path());
        assert!(
            scan_staging(bad.path())
                .unwrap_err()
                .message
                .contains("contains a link")
        );
        let _ = fs::remove_dir(bad.path().join("registry/src"));

        // A link planted in the destination: nothing is written through it.
        let dest = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        fs::create_dir_all(dest.path().join("registry")).unwrap();
        junction(&dest.path().join("registry/cache"), elsewhere.path());
        let error = merge_into_cache(&staging, dest.path(), &entries).unwrap_err();
        assert!(error.message.contains("is a link"), "{}", error.message);
        assert_eq!(fs::read_dir(elsewhere.path()).unwrap().count(), 0);
        let _ = fs::remove_dir(dest.path().join("registry/cache"));
        // A file link or a folder where a file belongs is refused as well.
        let dest = tempfile::tempdir().unwrap();
        fs::create_dir_all(dest.path().join("registry/cache/idx/a-1.0.0.crate")).unwrap();
        assert!(merge_into_cache(&staging, dest.path(), &entries).is_err());
    }

    #[test]
    fn receipt_is_content_free_and_created_new() {
        let report = FetchReport {
            packages: 3,
            crates_downloaded: 2,
            cache: CacheStats {
                crates: 2,
                git_sources: 0,
                files: 9,
                bytes: 99,
            },
            cache_path: PathBuf::from(r"C:\secret\cargo"),
            receipt_note: None,
        };
        let summary = LockSummary {
            packages: 3,
            crates_io: 2,
            path: 1,
        };
        let text = receipt_json(&report, &summary, "2026-11-23 10:00");
        assert!(!text.contains("secret") && !text.contains("github"));
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["crates_downloaded"], 2);
        assert_eq!(value["cache_bytes"], 99);
        let dir = tempfile::tempdir().unwrap();
        // A receipt folder that is a link is refused (reported, never followed).
        let target = tempfile::tempdir().unwrap();
        let link = dir.path().join("runtime");
        junction(&link, target.path());
        let error = write_receipt(&link, &report, &summary, &host_sid()).unwrap_err();
        assert!(
            error.message.contains("Receipt not written"),
            "{}",
            error.message
        );
        assert_eq!(fs::read_dir(target.path()).unwrap().count(), 0);
        let _ = fs::remove_dir(&link);
        // A receipt path that is a folder is refused; an ordinary one is replaced.
        let folder = dir.path().join("rt2");
        fs::create_dir(&folder).unwrap();
        restrict_to_host(&folder, &host_sid()).unwrap();
        fs::create_dir(folder.join(RECEIPT_FILE)).unwrap();
        assert!(write_receipt(&folder, &report, &summary, &host_sid()).is_err());
        assert_eq!(
            fs::read_dir(&folder).unwrap().count(),
            1,
            "no temporary file left"
        );
        fs::remove_dir(folder.join(RECEIPT_FILE)).unwrap();
        write_receipt(&folder, &report, &summary, &host_sid()).unwrap();
        assert!(folder.join(RECEIPT_FILE).is_file());
        write_receipt(&folder, &report, &summary, &host_sid()).unwrap();
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    }

    /// Manual smoke against crates.io (needs the network): `WW_FETCH_SMOKE_CARGO=<real cargo.exe>
    /// cargo test --bin werk-worker real_cargo_smoke -- --ignored --nocapture`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn real_cargo_smoke() {
        let cargo = PathBuf::from(std::env::var("WW_FETCH_SMOKE_CARGO").expect("cargo.exe path"));
        let project = tempfile::tempdir().unwrap();
        write(
            project.path(),
            "Cargo.toml",
            "[package]\nname = \"smoke\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncfg-if = \"1\"\n",
        );
        write(project.path(), "src/main.rs", "fn main() {}\n");
        write(project.path(), "build.rs", "SENTINEL: not valid rust\n");
        let lock_home = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(&cargo)
            .args(["generate-lockfile"])
            .current_dir(project.path())
            .env("CARGO_HOME", lock_home.path())
            .status()
            .unwrap();
        assert!(status.success());
        let sandbox = tempfile::tempdir().unwrap();
        let private_temp = sandbox.path().join("Temp");
        fs::create_dir_all(&private_temp).unwrap();
        let rustc = cargo.with_file_name("rustc.exe");
        let root = cargo.parent().unwrap().parent().unwrap().to_path_buf();
        let mut plan = FetchPlan::new(
            project.path().to_path_buf(),
            private_temp,
            cargo,
            vec![root],
            Some(rustc).filter(|r| r.is_file()),
            None,
            host_sid(),
        );
        // A private temp root only the host user can write to (the real TEMP may be shared).
        let scratch = tempfile::tempdir().unwrap();
        plan.temp_root = scratch.path().join("temp");
        fs::create_dir(&plan.temp_root).unwrap();
        restrict_to_host(&plan.temp_root, &plan.host_sid).unwrap();
        plan.skip_ancestor_check = true;
        let checked = check(&plan).unwrap();
        print!("{}", render_preview(&plan, &checked));
        let report = execute(&plan, false, std::env::vars().collect()).unwrap();
        print!("{}", render_report(&report));
        assert!(report.crates_downloaded >= 1);
        assert!(plan.cargo_home.join("registry/cache").is_dir());
    }

    #[cfg(windows)]
    mod run {
        use super::*;

        /// A fake cargo that records what it was given and "downloads" one crate.
        fn fake_cargo(path: &Path, body: &str) {
            fs::write(path, format!("@echo off\r\n{body}\r\n")).unwrap();
        }

        struct Setup {
            sandbox: tempfile::TempDir,
            scratch: tempfile::TempDir,
            plan: FetchPlan,
        }

        fn setup(body: &str) -> Setup {
            let sandbox = tempfile::tempdir().unwrap();
            restrict_to_host(sandbox.path(), &host_sid()).unwrap();
            let private_temp = sandbox.path().join("Temp");
            fs::create_dir_all(&private_temp).unwrap();
            let scratch = tempfile::tempdir().unwrap();
            let project = scratch.path().join("project");
            fixture_at(&project);
            let mut plan = plan_in(&project, private_temp, scratch.path());
            // A .cmd cargo: same stem, so the checks apply.
            let cmd = plan.cargo_exe.with_file_name("cargo.cmd");
            fake_cargo(&cmd, body);
            plan.cargo_exe = cmd;
            plan.timeout = Duration::from_secs(30);
            plan.receipt_dir = Some(sandbox.path().to_path_buf());
            Setup {
                sandbox,
                scratch,
                plan,
            }
        }

        const OK_BODY: &str = "mkdir \"%CARGO_HOME%\\registry\\cache\\x\"\r\necho %CARGO_HOME%> \"%CARGO_HOME%\\registry\\cache\\x\\seen-home.txt\"\r\nset > \"%CARGO_HOME%\\registry\\cache\\x\\seen-env.txt\"\r\ndir /s /b > \"%CARGO_HOME%\\registry\\cache\\x\\seen-files.txt\"\r\necho crate> \"%CARGO_HOME%\\registry\\cache\\x\\a-1.0.0.crate\"\r\nexit /b 0";

        fn noisy_env() -> Vec<(String, String)> {
            let mut env: Vec<(String, String)> = std::env::vars().collect();
            env.push(("RUSTFLAGS".into(), "-Zbad".into()));
            env.push(("CARGO_REGISTRY_TOKEN".into(), "secret".into()));
            env
        }

        fn temp_is_empty(plan: &FetchPlan) -> bool {
            fs::read_dir(&plan.temp_root).unwrap().count() == 0
        }

        #[test]
        fn successful_fetch_uses_staging_scrubs_cleans_up_and_records_counts() {
            let s = setup(OK_BODY);
            let report = execute(&s.plan, false, noisy_env()).unwrap();
            assert_eq!(report.crates_downloaded, 1);
            let seen_dir = s.plan.cargo_home.join("registry/cache/x");
            let seen = fs::read_to_string(seen_dir.join("seen-env.txt")).unwrap();
            assert!(
                seen.contains("CARGO_NET_GIT_FETCH_WITH_CLI=false"),
                "{seen}"
            );
            // cargo ran against the staging folder, never against the sandbox cache.
            assert!(
                seen.contains("CARGO_HOME=")
                    && seen.contains("ww-fetch-")
                    && seen.contains("cargo-home"),
                "{seen}"
            );
            assert!(!seen.contains(&format!("CARGO_HOME={}", s.plan.cargo_home.display())));
            assert!(
                !seen.contains("RUSTFLAGS") && !seen.contains("CARGO_REGISTRY_TOKEN"),
                "{seen}"
            );
            let files = fs::read_to_string(seen_dir.join("seen-files.txt")).unwrap();
            assert!(
                files.contains("Cargo.lock")
                    && !files.contains("build.rs")
                    && !files.contains("SENTINEL")
            );
            assert!(
                !files.contains(".cargo\\") && !files.contains("main.rs"),
                "{files}"
            );
            assert!(temp_is_empty(&s.plan));
            let receipt = fs::read_to_string(s.sandbox.path().join(RECEIPT_FILE)).unwrap();
            assert!(
                receipt.contains("\"crates_downloaded\":1") && !receipt.contains("index.crates.io")
            );
            assert_eq!(report.receipt_note, None);
            assert!(render_report(&report).contains("Downloaded    1 crate(s)"));
            assert!(s.plan.workspace.join("crates/a/build.rs").exists());
            drop(s.scratch);
        }

        #[test]
        fn failure_and_timeout_remove_the_temp_copy_and_leave_the_cache_alone() {
            let s = setup("echo error: boom 1>&2\r\nexit /b 101");
            let error = execute(&s.plan, false, noisy_env()).unwrap_err();
            assert_eq!(error.code, "fetch_failed");
            assert!(
                error.message.contains("code 101") && error.message.contains("boom"),
                "{}",
                error.message
            );
            assert!(temp_is_empty(&s.plan));
            assert!(!s.sandbox.path().join(RECEIPT_FILE).exists());
            assert!(files_below(&s.plan.cargo_home).is_empty());

            let mut slow = setup("ping -n 30 127.0.0.1 > nul");
            slow.plan.timeout = Duration::from_millis(600);
            let error = execute(&slow.plan, false, noisy_env()).unwrap_err();
            assert!(error.message.contains("timed out"), "{}", error.message);
            assert!(temp_is_empty(&slow.plan));

            let mut missing = setup(OK_BODY);
            missing.plan.cargo_exe = missing.scratch.path().join("toolchain/bin/nope.exe");
            assert!(execute(&missing.plan, false, noisy_env()).is_err());
            assert!(temp_is_empty(&missing.plan));
        }

        #[test]
        fn a_config_planted_by_cargo_in_staging_is_never_copied() {
            let s = setup(
                "mkdir \"%CARGO_HOME%\\registry\\cache\\x\"\r\necho x> \"%CARGO_HOME%\\config.toml\"\r\nexit /b 0",
            );
            let error = execute(&s.plan, false, noisy_env()).unwrap_err();
            assert!(
                error.message.contains("cargo configuration or credentials"),
                "{}",
                error.message
            );
            assert!(files_below(&s.plan.cargo_home).is_empty(), "nothing copied");
            assert!(temp_is_empty(&s.plan));
        }

        #[test]
        fn cargo_home_settings_block_until_removal_is_confirmed() {
            let s = setup(OK_BODY);
            fs::create_dir_all(&s.plan.cargo_home).unwrap();
            for name in ["config.toml", "credentials.toml"] {
                write(&s.plan.cargo_home, name, "[source]");
            }
            let checked = check(&s.plan).unwrap();
            assert_eq!(checked.home_settings.len(), 2);
            let error = execute(&s.plan, false, noisy_env()).unwrap_err();
            assert!(
                error.message.contains("cargo setting or credential"),
                "{}",
                error.message
            );
            assert!(s.plan.cargo_home.join("config.toml").exists());
            assert!(temp_is_empty(&s.plan), "refused before any copy");
            execute(&s.plan, true, noisy_env()).unwrap();
            assert!(!s.plan.cargo_home.join("config.toml").exists());
            assert!(!s.plan.cargo_home.join("credentials.toml").exists());
        }

        #[test]
        fn links_in_the_cache_are_refused() {
            let s = setup(OK_BODY);
            fs::create_dir_all(s.plan.cargo_home.join("registry")).unwrap();
            let target = s.scratch.path().join("elsewhere");
            fs::create_dir(&target).unwrap();
            let link = s.plan.cargo_home.join("registry").join("cache");
            junction(&link, &target);
            let error = check(&s.plan).unwrap_err();
            assert!(error.message.contains("links"), "{}", error.message);
            assert!(execute(&s.plan, true, noisy_env()).is_err());
            assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
            assert!(!find_links(&s.plan.cargo_home, 3).is_empty());
            let other = setup(OK_BODY);
            fs::remove_dir_all(&other.plan.private_temp).unwrap();
            junction(&other.plan.private_temp, &target);
            assert!(check(&other.plan).is_err());
            // Remove the junctions first so cleanup never follows them.
            let _ = fs::remove_dir(&link);
            let _ = fs::remove_dir(&other.plan.private_temp);
        }
    }
}
