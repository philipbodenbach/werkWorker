//! Attaching an existing project folder to the process-tree provisioning (and detaching it).
//!
//! Setup creates a fresh workspace with a protected, Low-labelled DACL. An attachment instead
//! *adds* to the DACL of a folder the user already owns: explicit, inheritable allow entries
//! (Modify) for the account, the package and the writer group are merged into the existing
//! DACL (nothing is replaced, nothing is protected), pushed down to every descendant by a
//! progress walk that never follows reparse points, and followed by explicit deny entries
//! for the hard-deny list (hooks, tool configuration, secrets). An inheritable Low mandatory
//! label is added too, because the AppContainer payload runs at Low integrity and the
//! no-write-up rule would otherwise block every write to existing Medium files.
//!
//! Everything is undoable. A journal in the protected provisioning root is flushed BEFORE the
//! first ACL change: the root identity, the original security descriptor (binary and SDDL),
//! the entries added and the deny targets. `detach` restores the root's descriptor exactly,
//! strips only the three sandbox SIDs from descendants and re-owns objects the sandbox created.
//! Both operations are idempotent and resumable from the journal.
//!
//! The manifest and the journal are writable by the host user, so the launch check
//! (`verify_attachment`) never trusts them alone: it re-reads the real folder (identity, the
//! three allow entries on the root, the deny entries on every recorded target that exists,
//! no reparse point).
use super::deprovision::{
    Pinned, profile_image_path, read_manifest, validate_manifest, verified_account,
};
use super::*;
use base64::Engine as _;

const JOURNAL_SCHEMA: u32 = 1;
/// Objects above this need explicit confirmation (the host asks the user).
pub const CONFIRM_OBJECTS: u64 = 100_000;
/// Hard limit; larger folders are refused.
pub const HARD_LIMIT_OBJECTS: u64 = 1_000_000;
const MAX_DENY_TARGETS: usize = 4000;
/// Hard-linked files and pre-labelled folders are listed only up to this many.
const MAX_NOTES: usize = 20;
const MAX_PRELABELLED: usize = 1000;
/// The protected-path list of the journal may not grow beyond this (the journal and the shared
/// manifest are read with a 1 MiB limit; an oversized journal would be unreadable at detach).
const MAX_DENY_JSON_BYTES: usize = 512 * 1024;
/// Entries of the deny list shown in the manifest; the journal is the authority.
const MANIFEST_DENY_SHOWN: usize = 20;
// The names the sandbox could create in a subfolder to run code with the user's rights later
// (`core.fsmonitor`, hooks, tasks, build and package-manager configuration, ww's endpoint) are
// the entries of the platform-neutral table (`protected_paths::builtin_entries`): detach never
// hands such objects over (`arming_path`).
const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;
const PROGRESS_EVERY: u64 = 2000;

const DRIVE_FIXED: u32 = 3;
const FILE_PERSISTENT_ACLS: u32 = 8;
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
const OI: u8 = OBJECT_INHERIT_ACE as u8;
const CI: u8 = CONTAINER_INHERIT_ACE as u8;
const INH: u8 = INHERITED_ACE as u8;
const INHERIT_ONLY_FLAG: u8 = 0x08;
const DENY_ACE: u8 = 1;
/// Write-style rights denied on hook/config trees: write data, append, write EA, write
/// attributes, delete, change DACL, change owner.
pub const DENY_WRITE_FILE: u32 = 0x2 | 0x4 | 0x10 | 0x100 | 0x10000 | 0x40000 | 0x80000;
/// Directories additionally deny adding files/subdirectories (same bits) and deleting children.
pub const DENY_WRITE_DIR: u32 = DENY_WRITE_FILE | 0x40;
/// Read data, read EA, execute: added for secret files.
pub const DENY_READ: u32 = 0x1 | 0x8 | 0x20;
/// Denied on every directory above a protected path (not inherited): delete/rename it, change
/// its DACL or owner. Creating other files inside stays allowed.
pub const ANCESTOR_DENY: u32 = 0x10000 | 0x40000 | 0x80000;
/// Denied (not inherited) on every directory that existed at attach time: the sandbox may not
/// rename or delete it. Directories it creates itself are unaffected.
pub const DIR_DENY: u32 = 0x10000;

// ---------------------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttachmentState {
    Attaching,
    Attached,
    Detaching,
}

/// Manifest entry of one attached folder (informational; verified against the real folder).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub id: String,
    pub path: PathBuf,
    pub volume_serial: u64,
    pub file_id: String,
    /// Relative paths of the deny targets recorded in the journal.
    #[serde(default)]
    pub deny_paths: Vec<String>,
    pub state: AttachmentState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalAce {
    pub sid: String,
    pub mask: u32,
    pub flags: u8,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyTarget {
    /// Relative to the attached root, backslash separated.
    pub path: String,
    pub dir: bool,
    /// Secret file: read is denied as well.
    pub secret: bool,
}
impl DenyTarget {
    pub fn mask(&self) -> u32 {
        match (self.secret, self.dir) {
            (true, true) => DENY_WRITE_DIR | DENY_READ,
            (true, false) => DENY_WRITE_FILE | DENY_READ,
            (false, true) => DENY_WRITE_DIR,
            (false, false) => DENY_WRITE_FILE,
        }
    }
    /// Whether the directories above this target are protected from delete/rename too. A
    /// secret file keeps its own entries wherever it is moved, so it needs no such guard.
    fn guards_ancestors(&self) -> bool {
        !(self.secret && !self.dir)
    }
}

/// Per-attachment journal `attachment-<id>.json` in the protected provisioning root.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachJournal {
    pub schema: u32,
    pub id: String,
    pub path: PathBuf,
    pub status: AttachmentState,
    pub volume_serial: u64,
    pub file_id: String,
    pub host_sid: String,
    pub account_sid: String,
    pub package_sid: String,
    pub writer_sid: String,
    pub original_owner: String,
    /// Self-relative descriptor (owner, group, DACL) exactly as read before the first change.
    pub original_descriptor: String,
    pub original_sddl: String,
    /// Mandatory-label part (SACL) of the root as read before the first change, as a
    /// self-relative descriptor in Base64 (empty for journals written before labels existed).
    #[serde(default)]
    pub original_label: String,
    /// The attach added the Low label to the root; detach removes exactly that.
    #[serde(default)]
    pub label_added: bool,
    pub added_aces: Vec<JournalAce>,
    pub deny_targets: Vec<DenyTarget>,
    /// Directories this attach created as empty protected placeholders (parents first);
    /// detach removes them again when they are still empty.
    #[serde(default)]
    pub created_placeholders: Vec<String>,
    /// Folders of the user that already carried their own inheritable Low label (relative
    /// paths): detach leaves the labels inside them alone.
    #[serde(default)]
    pub prelabelled: Vec<String>,
    /// The directories above protected paths carry the `ANCESTOR_DENY` entries (journals
    /// written before that existed are not checked for them).
    #[serde(default)]
    pub ancestors_denied: bool,
    /// Every directory that existed at attach time (the root included, except below a dependency tree)
    /// carries a non-inheritable DELETE deny for the sandbox SIDs (journals written before
    /// that existed are not accepted at launch).
    #[serde(default)]
    pub dirs_delete_denied: bool,
    /// The attach that wrote this journal read the owner of every deny target outside
    /// dependency trees BEFORE it changed anything and found nothing the sandbox owns that must
    /// be deleted (design 18.8, D-impl-128). Journals written before that existed recorded
    /// targets without owners: they are not accepted at launch, like `dirs_delete_denied`.
    /// Every journal this version writes carries it, so a werkWorker from before the field
    /// refuses every such journal (`deny_unknown_fields`): detach with this version before a
    /// downgrade.
    #[serde(default)]
    pub owners_checked: bool,
    /// The secret file-name patterns of this attachment when they differ from the built-in ones
    /// (the project's own `secret` lines included): the pre-run scan protects secret files that
    /// appear after the attach by them (design 19.9). Empty: the built-in patterns. Written only
    /// for project patterns, and `raw_env_secret` only when true: they add no break of their
    /// own (a werkWorker from before `owners_checked` refuses every journal of this version
    /// anyway).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_patterns: Vec<String>,
    /// A project's own `secret .env*` line was recorded (it also hides the three templates).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub raw_env_secret: bool,
    /// Parent folders (strictly between the volume root and this folder) on which attach added
    /// the metadata-only entry git needs (see `ancestors`); detach removes exactly these
    /// (journals written before that existed have none and detach as before).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestor_grants: Vec<AncestorGrant>,
    pub phase: String,
    pub objects_total: u64,
    pub objects_done: u64,
}

/// Health of one attachment as shown by `ww sandbox list`, status and doctor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentHealth {
    Attached,
    Partial,
    Drift,
    JournalPending,
}
impl AttachmentHealth {
    pub fn label(self) -> &'static str {
        match self {
            Self::Attached => "attached",
            Self::Partial => "partial",
            Self::Drift => "drift",
            Self::JournalPending => "journal pending",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AttachmentInfo {
    pub id: String,
    pub path: PathBuf,
    pub health: AttachmentHealth,
    pub detail: String,
    pub deny_paths: Vec<String>,
}

#[cfg(test)]
thread_local! {
    /// Tests make the attach stop at a named point, as a crash would.
    static CRASH_AT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}
#[cfg(test)]
fn crash_point(name: &str) -> Result<()> {
    if CRASH_AT.with(std::cell::Cell::get) == Some(name) {
        return Err(WorkerError::new("attach_failed", "injected crash"));
    }
    Ok(())
}
#[cfg(not(test))]
fn crash_point(_name: &str) -> Result<()> {
    Ok(())
}

/// What the manifest shows of the deny list: the first few paths and the number of others.
fn deny_summary(targets: &[DenyTarget]) -> Vec<String> {
    let mut shown: Vec<String> = targets
        .iter()
        .take(MANIFEST_DENY_SHOWN)
        .map(|t| t.path.clone())
        .collect();
    if targets.len() > MANIFEST_DENY_SHOWN {
        shown.push(format!(
            "... and {} more",
            targets.len() - MANIFEST_DENY_SHOWN
        ));
    }
    shown
}

/// The journal must stay readable: refuse a protected-path list that would not fit.
#[cfg(test)]
fn check_deny_budget(targets: &[DenyTarget]) -> Result<()> {
    check_journal_budget(targets, &[])
}

/// The variable parts of the journal (protected paths and the user's pre-labelled folders).
fn check_journal_budget(targets: &[DenyTarget], prelabelled: &[String]) -> Result<()> {
    let size = serde_json::to_vec_pretty(targets).map_or(usize::MAX, |bytes| bytes.len())
        + serde_json::to_vec_pretty(prelabelled).map_or(usize::MAX, |bytes| bytes.len());
    if size > MAX_DENY_JSON_BYTES {
        return Err(refuse(
            "The folder has too many protected paths to record them safely; attach a smaller folder or narrow the --deny-file list",
        ));
    }
    Ok(())
}

fn refuse(message: impl Into<String>) -> WorkerError {
    WorkerError::new("attach_refused", message.into())
}

fn valid_id(id: &str) -> bool {
    id.len() == 12
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn journal_name(id: &str) -> String {
    format!("attachment-{id}.json")
}

// ---------------------------------------------------------------------------------------
// Deny list
// ---------------------------------------------------------------------------------------

/// What the sandbox may not touch inside an attached folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenyList {
    /// Relative paths (directories or files) that become write-protected.
    pub write: Vec<String>,
    /// The built-in protected paths: they match at EVERY depth (`projA\.git`,
    /// `x\.github\workflows`), and the missing ones at the root are created as placeholders.
    pub nested: Vec<String>,
    /// File-name patterns (`prefix*` or `*suffix` or exact) of existing files that become
    /// unreadable and unwritable at any depth.
    pub secret: Vec<String>,
    /// A project's own `secret .env*` line was added: a raw prefix pattern that also hides the
    /// three documentation templates (design 18.7, M-5). The built-in `.env*` entry of `secret`
    /// never does. Private, so a list is only built by `Default` and `parse_extension`.
    raw_env_secret: bool,
}
impl Default for DenyList {
    fn default() -> Self {
        // Every entry of the platform-neutral table, folders and files, in table order
        // (design 4.3). Only the folders get placeholders (`DenyList::folder_entry`).
        let builtin: Vec<String> = crate::protected_paths::builtin_entries()
            .iter()
            .map(|(path, _)| path.replace('/', "\\"))
            .collect();
        Self {
            write: builtin.clone(),
            nested: builtin,
            secret: [crate::protected_paths::ENV_SECRET_PATTERN, "*.pem", "*.key"]
                .map(String::from)
                .to_vec(),
            raw_env_secret: false,
        }
    }
}
impl DenyList {
    /// The default list plus the lines of a project list. Lines: `write <relative path>`,
    /// `secret <file name pattern>`, or just a path (= write). `#` starts a comment.
    pub fn parse_extension(text: &str) -> Result<Self> {
        let mut list = Self::default();
        let mut count = 0;
        for (number, raw) in text.lines().enumerate() {
            let number = number + 1;
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            count += 1;
            if count > 200 {
                return Err(refuse("The deny list has more than 200 entries"));
            }
            let (kind, value) = match line.split_once(char::is_whitespace) {
                Some(("write", rest)) => ("write", rest.trim()),
                Some(("secret", rest)) => ("secret", rest.trim()),
                _ => ("write", line),
            };
            if value.is_empty() || value.len() > 200 {
                return Err(refuse(format!("Invalid deny list entry on line {number}")));
            }
            if kind == "secret" {
                let body = value.trim_matches('*');
                let stars = value.matches('*').count();
                let edge_only = value
                    .char_indices()
                    .filter(|(_, c)| *c == '*')
                    .all(|(i, _)| i == 0 || i == value.len() - 1);
                if body.is_empty()
                    || stars > 1
                    || !edge_only
                    || body.contains(['\\', '/', ':', '?', '"', '<', '>', '|'])
                {
                    return Err(refuse(format!(
                        "Line {number}: a secret pattern is a file name with at most one * at its start or end"
                    )));
                }
                // A project's own `.env*` line is a raw pattern (it hides the three templates
                // too); it is not the built-in pattern with its exception (design 18.7, M-5).
                // The built-in entry therefore does not count as its duplicate, and the flag
                // `raw_env_secret` marks the project's line explicitly.
                if is_env_pattern(value) {
                    if !list.raw_env_secret {
                        list.raw_env_secret = true;
                        list.secret.push(value.to_owned());
                    }
                } else if !list.secret.iter().any(|s| s.eq_ignore_ascii_case(value)) {
                    list.secret.push(value.to_owned());
                }
            } else {
                // The elevated tool may read this file: errors name the line, never its text.
                let normalized = normalize_relative(value).map_err(|_| {
                    refuse(format!(
                        "Line {number}: a protected path must be relative, without .., wildcards or drive letters"
                    ))
                })?;
                if !list
                    .write
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(&normalized))
                {
                    list.write.push(normalized);
                }
            }
        }
        Ok(list)
    }

    pub fn from_file(path: Option<&Path>) -> Result<Self> {
        match path {
            None => Ok(Self::default()),
            Some(path) => {
                let metadata = std::fs::symlink_metadata(path)?;
                if !metadata.is_file() || metadata.len() > 64 * 1024 {
                    return Err(refuse("The deny list must be a text file below 64 KiB"));
                }
                Self::parse_extension(&std::fs::read_to_string(path)?)
            }
        }
    }

    /// Whether a path relative to the attached folder ends in one of the built-in protected
    /// paths (compared per component): ignoring ASCII case, and with the shared fold of
    /// `protected_paths` (`.v\u{17F}code`, `.g\u{131}t`, full-width letters, soft hyphens), as on
    /// macOS and Linux (design 18.6). Project entries (`write`) keep the ASCII comparison.
    pub(super) fn nested_match(&self, relative: &str) -> bool {
        let text = relative.as_bytes();
        self.nested.iter().any(|pattern| {
            let p = pattern.as_bytes();
            text.len() >= p.len()
                && text[text.len() - p.len()..].eq_ignore_ascii_case(p)
                && (text.len() == p.len() || text[text.len() - p.len() - 1] == b'\\')
        }) || crate::protected_paths::builtin_entry_ending(relative).is_some()
    }

    /// The deny target for a protected path. ww's own `.werkworker` folder (API key,
    /// endpoint) is host-only configuration: unreadable for the sandbox too.
    fn target_for(relative: &str, dir: bool) -> DenyTarget {
        let hidden = relative
            .rsplit('\\')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case(".werkworker"))
            || crate::protected_paths::builtin_class_ending(relative)
                == Some(crate::protected_paths::Class::WwState);
        DenyTarget {
            path: relative.to_owned(),
            dir,
            secret: hidden,
        }
    }

    /// Whether a built-in entry is a FOLDER (`.git`, `.github\workflows`, `.idea`, ...). Only
    /// folders get placeholders: a file entry (`.npmrc`, `.cargo\config.toml`) is protected when
    /// it exists, and a sandbox-made one is a blocking finding after the run.
    fn folder_entry(relative: &str) -> bool {
        crate::protected_paths::builtin_entry_ending(relative)
            == Some(crate::protected_paths::EntryKind::Dir)
    }

    /// The secret names to record in the journal: the patterns when they differ from the
    /// built-in ones (empty otherwise) and the `raw_env_secret` flag.
    fn recorded_secrets(&self) -> (Vec<String>, bool) {
        let patterns = if self.secret == Self::default().secret {
            Vec::new()
        } else {
            self.secret.clone()
        };
        (patterns, self.raw_env_secret)
    }

    /// The secret names of an attachment from its journal: the recorded patterns, or the
    /// built-in ones for a journal without any (an older attach). A pattern without a name
    /// (`*`, an empty line) is dropped: it would match every file.
    pub(super) fn recorded_names(patterns: &[String], raw_env_secret: bool) -> Self {
        let mut list = Self::default();
        let usable: Vec<String> = patterns
            .iter()
            .filter(|p| !p.trim_matches('*').is_empty())
            .cloned()
            .collect();
        if !usable.is_empty() {
            list.secret = usable;
        }
        list.raw_env_secret = raw_env_secret;
        list
    }

    fn secret_matches(&self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        // The built-in `.env*` pattern leaves out the three documentation templates, as
        // `protected_paths::is_secret_name` does on every platform. A project's own `.env*`
        // line (`raw_env_secret`) is a raw prefix pattern and hides them too.
        if self.secret.iter().any(|p| is_env_pattern(p)) {
            if crate::protected_paths::matches_env_pattern(name) {
                return true;
            }
            if self.raw_env_secret && lower.starts_with(".env") {
                return true;
            }
        }
        self.secret.iter().any(|pattern| {
            if is_env_pattern(pattern) {
                return false;
            }
            let p = pattern.to_ascii_lowercase();
            match (p.strip_prefix('*'), p.strip_suffix('*')) {
                (Some(suffix), _) => lower.ends_with(suffix),
                (_, Some(prefix)) => lower.starts_with(prefix),
                _ => lower == p,
            }
        })
    }
}

/// Whether a secret pattern is the `.env*` pattern, whoever wrote it. Which one is the built-in
/// is not decided by position: `DenyList::raw_env_secret` marks the project's line.
fn is_env_pattern(pattern: &str) -> bool {
    pattern.eq_ignore_ascii_case(crate::protected_paths::ENV_SECRET_PATTERN)
}

/// A relative path with backslash separators and no escape, drive, device or wildcard.
fn normalize_relative(value: &str) -> Result<String> {
    let mut parts = Vec::new();
    for part in value.split(['/', '\\']) {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains([':', '*', '?', '"', '<', '>', '|', '\0'])
            || part.ends_with(['.', ' '])
        {
            return Err(refuse(format!(
                "Deny list path must be relative, without .., wildcards or drive letters: {value}"
            )));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(refuse("Empty deny list path"));
    }
    Ok(parts.join("\\"))
}

// ---------------------------------------------------------------------------------------
// Paths and validation
// ---------------------------------------------------------------------------------------

/// Lower-case comparison form without the verbatim prefix and trailing separator.
fn norm(path: &Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    text.trim_end_matches('\\').to_lowercase()
}
fn under(path: &str, base: &str) -> bool {
    !base.is_empty() && (path == base || path.starts_with(&format!("{base}\\")))
}
/// Drive-letter form for display and storage (`\\?\C:\x` -> `C:\x`).
fn plain(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => path.to_path_buf(),
    }
}

/// Places an attachment must stay away from (all compared case-insensitively).
#[derive(Clone, Debug, Default)]
pub struct Locations {
    pub user_profile: Option<PathBuf>,
    pub app_data: Vec<PathBuf>,
    pub system: Vec<PathBuf>,
    /// Provisioning root, private temp, toolchains, the sandbox profile.
    pub sandbox: Vec<PathBuf>,
    pub primary_workspace: Option<PathBuf>,
    pub attached: Vec<PathBuf>,
}
impl Locations {
    /// Environment of the host user plus what the manifest names.
    pub fn from_manifest(
        manifest: &ProvisionManifest,
        root: &Path,
        host_profile: Option<PathBuf>,
    ) -> Self {
        let user_profile =
            host_profile.or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from));
        let mut app_data: Vec<PathBuf> = ["APPDATA", "LOCALAPPDATA"]
            .iter()
            .filter_map(|v| std::env::var_os(v).map(PathBuf::from))
            .collect();
        if let Some(profile) = &user_profile {
            app_data.push(profile.join("AppData"));
        }
        let mut system = Vec::new();
        for variable in [
            "SystemRoot",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "ProgramData",
        ] {
            if let Some(path) = std::env::var_os(variable) {
                system.push(PathBuf::from(path));
            }
        }
        let mut sandbox = vec![root.to_path_buf(), manifest.private_temp.clone()];
        sandbox.extend(manifest.toolchain_roots.iter().cloned());
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        sandbox.push(PathBuf::from(format!(
            "{drive}\\Users\\{}",
            manifest.username
        )));
        Self {
            user_profile,
            app_data,
            system,
            sandbox,
            primary_workspace: Some(manifest.workspace.clone()),
            attached: manifest
                .attachments
                .iter()
                .map(|a| a.path.clone())
                .collect(),
        }
    }
}

/// Pure refusal rules on the canonical path (decisions 6 and 7).
pub fn check_location(dir: &Path, locations: &Locations) -> Result<()> {
    let text = dir.to_string_lossy().replace('/', "\\");
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned();
    let bytes = text.as_bytes();
    if text.starts_with(r"\\") || text.to_ascii_lowercase().starts_with(r"unc\") {
        return Err(refuse("Network (UNC) folders cannot be attached"));
    }
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(refuse("Only a folder on a local drive can be attached"));
    }
    let path = norm(dir);
    if path.trim_end_matches('\\').len() <= 2 || !path[3..].chars().any(|c| c != '\\') {
        return Err(refuse("A drive root cannot be attached"));
    }
    let components: Vec<&str> = path.split('\\').collect();
    let dangerous = [".ssh", ".aws", ".gnupg"];
    if components.iter().any(|c| dangerous.contains(c)) {
        return Err(refuse(
            "Folders named .ssh, .aws or .gnupg (and everything below them) hold credentials and cannot be attached",
        ));
    }
    if components.contains(&"user data")
        || path.contains(r"\mozilla\firefox")
        || path.contains(r"\.mozilla")
    {
        return Err(refuse("Browser profile folders cannot be attached"));
    }
    if let Some(profile) = &locations.user_profile {
        let profile = norm(profile);
        if path == profile {
            return Err(refuse(
                "Your user profile folder itself cannot be attached; attach a project folder inside it",
            ));
        }
        for hidden in ["appdata", ".ssh", ".aws", ".gnupg"] {
            if under(&path, &format!("{profile}\\{hidden}")) {
                return Err(refuse(format!(
                    "Folders below {hidden} in your profile cannot be attached"
                )));
            }
        }
        if under(&profile, &path) {
            return Err(refuse("This folder contains your user profile folder"));
        }
    }
    for app_data in &locations.app_data {
        let app_data = norm(app_data);
        if under(&path, &app_data) || under(&app_data, &path) {
            return Err(refuse(
                "AppData cannot be attached or contained in an attachment",
            ));
        }
    }
    for system in &locations.system {
        let system = norm(system);
        if under(&path, &system) || under(&system, &path) {
            return Err(refuse(
                "Windows, Program Files and ProgramData cannot be attached or contained in an attachment",
            ));
        }
    }
    for sandbox in &locations.sandbox {
        let sandbox = norm(sandbox);
        if under(&path, &sandbox) || under(&sandbox, &path) {
            return Err(refuse(
                "The sandbox's own folders (runtime, profile, temp, toolchains) cannot be attached",
            ));
        }
    }
    if let Some(primary) = &locations.primary_workspace {
        let primary = norm(primary);
        if under(&path, &primary) || under(&primary, &path) {
            return Err(refuse(
                "This folder overlaps the sandbox workspace or another attached folder",
            ));
        }
    }
    for other in &locations.attached {
        let other = norm(other);
        // The very same folder is an already attached one (the attach logic then retries only
        // its missing parent entries); a folder inside or around an attached one stays refused.
        if other == path {
            continue;
        }
        if under(&path, &other) || under(&other, &path) {
            return Err(refuse(
                "This folder overlaps the sandbox workspace or another attached folder",
            ));
        }
    }
    Ok(())
}

/// A folder that lies inside protected data cannot be attached or launched with: the policy
/// covers only what is below the folder, so nothing would be protected (D-impl-76, the same
/// three cases and codes as on macOS and Linux). `sandbox_workspace_holds_ww_state` for
/// `.werkworker` and werkWorker's settings, data, state and store folders, `sandbox_scan_unsafe`
/// for a folder inside `.git`, `.github`, `.vscode`, `.cargo` and the other folder entries of
/// the table. Detach is never refused for this reason.
fn check_not_inside_protected(canonical: &Path) -> Result<()> {
    check_not_inside_protected_with(canonical, &crate::protected_paths::user_hard_dirs())
}

/// [`check_not_inside_protected`] with the hard directories given (tests). On Windows the
/// refusal also names the way out of an attachment made before the rule (M-3, design 18.7; m6,
/// design 18.8): detach the folder, named as the message already shows it. The words fit attach
/// time and launch time. The shared text of macOS and Linux is unchanged.
fn check_not_inside_protected_with(canonical: &Path, hard_dirs: &[PathBuf]) -> Result<()> {
    let folder = plain(canonical);
    crate::protected_paths::refuse_root_inside_protected(&folder, hard_dirs).map_err(
        |mut error| {
            let shown = crate::runtime::attach_notes::sanitize_full(&folder.to_string_lossy());
            let hint = format!(
                "open the project folder instead (if this folder is attached, detach it first with `ww sandbox detach \"{shown}\"`)"
            );
            match error.message.strip_suffix("open the project folder instead") {
                Some(head) => error.message = format!("{head}{hint}"),
                None => error.message.push_str(&format!("; {hint}")),
            }
            error
        },
    )
}

/// The checks of an attached folder that run at EVERY launch, in the process that launches
/// (the user's `ww`, which knows a configured `--store`: `main` registers it per process): the
/// folder does not lie inside protected data (D-impl-76), and it does not CONTAIN one of
/// werkWorker's own folders in `hard_dirs` (design 18.5, D-impl-126).
fn check_launch_root(root: &Path, hard_dirs: &[PathBuf]) -> Result<()> {
    check_not_inside_protected_with(root, hard_dirs)?;
    crate::protected_paths::refuse_root_holding_hard_dirs(&plain(root), hard_dirs)
}

/// Local fixed NTFS volume with ACL support.
fn check_volume(dir: &Path) -> Result<()> {
    let text = plain(dir).to_string_lossy().into_owned();
    let root = format!("{}\\", &text[..2]);
    let root = wide(&root)?;
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(refuse(
            "Only folders on a local fixed drive can be attached (not network, removable or mapped drives)",
        ));
    }
    let mut name = [0u16; 64];
    let mut flags = 0u32;
    if unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    } == 0
    {
        return Err(last("Read volume information"));
    }
    let end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
    let file_system = String::from_utf16_lossy(&name[..end]);
    if !file_system.eq_ignore_ascii_case("NTFS") || flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(refuse(format!(
            "The drive uses {file_system}; attaching needs NTFS with access control lists"
        )));
    }
    Ok(())
}

const CLOUD_ATTRIBUTES: u32 =
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_OFFLINE;

// ---------------------------------------------------------------------------------------
// Preflight
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize)]
pub struct Preflight {
    pub directories: u64,
    pub files: u64,
    /// Reparse points (junctions, links): counted, never followed or changed.
    pub links: u64,
    pub placeholders: u64,
    /// Files with more than one hard link: never modified (their security descriptor is
    /// shared with the other names).
    pub hardlinks_skipped: u64,
    /// Up to `MAX_NOTES` of them, relative to the folder.
    pub hardlink_files: Vec<String>,
    /// Missing protected directories attach creates (empty, protected), parents first.
    pub to_create: Vec<String>,
    /// Folders that already carry the user's own inheritable Low label (relative).
    pub prelabelled: Vec<String>,
    pub deny: Vec<DenyTarget>,
    pub warnings: Vec<String>,
}
impl Preflight {
    pub fn objects(&self) -> u64 {
        self.directories + self.files + self.links
    }
}

pub(super) fn is_link(attributes: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// A link that stands for a folder (a junction, or a symbolic link to a folder): it carries the
/// directory attribute as well. The text that tells the user how to delete it depends on this.
pub(super) fn is_folder_link(attributes: u32) -> bool {
    is_link(attributes) && attributes & FILE_ATTRIBUTE_DIRECTORY != 0
}

/// Number of names (hard links) of the file behind an open handle.
fn link_count(file: &File) -> Result<u32> {
    let mut info: FILE_STANDARD_INFO = unsafe { zeroed() };
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            (&mut info as *mut FILE_STANDARD_INFO).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    } == 0
    {
        return Err(last("Read link count"));
    }
    Ok(info.NumberOfLinks)
}

/// Link count of a path without following reparse points (`None` when it cannot be read).
fn path_link_count(path: &Path) -> Option<u32> {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    link_count(&file).ok()
}

const HARD_LINK_NOTE: &str = "not writable by the sandbox (hard link)";
const PLACEHOLDER_NOTE: &str = "placeholder, removed on detach if empty";

/// Whether a path below `root` goes through a link (a junction or symbolic link): a component
/// BEFORE the last one is a reparse point, or with `with_last` the last one too. Nothing is
/// followed; the walk stops at the first component that does not exist. One implementation for
/// the launch check (`open_below`) and for attach (design 18.3): an access entry must never be
/// applied through a link, because it would land outside the attached folder.
///
/// Three states (D-impl-129): a link, no link, and "cannot be checked" (a component that fails
/// with an error other than NotFound, for example access denied). Attach skips an entry it cannot
/// check, the launch check fails closed.
fn link_in_path(root: &Path, relative: &str, with_last: bool) -> PathLink {
    let parts: Vec<&str> = relative.split('\\').collect();
    let checked = if with_last {
        parts.len()
    } else {
        parts.len().saturating_sub(1)
    };
    let mut current = root.to_path_buf();
    for part in &parts[..checked] {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(m) if is_link(m.file_attributes()) => return PathLink::Link,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return PathLink::Clear;
            }
            Err(_) => return PathLink::Unchecked,
        }
    }
    PathLink::Clear
}

/// The result of [`link_in_path`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathLink {
    /// A checked component is a link.
    Link,
    /// No link (a component that does not exist ends the walk).
    Clear,
    /// A component could not be checked (an error other than NotFound).
    Unchecked,
}

/// Whether a table-named object is exempt from protection because it lies below a dependency
/// tree (`in_modules`): only Repository and AutoRun names are. `.werkworker` is protected at any
/// depth, as on macOS and Linux (design 18.4).
pub(super) fn exempt_below_tree(in_modules: bool, relative: &str) -> bool {
    in_modules
        && crate::protected_paths::builtin_class_ending(relative)
            != Some(crate::protected_paths::Class::WwState)
}

/// The missing directories (parents first) of a protected path below `root`, or `None` when
/// something that is not a plain directory is in the way.
fn missing_chain(root: &Path, relative: &str) -> Option<Vec<String>> {
    let mut missing = Vec::new();
    let mut current = root.to_path_buf();
    let mut sofar = String::new();
    for part in relative.split('\\') {
        current.push(part);
        if !sofar.is_empty() {
            sofar.push('\\');
        }
        sofar.push_str(part);
        match std::fs::symlink_metadata(&current) {
            Ok(m) if m.is_dir() && !is_link(m.file_attributes()) => {
                if !missing.is_empty() {
                    return None;
                }
            }
            Ok(_) => return None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(sofar.clone());
            }
            Err(_) => return None,
        }
    }
    Some(missing)
}

/// Counts the objects below `root` and finds the deny targets. Reads only; never follows
/// reparse points; stops with `attach_too_large` above the hard limit.
pub fn preflight_tree(
    root: &Path,
    deny: &DenyList,
    on_progress: &mut dyn FnMut(u64),
) -> Result<Preflight> {
    let mut result = Preflight::default();
    // (directory, inside a protected directory that is already a target)
    let mut pending = vec![(root.to_path_buf(), false, false)];
    let mut secrets = Vec::new();
    let mut nested = Vec::new();
    while let Some((dir, inside, in_modules)) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            let attributes = metadata.file_attributes();
            if attributes & CLOUD_ATTRIBUTES != 0 {
                result.placeholders += 1;
            }
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .ok()
                .map(|r| r.to_string_lossy().into_owned());
            if is_link(attributes) {
                result.links += 1;
            } else if metadata.is_dir() {
                result.directories += 1;
                if let Some(relative) = &relative
                    && open_object(&path, false)
                        .and_then(|dir| read_label(&dir))
                        .is_ok_and(|label| {
                            label.aces.iter().any(|a| {
                                is_low_label(a) && !a.inherited() && a.flags & (OI | CI) != 0
                            })
                        })
                {
                    if result.prelabelled.len() >= MAX_PRELABELLED {
                        return Err(refuse(
                            "The folder has too many sub-folders with their own Low integrity label",
                        ));
                    }
                    result.prelabelled.push(relative.clone());
                }
                let mut child_inside = inside;
                // Below a dependency tree only Repository and AutoRun names are exempt:
                // `.werkworker` keeps its protection at any depth (design 18.4).
                if let Some(relative) = &relative
                    && !inside
                    && !exempt_below_tree(in_modules, relative)
                    && deny.nested_match(relative)
                {
                    nested.push(DenyList::target_for(relative, true));
                    child_inside = true;
                }
                // Dependency trees (`node_modules`, `site-packages`, `dist-packages`): nothing
                // below them is protected by name, as on macOS and Linux (design 17.8).
                let child_modules = in_modules
                    || crate::protected_paths::is_dependency_dir_name(
                        &entry.file_name().to_string_lossy(),
                    );
                pending.push((path, child_inside, child_modules));
            } else {
                result.files += 1;
                if path_link_count(&path).is_some_and(|n| n > 1) {
                    result.hardlinks_skipped += 1;
                    if let Some(relative) = &relative
                        && result.hardlink_files.len() < MAX_NOTES
                    {
                        result.hardlink_files.push(relative.clone());
                    }
                } else if let Some(relative) = &relative {
                    if !inside
                        && !exempt_below_tree(in_modules, relative)
                        && deny.nested_match(relative)
                    {
                        nested.push(DenyList::target_for(relative, false));
                    }
                    if deny.secret_matches(&entry.file_name().to_string_lossy()) {
                        secrets.push(DenyTarget {
                            path: relative.clone(),
                            dir: false,
                            secret: true,
                        });
                    }
                }
            }
            let total = result.objects();
            if total > HARD_LIMIT_OBJECTS {
                return Err(WorkerError::new(
                    "attach_too_large",
                    format!(
                        "The folder has more than {HARD_LIMIT_OBJECTS} files and folders; attach a smaller project folder"
                    ),
                ));
            }
            if total.is_multiple_of(PROGRESS_EVERY) {
                on_progress(total);
            }
        }
    }
    on_progress(result.objects());
    if result.placeholders > 0 {
        return Err(refuse(format!(
            "{} files are cloud placeholders (OneDrive and similar) that are not stored locally; make the folder available offline or choose another folder",
            result.placeholders
        )));
    }
    if result.hardlinks_skipped > 0 {
        for relative in &result.hardlink_files {
            result
                .warnings
                .push(format!("{relative}: {HARD_LINK_NOTE}"));
        }
        if result.hardlinks_skipped > result.hardlink_files.len() as u64 {
            result.warnings.push(format!(
                "{} more files: {HARD_LINK_NOTE}",
                result.hardlinks_skipped - result.hardlink_files.len() as u64
            ));
        }
    }
    // Write-protected paths at the root (links are never touched); the built-in ones are
    // also found at every depth by the walk above.
    let mut seen = std::collections::HashSet::new();
    for relative in &deny.write {
        let path = root.join(relative);
        // An entry behind a link (`.cargo` -> a folder elsewhere, then `.cargo\config.toml`)
        // would be resolved through it: its deny entries would land outside the attached
        // folder (design 18.3). Project-defined entries are covered too.
        match link_in_path(root, relative, false) {
            PathLink::Link => {
                result.warnings.push(format!(
                    "{relative} lies behind a link: NOT protected (nothing outside the folder is changed)"
                ));
                continue;
            }
            PathLink::Unchecked => {
                result.warnings.push(format!(
                    "{relative} cannot be checked: NOT protected; skipped"
                ));
                continue;
            }
            PathLink::Clear => {}
        }
        match std::fs::symlink_metadata(&path) {
            Ok(m) if is_link(m.file_attributes()) => result.warnings.push(format!(
                "{relative} is a link: NOT protected (it cannot be changed; the sandbox cannot reach through it either)"
            )),
            Ok(m) => {
                if seen.insert(relative.to_ascii_lowercase()) {
                    result
                        .deny
                        .push(DenyList::target_for(relative, m.is_dir()));
                }
            }
            Err(_) => {}
        }
    }
    nested.sort_by(|a, b| a.path.cmp(&b.path));
    for target in nested {
        if seen.insert(target.path.to_ascii_lowercase()) {
            result.deny.push(target);
        }
    }
    // Missing built-in FOLDERS at the root become empty protected directories: otherwise the
    // sandbox could create them itself (a `.git\config` with `core.fsmonitor` runs on the
    // next `git status`; a `.werkworker\werk-config.json` redirects ww's endpoint). The file
    // entries (`.npmrc`, `.cargo\config.toml`, ...) get no placeholder, a file cannot be one:
    // a sandbox-made file with such a name is a blocking finding of the post-run scan.
    // Placeholders for folder names added to the table later (`.idea`, `.devcontainer`) exist
    // only for attachments made after that change: an existing attachment keeps the journal it
    // was made with, and gets them after detach and attach. Its pre-run scan applies the new
    // names (files and folders) to user-owned objects at the next start all the same.
    for relative in deny.nested.iter().filter(|r| DenyList::folder_entry(r)) {
        let Some(chain) = missing_chain(root, relative) else {
            if relative.contains('\\') {
                result.warnings.push(format!(
                    "{relative}: something that is not a plain folder is in the way, so this path is NOT protected"
                ));
            }
            continue;
        };
        if chain.is_empty() {
            continue;
        }
        for dir in chain {
            if !result.to_create.contains(&dir) {
                result.warnings.push(format!("{dir}: {PLACEHOLDER_NOTE}"));
                result.to_create.push(dir);
            }
        }
        if seen.insert(relative.to_ascii_lowercase()) {
            result.deny.push(DenyList::target_for(relative, true));
        }
    }
    secrets.sort_by(|a, b| a.path.cmp(&b.path));
    result.deny.extend(secrets);
    if result.deny.len() > MAX_DENY_TARGETS {
        let secret_files = result.deny.iter().filter(|t| t.secret && !t.dir).count();
        return Err(refuse(if secret_files * 2 > result.deny.len() {
            format!("More than {MAX_DENY_TARGETS} protected files; narrow the secret patterns")
        } else {
            format!(
                "More than {MAX_DENY_TARGETS} protected paths (nested .git, .github\\workflows, .vscode, .husky, .idea, .devcontainer or .werkworker folders, or files such as .npmrc); attach a smaller folder"
            )
        }));
    }
    check_journal_budget(&result.deny, &result.prelabelled)?;
    Ok(result)
}

// ---------------------------------------------------------------------------------------
// Security descriptor primitives
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Ace {
    bytes: Vec<u8>,
    kind: u8,
    flags: u8,
    mask: u32,
    /// Principal of the entry (its first trustee); empty when it cannot be read.
    sid: String,
    /// Every trustee the entry names (a compound entry names two). `None` for an entry whose
    /// layout is not known: it cannot be judged, so whoever must judge it reports the object.
    trustees: Option<Vec<String>>,
}
impl Ace {
    fn inherited(&self) -> bool {
        self.flags & INH != 0
    }
    /// Whether the entry names one of the sandbox's three principals, whatever its kind
    /// (allow, deny, object, callback or compound).
    fn names_sandbox(&self, sids: &SandboxSids) -> bool {
        self.trustees
            .iter()
            .flatten()
            .any(|t| sids.all().contains(&t.as_str()))
    }
    /// A deny entry in any of its forms (plain, object, callback, callback object).
    fn denies(&self) -> bool {
        matches!(self.kind, DENY_ACE | 6 | 10 | 12)
    }
    fn explicit_deny(&self) -> bool {
        self.kind == DENY_ACE && !self.inherited()
    }
    fn new(kind: u8, flags: u8, mask: u32, sid: &str) -> Result<Self> {
        let parsed = parse_sid(sid)?;
        let length = unsafe { GetLengthSid(parsed.0) } as usize;
        let size = 8 + length;
        let mut bytes = vec![0u8; size];
        bytes[0] = kind;
        bytes[1] = flags;
        bytes[2..4].copy_from_slice(&(size as u16).to_le_bytes());
        bytes[4..8].copy_from_slice(&mask.to_le_bytes());
        bytes[8..]
            .copy_from_slice(unsafe { std::slice::from_raw_parts(parsed.0.cast::<u8>(), length) });
        Ok(Self {
            bytes,
            kind,
            flags,
            mask,
            sid: sid.to_owned(),
            trustees: Some(vec![sid.to_owned()]),
        })
    }
}

/// Length of the SID at `at` in one entry, if a whole valid-looking SID fits there.
fn sid_length_at(raw: &[u8], at: usize) -> Option<usize> {
    let (revision, count) = (*raw.get(at)?, usize::from(*raw.get(at + 1)?));
    let length = 8 + 4 * count;
    (revision == 1 && count <= 15 && at.checked_add(length)? <= raw.len()).then_some(length)
}

/// Byte offsets of the trustee SIDs of one access-list entry (`raw` is the whole entry), by
/// the layout of its type. `None` when the type is not known or the entry does not hold the
/// SIDs its layout announces: such an entry cannot be judged.
pub(super) fn trustee_offsets(raw: &[u8]) -> Option<Vec<usize>> {
    let kind = *raw.first()?;
    let size = usize::from(u16::from_le_bytes([*raw.get(2)?, *raw.get(3)?]));
    if size != raw.len() || size < 8 {
        return None;
    }
    let offsets = match kind {
        // Header and mask, then the SID: allowed, denied, audit, alarm (0-3), their callback
        // forms (9, 10, 13, 14), mandatory label (17), resource attribute (18), scoped policy
        // (19), process trust label (20), access filter (21). Callback data follows the SID.
        0..=3 | 9 | 10 | 13 | 14 | 17..=21 => vec![8],
        // Compound allowed: compound type and a reserved word, then server and client SID.
        4 => {
            let server = sid_length_at(raw, 12)?;
            vec![12, 12 + server]
        }
        // Object forms (5-8, 11, 12, 15, 16): flags, then the GUIDs the flags announce.
        5..=8 | 11 | 12 | 15 | 16 => {
            let flags = u32::from_le_bytes(raw.get(8..12)?.try_into().ok()?);
            if flags & !3 != 0 {
                return None;
            }
            vec![12 + 16 * (flags & 1) as usize + 16 * ((flags >> 1) & 1) as usize]
        }
        _ => return None,
    };
    offsets
        .iter()
        .all(|&at| sid_length_at(raw, at).is_some())
        .then_some(offsets)
}

/// One entry of an access list, read from the system's buffer. Allow and deny entries with an
/// unreadable SID fail as before; for other kinds the trustees are only left unknown.
///
/// # Safety
/// `ace` points to a complete entry inside an access list returned by the system.
unsafe fn parse_ace(ace: *mut c_void) -> Result<Ace> {
    let header = unsafe { &*ace.cast::<ACE_HEADER>() };
    let raw =
        unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), header.AceSize as usize) }.to_vec();
    let mask = raw
        .get(4..8)
        .map_or(0, |m| u32::from_le_bytes([m[0], m[1], m[2], m[3]]));
    let plain_entry = header.AceType <= DENY_ACE;
    let trustees = match trustee_offsets(&raw) {
        Some(offsets) => {
            let read: Result<Vec<String>> = offsets
                .iter()
                .map(|&at| sid_text(unsafe { ace.cast::<u8>().add(at) }.cast()))
                .collect();
            match read {
                Ok(list) => Some(list),
                Err(error) if plain_entry => return Err(error),
                Err(_) => None,
            }
        }
        None if plain_entry => return Err(fail("Invalid access entry")),
        None => None,
    };
    Ok(Ace {
        kind: header.AceType,
        flags: header.AceFlags,
        mask,
        sid: trustees
            .as_ref()
            .and_then(|t| t.first().cloned())
            .unwrap_or_default(),
        trustees,
        bytes: raw,
    })
}

struct Security {
    /// Owner, group and DACL as one self-relative descriptor.
    bytes: Vec<u8>,
    owner: String,
    control: u16,
    revision: u8,
    /// `None` for a NULL DACL (everyone has full access).
    aces: Option<Vec<Ace>>,
}

fn read_security(file: &File) -> Result<Security> {
    let (mut owner, mut dacl, mut sd) = (null_mut(), null_mut(), null_mut());
    status("Read folder security", unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    })?;
    let _sd = Local(sd);
    let length = unsafe { GetSecurityDescriptorLength(sd) } as usize;
    let bytes = unsafe { std::slice::from_raw_parts(sd.cast::<u8>(), length) }.to_vec();
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
        return Err(last("Read descriptor control"));
    }
    let owner = sid_text(owner)?;
    let mut acl_revision = ACL_REVISION as u8;
    let aces = if dacl.is_null() {
        None
    } else {
        acl_revision = unsafe { (*dacl).AclRevision };
        let mut list = Vec::new();
        for index in 0..unsafe { (*dacl).AceCount } as u32 {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(last("Read ACE"));
            }
            list.push(unsafe { parse_ace(ace) }?);
        }
        Some(list)
    };
    Ok(Security {
        bytes,
        owner,
        control,
        revision: acl_revision,
        aces,
    })
}

fn build_acl_bytes(aces: &[Ace], revision: u8) -> Result<Vec<u32>> {
    let size = 8 + aces.iter().map(|a| a.bytes.len()).sum::<usize>();
    let mut buffer = vec![0u32; size.div_ceil(4) + 1];
    let acl = buffer.as_mut_ptr().cast::<ACL>();
    if unsafe { InitializeAcl(acl, (buffer.len() * 4) as u32, revision as u32) } == 0 {
        return Err(last("Build ACL"));
    }
    for ace in aces {
        if unsafe {
            AddAce(
                acl,
                revision as u32,
                u32::MAX,
                ace.bytes.as_ptr().cast(),
                ace.bytes.len() as u32,
            )
        } == 0
        {
            return Err(last("Add ACE"));
        }
    }
    Ok(buffer)
}

/// Replace one object's DACL (and optionally its owner) WITHOUT propagating to children and
/// without changing the protected/auto-inherited state.
fn write_dacl(
    file: &File,
    aces: &[Ace],
    control: u16,
    revision: u8,
    owner: Option<&str>,
) -> Result<()> {
    let acl = build_acl_bytes(aces, revision)?;
    let owner_sid = owner.map(parse_sid).transpose()?;
    let mut descriptor: SECURITY_DESCRIPTOR = unsafe { zeroed() };
    let psd = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
    if unsafe { InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) } == 0
        || unsafe { SetSecurityDescriptorDacl(psd, 1, acl.as_ptr().cast(), 0) } == 0
    {
        return Err(last("Build descriptor"));
    }
    let wanted = control & (SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED);
    let request = if wanted & SE_DACL_AUTO_INHERITED != 0 {
        SE_DACL_AUTO_INHERIT_REQ
    } else {
        0
    };
    let interest = SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED | SE_DACL_AUTO_INHERIT_REQ;
    if unsafe { SetSecurityDescriptorControl(psd, interest, wanted | request) } == 0 {
        return Err(last("Set descriptor control"));
    }
    let mut information = DACL_SECURITY_INFORMATION
        | if wanted & SE_DACL_PROTECTED != 0 {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    if let Some(sid) = &owner_sid {
        if unsafe { SetSecurityDescriptorOwner(psd, sid.0, 0) } == 0 {
            return Err(last("Set descriptor owner"));
        }
        information |= OWNER_SECURITY_INFORMATION;
    }
    if unsafe { SetKernelObjectSecurity(file.as_raw_handle(), information, psd) } == 0 {
        return Err(last("Write folder security"));
    }
    Ok(())
}

/// AdjustTokenPrivileges reports success even when the privilege is not held; only the last
/// error tells.
fn privilege_enabled(adjusted: bool, last_error: u32) -> bool {
    adjusted && last_error == 0
}

/// Enables backup and restore privileges (they let the elevated token open and change any
/// object of the folder the user owns, and create objects owned by the user). Returns whether
/// SeRestorePrivilege is really enabled.
fn enable_privileges() -> bool {
    let mut token = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return false;
    }
    let mut restore = false;
    for name in ["SeRestorePrivilege", "SeBackupPrivilege"] {
        if let Ok(wide_name) = wide(name) {
            let mut privileges: TOKEN_PRIVILEGES = unsafe { zeroed() };
            privileges.PrivilegeCount = 1;
            privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if unsafe {
                LookupPrivilegeValueW(
                    null(),
                    wide_name.as_ptr(),
                    &mut privileges.Privileges[0].Luid,
                )
            } != 0
            {
                let adjusted = unsafe {
                    SetLastError(0);
                    AdjustTokenPrivileges(token, 0, &privileges, 0, null_mut(), null_mut())
                } != 0;
                let error = unsafe { GetLastError() };
                if name == "SeRestorePrivilege" {
                    restore = privilege_enabled(adjusted, error);
                }
            }
        }
    }
    unsafe {
        CloseHandle(token);
    }
    restore
}

/// The elevated operation a [`Context::administrator`] is built for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Elevated {
    Attach,
    Detach,
}

/// A provisioning of an older schema cannot launch (its network filters did not cover the
/// payload), so attaching a folder to it would only change user data for nothing. Detaching stays
/// possible: removal and the user's rollback depend on it.
fn require_attachable_schema(manifest: &ProvisionManifest, operation: Elevated) -> Result<()> {
    if operation == Elevated::Attach && !schema_launches(manifest.schema_version) {
        return Err(reprovision_required(manifest));
    }
    Ok(())
}

/// Only attach strictly needs SeRestorePrivilege (it gives new placeholders a foreign owner).
/// Detach is the documented rollback and stays best effort: re-owning problems are reported
/// per object instead of blocking it.
fn require_privilege(operation: Elevated, restore_enabled: bool) -> Result<()> {
    if operation == Elevated::Attach && !restore_enabled {
        return Err(WorkerError::new(
            "attach_privilege",
            "The administrator token lacks the restore privilege (SeRestorePrivilege), which attaching needs to give new folders to your account",
        ));
    }
    Ok(())
}

/// Opens an object without following a final reparse point.
pub(super) fn open_object(path: &Path, write: bool) -> Result<File> {
    Ok(OpenOptions::new()
        .access_mode(
            READ_CONTROL | FILE_READ_ATTRIBUTES | if write { WRITE_DAC | WRITE_OWNER } else { 0 },
        )
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?)
}

fn identity(file: &File) -> Result<(u64, String)> {
    let mut info: FILE_ID_INFO = unsafe { zeroed() };
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(last("Read folder identity"));
    }
    let id: String = info
        .FileId
        .Identifier
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((info.VolumeSerialNumber, id))
}

fn final_path(file: &File) -> Option<String> {
    let mut buffer = vec![0u16; 4096];
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            0,
        )
    } as usize;
    (n > 0 && n < buffer.len()).then(|| norm(Path::new(&String::from_utf16_lossy(&buffer[..n]))))
}

fn sddl_of(descriptor: &[u8]) -> Result<String> {
    let mut aligned = vec![0u64; descriptor.len().div_ceil(8)];
    unsafe {
        std::ptr::copy_nonoverlapping(
            descriptor.as_ptr(),
            aligned.as_mut_ptr().cast(),
            descriptor.len(),
        );
    }
    let mut text = null_mut();
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            aligned.as_mut_ptr().cast(),
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut text,
            null_mut(),
        )
    } == 0
    {
        return Err(last("Format descriptor"));
    }
    let _memory = Local(text.cast());
    let mut length = 0;
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
    }
    Ok(String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(text, length)
    }))
}

// ---------------------------------------------------------------------------------------
// ACE list rules (canonical order: explicit deny, explicit allow, inherited deny, inherited allow)
// ---------------------------------------------------------------------------------------

fn has_ace(aces: &[Ace], kind: u8, sid: &str, mask: u32, explicit: Option<bool>) -> bool {
    aces.iter().any(|a| {
        a.kind == kind
            && a.sid == sid
            && a.mask & mask == mask
            && explicit.is_none_or(|e| e != a.inherited())
    })
}
fn insert_explicit_deny(aces: &mut Vec<Ace>, ace: Ace) {
    let at = aces
        .iter()
        .position(|a| !a.explicit_deny())
        .unwrap_or(aces.len());
    aces.insert(at, ace);
}
fn insert_explicit_allow(aces: &mut Vec<Ace>, ace: Ace) {
    let at = aces.iter().position(Ace::inherited).unwrap_or(aces.len());
    aces.insert(at, ace);
}
fn insert_inherited_deny(aces: &mut Vec<Ace>, ace: Ace) {
    let at = aces
        .iter()
        .position(|a| a.inherited() && a.kind == 0)
        .unwrap_or(aces.len());
    aces.insert(at, ace);
}

#[derive(Clone, Debug)]
pub struct SandboxSids {
    pub host: String,
    pub account: String,
    pub package: String,
    pub writer: String,
}
impl SandboxSids {
    fn all(&self) -> [&str; 3] {
        [&self.account, &self.package, &self.writer]
    }
    pub(super) fn from_manifest(manifest: &ProvisionManifest) -> Self {
        Self {
            host: manifest.host_sid.clone(),
            account: manifest.user_sid.clone(),
            package: manifest.appcontainer_sid.clone(),
            writer: manifest.writer_sid.clone(),
        }
    }
}

/// Whether an object owned by `owner` must be handed back to the host after detaching.
pub fn needs_reown(owner: &str, sids: &SandboxSids) -> bool {
    sids.all().contains(&owner) && owner != sids.host
}

// ---------------------------------------------------------------------------------------
// Context, journal and manifest persistence
// ---------------------------------------------------------------------------------------

/// An owner lookup injected by tests (`None`: the owner cannot be read).
#[cfg(test)]
type OwnerLookup = Box<dyn Fn(&Path) -> Option<String>>;

/// Everything the operations need from the (privileged) environment; tests build it with
/// synthetic SIDs and temporary folders.
pub struct Context {
    /// Protected provisioning root (holds the manifest and the journals).
    pub root: PathBuf,
    pub sids: SandboxSids,
    pub locations: Locations,
    /// SDDL of the journal and manifest files (host-only).
    pub trusted_sddl: String,
    /// Where attach may add parent-folder entries (never in unit tests unless they ask).
    pub ancestors: AncestorScope,
    /// Keeps the provisioning root pinned for the operation.
    _pin: Option<Pinned>,
    /// Tests only: an owner lookup for the owner check of the attach (an unelevated test cannot
    /// make objects of two owners). Production always reads the real owner.
    #[cfg(test)]
    owner_lookup: Option<OwnerLookup>,
}

fn trusted_for(host: &str) -> String {
    format!("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{host})")
}

impl Context {
    /// Test and library constructor: no privileged verification.
    pub fn new(
        root: PathBuf,
        sids: SandboxSids,
        locations: Locations,
        trusted_sddl: String,
    ) -> Self {
        Self {
            root,
            sids,
            locations,
            trusted_sddl,
            ancestors: AncestorScope::Off,
            _pin: None,
            #[cfg(test)]
            owner_lookup: None,
        }
    }

    /// The owner check of an attach with the real owners (tests may inject a lookup).
    fn check_owners(
        &self,
        root: &Path,
        targets: &[DenyTarget],
        unreadable: scan::Unreadable,
    ) -> Result<scan::OwnersChecked> {
        #[cfg(test)]
        if let Some(lookup) = &self.owner_lookup {
            return scan::check_owners_with(root, targets, &self.sids, lookup.as_ref(), unreadable);
        }
        scan::check_owners_with(root, targets, &self.sids, &scan::owner_of, unreadable)
    }

    /// The elevated path: administrator token, pinned trusted root, a complete manifest whose
    /// account and group still resolve to the manifest SIDs.
    fn administrator(provisioning_root: &Path, operation: Elevated) -> Result<Self> {
        require_administrator()?;
        require_privilege(operation, enable_privileges())?;
        let pin = Pinned::open(provisioning_root, "provisioning root")?;
        pin.require_trusted_owner()?;
        let (manifest, name) = read_manifest(&pin.path)?;
        if name != "provisioning.json" {
            return Err(refuse(
                "The provisioning is incomplete (provisioning.pending); attaching needs a finished setup",
            ));
        }
        require_attachable_schema(&manifest, operation)?;
        Self::from_verified(pin, &manifest)
    }

    pub(super) fn from_verified(pin: Pinned, manifest: &ProvisionManifest) -> Result<Self> {
        validate_manifest(manifest, false)?;
        let writer = appcontainer::writer_name(&manifest.username)?;
        if !verified_account(&manifest.username, &manifest.user_sid, "Account")?
            || !verified_account(&writer, &manifest.writer_sid, "Group")?
        {
            return Err(refuse(
                "The sandbox account or its writer group no longer exists; run `ww sandbox remove`",
            ));
        }
        let host_profile = profile_image_path(&manifest.host_sid).ok().flatten();
        Ok(Self {
            root: pin.path.clone(),
            sids: SandboxSids::from_manifest(manifest),
            locations: Locations::from_manifest(manifest, &pin.path, host_profile),
            trusted_sddl: trusted_for(&manifest.host_sid),
            ancestors: AncestorScope::All,
            _pin: Some(pin),
            #[cfg(test)]
            owner_lookup: None,
        })
    }

    /// For `--deprovision`: the provisioning root is already pinned there and the account and
    /// group were verified by its verification phase. Parent folders are in scope everywhere,
    /// exactly as for detach: removal never adds an entry, and only the exact metadata-only
    /// entries of the verified principals are taken from a parent (a journal-less record's
    /// parents included), so nothing is left naming SIDs that are about to be deleted.
    pub(super) fn from_verified_for_removal(
        pin: &Pinned,
        manifest: &ProvisionManifest,
    ) -> Result<Self> {
        enable_privileges();
        let host_profile = profile_image_path(&manifest.host_sid).ok().flatten();
        let mut context = Self::new(
            pin.path.clone(),
            SandboxSids::from_manifest(manifest),
            Locations::from_manifest(manifest, &pin.path, host_profile),
            trusted_for(&manifest.host_sid),
        );
        context.ancestors = AncestorScope::All;
        Ok(context)
    }

    fn manifest_path(&self) -> PathBuf {
        self.root.join("provisioning.json")
    }

    fn journal_path(&self, id: &str) -> PathBuf {
        self.root.join(journal_name(id))
    }

    /// Flush the journal (temporary file with the host-only ACL, then an atomic rename).
    fn write_journal(&self, journal: &AttachJournal) -> Result<()> {
        write_trusted(
            &self.journal_path(&journal.id),
            &serde_json::to_vec_pretty(journal).map_err(|e| fail(e.to_string()))?,
            &self.trusted_sddl,
        )
    }

    fn find_journal(&self, canonical: &Path) -> Result<Option<AttachJournal>> {
        let wanted = norm(canonical);
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("attachment-") && name.ends_with(".json")) {
                continue;
            }
            let Ok(journal) = read_journal_file(&entry.path()) else {
                continue;
            };
            if norm(&journal.path) == wanted {
                return Ok(Some(journal));
            }
        }
        Ok(None)
    }

    /// Rewrites `provisioning.json` (the manifest is host-writable data; the new file gets
    /// the same protected ACL and replaces the old one atomically).
    fn update_manifest(&self, change: impl FnOnce(&mut ProvisionManifest)) -> Result<()> {
        let path = self.manifest_path();
        let bytes = std::fs::read(&path)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(fail("Oversized provisioning manifest"));
        }
        let mut manifest: ProvisionManifest = serde_json::from_slice(&bytes)
            .map_err(|e| fail(format!("Invalid provisioning manifest: {e}")))?;
        change(&mut manifest);
        // Attachments need schema 6 at least; a newer schema (and with it the condition the
        // network filters were installed with) is never lowered or raised here.
        manifest.schema_version = manifest.schema_version.max(ATTACHMENT_SCHEMA);
        write_trusted(
            &path,
            &serde_json::to_vec_pretty(&manifest).map_err(|e| fail(e.to_string()))?,
            &self.trusted_sddl,
        )
    }

    /// A running host holds the manifest open without delete sharing.
    fn ensure_manifest_free(&self) -> Result<()> {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(self.manifest_path())
        {
            Ok(_) => Ok(()),
            Err(error) => Err(WorkerError::new(
                "attach_in_use",
                format!(
                    "The provisioning manifest is in use ({error}); stop every werkWorker session that uses the sandbox, then try again"
                ),
            )),
        }
    }
}

fn write_trusted(target: &Path, bytes: &[u8], sddl: &str) -> Result<()> {
    let mut temporary = target.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    set_acl(&temporary, sddl)?;
    std::fs::rename(&temporary, target).inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })?;
    Ok(())
}

fn read_journal_file(path: &Path) -> Result<AttachJournal> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > MAX_JOURNAL_BYTES {
        return Err(fail("Invalid attachment journal"));
    }
    let journal: AttachJournal = serde_json::from_slice(&std::fs::read(path)?)
        .map_err(|e| fail(format!("Invalid attachment journal: {e}")))?;
    if journal.schema != JOURNAL_SCHEMA || !valid_id(&journal.id) {
        return Err(fail("Unsupported attachment journal"));
    }
    Ok(journal)
}

// ---------------------------------------------------------------------------------------
// Tree walk
// ---------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct WalkStats {
    pub objects: u64,
    pub changed: u64,
    pub links: u64,
    /// Links met on the way (relative to the walk root, the first few).
    pub link_notes: Vec<String>,
    /// Files with several hard links (counted, listed, never touched).
    pub hardlinks: u64,
    pub hardlink_notes: Vec<String>,
    /// Detach: hard-linked files from which sandbox grants were actually removed.
    pub hardlinks_stripped: u64,
    pub hardlink_stripped_notes: Vec<String>,
    pub protected: u64,
    /// Objects whose integrity label was left alone (own explicit label, protected SACL).
    pub label_skipped: u64,
    pub label_notes: Vec<String>,
    pub failed: u64,
    pub failures: Vec<String>,
    /// Detach: links whose own sandbox entries were removed, handed back to the host, or
    /// left owned by the sandbox (inside protected configuration; the first few listed).
    pub links_stripped: u64,
    pub links_reowned: u64,
    pub links_left_owned: u64,
    pub link_left_notes: Vec<String>,
    /// Detach: objects whose DACL is empty after a change detach made (they had entries only
    /// for the sandbox); the first few full paths. Informational, never a failure.
    pub emptied: u64,
    /// (full plain path, what was left of it).
    pub(super) emptied_notes: Vec<(String, Emptied)>,
}
impl WalkStats {
    /// An object detach left with an empty DACL.
    fn emptied(&mut self, path: &Path, kind: Emptied) {
        self.emptied += 1;
        if self.emptied_notes.len() < MAX_NOTES {
            self.emptied_notes
                .push((plain(path).to_string_lossy().into_owned(), kind));
        }
    }
    fn fail(&mut self, path: &Path, error: impl std::fmt::Display) {
        self.failed += 1;
        if self.failures.len() < 20 {
            self.failures.push(format!("{}: {error}", path.display()));
        }
    }
}

/// Called per object: path, handle, is directory, flag from the parent, statistics; returns the
/// flag for the children.
type Visitor<'a> = dyn FnMut(&Path, &File, bool, bool, &mut WalkStats) -> Result<bool> + 'a;

/// Pre-order walk below `root` (the root itself is not visited). Reparse points are counted
/// and never followed (only a link visitor sees them, as themselves); every object is opened
/// without following and must stay inside the root.
/// `visit(path, handle, is_dir, flag)` returns the flag passed to the children of a directory.
fn walk(
    root: &Path,
    root_flag: bool,
    write: bool,
    tick: &mut dyn FnMut(u64),
    visit: &mut Visitor,
) -> WalkStats {
    walk_with(root, root_flag, write, tick, visit, None, None)
}

/// Called for a file with several names (hard links): only detach uses it, to take access away.
type MultiVisitor<'a> = dyn FnMut(&Path, &File, &mut WalkStats) -> Result<()> + 'a;

/// Called for a link (junction, symbolic link or other reparse point) inside the tree, opened
/// as itself and never followed: path, handle, is directory, has several names. Only detach
/// uses it, to take the link's own sandbox entries away and hand it back. Its target is never
/// opened, and nothing below a link is walked.
type LinkVisitor<'a> = dyn FnMut(&Path, &File, bool, bool, &mut WalkStats) -> Result<()> + 'a;

fn walk_with(
    root: &Path,
    root_flag: bool,
    write: bool,
    tick: &mut dyn FnMut(u64),
    visit: &mut Visitor,
    multi: Option<&mut MultiVisitor>,
    link: Option<&mut LinkVisitor>,
) -> WalkStats {
    walk_access(
        root,
        root_flag,
        &|path| open_object(path, write),
        tick,
        visit,
        multi,
        link,
    )
}

/// [`walk_with`] with the way objects are opened chosen by the caller (the unelevated launch
/// scan needs WRITE_DAC only, which the owner always has).
fn walk_access(
    root: &Path,
    root_flag: bool,
    open: &dyn Fn(&Path) -> Result<File>,
    tick: &mut dyn FnMut(u64),
    visit: &mut Visitor,
    mut multi: Option<&mut MultiVisitor>,
    mut link: Option<&mut LinkVisitor>,
) -> WalkStats {
    let mut stats = WalkStats::default();
    let prefix = format!("{}\\", norm(root));
    let mut pending = vec![(root.to_path_buf(), root_flag)];
    while let Some((dir, flag)) = pending.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                stats.fail(&dir, error);
                continue;
            }
        };
        for entry in entries {
            let Ok(entry) = entry else {
                stats.failed += 1;
                continue;
            };
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else {
                stats.fail(&path, "cannot read attributes");
                continue;
            };
            if is_link(metadata.file_attributes()) {
                stats.links += 1;
                if stats.link_notes.len() < MAX_NOTES {
                    let relative = path.strip_prefix(root).unwrap_or(&path);
                    stats
                        .link_notes
                        .push(relative.to_string_lossy().into_owned());
                }
                if let Some(link) = link.as_mut() {
                    let is_dir = metadata.is_dir();
                    let file = match open(&path) {
                        Ok(file) => file,
                        Err(error) => {
                            stats.fail(&path, error.message);
                            continue;
                        }
                    };
                    // The handle must be the link itself, inside the root: never its target.
                    let inside = final_path(&file).is_some_and(|p| p.starts_with(&prefix));
                    let still_link = file
                        .metadata()
                        .is_ok_and(|m| is_link(m.file_attributes()) && m.is_dir() == is_dir);
                    if !inside || !still_link {
                        stats.fail(&path, "the link changed while it was being processed");
                        continue;
                    }
                    let shared = !is_dir && link_count(&file).map_or(true, |n| n != 1);
                    if let Err(error) = link(&path, &file, is_dir, shared, &mut stats) {
                        stats.fail(&path, error.message);
                    }
                }
                continue;
            }
            let is_dir = metadata.is_dir();
            let file = match open(&path) {
                Ok(file) => file,
                Err(error) => {
                    stats.fail(&path, error.message);
                    continue;
                }
            };
            // The object must be what the listing said: no link swapped in on the way.
            let inside = final_path(&file).is_some_and(|p| p.starts_with(&prefix));
            let still_plain = file
                .metadata()
                .is_ok_and(|m| !is_link(m.file_attributes()) && m.is_dir() == is_dir);
            if !inside || !still_plain {
                stats.fail(&path, "the object changed while it was being processed");
                continue;
            }
            stats.objects += 1;
            if stats.objects.is_multiple_of(PROGRESS_EVERY) {
                tick(stats.objects);
            }
            // A file with several names shares its security descriptor with the other
            // names (a package store, say): changing it would change files outside the
            // folder. Counted and left alone.
            if !is_dir {
                match link_count(&file) {
                    Ok(1) => {}
                    Ok(_) => {
                        stats.hardlinks += 1;
                        if stats.hardlink_notes.len() < MAX_NOTES {
                            let relative = path
                                .strip_prefix(root)
                                .map_or_else(|_| path.clone(), Path::to_path_buf);
                            stats
                                .hardlink_notes
                                .push(relative.to_string_lossy().into_owned());
                        }
                        if let Some(multi) = multi.as_mut()
                            && let Err(error) = multi(&path, &file, &mut stats)
                        {
                            stats.fail(&path, error.message);
                        }
                        continue;
                    }
                    Err(error) => {
                        stats.fail(&path, error.message);
                        continue;
                    }
                }
            }
            match visit(&path, &file, is_dir, flag, &mut stats) {
                Ok(gives) => {
                    if is_dir {
                        pending.push((path, gives));
                    }
                }
                Err(error) => {
                    stats.fail(&path, error.message);
                    if is_dir {
                        pending.push((path, false));
                    }
                }
            }
        }
    }
    stats
}

// ---------------------------------------------------------------------------------------
// Attach
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct AttachReport {
    pub id: String,
    pub path: PathBuf,
    pub objects: u64,
    pub resumed: bool,
    pub already_attached: bool,
    pub links_skipped: u64,
    /// Hard-linked files left alone: "not writable by the sandbox (hard link)".
    pub hardlinks_skipped: u64,
    pub hardlink_files: Vec<String>,
    pub protected_skipped: u64,
    /// Objects that keep their own integrity label (not overridden); listed in `warnings`.
    pub label_skipped: u64,
    pub protected_deny: Vec<String>,
    pub deny_targets: Vec<String>,
    /// Parent folders that carry the metadata-only entry for this folder (attached or shared).
    pub ancestor_grants: Vec<String>,
    /// Parent folders that got a missing entry on a repeated attach of an attached folder.
    pub ancestors_added: Vec<String>,
    pub warnings: Vec<String>,
}

fn grants(sids: &SandboxSids) -> Vec<(String, u32)> {
    sids.all()
        .iter()
        .map(|s| ((*s).to_owned(), SANDBOX_MODIFY))
        .collect()
}

const LABEL_ACE: u8 = 17; // SYSTEM_MANDATORY_LABEL_ACE_TYPE
const LOW_LABEL: &str = "S-1-16-4096";
const LABEL_NO_WRITE_UP: u32 = 1; // SYSTEM_MANDATORY_LABEL_NO_WRITE_UP

/// Mandatory-label part (SACL) of one object.
struct Label {
    /// Self-relative descriptor holding only the label SACL.
    bytes: Vec<u8>,
    control: u16,
    aces: Vec<Ace>,
}

fn read_label(file: &File) -> Result<Label> {
    let (mut sacl, mut sd) = (null_mut(), null_mut());
    status("Read integrity label", unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sacl,
            &mut sd,
        )
    })?;
    let _sd = Local(sd);
    let length = unsafe { GetSecurityDescriptorLength(sd) } as usize;
    let bytes = unsafe { std::slice::from_raw_parts(sd.cast::<u8>(), length) }.to_vec();
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
        return Err(last("Read label control"));
    }
    Ok(Label {
        bytes,
        control,
        aces: label_aces(sacl)?,
    })
}

fn label_aces(sacl: *mut ACL) -> Result<Vec<Ace>> {
    let mut list = Vec::new();
    if sacl.is_null() {
        return Ok(list);
    }
    for index in 0..unsafe { (*sacl).AceCount } as u32 {
        let mut ace = null_mut();
        if unsafe { GetAce(sacl, index, &mut ace) } == 0 {
            return Err(last("Read label ACE"));
        }
        let mut entry = unsafe { parse_ace(ace) }?;
        if entry.kind != LABEL_ACE {
            // Only the label is judged here; other entries are carried as they are.
            (entry.mask, entry.sid) = (0, String::new());
        }
        list.push(entry);
    }
    Ok(list)
}

/// Label entries of a saved self-relative label descriptor.
fn saved_label(bytes: &[u8]) -> Result<(Vec<Ace>, u16)> {
    let mut aligned = vec![0u64; bytes.len().div_ceil(8).max(1)];
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), aligned.as_mut_ptr().cast(), bytes.len());
    }
    let psd = aligned.as_mut_ptr().cast::<c_void>();
    let (mut present, mut defaulted, mut sacl) = (0, 0, null_mut());
    if unsafe { GetSecurityDescriptorSacl(psd, &mut present, &mut sacl, &mut defaulted) } == 0 {
        return Err(last("Read saved label"));
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(psd, &mut control, &mut revision) } == 0 {
        return Err(last("Read saved label control"));
    }
    Ok((
        if present == 0 {
            Vec::new()
        } else {
            label_aces(sacl)?
        },
        control,
    ))
}

/// Replace the label entries of one object (an empty list removes the label) without
/// propagating to children.
fn write_label(file: &File, aces: &[Ace], control: u16) -> Result<()> {
    let acl = build_acl_bytes(aces, ACL_REVISION_DS as u8)?;
    let mut descriptor: SECURITY_DESCRIPTOR = unsafe { zeroed() };
    let psd = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
    if unsafe { InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) } == 0
        || unsafe {
            SetSecurityDescriptorSacl(psd, i32::from(!aces.is_empty()), acl.as_ptr().cast(), 0)
        } == 0
    {
        return Err(last("Build label descriptor"));
    }
    let protected = control & SE_SACL_PROTECTED != 0;
    if unsafe {
        SetSecurityDescriptorControl(
            psd,
            SE_SACL_PROTECTED,
            if protected { SE_SACL_PROTECTED } else { 0 },
        )
    } == 0
    {
        return Err(last("Set label control"));
    }
    // Only the label part: the protected/unprotected SACL flags would need SeSecurityPrivilege.
    let information = LABEL_SECURITY_INFORMATION;
    if unsafe { SetKernelObjectSecurity(file.as_raw_handle(), information, psd) } == 0 {
        return Err(last("Write integrity label"));
    }
    Ok(())
}

fn is_low_label(ace: &Ace) -> bool {
    ace.kind == LABEL_ACE && ace.sid == LOW_LABEL && ace.mask == LABEL_NO_WRITE_UP
}

/// Whether the root still needs the Low label. Refuses a root with another label.
fn root_label_needed(file: &File) -> Result<bool> {
    let label = read_label(file)?;
    if label.aces.is_empty() {
        return Ok(true);
    }
    let already =
        label.aces.len() == 1 && is_low_label(&label.aces[0]) && label.aces[0].flags == OI | CI;
    if already {
        return Ok(false);
    }
    Err(refuse(
        "The folder already has an integrity label of its own; remove it or attach another folder",
    ))
}

/// Explicit, inheritable Low label on the root. Returns whether this call added it.
fn merge_root_label(file: &File) -> Result<bool> {
    if !root_label_needed(file)? {
        return Ok(false);
    }
    let control = read_label(file)?.control;
    let ace = Ace::new(LABEL_ACE, OI | CI, LABEL_NO_WRITE_UP, LOW_LABEL)?;
    write_label(file, &[ace], control)?;
    Ok(true)
}

/// What `inherit_label` did with one descendant.
enum LabelAction {
    /// The object now carries (or already carried) the inherited Low label.
    Done,
    /// Left alone, with the reason.
    Skipped(&'static str),
    /// A folder of the user that carries its own inheritable Low label: attach adds nothing
    /// below it, and detach must not remove what is inherited from it.
    UserLow,
}

/// Gives one descendant the inherited Low label, unless it has its own label or a protected
/// SACL.
fn inherit_label(file: &File, is_dir: bool) -> Result<LabelAction> {
    let label = read_label(file)?;
    if label.control & SE_SACL_PROTECTED != 0 {
        return Ok(LabelAction::Skipped("protected label"));
    }
    if label.aces.iter().any(|a| !is_low_label(a)) {
        return Ok(LabelAction::Skipped("own integrity label"));
    }
    if is_dir
        && label
            .aces
            .iter()
            .any(|a| !a.inherited() && a.flags & (OI | CI) != 0)
    {
        return Ok(LabelAction::UserLow);
    }
    if label.aces.is_empty() {
        let flags = INH | if is_dir { OI | CI } else { 0 };
        let ace = Ace::new(LABEL_ACE, flags, LABEL_NO_WRITE_UP, LOW_LABEL)?;
        write_label(file, &[ace], label.control)?;
    }
    Ok(LabelAction::Done)
}

/// Removes an inherited Low label (the one attach applied). Returns whether it did.
fn strip_label(file: &File) -> Result<bool> {
    let label = read_label(file)?;
    if label.control & SE_SACL_PROTECTED != 0 {
        return Ok(false);
    }
    let kept: Vec<Ace> = label
        .aces
        .iter()
        .filter(|a| !(is_low_label(a) && a.inherited()))
        .cloned()
        .collect();
    if kept.len() == label.aces.len() {
        return Ok(false);
    }
    write_label(file, &kept, label.control)?;
    Ok(true)
}

/// Puts the root's label back as saved; returns whether it is byte-identical afterwards.
fn restore_label(file: &File, journal: &AttachJournal) -> Result<bool> {
    if journal.original_label.is_empty() {
        return Ok(true);
    }
    let original = base64::engine::general_purpose::STANDARD
        .decode(&journal.original_label)
        .map_err(|e| fail(format!("Invalid saved label: {e}")))?;
    // Compared by label entries: the kernel marks an object that ever had a SACL written as
    // "SACL present" even when it holds no entry, which carries no label.
    let (aces, control) = saved_label(&original)?;
    let entries = |list: &[Ace]| list.iter().map(|a| a.bytes.clone()).collect::<Vec<_>>();
    if entries(&read_label(file)?.aces) == entries(&aces) {
        return Ok(true);
    }
    write_label(file, &aces, control)?;
    Ok(entries(&read_label(file)?.aces) == entries(&aces))
}

/// Marks the DACL of one object that has inherited entries as auto-inherited
/// (SE_DACL_AUTO_INHERITED) without changing a single entry. Returns whether it wrote.
///
/// Why this exists: when the inheritable entries of a directory change, NTFS converts every
/// direct child whose DACL is NOT marked auto-inherited into a PROTECTED DACL with explicit
/// copies of its entries (the pre-Windows-2000 rule: a descriptor that does not track
/// inheritance cannot be updated, so it is frozen), whatever control bits the write carried
/// (measured: plain, with UNPROTECTED_DACL_SECURITY_INFORMATION, with AUTO_INHERIT_REQ, and
/// with AUTO_INHERITED all do it; children that carry the bit are left alone, and so are
/// grandchildren). Trees created below a legacy parent have exactly such descriptors (the
/// user's Temp tree on the GitHub windows-2022 runner: `D:(A;ID;...)`, no AI). Without this,
/// attach would protect every direct child of every directory it writes, strip it of the
/// sandbox entries and make detach leave explicit copies behind. Setting the bit first (a
/// control-only write, which does not trigger the conversion) gives such a tree the behaviour
/// of an ordinary one. The bit is the modern default and stays set after detach; the entries
/// themselves are restored as before.
fn mark_auto_inherited(file: &File) -> Result<bool> {
    let security = read_security(file)?;
    if security.control & SE_DACL_AUTO_INHERITED != 0 {
        return Ok(false);
    }
    let Some(aces) = security.aces.as_deref() else {
        return Ok(false);
    };
    // Only an object that has inherited entries can be frozen into explicit copies.
    if !aces.iter().any(Ace::inherited) {
        return Ok(false);
    }
    write_dacl(
        file,
        aces,
        security.control | SE_DACL_AUTO_INHERITED,
        security.revision,
        None,
    )?;
    Ok(true)
}

/// [`mark_auto_inherited`] for every object below `root` (the root itself is written with
/// its own control bits, which its restore must reproduce byte for byte). Links are marked as
/// themselves (never followed); files with several names are left alone like everywhere
/// else. Best effort: an object that cannot be marked is reported again by the walk that
/// follows. Run before the first write that changes inheritable entries, in attach and in
/// detach (files created after attach are not marked).
fn mark_tree_auto_inherited(root: &Path) {
    let mut tick = |_: u64| {};
    let mut visit =
        |_: &Path, file: &File, _: bool, flag: bool, _: &mut WalkStats| -> Result<bool> {
            mark_auto_inherited(file)?;
            Ok(flag)
        };
    let mut link =
        |_: &Path, file: &File, _: bool, shared: bool, _: &mut WalkStats| -> Result<()> {
            if !shared {
                mark_auto_inherited(file)?;
            }
            Ok(())
        };
    walk_with(
        root,
        true,
        true,
        &mut tick,
        &mut visit,
        None,
        Some(&mut link),
    );
}

/// Explicit, inheritable Modify entries for the three sandbox SIDs, merged into the DACL.
fn merge_root_allow(file: &File, sids: &SandboxSids) -> Result<Vec<JournalAce>> {
    let security = read_security(file)?;
    let Some(mut aces) = security.aces.clone() else {
        return Err(refuse(
            "The folder has no access list (everyone has full access); set one first, then attach",
        ));
    };
    let mut added = Vec::new();
    for (sid, mask) in grants(sids) {
        let present = aces.iter().any(|a| {
            a.kind == 0
                && a.sid == sid
                && a.mask & mask == mask
                && !a.inherited()
                && a.flags & (OI | CI) == OI | CI
        });
        if !present {
            insert_explicit_allow(&mut aces, Ace::new(0, OI | CI, mask, &sid)?);
        }
        added.push(JournalAce {
            sid,
            mask,
            flags: OI | CI,
            kind: "allow".into(),
        });
    }
    if aces.len() != security.aces.as_ref().map_or(0, Vec::len) {
        write_dacl(file, &aces, security.control, security.revision, None)?;
    }
    Ok(added)
}

/// Gives one descendant the inherited Modify entries when its parent passes them on. Returns
/// (whether its children get them, whether this object has them): an object behind a protected
/// DACL has them not, and is left without the Low label too.
fn inherit_allow(
    file: &File,
    is_dir: bool,
    parent_gives: bool,
    sids: &SandboxSids,
    stats: &mut WalkStats,
) -> Result<(bool, bool)> {
    let security = read_security(file)?;
    if security.control & SE_DACL_PROTECTED != 0 {
        stats.protected += 1;
        return Ok((false, false));
    }
    if !parent_gives {
        return Ok((false, false));
    }
    let Some(mut aces) = security.aces.clone() else {
        return Ok((false, false));
    };
    let flags = INH | if is_dir { OI | CI } else { 0 };
    let before = aces.len();
    for (sid, mask) in grants(sids) {
        if !has_ace(&aces, 0, &sid, mask, None) {
            aces.push(Ace::new(0, flags, mask, &sid)?);
        }
    }
    if aces.len() != before {
        write_dacl(file, &aces, security.control, security.revision, None)?;
        stats.changed += 1;
    }
    Ok((is_dir, true))
}

/// Explicit deny entries on one target (a protected descendant counts as a target too).
fn ensure_explicit_deny(file: &File, is_dir: bool, mask: u32, sids: &SandboxSids) -> Result<bool> {
    ensure_deny_flags(file, if is_dir { OI | CI } else { 0 }, mask, sids)
}

/// Explicit deny entries with the given inheritance flags.
fn ensure_deny_flags(file: &File, flags: u8, mask: u32, sids: &SandboxSids) -> Result<bool> {
    let security = read_security(file)?;
    let Some(mut aces) = security.aces.clone() else {
        return Err(refuse("The object has no access list"));
    };
    let mut changed = false;
    for sid in sids.all() {
        if has_ace(&aces, DENY_ACE, sid, mask, Some(true)) {
            continue;
        }
        // A narrower entry of ours with the same inheritance (the delete deny of an existing
        // folder, below an ancestor deny) is widened instead of doubled.
        let narrower = aces
            .iter()
            .position(|a| a.kind == DENY_ACE && a.sid == sid && !a.inherited() && a.flags == flags);
        match narrower {
            Some(index) => {
                let widened = aces[index].mask | mask;
                aces[index] = Ace::new(DENY_ACE, flags, widened, sid)?;
            }
            None => insert_explicit_deny(&mut aces, Ace::new(DENY_ACE, flags, mask, sid)?),
        }
        changed = true;
    }
    if changed {
        write_dacl(file, &aces, security.control, security.revision, None)?;
    }
    Ok(changed)
}

fn inherit_deny(
    file: &File,
    is_dir: bool,
    mask: u32,
    sids: &SandboxSids,
    stats: &mut WalkStats,
) -> Result<bool> {
    let security = read_security(file)?;
    let Some(mut aces) = security.aces.clone() else {
        return Ok(false);
    };
    if security.control & SE_DACL_PROTECTED != 0 {
        // Inheritance is blocked here: the deny must be explicit to cover this subtree.
        stats.protected += 1;
        ensure_explicit_deny(file, is_dir, mask, sids)?;
        return Ok(is_dir);
    }
    let flags = INH | if is_dir { OI | CI } else { 0 };
    let before = aces.len();
    for sid in sids.all() {
        if !has_ace(&aces, DENY_ACE, sid, mask, None) {
            insert_inherited_deny(&mut aces, Ace::new(DENY_ACE, flags, mask, sid)?);
        }
    }
    if aces.len() != before {
        write_dacl(file, &aces, security.control, security.revision, None)?;
        stats.changed += 1;
    }
    Ok(is_dir)
}

/// Validate, then check that nothing else is wrong before the first change.
fn prepare_target(ctx: &Context, dir: &Path) -> Result<(PathBuf, File)> {
    if dir.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return Err(refuse("The path contains . or .."));
    }
    let mut guards = Vec::new();
    let canonical = pin_chain(dir, &mut guards)
        .map_err(|e| refuse(format!("{}: {}", dir.display(), e.message)))?;
    check_location(&canonical, &ctx.locations)?;
    check_not_inside_protected(&canonical)?;
    check_volume(&canonical)?;
    let file = open_object(&canonical, true)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || is_link(metadata.file_attributes()) {
        return Err(refuse(
            "The folder is a link or not a plain directory; attach the real folder",
        ));
    }
    if metadata.file_attributes() & CLOUD_ATTRIBUTES != 0 {
        return Err(refuse("Cloud placeholder folders cannot be attached"));
    }
    let owner = read_security(&file)?.owner;
    if owner != ctx.sids.host {
        return Err(refuse(format!(
            "The folder is owned by {owner}, not by you; only folders you own can be attached"
        )));
    }
    Ok((canonical, file))
}

fn journal_missing(canonical: &Path, journal: Option<&Path>) -> WorkerError {
    let file = journal.map_or_else(String::new, |j| {
        format!(
            " (journal file {}; if you have a backup of it, put it back first. Detach keeps an unreadable one beside it as `attachment-<id>.unreadable-<time>`)",
            j.display()
        )
    });
    WorkerError::new(
        "attach_journal_missing",
        format!(
            "{} is recorded as attached but its journal is missing or unreadable{file}; nothing was changed. Run `ww sandbox detach <folder>`: without a readable journal it removes every permission entry of the sandbox from the folder and drops the record, but cannot restore the original permissions. Then attach the folder again",
            plain(canonical).display()
        ),
    )
}

/// State of a journal file: only a parse, schema or size failure is a journal that cannot be
/// used; any other read error is transient and retried by the user.
enum JournalFile {
    Readable,
    Missing,
    Unparsable,
    Io(String),
}

fn classify_journal(path: &Path) -> JournalFile {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return JournalFile::Missing,
        Err(error) => return JournalFile::Io(error.to_string()),
    };
    if !metadata.is_file() || metadata.len() > MAX_JOURNAL_BYTES {
        return JournalFile::Unparsable;
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => return JournalFile::Io(error.to_string()),
    };
    match serde_json::from_slice::<AttachJournal>(&bytes) {
        Err(_) => JournalFile::Unparsable,
        Ok(j) if j.schema != JOURNAL_SCHEMA || !valid_id(&j.id) => JournalFile::Unparsable,
        Ok(_) => JournalFile::Readable,
    }
}

/// Moves an unusable journal out of the `attachment-*.json` pattern, never deleting it: it may
/// still be the only copy of the original permissions for a matching build or a backup.
fn set_aside_journal(file: &Path) -> Result<PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name.strip_suffix(".json").unwrap_or(&name);
    let target = file.with_file_name(format!("{stem}.unreadable-{stamp}"));
    std::fs::rename(file, &target)?;
    Ok(target)
}

/// Where a recorded folder whose path no longer exists is now.
#[derive(Debug, PartialEq)]
enum Whereabouts {
    /// No object with its identity exists on its volume any more.
    Gone,
    /// Still there under another path (moved, renamed, in the Recycle Bin).
    Moved(PathBuf),
    /// Cannot be told: its volume is not there, or the lookup failed.
    Unknown(String),
}

fn parse_file_id(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(bytes)
}

/// Looks the folder up by its (volume serial, file id), wherever it is now: a moved folder keeps
/// both. Read-only, no administrator rights needed, links are never followed (the volume hint
/// is the nearest existing parent of the recorded path, opened as itself).
fn whereabouts(recorded: &Path, volume_serial: u64, file_id: &str) -> Whereabouts {
    let Some(id) = parse_file_id(file_id) else {
        return Whereabouts::Unknown("the recorded folder identity is not valid".into());
    };
    let Some(hint) = recorded
        .ancestors()
        .skip(1)
        .find_map(|parent| open_object(parent, false).ok())
    else {
        return Whereabouts::Unknown(
            "no parent folder of it can be opened; its drive may not be connected".into(),
        );
    };
    match identity(&hint) {
        Ok((serial, _)) if serial == volume_serial => {}
        Ok(_) => {
            return Whereabouts::Unknown(
                "the drive at that path is not the one the folder was attached on; it may not be connected".into(),
            );
        }
        Err(error) => return Whereabouts::Unknown(error.message),
    }
    let descriptor = FILE_ID_DESCRIPTOR {
        dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: ExtendedFileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            ExtendedFileId: FILE_ID_128 { Identifier: id },
        },
    };
    let handle = unsafe {
        OpenFileById(
            hint.as_raw_handle(),
            &descriptor,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let code = unsafe { GetLastError() };
        return match code {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_INVALID_PARAMETER => {
                Whereabouts::Gone
            }
            _ => Whereabouts::Unknown(std::io::Error::from_raw_os_error(code as i32).to_string()),
        };
    }
    let found = unsafe { <File as std::os::windows::io::FromRawHandle>::from_raw_handle(handle) };
    match identity(&found) {
        Ok((serial, id)) if serial == volume_serial && id == file_id => {
            let mut buffer = vec![0u16; 4096];
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    found.as_raw_handle(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    0,
                )
            } as usize;
            if n == 0 || n >= buffer.len() {
                return Whereabouts::Unknown(
                    "the folder still exists, but its current path cannot be read".into(),
                );
            }
            Whereabouts::Moved(plain(Path::new(&String::from_utf16_lossy(&buffer[..n]))))
        }
        Ok(_) => Whereabouts::Unknown("the lookup by identity returned another object".into()),
        Err(error) => Whereabouts::Unknown(error.message),
    }
}

/// For a folder at a recorded path that is not the recorded one: where the recorded one is.
fn moved_hint(recorded: &Path, volume_serial: u64, file_id: &str) -> String {
    match whereabouts(recorded, volume_serial, file_id) {
        Whereabouts::Moved(now) if norm(&now) != norm(recorded) => format!(
            " The folder that was attached is now at {}: move the folder at {} aside, rename or move that one back to it, then repeat",
            now.display(),
            plain(recorded).display()
        ),
        Whereabouts::Gone => format!(
            " The folder that was attached no longer exists: move the folder at {} aside and run `ww sandbox detach` on that path, which then only removes the record",
            plain(recorded).display()
        ),
        _ => String::new(),
    }
}

/// A detach of a recorded path that no longer exists drops the journal and the record only when
/// the folder is gone for good: a moved folder still carries the sandbox's entries, and without
/// its record it would be outside every launch check. Anything that cannot be told keeps them.
fn refuse_if_moved(recorded: &Path, volume_serial: u64, file_id: &str, kept: &str) -> Result<()> {
    match whereabouts(recorded, volume_serial, file_id) {
        Whereabouts::Gone => Ok(()),
        Whereabouts::Moved(now) if norm(&now) == norm(recorded) => Err(WorkerError::new(
            "detach_failed",
            format!(
                "{} exists but cannot be opened at its path; nothing was changed, {kept}. Make sure you can open it (and every folder above it), then repeat the command",
                recorded.display()
            ),
        )),
        Whereabouts::Moved(now) => Err(WorkerError::new(
            "attach_identity_mismatch",
            format!(
                "{} no longer exists, but the folder that was attached there still does, at {} (it was moved, renamed or deleted to the Recycle Bin) and still carries the sandbox's permission entries; nothing was changed, {kept}. Rename or move it back to {} (or restore it from the Recycle Bin), then run `ww sandbox detach \"{}\"` or `ww sandbox attach \"{}\"`",
                recorded.display(),
                now.display(),
                recorded.display(),
                recorded.display(),
                recorded.display()
            ),
        )),
        Whereabouts::Unknown(reason) => Err(WorkerError::new(
            "detach_failed",
            format!(
                "{} no longer exists, and whether the folder that was attached there still exists elsewhere cannot be checked ({reason}); nothing was changed, {kept}. If it was on a drive that is not connected, connect it and repeat the command. If the folder is lost for good, `ww sandbox remove --keep-unrestorable-attachments` removes the sandbox together with this record",
                recorded.display()
            ),
        )),
    }
}

fn explicit_sandbox_entry(aces: &[Ace], sids: &SandboxSids) -> bool {
    aces.iter()
        .any(|a| a.flags & INH == 0 && a.names_sandbox(sids))
}

/// Where the sandbox entries on a folder that no attachment records come from.
#[derive(Debug, PartialEq)]
enum EntrySource {
    /// The folder carries no entry of this sandbox.
    Clean,
    /// An explicit entry on the folder itself, and no parent passes entries on.
    Own,
    /// This parent carries an explicit inheritable allow entry of the sandbox and passes it on.
    Parent(PathBuf),
    /// Only inherited entries that no parent passes on (the folder was moved out of an
    /// attached one, or a parent's entry was removed without updating its children).
    Stale,
    /// Only inherited entries, and this parent's permissions cannot be read.
    Unknown(PathBuf, String),
}

/// Walks the parents of `resolved` (read-only, each opened as itself, links never followed):
/// the nearest one with an explicit inheritable allow entry of the sandbox is where the
/// folder's entries come from. Metadata-only parent entries (not inheritable) and deny entries
/// pass nothing on.
fn entry_source(resolved: &Path, aces: &[Ace], sids: &SandboxSids) -> EntrySource {
    let ours = |a: &Ace| a.names_sandbox(sids);
    if !aces.iter().any(ours) {
        return EntrySource::Clean;
    }
    let own = explicit_sandbox_entry(aces, sids);
    for parent in resolved.ancestors().skip(1) {
        let parent_aces = match open_object(parent, false).and_then(|f| read_security(&f)) {
            Ok(security) => security.aces.unwrap_or_default(),
            // The folder's own entry is enough to clean it; only the hint is lost.
            Err(_) if own => return EntrySource::Own,
            Err(error) => return EntrySource::Unknown(plain(parent), error.message),
        };
        if parent_aces
            .iter()
            .any(|a| ours(a) && !a.denies() && !a.inherited() && a.flags & (OI | CI) != 0)
        {
            return EntrySource::Parent(plain(parent));
        }
    }
    if own {
        EntrySource::Own
    } else {
        EntrySource::Stale
    }
}

/// A fresh attach saves the folder's permissions as "original": entries of the sandbox that
/// are already on it (left by a lost journal, passed on by a parent) must never become part of
/// that. The refusal names the folder whose detach removes them. A folder inside the workspace
/// or an attached folder never gets here: the location rules refuse it first.
fn refuse_sandbox_entries(sids: &SandboxSids, file: &File, canonical: &Path) -> Result<()> {
    let aces = read_security(file)?.aces.unwrap_or_default();
    let folder = plain(canonical);
    let message = match entry_source(canonical, &aces, sids) {
        EntrySource::Clean => return Ok(()),
        EntrySource::Own | EntrySource::Stale => format!(
            "{} already has permission entries of this sandbox that no attachment records (an earlier attach lost its journal, or the folder was moved out of an attached folder); nothing was changed. Run `ww sandbox detach \"{}\"` to remove them, then attach the folder again",
            folder.display(),
            folder.display()
        ),
        EntrySource::Parent(parent) => format!(
            "{} inherits permission entries of this sandbox from {}, which carries them without being attached at that path (an earlier attach lost its journal, or the folder was moved); nothing was changed. Run `ww sandbox detach \"{}\"` to remove them from it and everything in it, then attach this folder again",
            folder.display(),
            parent.display(),
            parent.display()
        ),
        EntrySource::Unknown(parent, error) => format!(
            "{} inherits permission entries of this sandbox, and the permissions of its parent folder {} cannot be read ({error}) to tell where they come from; nothing was changed. Make sure you can read the permissions of {}, then repeat the command",
            folder.display(),
            parent.display(),
            parent.display()
        ),
    };
    Err(WorkerError::new("attach_sandbox_entries", message))
}

/// A folder without record or journal whose entries of this sandbox are its own (an explicit
/// one, or inherited ones that no parent passes on any more): the leftover of a lost attach or
/// of a folder moved out of an attached one. It must pass every location rule (workspace and
/// attached folders included), its entries must not come from a parent (that parent is named
/// instead) and it must not be a recorded or journalled folder under another name.
struct Unrecorded {
    resolved: PathBuf,
    volume_serial: u64,
    file_id: String,
}

fn unrecorded_folder(
    root: &Path,
    locations: &Locations,
    sids: &SandboxSids,
    manifest: &ProvisionManifest,
    dir: &Path,
) -> Result<Option<Unrecorded>> {
    let mut guards = Vec::new();
    let Ok(resolved) = pin_chain(dir, &mut guards) else {
        return Ok(None);
    };
    let Ok(file) = open_object(&resolved, false) else {
        return Ok(None);
    };
    let aces = read_security(&file)
        .ok()
        .and_then(|s| s.aces)
        .unwrap_or_default();
    if !aces.iter().any(|a| a.names_sandbox(sids)) {
        return Ok(None);
    }
    // Inside or around the workspace or an attached folder: the location refusal says why.
    check_location(&resolved, locations).map_err(|e| {
        WorkerError::new(
            "detach_failed",
            format!(
                "{}: the folder carries entries of the sandbox but is not a folder that can be cleaned on its own ({})",
                dir.display(),
                e.message
            ),
        )
    })?;
    match entry_source(&resolved, &aces, sids) {
        EntrySource::Own | EntrySource::Stale => {}
        EntrySource::Clean => return Ok(None),
        EntrySource::Parent(parent) => {
            return Err(WorkerError::new(
                "detach_failed",
                format!(
                    "{} is not attached; the permission entries of the sandbox on it are inherited from {}, which carries them without being attached at that path; nothing was changed. Run `ww sandbox detach \"{}\"`: that removes them from it and everything in it",
                    dir.display(),
                    parent.display(),
                    parent.display()
                ),
            ));
        }
        EntrySource::Unknown(parent, error) => {
            return Err(WorkerError::new(
                "detach_failed",
                format!(
                    "{} is not attached and carries only inherited permission entries of the sandbox; the permissions of its parent folder {} cannot be read ({error}), so where they come from is unknown; nothing was changed. Make sure you can read the permissions of {}, then repeat the command",
                    dir.display(),
                    parent.display(),
                    parent.display()
                ),
            ));
        }
    }
    let (volume_serial, file_id) = identity(&file)?;
    let mut owners: Vec<PathBuf> = manifest
        .attachments
        .iter()
        .filter(|a| (a.volume_serial, &a.file_id) == (volume_serial, &file_id))
        .map(|a| a.path.clone())
        .collect();
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        if let Ok(journal) = read_journal_file(&entry.path())
            && (journal.volume_serial, &journal.file_id) == (volume_serial, &file_id)
        {
            owners.push(journal.path);
        }
    }
    if let Some(owner) = owners.first() {
        return Err(WorkerError::new(
            "attach_identity_mismatch",
            format!(
                "{} is the folder recorded as attached at {} (it was moved or renamed); nothing was changed, the journal and the record were kept. Rename or move it back to {}, then run `ww sandbox detach \"{}\"` or `ww sandbox attach \"{}\"` there",
                dir.display(),
                owner.display(),
                owner.display(),
                owner.display(),
                owner.display()
            ),
        ));
    }
    Ok(Some(Unrecorded {
        resolved,
        volume_serial,
        file_id,
    }))
}

/// The attach logic around the privileged calls; every mutation is journalled first.
pub fn attach_with(
    ctx: &Context,
    dir: &Path,
    deny: &DenyList,
    accept_large: bool,
) -> Result<AttachReport> {
    // No sandbox run of the provisioning may be active (it would write into the folder while
    // its checks do not cover it), crashed, or still unchecked.
    let _lock = hold_invocation_lock(&ctx.root)?;
    if std::fs::symlink_metadata(ctx.root.join("incomplete-run.json")).is_ok() {
        return Err(WorkerError::new(
            "cleanup_required",
            "A sandbox run did not finish cleanly (incomplete-run.json); no folder is attached until that is cleaned up. Run `ww sandbox status` to see it",
        ));
    }
    let (canonical, root_file) = prepare_target(ctx, dir)?;
    // Only a NEW folder waits for an open check (that check would not cover it); completing
    // the interrupted attach of a journalled folder adds nothing.
    if ctx.find_journal(&canonical)?.is_none() && run_unchecked(&ctx.root) {
        return Err(WorkerError::new(
            "attach_run_unchecked",
            "The check after the last sandbox run has not run yet (the run may have been stopped); a folder attached now would not be covered by it. Start any sandbox run once (it runs that check first), reconnect an attached folder that is missing, or detach it with `ww sandbox detach <folder>`; then attach the folder",
        ));
    }
    let journal_found = ctx.find_journal(&canonical)?;
    // `check_location` lets an attached folder through; a recorded attachment without its
    // journal must never be attached again over the existing entries.
    if journal_found.is_none()
        && ctx
            .locations
            .attached
            .iter()
            .any(|a| norm(a) == norm(&canonical))
    {
        let file = read_manifest_file(&ctx.manifest_path()).and_then(|m| {
            m.attachments
                .iter()
                .find(|a| norm(&a.path) == norm(&canonical))
                .map(|a| ctx.journal_path(&a.id))
        });
        return Err(journal_missing(&canonical, file.as_deref()));
    }
    if journal_found.is_none() {
        refuse_sandbox_entries(&ctx.sids, &root_file, &canonical)?;
    }
    let (existing, resumed) = match journal_found {
        Some(journal) if journal.status == AttachmentState::Attached => {
            return retry_ancestors(ctx, &canonical, &root_file, journal);
        }
        Some(journal) if journal.status == AttachmentState::Detaching => {
            return Err(WorkerError::new(
                "attach_pending",
                "This folder is being detached; finish with `ww sandbox detach` first",
            ));
        }
        Some(journal) => {
            // Completing an interrupted attach: only for the very folder that was started.
            let (serial, id) = identity(&root_file)?;
            if (serial, id.as_str()) != (journal.volume_serial, journal.file_id.as_str()) {
                return Err(WorkerError::new(
                    "attach_identity_mismatch",
                    format!(
                        "{} is not the folder whose attach was interrupted (it was replaced or moved since); nothing was changed. Put the original folder back and attach again to complete it; if the original is gone, move this folder aside and run `ww sandbox detach <folder>`, which checks that it is gone and then only removes the record.{}",
                        plain(&canonical).display(),
                        moved_hint(&journal.path, journal.volume_serial, &journal.file_id)
                    ),
                ));
            }
            // A check the folder owes (it was away, or a run never finished) runs BEFORE this
            // attach protects anything: protection would make what the sandbox planted look
            // like the user's. Findings then block launches as usual.
            if let Some(baseline) = pending_baseline(&ctx.root, &journal.id) {
                let known = verified_known(&canonical, &journal.deny_targets, &ctx.sids);
                compare_and_record(
                    &ctx.root,
                    &canonical,
                    &ctx.sids,
                    &journal.id,
                    &known,
                    &baseline,
                )?;
                drop_pending(&ctx.root, &journal.id)?;
            }
            (Some(journal), true)
        }
        None => (None, false),
    };
    progress("Counting files and folders...");
    let mut last_report = 0;
    let preflight = preflight_tree(&canonical, deny, &mut |n| {
        if n >= last_report + 10_000 || n < 10_000 && n > last_report {
            last_report = n;
            progress(format!("Counting... {n} objects"));
        }
    })?;
    if preflight.objects() > CONFIRM_OBJECTS && !accept_large {
        return Err(WorkerError::new(
            "attach_confirmation_required",
            format!(
                "The folder has {} files and folders (more than {CONFIRM_OBJECTS}); confirm explicitly to attach it",
                preflight.objects()
            ),
        ));
    }
    // The owners of the deny targets, read with the real SIDs before anything on disk changes
    // (a resumed attach runs it again: it never sets the flag without the check).
    let owners = ctx.check_owners(&canonical, &preflight.deny, scan::Unreadable::Refuse)?;
    ctx.ensure_manifest_free()?;
    let mut journal = match existing {
        Some(journal) => journal,
        None => {
            let security = read_security(&root_file)?;
            if security.aces.is_none() {
                return Err(refuse(
                    "The folder has no access list (everyone has full access); set one first, then attach",
                ));
            }
            let (volume_serial, file_id) = identity(&root_file)?;
            AttachJournal {
                schema: JOURNAL_SCHEMA,
                id: uuid::Uuid::new_v4().simple().to_string()[..12].to_owned(),
                path: plain(&canonical),
                status: AttachmentState::Attaching,
                volume_serial,
                file_id,
                host_sid: ctx.sids.host.clone(),
                account_sid: ctx.sids.account.clone(),
                package_sid: ctx.sids.package.clone(),
                writer_sid: ctx.sids.writer.clone(),
                original_owner: security.owner.clone(),
                original_descriptor: base64::engine::general_purpose::STANDARD
                    .encode(&security.bytes),
                original_sddl: sddl_of(&security.bytes)?,
                original_label: base64::engine::general_purpose::STANDARD
                    .encode(read_label(&root_file)?.bytes),
                label_added: false,
                added_aces: grants(&ctx.sids)
                    .into_iter()
                    .map(|(sid, mask)| JournalAce {
                        sid,
                        mask,
                        flags: OI | CI,
                        kind: "allow".into(),
                    })
                    .collect(),
                deny_targets: preflight.deny.clone(),
                created_placeholders: Vec::new(),
                prelabelled: Vec::new(),
                ancestors_denied: false,
                dirs_delete_denied: false,
                owners_checked: false,
                secret_patterns: Vec::new(),
                raw_env_secret: false,
                ancestor_grants: Vec::new(),
                phase: "journal".into(),
                objects_total: preflight.objects(),
                objects_done: 0,
            }
        }
    };
    // Resumed attachments keep their original descriptor; deny targets are refreshed from the
    // tree so files created meanwhile are covered too.
    if resumed {
        journal.deny_targets = preflight.deny.clone();
        journal.objects_total = preflight.objects();
    }
    // Directories this attach will create (empty, protected) are journalled before they
    // exist, so detach can take them away again.
    for dir in &preflight.to_create {
        if !journal.created_placeholders.contains(dir) {
            journal.created_placeholders.push(dir.clone());
        }
    }
    journal.ancestors_denied = true;
    journal.dirs_delete_denied = true;
    journal.owners_checked = true;
    (journal.secret_patterns, journal.raw_env_secret) = deny.recorded_secrets();
    if serde_json::to_vec_pretty(&journal).map_or(usize::MAX, |b| b.len()) > MAX_DENY_JSON_BYTES {
        return Err(refuse(
            "The journal for this folder would be too large to record safely; attach a smaller folder",
        ));
    }
    // 1. Journal first: nothing has changed on the folder yet (or not more than before).
    ctx.write_journal(&journal)?;
    let manifest_entry = |journal: &AttachJournal, state| Attachment {
        id: journal.id.clone(),
        path: journal.path.clone(),
        volume_serial: journal.volume_serial,
        file_id: journal.file_id.clone(),
        deny_paths: deny_summary(&journal.deny_targets),
        state,
    };
    let entry = manifest_entry(&journal, AttachmentState::Attaching);
    ctx.update_manifest(|m| upsert(&mut m.attachments, entry))?;
    // 2-. Trees whose DACLs are not auto-inherited (see `mark_auto_inherited`) first: otherwise
    // the first change to a folder's inheritable entries protects its direct children.
    mark_tree_auto_inherited(&canonical);
    // 2a. Placeholders FIRST, before the sandbox has any right on the folder: created with the
    // user as owner, with their denies already in place.
    journal.phase = "placeholders".into();
    for dir in journal.created_placeholders.clone() {
        create_placeholder(
            &canonical,
            &dir,
            &ctx.sids.host,
            &journal.deny_targets,
            &ctx.sids,
        )?;
    }
    crash_point("after_placeholders")?;
    // 2b. Root entries, merged into the existing DACL.
    progress("Granting access on the folder...");
    journal.phase = "root".into();
    journal.added_aces = merge_root_allow(&root_file, &ctx.sids)?;
    // The root itself may not be renamed either (the grant includes DELETE on it, and a rename
    // inside its parent needs nothing else): `project` -> `.git` next to the user's other
    // folders would be user-owned metadata the sandbox filled. Restored with the descriptor.
    ensure_deny_flags(&root_file, 0, DIR_DENY, &ctx.sids)?;
    // The AppContainer payload runs at Low integrity: without a Low label the mandatory
    // no-write-up rule would block every write to existing Medium files. A resumed attach
    // keeps the "added" mark of the first run.
    // The intent goes to disk BEFORE the label is written: a crash in between must not leave
    // Low labels that detach would not know to remove.
    if root_label_needed(&root_file)? && !journal.label_added {
        journal.label_added = true;
        ctx.write_journal(&journal)?;
    }
    crash_point("before_label")?;
    merge_root_label(&root_file)?;
    crash_point("after_label")?;
    ctx.write_journal(&journal)?;
    // 3. Inheritance walk (idempotent, so a crash simply reruns it).
    journal.phase = "inherit".into();
    let total = journal.objects_total;
    let mut tick = |n: u64| progress(format!("Applying permissions... {n}/{total}"));
    let sids = ctx.sids.clone();
    let mut label_skipped_dirs = std::collections::HashSet::new();
    // No label inside protected paths and below the user's own Low labels.
    let mut no_label_below = std::collections::HashSet::new();
    // Pre-existing folders cannot be renamed or deleted by the sandbox (a rename to `.git`
    // would keep the user as owner): not below a dependency tree, not inside protected paths
    // (they have their own, inheritable denies).
    let mut modules_below = std::collections::HashSet::<PathBuf>::new();
    let mut protected_below = std::collections::HashSet::<PathBuf>::new();
    let deny_keys: std::collections::HashSet<String> = journal
        .deny_targets
        .iter()
        .map(|t| norm(&canonical.join(&t.path)))
        .collect();
    let inherited = walk(
        &canonical,
        true,
        true,
        &mut tick,
        &mut |path, file, is_dir, flag, stats| {
            let (gives, granted) = inherit_allow(file, is_dir, flag, &sids, stats)?;
            let protected_path = !deny_keys.is_empty() && deny_keys.contains(&norm(path));
            let below_quiet = path
                .parent()
                .is_some_and(|parent| no_label_below.contains(parent));
            if is_dir {
                let parent = path.parent();
                let in_modules = parent.is_some_and(|p| modules_below.contains(p));
                if in_modules
                    || path.file_name().is_some_and(|n| {
                        crate::protected_paths::is_dependency_dir_name(&n.to_string_lossy())
                    })
                {
                    modules_below.insert(path.to_path_buf());
                }
                let in_protected =
                    protected_path || parent.is_some_and(|p| protected_below.contains(p));
                if in_protected {
                    protected_below.insert(path.to_path_buf());
                }
                if granted && !in_modules && !in_protected {
                    ensure_deny_flags(file, 0, DIR_DENY, &sids)?;
                }
            }
            if !granted || protected_path || below_quiet {
                if is_dir && (protected_path || below_quiet) {
                    no_label_below.insert(path.to_path_buf());
                }
                return Ok(gives);
            }
            // Below a directory that keeps its own label the children inherit that one.
            let reason = if path
                .parent()
                .is_some_and(|parent| label_skipped_dirs.contains(parent))
            {
                Some("below an object with its own label")
            } else {
                match inherit_label(file, is_dir)? {
                    LabelAction::Done => None,
                    LabelAction::Skipped(reason) => Some(reason),
                    LabelAction::UserLow => {
                        no_label_below.insert(path.to_path_buf());
                        let relative = path
                            .strip_prefix(&canonical)
                            .map_or_else(|_| path.to_path_buf(), Path::to_path_buf)
                            .to_string_lossy()
                            .into_owned();
                        if !journal.prelabelled.contains(&relative) {
                            if journal.prelabelled.len() >= MAX_PRELABELLED {
                                return Err(refuse(
                                    "The folder has too many sub-folders with their own Low integrity label",
                                ));
                            }
                            journal.prelabelled.push(relative);
                            ctx.write_journal(&journal)?;
                        }
                        None
                    }
                }
            };
            if let Some(reason) = reason {
                stats.label_skipped += 1;
                if stats.label_notes.len() < MAX_NOTES {
                    stats
                        .label_notes
                        .push(format!("{} ({reason})", path.display()));
                }
                if is_dir {
                    label_skipped_dirs.insert(path.to_path_buf());
                }
            }
            Ok(gives)
        },
    );
    if inherited.failed > 0 {
        return Err(incomplete("apply the permissions", &inherited, &journal));
    }
    journal.objects_done = inherited.objects;
    ctx.write_journal(&journal)?;
    // 4. Deny entries.
    journal.phase = "deny".into();
    let mut warnings = preflight.warnings.clone();
    // Repository folders the sandbox made that were accepted as inert (design 18.9, D-impl-137).
    warnings.extend(owners.inert_git.iter().map(|shown| sandbox_git_note(shown)));
    if inherited.label_skipped > 0 {
        warnings.push(format!(
            "{} objects keep their own integrity label and stay closed to the sandbox, for example {}",
            inherited.label_skipped,
            inherited.label_notes.first().map_or("", String::as_str)
        ));
    }
    let mut protected_deny = Vec::new();
    let mut applied = Vec::new();
    for target in journal.deny_targets.clone() {
        progress(format!("Protecting {}...", target.path));
        let path = canonical.join(&target.path);
        // Never through a link in a parent folder: the entry would be applied outside the
        // attached folder (design 18.3; also for an older journal or a resumed attach).
        match link_in_path(&canonical, &target.path, false) {
            PathLink::Link => {
                warnings.push(format!(
                    "{} lies behind a link: NOT protected; skipped",
                    target.path
                ));
                continue;
            }
            PathLink::Unchecked => {
                warnings.push(format!(
                    "{} cannot be checked: NOT protected; skipped",
                    target.path
                ));
                continue;
            }
            PathLink::Clear => {}
        }
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            warnings.push(format!("{} no longer exists; skipped", target.path));
            continue;
        };
        if is_link(metadata.file_attributes()) {
            warnings.push(format!("{} is a link: NOT protected; skipped", target.path));
            continue;
        }
        let is_dir = metadata.is_dir();
        let live = DenyTarget {
            dir: is_dir,
            ..target.clone()
        };
        let mask = live.mask();
        let file = open_object(&path, true)?;
        if !is_dir && link_count(&file)? > 1 {
            warnings.push(format!("{}: {HARD_LINK_NOTE}; skipped", target.path));
            continue;
        }
        ensure_explicit_deny(&file, is_dir, mask, &ctx.sids)?;
        if is_dir {
            let sids = ctx.sids.clone();
            let below = walk(
                &path,
                true,
                true,
                &mut |_| {},
                &mut |_, file, is_dir, _, stats| inherit_deny(file, is_dir, mask, &sids, stats),
            );
            if below.failed > 0 {
                return Err(incomplete("protect the folder", &below, &journal));
            }
            if below.protected > 0 {
                protected_deny.push(target.path.clone());
            }
        }
        applied.push(target.path.clone());
    }
    // The directories above protected paths may not be deleted or renamed, or the protected
    // path could be recreated empty under the same name (`.github` renamed, then a new
    // `.github\workflows\x.yml`). Creating other files inside them stays allowed.
    for relative in ancestors_of(&journal.deny_targets) {
        let path = canonical.join(&relative);
        match link_in_path(&canonical, &relative, false) {
            PathLink::Link => continue,
            PathLink::Unchecked => {
                warnings.push(format!(
                    "{relative} cannot be checked: NOT protected; skipped"
                ));
                continue;
            }
            PathLink::Clear => {}
        }
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_link(metadata.file_attributes()) || !metadata.is_dir() {
            warnings.push(format!("{relative} is not a plain folder; skipped"));
            continue;
        }
        progress(format!("Protecting {relative} against deletion..."));
        let file = open_object(&path, true)?;
        ensure_deny_flags(&file, 0, ANCESTOR_DENY, &ctx.sids)?;
    }
    // 4b. The parent folders get the metadata-only entry git needs to create directories below
    // them. Planned from the live permissions, journalled, then applied; a parent that cannot
    // be changed only costs git inside the folder, so it is a warning and never fails the attach.
    journal.phase = "ancestors".into();
    let (planned, planning) =
        ancestors::plan(ctx, &canonical, &journal.id, &journal.ancestor_grants, true);
    warnings.extend(planning);
    journal.ancestor_grants = planned;
    ctx.write_journal(&journal)?;
    crash_point("after_ancestor_plan")?;
    if !journal.ancestor_grants.is_empty() {
        progress("Granting the parent folders read-attributes access...");
    }
    let (in_place, failed) = ancestors::apply(&journal.ancestor_grants);
    warnings.extend(failed);
    if in_place != journal.ancestor_grants {
        journal.ancestor_grants = in_place;
        ctx.write_journal(&journal)?;
    }
    // 5. Done: the journal says attached before the manifest does.
    journal.status = AttachmentState::Attached;
    journal.phase = "done".into();
    ctx.write_journal(&journal)?;
    let entry = manifest_entry(&journal, AttachmentState::Attached);
    ctx.update_manifest(|m| upsert(&mut m.attachments, entry))?;
    Ok(AttachReport {
        id: journal.id,
        path: journal.path,
        objects: inherited.objects,
        resumed,
        already_attached: false,
        links_skipped: inherited.links,
        hardlinks_skipped: inherited.hardlinks,
        hardlink_files: inherited.hardlink_notes.clone(),
        protected_skipped: inherited.protected,
        label_skipped: inherited.label_skipped,
        protected_deny,
        deny_targets: applied,
        ancestor_grants: ancestor_paths(&journal.ancestor_grants),
        ancestors_added: Vec::new(),
        warnings,
    })
}

/// Repeating the attach of an attached folder: only the parent-folder entries that an earlier
/// attach could not set (it then only warned) are retried. The folder itself is not touched;
/// the journal records the missing entries before they are applied, like the first attach.
fn retry_ancestors(
    ctx: &Context,
    canonical: &Path,
    root_file: &File,
    mut journal: AttachJournal,
) -> Result<AttachReport> {
    let mut warnings = Vec::new();
    let mut added = Vec::new();
    // Only the very folder that was attached gets entries; a replaced one is left alone.
    let same_folder = identity(root_file).is_ok_and(|(serial, id)| {
        (serial, id.as_str()) == (journal.volume_serial, journal.file_id.as_str())
    });
    if same_folder {
        let (planned, planning) =
            ancestors::plan(ctx, canonical, &journal.id, &journal.ancestor_grants, true);
        warnings.extend(planning);
        // Decided from the live permissions: every planned grant goes to the idempotent apply,
        // which writes only what is really absent. The journal records the union first.
        let recorded = journal.ancestor_grants.clone();
        if !planned.is_empty() {
            let mut candidate = journal.clone();
            candidate.ancestor_grants = merge_grants(&recorded, &planned);
            if candidate.ancestor_grants != recorded {
                ctx.write_journal(&candidate)?;
            }
            let (in_place, written, failed) = ancestors::apply_reporting(&planned);
            warnings.extend(failed);
            journal.ancestor_grants = merge_grants(&recorded, &in_place);
            if journal.ancestor_grants != candidate.ancestor_grants {
                ctx.write_journal(&journal)?;
            }
            if !written.is_empty() {
                progress("Granting the missing parent folders read-attributes access...");
            }
            added = ancestor_paths(&written);
        }
    }
    if added.is_empty() {
        warnings.insert(0, "Already attached; nothing was changed".into());
    }
    Ok(AttachReport {
        id: journal.id,
        path: journal.path,
        objects: journal.objects_total,
        resumed: false,
        already_attached: added.is_empty(),
        links_skipped: 0,
        hardlinks_skipped: 0,
        hardlink_files: Vec::new(),
        protected_skipped: 0,
        label_skipped: 0,
        protected_deny: Vec::new(),
        deny_targets: journal
            .deny_targets
            .iter()
            .map(|t| t.path.clone())
            .collect(),
        ancestor_grants: ancestor_paths(&journal.ancestor_grants),
        ancestors_added: added,
        warnings,
    })
}

/// `recorded` plus `extra`: grants of one folder (same identity) join their principals.
fn merge_grants(recorded: &[AncestorGrant], extra: &[AncestorGrant]) -> Vec<AncestorGrant> {
    let mut merged = recorded.to_vec();
    for grant in extra {
        match merged
            .iter_mut()
            .find(|m| (m.volume_serial, &m.file_id) == (grant.volume_serial, &grant.file_id))
        {
            Some(existing) => {
                for sid in &grant.sids {
                    if !existing.sids.contains(sid) {
                        existing.sids.push(sid.clone());
                    }
                }
            }
            None => merged.push(grant.clone()),
        }
    }
    merged
}

/// Every directory between the root (exclusive) and each protected path (exclusive), once.
fn ancestors_of(targets: &[DenyTarget]) -> Vec<String> {
    let own: std::collections::HashSet<String> = targets
        .iter()
        .map(|t| t.path.to_ascii_lowercase())
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut result = Vec::new();
    for target in targets.iter().filter(|t| t.guards_ancestors()) {
        let parts: Vec<&str> = target.path.split('\\').collect();
        for end in 1..parts.len() {
            let ancestor = parts[..end].join("\\");
            let key = ancestor.to_ascii_lowercase();
            if !own.contains(&key) && seen.insert(key) {
                result.push(ancestor);
            }
        }
    }
    result.sort();
    result
}

/// Whether a folder has no entries. Enumerated on a second handle (opened without following a
/// reparse point) that must be the very object `expected` was opened on, so a swapped-in
/// junction is never listed.
fn dir_is_empty(path: &Path, expected: &File) -> Result<bool> {
    let list = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = list.metadata()?;
    if !metadata.is_dir()
        || is_link(metadata.file_attributes())
        || identity(&list)? != identity(expected)?
    {
        return Err(refuse("A folder changed while it was being checked"));
    }
    let mut buffer = vec![0u64; 4096];
    let mut first = true;
    loop {
        let ok = unsafe {
            GetFileInformationByHandleEx(
                list.as_raw_handle(),
                if first {
                    FileIdBothDirectoryRestartInfo
                } else {
                    FileIdBothDirectoryInfo
                },
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
            )
        };
        first = false;
        if ok == 0 {
            return if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                Ok(true)
            } else {
                Err(last("List folder"))
            };
        }
        let mut offset = 0usize;
        loop {
            let entry = unsafe {
                &*buffer
                    .as_ptr()
                    .cast::<u8>()
                    .add(offset)
                    .cast::<FILE_ID_BOTH_DIR_INFO>()
            };
            let length = (entry.FileNameLength / 2) as usize;
            let name = unsafe { std::slice::from_raw_parts(entry.FileName.as_ptr(), length) };
            if name != [b'.' as u16] && name != [b'.' as u16, b'.' as u16] {
                return Ok(false);
            }
            if entry.NextEntryOffset == 0 {
                break;
            }
            offset += entry.NextEntryOffset as usize;
        }
    }
}

/// A folder with the given owner, created in one call (the owner is part of the creation, so
/// there is no moment where an elevated creator owns it).
fn create_dir_owned(path: &Path, owner: &str) -> Result<()> {
    let sid = parse_sid(owner)?;
    let mut descriptor: SECURITY_DESCRIPTOR = unsafe { zeroed() };
    let psd = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
    if unsafe { InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) } == 0
        || unsafe { SetSecurityDescriptorOwner(psd, sid.0, 0) } == 0
    {
        return Err(last("Build placeholder descriptor"));
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: psd,
        bInheritHandle: 0,
    };
    let wide_path = wide(path)?;
    if unsafe { CreateDirectoryW(wide_path.as_ptr(), &attributes) } == 0 {
        return Err(last("Create placeholder folder"));
    }
    Ok(())
}

fn placeholder_problem(relative: &str, why: &str) -> WorkerError {
    WorkerError::new(
        "attach_placeholder",
        format!(
            "The protected folder {relative} {why}. Nothing was handed over; review it, then run `ww sandbox detach` and attach again"
        ),
    )
}

/// Creates one placeholder directory below the (canonical) root, owned by the user from the
/// start, with its deny entries applied before anything is granted to the sandbox. An
/// existing placeholder (resume) is accepted only if it is a plain, empty folder owned by the
/// user; anything else may have been made by the sandbox and is refused, never re-owned.
fn create_placeholder(
    root: &Path,
    relative: &str,
    host: &str,
    targets: &[DenyTarget],
    sids: &SandboxSids,
) -> Result<()> {
    normalize_relative(relative)?;
    let path = root.join(relative);
    let existed = match std::fs::symlink_metadata(&path) {
        Ok(m) if m.is_dir() && !is_link(m.file_attributes()) => true,
        Ok(_) => {
            return Err(placeholder_problem(
                relative,
                "is now a file or a link instead of a folder",
            ));
        }
        Err(_) => {
            let parent = path.parent().unwrap_or(root);
            if !std::fs::symlink_metadata(parent)
                .is_ok_and(|m| m.is_dir() && !is_link(m.file_attributes()))
            {
                return Err(placeholder_problem(
                    relative,
                    "cannot be created: its parent is not a plain folder",
                ));
            }
            create_dir_owned(&path, host)?;
            false
        }
    };
    let file = open_object(&path, true)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || is_link(metadata.file_attributes()) {
        return Err(placeholder_problem(
            relative,
            "was replaced while it was created",
        ));
    }
    if read_security(&file)?.owner != host {
        return Err(placeholder_problem(
            relative,
            "is not owned by you (the sandbox may have created it)",
        ));
    }
    let leaf = targets
        .iter()
        .find(|t| t.path.eq_ignore_ascii_case(relative));
    // A guard-only placeholder (`.github` above `.github\workflows`) may hold other
    // placeholders and files (its deny only forbids delete/rename); a leaf must be empty.
    if existed && leaf.is_some() && !dir_is_empty(&path, &file)? {
        return Err(placeholder_problem(relative, "is not empty"));
    }
    if let Some(target) = leaf {
        let mask = DenyTarget {
            dir: true,
            ..target.clone()
        }
        .mask();
        ensure_explicit_deny(&file, true, mask, sids)?;
    } else if ancestors_of(targets)
        .iter()
        .any(|a| a.eq_ignore_ascii_case(relative))
    {
        ensure_deny_flags(&file, 0, ANCESTOR_DENY, sids)?;
    }
    Ok(())
}

fn upsert(list: &mut Vec<Attachment>, entry: Attachment) {
    match list.iter_mut().find(|a| a.id == entry.id) {
        Some(slot) => *slot = entry,
        None => list.push(entry),
    }
}

fn incomplete(what: &str, stats: &WalkStats, journal: &AttachJournal) -> WorkerError {
    WorkerError::new(
        "attach_failed",
        format!(
            "Could not {what} for {} objects (for example {}). The journal {} was kept: run `ww sandbox attach` again to resume or `ww sandbox detach` to roll back.",
            stats.failed,
            stats.failures.first().map_or("no detail", String::as_str),
            journal_name(&journal.id)
        ),
    )
}

// ---------------------------------------------------------------------------------------
// Detach
// ---------------------------------------------------------------------------------------

#[derive(Debug, Default, Serialize)]
pub struct DetachReport {
    pub id: String,
    pub path: PathBuf,
    pub folder_missing: bool,
    /// The root's descriptor is byte-identical to the one saved at attach time.
    pub root_restored_exactly: bool,
    pub objects: u64,
    pub stripped: u64,
    pub reowned: u64,
    /// Inherited Low labels (applied by attach) removed below the root.
    pub labels_removed: u64,
    /// Links (junctions, symbolic links) met: never followed. Their own sandbox entries are
    /// removed and their owner handed back like any object's (counted in `stripped` and
    /// `reowned`).
    pub links_skipped: u64,
    /// Hard-linked files detach found (their label and owner are never changed).
    pub hardlinks_skipped: u64,
    /// Of those, the ones from which sandbox grants were removed.
    pub hardlinks_stripped: u64,
    /// Placeholder directories removed again (they were empty).
    pub placeholders_removed: u64,
    /// Objects named like a protected-path entry (`.git`, `.husky`, `.vscode`, `.werkworker`,
    /// `.idea`, `.npmrc`, ...) or below one, created by the sandbox, that were NOT handed over
    /// to the user.
    pub left_sandbox_owned: u64,
    /// Host-owned objects named like a protected-path entry (`.git`, `.husky`, `.vscode`,
    /// `.werkworker`, `.github\workflows`, `.idea`, `.npmrc`, ...) found
    /// without the sandbox deny entries (created after the attach, never protected): review them.
    pub unprotected_metadata: Vec<String>,
    /// Parent folders whose metadata-only entry for this attachment was removed.
    pub ancestors_removed: Vec<String>,
    /// Parent folders whose entry stays because another attached folder still needs it.
    pub ancestors_kept: Vec<String>,
    /// Everything that could not be restored exactly.
    pub problems: Vec<String>,
    pub journal_removed: bool,
    /// The attach journal was missing or unreadable: the sandbox entries were removed but the
    /// original permissions could not be restored.
    pub journal_missing: bool,
}

/// Remove the three sandbox SIDs' entries from one object and hand sandbox-owned objects
/// back to the host. Returns (changed, reowned).
#[cfg(test)]
fn strip_object(file: &File, sids: &SandboxSids) -> Result<(bool, bool)> {
    strip_with(file, sids, false).map(|(stripped, reowned, _, _)| (stripped, reowned))
}

/// Whether an object at this path (relative to the folder) is one the sandbox could have
/// created to run code with the user's rights later: an entry of the protected-path table
/// (`.git`, `.husky`, `.vscode`, `.werkworker`, `.github\workflows`, `.idea`, `.devcontainer`,
/// `.npmrc`, `.cargo\config.toml`, ...) or anything below one, at any depth. Files and
/// multi-component entries are matched as consecutive components, so `.github` alone is not
/// one, and `.cargo\config.toml` is although `.cargo` is not.
fn arming_path(relative: &Path) -> bool {
    crate::protected_paths::at_or_below_builtin_entry(&relative.to_string_lossy())
}

/// [`arming_path`] for a link: a link named like the first part of a multi-component entry
/// (`.github`, `.cargo`) counts too (design 18.1). A junction `.cargo` -> `x` next to a
/// sandbox-made `x\config.toml` would otherwise be handed over and read by the user's cargo.
fn arming_link(relative: &Path) -> bool {
    arming_path(relative)
        || relative.file_name().is_some_and(|name| {
            crate::protected_paths::is_first_component_name(&name.to_string_lossy())
        })
}

/// The trustees of every DACL entry of one object (tests of the removal).
#[cfg(test)]
pub(super) fn entry_trustees(file: &File) -> Vec<Vec<String>> {
    read_security(file)
        .unwrap()
        .aces
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.trustees.unwrap_or_default())
        .collect()
}

/// An entry whose layout is not known could name a sandbox principal: the object is reported
/// (the caller fails it) instead of being handed back with an entry nobody could judge.
fn require_judgeable(aces: &[Ace]) -> Result<()> {
    match aces.iter().find(|a| a.trustees.is_none()) {
        Some(unknown) => Err(fail(format!(
            "it has a permission entry of a kind that cannot be read (type {}); it was not changed. Delete it, or reset its permissions from an elevated terminal (`icacls \"<path>\" /reset /L`), then repeat; if neither is possible, `ww sandbox remove --keep-unrestorable-attachments` removes the sandbox and leaves the folder as it is",
            unknown.kind
        ))),
        None => Ok(()),
    }
}

/// What detach left of an object that nobody can open any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Emptied {
    /// Owned by the host: its owner can give it permissions again.
    Host,
    /// Still owned by the sandbox account (a shared descriptor is never reowned).
    Sandbox,
    /// A junction or symbolic link: permission tools would act on its target.
    Link,
}

/// Whether the last name of a path ends with a dot or a space, or has nothing else: most Windows
/// tools drop those characters, so a command for that name would act on a different file.
fn odd_final_name(path: &str) -> bool {
    let name = path.trim_end_matches(['\\', '/']);
    let name = name.rsplit(['\\', '/']).next().unwrap_or("");
    name.ends_with(['.', ' ']) || (!name.is_empty() && name.chars().all(|c| c == '.' || c == ' '))
}

/// The note for an object detach left without any permission entry that lets someone in. The
/// path is chosen by the sandbox, so it appears only as sanitized data at the start; no note
/// contains a command with a path, and links get no advice that would act on their target.
pub(super) fn emptied_note(path: &str, kind: Emptied) -> String {
    let mut text = match kind {
        Emptied::Host => format!(
            "{path}: it had permissions only for the sandbox and now has no permission entries, so it cannot be opened (it can still be deleted). You own it: give it the folder's normal permissions (Explorer: Properties > Security > Advanced > Enable inheritance, or run icacls with /reset on that file in a terminal)"
        ),
        // A file with a table name is protected configuration the sandbox wrote: the way out of
        // D-impl-134 (delete it, recreate it yourself), never ownership of it (design 19.2).
        Emptied::Sandbox if scan::sandbox_object_must_be_deleted(path, false) => format!(
            "{path}: it has no permission entries left, so it cannot be opened, and it is still owned by the sandbox account. It is protected configuration the sandbox wrote, so do not take it over. {} Recreate it yourself if you need it",
            scan::WAY_OUT
        ),
        Emptied::Sandbox => format!(
            "{path}: it has no permission entries left, so it cannot be opened, and it is still owned by the sandbox account: taking ownership needs an elevated terminal (takeown on that file without /r, then icacls with /reset on that file)"
        ),
        Emptied::Link => format!(
            "{path}: a link created by the sandbox; it now has no permission entries. Changing its permissions with Windows tools would act on what it points to, so do not reset it; review it and delete the link if you do not need it"
        ),
    };
    if odd_final_name(path) {
        text.push_str("; its name ends with a dot or a space, which most Windows tools ignore; they would act on a different file");
    }
    crate::runtime::attach_notes::sanitize_full(&text)
}

/// Whether the entries that stay let anyone in: an allow entry that applies to the object itself
/// (not inherit-only), with a nonzero access mask, for a trustee other than the CREATOR OWNER and
/// CREATOR GROUP placeholders (which never apply to the object they are on). OWNER RIGHTS still
/// counts, conservatively.
fn grants_access_to_itself(kept: &[Ace]) -> bool {
    kept.iter().any(|a| {
        matches!(a.kind, 0 | 4 | 5 | 9 | 11)
            && a.flags & INHERIT_ONLY_FLAG == 0
            && a.mask != 0
            && a.sid != "S-1-3-0"
            && a.sid != "S-1-3-1"
    })
}

/// For an object that detach changed and whose owner stays as `owner`: `None` when somebody can
/// still open it, else whether the sandbox account still owns it (the user cannot reset it).
fn emptied_outcome(kept: &[Ace], owner: &str, sids: &SandboxSids) -> Option<Emptied> {
    (!grants_access_to_itself(kept)).then(|| {
        if needs_reown(owner, sids) {
            Emptied::Sandbox
        } else {
            Emptied::Host
        }
    })
}

/// What the walk found of objects left with no usable permission entry, added to a detach report.
fn add_emptied_results(report: &mut DetachReport, stats: &WalkStats) {
    for (note, kind) in &stats.emptied_notes {
        report.problems.push(emptied_note(note, *kind));
    }
    if stats.emptied > stats.emptied_notes.len() as u64 {
        report.problems.push(format!(
            "{} more objects had permissions only for the sandbox and now have no permission entries, so they cannot be opened; give each the folder's normal permissions as the notes above describe (never reset a link: that would act on what it points to)",
            stats.emptied - stats.emptied_notes.len() as u64
        ));
    }
}

/// Removes only the sandbox SIDs' entries (a hard-linked file: access is taken away, nothing
/// else is changed). Returns (changed, `Some(still owned by the sandbox)` when nobody can open
/// the object any more).
fn strip_sandbox_aces(file: &File, sids: &SandboxSids) -> Result<(bool, Option<Emptied>)> {
    let security = read_security(file)?;
    let Some(aces) = &security.aces else {
        return Ok((false, None));
    };
    require_judgeable(aces)?;
    // Only what is not a deny goes (in every form: plain, object, callback, compound): the
    // descriptor is shared with the other names, which may belong to another attached folder
    // whose deny entries (a hard-linked `.env`) must stay.
    let kept: Vec<Ace> = aces
        .iter()
        .filter(|a| !(a.names_sandbox(sids) && !a.denies()))
        .cloned()
        .collect();
    if kept.len() == aces.len() {
        return Ok((false, None));
    }
    write_dacl(file, &kept, security.control, security.revision, None)?;
    Ok((true, emptied_outcome(&kept, &security.owner, sids)))
}

/// Like `strip_object`; with `keep_owner` a sandbox-owned object stays owned by the sandbox
/// account. Returns (changed, reowned, left owned by the sandbox, left with an empty DACL by a
/// change detach made: nobody can open the object, its owner can reset it).
pub(super) fn strip_with(
    file: &File,
    sids: &SandboxSids,
    keep_owner: bool,
) -> Result<(bool, bool, bool, bool)> {
    let security = read_security(file)?;
    let sandbox_owned = needs_reown(&security.owner, sids);
    let reown = sandbox_owned && !keep_owner;
    let Some(aces) = &security.aces else {
        return Ok((false, false, false, false));
    };
    require_judgeable(aces)?;
    // Every entry naming a sandbox principal, of any kind (allow, deny, object, callback,
    // conditional, compound): provably the sandbox's, and taking it away only takes access
    // away. Everything else, the order and the protection flags stay.
    let kept: Vec<Ace> = aces
        .iter()
        .filter(|a| !a.names_sandbox(sids))
        .cloned()
        .collect();
    let stripped = kept.len() != aces.len();
    if stripped || reown {
        write_dacl(
            file,
            &kept,
            security.control,
            security.revision,
            reown.then_some(sids.host.as_str()),
        )?;
    }
    let left = sandbox_owned && keep_owner;
    Ok((
        stripped,
        reown,
        left,
        (stripped || reown) && !left && !grants_access_to_itself(&kept),
    ))
}

/// Detach's handling of one link inside the folder, opened as itself: its own entries naming a
/// sandbox principal go (any kind) and a sandbox-owned link is handed back to the host unless
/// `keep_owner`, like any object the sandbox created. A link with several names only loses
/// what is not a deny, like a hard-linked file. The link's target is never touched.
fn strip_link_object(
    path: &Path,
    relative: &Path,
    file: &File,
    sids: &SandboxSids,
    shared: bool,
    keep_owner: bool,
    stats: &mut WalkStats,
) -> Result<()> {
    if shared {
        let (changed, emptied) = strip_sandbox_aces(file, sids)?;
        stats.links_stripped += u64::from(changed);
        if emptied.is_some() {
            stats.emptied(path, Emptied::Link);
        }
        return Ok(());
    }
    let (changed, reowned, left, emptied) = strip_with(file, sids, keep_owner)?;
    if emptied {
        stats.emptied(path, Emptied::Link);
    }
    stats.links_stripped += u64::from(changed);
    stats.links_reowned += u64::from(reowned);
    if left {
        stats.links_left_owned += 1;
        if stats.link_left_notes.len() < MAX_NOTES {
            stats
                .link_left_notes
                .push(relative.to_string_lossy().into_owned());
        }
    }
    Ok(())
}

/// What the walk did to links, added to a detach report.
fn add_link_results(report: &mut DetachReport, stats: &WalkStats) {
    report.stripped += stats.links_stripped;
    report.reowned += stats.links_reowned;
    report.left_sandbox_owned += stats.links_left_owned;
    for note in &stats.link_left_notes {
        report.problems.push(format!(
            "{note}: a link created by the sandbox, left owned by the sandbox account; review before use"
        ));
    }
    if stats.links_left_owned > stats.link_left_notes.len() as u64 {
        report.problems.push(format!(
            "{} more links inside such folders are left owned by the sandbox account; review before use",
            stats.links_left_owned - stats.link_left_notes.len() as u64
        ));
    }
}

fn restore_root(file: &File, journal: &AttachJournal) -> Result<bool> {
    let original = base64::engine::general_purpose::STANDARD
        .decode(&journal.original_descriptor)
        .map_err(|e| fail(format!("Invalid saved descriptor: {e}")))?;
    let current = read_security(file)?;
    if current.bytes == original {
        return Ok(true);
    }
    if current.owner != journal.original_owner {
        return Err(WorkerError::new(
            "detach_failed",
            "The folder has a different owner than before attaching; its permissions were not restored",
        ));
    }
    let mut aligned = vec![0u64; original.len().div_ceil(8)];
    unsafe {
        std::ptr::copy_nonoverlapping(
            original.as_ptr(),
            aligned.as_mut_ptr().cast(),
            original.len(),
        );
    }
    let psd = aligned.as_mut_ptr().cast::<c_void>();
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(psd, &mut control, &mut revision) } == 0 {
        return Err(last("Read saved descriptor"));
    }
    // The kernel keeps the auto-inherited mark only when the request bit accompanies it.
    if control & SE_DACL_AUTO_INHERITED != 0
        && unsafe {
            SetSecurityDescriptorControl(psd, SE_DACL_AUTO_INHERIT_REQ, SE_DACL_AUTO_INHERIT_REQ)
        } == 0
    {
        return Err(last("Prepare saved descriptor"));
    }
    let information = DACL_SECURITY_INFORMATION
        | if control & SE_DACL_PROTECTED != 0 {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    if unsafe { SetKernelObjectSecurity(file.as_raw_handle(), information, psd) } == 0 {
        return Err(last("Restore folder security"));
    }
    Ok(read_security(file)?.bytes == original)
}

/// Takes the placeholder directories attach created away again, but only while they are
/// still empty plain folders. Anything else stays and is reported.
fn remove_placeholders(root: &Path, journal: &AttachJournal, report: &mut DetachReport) {
    for relative in journal.created_placeholders.iter().rev() {
        // The journal is host-writable: only plain relative paths below the folder count.
        if normalize_relative(relative).is_err() {
            report.problems.push(format!(
                "{relative}: not a valid folder name in the journal; left in place"
            ));
            continue;
        }
        let mut current = root.to_path_buf();
        let mut missing = false;
        let mut plain_chain = true;
        for part in relative.split('\\') {
            current.push(part);
            match std::fs::symlink_metadata(&current) {
                Ok(m) if m.is_dir() && !is_link(m.file_attributes()) => {}
                Ok(_) => plain_chain = false,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => missing = true,
                Err(_) => plain_chain = false,
            }
        }
        if missing {
            continue;
        }
        if !plain_chain {
            report.problems.push(format!(
                "{relative} is no longer a plain folder (link or file); left in place"
            ));
            continue;
        }
        match std::fs::remove_dir(&current) {
            Ok(()) => report.placeholders_removed += 1,
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                report.problems.push(format!(
                    "{relative} was created by the attach but is not empty; it was left in place"
                ));
            }
            Err(error) => report.problems.push(format!(
                "{relative} was created by the attach but could not be removed ({error}); it was left in place"
            )),
        }
    }
}

/// Detach logic around the privileged calls. Idempotent; resumable from the journal.
pub fn detach_with(ctx: &Context, dir: &Path) -> Result<DetachReport> {
    // Not while a sandbox run of the provisioning is active (it uses the folder, and its
    // post-run check rewrites the scan marker).
    let _lock = hold_invocation_lock(&ctx.root)?;
    let canonical = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let Some(mut journal) = ctx.find_journal(&canonical)? else {
        return drop_orphan_record(ctx, dir, &canonical);
    };
    detach_journal(ctx, &mut journal)
}

/// A manifest entry whose journal is gone or unreadable. The original permissions cannot be
/// restored, but every entry that names one of this provisioning's three verified sandbox SIDs
/// is provably the sandbox's, and taking it away only reduces the sandbox's access: those
/// entries (allow and deny) are removed over the whole tree, links are never followed, and
/// only after that succeeded is the record dropped. Any failure keeps the record, so launches
/// stay blocked.
fn drop_orphan_record(ctx: &Context, dir: &Path, canonical: &Path) -> Result<DetachReport> {
    let not_attached = || {
        WorkerError::new(
            "detach_failed",
            format!(
                "{} is not attached (no journal found in the provisioning root)",
                dir.display()
            ),
        )
    };
    let manifest = read_manifest_file(&ctx.manifest_path()).ok_or_else(not_attached)?;
    let wanted = [norm(canonical), norm(dir)];
    let Some(entry) = manifest
        .attachments
        .iter()
        .find(|a| wanted.contains(&norm(&a.path)))
    else {
        // No record and no journal: only a folder that still carries entries of this sandbox
        // (what `attach_sandbox_entries` refuses) is cleaned; anything else is not attached.
        let Some(found) = unrecorded_folder(&ctx.root, &ctx.locations, &ctx.sids, &manifest, dir)?
        else {
            return Err(not_attached());
        };
        let synthetic = Attachment {
            id: "000000000000".into(),
            path: plain(&found.resolved),
            volume_serial: found.volume_serial,
            file_id: found.file_id,
            deny_paths: Vec::new(),
            state: AttachmentState::Detaching,
        };
        return detach_without_journal(ctx, &synthetic, true);
    };
    detach_without_journal(ctx, entry, false)
}

fn detach_without_journal(
    ctx: &Context,
    entry: &Attachment,
    synthetic: bool,
) -> Result<DetachReport> {
    if !valid_id(&entry.id) {
        return Err(WorkerError::new(
            "detach_failed",
            format!(
                "The record of {} is invalid (bad attachment id); nothing was changed",
                entry.path.display()
            ),
        ));
    }
    let id = entry.id.clone();
    let journal_file = ctx.journal_path(&id);
    // A synthetic record (a folder with leftover entries and no record at all) has no journal,
    // findings or marker part to deal with.
    let unreadable = if synthetic {
        false
    } else {
        match classify_journal(&journal_file) {
            JournalFile::Missing => false,
            JournalFile::Unparsable => true,
            JournalFile::Io(error) => {
                return Err(WorkerError::new(
                    "detach_failed",
                    format!(
                        "The journal {} cannot be read right now ({error}); nothing was changed, the record was kept. Repeat the command",
                        journal_file.display()
                    ),
                ));
            }
            JournalFile::Readable => {
                return Err(WorkerError::new(
                    "detach_failed",
                    format!(
                        "The journal {} is readable but does not belong to the folder {}; nothing was changed",
                        journal_file.display(),
                        entry.path.display()
                    ),
                ));
            }
        }
    };
    let mut report = new_detach_report(id.clone(), entry.path.clone());
    report.journal_missing = true;
    let folder = entry.path.clone();
    let mut protected_note = String::new();
    let gone = match std::fs::symlink_metadata(&folder) {
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => {
            return Err(WorkerError::new(
                "detach_failed",
                format!(
                    "{} cannot be inspected ({error}); nothing was changed, the record was kept",
                    folder.display()
                ),
            ));
        }
    };
    if gone {
        refuse_if_moved(
            &folder,
            entry.volume_serial,
            &entry.file_id,
            "the record was kept",
        )?;
        report.folder_missing = true;
        report.problems.push(format!(
            "{} no longer exists; nothing to restore",
            folder.display()
        ));
    } else {
        let mut guards = Vec::new();
        let resolved = pin_chain(&folder, &mut guards)?;
        // A recorded folder passed the full rules when it was attached; an unrecorded one was
        // checked against everything (workspace and attachments included) before this point.
        check_location(
            &resolved,
            &Locations {
                attached: Vec::new(),
                primary_workspace: None,
                ..ctx.locations.clone()
            },
        )
        .map_err(|e| WorkerError::new("detach_failed", e.message))?;
        let root_file = open_object(&resolved, true)?;
        let (serial, file_id) = identity(&root_file)?;
        if (serial, &file_id) != (entry.volume_serial, &entry.file_id)
            || is_link(root_file.metadata()?.file_attributes())
        {
            return Err(WorkerError::new(
                "attach_identity_mismatch",
                format!(
                    "{} is not the folder that was attached (it was replaced or moved); nothing was changed, the record was kept.{}",
                    folder.display(),
                    moved_hint(&folder, entry.volume_serial, &entry.file_id)
                ),
            ));
        }
        let before = read_security(&root_file)?;
        if before.owner != ctx.sids.host {
            return Err(WorkerError::new(
                "detach_failed",
                "The folder is not owned by the user who attached it; nothing was changed",
            ));
        }
        report.problems.push(format!(
            "Permissions of the folder before the sandbox entries were removed (SDDL): {}",
            sddl_of(&before.bytes).unwrap_or_else(|_| "unreadable".into())
        ));
        // Reviewed before anything is stripped, like a normal detach. Nothing is known about
        // the deny targets without the journal, so every protected-name object is judged.
        progress("Looking for protected configuration created while attached...");
        let known: Vec<DenyTarget> = Vec::new();
        let mut keep_dirs = std::collections::HashSet::<String>::new();
        match scan::scan_protected_names(
            &resolved,
            &ctx.sids,
            &known,
            scan::ScanMode::Report,
            scan::ScanLimits::default(),
            false,
        ) {
            Ok(found) => {
                for relative in found.unprotected {
                    report.problems.push(format!(
                        "{relative}: protected configuration created while the folder was attached, never write-protected; review it before using git or the editor here"
                    ));
                    report.unprotected_metadata.push(relative);
                }
                for relative in found.foreign {
                    report.problems.push(format!(
                        "{relative}: a link, multi-link file or object of another owner named like protected configuration; review it before using git or the editor here"
                    ));
                }
                for target in found.link_targets {
                    report.problems.push(format!(
                        "{} is the target of a link named like protected configuration; it is not handed over to you",
                        target.display()
                    ));
                    keep_dirs.insert(norm(&target));
                }
            }
            Err(error) => {
                return Err(WorkerError::new(
                    "detach_failed",
                    format!(
                        "Protected configuration created while attached could not be checked ({}); nothing was changed, the record was kept",
                        error.message
                    ),
                ));
            }
        }
        if let Some(baseline) = pending_baseline(&ctx.root, &id)
            && let Err(error) =
                compare_and_record(&ctx.root, &resolved, &ctx.sids, &id, &known, &baseline)
        {
            return Err(WorkerError::new(
                "detach_failed",
                format!(
                    "The check of the last run could not be recorded ({}); nothing was changed, the record was kept",
                    error.message
                ),
            ));
        }
        let sids = ctx.sids.clone();
        let mut tick = |n: u64| progress(format!("Removing sandbox permission entries... {n}"));
        let (mut stripped, mut reowned) = (0u64, 0u64);
        let (mut left_owned, mut left_notes) = (0u64, Vec::<String>::new());
        let keep_owner_below = std::cell::RefCell::new(std::collections::HashSet::<PathBuf>::new());
        let mut strip_multi = |path: &Path, file: &File, stats: &mut WalkStats| -> Result<()> {
            let (changed, emptied) = strip_sandbox_aces(file, &sids)?;
            if let Some(kind) = emptied {
                stats.emptied(path, kind);
            }
            if changed {
                stats.hardlinks_stripped += 1;
                if stats.hardlink_stripped_notes.len() < MAX_NOTES {
                    stats.hardlink_stripped_notes.push(
                        path.strip_prefix(&resolved)
                            .unwrap_or(path)
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
            Ok(())
        };
        let mut strip_link =
            |path: &Path, file: &File, _: bool, shared: bool, stats: &mut WalkStats| {
                let relative = path.strip_prefix(&resolved).unwrap_or(path);
                let keep = arming_link(relative)
                    || path
                        .parent()
                        .is_some_and(|parent| keep_owner_below.borrow().contains(parent));
                strip_link_object(path, relative, file, &sids, shared, keep, stats)
            };
        mark_tree_auto_inherited(&resolved);
        let stats = walk_with(
            &resolved,
            true,
            true,
            &mut tick,
            &mut |path, file, is_dir, _, stats| {
                let relative = path.strip_prefix(&resolved).unwrap_or(path);
                let marked = is_dir
                    && (keep_dirs.contains(&norm(path)) || scan::bare_repository_shaped(path));
                let keep = arming_path(relative)
                    || marked
                    || path
                        .parent()
                        .is_some_and(|parent| keep_owner_below.borrow().contains(parent));
                if is_dir && keep {
                    keep_owner_below.borrow_mut().insert(path.to_path_buf());
                }
                let (changed, owned, left, emptied) = strip_with(file, &sids, keep)?;
                if emptied {
                    stats.emptied(path, Emptied::Host);
                }
                stripped += u64::from(changed);
                reowned += u64::from(owned);
                if left {
                    left_owned += 1;
                    if left_notes.len() < MAX_NOTES {
                        left_notes.push(relative.to_string_lossy().into_owned());
                    }
                }
                Ok(true)
            },
            Some(&mut strip_multi),
            Some(&mut strip_link),
        );
        report.left_sandbox_owned = left_owned;
        for note in &left_notes {
            report.problems.push(format!(
                "{note}: created by the sandbox, left owned by the sandbox account; review before use"
            ));
        }
        report.hardlinks_stripped = stats.hardlinks_stripped;
        report.objects = stats.objects;
        report.stripped = stripped;
        report.reowned = reowned;
        report.links_skipped = stats.links;
        add_link_results(&mut report, &stats);
        add_emptied_results(&mut report, &stats);
        report.hardlinks_skipped = stats.hardlinks;
        if stats.failed > 0 {
            let mut failures = stats.failures.clone();
            if stats.failed > failures.len() as u64 {
                failures.push(format!(
                    "{} more objects",
                    stats.failed - failures.len() as u64
                ));
            }
            return Err(WorkerError::new(
                "detach_failed",
                format!(
                    "Sandbox permission entries could not be removed from {} objects ({}); the record was kept, so launches stay blocked until `ww sandbox detach` succeeds",
                    stats.failed,
                    failures.join("; ")
                ),
            ));
        }
        // The root itself: the walk does not visit it.
        match strip_with(&root_file, &ctx.sids, false) {
            Ok((changed, _, _, emptied)) => {
                report.stripped += u64::from(changed);
                if emptied {
                    report.problems.push(emptied_note(
                        &plain(&resolved).to_string_lossy(),
                        Emptied::Host,
                    ));
                }
            }
            Err(error) => {
                return Err(WorkerError::new(
                    "detach_failed",
                    format!(
                        "Sandbox permission entries could not be removed from the folder itself ({}); the record was kept",
                        error.message
                    ),
                ));
            }
        }
        protected_note = "Its Low integrity label and the folders the attach created (such as .git or .vscode placeholders) stay as they are.".into();
    }
    let removal = ancestors::remove_orphan(ctx, &folder, &id);
    report.ancestors_removed = ancestor_paths_of(&removal.removed);
    report.ancestors_kept = ancestor_paths_of(&removal.kept);
    if !removal.failed.is_empty() {
        // Fail closed, but recoverable: the entries only let the sandbox read attributes of
        // these folders; the message names each one and the manual command.
        return Err(WorkerError::new(
            "detach_failed",
            format!(
                "The sandbox entries on the folder were removed, but the parent folder entries could not be: {}. The record was kept. Remove them yourself (for each of these folders: `icacls \"<folder>\" /remove *{} *{}`) and repeat the command",
                removal.failed.join("; "),
                ctx.sids.account,
                ctx.sids.package
            ),
        ));
    }
    report.problems.extend(removal.problems);
    for finding in read_findings(&ctx.root, &id) {
        report.problems.push(crate::runtime::attach_notes::sanitize_full(&format!(
            "{} ({}, owned by {}) was created by the sandbox and was not reviewed; look at it before using git or the editor here",
            plain(&finding_full(&folder, &finding.path)).display(),
            finding.kind,
            finding.owner
        )));
    }
    report.problems.push(format!(
        "{}: the attach journal {} was {}, so the original permissions could not be restored; the sandbox permission entries were removed and nothing else was changed. {}",
        folder.display(),
        journal_file.display(),
        if unreadable { "unreadable" } else { "missing" },
        protected_note
    ));
    if synthetic {
        return Ok(report);
    }
    // The journal is never deleted: it may be the only copy of the original permissions. Read
    // again right before it is moved aside (it may have become readable).
    let mut kept_as = None;
    if unreadable {
        match classify_journal(&journal_file) {
            JournalFile::Unparsable => {
                kept_as = Some(set_aside_journal(&journal_file).map_err(|e| {
                    WorkerError::new(
                        "detach_failed",
                        format!(
                            "The unreadable journal {} could not be set aside ({}); the record was kept. Repeat the command",
                            journal_file.display(),
                            e.message
                        ),
                    )
                })?);
            }
            JournalFile::Missing => {}
            JournalFile::Readable | JournalFile::Io(_) => {
                return Err(WorkerError::new(
                    "detach_failed",
                    format!(
                        "The journal {} changed while it was being handled; the record was kept. Repeat the command",
                        journal_file.display()
                    ),
                ));
            }
        }
    }
    ctx.update_manifest(|m| m.attachments.retain(|a| a.id != id))?;
    let _ = drop_pending(&ctx.root, &id);
    let _ = std::fs::remove_file(findings_path(&ctx.root, &id));
    if let Some(moved) = kept_as {
        report.problems.push(format!(
            "The unreadable journal {} was kept as {} (a build that understands it, or a backup, can still use it; delete it when you do not need it, `ww sandbox remove` deletes it with the rest)",
            journal_file.display(),
            moved.display()
        ));
    }
    Ok(report)
}

fn new_detach_report(id: String, path: PathBuf) -> DetachReport {
    DetachReport {
        id,
        path,
        folder_missing: false,
        root_restored_exactly: false,
        objects: 0,
        stripped: 0,
        reowned: 0,
        labels_removed: 0,
        links_skipped: 0,
        hardlinks_skipped: 0,
        hardlinks_stripped: 0,
        placeholders_removed: 0,
        left_sandbox_owned: 0,
        unprotected_metadata: Vec::new(),
        ancestors_removed: Vec::new(),
        ancestors_kept: Vec::new(),
        problems: Vec::new(),
        journal_removed: false,
        journal_missing: false,
    }
}

fn detach_journal(ctx: &Context, journal: &mut AttachJournal) -> Result<DetachReport> {
    // The journal is host-writable: its path and descriptor are only used for a folder that
    // the host owns, that passes the location rules and whose identity matches.
    if journal.account_sid != ctx.sids.account
        || journal.package_sid != ctx.sids.package
        || journal.writer_sid != ctx.sids.writer
        || journal.host_sid != ctx.sids.host
    {
        return Err(WorkerError::new(
            "detach_failed",
            "The journal belongs to another sandbox account; it was not used",
        ));
    }
    let folder = journal.path.clone();
    let present = std::fs::symlink_metadata(&folder).is_ok();
    if !present {
        // Before anything is written: a moved folder keeps its journal and record.
        refuse_if_moved(
            &folder,
            journal.volume_serial,
            &journal.file_id,
            "the journal and the record were kept",
        )?;
    }
    journal.status = AttachmentState::Detaching;
    ctx.write_journal(journal)?;
    let mut report = new_detach_report(journal.id.clone(), journal.path.clone());
    let mut manifest_note = Ok(());
    if !present {
        report.folder_missing = true;
        report.problems.push(format!(
            "{} no longer exists; nothing to restore",
            folder.display()
        ));
    } else {
        let mut guards = Vec::new();
        let resolved = pin_chain(&folder, &mut guards)?;
        check_location(
            &resolved,
            &Locations {
                attached: Vec::new(),
                primary_workspace: None,
                ..ctx.locations.clone()
            },
        )
        .map_err(|e| WorkerError::new("detach_failed", e.message))?;
        let root_file = open_object(&resolved, true)?;
        let (serial, id) = identity(&root_file)?;
        if (serial, &id) != (journal.volume_serial, &journal.file_id)
            || is_link(root_file.metadata()?.file_attributes())
        {
            return Err(WorkerError::new(
                "attach_identity_mismatch",
                format!(
                    "{} is not the folder that was attached (it was replaced or moved); nothing was changed, the journal was kept.{} Original permissions (SDDL): {}",
                    folder.display(),
                    moved_hint(&folder, journal.volume_serial, &journal.file_id),
                    journal.original_sddl
                ),
            ));
        }
        if read_security(&root_file)?.owner != journal.original_owner
            || journal.original_owner != ctx.sids.host
        {
            return Err(WorkerError::new(
                "detach_failed",
                "The folder is not owned by the user who attached it; nothing was changed",
            ));
        }
        // Before anything is stripped: host-owned protected configuration that appeared after the
        // attach and was never write-protected (the launch scan protects it, but only when a
        // run is started) is reported, so the user reviews it before using the folder again.
        progress("Looking for protected configuration created while attached...");
        // Folders a junction with a protected name leads to are never handed over either:
        // re-owned, the junction would point git or the editor at user-owned content the
        // sandbox wrote.
        let mut keep_dirs = std::collections::HashSet::<String>::new();
        // Nothing verified the journal's deny targets here (the attach may have been
        // interrupted before it denied them): only those whose protection is in place are
        // skipped by the scan and the comparison below.
        let known = verified_known(&resolved, &journal.deny_targets, &ctx.sids);
        match scan::scan_protected_names(
            &resolved,
            &ctx.sids,
            &known,
            scan::ScanMode::Report,
            scan::ScanLimits::default(),
            false,
        ) {
            Ok(found) => {
                for relative in found.unprotected {
                    report.problems.push(format!(
                        "{relative}: protected configuration created while the folder was attached, never write-protected; review it before using git or the editor here"
                    ));
                    report.unprotected_metadata.push(relative);
                }
                for relative in found.foreign {
                    report.problems.push(format!(
                        "{relative}: a link, multi-link file or object of another owner named like protected configuration; review it before using git or the editor here"
                    ));
                }
                for target in found.link_targets {
                    report.problems.push(format!(
                        "{} is the target of a link named like protected configuration; it is not handed over to you",
                        target.display()
                    ));
                    keep_dirs.insert(norm(&target));
                }
            }
            Err(error) => report.problems.push(format!(
                "Protected configuration created while attached could not be checked: {}",
                error.message
            )),
        }
        // A run whose post-run check never completed (marker): compare now, while the denies
        // the comparison relies on are still there; what is new is listed below.
        if let Some(baseline) = pending_baseline(&ctx.root, &journal.id)
            && let Err(error) = compare_and_record(
                &ctx.root,
                &resolved,
                &ctx.sids,
                &journal.id,
                &known,
                &baseline,
            )
        {
            report.problems.push(format!(
                "The check of the last run could not be recorded: {}",
                error.message
            ));
        }
        let total = journal.objects_total;
        let sids = ctx.sids.clone();
        let mut tick = |n: u64| progress(format!("Restoring permissions... {n}/{total}"));
        let (mut stripped, mut reowned, mut labels) = (0u64, 0u64, 0u64);
        let (mut left_owned, mut left_notes) = (0u64, Vec::<String>::new());

        let remove_labels = journal.label_added;
        // Folders that carried their own Low label before: what is inherited from them is
        // the user's, not attach's.
        let prelabelled: std::collections::HashSet<String> = journal
            .prelabelled
            .iter()
            .map(|relative| norm(&resolved.join(relative)))
            .collect();
        let mut keep_labels_below = std::collections::HashSet::new();
        let keep_owner_below = std::cell::RefCell::new(std::collections::HashSet::<PathBuf>::new());
        let mut strip_multi = |path: &Path, file: &File, stats: &mut WalkStats| -> Result<()> {
            let (changed, emptied) = strip_sandbox_aces(file, &sids)?;
            if let Some(kind) = emptied {
                stats.emptied(path, kind);
            }
            if changed {
                stats.hardlinks_stripped += 1;
                if stats.hardlink_stripped_notes.len() < MAX_NOTES {
                    stats.hardlink_stripped_notes.push(
                        path.strip_prefix(&resolved)
                            .unwrap_or(path)
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
            Ok(())
        };
        let mut strip_link =
            |path: &Path, file: &File, _: bool, shared: bool, stats: &mut WalkStats| {
                let relative = path.strip_prefix(&resolved).unwrap_or(path);
                let keep = arming_link(relative)
                    || path
                        .parent()
                        .is_some_and(|parent| keep_owner_below.borrow().contains(parent));
                strip_link_object(path, relative, file, &sids, shared, keep, stats)
            };
        mark_tree_auto_inherited(&resolved);
        let stats = walk_with(
            &resolved,
            true,
            true,
            &mut tick,
            &mut |path, file, is_dir, _, stats| {
                let relative = path.strip_prefix(&resolved).unwrap_or(path);
                // The sandbox can build a bare repository (HEAD, objects, refs) out of any
                // folder: such folders, link targets and everything below stay sandbox-owned.
                let marked = is_dir
                    && (keep_dirs.contains(&norm(path)) || scan::bare_repository_shaped(path));
                let keep = arming_path(relative)
                    || marked
                    || path
                        .parent()
                        .is_some_and(|parent| keep_owner_below.borrow().contains(parent));
                if is_dir && keep {
                    keep_owner_below.borrow_mut().insert(path.to_path_buf());
                }
                let (changed, owned, left, emptied) = strip_with(file, &sids, keep)?;
                if emptied {
                    stats.emptied(path, Emptied::Host);
                }
                stripped += u64::from(changed);
                reowned += u64::from(owned);
                if left {
                    left_owned += 1;
                    if left_notes.len() < MAX_NOTES
                        && (marked
                            || crate::protected_paths::builtin_entry_ending(
                                &relative.to_string_lossy(),
                            )
                            .is_some())
                    {
                        left_notes.push(relative.to_string_lossy().into_owned());
                    }
                }
                if remove_labels {
                    let keep = prelabelled.contains(&norm(path))
                        || path
                            .parent()
                            .is_some_and(|parent| keep_labels_below.contains(parent));
                    if keep {
                        if is_dir {
                            keep_labels_below.insert(path.to_path_buf());
                        }
                    } else {
                        labels += u64::from(strip_label(file)?);
                    }
                }
                Ok(true)
            },
            Some(&mut strip_multi),
            Some(&mut strip_link),
        );
        report.labels_removed = labels;
        report.left_sandbox_owned = left_owned;
        for note in &left_notes {
            report.problems.push(format!(
                "{note}: created by the sandbox, left owned by the sandbox account; review before use"
            ));
        }
        if left_owned > left_notes.len() as u64 {
            report.problems.push(format!(
                "{} more objects inside such folders were created by the sandbox and are left owned by the sandbox account; review before use",
                left_owned - left_notes.len() as u64
            ));
        }
        report.hardlinks_stripped = stats.hardlinks_stripped;
        for note in &stats.hardlink_stripped_notes {
            report.problems.push(format!(
                "{note} has several names; sandbox entries removed, label left"
            ));
        }
        if stats.hardlinks_stripped > stats.hardlink_stripped_notes.len() as u64 {
            report.problems.push(format!(
                "{} more files have several names; sandbox entries removed, label left",
                stats.hardlinks_stripped - stats.hardlink_stripped_notes.len() as u64
            ));
        }
        report.objects = stats.objects;
        report.stripped = stripped;
        report.reowned = reowned;
        report.links_skipped = stats.links;
        add_link_results(&mut report, &stats);
        add_emptied_results(&mut report, &stats);
        report.hardlinks_skipped = stats.hardlinks;
        for failure in &stats.failures {
            report.problems.push(format!("Could not restore {failure}"));
        }
        if stats.failed > stats.failures.len() as u64 {
            report.problems.push(format!(
                "{} more objects could not be restored",
                stats.failed - stats.failures.len() as u64
            ));
        }
        if stats.failed > 0 {
            report.problems.push(format!(
                "The journal {} was kept so `ww sandbox detach` can be repeated",
                journal_name(&journal.id)
            ));
            return Err(WorkerError::new(
                "detach_failed",
                format!(
                    "{} objects could not be restored: {}",
                    stats.failed,
                    report.problems.join("; ")
                ),
            ));
        }
        progress("Restoring the folder's original permissions...");
        report.root_restored_exactly = restore_root(&root_file, journal)?;
        let label_exact = restore_label(&root_file, journal)?;
        if !label_exact {
            report.root_restored_exactly = false;
            report.problems.push(
                "The folder's integrity label is not byte-identical to the original".to_owned(),
            );
        }
        if !report.root_restored_exactly {
            report.problems.push(format!(
                "The folder's descriptor is not byte-identical to the original; original SDDL: {}",
                journal.original_sddl
            ));
        }
        // The sandbox SIDs' entries on the root were removed with the descriptor restore;
        // ownership of sandbox-created children went back in the walk.
        drop(root_file);
        remove_placeholders(&resolved, journal, &mut report);
    }
    // The parent folders' metadata-only entries go in every case (also when the folder itself
    // is gone), except those another attachment still records.
    let removal = ancestors::remove(ctx, journal);
    report.ancestors_removed = ancestor_paths_of(&removal.removed);
    report.ancestors_kept = ancestor_paths_of(&removal.kept);
    report.problems.extend(removal.problems);
    // The findings file goes with the journal; what it still holds is said first.
    for finding in read_findings(&ctx.root, &journal.id) {
        report.problems.push(crate::runtime::attach_notes::sanitize_full(&format!(
            "{} ({}, owned by {}) was created by the sandbox and was not reviewed; look at it before using git or the editor here",
            plain(&finding_full(&journal.path, &finding.path)).display(),
            finding.kind,
            finding.owner
        )));
    }
    let id = journal.id.clone();
    if let Err(error) = ctx.update_manifest(|m| m.attachments.retain(|a| a.id != id)) {
        manifest_note = Err(error);
    }
    manifest_note.map_err(|e| {
        WorkerError::new(
            "detach_failed",
            format!(
                "Permissions are restored, but the manifest could not be updated ({}); run the command again",
                e.message
            ),
        )
    })?;
    std::fs::remove_file(ctx.journal_path(&journal.id))?;
    let _ = drop_pending(&ctx.root, &journal.id);
    let _ = std::fs::remove_file(findings_path(&ctx.root, &journal.id));
    report.journal_removed = true;
    Ok(report)
}

/// Detach every journal-recorded attachment. Used by `--deprovision`. Returns what could not be
/// detached (the caller refuses unless told to keep them).
pub(super) fn detach_all(
    ctx: &Context,
) -> Vec<(PathBuf, std::result::Result<DetachReport, WorkerError>)> {
    let mut results = Vec::new();
    let Ok(entries) = std::fs::read_dir(&ctx.root) else {
        return results;
    };
    let mut journals: Vec<AttachJournal> = entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("attachment-") && name.ends_with(".json")
        })
        .filter_map(|e| read_journal_file(&e.path()).ok())
        .collect();
    journals.sort_by(|a, b| a.id.cmp(&b.id));
    let handled: Vec<String> = journals.iter().map(|j| j.id.clone()).collect();
    for mut journal in journals {
        let path = journal.path.clone();
        let outcome = detach_journal(ctx, &mut journal);
        results.push((path, outcome));
    }
    // A record whose journal is missing or unreadable is stripped of the sandbox entries the
    // same way (never ignored: the account is about to go, the entries would dangle).
    if let Some(manifest) = read_manifest_file(&ctx.manifest_path()) {
        for entry in &manifest.attachments {
            if valid_id(&entry.id) && !handled.contains(&entry.id) {
                results.push((
                    entry.path.clone(),
                    detach_without_journal(ctx, entry, false),
                ));
            }
        }
    }
    results
}

/// The folders of the readable journals in the root.
#[cfg(test)]
pub(super) fn journal_paths(root: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| read_journal_file(&e.path()).ok())
        .map(|j| j.path)
        .collect()
}

/// What a removal does with each attachment, as [`detach_all`] decides it (read-only, no
/// administrator rights; for the previews and the dry run).
#[derive(Debug, Default, Serialize)]
pub struct RemovalRoutes {
    /// Folders with a readable journal: their saved permissions are restored.
    pub restored: Vec<PathBuf>,
    /// Records whose journal is missing or unreadable: the sandbox's permission entries are
    /// removed, the original permissions cannot be restored.
    pub stripped: Vec<PathBuf>,
    /// Unreadable journals an earlier detach set aside (`attachment-<id>.unreadable-<time>`):
    /// deleted with the runtime folder.
    pub set_aside_journals: Vec<PathBuf>,
}

pub fn removal_routes(root: &Path) -> RemovalRoutes {
    let mut routes = RemovalRoutes::default();
    let mut handled = Vec::new();
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("attachment-") {
            continue;
        }
        if name.ends_with(".json") {
            if let Ok(journal) = read_journal_file(&entry.path()) {
                handled.push(journal.id);
                routes.restored.push(journal.path);
            }
        } else if name.contains(".unreadable-") {
            routes.set_aside_journals.push(entry.path());
        }
    }
    if let Some(manifest) = read_manifest_file(&root.join("provisioning.json")) {
        for entry in manifest.attachments {
            if valid_id(&entry.id) && !handled.contains(&entry.id) {
                routes.stripped.push(entry.path);
            }
        }
    }
    routes.restored.sort();
    routes.set_aside_journals.sort();
    routes
}

/// The original permissions (SDDL) the journal of the folder at `path` saved, if one is
/// readable.
pub(super) fn saved_sddl_of(root: &Path, path: &Path) -> Option<String> {
    std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| read_journal_file(&e.path()).ok())
        .find(|j| norm(&j.path) == norm(path))
        .map(|j| j.original_sddl)
}

// ---------------------------------------------------------------------------------------
// Verification (launch check) and listing; no administrator rights
// ---------------------------------------------------------------------------------------

#[derive(Debug)]
struct Fault {
    health: AttachmentHealth,
    message: String,
}
fn drift(message: impl Into<String>) -> Fault {
    Fault {
        health: AttachmentHealth::Drift,
        message: message.into(),
    }
}

/// Opens a path component by component, refusing reparse points anywhere below `root`.
fn open_below(root: &Path, relative: &str) -> std::result::Result<Option<File>, Fault> {
    if normalize_relative(relative).is_err() {
        return Err(drift(format!("Invalid protected path {relative}")));
    }
    match link_in_path(root, relative, true) {
        PathLink::Link => return Err(drift(format!("{relative} is now a link"))),
        // Fail closed: what cannot be checked cannot be trusted.
        PathLink::Unchecked => {
            return Err(drift(format!("{relative} cannot be checked for links")));
        }
        PathLink::Clear => {}
    }
    let current = root.join(relative);
    if std::fs::symlink_metadata(&current).is_err() {
        return Ok(None);
    }
    open_object(&current, false)
        .map(Some)
        .map_err(|e| drift(format!("Cannot open {relative}: {}", e.message)))
}

/// Verify one attachment against the real folder. `guards` receives the pinned root and
/// journal so the state cannot change under a running session.
fn check_attachment(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
    entry: &Attachment,
    host: &str,
    guards: &mut Vec<File>,
) -> std::result::Result<(PathBuf, Vec<DenyTarget>), Fault> {
    check_attachment_full(provisioning_root, manifest, entry, host, guards)
        .map(|(canonical, denied, _)| (canonical, denied))
}

/// [`check_attachment`] that also returns the attachment's secret names (design 19.9).
fn check_attachment_full(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
    entry: &Attachment,
    host: &str,
    guards: &mut Vec<File>,
) -> std::result::Result<(PathBuf, Vec<DenyTarget>, DenyList), Fault> {
    if !valid_id(&entry.id) {
        return Err(drift("Invalid attachment id"));
    }
    let journal_path = provisioning_root.join(journal_name(&entry.id));
    let pending = |message: &str| Fault {
        health: AttachmentHealth::JournalPending,
        message: message.to_owned(),
    };
    let mut journal_file = match trusted_file(&journal_path, host, &[], guards) {
        Ok(file) => file,
        Err(error) => {
            return Err(if journal_path.exists() {
                drift(format!(
                    "The attachment journal is not trusted: {}",
                    error.message
                ))
            } else {
                drift("The attachment journal is missing")
            });
        }
    };
    if journal_file
        .metadata()
        .map_or(true, |m| m.len() > MAX_JOURNAL_BYTES)
    {
        return Err(drift("Oversized attachment journal"));
    }
    let mut bytes = Vec::new();
    journal_file
        .read_to_end(&mut bytes)
        .map_err(|e| drift(e.to_string()))?;
    let journal: AttachJournal = serde_json::from_slice(&bytes)
        .map_err(|e| drift(format!("Invalid attachment journal: {e}")))?;
    guards.push(journal_file);
    if journal.schema != JOURNAL_SCHEMA
        || journal.id != entry.id
        || journal.host_sid != host
        || journal.account_sid != manifest.user_sid
        || journal.package_sid != manifest.appcontainer_sid
        || journal.writer_sid != manifest.writer_sid
        || norm(&journal.path) != norm(&entry.path)
        || journal.volume_serial != entry.volume_serial
        || journal.file_id != entry.file_id
    {
        return Err(drift("The journal and the manifest disagree"));
    }
    if journal.status != AttachmentState::Attached || entry.state != AttachmentState::Attached {
        return Err(pending(&format!(
            "The attachment is {:?}; finish it with `ww sandbox attach` or roll it back with `ww sandbox detach`",
            journal.status
        )));
    }
    // The folder itself.
    let canonical = pin_chain(&journal.path, guards)
        .map_err(|e| drift(format!("The folder cannot be opened: {}", e.message)))?;
    let locations = Locations {
        user_profile: None,
        app_data: Vec::new(),
        system: Vec::new(),
        sandbox: std::iter::once(provisioning_root.to_path_buf())
            .chain([manifest.private_temp.clone()])
            .collect(),
        primary_workspace: None,
        attached: Vec::new(),
    };
    check_location(&canonical, &locations).map_err(|e| drift(e.message))?;
    let root_file = OpenOptions::new()
        .access_mode(FILE_TRAVERSE | READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&canonical)
        .map_err(|e| drift(format!("The folder cannot be opened: {e}")))?;
    let metadata = root_file.metadata().map_err(|e| drift(e.to_string()))?;
    if !metadata.is_dir() || is_link(metadata.file_attributes()) {
        return Err(drift("The folder is now a link or not a directory"));
    }
    let (serial, id) = identity(&root_file).map_err(|e| drift(e.message))?;
    if serial != journal.volume_serial || id != journal.file_id {
        return Err(drift(
            "The folder is not the one that was attached (replaced or moved)",
        ));
    }
    let security = read_security(&root_file).map_err(|e| drift(e.message))?;
    let Some(aces) = &security.aces else {
        return Err(drift("The folder has no access list"));
    };
    for sid in [
        &manifest.user_sid,
        &manifest.appcontainer_sid,
        &manifest.writer_sid,
    ] {
        let granted = aces.iter().any(|a| {
            a.kind == 0
                && a.sid == *sid
                && !a.inherited()
                && a.mask & SANDBOX_MODIFY == SANDBOX_MODIFY
                && a.flags & (OI | CI) == OI | CI
        });
        if !granted {
            return Err(drift(
                "The folder no longer grants the sandbox account, package and writer group modify access",
            ));
        }
    }
    // The Low label the AppContainer payload needs to write at all.
    super::appcontainer::verify_low_directory(root_file.as_raw_handle())
        .map_err(|_| drift("The folder no longer carries the inheritable Low integrity label"))?;
    if !journal.dirs_delete_denied
        || !journal.owners_checked
        || ![
            &manifest.user_sid,
            &manifest.appcontainer_sid,
            &manifest.writer_sid,
        ]
        .iter()
        .all(|sid| has_ace(aces, DENY_ACE, sid, DIR_DENY, Some(true)))
    {
        return Err(Fault {
            health: AttachmentHealth::Partial,
            message: format!(
                "attached by an older version or the folder lost its rename protection; run `ww sandbox detach {0}` and `ww sandbox attach {0}` again",
                entry.path.display()
            ),
        });
    }
    // Deny entries on every recorded target that still exists.
    for target in &journal.deny_targets {
        let Some(file) = open_below(&canonical, &target.path)? else {
            continue;
        };
        let live = file.metadata().map_err(|e| drift(e.to_string()))?;
        let mask = DenyTarget {
            dir: live.is_dir(),
            ..target.clone()
        }
        .mask();
        let denied = read_security(&file).map_err(|e| drift(e.message))?;
        let present = denied.aces.as_ref().is_some_and(|list| {
            [
                &manifest.user_sid,
                &manifest.appcontainer_sid,
                &manifest.writer_sid,
            ]
            .iter()
            .all(|sid| has_ace(list, DENY_ACE, sid, mask, Some(true)))
        });
        if !present {
            return Err(Fault {
                health: AttachmentHealth::Partial,
                message: format!("{} lost its protection", target.path),
            });
        }
    }
    // The directories above protected paths cannot be deleted or renamed. A journal from before
    // that was added means the folder lacks the review R0 protections: not accepted.
    // Same for the delete deny on pre-existing folders (renaming one to `.git` would make
    // user-owned repository metadata the sandbox wrote).
    if !journal.ancestors_denied || !journal.dirs_delete_denied || !journal.owners_checked {
        return Err(Fault {
            health: AttachmentHealth::Partial,
            message: format!(
                "attached by an older version; run `ww sandbox detach {0}` and `ww sandbox attach {0}` again",
                entry.path.display()
            ),
        });
    }
    {
        for relative in ancestors_of(&journal.deny_targets) {
            let Some(file) = open_below(&canonical, &relative)? else {
                continue;
            };
            if !file.metadata().is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let denied = read_security(&file).map_err(|e| drift(e.message))?;
            let present = denied.aces.as_ref().is_some_and(|list| {
                [
                    &manifest.user_sid,
                    &manifest.appcontainer_sid,
                    &manifest.writer_sid,
                ]
                .iter()
                .all(|sid| has_ace(list, DENY_ACE, sid, ANCESTOR_DENY, Some(true)))
            });
            if !present {
                return Err(Fault {
                    health: AttachmentHealth::Partial,
                    message: format!("{relative} lost its protection"),
                });
            }
        }
    }
    guards.push(root_file);
    let names = DenyList::recorded_names(&journal.secret_patterns, journal.raw_env_secret);
    Ok((canonical, journal.deny_targets, names))
}

/// Launch check: the folder is a verified attachment of this provisioning. Returns its
/// canonical path.
pub(super) fn verify_attachment(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
    entry: &Attachment,
    host: &str,
    guards: &mut Vec<File>,
) -> Result<(PathBuf, Vec<DenyTarget>)> {
    check_attachment(provisioning_root, manifest, entry, host, guards).map_err(|fault| {
        WorkerError::new(
            "attachment_invalid",
            format!(
                "Attached folder {} is not usable ({}): {}",
                entry.path.display(),
                fault.health.label(),
                fault.message
            ),
        )
    })
}

/// Whether `workspace` is a verified attachment of the provisioning at `manifest_path`
/// (no administrator rights; any failure counts as "no"). Independent of what the
/// manifest claims: the real folder and the journal decide.
pub fn attachment_admits(manifest_path: &Path, workspace: &Path) -> bool {
    let Ok(host) = current_sid() else {
        return false;
    };
    let Some(root) = manifest_path.parent() else {
        return false;
    };
    let Ok(bytes) = std::fs::read(manifest_path) else {
        return false;
    };
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return false;
    }
    let Ok(manifest) = serde_json::from_slice::<ProvisionManifest>(&bytes) else {
        return false;
    };
    let Ok(wanted) = std::fs::canonicalize(workspace) else {
        return false;
    };
    let Some(entry) = manifest
        .attachments
        .iter()
        .find(|a| std::fs::canonicalize(&a.path).is_ok_and(|p| norm(&p) == norm(&wanted)))
    else {
        return false;
    };
    let mut guards = Vec::new();
    check_attachment(root, &manifest, entry, &host, &mut guards).is_ok()
}

// ---------------------------------------------------------------------------------------
// Launch scans and findings (see `windows_attach_scan.rs`)
// ---------------------------------------------------------------------------------------

pub use scan::Finding;

/// The receipt lines of a check, by kind (design 18.9 D-impl-137, design 19.3 D-impl-141).
#[derive(Debug, Default)]
pub(super) struct ScanLines {
    /// Findings (they block the next start), and a check that could not be recorded.
    pub findings: Vec<String>,
    /// Notes on repository folders the sandbox made.
    pub repository: Vec<String>,
    /// Report-only notes.
    pub report_only: Vec<String>,
}

impl ScanLines {
    fn extend(&mut self, other: ScanLines) {
        self.findings.extend(other.findings);
        self.repository.extend(other.repository);
        self.report_only.extend(other.report_only);
    }

    /// All lines: findings, then repository notes, then report-only notes (what a check alone
    /// reports; tests read it).
    #[cfg(test)]
    pub(super) fn into_lines(self) -> Vec<String> {
        let mut lines = self.findings;
        lines.extend(self.repository);
        lines.extend(self.report_only);
        lines
    }

    /// The receipt of a launch: the findings of BOTH scans first (the receipt keeps a limited
    /// number of lines, and a finding must never fall behind a note), then the table-name notes
    /// of the pre-run scan, then the repository notes and the report-only notes of the
    /// post-run scan, and the secret lines of the pre-run scan LAST (capped, so they cannot
    /// push a safe.directory warning out of the receipt).
    pub(super) fn receipt(
        self,
        pre_run_notes: Vec<String>,
        secret_lines: Vec<String>,
    ) -> Vec<String> {
        let mut lines = self.findings;
        lines.extend(pre_run_notes);
        lines.extend(self.repository);
        lines.extend(self.report_only);
        lines.extend(secret_lines);
        lines
    }
}

/// What the pre-run scan hands to the launch.
#[derive(Debug, Default)]
pub(super) struct PreRun {
    /// Receipt lines of the table names (protected new configuration).
    pub notes: Vec<String>,
    /// Receipt lines of the secret files (design 19.9), capped; the receipt shows them last.
    pub secrets: Vec<String>,
    /// The attached folders this launch checked, for the post-run scan.
    pub folders: Vec<ScannedFolder>,
}

/// One attached folder a launch checked.
#[derive(Debug, Clone)]
pub(super) struct ScannedFolder {
    pub id: String,
    pub root: PathBuf,
    pub denied: Vec<DenyTarget>,
    /// Identity of every candidate seen (also kept on disk).
    pub baseline: std::collections::HashMap<String, String>,
}

const MAX_FINDINGS_BYTES: u64 = 1024 * 1024;
/// The persisted baseline must stay readable; more candidates than this refuse the launch.
const MAX_BASELINE_BYTES: usize = 768 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
struct FindingsFile {
    attachment: String,
    findings: Vec<Finding>,
}

/// Written before a payload may start, removed only after its post-run check ran AND its
/// findings are on disk. A launch that finds it (the host died, the check failed, a panic
/// unwound) runs that check first. One marker covers every attached folder of the
/// provisioning (any run can write into any of them), with a baseline per folder. The part of a
/// folder that was missing when it should have been compared is carried on (with its baseline,
/// or an empty one when it had none) until the folder is present again and compared.
#[derive(Debug, Default, Serialize, Deserialize)]
struct ScanPending {
    folders: Vec<PendingFolder>,
    /// A run may have started since the marker was written (set by the pre-run scan, cleared
    /// when the post-run scan rewrites the marker with only the carried parts).
    #[serde(default = "marker_open")]
    open: bool,
}
fn marker_open() -> bool {
    true
}
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct PendingFolder {
    attachment: String,
    baseline: std::collections::HashMap<String, String>,
    /// The folder was missing at a launch since this baseline was taken: it is compared
    /// against it when it is back (otherwise the part is only its last known state).
    #[serde(default)]
    away: bool,
}
/// What older versions wrote: one marker per attached folder.
#[derive(Debug, Default, Serialize, Deserialize)]
struct LegacyScanPending {
    attachment: String,
    baseline: std::collections::HashMap<String, String>,
}

/// Host-only state files next to the journal. The provisioning root is closed to the sandbox,
/// so they are the host's alone.
fn findings_path(provisioning_root: &Path, id: &str) -> PathBuf {
    provisioning_root.join(format!("findings-{id}.json"))
}
fn scan_pending_path(provisioning_root: &Path) -> PathBuf {
    provisioning_root.join("scan-pending.json")
}
fn legacy_scan_pending_path(provisioning_root: &Path, id: &str) -> PathBuf {
    provisioning_root.join(format!("scan-pending-{id}.json"))
}

/// A finding's path on disk (`.` is the attached folder itself).
fn finding_full(folder: &Path, relative: &str) -> PathBuf {
    if relative == "." {
        folder.to_path_buf()
    } else {
        folder.join(relative)
    }
}

/// The unreviewed findings of one attachment; an unreadable file counts as one (fails closed).
fn read_findings(provisioning_root: &Path, id: &str) -> Vec<Finding> {
    let path = findings_path(provisioning_root, id);
    let Ok(metadata) = std::fs::symlink_metadata(&path) else {
        return Vec::new();
    };
    let broken = || {
        vec![Finding {
            path: ".".into(),
            kind: format!("the findings file {} cannot be read", path.display()),
            owner: "unknown".into(),
            via: None,
            shape: false,
        }]
    };
    if !metadata.is_file() || metadata.len() > MAX_FINDINGS_BYTES {
        return broken();
    }
    match std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<FindingsFile>(&bytes).ok())
    {
        Some(file) if file.attachment == id => file.findings,
        _ => broken(),
    }
}

/// Findings whose object is gone carry no risk any more (the folder itself and the findings
/// about the check as a whole are kept), nor does a commondir target whose git dir is gone or
/// no longer opens as a repository.
fn still_there(folder: &Path, findings: Vec<Finding>) -> Vec<Finding> {
    findings
        .into_iter()
        .filter(|f| {
            f.path == "."
                || (std::fs::symlink_metadata(finding_full(folder, &f.path)).is_ok()
                    && (!f.shape || scan::still_shaped(&finding_full(folder, &f.path)))
                    && f.via
                        .as_ref()
                        .is_none_or(|via| scan::bare_repository_shaped(&finding_full(folder, via))))
        })
        .collect()
}

fn write_findings(provisioning_root: &Path, id: &str, findings: &[Finding]) -> Result<()> {
    let path = findings_path(provisioning_root, id);
    if findings.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        };
    }
    let bytes = serde_json::to_vec_pretty(&FindingsFile {
        attachment: id.to_owned(),
        findings: findings.to_vec(),
    })
    .map_err(|e| fail(e.to_string()))?;
    write_private(&path, &bytes)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(&temporary, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })?;
    Ok(())
}

/// The receipt line for a repository folder the sandbox made (`git init`, `cargo new`, a
/// clone): inert and never blocking, because git refuses it while it belongs to the sandbox
/// account (design 8, D-impl-133). git's own hint is the danger, so the line says so FIRST: the
/// receipt cuts long lines at the end, so the path comes last (design 18.9, D-impl-137).
fn sandbox_git_note(shown: &str) -> String {
    format!(
        "never add this repository folder to safe.directory (git suggests that): the sandbox made it and can still change it. Delete it, or clone it yourself: {shown}"
    )
}

fn finding_note(root: &Path, finding: &Finding) -> String {
    format!(
        "the sandbox created repository/config metadata that your own git or editor could run: {} ({}, owned by {}) - review it with `ww sandbox review`",
        plain(&finding_full(root, &finding.path)).display(),
        finding.kind,
        finding.owner
    )
}

/// Runs the post-run comparison against a baseline and records the result on disk. Findings
/// (plus what was already recorded) are persisted before anything is cleared; a write that
/// fails is an error, so the caller keeps the scan-pending marker. Returns the receipt lines.
fn compare_and_record(
    provisioning_root: &Path,
    root: &Path,
    sids: &SandboxSids,
    id: &str,
    denied: &[DenyTarget],
    baseline: &std::collections::HashMap<String, String>,
) -> Result<(ScanLines, std::collections::HashMap<String, String>)> {
    let (found, report_only, sandbox_git, seen) =
        match scan::post_run_scan(root, sids, denied, baseline, scan::ScanLimits::default()) {
            Ok(result) => (
                result.findings,
                result.report_only,
                result.sandbox_git,
                result.seen,
            ),
            // An unfinished check verifies nothing: it blocks like a finding.
            Err(error) => (
                vec![Finding {
                    path: ".".into(),
                    kind: format!(
                        "the folder could not be checked after the run ({})",
                        error.message
                    ),
                    owner: "unknown".into(),
                    via: None,
                    shape: false,
                }],
                Vec::new(),
                Vec::new(),
                Default::default(),
            ),
        };
    // Findings first (they block the next start), then the notes on repository folders the
    // sandbox made, then the report-only notes: the receipt keeps a limited number of lines.
    let mut notes = ScanLines::default();
    if !found.is_empty() {
        let mut all = read_findings(provisioning_root, id);
        for finding in &found {
            if !all
                .iter()
                .any(|f| f.path.eq_ignore_ascii_case(&finding.path))
            {
                all.push(finding.clone());
            }
        }
        write_findings(provisioning_root, id, &all)?;
        notes
            .findings
            .extend(found.iter().map(|f| finding_note(root, f)));
    }
    notes.repository.extend(
        sandbox_git
            .iter()
            .map(|path| sandbox_git_note(&plain(&finding_full(root, path)).display().to_string())),
    );
    notes.report_only.extend(report_only.iter().map(|(path, kind)| {
        let shown = plain(&finding_full(root, path)).display().to_string();
        format!(
            "the sandbox created {shown} ({kind}, owned by the sandbox account); it does not block further runs, review it before you use it"
        )
    }));
    Ok((notes, seen))
}

/// The marker holds the baselines of all attached folders together; `parts` are (folder,
/// size of its baseline), so the refusal names the largest contributors.
fn check_baseline_size(bytes: usize, parts: &[(PathBuf, usize)]) -> Result<()> {
    if bytes > MAX_BASELINE_BYTES {
        let mut parts = parts.to_vec();
        parts.sort_by_key(|part| std::cmp::Reverse(part.1));
        let largest: Vec<String> = parts
            .iter()
            .take(3)
            .map(|(folder, size)| {
                format!("{} (about {} KiB)", plain(folder).display(), size / 1024)
            })
            .collect();
        return Err(WorkerError::new(
            "attach_baseline_large",
            format!(
                "The attached folders together hold too many repository-like objects (for example git dependencies inside node_modules) for the sandbox to record before a run; the largest parts: {}. Remove what you do not need there, or detach a folder",
                if largest.is_empty() {
                    "unknown".to_owned()
                } else {
                    largest.join(", ")
                }
            ),
        ));
    }
    Ok(())
}

fn read_marker<T: serde::de::DeserializeOwned>(path: &Path) -> Option<std::result::Result<T, ()>> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    Some(
        (metadata.is_file() && metadata.len() <= MAX_FINDINGS_BYTES)
            .then(|| std::fs::read(path).ok())
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<T>(&bytes).ok())
            .ok_or(()),
    )
}

/// The baseline of a check of folder `id` that is owed (a run that never finished, or a folder
/// that was away), if a marker names it. A marker that cannot be read counts for every folder,
/// with an empty baseline (everything new and unprotected is then a finding: fails closed).
fn pending_baseline(
    provisioning_root: &Path,
    id: &str,
) -> Option<std::collections::HashMap<String, String>> {
    let shared = match read_marker::<ScanPending>(&scan_pending_path(provisioning_root)) {
        Some(Ok(marker)) => {
            let open = marker.open;
            marker
                .folders
                .into_iter()
                .find(|f| f.attachment == id && (open || f.away))
                .map(|f| f.baseline)
        }
        Some(Err(())) => Some(Default::default()),
        None => None,
    };
    let legacy =
        match read_marker::<LegacyScanPending>(&legacy_scan_pending_path(provisioning_root, id)) {
            Some(Ok(marker)) if marker.attachment == id => Some(marker.baseline),
            Some(_) => Some(Default::default()),
            None => None,
        };
    match (shared, legacy) {
        (Some(mut a), Some(b)) => {
            a.extend(b);
            Some(a)
        }
        (a, b) => a.or(b),
    }
}

/// The parts of the markers (the shared one and older per-folder ones of the manifest's
/// attachments, which always count as open) and whether a run may have started since (open).
/// `Err`: a marker cannot be read; every folder then counts as owed with an empty baseline.
fn read_parts(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
) -> std::result::Result<(Vec<PendingFolder>, bool), ()> {
    let (mut parts, mut open) =
        match read_marker::<ScanPending>(&scan_pending_path(provisioning_root)) {
            Some(Ok(marker)) => (marker.folders, marker.open),
            Some(Err(())) => return Err(()),
            None => (Vec::new(), false),
        };
    for entry in &manifest.attachments {
        match read_marker::<LegacyScanPending>(&legacy_scan_pending_path(
            provisioning_root,
            &entry.id,
        )) {
            Some(Ok(marker)) if marker.attachment == entry.id => {
                open = true;
                match parts.iter_mut().find(|part| part.attachment == entry.id) {
                    Some(part) => part.baseline.extend(marker.baseline),
                    None => parts.push(PendingFolder {
                        attachment: entry.id.clone(),
                        baseline: marker.baseline,
                        away: false,
                    }),
                }
            }
            Some(_) => return Err(()),
            None => {}
        }
    }
    Ok((parts, open))
}

/// Older per-folder markers in the provisioning root, as (id, path).
fn legacy_markers(provisioning_root: &Path) -> Vec<(String, PathBuf)> {
    std::fs::read_dir(provisioning_root)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let id = name.strip_prefix("scan-pending-")?.strip_suffix(".json")?;
            Some((id.to_owned(), e.path()))
        })
        .collect()
}

/// Ids of the attachments the provisioning root holds journals for.
fn journal_ids(provisioning_root: &Path) -> Vec<String> {
    std::fs::read_dir(provisioning_root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("attachment-") && name.ends_with(".json")
        })
        .filter_map(|e| read_journal_file(&e.path()).ok())
        .map(|journal| journal.id)
        .collect()
}

/// Replaces the markers with `parts` (none and not open: no marker at all). Every older
/// per-folder marker goes: those of the manifest's folders were read into `parts`, and the
/// others belong to no folder any more.
fn write_marker(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
    parts: Vec<PendingFolder>,
    open: bool,
) -> Result<()> {
    let path = scan_pending_path(provisioning_root);
    if parts.is_empty() && !open {
        match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error.into());
            }
            _ => {}
        }
    } else {
        let sizes: Vec<(PathBuf, usize)> = parts
            .iter()
            .map(|part| {
                let folder = manifest
                    .attachments
                    .iter()
                    .find(|a| a.id == part.attachment)
                    .map_or_else(|| PathBuf::from(&part.attachment), |a| a.path.clone());
                (
                    folder,
                    serde_json::to_vec(&part.baseline).map_or(0, |b| b.len()),
                )
            })
            .collect();
        let bytes = serde_json::to_vec(&ScanPending {
            folders: parts,
            open,
        })
        .map_err(|e| fail(e.to_string()))?;
        check_baseline_size(bytes.len(), &sizes)?;
        write_private(&path, &bytes)?;
    }
    for (_, legacy) in legacy_markers(provisioning_root) {
        match std::fs::remove_file(legacy) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error.into());
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether a run may have started whose check after it has not run yet (an open or unreadable
/// marker, or an older per-folder one of a folder that still has a journal): attaching another
/// folder then waits, because that check would not cover it. Older markers of folders that are
/// gone block nothing.
fn run_unchecked(provisioning_root: &Path) -> bool {
    let known = journal_ids(provisioning_root);
    let legacy = legacy_markers(provisioning_root)
        .iter()
        .any(|(id, _)| known.contains(id));
    legacy
        || match read_marker::<ScanPending>(&scan_pending_path(provisioning_root)) {
            Some(Ok(marker)) => marker.open,
            Some(Err(())) => true,
            None => false,
        }
}

/// Attach and detach run only while no sandbox run of the provisioning is active: they hold
/// its invocation lock (a launch holds it from before its pre-run scan until after its
/// post-run scan, and a werkWorker session holds it from its first sandboxed tool call
/// until that tool call, and any background process it started, has finished and the
/// workspace is released; an idle session that has made no sandboxed call holds nothing).
/// No lock file: no launch is possible either.
fn hold_invocation_lock(provisioning_root: &Path) -> Result<Option<File>> {
    hold_invocation_lock_for(provisioning_root, "attaching or detaching a folder waits")
}

/// Removing the sandbox (`--deprovision`) takes the same lock before it changes anything, so
/// it cannot disable the account under a run that is active; the caller drops it before the
/// runtime folder (which holds the lock file) is deleted.
pub(super) fn hold_invocation_lock_for_removal(provisioning_root: &Path) -> Result<Option<File>> {
    let Some(file) = open_invocation_lock_for_removal(provisioning_root)? else {
        return Ok(None);
    };
    fs2::FileExt::try_lock_exclusive(&file).map_err(|_| removal_busy())?;
    Ok(Some(file))
}

/// The checks of [`hold_invocation_lock_for_removal`] without keeping or taking the lock:
/// what the host runs before it asks for the administrator prompt, so a removal that would
/// be refused is refused first. Opening the file briefly disturbs nobody.
pub fn check_invocation_lock_for_removal(provisioning_root: &Path) -> Result<()> {
    open_invocation_lock_for_removal(provisioning_root).map(drop)
}

fn removal_busy() -> WorkerError {
    WorkerError::new(
        "sandbox_busy",
        "A sandbox run of this provisioning is active (a `ww run`, a sandboxed tool call of a werkWorker session that is still running, or `ww sandbox fetch`); removing the sandbox is refused (nothing was changed, the account was not disabled) until it is free. Wait for that run or tool call to finish (or stop it), then try again",
    )
}

/// Removal only. A lock path that is missing, a folder, or a link or other reparse point
/// (checked without following it) is "not held": no launch, session, attach or detach can
/// hold anything but a plain file, and the clean-up of the runtime folder removes such an
/// object without following it, so a damaged lock never blocks the removal. A sharing or
/// lock violation means a run holds it (`sandbox_busy`); a plain file that cannot be opened
/// (access denied) is named with its fix.
fn open_invocation_lock_for_removal(provisioning_root: &Path) -> Result<Option<File>> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    let path = provisioning_root.join("invocation.lock");
    let denied = |error: &std::io::Error| {
        WorkerError::new(
            "invocation_lock_denied",
            format!(
                "The sandbox's invocation lock ({}) cannot be opened ({error}), so it cannot be told whether a sandbox run is active; nothing was changed. The file must belong to, and be accessible by, the Windows user who ran setup: fix its owner and permissions (for example `icacls \"{}\" /reset` from an elevated terminal), or delete the file when no sandbox run is active, then repeat the removal",
                path.display(),
                path.display()
            ),
        )
    };
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(denied(&error)),
        Ok(meta) if !meta.is_file() || is_link(meta.file_attributes()) => return Ok(None),
        Ok(_) => {}
    }
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
            ) =>
        {
            return Err(removal_busy());
        }
        Err(error) => {
            return Err(denied(&error));
        }
    };
    // Replaced between the check and the open: still not a lock anyone can hold.
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && !is_link(m.file_attributes()))
    {
        return Ok(None);
    }
    Ok(Some(file))
}

fn hold_invocation_lock_for(provisioning_root: &Path, consequence: &str) -> Result<Option<File>> {
    let busy = || {
        WorkerError::new(
            "sandbox_busy",
            format!(
                "A sandbox run of this provisioning is active (a `ww run`, a sandboxed tool call of a werkWorker session that is still running, or `ww sandbox fetch`); {consequence} until it is free. Wait for that run or tool call to finish (or stop it), then try again"
            ),
        )
    };
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(provisioning_root.join("invocation.lock"))
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
            ) =>
        {
            return Err(busy());
        }
        Err(error) => {
            return Err(WorkerError::new(
                "invocation_lock_unusable",
                format!(
                    "The sandbox's invocation lock ({}) cannot be opened ({error}); nothing was changed",
                    provisioning_root.join("invocation.lock").display()
                ),
            ));
        }
    };
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && !is_link(m.file_attributes()))
    {
        return Err(WorkerError::new(
            "invocation_lock_unusable",
            "The sandbox's invocation lock is not an ordinary file; nothing was changed",
        ));
    }
    fs2::FileExt::try_lock_exclusive(&file).map_err(|_| busy())?;
    Ok(Some(file))
}

/// Read-only question "is a sandbox run of this provisioning active right now?" for status,
/// doctor and the dry runs: `Some(true)` while a launch or a werkWorker session holds the
/// invocation lock, `Some(false)` when nothing does, `None` when it cannot be told.
///
/// The holder keeps an exclusive byte-range lock (`LockFileEx`) on `invocation.lock`. This
/// probe never takes a lock of its own: it opens the file with the same share mode the
/// holders use and tries to read the first byte; Windows refuses a read of a range another
/// handle has locked exclusively (`ERROR_LOCK_VIOLATION`). Taking and releasing the lock
/// instead (as `hold_invocation_lock` does) could make a launch or an attach that starts at
/// that very moment fail with `sandbox_busy`. Anything unexpected (the file is a link or not
/// a file, an open or read error other than the lock violation, a sharing violation) is
/// "unknown", never a guess. No lock file means nothing can be running.
pub fn run_active(provisioning_root: &Path) -> Option<bool> {
    use std::os::windows::fs::FileExt as _;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    let file = match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(provisioning_root.join("invocation.lock"))
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(false),
        Err(_) => return None,
    };
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && !is_link(m.file_attributes()))
    {
        return None;
    }
    match file.seek_read(&mut [0u8; 1], 0) {
        Ok(_) => Some(false),
        Err(error) if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION) => Some(true),
        Err(_) => None,
    }
}

/// Detach: the part of the marker that belongs to folder `id` is done (an unreadable marker is
/// left for the other folders), and older per-folder markers of folders without a journal go.
fn drop_pending(provisioning_root: &Path, id: &str) -> Result<()> {
    let _ = std::fs::remove_file(legacy_scan_pending_path(provisioning_root, id));
    let known = journal_ids(provisioning_root);
    for (other, legacy) in legacy_markers(provisioning_root) {
        if !known.contains(&other) {
            let _ = std::fs::remove_file(legacy);
        }
    }
    let path = scan_pending_path(provisioning_root);
    if let Some(Ok(mut marker)) = read_marker::<ScanPending>(&path) {
        marker.folders.retain(|f| f.attachment != id);
        if marker.folders.is_empty() {
            std::fs::remove_file(&path)?;
        } else {
            let bytes = serde_json::to_vec(&marker).map_err(|e| fail(e.to_string()))?;
            write_private(&path, &bytes)?;
        }
    }
    Ok(())
}

/// Whether a folder is simply not there now (deleted or renamed, or on a volume that is not
/// ready: unplugged or removable media): its part is then carried, it is not "invalid".
fn folder_absent(error: &std::io::Error) -> bool {
    const ERROR_NOT_READY: i32 = 21;
    const ERROR_DEVICE_NOT_CONNECTED: i32 = 1167;
    error.kind() == std::io::ErrorKind::NotFound
        || matches!(
            error.raw_os_error(),
            Some(ERROR_NOT_READY | ERROR_DEVICE_NOT_CONNECTED)
        )
}

/// The journal's deny targets whose protection is verifiably in place now: the object exists,
/// is not a link, is of the recorded kind, belongs to the user (or Administrators/SYSTEM) and
/// carries the explicit sandbox deny. Only these may be skipped by a comparison that nothing
/// verified beforehand (resuming or detaching an interrupted attach, whose phase-3 walk gave
/// the sandbox Modify on them before phase 4 denied them): anything else at a target path is
/// judged like any other object.
fn verified_known(root: &Path, targets: &[DenyTarget], sids: &SandboxSids) -> Vec<DenyTarget> {
    targets
        .iter()
        .filter(|target| {
            let path = root.join(&target.path);
            let Ok(file) = open_object(&path, false) else {
                return false;
            };
            let Ok(metadata) = file.metadata() else {
                return false;
            };
            if is_link(metadata.file_attributes()) || metadata.is_dir() != target.dir {
                return false;
            }
            read_security(&file).is_ok_and(|security| {
                trusted_owner(&security.owner, &sids.host)
                    && security.aces.as_ref().is_some_and(|list| {
                        sids.all()
                            .iter()
                            .all(|sid| has_ace(list, DENY_ACE, sid, target.mask(), Some(true)))
                    })
            })
        })
        .cloned()
        .collect()
}

/// What every admission (tool call) of the provisioning does in the attached folders, without
/// walking them: a marker a crash left open is compared first (the run it belongs to never got
/// its post-run check), then the launch waits while any attached folder has unreviewed
/// findings. The walk itself runs once per payload, right before it can exist
/// (`pre_run_scan`).
pub(super) fn admission_check(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
    host: &str,
) -> Result<()> {
    let parts = read_parts(provisioning_root, manifest);
    let open = parts.as_ref().map_or(true, |(_, open)| *open);
    if open {
        let sids = SandboxSids::from_manifest(manifest);
        let (folders, missing) = verified_folders(provisioning_root, manifest, host)?;
        let part_of = |id: &str| match &parts {
            Ok((parts, _)) => parts
                .iter()
                .find(|part| part.attachment == id)
                .map(|part| part.baseline.clone()),
            Err(()) => Some(Default::default()),
        };
        let mut kept = Vec::new();
        for (id, root, denied, _) in &folders {
            if let Some(baseline) = part_of(id) {
                let (_, seen) =
                    compare_and_record(provisioning_root, root, &sids, id, denied, &baseline)?;
                kept.push(PendingFolder {
                    attachment: id.clone(),
                    baseline: seen,
                    away: false,
                });
            }
        }
        kept.extend(missing.iter().map(|id| PendingFolder {
            attachment: id.clone(),
            baseline: part_of(id).unwrap_or_default(),
            away: true,
        }));
        write_marker(provisioning_root, manifest, kept, false)?;
    }
    let mut pending = 0;
    for entry in &manifest.attachments {
        if !valid_id(&entry.id) {
            continue;
        }
        let all = read_findings(provisioning_root, &entry.id);
        let kept = still_there(&entry.path, all.clone());
        if kept.len() != all.len() {
            write_findings(provisioning_root, &entry.id, &kept)?;
        }
        pending += kept.len();
    }
    if pending > 0 {
        // No paths: the sandbox chose them, and this text can reach a model.
        return Err(WorkerError::new(
            "attach_findings_pending",
            format!(
                "{pending} repository/config object(s) in the attached folders of this sandbox that your own git or editor could run are not reviewed yet (left by an earlier run, or found by a launch that could not protect them). Review them with `ww sandbox review`"
            ),
        ));
    }
    Ok(())
}

/// A pre-run scan whose payload never started (refused before it could exist, the invocation
/// lock still held): the check it opened is owed nothing, so the marker is closed and keeps
/// the baselines it took as the folders' last known state.
pub(super) fn abandon_pre_run(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
) -> Result<()> {
    match read_parts(provisioning_root, manifest) {
        Ok((parts, _)) => write_marker(provisioning_root, manifest, parts, false),
        // Unreadable: left as it is, the next admission compares every folder.
        Err(()) => Ok(()),
    }
}

type VerifiedFolder = (String, PathBuf, Vec<DenyTarget>, DenyList);

/// Every attached folder of the provisioning, verified like a launch in it: (id, verified
/// folder, deny targets, secret names), and the ids of folders that no longer exist (unplugged, renamed):
/// nothing there can be checked now, so their pending part is carried on.
fn verified_folders(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
    host: &str,
) -> Result<(Vec<VerifiedFolder>, Vec<String>)> {
    let (mut folders, mut missing) = (Vec::new(), Vec::new());
    for entry in &manifest.attachments {
        if std::fs::symlink_metadata(&entry.path).is_err_and(|error| folder_absent(&error)) {
            missing.push(entry.id.clone());
            continue;
        }
        let mut guards = Vec::new();
        let (root, denied, names) =
            check_attachment_full(provisioning_root, manifest, entry, host, &mut guards).map_err(
                |fault| {
                let way_out = if fault.health == AttachmentHealth::JournalPending {
                    "`ww sandbox attach <folder>` completes the interrupted attach, or `ww sandbox detach <folder>` removes it"
                } else {
                    "run `ww sandbox detach <folder>` (and attach it again if you still want it)"
                };
                WorkerError::new(
                    "attachment_invalid",
                    format!(
                        "{}: {}. Every run checks all attached folders of the sandbox (a run can write into any of them), so none can start until it is dealt with: {way_out}",
                        plain(&entry.path).display(),
                        fault.message
                    ),
                )
            },
            )?;
        folders.push((entry.id.clone(), root, denied, names));
    }
    Ok((folders, missing))
}

/// The receipt lines of the secret files one scan protected, only noted or could not look for
/// (design 19.9): one line per file or folder, the path shown as data.
#[derive(Debug, Default)]
struct SecretLines {
    /// Folders the secret-only walk did not check.
    not_checked: Vec<String>,
    /// Files that stay readable.
    not_protected: Vec<String>,
    /// Files that were protected.
    protected: Vec<String>,
}

fn secret_receipt(root: &Path, outcome: &scan::ScanOutcome) -> SecretLines {
    let shown = |relative: &str| {
        if relative.is_empty() {
            plain(root).display().to_string()
        } else {
            plain(&root.join(relative)).display().to_string()
        }
    };
    let mut lines = SecretLines::default();
    lines
        .not_checked
        .extend(outcome.secrets_unchecked.iter().map(|(relative, why)| {
            format!(
                "secret files below this folder were NOT checked ({why}): {}",
                shown(relative)
            )
        }));
    if let Some((first, left)) = &outcome.secrets_limit {
        lines.not_checked.push(format!(
            "secret files were NOT all checked (the check reached its limit); {left} folder(s) left, the first: {}",
            shown(first)
        ));
    }
    lines.not_protected.extend(
        outcome.secrets_noted.iter().map(|(relative, why)| {
            format!("secret file NOT protected ({why}): {}", shown(relative))
        }),
    );
    lines
        .protected
        .extend(outcome.secrets_protected.iter().map(|relative| {
            format!(
                "protected new secret file (the sandbox can neither read nor change it): {}",
                shown(relative)
            )
        }));
    lines
}

/// Records one folder's refusals (and, after sandbox activity, what the scan protected there:
/// its receipt is never shown for a refused launch) as findings.
fn record_refusals(
    provisioning_root: &Path,
    id: &str,
    outcome: &scan::ScanOutcome,
    after_activity: bool,
) -> Result<()> {
    let protected = outcome
        .protected
        .iter()
        .filter(|_| after_activity)
        .map(|relative| Finding {
            path: relative.clone(),
            kind: "protected while the sandbox was running; it may contain content the sandbox wrote (review its config and hooks)".into(),
            owner: "you".into(),
            via: None,
            shape: false,
        });
    let mut all = read_findings(provisioning_root, id);
    for finding in outcome
        .refusals
        .iter()
        .map(|refusal| refusal.finding.clone())
        .chain(protected)
    {
        if !all
            .iter()
            .any(|f| f.path.eq_ignore_ascii_case(&finding.path))
        {
            all.push(finding);
        }
    }
    write_findings(provisioning_root, id, &all)
}

/// PRE-RUN scan of EVERY attached folder of the provisioning, whatever folder the launch is
/// for (all launches share the three sandbox SIDs, so a run anywhere can write into any
/// attached folder): first finishes the post-run check of a run that never did (marker),
/// refuses while any folder has unreviewed findings, then protects configuration (repository
/// metadata, editor and tool settings) and secret files (design 19.9) the user created since
/// the last scan and writes one marker with every folder's baseline. A secret file that
/// cannot be protected (several names, another owner, permissions), and a folder the
/// secret-only walk could not look into or reach before its budget ran out, are receipt lines
/// in [`PreRun::secrets`], never a refusal. A
/// folder that cannot be verified refuses the launch. Must run while the invocation lock is
/// held, with no tree of this provisioning alive, and before the payload starts. With
/// `after_activity` a sandbox may have been running since the last scan (a retained session
/// lease): what is protected now is reported as possibly sandbox-written instead of silently
/// blessed.
pub(super) fn pre_run_scan(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
    host: &str,
    after_activity: bool,
) -> Result<PreRun> {
    let sids = SandboxSids::from_manifest(manifest);
    let (folders, missing) = verified_folders(provisioning_root, manifest, host)?;
    // An attachment made inside protected data (before the rule existed, or by moving a
    // folder) is refused at every start, like a workspace on macOS and Linux (D-impl-76).
    // The same launch also refuses a folder that holds werkWorker's own folders (a `--store`
    // inside it): the sandbox could reach them (design 18.5).
    let hard_dirs = crate::protected_paths::user_hard_dirs();
    for (_, root, _, _) in &folders {
        check_launch_root(root, &hard_dirs)?;
    }
    let parts = read_parts(provisioning_root, manifest);
    // The baseline of a folder and whether a check against it is owed (a run that never
    // finished, or the folder was away since).
    let part_of = |id: &str| match &parts {
        Ok((parts, open)) => parts
            .iter()
            .find(|part| part.attachment == id)
            .map(|part| (part.baseline.clone(), *open || part.away)),
        Err(()) => Some((Default::default(), true)),
    };
    // A run whose post-run check never completed, or a folder that was away: everything
    // unprotected and new since its baseline (its last known state; all of it when there is
    // none) is a finding, whatever the scan below would otherwise bless.
    for (id, root, denied, _) in &folders {
        if let Some((baseline, true)) = part_of(id) {
            compare_and_record(provisioning_root, root, &sids, id, denied, &baseline)?;
        }
    }
    // A folder that is away keeps its part (an empty one when it had none), marked away, so it
    // is compared when it is back.
    let carried: Vec<PendingFolder> = missing
        .iter()
        .map(|id| PendingFolder {
            attachment: id.clone(),
            baseline: part_of(id)
                .map(|(baseline, _)| baseline)
                .unwrap_or_default(),
            away: true,
        })
        .collect();
    write_marker(provisioning_root, manifest, carried.clone(), false)?;
    let mut pending = 0;
    for (id, root, _, _) in &folders {
        let all = read_findings(provisioning_root, id);
        let kept = still_there(root, all.clone());
        if kept.len() != all.len() {
            write_findings(provisioning_root, id, &kept)?;
        }
        pending += kept.len();
    }
    if pending > 0 {
        // No paths: the sandbox chose them, and this text can reach a model.
        return Err(WorkerError::new(
            "attach_findings_pending",
            format!(
                "{pending} repository/config object(s) in the attached folders of this sandbox that your own git or editor could run are not reviewed yet (left by an earlier run, or found by a launch that could not protect them). Review them with `ww sandbox review`"
            ),
        ));
    }
    let (mut notes, mut scanned, mut refused) = (Vec::new(), Vec::new(), Vec::<String>::new());
    let mut refusals = 0;
    let mut secret_lines = SecretLines::default();
    for (id, root, denied, names) in folders {
        let outcome = scan::scan_recording_with(
            &root,
            &sids,
            &denied,
            scan::ScanMode::Protect,
            scan::ScanLimits::default(),
            true,
            Some(&names),
        )?;
        if !outcome.refusals.is_empty() {
            // Every refusal is recorded as a finding: `ww sandbox review` lists it and
            // `--accept` retries the protection. The other folders are still scanned, so all
            // of it is listed at once.
            record_refusals(provisioning_root, &id, &outcome, after_activity)?;
            refusals += outcome.refusals.len();
            refused.push(format!(
                "In the attached folder {}: {}",
                plain(&root).display(),
                outcome.refusals[0].message
            ));
            continue;
        }
        notes.extend(outcome.protected.iter().map(|relative| {
            let shown = plain(&root.join(relative)).display().to_string();
            if after_activity {
                format!(
                    "protected configuration created while the sandbox was running; it may contain content the sandbox wrote, review it before using git or your editor (for .git: the config and the hooks): {shown}"
                )
            } else {
                format!("protected new configuration (repository, editor or tool settings): {shown}")
            }
        }));
        let found = secret_receipt(&root, &outcome);
        secret_lines.not_checked.extend(found.not_checked);
        secret_lines.not_protected.extend(found.not_protected);
        secret_lines.protected.extend(found.protected);
        scanned.push(ScannedFolder {
            id,
            root,
            denied,
            baseline: outcome.baseline,
        });
    }
    if let Some(first) = refused.first() {
        let mut message = first.clone();
        if refusals > 1 {
            message.push_str(&format!(
                " ({} more object(s) could not be protected either; `ww sandbox review` lists them all)",
                refusals - 1
            ));
        }
        return Err(WorkerError::new("attach_metadata_unsafe", message));
    }
    // The secret lines travel apart: the receipt puts them LAST (after the findings, the table
    // notes, the repository notes and the report-only notes), capped, so a tree full of secret
    // files cannot push a safe.directory warning out of the receipt.
    let secrets = crate::runtime::attach_notes::cap_secret_lines(
        secret_lines.not_checked,
        secret_lines.not_protected,
        secret_lines.protected,
    );
    // Open only when something was scanned: a check after the run is then owed.
    let open = !scanned.is_empty();
    let parts: Vec<PendingFolder> = scanned
        .iter()
        .map(|folder| PendingFolder {
            attachment: folder.id.clone(),
            baseline: folder.baseline.clone(),
            away: false,
        })
        .chain(carried)
        .collect();
    write_marker(provisioning_root, manifest, parts, open)?;
    Ok(PreRun {
        notes,
        secrets,
        folders: scanned,
    })
}

/// POST-RUN scan of every folder the pre-run scan checked, after the payload's job drained
/// and still under the invocation lock: whatever protected configuration, link, gitfile or
/// bare-repository-shaped folder is neither protected nor in the folder's baseline appeared
/// during the run and is sandbox-made. Findings are recorded in host-only files (launches are
/// refused until they are reviewed) and returned as receipt lines. The marker is cleared only
/// when every folder's check ran and its result is on disk; any error leaves it for the next
/// launch.
pub(super) fn post_run_scan(
    provisioning_root: &Path,
    manifest: &ProvisionManifest,
    folders: &[ScannedFolder],
) -> Result<ScanLines> {
    let sids = SandboxSids::from_manifest(manifest);
    let (mut notes, mut failed) = (ScanLines::default(), None);
    // What each check saw becomes the folder's last known state (and, should the marker grow
    // over its bound, the baseline the pre-run scan took instead).
    let (mut last_known, mut fallback) = (Vec::new(), Vec::new());
    for folder in folders {
        match compare_and_record(
            provisioning_root,
            &folder.root,
            &sids,
            &folder.id,
            &folder.denied,
            &folder.baseline,
        ) {
            Ok((lines, seen)) => {
                notes.extend(lines);
                last_known.push(PendingFolder {
                    attachment: folder.id.clone(),
                    baseline: seen,
                    away: false,
                });
                fallback.push(PendingFolder {
                    attachment: folder.id.clone(),
                    baseline: folder.baseline.clone(),
                    away: false,
                });
            }
            Err(error) => {
                failed.get_or_insert(error);
            }
        }
    }
    if let Some(error) = failed {
        return Err(error);
    }
    // A folder that was away at the pre-run scan and is back now may have been written during
    // the run: compared against its carried baseline (everything new when it has none). Parts
    // of folders still away, or that cannot be verified now, are carried on.
    let Ok((parts, _)) = read_parts(provisioning_root, manifest) else {
        // Unreadable: left as it is, the next launch compares every folder with nothing.
        return Ok(notes);
    };
    let mut kept = Vec::new();
    for part in parts {
        if folders.iter().any(|f| f.id == part.attachment) {
            continue;
        }
        let Some(entry) = manifest
            .attachments
            .iter()
            .find(|a| a.id == part.attachment)
        else {
            continue;
        };
        if std::fs::symlink_metadata(&entry.path).is_err() {
            kept.push(part);
            continue;
        }
        let mut guards = Vec::new();
        match check_attachment(
            provisioning_root,
            manifest,
            entry,
            &manifest.host_sid,
            &mut guards,
        ) {
            Ok((root, denied)) => {
                match compare_and_record(
                    provisioning_root,
                    &root,
                    &sids,
                    &entry.id,
                    &denied,
                    &part.baseline,
                ) {
                    Ok((lines, seen)) => {
                        notes.extend(lines);
                        last_known.push(PendingFolder {
                            attachment: entry.id.clone(),
                            baseline: seen.clone(),
                            away: false,
                        });
                        fallback.push(PendingFolder {
                            attachment: entry.id.clone(),
                            baseline: seen,
                            away: false,
                        });
                    }
                    Err(error) => {
                        failed.get_or_insert(error);
                        kept.push(part);
                    }
                }
            }
            Err(_) => kept.push(part),
        }
    }
    let with_last_known: Vec<PendingFolder> = last_known.into_iter().chain(kept.clone()).collect();
    if let Err(error) = write_marker(provisioning_root, manifest, with_last_known, false) {
        if error.code != "attach_baseline_large" {
            return Err(error);
        }
        let smaller: Vec<PendingFolder> = fallback.into_iter().chain(kept).collect();
        write_marker(provisioning_root, manifest, smaller, false)?;
    }
    match failed {
        Some(error) => Err(error),
        None => Ok(notes),
    }
}

/// One unreviewed finding as `ww sandbox review` shows it.
#[derive(Clone, Debug, Serialize)]
pub struct FindingInfo {
    pub folder: PathBuf,
    pub path: PathBuf,
    pub kind: String,
    pub owner: String,
}

impl FindingInfo {
    /// The id `ww sandbox review` shows for this finding and `--accept-id` takes
    /// ([`attach_notes::finding_id`](crate::runtime::attach_notes::finding_id) over the folder,
    /// the path and the kind as listed).
    pub fn id(&self) -> String {
        crate::runtime::attach_notes::finding_id(
            &self.folder.to_string_lossy(),
            &self.path.to_string_lossy(),
            &self.kind,
        )
    }
}

fn read_manifest_file(manifest_path: &Path) -> Option<ProvisionManifest> {
    std::fs::read(manifest_path)
        .ok()
        .filter(|b| b.len() as u64 <= MAX_JOURNAL_BYTES)
        .and_then(|b| serde_json::from_slice::<ProvisionManifest>(&b).ok())
}

/// Unreviewed findings of every attached folder (read-only; findings whose object is gone are
/// left out).
pub fn list_findings(manifest_path: &Path) -> Vec<FindingInfo> {
    let (Some(root), Some(manifest)) = (manifest_path.parent(), read_manifest_file(manifest_path))
    else {
        return Vec::new();
    };
    let mut infos = Vec::new();
    for entry in &manifest.attachments {
        if !valid_id(&entry.id) {
            continue;
        }
        for finding in still_there(&entry.path, read_findings(root, &entry.id)) {
            infos.push(FindingInfo {
                folder: entry.path.clone(),
                path: plain(&finding_full(&entry.path, &finding.path)),
                kind: finding.kind,
                owner: finding.owner,
            });
        }
    }
    infos
}

/// `ww sandbox review --accept <path>`: the user has looked at the object. Retries the
/// protection a launch scan would apply (a deny for an object you, Administrators or SYSTEM
/// own); when something still stands in the way, it is named with the next step and the
/// finding stays (the next launch would only refuse again). A path that is gone is simply
/// cleared. The path may be given as `ww sandbox review` printed it (invisible characters
/// shown as `?`) when exactly one finding prints like that. Needs no administrator rights.
/// An object with a table name that the SANDBOX owns (outside dependency trees, `.werkworker`
/// at any depth, any name but a `.git` folder) is never accepted: it can only be deleted
/// (`review_unresolved`, design 18.2). Returns what was done.
pub fn accept_finding(manifest_path: &Path, wanted: &Path) -> Result<String> {
    let safe = |text: &str| crate::runtime::attach_notes::sanitize_full(text);
    let not_found = || {
        WorkerError::new(
            "review_not_found",
            safe(&format!(
                "{} is not an unreviewed finding",
                wanted.display()
            )),
        )
    };
    let (Some(root), Some(manifest), Ok(host)) = (
        manifest_path.parent(),
        read_manifest_file(manifest_path),
        current_sid(),
    ) else {
        return Err(not_found());
    };
    // The findings files are read, changed and written: not while a run (whose checks write
    // them too) or another review holds the sandbox.
    let _lock = hold_invocation_lock(root)?;
    let wanted_key = norm(wanted);
    let printed = |path: &Path| norm(Path::new(&safe(&plain(path).display().to_string())));
    let wanted_printed = printed(wanted);
    // The exact path wins; the printed form only when it is unambiguous.
    let (mut exact, mut alike) = (None, Vec::new());
    for (at, entry) in manifest.attachments.iter().enumerate() {
        if !valid_id(&entry.id) {
            continue;
        }
        for (index, finding) in read_findings(root, &entry.id).iter().enumerate() {
            let full = finding_full(&entry.path, &finding.path);
            if norm(&full) == wanted_key {
                exact.get_or_insert((at, index));
            } else if printed(&full) == wanted_printed {
                alike.push((at, index));
            }
        }
    }
    let (at, index) = match (exact, alike.as_slice()) {
        (Some(hit), _) => hit,
        (None, [one]) => *one,
        (None, []) => return Err(not_found()),
        (None, many) => {
            return Err(WorkerError::new(
                "review_ambiguous",
                safe(&format!(
                    "{} matches {} unreviewed findings as printed (their names differ only in characters shown as `?`). Nothing was accepted. Delete the objects you do not want, or accept one by its id (`ww sandbox review --accept-id <id>`, the id the listing shows for each of them)",
                    wanted.display(),
                    many.len()
                )),
            ));
        }
    };
    let entry = &manifest.attachments[at];
    let mut all = read_findings(root, &entry.id);
    let finding = all.remove(index);
    let full = finding_full(&entry.path, &finding.path);
    let mut message = format!("Reviewed: {}", safe(&plain(&full).display().to_string()));
    let exists = finding.path == "." || std::fs::symlink_metadata(&full).is_ok();
    if exists {
        message.push_str(retry_protection(root, &manifest, entry, &host, &finding)?);
    } else {
        message.push_str(" (it no longer exists)");
    }
    write_findings(root, &entry.id, &all)?;
    Ok(message)
}

/// The finding that `ww sandbox review --accept-id <id>` names: exactly one of `findings`.
/// No match is `review_not_found` (list the findings again); several are `review_ambiguous`.
pub(super) fn finding_for_id(findings: &[FindingInfo], id: &str) -> Result<PathBuf> {
    let wanted = id.trim().to_ascii_lowercase();
    let safe = crate::runtime::attach_notes::sanitize_full(id.trim());
    let mut hits = findings.iter().filter(|f| f.id() == wanted);
    match (hits.next(), hits.next()) {
        (Some(one), None) => Ok(one.path.clone()),
        (None, _) => Err(WorkerError::new(
            "review_not_found",
            format!(
                "There is no unreviewed finding with id {safe}. List the findings again with `ww sandbox review`: an id changes when the finding does, and one that was reviewed or whose object is gone is no longer listed"
            ),
        )),
        (Some(_), Some(_)) => Err(WorkerError::new(
            "review_ambiguous",
            format!(
                "The id {safe} names more than one unreviewed finding. Nothing was accepted. List the findings again with `ww sandbox review`, and delete the objects you do not want"
            ),
        )),
    }
}

/// `ww sandbox review --accept-id <id>`: lists the findings again (as the listing did), takes
/// the one with that id and accepts its path through [`accept_finding`]. The id never contains
/// a name the sandbox chose, so it is safe to paste (design 19.1).
pub fn accept_finding_id(manifest_path: &Path, id: &str) -> Result<String> {
    let path = finding_for_id(&list_findings(manifest_path), id)?;
    accept_finding(manifest_path, &path)
}

/// What accepting an existing finding does, mirroring the launch scan for that one object:
/// `Ok` (a note) clears the finding; `review_unresolved` keeps it and names what is in the way
/// and the next step.
fn retry_protection(
    root: &Path,
    manifest: &ProvisionManifest,
    entry: &Attachment,
    host: &str,
    finding: &Finding,
) -> Result<&'static str> {
    let full = finding_full(&entry.path, &finding.path);
    let shown = crate::runtime::attach_notes::sanitize_full(&plain(&full).display().to_string());
    let unresolved = |text: String| {
        WorkerError::new(
            "review_unresolved",
            crate::runtime::attach_notes::sanitize_full(&text),
        )
    };
    let take_over = "Delete what you do not want; only if you made it yourself (for example from an elevated prompt), take ownership (`takeown /f \"<path>\" /r /d y` with the path named above, in an elevated prompt if needed), then accept again";
    if finding.path == "." {
        // Accepting the folder itself only clears: a deny on the whole root is never written.
        if scan::bare_repository_shaped(&entry.path) {
            return Err(unresolved(format!(
                "{shown} still looks like a git repository (a HEAD with objects and refs, or a commondir), so git would open it and the next run would be refused again. Remove those entries from the folder, then accept again"
            )));
        }
        return Ok("");
    }
    let sids = SandboxSids::from_manifest(manifest);
    let metadata = std::fs::symlink_metadata(&full)?;
    // Nothing that makes git or the editor run anything is left there (the planted entries
    // were deleted, or the git dir leading here no longer opens): cleared, and no deny is
    // written over what is now an ordinary folder of the user.
    let via_live = finding.via.as_ref().is_some_and(|via| {
        let git_dir = finding_full(&entry.path, via);
        scan::bare_repository_shaped(&git_dir) && !scan::sandbox_owned(&git_dir, &sids)
    });
    // A link named like the first part of a multi-component entry (`.cargo`, `.github`) is a
    // finding of its own (design 18.1): it is judged as a link below, not cleared as "no
    // metadata".
    let first_component_link = is_link(metadata.file_attributes())
        && full.file_name().is_some_and(|name| {
            crate::protected_paths::is_first_component_name(&name.to_string_lossy())
        });
    if !DenyList::default().nested_match(&finding.path)
        && !first_component_link
        && !scan::still_shaped(&full)
        && !via_live
    {
        return Ok(if finding.shape || finding.via.is_some() {
            " (it no longer looks like repository metadata; nothing was changed)"
        } else {
            // A finding about the check itself (a folder that could not be listed, say): the
            // object is no repository metadata, so there is nothing to protect.
            " (cleared; nothing was changed: it is not repository metadata itself, and the next launch checks it again)"
        });
    }
    // Nothing below a dependency tree is protected by name, except `.werkworker` (design 18.4);
    // the next launch only records the rest.
    let below_modules = crate::protected_paths::exempt_in_dependency_tree(&finding.path);
    let multi = !metadata.is_dir() && path_link_count(&full).is_some_and(|n| n > 1);
    if is_link(metadata.file_attributes()) || multi {
        if below_modules {
            return Ok("");
        }
        return Err(unresolved(format!(
            "{shown} is a link (a junction, a symbolic link or a file with several names). Links named like protected configuration are never followed or protected, so the next run would be refused again. {} Then accept again",
            scan::link_way_out(is_folder_link(metadata.file_attributes()))
        )));
    }
    let owner = open_object(&full, false)
        .and_then(|file| read_security(&file))
        .map(|security| security.owner);
    let class = owner
        .as_deref()
        .map_or(scan::OwnerClass::Other, |o| scan::owner_class(o, &sids));
    match class {
        scan::OwnerClass::Sandbox => {
            // A `.git` folder the sandbox owns is inert (git refuses it) and clears. Any other
            // table name outside dependency trees (`.vscode`, `.npmrc`, a gitfile, ...) can only
            // be deleted (design 18.2): as owner the sandbox keeps WRITE_DAC and could rewrite
            // an accepted object in place, so nothing would hold afterwards.
            if scan::sandbox_object_must_be_deleted(&finding.path, metadata.is_dir()) {
                return Err(unresolved(format!(
                    "{shown}: {}",
                    scan::written_by_sandbox("accept again")
                )));
            }
            // An exempt object below a dependency tree is not judged at all, as in the `Other`
            // branch; the git sentence only fits a `.git` folder.
            if below_modules {
                return Ok("");
            }
            return Ok(
                " (it is owned by the sandbox account and was left as it is: git does not open a repository folder the sandbox owns)",
            );
        }
        scan::OwnerClass::Other if below_modules => return Ok(""),
        scan::OwnerClass::Other => {
            let Ok(owner) = owner.as_deref() else {
                // An owner nobody can read is treated as the sandbox's: delete only.
                return Err(unresolved(format!(
                    "The owner of {shown} cannot be read, so it is treated as written by the sandbox and werkWorker cannot protect it. {} Then accept again",
                    scan::WAY_OUT
                )));
            };
            let label = scan::owner_label(owner, &sids);
            return Err(unresolved(format!(
                "{shown} is owned by {label}, so werkWorker cannot protect it and the next run would be refused again. {take_over}"
            )));
        }
        scan::OwnerClass::Host => {}
    }
    let mut guards = Vec::new();
    let (canonical, denied) =
        check_attachment(root, manifest, entry, host, &mut guards).map_err(|fault| {
            WorkerError::new(
                "attachment_invalid",
                format!("{}: {}", entry.path.display(), fault.message),
            )
        })?;
    let object = finding_full(&canonical, &finding.path);
    if !below_modules && metadata.is_dir() && scan::bare_repository_shaped(&object) {
        // What the launch scan refuses in such a folder: a link in place of HEAD, objects,
        // refs or commondir, and a commondir that leads somewhere unaccounted for.
        for name in ["HEAD", "objects", "refs", "commondir"] {
            if std::fs::symlink_metadata(object.join(name))
                .is_ok_and(|m| is_link(m.file_attributes()))
            {
                return Err(unresolved(format!(
                    "{shown}\\{name} is a link inside a folder git would open as a repository. Delete the link itself (`rmdir` for a junction, `del` for a file), then accept again"
                )));
            }
        }
        if std::fs::symlink_metadata(object.join("commondir")).is_ok()
            && let Err(why) = scan::resolve_commondir(&canonical, &object)
        {
            return Err(unresolved(format!(
                "{shown}: {why}, so git would read its configuration from somewhere werkWorker cannot check. Delete its commondir file (or the folder), then accept again"
            )));
        }
    }
    scan::protect_one(&canonical, &finding.path, &sids, &denied).map_err(|failure| {
        unresolved(format!(
            "{shown} could not be protected: {}. Still in the way: {}. {}",
            failure.why,
            failure.remaining.join("; "),
            accept_next_step(&failure)
        ))
    })?;
    Ok("; the sandbox can no longer change it")
}

/// The next step after a protection that failed. The object is named by the message it is
/// appended to; no command here contains a path (the sandbox may have named the folders).
fn accept_next_step(failure: &scan::Unprotectable) -> String {
    if failure.sandbox_owned {
        // Taking these over would hand the user content the sandbox wrote (a config with
        // core.fsmonitor, hooks): the only way out is deleting it.
        format!(
            "Some of it is owned by the sandbox account, so the sandbox wrote it. {} Then accept again",
            scan::WAY_OUT
        )
    } else if failure.links {
        "Delete the links (a junction with `rmdir`, which leaves its target alone; a file with `del`), then accept again".to_owned()
    } else if failure.foreign_owner {
        // Only for owners known not to be the sandbox (Administrators, SYSTEM, another account).
        "Delete what you do not want; only if you made it yourself (for example from an elevated prompt), take ownership (`takeown /f \"<path>\" /r /d y` with the path named above, in an elevated prompt if needed), then accept again".to_owned()
    } else {
        // Owned by the user already: taking ownership would change nothing.
        "Delete what you do not want, or give yourself back the right to change its permissions (Properties > Security > Advanced: remove the entries that deny it), then accept again".to_owned()
    }
}

/// Known repository folders (attach targets) are no findings and the scans skip them: the ones
/// the sandbox owns get the safe.directory warning in doctor and status (design 18.9,
/// D-impl-137). Only the owner of each target is read; nothing is walked.
fn known_sandbox_git_notes(
    canonical: &Path,
    denied: &[DenyTarget],
    sids: &SandboxSids,
) -> Vec<String> {
    denied
        .iter()
        .filter(|target| {
            target.dir
                && !crate::protected_paths::inside_dependency_tree(&target.path)
                && scan::is_git_folder(&target.path, true)
        })
        .map(|target| canonical.join(&target.path))
        .filter(|path| {
            std::fs::symlink_metadata(path)
                .is_ok_and(|m| m.is_dir() && !is_link(m.file_attributes()))
                && scan::sandbox_owned(path, sids)
        })
        .map(|path| sandbox_git_note(&plain(&path).display().to_string()))
        .collect()
}

/// Per attached folder: protected configuration owned by the sandbox account (made by the payload;
/// inert for git while attached, never handed over at detach), sandbox-made findings not yet
/// reviewed, or a note that the check could not finish. Read-only, no administrator rights;
/// folders without anything are left out. Texts are made safe to print.
pub fn sandbox_owned_metadata(manifest_path: &Path) -> Vec<(PathBuf, Vec<String>)> {
    let (Some(root), Ok(host)) = (manifest_path.parent(), current_sid()) else {
        return Vec::new();
    };
    let Some(manifest) = read_manifest_file(manifest_path) else {
        return Vec::new();
    };
    let safe = |text: &str| crate::runtime::attach_notes::sanitize_full(text);
    let sids = SandboxSids::from_manifest(&manifest);
    let mut found = Vec::new();
    for entry in &manifest.attachments {
        let mut lines: Vec<String> = if valid_id(&entry.id) {
            still_there(&entry.path, read_findings(root, &entry.id))
                .iter()
                .map(|f| {
                    safe(&format!(
                        "unreviewed: {} ({}, owned by {})",
                        plain(&finding_full(&entry.path, &f.path)).display(),
                        f.kind,
                        f.owner
                    ))
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut guards = Vec::new();
        if let Ok((canonical, denied)) =
            check_attachment(root, &manifest, entry, &host, &mut guards)
        {
            lines.extend(
                known_sandbox_git_notes(&canonical, &denied, &sids)
                    .iter()
                    .map(|note| safe(note)),
            );
            match scan::scan_protected_names(
                &canonical,
                &sids,
                &denied,
                scan::ScanMode::Report,
                scan::ScanLimits::default(),
                false,
            ) {
                Ok(outcome) => {
                    lines.extend(outcome.sandbox_owned.into_iter().map(|relative| {
                        safe(&plain(&canonical.join(relative)).display().to_string())
                    }))
                }
                Err(error) => lines.push(safe(&format!("could not be checked: {}", error.message))),
            }
        }
        if !lines.is_empty() {
            found.push((entry.path.clone(), lines));
        }
    }
    found
}

/// State of every attachment of the provisioning (manifest entries and orphaned journals).
/// Read-only; works without administrator rights.
pub fn list_attachments(manifest_path: &Path) -> Vec<AttachmentInfo> {
    let Some(root) = manifest_path.parent() else {
        return Vec::new();
    };
    let Ok(host) = current_sid() else {
        return Vec::new();
    };
    let manifest = std::fs::read(manifest_path)
        .ok()
        .filter(|b| b.len() as u64 <= MAX_JOURNAL_BYTES)
        .and_then(|b| serde_json::from_slice::<ProvisionManifest>(&b).ok());
    let mut infos = Vec::new();
    let mut seen = Vec::new();
    if let Some(manifest) = &manifest {
        for entry in &manifest.attachments {
            seen.push(entry.id.clone());
            let mut guards = Vec::new();
            let (health, detail) = match check_attachment(root, manifest, entry, &host, &mut guards)
            {
                Ok(_) => (AttachmentHealth::Attached, "verified".to_owned()),
                Err(fault) => (fault.health, fault.message),
            };
            infos.push(AttachmentInfo {
                id: entry.id.clone(),
                path: entry.path.clone(),
                health,
                detail,
                deny_paths: entry.deny_paths.clone(),
            });
        }
    }
    // A crash between the journal and the manifest leaves a journal only.
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("attachment-") && name.ends_with(".json")) {
            continue;
        }
        if let Ok(journal) = read_journal_file(&entry.path())
            && !seen.contains(&journal.id)
        {
            infos.push(AttachmentInfo {
                id: journal.id.clone(),
                path: journal.path.clone(),
                health: AttachmentHealth::JournalPending,
                detail: format!(
                    "Journal found ({:?}) but no manifest entry; `ww sandbox attach` resumes it and `ww sandbox detach` rolls it back",
                    journal.status
                ),
                deny_paths: deny_summary(&journal.deny_targets),
            });
        }
    }
    infos
}

const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const SYSTEM_SID: &str = "S-1-5-18";

/// Who may own the project settings: the user, Administrators (what an elevated shell makes
/// objects owned by) and SYSTEM. The sandbox account and any other principal may not.
pub(super) fn trusted_owner(owner: &str, host: &str) -> bool {
    owner == host || owner == ADMINISTRATORS_SID || owner == SYSTEM_SID
}

/// The three sandbox SIDs when the manifest lists `workspace` as an attached folder.
pub(super) enum AttachedState {
    No,
    Yes(SandboxSids),
    Unknown,
}

/// Whether `workspace` is an attached folder or lies inside one (a manifest that cannot be read
/// is `Unknown`: the caller fails closed).
pub(super) fn attached_sids_of(manifest_path: &Path, workspace: &Path) -> AttachedState {
    let Some(manifest) = read_manifest_file(manifest_path) else {
        return AttachedState::Unknown;
    };
    let key = |path: &Path| std::fs::canonicalize(path).map_or_else(|_| norm(path), |p| norm(&p));
    let wanted = key(workspace);
    if manifest
        .attachments
        .iter()
        .any(|a| under(&wanted, &key(&a.path)))
    {
        AttachedState::Yes(SandboxSids::from_manifest(&manifest))
    } else {
        AttachedState::No
    }
}

/// Whether the volume keeps access lists. Only such a volume can be attached, so on any other
/// (FAT, exFAT, a share) the sandbox has no access and ownership says nothing.
fn volume_has_persistent_acls(path: &Path) -> bool {
    let text = plain(path).to_string_lossy().into_owned();
    let bytes = text.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    let Ok(root) = wide(format!("{}\\", &text[..2])) else {
        return true;
    };
    let (mut flags, mut name) = (0u32, [0u16; 64]);
    if unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    } == 0
    {
        return true;
    }
    flags & FILE_PERSISTENT_ACLS != 0
}

/// Host-side defence for project files the sandbox could have planted (`.werkworker\config.json`,
/// `werk-config.json`, `secrets.json` redirect the model endpoint and carry the API key): they
/// are read only when the `.werkworker` folder and the file belong to the current user,
/// Administrators or SYSTEM and are not links. Inside an attached folder (named by the trusted
/// manifest of the host configuration) the folder must also carry the explicit sandbox deny, so
/// a `.werkworker` made by a payload is never read. Volumes without persistent access lists
/// cannot be attached and are not checked.
pub fn project_metadata_trusted(workspace: &Path) -> Result<()> {
    let host = current_sid()?;
    let (attached, sandbox) = match crate::native_host_config::load_default() {
        Ok(Some(config)) => config
            .windows_process_tree
            .map_or((AttachedState::No, None), |tree| {
                (
                    attached_sids_of(&tree.provisioning, workspace),
                    read_manifest_file(&tree.provisioning)
                        .map(|manifest| SandboxSids::from_manifest(&manifest)),
                )
            }),
        Ok(None) => (AttachedState::No, None),
        Err(_) => (AttachedState::Unknown, None),
    };
    project_metadata_trusted_with(workspace, &host, &attached, sandbox.as_ref())
}

#[cfg(test)]
pub(super) fn project_metadata_trusted_for(
    workspace: &Path,
    host: &str,
    attached: &AttachedState,
) -> Result<()> {
    let sandbox = match attached {
        AttachedState::Yes(sids) => Some(sids),
        _ => None,
    };
    project_metadata_trusted_with(workspace, host, attached, sandbox)
}

/// [`project_metadata_trusted_for`] with the sandbox SIDs of the provisioning when they are
/// known (any workspace of it, the primary one included), so a file the sandbox owns is named
/// as written by the sandbox.
pub(super) fn project_metadata_trusted_with(
    workspace: &Path,
    host: &str,
    attached: &AttachedState,
    sandbox: Option<&SandboxSids>,
) -> Result<()> {
    if !volume_has_persistent_acls(workspace) {
        return Ok(());
    }
    let untrusted = |what: String| {
        WorkerError::new(
            "project_untrusted",
            format!("{what}. The project settings in .werkworker were not read"),
        )
    };
    // Settings someone else wrote can send the API key elsewhere: what the sandbox owns is
    // only ever deleted; for any other owner deleting comes first, taking it back only when
    // the user made it from another account of theirs.
    let not_yours = |path: &Path, owner: &str| {
        if sandbox.is_some_and(|sids| sids.all().contains(&owner)) {
            format!(
                "{} is owned by the sandbox account, so it was written by the sandbox, and its settings could send your API key elsewhere. {} Then set up the project settings again",
                path.display(),
                scan::WAY_OUT
            )
        } else {
            let label = super::account_label(owner).map_or_else(
                || "an account Windows cannot name".to_owned(),
                |name| format!("the account {name}"),
            );
            format!(
                "{} is owned by {label}, not by your account. If you did not create it yourself, delete it (settings someone else wrote can send your API key elsewhere) and set up the project settings again; only if you made it yourself from that account, keep it and give it back to this account (`takeown /f \"{}\" /r` in a prompt of that account, or the owner in its Security properties)",
                path.display(),
                path.display()
            )
        }
    };
    let dir = workspace.join(".werkworker");
    match std::fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(m) if m.is_dir() && !is_link(m.file_attributes()) => {}
        _ => {
            return Err(untrusted(format!(
                "{} is a link or not a folder; replace it with a real folder of your own",
                dir.display()
            )));
        }
    }
    let checked = |path: &Path| {
        open_object(path, false)
            .and_then(|file| read_security(&file))
            .map_err(|e| {
                untrusted(format!(
                    "{} cannot be checked ({})",
                    path.display(),
                    e.message
                ))
            })
    };
    let dir_security = checked(&dir)?;
    if !trusted_owner(&dir_security.owner, host) {
        return Err(untrusted(not_yours(&dir, &dir_security.owner)));
    }
    for name in ["config.json", "werk-config.json", "secrets.json"] {
        let path = dir.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(m) if m.is_file() && !is_link(m.file_attributes()) => {}
            _ => {
                return Err(untrusted(format!(
                    "{} is a link or not a file; replace it with a real file of your own",
                    path.display()
                )));
            }
        }
        let owner = checked(&path)?.owner;
        if !trusted_owner(&owner, host) {
            return Err(untrusted(not_yours(&path, &owner)));
        }
    }
    if matches!(attached, AttachedState::Unknown) {
        // The configuration that says whether this folder is attached cannot be read: fail
        // closed and require some explicit deny of a principal that is not the user's.
        let guarded = dir_security.aces.as_ref().is_some_and(|list| {
            list.iter().any(|a| {
                a.kind == DENY_ACE
                    && !a.inherited()
                    && a.mask & (DENY_WRITE_DIR | DENY_READ) == DENY_WRITE_DIR | DENY_READ
                    && !trusted_owner(&a.sid, host)
            })
        });
        if !guarded {
            return Err(untrusted(format!(
                "{} lacks the sandbox deny and the sandbox configuration cannot be read to tell whether this folder is attached; run `ww sandbox status` to check the configuration",
                dir.display()
            )));
        }
    }
    if let AttachedState::Yes(sids) = attached {
        let denied = dir_security.aces.as_ref().is_some_and(|list| {
            sids.all()
                .iter()
                .all(|sid| has_ace(list, DENY_ACE, sid, DENY_WRITE_DIR | DENY_READ, Some(true)))
        });
        if !denied {
            return Err(untrusted(format!(
                "{} in this attached folder lacks the sandbox deny, so the sandbox could have written it; run `ww sandbox detach \"{}\"` and attach the folder again",
                dir.display(),
                workspace.display()
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Host-side planning (no administrator rights)
// ---------------------------------------------------------------------------------------

/// What `ww sandbox attach` shows before it asks for the single UAC prompt.
#[derive(Debug, Serialize)]
pub struct AttachPlan {
    pub path: PathBuf,
    pub preflight: Preflight,
    pub needs_confirmation: bool,
    /// The folder is already attached: the elevated step only retries missing parent entries.
    pub already_attached: bool,
    /// Parent folders that will get the metadata-only entry (read attributes and pass through).
    pub ancestors: Vec<PathBuf>,
}

/// Whether `canonical` is a complete attachment whose attach is only retried. Only a manifest
/// entry with an `attached` journal is: an interrupted attach is counted and confirmed like a
/// new one; a missing journal and a detach in progress are refused here, before the
/// administrator prompt.
fn recorded_as_attached(
    ctx: &Context,
    manifest: &ProvisionManifest,
    canonical: &Path,
) -> Result<bool> {
    let Some(entry) = manifest
        .attachments
        .iter()
        .find(|a| norm(&a.path) == norm(canonical))
    else {
        return Ok(false);
    };
    match ctx.find_journal(canonical)? {
        None => Err(journal_missing(
            canonical,
            Some(&ctx.journal_path(&entry.id)),
        )),
        Some(j) if j.status == AttachmentState::Detaching => Err(WorkerError::new(
            "attach_pending",
            "This folder is being detached; finish with `ww sandbox detach` first",
        )),
        Some(j) => Ok(j.status == AttachmentState::Attached),
    }
}

/// Why a detach takes the route without a readable journal, and which journal file it concerns.
pub struct JournalLess {
    /// "missing", "unreadable" or "unrecorded".
    pub reason: &'static str,
    pub journal_file: Option<PathBuf>,
}

/// Why detaching `dir` would take the route without a readable journal (read-only, no
/// administrator rights): the journal of its record is "missing" or "unreadable", or the
/// folder has no record but still carries entries of this sandbox of its own ("unrecorded").
/// Refusals of the elevated step (a transient read error, a folder that overlaps the workspace
/// or an attachment, entries passed on by a parent, a folder recorded under another path, a
/// recorded folder that was moved away from its path) are returned as errors.
pub fn journal_less_reason(manifest_path: &Path, dir: &Path) -> Result<Option<JournalLess>> {
    let (Some(root), Some(manifest)) = (manifest_path.parent(), read_manifest_file(manifest_path))
    else {
        return Ok(None);
    };
    let canonical = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let wanted = [norm(&canonical), norm(dir)];
    let missing = |path: &Path| std::fs::symlink_metadata(path).is_err();
    // A readable journal of that folder (an interrupted attach has one before its record); only
    // the names the elevated step reads count.
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("attachment-") && name.ends_with(".json")) {
            continue;
        }
        if let Ok(journal) = read_journal_file(&entry.path())
            && wanted.contains(&norm(&journal.path))
        {
            if missing(&journal.path) {
                refuse_if_moved(
                    &journal.path,
                    journal.volume_serial,
                    &journal.file_id,
                    "the journal and the record were kept",
                )?;
            }
            return Ok(None);
        }
    }
    if let Some(entry) = manifest
        .attachments
        .iter()
        .find(|a| wanted.contains(&norm(&a.path)))
    {
        if missing(&entry.path) {
            refuse_if_moved(
                &entry.path,
                entry.volume_serial,
                &entry.file_id,
                "the record was kept",
            )?;
        }
        let file = root.join(journal_name(&entry.id));
        return match classify_journal(&file) {
            JournalFile::Readable => Ok(None),
            JournalFile::Io(error) => Err(WorkerError::new(
                "detach_failed",
                format!(
                    "The journal {} cannot be read right now ({error}); nothing was changed. Repeat the command",
                    file.display()
                ),
            )),
            JournalFile::Unparsable => Ok(Some(JournalLess {
                reason: "unreadable",
                journal_file: Some(file),
            })),
            JournalFile::Missing => Ok(Some(JournalLess {
                reason: "missing",
                journal_file: Some(file),
            })),
        };
    }
    let sids = SandboxSids::from_manifest(&manifest);
    let locations = Locations::from_manifest(&manifest, root, None);
    Ok(
        unrecorded_folder(root, &locations, &sids, &manifest, dir)?.map(|_| JournalLess {
            reason: "unrecorded",
            journal_file: None,
        }),
    )
}

/// All checks that need no administrator rights, so mistakes are reported before UAC.
pub fn plan_attachment(
    manifest_path: &Path,
    dir: &Path,
    deny: &DenyList,
    on_progress: &mut dyn FnMut(u64),
) -> Result<AttachPlan> {
    let root = manifest_path
        .parent()
        .ok_or_else(|| refuse("Manifest path has no directory"))?;
    let manifest: ProvisionManifest = serde_json::from_slice(
        &std::fs::read(manifest_path)
            .map_err(|e| refuse(format!("Cannot read the provisioning manifest: {e}")))?,
    )
    .map_err(|e| refuse(format!("Invalid provisioning manifest: {e}")))?;
    // A provisioning that cannot launch is refused before anything is counted or confirmed,
    // the same way the elevated step refuses it.
    require_attachable_schema(&manifest, Elevated::Attach)?;
    let host = current_sid()?;
    let ctx = Context::new(
        root.to_path_buf(),
        SandboxSids::from_manifest(&manifest),
        Locations::from_manifest(&manifest, root, None),
        trusted_for(&host),
    );
    plan_attachment_in(ctx, &manifest, &host, dir, deny, on_progress)
}

/// [`plan_attachment`] with its context given (tests inject the owner lookup through it).
fn plan_attachment_in(
    ctx: Context,
    manifest: &ProvisionManifest,
    host: &str,
    dir: &Path,
    deny: &DenyList,
    on_progress: &mut dyn FnMut(u64),
) -> Result<AttachPlan> {
    let (canonical, _file) = {
        let mut guards = Vec::new();
        let canonical = pin_chain(dir, &mut guards)
            .map_err(|e| refuse(format!("{}: {}", dir.display(), e.message)))?;
        check_location(&canonical, &ctx.locations)?;
        check_volume(&canonical)?;
        let file = open_object(&canonical, false)?;
        let metadata = file.metadata()?;
        if !metadata.is_dir() || is_link(metadata.file_attributes()) {
            return Err(refuse("The folder is a link or not a plain directory"));
        }
        if read_security(&file)?.owner != host {
            return Err(refuse(
                "The folder is not owned by you; only folders you own can be attached",
            ));
        }
        (canonical, file)
    };
    // An attached folder is not walked again: repeating the attach never counts or changes it.
    let already_attached = recorded_as_attached(&ctx, manifest, &canonical)?;
    if !manifest
        .attachments
        .iter()
        .any(|a| norm(&a.path) == norm(&canonical))
        && ctx.find_journal(&canonical)?.is_none()
    {
        refuse_sandbox_entries(&ctx.sids, &_file, &canonical)?;
    }
    let mut preflight = if already_attached {
        Preflight::default()
    } else {
        preflight_tree(&canonical, deny, on_progress)?
    };
    // The refusal the elevated step would give for an object the sandbox wrote, or a link inside
    // protected configuration, shows here too (design 18.9, D-impl-137). An owner this step
    // cannot read without administrator rights is checked again by the elevated step.
    if !already_attached {
        let checked = ctx.check_owners(&canonical, &preflight.deny, scan::Unreadable::Defer)?;
        for shown in checked.unread {
            preflight.warnings.push(format!(
                "{shown}: the owner cannot be read here; checked again by the administrator step"
            ));
        }
    }
    // Read-only look at the parents' permissions (no administrator rights needed); a parent it
    // cannot read is listed too, because the elevated step may still need to change it. For an
    // attached folder only the parents whose entry is really missing are listed (its journal
    // vouches for the rest), exactly what the repeated attach writes.
    let journal = if already_attached {
        ctx.find_journal(&canonical)?
    } else {
        None
    };
    let mut scope_ctx = ctx;
    scope_ctx.ancestors = AncestorScope::All;
    let (planned, unreadable) = match &journal {
        Some(journal) => ancestors::pending(
            &scope_ctx,
            &canonical,
            &journal.id,
            &journal.ancestor_grants,
        ),
        None => {
            let (planned, unreadable) = ancestors::plan(&scope_ctx, &canonical, "", &[], false);
            (planned.into_iter().map(|g| g.path).collect(), unreadable)
        }
    };
    let mut parents: Vec<PathBuf> = planned;
    parents.extend(unreadable.iter().filter_map(|w| {
        ancestors::ancestor_dirs(&canonical)
            .into_iter()
            .find(|p| w.starts_with(&format!("{}: ", p.display())))
    }));
    parents.sort();
    parents.dedup();
    Ok(AttachPlan {
        path: plain(&canonical),
        needs_confirmation: preflight.objects() > CONFIRM_OBJECTS,
        already_attached,
        preflight,
        ancestors: parents,
    })
}

// ---------------------------------------------------------------------------------------
// Elevated entry points
// ---------------------------------------------------------------------------------------

/// `ww-windows-provision --attach ROOT DIR [--deny-file LIST] [--accept-large]`.
pub fn attach(
    provisioning_root: &Path,
    dir: &Path,
    deny_file: Option<&Path>,
    accept_large: bool,
) -> Result<AttachReport> {
    // The list is read before anything is verified or changed.
    let deny = DenyList::from_file(deny_file)?;
    let ctx = Context::administrator(provisioning_root, Elevated::Attach)?;
    if deny_file.is_some() {
        refuse_deny_file_when_attached(&ctx, dir)?;
    }
    attach_with(&ctx, dir, &deny, accept_large)
}

/// A repeated attach of an attached folder never changes its protections, so a deny file
/// given with it would be silently ignored: refused instead (also before the administrator
/// prompt), with the way to change the protections.
fn refuse_deny_file_when_attached(ctx: &Context, dir: &Path) -> Result<()> {
    let canonical = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    match ctx.find_journal(&canonical)? {
        Some(journal) if journal.status == AttachmentState::Attached => {
            Err(deny_file_refusal(&plain(&canonical)))
        }
        _ => Ok(()),
    }
}

/// The refusal for `--deny-file` on a folder that is already attached.
pub fn deny_file_refusal(folder: &Path) -> WorkerError {
    WorkerError::new(
        "attach_refused",
        format!(
            "{} is already attached, and a repeated attach never changes its protections, so the deny file would be ignored; nothing was changed. To protect more paths, run `ww sandbox detach \"{}\"`, then `ww sandbox attach \"{}\" --deny-file <file>`",
            folder.display(),
            folder.display(),
            folder.display()
        ),
    )
}

/// `ww-windows-provision --detach ROOT DIR`.
pub fn detach(provisioning_root: &Path, dir: &Path) -> Result<DetachReport> {
    let ctx = Context::administrator(provisioning_root, Elevated::Detach)?;
    detach_with(&ctx, dir)
}

#[path = "windows_attach_ancestors.rs"]
pub mod ancestors;
#[path = "windows_attach_scan.rs"]
mod scan;
use ancestors::{AncestorGrant, AncestorScope};

fn ancestor_paths_of(paths: &[PathBuf]) -> Vec<String> {
    paths.iter().map(|p| p.display().to_string()).collect()
}

fn ancestor_paths(grants: &[AncestorGrant]) -> Vec<String> {
    grants
        .iter()
        .map(|g| g.path.display().to_string())
        .collect()
}

#[cfg(test)]
#[path = "windows_attach_tests.rs"]
mod tests;
