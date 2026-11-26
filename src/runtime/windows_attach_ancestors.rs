//! Metadata-only access on the parent folders of an attached folder (LT6, F13).
//!
//! Git stats every component of an absolute path before it creates a directory below it. The
//! sandbox's AppContainer half of the access check has no entry on typical parents such as
//! `C:\Temp`, so `git init` and `git clone` fail inside an attached folder. Attach therefore adds
//! to each ancestor (every directory strictly between the volume root and the attached folder)
//! one explicit, non-inheritable entry with exactly [`ANCESTOR_RIGHTS`]: read attributes and pass
//! through, no listing, no file content, no permission reading. The entry is added only for the
//! sandbox principal that lacks the right there, recorded in the attach journal first, and
//! removed again on detach unless another attachment of the same provisioning still records it.
//!
//! The volume root is never touched: git skips it, and its DACL has the widest blast radius.
//! Every write goes through a handle opened on the exact directory (`SetKernelObjectSecurity`
//! never propagates to children) after its identity was checked.
use super::*;

/// FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE: stat and pass-through, nothing else.
pub const ANCESTOR_RIGHTS: u32 = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE;

const INHERIT_ONLY: u8 = 0x08;
const EVERYONE: &str = "S-1-1-0";
const AUTHENTICATED_USERS: &str = "S-1-5-11";
const ALL_APPLICATION_PACKAGES: &str = "S-1-15-2-1";
const GENERIC_ALL_BIT: u32 = 0x1000_0000;
const GENERIC_EXECUTE_BIT: u32 = 0x2000_0000;
const GENERIC_READ_BIT: u32 = 0x8000_0000;

/// One ancestor an attachment added (or shares) entries on. The identity is what detach checks
/// before it touches the directory again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AncestorGrant {
    pub path: PathBuf,
    pub volume_serial: u64,
    pub file_id: String,
    /// The principals whose entry this attachment added, or shares with another attachment.
    pub sids: Vec<String>,
}

/// Where attach may add parent-folder entries. Tests use `Off` (the default of
/// [`Context::new`], so no unit test ever changes a real parent folder) or `Below` a temporary
/// folder; the elevated entry points use `All`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AncestorScope {
    #[default]
    Off,
    All,
    /// Only ancestors strictly below this folder (tests).
    #[cfg_attr(not(test), allow(dead_code))]
    Below(PathBuf),
}

/// The directories strictly between the volume root and `folder` (both excluded), outermost
/// first. Only local drive paths (`C:\a\b` and the `\\?\C:\a\b` spelling) have any; UNC, device,
/// relative and traversal forms give none, so nothing outside a plain local tree is ever named.
pub fn ancestor_dirs(folder: &Path) -> Vec<PathBuf> {
    let Some(text) = folder.to_str() else {
        return Vec::new();
    };
    let drive = text.strip_prefix(r"\\?\").unwrap_or(text);
    let bytes = drive.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Vec::new();
    }
    let parts: Vec<&str> = drive[3..].split('\\').filter(|p| !p.is_empty()).collect();
    if parts
        .iter()
        .any(|p| matches!(*p, "." | "..") || p.contains([':', '/']))
    {
        return Vec::new();
    }
    (1..parts.len())
        .map(|n| PathBuf::from(format!("{}:\\{}", &drive[..1], parts[..n].join("\\"))))
        .collect()
}

fn in_scope(path: &Path, scope: &AncestorScope) -> bool {
    match scope {
        AncestorScope::Off => false,
        AncestorScope::All => true,
        AncestorScope::Below(floor) => {
            let (path, floor) = (norm(path), norm(floor));
            path.len() > floor.len() && under(&path, &floor)
        }
    }
}

fn expand_generic(mask: u32) -> u32 {
    let mut out = mask & !(GENERIC_ALL_BIT | GENERIC_EXECUTE_BIT | GENERIC_READ_BIT | 0x4000_0000);
    if mask & GENERIC_ALL_BIT != 0 {
        out |= 0x1f_01ff;
    }
    if mask & GENERIC_READ_BIT != 0 {
        out |= FILE_GENERIC_READ;
    }
    if mask & GENERIC_EXECUTE_BIT != 0 {
        out |= FILE_GENERIC_EXECUTE;
    }
    out
}

/// Whether the DACL (in stored order) grants `needed` to a token holding exactly `principals`:
/// an allow grants what no earlier entry denied, a deny blocks what no earlier entry granted.
/// Entries that only apply to children are ignored.
fn grants_right(aces: &[Ace], principals: &[&str], needed: u32) -> bool {
    let (mut granted, mut denied) = (0u32, 0u32);
    for ace in aces {
        if ace.flags & INHERIT_ONLY != 0 || !principals.contains(&ace.sid.as_str()) {
            continue;
        }
        let mask = expand_generic(ace.mask);
        match ace.kind {
            0 => granted |= mask & !denied,
            DENY_ACE => denied |= mask & !granted,
            _ => {}
        }
    }
    granted & needed == needed
}

/// The sandbox principals that lack [`ANCESTOR_RIGHTS`] on this DACL: the account (judged by the
/// groups its token really has: itself, its writer group, Everyone, Authenticated Users, Users)
/// and the AppContainer package (itself, or ALL APPLICATION PACKAGES; Everyone and Users do not
/// count for the AppContainer half of the check). A NULL DACL already gives everyone full access.
/// The write group needs nothing: the write restriction only applies to write access.
fn missing_principals(aces: Option<&[Ace]>, sids: &SandboxSids) -> Vec<String> {
    let Some(aces) = aces else {
        return Vec::new();
    };
    let account = [
        sids.account.as_str(),
        sids.writer.as_str(),
        EVERYONE,
        AUTHENTICATED_USERS,
        USERS,
    ];
    let package = [sids.package.as_str(), ALL_APPLICATION_PACKAGES];
    let mut missing = Vec::new();
    if !grants_right(aces, &account, ANCESTOR_RIGHTS) {
        missing.push(sids.account.clone());
    }
    if !grants_right(aces, &package, ANCESTOR_RIGHTS) {
        missing.push(sids.package.clone());
    }
    missing
}

/// Directory handle for reading (preview) or changing (attach, detach) one ancestor's DACL.
fn open_ancestor(path: &Path, write: bool) -> Result<File> {
    Ok(OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | if write { WRITE_DAC } else { 0 })
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?)
}

/// An ancestor opened and checked: a plain directory (no link) with its identity.
struct Opened {
    file: File,
    volume_serial: u64,
    file_id: String,
}

fn open_checked(path: &Path, write: bool) -> Result<Opened> {
    let file = open_ancestor(path, write)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || is_link(metadata.file_attributes()) {
        return Err(refuse(format!(
            "{} is a link or not a plain directory",
            path.display()
        )));
    }
    let (volume_serial, file_id) = identity(&file)?;
    Ok(Opened {
        file,
        volume_serial,
        file_id,
    })
}

/// What the other attachments of this provisioning record (their journals), as identity + SID.
fn recorded_by_others(ctx: &Context, own_id: &str) -> Vec<(u64, String, String)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&ctx.root).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("attachment-") && name.ends_with(".json")) {
            continue;
        }
        let Ok(journal) = read_journal_file(&entry.path()) else {
            continue;
        };
        if journal.id == own_id {
            continue;
        }
        for grant in journal.ancestor_grants {
            for sid in grant.sids {
                found.push((grant.volume_serial, grant.file_id.clone(), sid));
            }
        }
    }
    found
}

/// The entries attaching `folder` needs, decided from the live DACLs. `recorded` are the grants
/// the journal of this attachment already holds (a resumed attach keeps them). Never changes
/// anything; the preview before the administrator prompt uses it too (with `write` false, so
/// only read access is needed). Ancestors that cannot be used are named in the warnings.
pub fn plan(
    ctx: &Context,
    folder: &Path,
    own_id: &str,
    recorded: &[AncestorGrant],
    write: bool,
) -> (Vec<AncestorGrant>, Vec<String>) {
    let others = recorded_by_others(ctx, own_id);
    let (mut grants, mut warnings) = (Vec::new(), Vec::new());
    for path in ancestor_dirs(folder) {
        if !in_scope(&path, &ctx.ancestors) {
            continue;
        }
        let opened = match open_checked(&path, write) {
            Ok(opened) => opened,
            Err(error) => {
                warnings.push(format!(
                    "{}: not changed, git may not work inside the attached folder ({})",
                    path.display(),
                    error.message
                ));
                continue;
            }
        };
        let aces = match read_security(&opened.file) {
            Ok(security) => security.aces,
            Err(error) => {
                warnings.push(format!(
                    "{}: not changed, its permissions cannot be read ({})",
                    path.display(),
                    error.message
                ));
                continue;
            }
        };
        let missing = missing_principals(aces.as_deref(), &ctx.sids);
        let same = |g: &&AncestorGrant| {
            (g.volume_serial, &g.file_id) == (opened.volume_serial, &opened.file_id)
        };
        let mut sids = Vec::new();
        for sid in [&ctx.sids.account, &ctx.sids.package] {
            let ours = recorded.iter().filter(same).any(|g| g.sids.contains(sid));
            let shared = others
                .iter()
                .any(|(s, f, o)| (*s, f) == (opened.volume_serial, &opened.file_id) && o == sid);
            if ours || shared || missing.contains(sid) {
                sids.push(sid.clone());
            }
        }
        if !sids.is_empty() {
            grants.push(AncestorGrant {
                path: plain(&path),
                volume_serial: opened.volume_serial,
                file_id: opened.file_id,
                sids,
            });
        }
    }
    (grants, warnings)
}

fn is_our_entry(ace: &Ace, sid: &str) -> bool {
    ace.kind == 0 && ace.flags == 0 && ace.mask == ANCESTOR_RIGHTS && ace.sid == sid
}

/// Adds the recorded entries (idempotent). Returns the grants that are now in place and a
/// warning for each ancestor that could not be changed; those are dropped from the record.
pub fn apply(grants: &[AncestorGrant]) -> (Vec<AncestorGrant>, Vec<String>) {
    let (mut applied, mut warnings) = (Vec::new(), Vec::new());
    for grant in grants {
        let outcome = (|| -> Result<()> {
            let opened = open_checked(&grant.path, true)?;
            if (opened.volume_serial, &opened.file_id) != (grant.volume_serial, &grant.file_id) {
                return Err(refuse("it was replaced or moved since it was planned"));
            }
            let security = read_security(&opened.file)?;
            let Some(mut aces) = security.aces.clone() else {
                return Ok(());
            };
            let before = aces.len();
            for sid in &grant.sids {
                if !aces.iter().any(|a| is_our_entry(a, sid)) {
                    insert_explicit_allow(&mut aces, Ace::new(0, 0, ANCESTOR_RIGHTS, sid)?);
                }
            }
            if aces.len() != before {
                write_dacl(
                    &opened.file,
                    &aces,
                    security.control,
                    security.revision,
                    None,
                )?;
            }
            Ok(())
        })();
        match outcome {
            Ok(()) => applied.push(grant.clone()),
            Err(error) => warnings.push(format!(
                "{}: parent folder entry not added, git may not work inside the attached folder ({})",
                grant.path.display(),
                error.message
            )),
        }
    }
    (applied, warnings)
}

/// What detaching one attachment did to the parent folders.
#[derive(Debug, Default)]
pub struct Removal {
    pub removed: Vec<PathBuf>,
    /// Entries another attachment of the provisioning still records: left in place.
    pub kept: Vec<PathBuf>,
    pub problems: Vec<String>,
}

/// Removes exactly the entries this attachment added, except those another attachment still
/// records. A parent that vanished or was replaced (other identity) is never touched.
pub fn remove(ctx: &Context, journal: &AttachJournal) -> Removal {
    let mut report = Removal::default();
    if journal.ancestor_grants.is_empty() {
        return report;
    }
    let others = recorded_by_others(ctx, &journal.id);
    for grant in &journal.ancestor_grants {
        let opened = match open_checked(&grant.path, true) {
            Ok(opened) => opened,
            Err(error) => {
                let gone = std::fs::symlink_metadata(&grant.path).is_err();
                report.problems.push(if gone {
                    format!(
                        "{} no longer exists; the parent folder entry recorded for it is gone with it",
                        grant.path.display()
                    )
                } else {
                    format!(
                        "{}: the parent folder entry could not be removed ({}); it only lets the sandbox read the folder's attributes",
                        grant.path.display(),
                        error.message
                    )
                });
                continue;
            }
        };
        if (opened.volume_serial, &opened.file_id) != (grant.volume_serial, &grant.file_id) {
            report.problems.push(format!(
                "{} is not the folder that got the parent folder entry (replaced or moved); it was not changed",
                grant.path.display()
            ));
            continue;
        }
        let result = (|| -> Result<(bool, bool)> {
            let security = read_security(&opened.file)?;
            let Some(mut aces) = security.aces.clone() else {
                return Ok((false, false));
            };
            let (mut changed, mut kept) = (false, false);
            for sid in &grant.sids {
                if others
                    .iter()
                    .any(|(s, f, o)| (*s, f) == (grant.volume_serial, &grant.file_id) && o == sid)
                {
                    kept = true;
                    continue;
                }
                if let Some(at) = aces.iter().position(|a| is_our_entry(a, sid)) {
                    aces.remove(at);
                    changed = true;
                }
            }
            if changed {
                write_dacl(
                    &opened.file,
                    &aces,
                    security.control,
                    security.revision,
                    None,
                )?;
            }
            Ok((changed, kept))
        })();
        match result {
            Ok((changed, kept)) => {
                if changed {
                    report.removed.push(grant.path.clone());
                }
                if kept {
                    report.kept.push(grant.path.clone());
                }
            }
            Err(error) => report.problems.push(format!(
                "{}: the parent folder entry could not be removed ({})",
                grant.path.display(),
                error.message
            )),
        }
    }
    report
}

#[cfg(test)]
#[path = "windows_attach_ancestors_tests.rs"]
mod tests;
