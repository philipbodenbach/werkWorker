//! `ww data list | purge`: inventory and removal of everything werkWorker stores for a user.
//! Host CLI maintenance, never exposed as an agent tool. Follows the `ww tmp` / `ww cache`
//! pattern: an exact listed ID or an explicit selector, `--dry-run`, `--json`, symbolic
//! links and junctions are never followed, and active data is protected.
use crate::cli_cleanup::{
    self, item_id, measure_tree, remove_file_only, remove_file_only_with, remove_tree,
};
use clap::{Args, Subcommand, ValueEnum};
use fs2::FileExt;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use werk_worker::{
    Result, WorkerError,
    core::{fingerprint, now_ms},
    data_lifecycle::{ARTIFACT_RETENTION_MS, artifact_refs},
    native_host_config::{HostConfig, provisioned_workspace},
    net_proxy::user_hosts::{self, LockFileOutcome, PurgeLock},
    sessions::{count_sessions_readonly, visit_sessions_readonly},
    user_dirs,
};

/// A stray `*.tmp` younger than this may belong to a save that is still running.
const STRAY_GRACE_MS: u64 = 10 * 60 * 1000;

#[derive(Clone, Subcommand)]
pub enum DataCommand {
    /// Read-only inventory of everything werkWorker stores: location, size, count, age and state.
    List {
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
        /// Show the individual entries (with their IDs) of this kind.
        #[arg(long, value_enum)]
        kind: Option<DataKind>,
    },
    /// Remove one listed entry or a whole kind of stored data.
    Purge(PurgeArgs),
}

#[derive(Clone, Args)]
pub struct PurgeArgs {
    /// Which data to remove (`all` covers every removable kind).
    #[arg(long, value_enum)]
    pub kind: DataKind,
    /// Exact ID printed by `ww data list --kind <kind>`; paths and wildcards are not accepted.
    #[arg(
        required_unless_present_any = ["all", "expired", "orphaned"],
        conflicts_with_all = ["all", "expired", "orphaned"]
    )]
    pub id: Option<String>,
    /// Select every entry of the kind.
    #[arg(long, conflicts_with_all = ["expired", "orphaned"])]
    pub all: bool,
    /// Artifacts only: select just the expired ones.
    #[arg(long, conflicts_with = "orphaned")]
    pub expired: bool,
    /// Connections, workspace access and network grants: select just entries whose workspace is
    /// gone. `network-hosts`: the lock file that is left without a list, and temporary files.
    #[arg(long)]
    pub orphaned: bool,
    /// Required to remove the settings (`config`, `access`, `host-config`, `observe-key`) and
    /// the user host list (`network-hosts`).
    #[arg(long)]
    pub include_config: bool,
    /// Show what would be removed without deleting anything.
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum DataKind {
    /// Session database with its -wal/-shm files and owner lock.
    Store,
    /// Stored tool outputs beside the session store.
    Artifacts,
    /// The saved connection settings (config.json).
    Config,
    /// Remembered connection per workspace.
    Connections,
    /// Saved workspace permissions.
    Access,
    /// Legacy per-folder host approvals of older versions (no longer read; the hosts for every
    /// project are in the user host list, see `ww sandbox net list`).
    NetworkGrants,
    /// The user host list (`network-hosts.json`: the hosts approved for every project), its lock
    /// file and the temporary files of its writes. The list is configuration that carries
    /// authority: removing it needs `--include-config`.
    NetworkHosts,
    /// Leftover *.tmp files of failed settings saves; selected by name (`--kind stray`), also interrupted writes in the workspaces of stored sessions.
    Stray,
    /// Per-user browser runtime and bubblewrap.
    Tools,
    /// Saved sandbox host configuration (native-sandbox.json).
    HostConfig,
    /// Metrics exporter key.
    ObserveKey,
    /// Windows LPAC AppContainer profiles.
    LpacProfiles,
    /// Windows process-tree provisioning.
    WindowsTree,
    /// Existing project folders attached to the Windows process-tree provisioning.
    Attachments,
    /// Repository/config metadata a sandboxed run created in an attached folder, not reviewed yet.
    ReviewFindings,
    /// The offline cargo cache of the Windows process-tree sandbox (filled by `ww sandbox fetch`).
    SandboxCargoCache,
    /// Leftover work folders of `ww sandbox fetch` (`%LOCALAPPDATA%\werkWorker\fetch`).
    FetchWork,
    /// The default sandbox workspace folder that `ww sandbox remove` kept
    /// (`%USERPROFILE%\werkworker-workspace`) while no sandbox is set up.
    SandboxWorkspace,
    /// Saved program versions (`ww cache`).
    Backups,
    /// Temporary files (`ww tmp`).
    Temp,
    /// Every kind `ww data purge` can remove.
    All,
}

/// The hint of a listed review finding: its id comes from `ww sandbox review`, and the id form
/// leads because the sandbox chose the names and a shell can run parts of a name as code.
const REVIEW_HINT: &str = "Listed only; run `ww sandbox review` to see each finding's id, then `ww sandbox review --accept-id <id>` after you looked at it";

impl DataKind {
    const LISTED: [DataKind; 20] = [
        DataKind::Store,
        DataKind::Artifacts,
        DataKind::Config,
        DataKind::Connections,
        DataKind::Access,
        DataKind::NetworkGrants,
        DataKind::NetworkHosts,
        DataKind::Stray,
        DataKind::Tools,
        DataKind::HostConfig,
        DataKind::ObserveKey,
        DataKind::LpacProfiles,
        DataKind::WindowsTree,
        DataKind::Attachments,
        DataKind::ReviewFindings,
        DataKind::SandboxCargoCache,
        DataKind::FetchWork,
        DataKind::SandboxWorkspace,
        DataKind::Backups,
        DataKind::Temp,
    ];
    /// Order matters: the store goes before the artifacts, settings last.
    const PURGEABLE: [DataKind; 13] = [
        DataKind::Store,
        DataKind::Artifacts,
        DataKind::Stray,
        DataKind::Connections,
        DataKind::Tools,
        DataKind::SandboxCargoCache,
        DataKind::FetchWork,
        DataKind::NetworkGrants,
        DataKind::NetworkHosts,
        DataKind::Access,
        DataKind::Config,
        DataKind::HostConfig,
        DataKind::ObserveKey,
    ];
    pub fn name(self) -> &'static str {
        match self {
            DataKind::Store => "store",
            DataKind::Artifacts => "artifacts",
            DataKind::Config => "config",
            DataKind::Connections => "connections",
            DataKind::Access => "access",
            DataKind::NetworkGrants => "network-grants",
            DataKind::NetworkHosts => "network-hosts",
            DataKind::Stray => "stray",
            DataKind::Tools => "tools",
            DataKind::HostConfig => "host-config",
            DataKind::ObserveKey => "observe-key",
            DataKind::LpacProfiles => "lpac-profiles",
            DataKind::WindowsTree => "windows-tree",
            DataKind::Attachments => "attachments",
            DataKind::ReviewFindings => "review-findings",
            DataKind::SandboxCargoCache => "sandbox-cargo-cache",
            DataKind::FetchWork => "fetch-work",
            DataKind::SandboxWorkspace => "sandbox-workspace",
            DataKind::Backups => "backups",
            DataKind::Temp => "temp",
            DataKind::All => "all",
        }
    }
    /// Settings that are only removed on explicit request.
    fn needs_include_config(self) -> bool {
        matches!(
            self,
            DataKind::Config | DataKind::Access | DataKind::HostConfig | DataKind::ObserveKey
        )
    }
    fn remove_with(self) -> &'static str {
        match self {
            DataKind::Store => "ww data purge --kind store --all",
            DataKind::Artifacts => "ww data purge --kind artifacts --all (or --expired)",
            DataKind::Config => "ww data purge --kind config --all --include-config",
            DataKind::Connections => "ww data purge --kind connections --all (or --orphaned)",
            DataKind::Access => "ww data purge --kind access --all --include-config",
            DataKind::NetworkGrants => {
                "ww data purge --kind network-grants --all (or --orphaned); these per-folder files are legacy and no longer read"
            }
            DataKind::NetworkHosts => {
                "ww data purge --kind network-hosts --orphaned (the lock file of a deleted list and temporary files), or --all --include-config (also the list: every host approved for every project is withdrawn); one host: ww sandbox net revoke --global <host>"
            }
            DataKind::Stray => "ww data purge --kind stray --all",
            DataKind::Tools => "ww data purge --kind tools --all",
            DataKind::HostConfig => {
                "ww sandbox remove, or ww data purge --kind host-config --all --include-config"
            }
            DataKind::ObserveKey => "ww observe key remove",
            DataKind::LpacProfiles => "ww sandbox remove-workspace-profiles <workspace>",
            DataKind::WindowsTree => "ww sandbox remove",
            DataKind::Attachments => {
                "ww sandbox detach <folder> (detaches; never deletes the folder)"
            }
            DataKind::ReviewFindings => {
                "ww sandbox review --accept-id <id> (purge never clears a finding)"
            }
            DataKind::FetchWork => {
                "ww data purge --kind fetch-work --all (leftovers are also removed after 24 hours)"
            }
            DataKind::SandboxCargoCache => {
                "ww data purge --kind sandbox-cargo-cache --all (the sandbox stays set up; refill with `ww sandbox fetch`)"
            }
            DataKind::SandboxWorkspace => {
                "ww data purge --kind sandbox-workspace --all (only an empty folder; one with files is yours: delete it yourself)"
            }
            DataKind::Backups => "ww cache purge --all --kind backup",
            DataKind::Temp => "ww tmp purge --all",
            DataKind::All => "",
        }
    }
}

/// The `werkworker` configuration folder (the folder of `config.json`) of this machine.
pub(crate) fn default_config_dir() -> Option<PathBuf> {
    werk_worker::user_dirs::config_anchor().path
}

/// The folder of the saved per-folder files below the configuration folder: its anchored root
/// and `workspace-access`. The one place that resolves it (`access` and
/// [`legacy_network_grant_files`] use it).
fn access_folder(config_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    anchored(config_dir).map(|(root, dir)| (root, dir.join("workspace-access")))
}

/// The files of older versions that held per-project network approvals (`net-v2-*.json`) in the
/// folder `ww data list --kind network-grants` reads. They are no longer read by anything.
/// Read-only; empty without a configuration folder or without such files.
pub(crate) fn legacy_network_grant_files(config_dir: Option<&Path>) -> Vec<PathBuf> {
    let Some((_, dir)) = config_dir.and_then(access_folder) else {
        return Vec::new();
    };
    children(&dir)
        .0
        .into_iter()
        .filter(|p| file_name_lower(p).ends_with(".json"))
        .filter(|p| werk_worker::net_proxy::grants::is_legacy_file_name(&file_name_lower(p)))
        .collect()
}

/// Where each kind of data lives. Built from the environment for real use; tests inject
/// fixture directories instead.
#[derive(Clone, Default)]
pub struct Locations {
    /// `sessions.sqlite`; the artifacts live in `artifacts` beside it.
    pub store: Option<PathBuf>,
    /// The `werkworker` configuration directory (config.json, connections, ...).
    pub config_dir: Option<PathBuf>,
    /// `<data home>/werk-worker/tools`.
    pub tools: Option<PathBuf>,
    /// Windows: the AppContainer package folders (`%LOCALAPPDATA%\Packages`).
    pub packages: Option<PathBuf>,
    /// Base of `werk-worker/backups` and `werk-worker/binary-backups`.
    pub state_home: Option<PathBuf>,
    /// The system temporary directory.
    pub temp_dir: Option<PathBuf>,
    /// Windows: `%LOCALAPPDATA%\werkWorker\fetch`, the work root of `ww sandbox fetch`.
    pub fetch_dir: Option<PathBuf>,
    /// Windows: `%USERPROFILE%\werkworker-workspace`, the workspace `ww sandbox setup` creates.
    pub default_workspace: Option<PathBuf>,
    /// The user host list file (`network-hosts.json`), found the way `ww sandbox net` finds it
    /// (`user_hosts::default_path()`); `None` without an absolute configuration folder.
    pub network_hosts: Option<PathBuf>,
    /// How long a purge of `network-hosts` waits for the list lock (default
    /// [`NETWORK_HOSTS_LOCK_WAIT`]); tests shorten it.
    pub network_hosts_wait: Option<std::time::Duration>,
    /// The environment variables the folders above ignored because they are relative (one entry
    /// per variable). `list` names them; `run_purge` refuses while there is one.
    pub ignored: Vec<IgnoredVariable>,
}

/// A variable that is set to a relative path and therefore not used (design D-H3), with the
/// folder used instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IgnoredVariable {
    pub variable: String,
    pub value: String,
    /// The folder `ww` uses instead; `None` when there is none.
    pub using: Option<PathBuf>,
}

impl IgnoredVariable {
    /// `XDG_CONFIG_HOME is relative and ignored; using /home/u/.config`.
    pub fn note(&self) -> String {
        let reason = format!("{} is relative and ignored", self.variable);
        match &self.using {
            Some(folder) => format!("{reason}; using {}", folder.display()),
            None => format!("{reason}; no folder is available instead"),
        }
    }
}

/// Adds the variables `dir` ignored (once per variable), with `dir`'s folder as the one used
/// instead.
fn note_ignored(list: &mut Vec<IgnoredVariable>, dir: &user_dirs::Dir) {
    for entry in &dir.ignored {
        if !list.iter().any(|known| known.variable == entry.variable) {
            list.push(IgnoredVariable {
                variable: entry.variable.to_owned(),
                value: entry.value.to_string_lossy().into_owned(),
                using: dir.path.clone(),
            });
        }
    }
}

/// How long `ww data purge --kind network-hosts` waits for the list lock before it reports the
/// entries as in use.
const NETWORK_HOSTS_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

impl Locations {
    pub fn from_env(store: Option<PathBuf>) -> Self {
        let store = store
            .map(|path| {
                if path.is_absolute() {
                    path
                } else {
                    std::env::current_dir().unwrap_or_default().join(path)
                }
            })
            .or_else(|| crate::default_store_path().ok());
        // Every folder comes from `user_dirs`; a variable it ignored is kept for `ww data list`
        // (a note) and for the commands that delete (they refuse it).
        let config = user_dirs::config_root();
        let state = user_dirs::state_home();
        let data = user_dirs::data_home();
        let local = user_dirs::local_app_data();
        let profile = user_dirs::home();
        let mut ignored = Vec::new();
        for dir in [&config, &state, &data] {
            note_ignored(&mut ignored, dir);
        }
        if cfg!(windows) {
            note_ignored(&mut ignored, &local);
            note_ignored(&mut ignored, &profile);
        }
        Self {
            store,
            config_dir: user_dirs::config_anchor().path,
            tools: data.join("werk-worker/tools"),
            packages: if cfg!(windows) {
                local.join("Packages")
            } else {
                None
            },
            state_home: state.path,
            temp_dir: Some(std::env::temp_dir()),
            fetch_dir: cfg!(windows).then(crate::cli_sandbox_fetch::default_fetch_root),
            default_workspace: if cfg!(windows) {
                profile.join("werkworker-workspace")
            } else {
                None
            },
            network_hosts: user_hosts::default_path(),
            network_hosts_wait: None,
            ignored,
        }
    }
    /// macOS and Linux: `<state home>/werk-worker/sandbox-review`.
    #[cfg(unix)]
    pub(crate) fn review_store_dir(&self) -> Option<PathBuf> {
        self.state_home
            .as_ref()
            .map(|base| base.join("werk-worker").join("sandbox-review"))
    }
    fn store_dir(&self) -> Option<&Path> {
        self.store.as_deref()?.parent()
    }
    fn artifacts_dir(&self) -> Option<PathBuf> {
        self.store_dir().map(|dir| dir.join("artifacts"))
    }
    fn lock_path(&self) -> Option<PathBuf> {
        self.store
            .as_ref()
            .map(|db| db.with_extension("owner.lock"))
    }
    fn host_config(&self) -> Option<PathBuf> {
        self.config_dir
            .as_ref()
            .map(|dir| dir.join("native-sandbox.json"))
    }
}

#[derive(Clone, Serialize)]
pub struct Item {
    pub id: String,
    pub kind: DataKind,
    pub path: PathBuf,
    pub files: u64,
    pub bytes: u64,
    pub size_complete: bool,
    pub last_change_ms: Option<u64>,
    pub last_change: Option<String>,
    pub state: String,
    pub detail: Option<String>,
    /// Why removal is refused for this entry, if it is.
    pub protected: Option<String>,
    #[serde(skip)]
    root: PathBuf,
    #[serde(skip)]
    members: Vec<PathBuf>,
}

#[cfg(test)]
impl Item {
    /// An entry for tests of callers that render a purge report.
    pub fn for_test(kind: DataKind, path: PathBuf) -> Self {
        Item {
            id: item_id(&path),
            kind,
            path,
            files: 1,
            bytes: 0,
            size_complete: true,
            last_change_ms: None,
            last_change: None,
            state: "present".into(),
            detail: None,
            protected: None,
            root: PathBuf::new(),
            members: Vec::new(),
        }
    }
}

#[derive(Serialize)]
pub struct KindReport {
    pub kind: DataKind,
    pub path: Option<PathBuf>,
    pub items: u64,
    pub files: u64,
    pub bytes: u64,
    pub last_change_ms: Option<u64>,
    pub last_change: Option<String>,
    pub state: String,
    pub remove_with: &'static str,
    pub note: Option<String>,
    pub entries: Vec<Item>,
}

fn millis(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// `YYYY-MM-DD HH:MM` in UTC.
pub fn format_utc(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rest / 3600,
        rest % 3600 / 60
    )
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Drop the verbatim prefix (backslash, backslash, question mark, backslash) of a canonical
/// Windows drive path for display and for APIs that do not accept it; any other path is
/// returned unchanged.
fn plain(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix("\\\\?\\") {
        Some(rest) if rest.len() > 2 && rest.as_bytes()[1] == b':' => PathBuf::from(rest),
        _ => path,
    }
}

/// `(root, path)` where `root` is the canonical parent of `path` and `path` is spelled
/// below it, so cleanup can verify that no component of `path` is a link.
fn anchored(path: &Path) -> Option<(PathBuf, PathBuf)> {
    let name = path.file_name()?;
    let root = fs::canonicalize(path.parent()?).ok()?;
    let path = root.join(name);
    Some((root, path))
}

/// Refuse paths below a `target` directory (build output and experiments live there).
pub fn guard_target(path: &Path) -> Result<()> {
    if path.ancestors().any(|ancestor| {
        ancestor
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("target"))
    }) {
        return Err(WorkerError::new(
            "data_protected_path",
            format!("{} is below a target directory", path.display()),
        ));
    }
    Ok(())
}

/// Refuse paths inside a git repository (a `.git` entry in any ancestor), except a
/// repository rooted at the user's home (dotfile setups).
pub fn guard_repository(path: &Path, home: Option<&Path>) -> Result<()> {
    guard_target(path)?;
    let home = home.and_then(|h| fs::canonicalize(h).ok());
    for ancestor in path.ancestors().skip(1) {
        let is_home = home
            .as_deref()
            .is_some_and(|h| fs::canonicalize(ancestor).is_ok_and(|a| a == h));
        if !is_home && ancestor.join(".git").exists() {
            return Err(WorkerError::new(
                "data_protected_path",
                format!("{} is inside a git repository", path.display()),
            ));
        }
    }
    Ok(())
}

fn children(dir: &Path) -> (Vec<PathBuf>, Option<String>) {
    match fs::symlink_metadata(dir) {
        Err(_) => (vec![], None),
        Ok(meta) if meta.file_type().is_symlink() => (
            vec![],
            Some(format!(
                "{} is a symbolic link; not inspected",
                dir.display()
            )),
        ),
        Ok(meta) if !meta.is_dir() => (
            vec![],
            Some(format!(
                "{} is not a directory; not inspected",
                dir.display()
            )),
        ),
        Ok(_) => {
            let mut out: Vec<PathBuf> = fs::read_dir(dir)
                .map(|entries| entries.flatten().map(|e| e.path()).collect())
                .unwrap_or_default();
            out.sort();
            (out, None)
        }
    }
}

/// A leftover younger than the grace period may belong to a save or write still running.
fn mark_recent(item: &mut Item) {
    if item.protected.is_none()
        && item
            .last_change_ms
            .is_some_and(|t| now_ms().saturating_sub(t) < STRAY_GRACE_MS)
    {
        item.state = "recent".into();
        item.protected = Some("Modified within the last 10 minutes; a save may be running".into());
    }
}

/// `.werk-<uuid>.tmp`, the name of the staging file of a workspace write.
fn is_werk_tmp_name(name: &str) -> bool {
    name.strip_prefix(".werk-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|id| id.len() == 36 && uuid::Uuid::parse_str(id).is_ok())
}

/// `network-hosts.json.<32 hex digits>.tmp`, the staging file of a write of the user host list
/// (`trusted_file::temp_path`), for a lower-case file name. They belong to the kind
/// `network-hosts`, not to `stray`.
fn is_network_hosts_tmp_name(name: &str) -> bool {
    name.strip_prefix(user_hosts::FILE_NAME)
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Directory entries the leftover walk looks at in one workspace, and over all workspaces.
const WALK_ENTRIES_PER_WORKSPACE: usize = 50_000;
const WALK_ENTRIES_TOTAL: usize = 200_000;

/// Staging files of interrupted workspace writes below `workspace`, and whether the walk was
/// cut short. The walk is bounded (depth, `per_workspace` entries, and the shared `budget` of
/// entries left over all workspaces), never follows links and skips build and VCS
/// directories. It stops early when either limit is reached; the flag is then true.
fn werk_tmp_leftovers(
    workspace: &Path,
    budget: &mut usize,
    per_workspace: usize,
) -> (Vec<PathBuf>, bool) {
    const MAX_DEPTH: usize = 12;
    let mut found = Vec::new();
    let mut seen = 0;
    let mut stack = vec![(workspace.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > per_workspace || *budget == 0 {
                found.sort();
                return (found, true);
            }
            *budget -= 1;
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if kind.is_dir() {
                if depth < MAX_DEPTH && !matches!(name.as_str(), ".git" | "node_modules" | "target")
                {
                    stack.push((entry.path(), depth + 1));
                }
            } else if kind.is_file() && is_werk_tmp_name(&name) {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    (found, false)
}

fn file_name_lower(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase()
}

#[derive(Default)]
struct SessionFacts {
    workspaces: BTreeMap<String, PathBuf>,
    by_identity: BTreeMap<String, PathBuf>,
    refs: BTreeMap<String, u64>,
    note: Option<String>,
}

fn load_session_facts(store: Option<&Path>) -> SessionFacts {
    let mut facts = SessionFacts::default();
    let Some(db) = store.filter(|db| db.is_file()) else {
        return facts;
    };
    let result = visit_sessions_readonly(db, |data| {
        let mut spellings = vec![data.workspace.clone()];
        if let Ok(canonical) = fs::canonicalize(&data.workspace) {
            spellings.push(canonical);
        }
        for path in spellings {
            facts
                .workspaces
                .insert(fingerprint(&path), data.workspace.clone());
        }
        facts
            .by_identity
            .insert(data.workspace_identity.clone(), data.workspace.clone());
        for (id, expires) in artifact_refs(&data) {
            let entry = facts.refs.entry(id).or_insert(expires);
            *entry = (*entry).max(expires);
        }
    });
    if let Err(error) = result {
        facts.note = Some(format!("Sessions could not be read: {}", error.message));
    }
    facts
}

struct Collector<'a> {
    loc: &'a Locations,
    facts: Option<SessionFacts>,
    /// Walk the session workspaces for `.werk-<uuid>.tmp` leftovers: only when the stray
    /// kind was requested explicitly (the walk can touch protected project folders).
    walk_workspaces: bool,
}

#[derive(PartialEq, Eq)]
enum LockState {
    Missing,
    Free,
    Held,
}

fn probe_lock(path: &Path) -> LockState {
    match OpenOptions::new().read(true).write(true).open(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => LockState::Missing,
        Err(_) => LockState::Held,
        Ok(file) => {
            if file.try_lock_exclusive().is_ok() {
                let _ = fs2::FileExt::unlock(&file);
                LockState::Free
            } else {
                LockState::Held
            }
        }
    }
}

/// Hold the store's owner lock (when it exists) for the duration of a removal. A running
/// host owns it; removing its database underneath it would corrupt its sessions.
fn acquire_store_lock(loc: &Locations) -> Result<Option<File>> {
    let Some(path) = loc.lock_path() else {
        return Ok(None);
    };
    let owned = || WorkerError::new("store_owned", "Another host owns this store");
    match OpenOptions::new().read(true).write(true).open(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(owned()),
        Ok(file) => file
            .try_lock_exclusive()
            .map(|()| Some(file))
            .map_err(|_| owned()),
    }
}

impl Collector<'_> {
    fn facts(&mut self) -> &SessionFacts {
        let store = self.loc.store.clone();
        self.facts
            .get_or_insert_with(|| load_session_facts(store.as_deref()))
    }

    fn item(
        &self,
        kind: DataKind,
        root: &Path,
        path: PathBuf,
        state: &str,
        detail: Option<String>,
    ) -> Item {
        let measured = measure_tree(root, &path);
        let last = measured.newest.map(millis);
        let mut protected = measured.blocked;
        if protected.is_none() {
            protected = guard_target(&path).err().map(|e| e.message);
        }
        Item {
            id: item_id(&path),
            kind,
            files: measured.files,
            bytes: measured.bytes,
            size_complete: measured.complete,
            last_change_ms: last,
            last_change: last.map(format_utc),
            state: state.into(),
            detail,
            protected,
            members: vec![path.clone()],
            path,
            root: root.to_path_buf(),
        }
    }

    fn report(&self, kind: DataKind, path: Option<PathBuf>, entries: Vec<Item>) -> KindReport {
        let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
        for entry in &entries {
            *counts.entry(entry.state.as_str()).or_default() += 1;
        }
        let state = if entries.is_empty() {
            "absent".to_owned()
        } else {
            let flagged: Vec<String> = counts
                .iter()
                .filter(|(state, _)| {
                    !matches!(
                        **state,
                        "present" | "active" | "idle" | "provisioned" | "attached"
                    )
                })
                .map(|(state, count)| {
                    if entries.len() == 1 {
                        (*state).to_owned()
                    } else {
                        format!("{count} {state}")
                    }
                })
                .collect();
            if flagged.is_empty() {
                entries[0].state.clone()
            } else {
                flagged.join(", ")
            }
        };
        let last = entries.iter().filter_map(|e| e.last_change_ms).max();
        KindReport {
            kind,
            path,
            items: entries.len() as u64,
            files: entries.iter().map(|e| e.files).sum(),
            bytes: entries.iter().map(|e| e.bytes).sum(),
            last_change_ms: last,
            last_change: last.map(format_utc),
            state,
            remove_with: kind.remove_with(),
            note: None,
            entries,
        }
    }

    async fn collect(&mut self, kind: DataKind) -> KindReport {
        let mut report = self.collect_raw(kind).await;
        // Entries keep their canonical root and members for removal; only the shown path is tidied.
        report.path = report.path.map(plain);
        for entry in &mut report.entries {
            entry.path = plain(std::mem::take(&mut entry.path));
        }
        report
    }

    async fn collect_raw(&mut self, kind: DataKind) -> KindReport {
        match kind {
            DataKind::Store => self.store(),
            DataKind::Artifacts => self.artifacts(),
            // `ui.json` holds the saved layout and belongs to the same kind as `config.json`.
            DataKind::Config => self.config_file(kind, &["config.json", "ui.json"]),
            DataKind::ObserveKey => self.config_file(kind, &["observe-api-key"]),
            DataKind::HostConfig => self.host_config(),
            DataKind::Connections => self.connections(),
            DataKind::Access => self.access(DataKind::Access).await,
            DataKind::NetworkGrants => self.access(DataKind::NetworkGrants).await,
            DataKind::NetworkHosts => self.network_hosts(),
            DataKind::Stray => self.stray(),
            DataKind::Tools => self.tools(),
            DataKind::LpacProfiles => self.lpac_profiles(),
            DataKind::WindowsTree => self.windows_tree(),
            DataKind::Attachments => self.attachments(),
            DataKind::ReviewFindings => self.review_findings(),
            DataKind::SandboxCargoCache => self.sandbox_cargo_cache(),
            DataKind::FetchWork => self.fetch_work(),
            DataKind::SandboxWorkspace => self.sandbox_workspace(),
            DataKind::Backups => self.summary(kind, true),
            DataKind::Temp => self.summary(kind, false),
            DataKind::All => unreachable!("expanded before collection"),
        }
    }

    fn summary(&self, kind: DataKind, backups: bool) -> KindReport {
        let (base, summary) = if backups {
            let base = self.loc.state_home.clone();
            let summary = base
                .as_deref()
                .filter(|p| p.is_dir())
                .and_then(|p| cli_cleanup::summarize_backups(p).ok());
            (base.map(|b| b.join("werk-worker")), summary)
        } else {
            let base = self.loc.temp_dir.clone();
            let summary = base
                .as_deref()
                .and_then(|p| cli_cleanup::summarize_temporary(p).ok());
            (base, summary)
        };
        let summary = summary.unwrap_or_default();
        let last = summary.newest.map(millis);
        KindReport {
            kind,
            path: base,
            items: summary.items,
            files: summary.files,
            bytes: summary.bytes,
            last_change_ms: last,
            last_change: last.map(format_utc),
            state: if summary.items == 0 {
                "absent".into()
            } else if summary.protected > 0 {
                format!("{} protected", summary.protected)
            } else {
                "present".into()
            },
            remove_with: kind.remove_with(),
            note: Some(
                if backups {
                    "Entries and IDs: ww cache list --kind backup"
                } else {
                    "Entries and IDs: ww tmp list (recent entries stay protected for 24 hours)"
                }
                .into(),
            ),
            entries: vec![],
        }
    }

    fn store(&self) -> KindReport {
        let Some(db) = self.loc.store.clone() else {
            return self.report(DataKind::Store, None, vec![]);
        };
        let Some((root, db)) = db.parent().and_then(|_| anchored(&db)) else {
            return self.report(DataKind::Store, Some(db), vec![]);
        };
        let name = db.file_name().unwrap().to_string_lossy().into_owned();
        let dir = db.parent().unwrap().to_path_buf();
        let lock = db.with_extension("owner.lock");
        let candidates = [
            db.clone(),
            dir.join(format!("{name}-wal")),
            dir.join(format!("{name}-shm")),
            dir.join(format!("{name}-journal")),
            lock.clone(),
        ];
        let members: Vec<PathBuf> = candidates
            .into_iter()
            .filter(|p| fs::symlink_metadata(p).is_ok())
            .collect();
        if members.is_empty() {
            return self.report(DataKind::Store, Some(db), vec![]);
        }
        let (mut files, mut bytes, mut newest, mut protected, mut complete) =
            (0, 0, None, None, true);
        for member in &members {
            let m = measure_tree(&root, member);
            files += m.files;
            bytes += m.bytes;
            newest = newest.max(m.newest);
            complete &= m.complete;
            protected = protected.or(m.blocked);
        }
        let state = match probe_lock(&lock) {
            LockState::Held => "locked",
            _ => "idle",
        };
        let sessions = if db.is_file() {
            count_sessions_readonly(&plain(db.clone())).ok()
        } else {
            None
        };
        let last = newest.map(millis);
        let mut detail = match sessions {
            Some(count) => format!("{count} sessions"),
            None => "sessions not countable".to_owned(),
        };
        if state == "locked" {
            detail.push_str("; a host holds the owner lock");
        }
        detail.push_str(&format!(
            "; files: {}",
            members
                .iter()
                .map(|m| m.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        let item = Item {
            id: item_id(&db),
            kind: DataKind::Store,
            path: db.clone(),
            files,
            bytes,
            size_complete: complete,
            last_change_ms: last,
            last_change: last.map(format_utc),
            state: state.into(),
            detail: Some(detail),
            protected: protected.or_else(|| guard_target(&db).err().map(|e| e.message)),
            root,
            members,
        };
        let mut report = self.report(DataKind::Store, Some(db), vec![item]);
        report.items = sessions.unwrap_or(1);
        report
    }

    fn artifacts(&mut self) -> KindReport {
        let Some(dir) = self.loc.artifacts_dir() else {
            return self.report(DataKind::Artifacts, None, vec![]);
        };
        let Some((root, dir)) = anchored(&dir) else {
            return self.report(DataKind::Artifacts, Some(dir), vec![]);
        };
        let (paths, note) = children(&dir);
        let refs = self.facts().refs.clone();
        let now = now_ms();
        let mut entries = Vec::new();
        for path in paths {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let mut item = self.item(DataKind::Artifacts, &root, path, "active", None);
            let (expires, source) = match refs.get(&name) {
                Some(expires) => (*expires, "referenced by a session"),
                None => (
                    item.last_change_ms.unwrap_or(0) + ARTIFACT_RETENTION_MS,
                    "no session references it",
                ),
            };
            if expires <= now {
                item.state = "expired".into();
            }
            item.detail = Some(format!("{source}; expires {}", format_utc(expires)));
            entries.push(item);
        }
        let mut report = self.report(DataKind::Artifacts, Some(dir), entries);
        report.note = note.or_else(|| self.facts().note.clone());
        report
    }

    /// The files `names` directly below the configuration folder that are present. The report's
    /// path is the first name. A file that cannot be inspected (a folder without search
    /// permission) is listed with the reason and protected: the start and `ww uninstall` refuse
    /// because of it, so the listing must not hide it.
    fn config_file(&self, kind: DataKind, names: &[&str]) -> KindReport {
        let Some((root, dir)) = self.loc.config_dir.as_deref().and_then(anchored) else {
            return self.report(kind, None, vec![]);
        };
        let mut entries = Vec::new();
        for path in names.iter().map(|name| dir.join(name)) {
            match werk_worker::trusted_file::exists(&path) {
                Ok(true) => entries.push(self.item(kind, &root, path, "present", None)),
                Ok(false) => {}
                Err(error) => {
                    let mut item = self.item(
                        kind,
                        &root,
                        path,
                        "present",
                        Some(format!("untrusted: {}", error.message)),
                    );
                    item.protected = Some(format!(
                        "{} cannot be inspected, so a purge does not touch it",
                        item.path.display()
                    ));
                    entries.push(item);
                }
            }
        }
        self.report(kind, names.first().map(|name| dir.join(name)), entries)
    }

    fn host_config(&self) -> KindReport {
        let mut report = self.config_file(DataKind::HostConfig, &["native-sandbox.json"]);
        if let Some(item) = report.entries.first_mut() {
            match read_host_config(&item.path) {
                // An untrusted file is listed as such and nothing in it is used (design F-9).
                Ok(config) => {
                    let mut parts = Vec::new();
                    if let Some(tree) = &config.windows_process_tree {
                        parts.push(format!(
                            "process-tree manifest {}",
                            tree.provisioning.display()
                        ));
                        if tree.provisioning.is_file() {
                            item.protected = Some(
                                "Windows tree provisioning exists; run `ww sandbox remove` first"
                                    .into(),
                            );
                        }
                    }
                    if let Some(tree) = &config.linux_process_tree {
                        parts.push(format!(
                            "Linux process-tree toolchain {}",
                            tree.toolchain.display()
                        ));
                    }
                    if let Some(tree) = &config.macos_process_tree {
                        parts.push(format!(
                            "macOS process-tree toolchain {}, developer directory {}",
                            tree.toolchain.display(),
                            tree.developer_dir.display()
                        ));
                    }
                    if config.macos_path_based_workspace || config.macos_system_task_access {
                        let mut accepted = Vec::new();
                        if config.macos_path_based_workspace {
                            accepted.push("macos_path_based_workspace");
                        }
                        if config.macos_system_task_access {
                            accepted.push("macos_system_task_access");
                        }
                        parts.push(format!("macOS acceptances {}", accepted.join(", ")));
                    }
                    if !config.macos_toolchain_dirs.is_empty() {
                        let dirs: Vec<String> = config
                            .macos_toolchain_dirs
                            .iter()
                            .map(|dir| dir.display().to_string())
                            .collect();
                        parts.push(format!("macOS toolchain directories {}", dirs.join(", ")));
                    }
                    if config.process_limits.is_some() {
                        parts.push("process limits".into());
                    }
                    item.detail = Some(if parts.is_empty() {
                        "empty configuration".into()
                    } else {
                        parts.join("; ")
                    });
                }
                // ww cannot tell whether a provisioning hangs on this file, and `ww sandbox
                // remove` needs it, so the purge keeps it (the same on every platform).
                Err(failure) => {
                    item.detail = Some(failure.describe());
                    if failure != werk_worker::native_host_config::ListingFailure::Missing {
                        item.protected = Some(host_file_unusable_text(&item.path, &failure));
                    }
                }
            }
        }
        report
    }

    fn connections(&mut self) -> KindReport {
        let Some((root, dir)) = self.loc.config_dir.as_deref().and_then(anchored) else {
            return self.report(DataKind::Connections, None, vec![]);
        };
        let dir = dir.join("connections");
        let (paths, note) = children(&dir);
        let workspaces = self.facts().workspaces.clone();
        let mut entries = Vec::new();
        for path in paths
            .into_iter()
            .filter(|p| file_name_lower(p).ends_with(".json"))
        {
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            let (state, detail) = match workspaces.get(&stem) {
                Some(workspace) if !workspace.exists() => (
                    "orphaned",
                    format!("workspace {} no longer exists", workspace.display()),
                ),
                Some(workspace) => ("present", format!("workspace {}", workspace.display())),
                None => (
                    "present",
                    "workspace not determinable (no saved session uses it)".to_owned(),
                ),
            };
            entries.push(self.item(DataKind::Connections, &root, path, state, Some(detail)));
        }
        let mut report = self.report(DataKind::Connections, Some(dir), entries);
        report.note = note;
        report
    }

    /// `access` lists the saved permissions (`v2-*.json`); `network-grants` lists the legacy
    /// per-folder host approvals of older versions (`net-v2-*.json`), which nothing reads any
    /// more. Both live in `workspace-access`. The hosts approved for every project are the kind
    /// `network-hosts`.
    async fn access(&mut self, kind: DataKind) -> KindReport {
        let Some((root, dir)) = self.loc.config_dir.as_deref().and_then(access_folder) else {
            return self.report(kind, None, vec![]);
        };
        // The anchor is the configuration folder, the parent of `workspace-access`.
        let anchor = dir.parent().map(Path::to_path_buf).unwrap_or_default();
        let (paths, note) = children(&dir);
        let by_identity = self.facts().by_identity.clone();
        let mut entries = Vec::new();
        for path in paths
            .into_iter()
            .filter(|p| file_name_lower(p).ends_with(".json"))
            .filter(|p| {
                werk_worker::net_proxy::grants::is_legacy_file_name(&file_name_lower(p))
                    == (kind == DataKind::NetworkGrants)
            })
        {
            // The same trusted reader as the program uses, with the anchor of the configuration
            // folder (design F-9): an untrusted file is listed as untrusted and nothing in it is
            // read.
            // The blocking read runs on the blocking pool, like the helpers of
            // `cli_config_files`; a task that did not finish is an `io_error`.
            let read = {
                let (anchor, path) = (anchor.clone(), path.clone());
                tokio::task::spawn_blocking(move || {
                    werk_worker::trusted_file::read_trusted_in(&anchor, &path, 65_536)
                })
                .await
                .unwrap_or_else(|_| {
                    Err(WorkerError::new(
                        "io_error",
                        "The read did not finish; the file was not used",
                    ))
                })
            };
            let (parsed, untrusted) = match read {
                Ok(bytes) => (
                    bytes
                        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok()),
                    None,
                ),
                Err(error) => (None, Some(error)),
            };
            if let Some(error) = untrusted {
                // Rule failures are "untrusted"; any other read failure is "unreadable".
                let label = if error.code == werk_worker::trusted_file::UNTRUSTED
                    || error.code == werk_worker::trusted_file::TOO_LARGE
                {
                    "untrusted"
                } else {
                    "unreadable"
                };
                entries.push(self.item(
                    kind,
                    &root,
                    path,
                    "present",
                    Some(format!("{label}: {}", error.message)),
                ));
                continue;
            }
            let identity = parsed
                .as_ref()
                .and_then(|v| v["workspace_identity"].as_str().map(str::to_owned));
            let hosts = parsed.as_ref().map_or(0, net_hosts);
            let (state, mut detail) = match identity.as_ref().and_then(|id| by_identity.get(id)) {
                Some(workspace) if !workspace.exists() => (
                    "orphaned",
                    format!("workspace {} no longer exists", workspace.display()),
                ),
                Some(workspace) => {
                    let current = werk_worker::runtime::Workspace::open(workspace)
                        .await
                        .ok()
                        .map(|w| w.identity.clone());
                    if current.is_some() && current != identity {
                        (
                            "orphaned",
                            format!("{} is a different directory now", workspace.display()),
                        )
                    } else {
                        ("present", format!("workspace {}", workspace.display()))
                    }
                }
                None if identity.is_none() => ("present", "unreadable permissions file".to_owned()),
                None => (
                    "present",
                    "workspace not determinable (no saved session uses it)".to_owned(),
                ),
            };
            if hosts > 0 {
                // Neither is read: saved policies drop `net.proxy` entries on load, and the
                // legacy files are ignored altogether. Say so, never "approved".
                let plural = if hosts == 1 { "" } else { "s" };
                if kind == DataKind::NetworkGrants {
                    detail.push_str(&format!(" · names {hosts} host{plural}, not used"));
                } else {
                    let entries = if hosts == 1 { "entry" } else { "entries" };
                    detail.push_str(&format!(" · holds {hosts} net.proxy {entries}, not read"));
                }
            }
            entries.push(self.item(kind, &root, path, state, Some(detail)));
        }
        let mut report = self.report(kind, Some(dir), entries);
        report.note = note;
        report
    }

    /// The user host list, its lock file and the temporary files of its writes. The list and its
    /// state are what `HostListView` reads (the one reader of `ww sandbox net list` and
    /// `ww sandbox doctor`); nothing beyond that is shown of the file. The path is the one
    /// `ww sandbox net` uses (`Locations::network_hosts`).
    fn network_hosts(&self) -> KindReport {
        use crate::cli_sandbox_net::{HostListState, HostListView};
        let kind = DataKind::NetworkHosts;
        let Some(list_path) = self.loc.network_hosts.clone() else {
            let mut report = self.report(kind, None, vec![]);
            report.note = Some(format!(
                "The user host list has no place: no absolute configuration folder was found. {}",
                crate::cli_sandbox_net::NO_ROOT
            ));
            return report;
        };
        let Some((root, list)) = anchored(&list_path) else {
            // The folder does not exist, so nothing is stored.
            return self.report(kind, Some(list_path), vec![]);
        };
        let lock = user_hosts::lock_path(&list);
        // Only "not found" means no list. A path that cannot be inspected is listed, with the
        // reason ("cannot inspect <path>: <error>"), and counts as present (design F-3).
        let (list_exists, cannot_inspect) = match werk_worker::native_host_config::exists(&list) {
            Ok(exists) => (exists, None),
            Err(error) => (true, Some(error.message)),
        };
        let mut entries = Vec::new();
        if let Some(reason) = cannot_inspect {
            entries.push(self.item(kind, &root, list.clone(), "untrusted", Some(reason)));
        } else if list_exists {
            // Read through the configured path, exactly as `ww sandbox net list` and `ww run`
            // do: `anchored` canonicalizes the folder, which would hide a link in it (on
            // Windows a junction makes the list untrusted for every other reader).
            let shown = match HostListView::read(Some(list_path.clone())).state {
                HostListState::Loaded(hosts) => Some((
                    "present",
                    format!(
                        "loaded with {} host{}",
                        hosts.len(),
                        if hosts.len() == 1 { "" } else { "s" }
                    ),
                )),
                HostListState::Untrusted(reason) => {
                    Some(("untrusted", format!("untrusted: {reason}")))
                }
                // The reason of an invalid list can quote its entries (host names, serde text),
                // and this listing never shows host names or file content: it names the state
                // and where the reason is. The untrusted reason (link, owner, mode) holds none.
                HostListState::Invalid(_) => Some((
                    "invalid",
                    "invalid: it cannot be used as written; `ww sandbox net list` shows the reason"
                        .to_string(),
                )),
                HostListState::Missing | HostListState::Unavailable => None,
            };
            if let Some((state, detail)) = shown {
                entries.push(self.item(kind, &root, list.clone(), state, Some(detail)));
            }
        }
        if fs::symlink_metadata(&lock).is_ok() {
            let (state, detail) = if list_exists {
                ("present", "the lock file of the host list")
            } else {
                (
                    "orphaned",
                    "no host list; a lock file left by the last revoke or an interrupted write",
                )
            };
            entries.push(self.item(kind, &root, lock, state, Some(detail.into())));
        }
        for path in children(&root).0 {
            let plain_file = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
            if plain_file && is_network_hosts_tmp_name(&file_name_lower(&path)) {
                entries.push(self.item(
                    kind,
                    &root,
                    path,
                    "stray",
                    Some("left behind by a write of the host list that did not finish".into()),
                ));
            }
        }
        self.report(kind, Some(list), entries)
    }

    fn stray(&mut self) -> KindReport {
        let Some((root, dir)) = self.loc.config_dir.as_deref().and_then(anchored) else {
            return self.report(DataKind::Stray, None, vec![]);
        };
        let mut entries = Vec::new();
        for folder in [
            dir.clone(),
            dir.join("connections"),
            dir.join("workspace-access"),
        ] {
            for path in children(&folder).0 {
                // The temporary files of the user host list are listed under `network-hosts`.
                let is_tmp = file_name_lower(&path).ends_with(".tmp")
                    && !is_network_hosts_tmp_name(&file_name_lower(&path))
                    && fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
                if !is_tmp {
                    continue;
                }
                let mut item = self.item(
                    DataKind::Stray,
                    &root,
                    path,
                    "stale",
                    Some("left behind by a settings save that did not finish".into()),
                );
                mark_recent(&mut item);
                entries.push(item);
            }
        }
        // `.werk-<uuid>.tmp` files of file writes (`files.write`, `werk.fetch_output`) that a
        // kill left behind, in the workspaces of the stored sessions.
        let mut workspaces: Vec<PathBuf> = if self.walk_workspaces {
            self.facts()
                .workspaces
                .values()
                .filter_map(|ws| fs::canonicalize(ws).ok())
                .collect()
        } else {
            Vec::new()
        };
        workspaces.sort();
        workspaces.dedup();
        let mut budget = WALK_ENTRIES_TOTAL;
        let mut cut_short = false;
        for workspace in workspaces {
            let (leftovers, cut) =
                werk_tmp_leftovers(&workspace, &mut budget, WALK_ENTRIES_PER_WORKSPACE);
            cut_short |= cut;
            for path in leftovers {
                let mut item = self.item(
                    DataKind::Stray,
                    &workspace,
                    path,
                    "stale",
                    Some(
                        "left behind by a workspace file write or download that did not finish"
                            .into(),
                    ),
                );
                mark_recent(&mut item);
                entries.push(item);
            }
        }
        let walked = self.walk_workspaces;
        let found_any = !entries.is_empty();
        let mut report = self.report(DataKind::Stray, Some(dir), entries);
        let mut notes: Vec<String> = Vec::new();
        if walked {
            // The same unreadable-store note `artifacts()` carries.
            notes.extend(self.facts().note.clone());
        } else if found_any {
            // The remove hint below this report also walks the workspaces.
            notes.push(
                "Only the settings folder was checked; `ww data list --kind stray` also searches the workspaces of stored sessions, and the remove command below removes what it finds there too"
                    .into(),
            );
        }
        if cut_short {
            notes.push(
                "The search of the session workspaces stopped at its size limit; some leftovers may not be listed"
                    .into(),
            );
        }
        if !notes.is_empty() {
            report.note = Some(notes.join("; "));
        }
        report
    }

    fn tools(&self) -> KindReport {
        let Some(tools) = self.loc.tools.clone() else {
            return self.report(DataKind::Tools, None, vec![]);
        };
        // <data home>/werk-worker/tools: the data home must exist; the rest is checked per entry.
        let data_home = tools.parent().and_then(Path::parent);
        let Some(root) = data_home.and_then(|home| fs::canonicalize(home).ok()) else {
            return self.report(DataKind::Tools, Some(tools), vec![]);
        };
        let dir = root.join("werk-worker").join("tools");
        let (paths, note) = children(&dir);
        let entries = paths
            .into_iter()
            .map(|path| {
                let detail = match file_name_lower(&path).as_str() {
                    "browser" => "browser runtime (Playwright and Chromium)",
                    "bubblewrap" => "per-user bubblewrap",
                    _ => "tool installation",
                };
                self.item(DataKind::Tools, &root, path, "present", Some(detail.into()))
            })
            .collect();
        let mut report = self.report(DataKind::Tools, Some(dir), entries);
        report.note = note;
        report
    }

    fn lpac_profiles(&mut self) -> KindReport {
        let Some(packages) = self.loc.packages.clone() else {
            return self.report(DataKind::LpacProfiles, None, vec![]);
        };
        let Some((root, dir)) = anchored(&packages) else {
            return self.report(DataKind::LpacProfiles, Some(packages), vec![]);
        };
        // Profile names are `werkWorker.v<policy>.<fingerprint of the workspace identity>.<ro|rw>`.
        let known: BTreeMap<String, PathBuf> = self
            .facts()
            .by_identity
            .iter()
            .map(|(identity, workspace)| {
                (fingerprint(identity)[..32].to_owned(), workspace.clone())
            })
            .collect();
        let mut groups: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for path in children(&dir).0 {
            let name = file_name_lower(&path);
            let parts: Vec<&str> = name.split('.').collect();
            if parts.len() == 4 && parts[0] == "werkworker" && parts[1].starts_with('v') {
                groups
                    .entry(format!("{}.{}", parts[1], parts[2]))
                    .or_default()
                    .push(path);
            }
        }
        let mut entries = Vec::new();
        for (key, members) in groups {
            let hash = key.split('.').nth(1).unwrap_or_default().to_owned();
            let (state, detail) = match known.get(&hash) {
                Some(workspace) if !workspace.exists() => (
                    "orphaned",
                    format!(
                        "workspace {} no longer exists; the profile can only be removed with the workspace path",
                        workspace.display()
                    ),
                ),
                Some(workspace) => (
                    "present",
                    format!(
                        "workspace {}; remove with `ww sandbox remove-workspace-profiles {}`",
                        workspace.display(),
                        workspace.display()
                    ),
                ),
                None => (
                    "present",
                    "workspace not determinable (no saved session uses it); remove with `ww sandbox remove-workspace-profiles <workspace>`".to_owned(),
                ),
            };
            let mut item = self.item(
                DataKind::LpacProfiles,
                &root,
                members[0].clone(),
                state,
                Some(detail),
            );
            for extra in &members[1..] {
                let m = measure_tree(&root, extra);
                item.files += m.files;
                item.bytes += m.bytes;
                item.last_change_ms = item.last_change_ms.max(m.newest.map(millis));
            }
            item.last_change = item.last_change_ms.map(format_utc);
            item.members = members;
            item.protected = Some("Listed only; use `ww sandbox remove-workspace-profiles`".into());
            entries.push(item);
        }
        self.report(DataKind::LpacProfiles, Some(dir), entries)
    }

    /// Attached project folders (read-only). "Removing" one means detaching it, never
    /// deleting the folder, so entries are listed only.
    fn attachments(&self) -> KindReport {
        let manifest = self
            .loc
            .host_config()
            .and_then(|path| read_host_config(&path).ok())
            .and_then(|config| config.windows_process_tree)
            .map(|tree| tree.provisioning);
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut entries = Vec::new();
        #[cfg(windows)]
        if let Some(manifest) = &manifest {
            for info in werk_worker::runtime::windows_provision::list_attachments(manifest) {
                let path = info.path.clone();
                let denied = if info.deny_paths.is_empty() {
                    String::new()
                } else {
                    format!("; protected: {}", info.deny_paths.join(", "))
                };
                entries.push(Item {
                    id: item_id(&path),
                    kind: DataKind::Attachments,
                    files: 0,
                    bytes: 0,
                    size_complete: false,
                    last_change_ms: None,
                    last_change: None,
                    state: info.health.label().to_owned(),
                    detail: Some(format!(
                        "{}{denied}; detach with `ww sandbox detach \"{}\"` (the folder itself is never deleted)",
                        if info.detail == "verified" {
                            "the sandbox can modify and delete files here".to_owned()
                        } else {
                            info.detail.clone()
                        },
                        path.display()
                    )),
                    protected: Some(
                        "Listed only; `ww sandbox detach` restores the folder's permissions"
                            .into(),
                    ),
                    members: vec![path.clone()],
                    root: path.clone(),
                    path,
                });
            }
        }
        let _ = &manifest;
        let mut report = self.report(
            DataKind::Attachments,
            manifest.and_then(|m| m.parent().map(Path::to_path_buf)),
            entries,
        );
        report.note = self.settings_note();
        report
    }

    /// Unreviewed findings of sandboxed runs in attached folders (read-only). They block further
    /// runs in that folder; only `ww sandbox review` clears one, so a purge never does.
    #[cfg(not(unix))]
    fn review_findings(&self) -> KindReport {
        let manifest = self
            .loc
            .host_config()
            .and_then(|path| read_host_config(&path).ok())
            .and_then(|config| config.windows_process_tree)
            .map(|tree| tree.provisioning);
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut entries = Vec::new();
        #[cfg(windows)]
        if let Some(manifest) = &manifest {
            for info in werk_worker::runtime::windows_provision::list_findings(manifest) {
                let path = info.path.clone();
                entries.push(Item {
                    id: item_id(&path),
                    kind: DataKind::ReviewFindings,
                    files: 0,
                    bytes: 0,
                    size_complete: false,
                    last_change_ms: None,
                    last_change: None,
                    state: "unreviewed".to_owned(),
                    detail: Some(werk_worker::runtime::attach_notes::sanitize_full(&format!(
                        "{} (owned by {}); blocks further runs in {} until reviewed",
                        info.kind,
                        info.owner,
                        info.folder.display()
                    ))),
                    protected: Some(REVIEW_HINT.into()),
                    members: vec![path.clone()],
                    root: info.folder.clone(),
                    path,
                });
            }
        }
        let _ = &manifest;
        let mut report = self.report(
            DataKind::ReviewFindings,
            manifest.and_then(|m| m.parent().map(Path::to_path_buf)),
            entries,
        );
        report.note = self.settings_note();
        report
    }

    #[cfg(unix)]
    fn review_findings(&self) -> KindReport {
        self.review_store_findings()
    }

    /// macOS and Linux: the review store (findings of the post-run check, interrupted and open
    /// runs), read-only. The owned-record count of a workspace is part of the detail of each of
    /// its findings. Nothing is created: a missing store folder is "absent".
    #[cfg(unix)]
    fn review_store_findings(&self) -> KindReport {
        use werk_worker::runtime::{attach_notes::sanitize_full, review_ops, review_render};
        let kind = DataKind::ReviewFindings;
        let Some(dir) = self.loc.review_store_dir() else {
            return self.report(kind, None, vec![]);
        };
        // Folders an interrupted uninstall renamed next to the store are listed too.
        let leftovers = review_ops::removing_leftovers(&dir);
        if fs::symlink_metadata(&dir).is_err() && leftovers.is_empty() {
            return self.report(kind, Some(dir), vec![]);
        }
        let protected = REVIEW_HINT;
        let item = |path: PathBuf, state: &str, detail: String| Item {
            id: item_id(&path),
            kind,
            files: 0,
            bytes: 0,
            size_complete: false,
            last_change_ms: None,
            last_change: None,
            state: state.to_owned(),
            detail: Some(sanitize_full(&detail)),
            protected: Some(protected.to_owned()),
            members: vec![dir.clone()],
            root: dir.clone(),
            path,
        };
        // Read-only: a store that is missing (or empty) is simply empty; one that holds files but
        // no lock file is damaged (design 12.4), and `ww sandbox review` repairs it.
        let settings = werk_worker::runtime::review_guard::Settings::at(&dir);
        let state = settings.dir_state();
        let listing = state.and_then(|state| match state {
            werk_worker::runtime::review_store::DirState::Store => settings
                .open_existing_store()
                .and_then(|store| match store {
                    Some(store) => review_ops::list_all(&store),
                    None => Ok(review_ops::Listing::default()),
                }),
            _ => Ok(review_ops::Listing::default()),
        });
        let mut entries = Vec::new();
        for leftover in &leftovers {
            let mut found = item(
                leftover.clone(),
                "leftover",
                "a review store folder that an interrupted uninstall renamed; `ww uninstall` \
                 removes it"
                    .to_owned(),
            );
            found.root = leftover
                .parent()
                .map_or_else(|| dir.clone(), Path::to_path_buf);
            found.members = vec![leftover.clone()];
            entries.push(found);
        }
        if let Ok(werk_worker::runtime::review_store::DirState::Damaged(files)) =
            settings.dir_state()
        {
            entries.push(item(
                dir.clone(),
                "damaged review store (no lock file)",
                format!(
                    "the store folder holds {} but no lock file, so its findings cannot be \
                     trusted; `ww sandbox review` repairs it. Files: {}",
                    if files.len() == 1 {
                        "1 file".to_owned()
                    } else {
                        format!("{} files", files.len())
                    },
                    files
                        .iter()
                        .map(|f| review_render::escape_display(f))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
        match listing {
            Err(error) => entries.push(item(dir.clone(), "unusable", error.message)),
            Ok(listing) => {
                for workspace in &listing.workspaces {
                    let record_file =
                        werk_worker::runtime::review_store::Key::parse(&workspace.key)
                            .map(|key| dir.join(key.record_name()))
                            .unwrap_or_else(|| dir.clone());
                    let shown = review_render::escape_display(&workspace.workspace);
                    // A record whose file cannot be read: its findings and owned records are
                    // unknown until it is reviewed (removed).
                    if workspace.unreadable {
                        let id = review_ops::finding_id_of(&workspace.key, &workspace.findings[0]);
                        entries.push(item(
                            record_file,
                            "unreadable record",
                            format!(
                                "the record file cannot be read, so its findings and owned records are unknown; it blocks further runs in its workspace until reviewed: `ww sandbox review --accept-id {id}` removes it (id {id})"
                            ),
                        ));
                        continue;
                    }
                    // Only acknowledged keys: stored data too (design 14.3 item 6).
                    if workspace.findings.is_empty()
                        && workspace.owned == 0
                        && workspace.acknowledged > 0
                    {
                        entries.push(item(
                            record_file,
                            "acknowledged",
                            format!(
                                "{shown}: {} acknowledged earlier {} (pointers to other folders that were accepted); no open finding",
                                workspace.acknowledged,
                                if workspace.acknowledged == 1 { "folder" } else { "folders" },
                            ),
                        ));
                        continue;
                    }
                    // Owned entries and nothing to review: the record is still stored data.
                    if workspace.findings.is_empty() {
                        if workspace.owned > 0 {
                            entries.push(item(
                                record_file,
                                "kept",
                                format!(
                                    "{shown}: {} owned {} (secret files the sandbox made inside dependency trees, kept so that it cannot change them); no open finding",
                                    workspace.owned,
                                    if workspace.owned == 1 { "record" } else { "records" },
                                ),
                            ));
                        }
                        continue;
                    }
                    for finding in &workspace.findings {
                        let class = finding
                            .class
                            .map(|c| format!(", {}", review_render::class_name(c)))
                            .unwrap_or_default();
                        // A folder that is not at its recorded path with its identity: its
                        // findings are listed relative to it, never as full paths (design 12.5).
                        let (path, state, shown) = if workspace.earlier {
                            (
                                PathBuf::from(format!(
                                    "(earlier folder {shown} {}:{}) {}",
                                    workspace.root.dev,
                                    workspace.root.ino,
                                    review_render::escape_display(&finding.path)
                                )),
                                "earlier folder",
                                format!(
                                    "the earlier folder at {shown} ({}:{}; not at that path with its identity)",
                                    workspace.root.dev, workspace.root.ino
                                ),
                            )
                        } else {
                            (
                                PathBuf::from(review_render::display_full(
                                    &workspace.workspace,
                                    &finding.path,
                                )),
                                "unreviewed",
                                shown.clone(),
                            )
                        };
                        let mut found = item(
                            path,
                            state,
                            format!(
                                "{}{class}: {} ({}); blocks further runs in {shown} until reviewed; {} owned {} in this workspace; id {}",
                                finding.kind,
                                finding.reason,
                                review_render::format_utc_secs(finding.found_at),
                                workspace.owned,
                                if workspace.owned == 1 {
                                    "record"
                                } else {
                                    "records"
                                },
                                review_ops::finding_id_of(&workspace.key, finding),
                            ),
                        );
                        found.last_change_ms = Some(finding.found_at.saturating_mul(1000));
                        found.last_change = Some(format_utc(finding.found_at.saturating_mul(1000)));
                        if workspace.earlier {
                            // Only the id clears it: a full path names the folder that is at
                            // that path now (design 12.5).
                            found.protected = Some(format!(
                                "Listed only; this folder is not at its path with its identity, so `ww sandbox review --accept-id {}` after you looked at it",
                                review_ops::finding_id_of(&workspace.key, finding)
                            ));
                        }
                        entries.push(found);
                    }
                }
                for run in &listing.runs {
                    let workspace = run
                        .workspace
                        .clone()
                        .unwrap_or_else(|| "(unknown workspace)".to_owned());
                    // Not at its path with its identity: an earlier folder (design 12.5).
                    let workspace = match (&run.place, run.root) {
                        (
                            Some(
                                werk_worker::runtime::review_store::Place::Gone
                                | werk_worker::runtime::review_store::Place::Unknown(_),
                            ),
                            Some(root),
                        ) => format!(
                            "earlier folder at {} ({}:{}); not at that path with its identity",
                            review_render::escape_display(&workspace),
                            root.dev,
                            root.ino
                        ),
                        _ => workspace,
                    };
                    let (state, what) = if run.claimed {
                        (
                            "claimed run",
                            "being checked by a werkWorker process (possibly this one)".to_owned(),
                        )
                    } else if run.live {
                        ("live run", "a sandboxed command is running now".to_owned())
                    } else if run.broken {
                        (
                            "broken run",
                            format!(
                                "its run file cannot be read, so its check cannot complete; `ww sandbox review --accept-id {id}` drops it (pending check id {id})",
                                id = review_ops::pending_id(&run.name)
                            ),
                        )
                    } else {
                        (
                            "orphan run",
                            format!(
                                "interrupted or its check is pending; `ww sandbox review` checks it (pending check id {})",
                                review_ops::pending_id(&run.name)
                            ),
                        )
                    };
                    let mut found = item(
                        dir.join(&run.name),
                        state,
                        format!(
                            "{workspace}: {what}{}{}",
                            run.pid
                                .map(|p| format!(" (process {p})"))
                                .unwrap_or_default(),
                            match run.writable {
                                Some(true) => ", writable",
                                Some(false) => ", read-only",
                                None => "",
                            }
                        ),
                    );
                    found.last_change_ms = run.started_at.map(|t| t.saturating_mul(1000));
                    found.last_change = found.last_change_ms.map(format_utc);
                    entries.push(found);
                }
                for temp in &listing.temps {
                    entries.push(item(
                        dir.join(temp),
                        "interrupted write",
                        "interrupted write; removed by the next launch".to_owned(),
                    ));
                }
                for unknown in &listing.unknown {
                    entries.push(item(
                        dir.join(unknown),
                        "unknown file",
                        "not a file of the review store; it stays until `ww uninstall` removes the store folder".to_owned(),
                    ));
                }
                for claim in &listing.claims {
                    entries.push(item(
                        dir.join(claim),
                        "claim file",
                        "shows that a run file is being checked (stale when nobody holds it); removed by the next launch or `ww uninstall`".to_owned(),
                    ));
                }
            }
        }
        self.report(kind, Some(dir), entries)
    }

    /// Leftover `ww-fetch-*` work folders of `ww sandbox fetch`; they hold copies of
    /// manifests and downloads only, and a crashed run leaves them behind.
    fn fetch_work(&self) -> KindReport {
        let kind = DataKind::FetchWork;
        let Some(dir) = self.loc.fetch_dir.clone() else {
            return self.report(kind, None, vec![]);
        };
        let (children, _) = children(&dir);
        let mut entries = Vec::new();
        for child in children {
            if !child
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("ww-fetch-"))
            {
                continue;
            }
            let (root, path) = anchored(&child).unwrap_or((dir.clone(), child.clone()));
            let mut item = self.item(kind, &root, path, "leftover", None);
            item.detail = Some(
                "temporary folder of `ww sandbox fetch` (removed automatically after 24 hours)"
                    .to_owned(),
            );
            entries.push(item);
        }
        self.report(kind, Some(dir), entries)
    }

    /// The default workspace folder left behind by `ww sandbox remove` (which keeps the
    /// workspace unless asked). Listed only while no sandbox uses it. Only an EMPTY folder is
    /// purgeable; one with files is the user's data and gets an instruction instead.
    fn sandbox_workspace(&self) -> KindReport {
        let kind = DataKind::SandboxWorkspace;
        let Some(dir) = self.loc.default_workspace.clone() else {
            return self.report(kind, None, vec![]);
        };
        let Some((root, path)) = anchored(&dir) else {
            return self.report(kind, Some(dir), vec![]);
        };
        if fs::symlink_metadata(&path).is_err() {
            return self.report(kind, Some(dir), vec![]);
        }
        // The workspace of an existing provisioning is part of that sandbox (`windows-tree`).
        let in_use = self
            .loc
            .host_config()
            .is_some_and(|config| workspace_in_use(&config, &path));
        if in_use {
            return self.report(kind, Some(dir), vec![]);
        }
        let (members, problem) = children(&path);
        let mut item = self.item(kind, &root, path.clone(), "kept", None);
        let linked = plain_directory(&path).err().map(|e| e.to_string());
        let problem = problem.or(linked);
        let empty = members.is_empty() && problem.is_none() && item.protected.is_none();
        item.detail = Some(if empty {
            "empty workspace folder kept by `ww sandbox remove`; the next `ww sandbox setup` needs it gone or another `--workspace`; purge it with `ww data purge --kind sandbox-workspace --all`".to_owned()
        } else {
            format!(
                "workspace folder kept by `ww sandbox remove`; it holds your files, so nothing deletes it for you. Move or delete it yourself, or set up with `ww sandbox setup --workspace <new folder>` ({} in {} files)",
                human_size(item.bytes),
                item.files
            )
        });
        if !empty && item.protected.is_none() {
            item.protected = Some(problem.unwrap_or_else(|| {
                "Listed only: the folder holds your files; delete it yourself".to_owned()
            }));
        }
        self.report(kind, Some(path), vec![item])
    }

    /// The sandbox's private cargo home: its contents are the entry; the folder stays.
    fn sandbox_cargo_cache(&self) -> KindReport {
        let kind = DataKind::SandboxCargoCache;
        let Some(target) = self
            .loc
            .host_config()
            .and_then(|path| sandbox_cache_target(&path))
        else {
            return self.report(kind, None, vec![]);
        };
        let Some((root, path)) = anchored(&target.cargo_home) else {
            return self.report(kind, Some(target.cargo_home), vec![]);
        };
        let (members, problem) = children(&path);
        if members.is_empty() && problem.is_none() {
            return self.report(kind, Some(path), vec![]);
        }
        let mut item = self.item(kind, &root, path.clone(), "present", None);
        item.members = members;
        if item.protected.is_none() {
            item.protected = problem;
        }
        item.detail = Some(
            "cache for offline builds in the process sandbox; empty it with `ww data purge --kind sandbox-cargo-cache --all`, refill with `ww sandbox fetch`".to_owned(),
        );
        self.report(kind, Some(path), vec![item])
    }

    fn windows_tree(&self) -> KindReport {
        let (path, mut items, keep) = self.configured_tree();
        let unusable = host_file_problem(self.loc).map(|(_, failure)| failure);
        items.extend(self.leftover_runtime_items(keep.as_deref(), unusable.as_ref()));
        let mut report = self.report(DataKind::WindowsTree, path, items);
        report.note = unusable.as_ref().map(settings_entry_unusable);
        report
    }

    /// The note of a kind that is derived from the settings entry, when the settings file is
    /// present but cannot be used (so "no entry" would be a guess).
    fn settings_note(&self) -> Option<String> {
        host_file_problem(self.loc).map(|(_, failure)| settings_entry_unusable(&failure))
    }

    /// `runtime-*` folders below `%LOCALAPPDATA%\werkWorker\sandbox` that no settings entry
    /// points to: leftovers that still occupy disk space.
    /// When the settings file `unusable` cannot be read, nothing can be said about "no settings
    /// entry", so the detail says why ww cannot tell.
    fn leftover_runtime_items(
        &self,
        keep: Option<&Path>,
        unusable: Option<&werk_worker::native_host_config::ListingFailure>,
    ) -> Vec<Item> {
        let Some(local) = self.loc.packages.as_deref().and_then(Path::parent) else {
            return Vec::new();
        };
        crate::cli_sandbox_setup::orphan_runtimes(local, keep)
            .into_iter()
            .map(|dir| {
                let (root, path) = anchored(&dir).unwrap_or((dir.clone(), dir.clone()));
                let mut item = self.item(DataKind::WindowsTree, &root, path, "leftover", None);
                let manifest = dir.join("provisioning.json").is_file()
                    || dir.join("provisioning.pending").is_file();
                item.detail = Some(if let Some(failure) = unusable {
                    format!(
                        "{}; whether a settings entry points here is unknown{}",
                        settings_entry_unusable(failure),
                        if manifest {
                            format!(
                                "; once the file is fixed, `ww sandbox remove --runtime \"{}\"` removes it",
                                dir.display()
                            )
                        } else {
                            " (no manifest inside)".to_owned()
                        }
                    )
                } else if manifest {
                    format!(
                        "no settings entry points here; remove with `ww sandbox remove --runtime \"{}\"`",
                        dir.display()
                    )
                } else {
                    "no settings entry and no manifest inside; delete the folder yourself when nothing uses it".to_owned()
                });
                item.protected = Some("Listed only; remove with `ww sandbox remove --runtime`".into());
                item
            })
            .collect()
    }

    /// The provisioning the settings file points to: report path, items, runtime folder.
    fn configured_tree(&self) -> (Option<PathBuf>, Vec<Item>, Option<PathBuf>) {
        let Some(config_path) = self.loc.host_config() else {
            return (None, vec![], None);
        };
        let Ok(config) = read_host_config(&config_path) else {
            return (Some(config_path), vec![], None);
        };
        let Some(tree) = config.windows_process_tree.clone() else {
            return (Some(config_path), vec![], None);
        };
        let manifest = tree.provisioning.clone();
        let present = manifest.is_file();
        let sandbox_root = manifest.parent().unwrap_or(Path::new("")).to_path_buf();
        let anchor = anchored(&sandbox_root);
        let (root, path) = anchor.unwrap_or((sandbox_root.clone(), sandbox_root.clone()));
        let mut item = self.item(
            DataKind::WindowsTree,
            &root,
            path,
            if present { "provisioned" } else { "stale" },
            None,
        );
        let workspace = provisioned_workspace(&config);
        let workspace_bytes = workspace
            .as_deref()
            .and_then(|w| {
                w.parent()
                    .map(|parent| (parent.to_path_buf(), w.to_path_buf()))
            })
            .map(|(parent, w)| measure_tree(&parent, &w).bytes);
        item.detail = Some(format!(
            "manifest {}{}{}; remove with `ww sandbox remove`",
            manifest.display(),
            if present { "" } else { " (missing)" },
            workspace
                .map(|w| format!(
                    "; workspace {} ({})",
                    w.display(),
                    human_size(workspace_bytes.unwrap_or(0))
                ))
                .unwrap_or_default(),
        ));
        item.protected = Some("Listed only; remove with `ww sandbox remove`".into());
        (Some(sandbox_root.clone()), vec![item], Some(sandbox_root))
    }
}

/// Only "not found" means a file is absent; any other error (access denied, ...) leaves it
/// unknown, which callers treat as present.
fn absent(path: &Path) -> bool {
    matches!(
        fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// Whether the saved sandbox settings use `path` as the provisioned workspace. Fails closed:
/// a settings file or a provisioning manifest that exists but cannot be read or parsed counts
/// as "in use" (the folder is then neither listed nor purged), because the sandbox may still
/// need it. Paths compare canonically, and case-insensitively on Windows.
fn workspace_in_use(host_config: &Path, path: &Path) -> bool {
    if absent(host_config) {
        return false;
    }
    let Ok(config) = read_host_config(host_config) else {
        return true;
    };
    let Some(tree) = &config.windows_process_tree else {
        return false;
    };
    if absent(&tree.provisioning) {
        return false;
    }
    let Some(workspace) = provisioned_workspace(&config) else {
        return true;
    };
    let key = |p: &Path| {
        let canonical = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let text = plain(canonical).to_string_lossy().into_owned();
        // Only Windows paths are case-insensitive by spelling; elsewhere `canonicalize` already
        // yields the on-disk case (macOS) or the spellings really are different folders (Linux).
        if cfg!(windows) {
            text.to_lowercase()
        } else {
            text
        }
    };
    key(&workspace) == key(path)
}

/// Reads `native-sandbox.json` through the trusted reader of the host (design F-9), with the
/// anchor `user_dirs::anchor_for` names. Every caller uses only an `Ok` result: an untrusted file
/// gives no purge target and no listing detail, and the listing says why.
fn read_host_config(
    path: &Path,
) -> std::result::Result<HostConfig, werk_worker::native_host_config::ListingFailure> {
    werk_worker::native_host_config::read_for_listing(path)
}

/// Where the sandbox's cargo cache lives, read from the saved settings and the provisioning
/// manifest (informational, like the other listings): `{private_temp}\cargo` inside a package
/// temp folder (`...\AC\Temp`), and not a link.
struct CacheTarget {
    runtime: PathBuf,
    cargo_home: PathBuf,
}

fn sandbox_cache_target(host_config: &Path) -> Option<CacheTarget> {
    let manifest = read_host_config(host_config)
        .ok()?
        .windows_process_tree?
        .provisioning;
    let bytes = fs::read(&manifest).ok().filter(|b| b.len() <= 1 << 20)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let private_temp = PathBuf::from(value["private_temp"].as_str()?);
    let cargo_home = private_temp.join("cargo");
    let configured = value["toolchain_environment"]["CARGO_HOME"].as_str()?;
    let well_formed = Path::new(configured) == cargo_home
        && private_temp
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("Temp"))
        && private_temp
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n.eq_ignore_ascii_case("AC"))
        // No link may sit between the cache and the sandbox profile root.
        && crate::cli_sandbox_fetch::check_no_links_above(&cargo_home).is_ok();
    let plain_dir =
        fs::symlink_metadata(&cargo_home).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
    let runtime = manifest.parent()?.to_path_buf();
    (well_formed && plain_dir).then_some(CacheTarget {
        runtime,
        cargo_home,
    })
}

/// Hold the sandbox's invocation lock while the cache is emptied: a running sandbox
/// process uses the cache, and `ww sandbox fetch` holds the same lock while it fills it.
fn acquire_sandbox_lock(loc: &Locations) -> Result<Option<File>> {
    let Some(target) = loc
        .host_config()
        .and_then(|path| sandbox_cache_target(&path))
    else {
        return Ok(None);
    };
    let busy = || {
        WorkerError::new(
            "sandbox_busy",
            "A sandbox run, a sandboxed tool call of a werkWorker session, or `ww sandbox fetch` is active; the sandbox cargo cache is not emptied while it is in use.",
        )
    };
    match OpenOptions::new()
        .read(true)
        .write(true)
        .open(target.runtime.join("invocation.lock"))
    {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(busy()),
        Ok(file) => file
            .try_lock_exclusive()
            .map(|()| Some(file))
            .map_err(|_| busy()),
    }
}

/// The text of a refusal or a protection when `native-sandbox.json` is present but cannot be
/// used: ww cannot tell what the file points to. The same on every platform. It never advises
/// deleting the file.
pub fn host_file_unusable_text(
    path: &Path,
    failure: &werk_worker::native_host_config::ListingFailure,
) -> String {
    format!(
        "{} cannot be used ({}), so ww cannot tell whether a sandbox provisioning still exists. \
         Fix the file as the reason says, run ww sandbox remove if a sandbox is set up, then run \
         ww uninstall again.",
        path.display(),
        failure.describe()
    )
}

/// The host file and why it cannot be used, or `None` for a missing or usable file.
fn host_file_problem(
    loc: &Locations,
) -> Option<(PathBuf, werk_worker::native_host_config::ListingFailure)> {
    let path = loc.host_config()?;
    match read_host_config(&path) {
        Err(werk_worker::native_host_config::ListingFailure::Missing) | Ok(_) => None,
        Err(failure) => Some((path, failure)),
    }
}

/// The detail of a listing that cannot tell what the settings entry points to.
fn settings_entry_unusable(failure: &werk_worker::native_host_config::ListingFailure) -> String {
    format!("the settings entry cannot be used: {}", failure.describe())
}

/// Whether `native-sandbox.json` still points at an existing Windows tree provisioning.
/// `Ok(false)` when the file is missing or points at nothing. `Err(text)` when the file is
/// present but untrusted, unreadable or invalid: ww cannot tell, and a caller that refuses
/// something must refuse (the same on every platform).
pub fn provisioning_exists(loc: &Locations) -> std::result::Result<bool, String> {
    let Some(path) = loc.host_config() else {
        return Ok(false);
    };
    match read_host_config(&path) {
        Ok(config) => Ok(config
            .windows_process_tree
            .is_some_and(|tree| tree.provisioning.is_file())),
        Err(werk_worker::native_host_config::ListingFailure::Missing) => Ok(false),
        Err(failure) => Err(host_file_unusable_text(&path, &failure)),
    }
}

pub async fn collect_all(loc: &Locations, only: Option<DataKind>) -> Vec<KindReport> {
    let mut collector = Collector {
        loc,
        facts: None,
        walk_workspaces: only == Some(DataKind::Stray),
    };
    let mut reports = Vec::new();
    for kind in DataKind::LISTED {
        if only.is_none_or(|only| only == DataKind::All || only == kind) {
            reports.push(collector.collect(kind).await);
        }
    }
    reports
}

/// The KIND column is as wide as the longest kind name (at least its header).
fn kind_width(reports: &[KindReport]) -> usize {
    reports
        .iter()
        .map(|r| r.kind.name().len())
        .chain(["KIND".len()])
        .max()
        .unwrap_or(4)
}

fn kind_header(width: usize) -> String {
    format!(
        "{:<width$} {:<16} {:>8} {:>10}  {:<16}  PATH",
        "KIND", "STATE", "ITEMS", "SIZE", "LAST CHANGE"
    )
}

fn kind_row(report: &KindReport, width: usize) -> String {
    format!(
        "{:<width$} {:<16} {:>8} {:>10}  {:<16}  {}",
        report.kind.name(),
        report.state,
        report.items,
        human_size(report.bytes),
        report.last_change.as_deref().unwrap_or("-"),
        report
            .path
            .as_ref()
            .map_or("-".to_owned(), |p| p.display().to_string())
    )
}

fn print_kinds(reports: &[KindReport], entries: bool) {
    let width = kind_width(reports);
    println!("{}", kind_header(width));
    for report in reports {
        println!("{}", kind_row(report, width));
        if report.state != "absent" || report.note.is_some() {
            if let Some(note) = &report.note {
                println!("    {note}");
            }
            println!("    remove: {}", report.remove_with);
        }
        if entries {
            for entry in &report.entries {
                println!(
                    "    {}  {:<10} {:>10}  {:<16}  {}",
                    entry.id,
                    entry.state,
                    human_size(entry.bytes),
                    entry.last_change.as_deref().unwrap_or("-"),
                    entry.path.display()
                );
                if let Some(detail) = &entry.detail {
                    println!("        {detail}");
                }
                if let Some(why) = &entry.protected {
                    println!("        protected: {why}");
                }
            }
        }
    }
    let total: u64 = reports.iter().map(|r| r.bytes).sum();
    println!(
        "\nTotal {}. Nothing is removed by listing.",
        human_size(total)
    );
}

pub async fn list(loc: &Locations, json: bool, kind: Option<DataKind>) -> Result<()> {
    let reports = collect_all(loc, kind).await;
    if json {
        let total: u64 = reports.iter().map(|r| r.bytes).sum();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "total_bytes": total,
                "kinds": reports,
                "ignored_variables": loc.ignored,
            }))?
        );
    } else {
        print_kinds(&reports, kind.is_some_and(|kind| kind != DataKind::All));
        // A relative value is ignored, so the listing shows another folder than the user may
        // expect: say which variable and which folder.
        for entry in &loc.ignored {
            println!("Note: {}", entry.note());
        }
    }
    Ok(())
}

/// `ww sandbox list`: LPAC profiles and the Windows tree provisioning (read-only).
pub async fn sandbox_list(loc: &Locations, json: bool) -> Result<()> {
    let mut collector = Collector {
        loc,
        facts: None,
        walk_workspaces: false,
    };
    let reports = vec![
        collector.collect(DataKind::LpacProfiles).await,
        collector.collect(DataKind::WindowsTree).await,
        collector.collect(DataKind::Attachments).await,
        collector.collect(DataKind::HostConfig).await,
    ];
    if json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else {
        print_kinds(&reports, true);
        if cfg!(target_os = "linux") {
            println!(
                "The Windows sandbox kinds apply only on Windows. On Linux the process-tree profile is the host-config entry above; `ww sandbox status` shows it."
            );
        } else if cfg!(target_os = "macos") {
            println!(
                "The Windows sandbox kinds apply only on Windows. On macOS the process-tree profile and its two acceptances are the host-config entry above; `ww sandbox status` shows it."
            );
        } else if !cfg!(windows) {
            println!("The Windows sandbox kinds apply only on Windows.");
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub struct Outcome {
    #[serde(flatten)]
    pub item: Item,
    pub action: String,
}

/// What happened to one purge entry: the label an [`Outcome::action`] starts with. The labels
/// are written only by this module; callers decide on this value, never on the reason text
/// that follows the label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Removed,
    WouldRemove,
    Kept,
    Protected,
    Failed,
}

impl Outcome {
    /// The label of [`Outcome::action`] (`removed`, `would remove`, `kept: ...`,
    /// `protected: ...`, `failed: ...`).
    pub fn disposition(&self) -> Disposition {
        let label = self.action.split(':').next().unwrap_or_default();
        match label {
            "removed" => Disposition::Removed,
            "would remove" => Disposition::WouldRemove,
            "kept" => Disposition::Kept,
            "failed" => Disposition::Failed,
            // An entry that was not decided (an empty action) is not removed either.
            _ => Disposition::Protected,
        }
    }

    /// The reason after the label of [`Outcome::action`]; empty for `removed` and `would remove`.
    pub fn reason(&self) -> &str {
        self.action
            .split_once(": ")
            .map_or("", |(_, reason)| reason)
    }
}

#[derive(Default, Serialize)]
pub struct PurgeReport {
    pub dry_run: bool,
    pub entries: Vec<Outcome>,
    pub eligible_bytes: u64,
    pub removed: Vec<PathBuf>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
    /// The kinds a line of `skipped` is about (not part of the JSON): `ww uninstall` decides on
    /// it, not on the text of the lines.
    #[serde(skip)]
    pub skipped_kinds: Vec<DataKind>,
}

impl PurgeReport {
    /// A kind that was skipped, with the line that says why.
    fn skip(&mut self, kind: DataKind, line: String) {
        self.skipped.push(line);
        self.skipped_kinds.push(kind);
    }
}

pub struct Selector {
    pub id: Option<String>,
    pub all: bool,
    pub expired: bool,
    pub orphaned: bool,
}

fn removal_hint(kind: DataKind) -> Option<&'static str> {
    match kind {
        DataKind::LpacProfiles => Some("ww sandbox remove-workspace-profiles <workspace>"),
        DataKind::WindowsTree => Some("ww sandbox remove"),
        DataKind::Attachments => Some("ww sandbox detach <folder>"),
        DataKind::ReviewFindings => Some("ww sandbox review"),
        DataKind::Backups => Some("ww cache purge --all --kind backup"),
        DataKind::Temp => Some("ww tmp purge --all"),
        _ => None,
    }
}

/// Remove the selected entries of `kind` (or of every removable kind for `All`).
pub async fn run_purge(
    loc: &Locations,
    kind: DataKind,
    selector: &Selector,
    include_config: bool,
    dry_run: bool,
) -> Result<PurgeReport> {
    // A relative variable is ignored, so the folders below would be another place than the one
    // the user set: never delete there (design D-H3).
    user_dirs::refuse_named(
        loc.ignored
            .iter()
            .map(|entry| (entry.variable.as_str(), entry.value.clone())),
    )?;
    let kinds: Vec<DataKind> = if kind == DataKind::All {
        if selector.id.is_some() || selector.expired || selector.orphaned {
            return Err(WorkerError::new(
                "invalid_arguments",
                "`--kind all` only works with --all",
            ));
        }
        DataKind::PURGEABLE.to_vec()
    } else {
        if let Some(hint) = removal_hint(kind) {
            return Err(WorkerError::new(
                "invalid_arguments",
                format!(
                    "{} is not removed by `ww data purge`; use `{hint}`",
                    kind.name()
                ),
            ));
        }
        vec![kind]
    };
    if selector.expired && kind != DataKind::Artifacts {
        return Err(WorkerError::new(
            "invalid_arguments",
            "--expired applies only to --kind artifacts",
        ));
    }
    if selector.orphaned
        && !matches!(
            kind,
            DataKind::Connections
                | DataKind::Access
                | DataKind::NetworkGrants
                | DataKind::NetworkHosts
        )
    {
        return Err(WorkerError::new(
            "invalid_arguments",
            "--orphaned applies only to --kind connections, access, network-grants or network-hosts",
        ));
    }
    let mut report = PurgeReport {
        dry_run,
        ..Default::default()
    };
    let mut selected_kinds = Vec::new();
    for kind_item in kinds {
        // The host list is settings that carry authority; `--all` on its own kind is refused
        // without the confirmation like the other settings. Under `--kind all`, and for an
        // exact ID or `--orphaned`, the kind goes on and only the list itself is held back
        // (`purge_network_hosts`).
        let list_is_selected_whole =
            kind_item == DataKind::NetworkHosts && kind != DataKind::All && selector.all;
        if (kind_item.needs_include_config() || list_is_selected_whole) && !include_config {
            if kind == DataKind::All {
                report.skip(
                    kind_item,
                    format!(
                        "{}: settings are kept without --include-config",
                        kind_item.name()
                    ),
                );
                continue;
            }
            return Err(WorkerError::new(
                "data_include_config",
                format!(
                    "Removing {} deletes saved settings; add --include-config to confirm",
                    kind_item.name()
                ),
            ));
        }
        selected_kinds.push(kind_item);
    }
    // A running sandbox (or `ww sandbox fetch`) uses its cargo cache: refuse while it does.
    let sandbox_lock = if !dry_run
        && (selected_kinds.contains(&DataKind::SandboxCargoCache)
            || selected_kinds.contains(&DataKind::FetchWork))
    {
        match acquire_sandbox_lock(loc) {
            Ok(lock) => lock,
            Err(error) if kind == DataKind::All => {
                report.skip(
                    DataKind::SandboxCargoCache,
                    format!("sandbox-cargo-cache: {}", error.message),
                );
                selected_kinds
                    .retain(|k| !matches!(k, DataKind::SandboxCargoCache | DataKind::FetchWork));
                None
            }
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    // A running host owns the store and writes artifacts: refuse before touching anything.
    let lock = if selected_kinds
        .iter()
        .any(|k| matches!(k, DataKind::Store | DataKind::Artifacts))
    {
        acquire_store_lock(loc)?
    } else {
        None
    };
    // The cache folder comes only from a trusted host configuration (design F-9). An untrusted
    // or invalid one gives no target, and the purge says why instead of staying silent.
    if selected_kinds.contains(&DataKind::SandboxCargoCache)
        && let Some(path) = loc.host_config()
        && let Err(failure) = read_host_config(&path)
        && failure != werk_worker::native_host_config::ListingFailure::Missing
    {
        report.skip(
            DataKind::SandboxCargoCache,
            format!(
                "sandbox-cargo-cache: no cache folder is taken from {}: {}",
                path.display(),
                failure.describe()
            ),
        );
    }
    let mut collector = Collector {
        loc,
        facts: None,
        walk_workspaces: kind == DataKind::Stray,
    };
    let mut found = false;
    for &kind_item in &selected_kinds {
        let listing = collector.collect(kind_item).await;
        if kind_item == DataKind::NetworkHosts {
            let every_kind = kind == DataKind::All;
            found |= purge_network_hosts(
                loc,
                listing.entries,
                selector,
                (include_config, dry_run, every_kind),
                &mut report,
            )?;
            continue;
        }
        for item in listing.entries {
            let wanted = if let Some(id) = &selector.id {
                *id == item.id
            } else if selector.expired {
                item.state == "expired"
            } else if selector.orphaned {
                item.state == "orphaned"
            } else {
                selector.all
            };
            if !wanted {
                continue;
            }
            found = true;
            let mut item = item;
            let action = purge_item(&mut item, dry_run, &mut report);
            if item.protected.is_none() {
                report.eligible_bytes = report.eligible_bytes.saturating_add(item.bytes);
            }
            report.entries.push(Outcome { item, action });
        }
    }
    drop(lock);
    drop(sandbox_lock);
    if !dry_run {
        for kind_item in selected_kinds {
            tidy_empty_dirs(loc, kind_item);
        }
    }
    if selector.id.is_some() && !found {
        return Err(WorkerError::new(
            "cleanup_not_found",
            "Unknown ID for this kind; run `ww data list --kind <kind>` first",
        ));
    }
    Ok(report)
}

/// Which file of the kind `network-hosts` an entry is, by its name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HostsPart {
    List,
    Lock,
    Temp,
}

fn hosts_part(item: &Item) -> HostsPart {
    match file_name_lower(&item.path).as_str() {
        user_hosts::FILE_NAME => HostsPart::List,
        user_hosts::LOCK_NAME => HostsPart::Lock,
        _ => HostsPart::Temp,
    }
}

/// Records that the entries of `network-hosts` could not be removed because the list is in use
/// or its lock cannot be taken: nothing was deleted. An error of its own command; under
/// `--kind all` only a skipped line, like the other kinds that are busy.
fn note_hosts_blocked(report: &mut PurgeReport, every_kind: bool, why: &str) {
    let line = format!("network-hosts: {why}");
    if every_kind {
        report.skip(DataKind::NetworkHosts, line);
    } else {
        report.errors.push(line);
    }
}

/// `ww data purge --kind network-hosts` (design 3.7). The selection is the same as for the
/// other kinds, with two differences:
///
/// - the list file carries authority: it is deleted only with `--include-config` (an error for
///   `--kind network-hosts`, a skipped line under `--kind all`). `--orphaned` selects the lock
///   file of a list that does not exist and the temporary files, and needs no confirmation;
/// - everything is deleted under the list lock, taken first with a short timeout. A lock that
///   stays held means nothing is deleted and every entry is reported as in use
///   (`network_hosts_lock_timeout`). The lock file is deleted last, and only when no list is
///   left (`PurgeLock::finish`: on Unix unlinked under the lock, on Windows closed first).
///
/// The dry run takes no lock and lists exactly what the real purge would remove. Returns
/// whether any entry was selected.
fn purge_network_hosts(
    loc: &Locations,
    entries: Vec<Item>,
    selector: &Selector,
    (include_config, dry_run, every_kind): (bool, bool, bool),
    report: &mut PurgeReport,
) -> Result<bool> {
    let mut wanted: Vec<Item> = entries
        .into_iter()
        .filter(|item| {
            if let Some(id) = &selector.id {
                *id == item.id
            } else if selector.orphaned {
                matches!(item.state.as_str(), "orphaned" | "stray")
            } else {
                selector.all
            }
        })
        .collect();
    let found = !wanted.is_empty();
    if let Some(position) = wanted.iter().position(|i| hosts_part(i) == HostsPart::List)
        && !include_config
    {
        if !every_kind {
            return Err(WorkerError::new(
                "data_include_config",
                format!(
                    "Removing {} deletes saved settings; add --include-config to confirm",
                    DataKind::NetworkHosts.name()
                ),
            ));
        }
        wanted.remove(position);
        report.skip(
            DataKind::NetworkHosts,
            "network-hosts: the host list is kept without --include-config".to_owned(),
        );
    }
    let Some(list_path) = loc.network_hosts.clone().filter(|_| !wanted.is_empty()) else {
        return Ok(found);
    };
    let removable = |item: &Item| item.protected.is_none();
    let mut actions: Vec<String> = wanted
        .iter()
        .map(|item| {
            item.protected
                .as_ref()
                .map_or_else(String::new, |why| format!("protected: {why}"))
        })
        .collect();
    if dry_run {
        let list_goes = wanted
            .iter()
            .any(|i| hosts_part(i) == HostsPart::List && removable(i));
        let list_stays = fs::symlink_metadata(&list_path).is_ok() && !list_goes;
        for (item, action) in wanted.iter().zip(actions.iter_mut()) {
            if removable(item) {
                *action = if hosts_part(item) == HostsPart::Lock && list_stays {
                    format!("kept: {}", user_hosts::KEPT_WITH_LIST)
                } else {
                    "would remove".into()
                };
            }
        }
    } else if wanted.iter().any(removable) {
        let lock_file = user_hosts::lock_path(&list_path);
        let lock_existed = fs::symlink_metadata(&lock_file).is_ok();
        let wait = loc.network_hosts_wait.unwrap_or(NETWORK_HOSTS_LOCK_WAIT);
        match PurgeLock::acquire(&list_path, wait) {
            Err(error) => {
                let why = if error.code == "network_hosts_lock_timeout" {
                    format!(
                        "in use: another process is changing the host list ({}); nothing was removed",
                        error.code
                    )
                } else {
                    format!(
                        "the host list lock cannot be taken ({}: {}); nothing was removed",
                        error.code, error.message
                    )
                };
                for (item, action) in wanted.iter_mut().zip(actions.iter_mut()) {
                    if removable(item) {
                        item.protected = Some(why.clone());
                        *action = format!("protected: {why}");
                    }
                }
                note_hosts_blocked(report, every_kind, &why);
            }
            Ok(lock) => {
                let mut lock_index = None;
                for (index, (item, action)) in wanted.iter_mut().zip(actions.iter_mut()).enumerate()
                {
                    if !removable(item) {
                        continue;
                    }
                    if hosts_part(item) == HostsPart::Lock {
                        lock_index = Some(index);
                    } else {
                        *action = purge_item(item, false, report);
                    }
                }
                // A lock file this purge had to create to take the lock goes again when no
                // list is left; a selected one goes under the same rule.
                let finished = lock.finish(lock_index.is_some() || !lock_existed);
                if let Some(index) = lock_index {
                    let item = &mut wanted[index];
                    match finished {
                        Ok(LockFileOutcome::Removed) => {
                            report.removed.extend(item.members.iter().cloned());
                            actions[index] = "removed".into();
                        }
                        Ok(LockFileOutcome::Kept(reason)) => {
                            actions[index] = format!("kept: {reason}");
                        }
                        Ok(LockFileOutcome::InUse) => {
                            let why = "in use: another process opened the lock file while it was released; it was left".to_owned();
                            item.protected = Some(why.clone());
                            actions[index] = format!("protected: {why}");
                            note_hosts_blocked(report, every_kind, &why);
                        }
                        Err(error) => {
                            let message = format!("{}: {}", item.path.display(), error.message);
                            item.protected = Some(message.clone());
                            report.errors.push(message.clone());
                            actions[index] = format!("failed: {message}");
                        }
                    }
                }
            }
        }
    }
    for (item, action) in wanted.into_iter().zip(actions) {
        if item.protected.is_none() && !action.starts_with("kept:") {
            report.eligible_bytes = report.eligible_bytes.saturating_add(item.bytes);
        }
        report.entries.push(Outcome { item, action });
    }
    Ok(found)
}

fn purge_item(item: &mut Item, dry_run: bool, report: &mut PurgeReport) -> String {
    if let Some(reason) = &item.protected {
        return format!("protected: {reason}");
    }
    if dry_run {
        return "would remove".into();
    }
    let mut failure = None;
    for member in item.members.clone() {
        let removed = if item.kind == DataKind::SandboxWorkspace {
            remove_empty_workspace(&member)
        } else if item.kind == DataKind::NetworkHosts {
            // Only ever a file, with the Windows retry of the last revoke (a scanner may hold
            // the list for a moment), after the same link and owner checks.
            remove_file_only_with(&item.root, &member, user_hosts::remove_file_retrying)
        } else if item.kind == DataKind::Stray {
            // Only ever a file: a listed leftover that is a folder now is not ours to delete.
            remove_file_only(&item.root, &member)
        } else {
            remove_tree(&item.root, &member)
        };
        match removed {
            Ok(()) => report.removed.push(member),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                failure = Some(format!("{}: {error}", member.display()));
                break;
            }
        }
    }
    match failure {
        None => "removed".into(),
        Some(message) => {
            item.protected = Some(message.clone());
            report.errors.push(message.clone());
            format!("failed: {message}")
        }
    }
}

/// A plain directory: not a symbolic link, junction or other reparse point, not a file.
fn plain_directory(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    let link = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    };
    #[cfg(not(windows))]
    let link = meta.file_type().is_symlink();
    if link || !meta.is_dir() {
        return Err(io::Error::other(
            "it is a link or not a folder; nothing was removed",
        ));
    }
    Ok(())
}

/// The kept workspace is the user's folder: it is checked again right before the delete and
/// removed with `remove_dir` only, which fails on any content. Never recursive.
fn remove_empty_workspace(path: &Path) -> io::Result<()> {
    let refuse = |why: String| {
        io::Error::other(werk_worker::error_guide::render_error(&WorkerError::new(
            "data_workspace_not_empty",
            why,
        )))
    };
    plain_directory(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            e
        } else {
            refuse(format!("{}: {e}", path.display()))
        }
    })?;
    fs::remove_dir(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            e
        } else {
            refuse(format!(
                "{} is not empty or cannot be removed as an empty folder ({e}); nothing was deleted",
                path.display()
            ))
        }
    })
}

/// Remove directories this tool created once they are empty. Anything else in them is
/// left alone (`remove_dir` fails on a non-empty directory).
fn tidy_empty_dirs(loc: &Locations, kind: DataKind) {
    let remove_if_empty = |dir: &Path| {
        if fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
            let _ = fs::remove_dir(dir);
        }
    };
    let named = |dir: Option<&Path>, name: &str| {
        dir.filter(|d| d.file_name().is_some_and(|n| n == name))
            .map(Path::to_path_buf)
    };
    match kind {
        DataKind::FetchWork => {
            if let Some(dir) = &loc.fetch_dir {
                remove_if_empty(dir);
                if let Some(parent) = named(dir.parent(), "werkWorker") {
                    remove_if_empty(&parent);
                }
            }
        }
        DataKind::Artifacts | DataKind::Store => {
            if let Some(dir) = loc.artifacts_dir() {
                remove_if_empty(&dir);
            }
            if let Some(dir) = named(loc.store_dir(), "werk-worker") {
                remove_if_empty(&dir);
            }
        }
        DataKind::Tools => {
            if let Some(tools) = &loc.tools {
                remove_if_empty(tools);
                if let Some(dir) = named(tools.parent(), "werk-worker") {
                    remove_if_empty(&dir);
                }
            }
        }
        DataKind::NetworkHosts => {
            // The list folder is the `werkworker` folder: tidied once nothing else is in it.
            if let Some(dir) = named(
                loc.network_hosts.as_deref().and_then(Path::parent),
                "werkworker",
            ) {
                remove_if_empty(&dir);
            }
        }
        DataKind::Connections
        | DataKind::Access
        | DataKind::NetworkGrants
        | DataKind::Stray
        | DataKind::Config
        | DataKind::HostConfig
        | DataKind::ObserveKey => {
            if let Some(config) = &loc.config_dir {
                remove_if_empty(&config.join("connections"));
                remove_if_empty(&config.join("workspace-access"));
                if let Some(dir) = named(Some(config), "werkworker") {
                    remove_if_empty(&dir);
                }
            }
        }
        _ => {}
    }
}

fn print_purge(report: &PurgeReport) {
    for entry in &report.entries {
        println!(
            "{}  {:<12} {:>10}  {}\n  {}",
            entry.item.id,
            entry.item.kind.name(),
            human_size(entry.item.bytes),
            entry.item.path.display(),
            entry.action
        );
    }
    for line in &report.skipped {
        println!("skipped {line}");
    }
    println!(
        "{} entries; {} eligible; {} paths removed{}",
        report.entries.len(),
        human_size(report.eligible_bytes),
        report.removed.len(),
        if report.dry_run { " (dry run)" } else { "" }
    );
}

pub async fn purge(loc: &Locations, args: &PurgeArgs) -> Result<()> {
    let selector = Selector {
        id: args.id.clone(),
        all: args.all,
        expired: args.expired,
        orphaned: args.orphaned,
    };
    let report = run_purge(loc, args.kind, &selector, args.include_config, args.dry_run).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_purge(&report);
    }
    // An explicitly selected entry that could not be removed is an error; `--all` skips
    // protected entries and only fails on real deletion errors.
    if !report.errors.is_empty()
        || (args.id.is_some() && report.entries.iter().any(|e| e.item.protected.is_some()))
    {
        return Err(WorkerError::new(
            "cleanup_blocked",
            "Selected entries could not be removed; see the report",
        ));
    }
    Ok(())
}

pub async fn run(command: &DataCommand, store: Option<PathBuf>) -> Result<()> {
    let loc = Locations::from_env(store);
    match command {
        DataCommand::List { json, kind } => list(&loc, *json, *kind).await,
        DataCommand::Purge(args) => purge(&loc, args).await,
    }
}

/// Number of `net.proxy` entries in a saved file of `workspace-access`: the `grants` of a legacy
/// per-folder file (`net-v2-*.json`) or the grants inside a saved policy. Nothing reads them
/// any more; the listing only reports that they are there.
fn net_hosts(file: &serde_json::Value) -> usize {
    let count = |list: &serde_json::Value| {
        list.as_array().map_or(0, |items| {
            items.iter().filter(|g| g["tool"] == "net.proxy").count()
        })
    };
    count(&file["grants"])
        + count(&file["policy"]["grants"])
        + count(&file["policy"]["remembered_grants"])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind_report(kind: DataKind) -> KindReport {
        KindReport {
            kind,
            path: None,
            items: 1,
            files: 1,
            bytes: 10,
            last_change_ms: None,
            last_change: None,
            state: "present".into(),
            remove_with: "x",
            note: None,
            entries: Vec::new(),
        }
    }

    #[test]
    fn the_kind_column_fits_the_longest_kind_name() {
        let reports: Vec<_> = DataKind::LISTED.iter().map(|k| kind_report(*k)).collect();
        let width = kind_width(&reports);
        assert_eq!(width, "sandbox-cargo-cache".len());
        // Every row's STATE column starts at the same offset as the header's.
        let offset = |line: &str, needle: &str| line.find(needle).unwrap();
        let header = kind_header(width);
        let state = offset(&header, "STATE");
        assert_eq!(state, width + 1);
        for report in &reports {
            let row = kind_row(report, width);
            assert_eq!(&row[state..state + 7], "present", "{row}");
            assert!(row[..width].trim_end() == report.kind.name());
        }
        // A short list keeps at least the header's width.
        assert_eq!(kind_width(&[kind_report(DataKind::Temp)]), 4);
    }

    #[test]
    fn the_review_finding_hints_lead_with_the_id_and_never_show_the_path_placeholder() {
        let purge = DataKind::ReviewFindings.remove_with();
        assert!(
            purge.starts_with("ww sandbox review --accept-id <id>"),
            "{purge}"
        );
        for text in [purge, REVIEW_HINT] {
            assert!(!text.contains("<path>"), "{text}");
        }
        assert!(
            REVIEW_HINT.contains("`ww sandbox review --accept-id <id>`"),
            "{REVIEW_HINT}"
        );
    }

    #[test]
    fn utc_formatting_matches_known_dates() {
        assert_eq!(format_utc(0), "1970-01-01 00:00");
        assert_eq!(format_utc(1_700_000_000_000), "2023-11-14 22:13");
        assert_eq!(format_utc(951_782_400_000), "2000-02-29 00:00");
    }

    /// A path the file system rejects with an error other than "not found" (an embedded NUL).
    fn unreadable_path(dir: &Path) -> PathBuf {
        dir.join("a\0b")
    }

    #[test]
    fn only_not_found_means_a_file_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(absent(&dir.path().join("missing.json")));
        assert!(!absent(dir.path()));
        assert!(!absent(&unreadable_path(dir.path())));
    }

    #[test]
    fn workspace_in_use_fails_closed_on_errors_other_than_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        // No settings file: not in use.
        assert!(!workspace_in_use(&dir.path().join("none.json"), &ws));
        // A settings path that cannot be examined: in use.
        assert!(workspace_in_use(&unreadable_path(dir.path()), &ws));
        // Settings without a provisioning, or whose manifest is really absent: not in use.
        let config = dir.path().join("native-sandbox.json");
        fs::write(&config, "{}").unwrap();
        assert!(!workspace_in_use(&config, &ws));
        let write_config = |manifest: &Path| {
            let json = serde_json::json!({"windows_process_tree": {"provisioning": manifest}});
            fs::write(&config, json.to_string()).unwrap();
        };
        write_config(&dir.path().join("provisioning.json"));
        assert!(!workspace_in_use(&config, &ws));
        // A manifest path that cannot be examined: in use.
        write_config(&unreadable_path(dir.path()));
        assert!(workspace_in_use(&config, &ws));
        // A readable manifest still decides by workspace.
        let manifest = dir.path().join("provisioning.json");
        fs::write(&manifest, serde_json::json!({"workspace": ws}).to_string()).unwrap();
        write_config(&manifest);
        assert!(workspace_in_use(&config, &ws));
        assert!(!workspace_in_use(&config, &dir.path().join("other")));
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!(human_size(12), "12 B");
        assert_eq!(human_size(1536), "1.5 KiB");
    }

    #[tokio::test]
    async fn injected_locations_are_inventoried_and_purged_without_the_environment() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let cfg = base.join("cfg/werkworker");
        fs::create_dir_all(cfg.join("workspace-access")).unwrap();
        fs::write(cfg.join("config.json"), "{}").unwrap();
        fs::write(cfg.join("workspace-access/v2-abc.json"), "{}").unwrap();
        fs::write(cfg.join("stale.tmp"), "x").unwrap();
        let loc = Locations {
            config_dir: Some(cfg.clone()),
            ..Default::default()
        };
        let reports = collect_all(&loc, None).await;
        let items = |kind: DataKind| reports.iter().find(|r| r.kind == kind).unwrap().items;
        assert_eq!(items(DataKind::Config), 1);
        assert_eq!(items(DataKind::Access), 1);
        assert_eq!(items(DataKind::Stray), 1);
        assert_eq!(items(DataKind::Store), 0);
        let selector = Selector {
            id: None,
            all: true,
            expired: false,
            orphaned: false,
        };
        // Dry run first, then the real removal of everything including the settings.
        let dry = run_purge(&loc, DataKind::All, &selector, true, true)
            .await
            .unwrap();
        assert_eq!(dry.removed.len(), 0);
        assert!(cfg.join("config.json").exists());
        let real = run_purge(&loc, DataKind::All, &selector, true, false)
            .await
            .unwrap();
        assert!(real.errors.is_empty());
        // The recent stray file is protected as a possible save in progress.
        assert!(cfg.join("stale.tmp").exists());
        assert!(!cfg.join("config.json").exists());
        assert!(!cfg.join("workspace-access").exists());
    }

    #[tokio::test]
    async fn network_grants_are_their_own_kind_with_dry_run_and_purge() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let cfg = base.join("cfg/werkworker");
        let access = cfg.join("workspace-access");
        fs::create_dir_all(&access).unwrap();
        fs::write(access.join("v2-abc.json"), "{}").unwrap();
        fs::write(
            access.join("net-v2-def.json"),
            r#"{"workspace_identity":"w","grants":[{"tool":"net.proxy","resource":"github.com:443"},{"tool":"net.proxy","resource":"pypi.org:443"}]}"#,
        )
        .unwrap();
        let loc = Locations {
            config_dir: Some(cfg.clone()),
            ..Default::default()
        };
        assert_eq!(DataKind::NetworkGrants.name(), "network-grants");
        let reports = collect_all(&loc, None).await;
        let report = |kind: DataKind| reports.iter().find(|r| r.kind == kind).unwrap();
        // The permissions file stays in `access`; the grants are listed on their own.
        assert_eq!(report(DataKind::Access).items, 1);
        assert_eq!(report(DataKind::NetworkGrants).items, 1);
        let entry = &report(DataKind::NetworkGrants).entries[0];
        assert!(entry.path.ends_with("net-v2-def.json"));
        assert!(
            entry
                .detail
                .as_deref()
                .unwrap()
                .ends_with("· names 2 hosts, not used"),
            "{:?}",
            entry.detail
        );
        assert!(
            report(DataKind::NetworkGrants)
                .remove_with
                .contains("--kind network-grants")
        );
        let selector = Selector {
            id: None,
            all: true,
            expired: false,
            orphaned: false,
        };
        // Dry run changes nothing; no --include-config is needed to withdraw approvals.
        let dry = run_purge(&loc, DataKind::NetworkGrants, &selector, false, true)
            .await
            .unwrap();
        assert_eq!(dry.entries.len(), 1);
        assert!(dry.removed.is_empty() && access.join("net-v2-def.json").exists());
        let real = run_purge(&loc, DataKind::NetworkGrants, &selector, false, false)
            .await
            .unwrap();
        assert!(real.errors.is_empty());
        assert!(!access.join("net-v2-def.json").exists());
        assert!(
            access.join("v2-abc.json").exists(),
            "permissions are untouched"
        );
    }

    fn cargo_cache_fixture(base: &Path) -> (Locations, PathBuf, PathBuf) {
        let cfg = base.join("cfg/werkworker");
        let runtime = base.join("rt");
        let temp = base.join("profile/AppData/Local/Packages/pkg/AC/Temp");
        let cargo = temp.join("cargo");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        fs::create_dir_all(cargo.join("registry/cache/index")).unwrap();
        fs::write(
            cargo.join("registry/cache/index/a-1.0.0.crate"),
            vec![7u8; 4096],
        )
        .unwrap();
        fs::write(runtime.join("invocation.lock"), "").unwrap();
        let manifest = runtime.join("provisioning.json");
        fs::write(
            &manifest,
            serde_json::json!({
                "private_temp": temp,
                "toolchain_environment": {"CARGO_HOME": cargo},
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            cfg.join("native-sandbox.json"),
            serde_json::json!({"windows_process_tree": {"provisioning": manifest}}).to_string(),
        )
        .unwrap();
        let loc = Locations {
            config_dir: Some(cfg),
            ..Default::default()
        };
        (loc, cargo, runtime)
    }

    #[tokio::test]
    async fn the_host_config_listing_names_the_macos_toolchain_directories() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("cfg");
        fs::create_dir_all(&cfg).unwrap();
        fs::write(
            cfg.join("native-sandbox.json"),
            serde_json::json!({"macos_toolchain_dirs": ["/opt/tools/a", "/opt/tools/b"]})
                .to_string(),
        )
        .unwrap();
        let loc = Locations {
            config_dir: Some(cfg),
            ..Default::default()
        };
        let reports = collect_all(&loc, Some(DataKind::HostConfig)).await;
        let report = reports
            .iter()
            .find(|r| r.kind == DataKind::HostConfig)
            .unwrap();
        let detail = report.entries[0].detail.clone().unwrap();
        assert!(
            detail.contains("macOS toolchain directories /opt/tools/a, /opt/tools/b"),
            "{detail}"
        );
    }

    /// `ww data` reads the config-folder files with the reader of the program (design F-9): an
    /// untrusted file is listed as untrusted, and nothing in it is used.
    #[cfg(unix)]
    mod untrusted_files {
        use super::*;
        use std::os::unix::fs::{PermissionsExt, symlink};

        fn mode(path: &Path, mode: u32) {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }

        fn selector() -> Selector {
            Selector {
                id: None,
                all: true,
                expired: false,
                orphaned: false,
            }
        }

        async fn report(loc: &Locations, kind: DataKind) -> KindReport {
            collect_all(loc, Some(kind))
                .await
                .into_iter()
                .find(|r| r.kind == kind)
                .unwrap()
        }

        /// How the host file is made untrusted.
        enum Way {
            Mode0666,
            Link,
            Anchor0775,
        }

        const WAYS: [Way; 3] = [Way::Mode0666, Way::Link, Way::Anchor0775];

        /// Applies `way` to the file; returns what undoes a folder change (the anchor).
        fn break_trust(way: &Way, anchor: &Path, file: &Path) {
            match way {
                Way::Mode0666 => mode(file, 0o666),
                Way::Link => {
                    let real = anchor.join("real.json");
                    fs::rename(file, &real).unwrap();
                    symlink(&real, file).unwrap();
                }
                Way::Anchor0775 => mode(anchor, 0o775),
            }
        }

        /// Gives the folder its old mode back when the test ends, also after a failed assertion.
        struct Reopen(PathBuf);
        impl Drop for Reopen {
            fn drop(&mut self) {
                mode(&self.0, 0o700);
            }
        }

        /// m-2: a configuration file that cannot be inspected (its folder has no search
        /// permission) is listed with the reason and protected, not dropped from the listing.
        /// Catches: `symlink_metadata(..).is_ok()` as the test for presence.
        #[tokio::test]
        async fn a_config_file_that_cannot_be_inspected_is_listed_and_protected() {
            let dir = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(dir.path()).unwrap();
            let (loc, _, _) = cargo_cache_fixture(&base);
            let anchor = loc.config_dir.clone().unwrap();
            let _reopen = Reopen(anchor.clone());
            // SAFETY: geteuid has no preconditions.
            let root = unsafe { libc::geteuid() } == 0;
            if root {
                return; // root can search any folder
            }
            mode(&anchor, 0o000);
            for kind in [DataKind::Config, DataKind::ObserveKey, DataKind::HostConfig] {
                let listed = report(&loc, kind).await;
                assert!(!listed.entries.is_empty(), "{kind:?} was dropped");
                for entry in &listed.entries {
                    let detail = entry.detail.clone().unwrap();
                    assert!(detail.starts_with("untrusted: "), "{kind:?}: {detail}");
                    assert!(entry.protected.is_some(), "{kind:?}");
                }
            }
        }

        #[tokio::test]
        async fn an_untrusted_host_config_is_listed_as_untrusted() {
            for way in &WAYS {
                let dir = tempfile::tempdir().unwrap();
                let base = fs::canonicalize(dir.path()).unwrap();
                let (loc, _, _) = cargo_cache_fixture(&base);
                let anchor = loc.config_dir.clone().unwrap();
                let file = anchor.join("native-sandbox.json");
                // Baseline: a trusted file is described, not marked.
                mode(&anchor, 0o700);
                mode(&file, 0o600);
                let trusted = report(&loc, DataKind::HostConfig).await;
                let detail = trusted.entries[0].detail.clone().unwrap();
                assert!(!detail.starts_with("untrusted"), "{detail}");
                break_trust(way, &anchor, &file);
                let listed = report(&loc, DataKind::HostConfig).await;
                let detail = listed.entries[0].detail.clone().unwrap();
                assert!(detail.starts_with("untrusted: "), "{detail}");
                assert!(!detail.contains("process-tree manifest"), "{detail}");
                mode(&anchor, 0o700);
            }
        }

        /// The cargo-cache purge target never comes from an untrusted host configuration, and
        /// the purge says why.
        #[tokio::test]
        async fn the_cargo_cache_target_is_never_taken_from_an_untrusted_host_config() {
            for way in &WAYS {
                let dir = tempfile::tempdir().unwrap();
                let base = fs::canonicalize(dir.path()).unwrap();
                let (loc, cargo, _) = cargo_cache_fixture(&base);
                let anchor = loc.config_dir.clone().unwrap();
                let file = anchor.join("native-sandbox.json");
                mode(&anchor, 0o700);
                mode(&file, 0o600);
                assert!(sandbox_cache_target(&file).is_some(), "baseline");
                assert_eq!(report(&loc, DataKind::SandboxCargoCache).await.items, 1);
                break_trust(way, &anchor, &file);
                assert!(sandbox_cache_target(&file).is_none());
                assert_eq!(report(&loc, DataKind::SandboxCargoCache).await.items, 0);
                let purge = run_purge(&loc, DataKind::SandboxCargoCache, &selector(), false, false)
                    .await
                    .unwrap();
                assert!(purge.entries.is_empty() && purge.removed.is_empty());
                assert!(
                    purge.skipped.iter().any(|line| line
                        .starts_with("sandbox-cargo-cache: no cache folder")
                        && line.contains("untrusted: ")),
                    "{:?}",
                    purge.skipped
                );
                assert!(
                    cargo.join("registry/cache/index/a-1.0.0.crate").exists(),
                    "the cache stays"
                );
                mode(&anchor, 0o700);
            }
        }

        /// A missing host file gives no target and no message (nothing is untrusted).
        #[tokio::test]
        async fn a_missing_host_config_gives_no_cache_target_and_no_note() {
            let dir = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(dir.path()).unwrap();
            let (loc, _, _) = cargo_cache_fixture(&base);
            let file = loc.config_dir.clone().unwrap().join("native-sandbox.json");
            fs::remove_file(&file).unwrap();
            assert!(sandbox_cache_target(&file).is_none());
            let purge = run_purge(&loc, DataKind::SandboxCargoCache, &selector(), false, false)
                .await
                .unwrap();
            assert!(purge.entries.is_empty() && purge.skipped.is_empty());
        }

        /// A host file that is present but unusable fails closed (design D-H5): `ww uninstall`
        /// refuses, the purge keeps the file, and the listings say why they cannot tell.
        #[tokio::test]
        async fn an_unusable_host_file_makes_every_refusal_site_refuse() {
            for way in &WAYS {
                let dir = tempfile::tempdir().unwrap();
                let base = fs::canonicalize(dir.path()).unwrap();
                let (mut loc, _, _) = cargo_cache_fixture(&base);
                let local = base.join("profile/AppData/Local");
                let runtime = local.join("werkWorker/sandbox/runtime-old");
                fs::create_dir_all(&runtime).unwrap();
                fs::write(runtime.join("provisioning.json"), "{}").unwrap();
                loc.packages = Some(local.join("Packages"));
                let anchor = loc.config_dir.clone().unwrap();
                let file = anchor.join("native-sandbox.json");
                mode(&anchor, 0o700);
                mode(&file, 0o600);
                // Baseline: a trusted file with a provisioning is "exists", and the runtime is a
                // leftover that no settings entry points to only when the entry is absent.
                assert_eq!(provisioning_exists(&loc), Ok(true), "baseline");
                break_trust(way, &anchor, &file);

                let cannot_tell = provisioning_exists(&loc).unwrap_err();
                assert!(
                    cannot_tell.contains(&file.display().to_string())
                        && cannot_tell.contains("cannot be used (untrusted: ")
                        && cannot_tell.contains("whether a sandbox provisioning still exists")
                        && cannot_tell.contains("run ww sandbox remove if a sandbox is set up"),
                    "{cannot_tell}"
                );
                // The wrapper itself never advises deleting (the reason is the file's own text).
                let wrapper = cannot_tell.split("so ww cannot tell").nth(1).unwrap();
                assert!(!wrapper.contains("delete"), "{wrapper}");

                let env = crate::cli_uninstall::Env {
                    install_dir: None,
                    home: None,
                    windows: false,
                    current_exe: None,
                    ignored: Vec::new(),
                };
                let args = crate::cli_uninstall::UninstallArgs {
                    dry_run: true,
                    remove_path: false,
                    keep_data: true,
                    yes: true,
                };
                let refused = crate::cli_uninstall::plan(&env, &loc, &args, None)
                    .err()
                    .expect("uninstall must refuse");
                assert_eq!(refused.code, "uninstall_provisioned");
                assert_eq!(refused.message, cannot_tell);

                let listed = report(&loc, DataKind::HostConfig).await;
                assert_eq!(listed.entries[0].protected.as_deref(), Some(&*cannot_tell));
                assert!(
                    listed.entries[0]
                        .detail
                        .as_deref()
                        .unwrap()
                        .starts_with("untrusted: ")
                );
                let purge = run_purge(&loc, DataKind::HostConfig, &selector(), true, false)
                    .await
                    .unwrap();
                assert!(purge.removed.is_empty(), "{:?}", purge.removed);
                assert!(
                    fs::symlink_metadata(&file).is_ok(),
                    "the host file stays: `ww sandbox remove` needs it"
                );

                // The listings that derive from the settings entry do not claim "no entry".
                for kind in [DataKind::WindowsTree, DataKind::Attachments] {
                    let listed = report(&loc, kind).await;
                    let note = listed.note.clone().unwrap_or_default();
                    assert!(
                        note.starts_with("the settings entry cannot be used: untrusted: "),
                        "{kind:?}: {note}"
                    );
                }
                let tree = report(&loc, DataKind::WindowsTree).await;
                let detail = tree.entries[0].detail.clone().unwrap();
                assert!(
                    detail.starts_with("the settings entry cannot be used: untrusted: "),
                    "{detail}"
                );
                assert!(
                    !detail.contains("no settings entry points here"),
                    "{detail}"
                );
                mode(&anchor, 0o700);
            }
        }

        /// A missing host file is still "no provisioning": nothing to refuse, nothing to note.
        #[tokio::test]
        async fn a_missing_host_file_still_means_no_provisioning() {
            let dir = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(dir.path()).unwrap();
            let (mut loc, _, _) = cargo_cache_fixture(&base);
            let local = base.join("profile/AppData/Local");
            let runtime = local.join("werkWorker/sandbox/runtime-old");
            fs::create_dir_all(&runtime).unwrap();
            fs::write(runtime.join("provisioning.json"), "{}").unwrap();
            loc.packages = Some(local.join("Packages"));
            fs::remove_file(loc.config_dir.clone().unwrap().join("native-sandbox.json")).unwrap();
            assert_eq!(provisioning_exists(&loc), Ok(false));
            let tree = report(&loc, DataKind::WindowsTree).await;
            assert!(tree.note.is_none(), "{:?}", tree.note);
            let detail = tree.entries[0].detail.clone().unwrap();
            assert!(detail.contains("no settings entry points here"), "{detail}");
        }

        /// An untrusted access file is listed with the detail `untrusted: <reason>`.
        #[tokio::test]
        async fn an_untrusted_access_file_is_listed_as_untrusted() {
            for way in &WAYS {
                let dir = tempfile::tempdir().unwrap();
                let base = fs::canonicalize(dir.path()).unwrap();
                let anchor = base.join("cfg/werkworker");
                let access = anchor.join("workspace-access");
                fs::create_dir_all(&access).unwrap();
                mode(&anchor, 0o700);
                mode(&access, 0o700);
                let file = access.join("v2-abc.json");
                fs::write(&file, r#"{"workspace_identity":"w"}"#).unwrap();
                mode(&file, 0o600);
                let loc = Locations {
                    config_dir: Some(anchor.clone()),
                    ..Default::default()
                };
                let trusted = report(&loc, DataKind::Access).await;
                let detail = trusted.entries[0].detail.clone().unwrap();
                assert!(!detail.starts_with("untrusted"), "{detail}");
                break_trust(way, &anchor, &file);
                let listed = report(&loc, DataKind::Access).await;
                assert_eq!(listed.items, 1);
                let detail = listed.entries[0].detail.clone().unwrap();
                assert!(detail.starts_with("untrusted: "), "{detail}");
                assert!(!detail.contains("workspace not determinable"), "{detail}");
                mode(&anchor, 0o700);
            }
        }

        /// `ui.json` joins kind `config`: listed next to `config.json`, purged with
        /// `--kind config --include-config`, and removed by a purge of every kind (what
        /// `ww uninstall` runs).
        #[tokio::test]
        async fn ui_json_is_listed_and_purged_with_kind_config() {
            let dir = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(dir.path()).unwrap();
            let anchor = base.join("cfg/werkworker");
            fs::create_dir_all(&anchor).unwrap();
            fs::write(anchor.join("config.json"), "{}").unwrap();
            fs::write(anchor.join("ui.json"), r#"{"layout":"cockpit"}"#).unwrap();
            let loc = Locations {
                config_dir: Some(anchor.clone()),
                ..Default::default()
            };
            let listed = report(&loc, DataKind::Config).await;
            let mut names: Vec<_> = listed
                .entries
                .iter()
                .map(|e| e.path.file_name().unwrap().to_string_lossy().into_owned())
                .collect();
            names.sort();
            assert_eq!(names, ["config.json", "ui.json"]);
            // Settings are removed only on request.
            let Err(refused) = run_purge(&loc, DataKind::Config, &selector(), false, false).await
            else {
                panic!("the purge of settings needs --include-config");
            };
            assert_eq!(refused.code, "data_include_config");
            let dry = run_purge(&loc, DataKind::Config, &selector(), true, true)
                .await
                .unwrap();
            assert_eq!(dry.entries.len(), 2);
            assert!(anchor.join("ui.json").exists());
            let real = run_purge(&loc, DataKind::Config, &selector(), true, false)
                .await
                .unwrap();
            assert!(real.errors.is_empty(), "{:?}", real.errors);
            assert!(!anchor.join("config.json").exists());
            assert!(!anchor.join("ui.json").exists());
            // The purge of every kind (`ww uninstall`) takes it too.
            fs::create_dir_all(&anchor).unwrap();
            fs::write(anchor.join("ui.json"), "{}").unwrap();
            let all = run_purge(&loc, DataKind::All, &selector(), true, false)
                .await
                .unwrap();
            assert!(all.errors.is_empty(), "{:?}", all.errors);
            assert!(!anchor.join("ui.json").exists());
        }
    }

    #[tokio::test]
    async fn sandbox_cargo_cache_is_listed_and_purged_without_deprovisioning() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (loc, cargo, runtime) = cargo_cache_fixture(&base);
        let reports = collect_all(&loc, Some(DataKind::SandboxCargoCache)).await;
        let report = reports
            .iter()
            .find(|r| r.kind == DataKind::SandboxCargoCache)
            .unwrap();
        assert_eq!(report.items, 1);
        assert!(report.bytes >= 4096 && report.files == 1);
        assert_eq!(DataKind::SandboxCargoCache.name(), "sandbox-cargo-cache");
        assert!(report.remove_with.contains("ww sandbox fetch"));
        let selector = Selector {
            id: None,
            all: true,
            expired: false,
            orphaned: false,
        };
        // Dry run changes nothing.
        let dry = run_purge(&loc, DataKind::SandboxCargoCache, &selector, false, true)
            .await
            .unwrap();
        assert_eq!(dry.removed.len(), 0);
        assert!(cargo.join("registry").exists());
        // A running sandbox (invocation lock held) blocks the purge; `all` skips it.
        let held = OpenOptions::new()
            .read(true)
            .write(true)
            .open(runtime.join("invocation.lock"))
            .unwrap();
        held.try_lock_exclusive().unwrap();
        let busy = run_purge(&loc, DataKind::SandboxCargoCache, &selector, false, false)
            .await
            .err()
            .unwrap();
        assert_eq!(busy.code, "sandbox_busy");
        let all = run_purge(&loc, DataKind::All, &selector, false, false)
            .await
            .unwrap();
        assert!(
            all.skipped
                .iter()
                .any(|s| s.starts_with("sandbox-cargo-cache"))
        );
        assert!(cargo.join("registry/cache/index/a-1.0.0.crate").exists());
        drop(held);
        let real = run_purge(&loc, DataKind::SandboxCargoCache, &selector, false, false)
            .await
            .unwrap();
        assert!(real.errors.is_empty(), "{:?}", real.errors);
        assert!(cargo.is_dir(), "the cache folder stays");
        assert_eq!(fs::read_dir(&cargo).unwrap().count(), 0);
        assert!(
            runtime.join("provisioning.json").exists(),
            "provisioning is untouched"
        );
        // Empty cache: nothing listed.
        let reports = collect_all(&loc, Some(DataKind::SandboxCargoCache)).await;
        assert_eq!(reports[0].items, 0);
    }

    #[tokio::test]
    async fn fetch_work_leftovers_are_listed_and_purged() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let fetch = base.join("werkWorker/fetch");
        fs::create_dir_all(fetch.join("ww-fetch-abc/ws")).unwrap();
        fs::write(fetch.join("ww-fetch-abc/ws/Cargo.lock"), "x").unwrap();
        fs::create_dir_all(fetch.join("other")).unwrap();
        let loc = Locations {
            fetch_dir: Some(fetch.clone()),
            ..Default::default()
        };
        assert_eq!(DataKind::FetchWork.name(), "fetch-work");
        let reports = collect_all(&loc, Some(DataKind::FetchWork)).await;
        let report = reports
            .iter()
            .find(|r| r.kind == DataKind::FetchWork)
            .unwrap();
        assert_eq!(report.items, 1, "only ww-fetch-* entries are listed");
        assert_eq!(report.entries[0].state, "leftover");
        let selector = Selector {
            id: None,
            all: true,
            expired: false,
            orphaned: false,
        };
        let real = run_purge(&loc, DataKind::FetchWork, &selector, false, false)
            .await
            .unwrap();
        assert!(real.errors.is_empty(), "{:?}", real.errors);
        assert!(!fetch.join("ww-fetch-abc").exists());
        assert!(fetch.join("other").exists(), "other entries are kept");
        // Once empty, the folder and its werkWorker parent go away.
        fs::remove_dir(fetch.join("other")).unwrap();
        run_purge(&loc, DataKind::FetchWork, &selector, false, false)
            .await
            .unwrap();
        assert!(!fetch.exists() && !base.join("werkWorker").exists());
    }

    #[tokio::test]
    async fn kept_default_workspace_is_listed_and_only_an_empty_one_is_purged() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let workspace = base.join("werkworker-workspace");
        let loc = Locations {
            default_workspace: Some(workspace.clone()),
            ..Default::default()
        };
        let list = |loc: &Locations| {
            let loc = loc.clone();
            async move {
                collect_all(&loc, Some(DataKind::SandboxWorkspace))
                    .await
                    .into_iter()
                    .find(|r| r.kind == DataKind::SandboxWorkspace)
                    .unwrap()
            }
        };
        assert_eq!(DataKind::SandboxWorkspace.name(), "sandbox-workspace");
        assert_eq!(list(&loc).await.items, 0, "nothing kept, nothing listed");
        let selector = Selector {
            id: None,
            all: true,
            expired: false,
            orphaned: false,
        };
        // A folder with files is listed with the instruction but never deleted.
        fs::create_dir_all(&workspace).unwrap();
        fs::write(workspace.join("notes.txt"), "mine").unwrap();
        let report = list(&loc).await;
        assert_eq!(report.items, 1);
        assert!(report.entries[0].protected.is_some());
        assert!(
            report.entries[0]
                .detail
                .as_deref()
                .unwrap()
                .contains("--workspace"),
            "{:?}",
            report.entries[0].detail
        );
        run_purge(&loc, DataKind::SandboxWorkspace, &selector, false, false)
            .await
            .unwrap();
        assert!(workspace.join("notes.txt").exists());
        // `--kind all` never touches it, even when empty.
        fs::remove_file(workspace.join("notes.txt")).unwrap();
        run_purge(&loc, DataKind::All, &selector, true, false)
            .await
            .unwrap();
        assert!(workspace.exists());
        // Empty: a dry run keeps it, the explicit purge removes it.
        let dry = run_purge(&loc, DataKind::SandboxWorkspace, &selector, false, true)
            .await
            .unwrap();
        assert!(dry.removed.is_empty() && workspace.exists());
        let real = run_purge(&loc, DataKind::SandboxWorkspace, &selector, false, false)
            .await
            .unwrap();
        assert!(real.errors.is_empty(), "{:?}", real.errors);
        assert!(!workspace.exists());
    }

    fn workspace_fixture() -> (tempfile::TempDir, PathBuf, Locations) {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let workspace = base.join("werkworker-workspace");
        let loc = Locations {
            default_workspace: Some(workspace.clone()),
            config_dir: Some(base.join("cfg/werkworker")),
            ..Default::default()
        };
        (dir, workspace, loc)
    }

    async fn workspace_entry(loc: &Locations) -> Option<Item> {
        collect_all(loc, Some(DataKind::SandboxWorkspace))
            .await
            .into_iter()
            .find(|r| r.kind == DataKind::SandboxWorkspace)
            .and_then(|r| r.entries.into_iter().next())
    }

    #[tokio::test]
    async fn a_file_that_appears_after_listing_is_never_deleted_by_the_workspace_purge() {
        let (_dir, workspace, loc) = workspace_fixture();
        fs::create_dir_all(&workspace).unwrap();
        let mut item = workspace_entry(&loc).await.unwrap();
        assert!(item.protected.is_none(), "empty at listing time");
        // A setup (or the user) fills it before the delete happens.
        fs::write(workspace.join("late.txt"), "mine").unwrap();
        let mut report = PurgeReport::default();
        let action = purge_item(&mut item, false, &mut report);
        assert!(action.starts_with("failed"), "{action}");
        assert!(action.contains("Workspace folder not removed"), "{action}");
        assert!(workspace.join("late.txt").exists());
        assert!(report.removed.is_empty() && !report.errors.is_empty());
    }

    #[tokio::test]
    async fn a_link_at_the_workspace_path_is_refused_and_its_target_untouched() {
        let (dir, workspace, loc) = workspace_fixture();
        let target = fs::canonicalize(dir.path()).unwrap().join("target_dir");
        fs::create_dir_all(&target).unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let out = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&workspace)
                .arg(&target)
                .creation_flags(0x0800_0000)
                .output()
                .unwrap();
            assert!(out.status.success());
        }
        #[cfg(not(windows))]
        std::os::unix::fs::symlink(&target, &workspace).unwrap();
        // Listed, but protected: never purgeable.
        let mut item = workspace_entry(&loc).await.unwrap();
        assert!(item.protected.is_some(), "{}", item.state);
        let selector = Selector {
            id: None,
            all: true,
            expired: false,
            orphaned: false,
        };
        run_purge(&loc, DataKind::SandboxWorkspace, &selector, false, false)
            .await
            .unwrap();
        assert!(target.exists() && fs::symlink_metadata(&workspace).is_ok());
        // Even when the entry is forced through, the delete itself refuses a link.
        item.protected = None;
        let mut report = PurgeReport::default();
        let action = purge_item(&mut item, false, &mut report);
        assert!(action.starts_with("failed"), "{action}");
        assert!(target.exists() && fs::symlink_metadata(&workspace).is_ok());
        // Remove the link itself (never its target) so the temp dir cleans up.
        let _ = fs::remove_dir(&workspace).or_else(|_| fs::remove_file(&workspace));
    }

    #[tokio::test]
    async fn the_workspace_of_a_live_provisioning_is_not_listed_as_kept() {
        let (dir, workspace, loc) = workspace_fixture();
        let base = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(&workspace).unwrap();
        assert!(
            workspace_entry(&loc).await.is_some(),
            "kept without a sandbox"
        );
        let cfg = base.join("cfg/werkworker");
        let runtime = base.join("rt");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        let manifest = runtime.join("provisioning.json");
        fs::write(
            &manifest,
            serde_json::json!({"workspace": workspace}).to_string(),
        )
        .unwrap();
        fs::write(
            cfg.join("native-sandbox.json"),
            serde_json::json!({"windows_process_tree": {"provisioning": manifest}}).to_string(),
        )
        .unwrap();
        assert!(
            workspace_entry(&loc).await.is_none(),
            "the provisioned workspace belongs to the sandbox"
        );
    }

    #[tokio::test]
    async fn an_unreadable_provisioning_manifest_keeps_the_workspace_out_of_the_list() {
        let (dir, workspace, loc) = workspace_fixture();
        let base = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(&workspace).unwrap();
        let cfg = base.join("cfg/werkworker");
        let runtime = base.join("rt");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        let manifest = runtime.join("provisioning.json");
        fs::write(&manifest, "{ not json").unwrap();
        fs::write(
            cfg.join("native-sandbox.json"),
            serde_json::json!({"windows_process_tree": {"provisioning": manifest}}).to_string(),
        )
        .unwrap();
        assert!(
            workspace_entry(&loc).await.is_none(),
            "an existing but unreadable manifest fails closed"
        );
        let selector = Selector {
            id: None,
            all: true,
            expired: false,
            orphaned: false,
        };
        run_purge(&loc, DataKind::SandboxWorkspace, &selector, false, false)
            .await
            .unwrap();
        assert!(
            workspace.exists(),
            "never purged while the manifest is unreadable"
        );
    }

    #[tokio::test]
    async fn the_provisioned_workspace_matches_case_insensitively() {
        let (dir, workspace, loc) = workspace_fixture();
        let base = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(&workspace).unwrap();
        let cfg = base.join("cfg/werkworker");
        let runtime = base.join("rt");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        let manifest = runtime.join("provisioning.json");
        let spelled = workspace.to_string_lossy().to_uppercase();
        fs::write(
            &manifest,
            serde_json::json!({"workspace": spelled}).to_string(),
        )
        .unwrap();
        fs::write(
            cfg.join("native-sandbox.json"),
            serde_json::json!({"windows_process_tree": {"provisioning": manifest}}).to_string(),
        )
        .unwrap();
        assert_eq!(
            workspace_entry(&loc).await.is_none(),
            cfg!(any(windows, target_os = "macos")),
            "same folder in another spelling is the same folder on Windows and (canonicalised) on macOS"
        );
    }

    #[tokio::test]
    async fn sandbox_cargo_cache_behind_a_link_is_neither_listed_nor_purged() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (loc, cargo, _) = cargo_cache_fixture(&base);
        // Replace `Packages` (an ancestor of the cache) by a junction to the real folder.
        let packages = base.join("profile/AppData/Local/Packages");
        let moved = base.join("moved_packages");
        fs::rename(&packages, &moved).unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let out = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&packages)
                .arg(&moved)
                .creation_flags(0x0800_0000)
                .output()
                .unwrap();
            assert!(out.status.success());
        }
        #[cfg(not(windows))]
        std::os::unix::fs::symlink(&moved, &packages).unwrap();
        let reports = collect_all(&loc, Some(DataKind::SandboxCargoCache)).await;
        assert_eq!(reports[0].items, 0);
        let selector = Selector {
            id: None,
            all: true,
            expired: false,
            orphaned: false,
        };
        let purge = run_purge(&loc, DataKind::SandboxCargoCache, &selector, false, false)
            .await
            .unwrap();
        assert!(purge.entries.is_empty());
        let relocated = moved.join("pkg/AC/Temp/cargo/registry");
        assert!(relocated.exists(), "nothing was removed through the link");
        let _ = cargo;
        // Remove the junction first so cleanup never follows it.
        let _ = fs::remove_dir(&packages);
    }

    #[tokio::test]
    async fn sandbox_cargo_cache_ignores_malformed_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (loc, cargo, runtime) = cargo_cache_fixture(&base);
        // CARGO_HOME that is not {private_temp}\cargo is never listed or removed.
        let elsewhere = base.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("keep.txt"), "x").unwrap();
        fs::write(
            runtime.join("provisioning.json"),
            serde_json::json!({
                "private_temp": cargo.parent().unwrap(),
                "toolchain_environment": {"CARGO_HOME": elsewhere},
            })
            .to_string(),
        )
        .unwrap();
        let reports = collect_all(&loc, Some(DataKind::SandboxCargoCache)).await;
        assert_eq!(reports[0].items, 0);
        // A private temp that is not a package temp folder is refused as well.
        fs::write(
            runtime.join("provisioning.json"),
            serde_json::json!({
                "private_temp": base.join("elsewhere"),
                "toolchain_environment": {"CARGO_HOME": elsewhere.join("cargo")},
            })
            .to_string(),
        )
        .unwrap();
        fs::create_dir(elsewhere.join("cargo")).unwrap();
        let reports = collect_all(&loc, Some(DataKind::SandboxCargoCache)).await;
        assert_eq!(reports[0].items, 0);
        assert!(elsewhere.join("keep.txt").exists());
    }

    #[test]
    fn target_and_repository_guards() {
        assert!(guard_target(Path::new("/x/target/release/ww")).is_err());
        assert!(guard_target(Path::new("/x/Target")).is_err());
        assert!(guard_target(Path::new("/x/targets/ww")).is_ok());
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(repo.join("bin")).unwrap();
        assert!(guard_repository(&repo.join("bin/ww"), None).is_err());
        // A repository rooted at the home directory (dotfiles) does not block everything.
        assert!(guard_repository(&repo.join("bin/ww"), Some(&repo)).is_ok());
        assert!(guard_repository(&dir.path().join("elsewhere/ww"), None).is_ok());
    }

    const TMP_A: &str = ".werk-11111111-1111-4111-8111-111111111111.tmp";
    const TMP_B: &str = ".werk-22222222-2222-4222-8222-222222222222.tmp";

    #[test]
    fn a_stray_entry_that_became_a_directory_is_never_removed() {
        let dir = tempfile::tempdir().unwrap();
        let ws = fs::canonicalize(dir.path()).unwrap();
        let path = ws.join(TMP_A);
        fs::write(&path, "x").unwrap();
        let loc = Locations::default();
        let collector = Collector {
            loc: &loc,
            facts: None,
            walk_workspaces: false,
        };
        let mut item = collector.item(DataKind::Stray, &ws, path.clone(), "stale", None);
        // Between listing and removal the file is swapped for a directory with content.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("precious"), "keep").unwrap();
        let mut report = PurgeReport::default();
        let action = purge_item(&mut item, false, &mut report);
        assert!(action.starts_with("failed"), "{action}");
        assert!(path.join("precious").exists());
        assert!(report.removed.is_empty());
        // The plain file case still works.
        fs::remove_dir_all(&path).unwrap();
        fs::write(&path, "x").unwrap();
        let mut item = collector.item(DataKind::Stray, &ws, path.clone(), "stale", None);
        assert_eq!(purge_item(&mut item, false, &mut report), "removed");
        assert!(!path.exists());
    }

    #[test]
    fn the_tmp_walk_skips_symlinked_folders_and_files() {
        let dir = tempfile::tempdir().unwrap();
        let ws = fs::canonicalize(dir.path().join("ws")).unwrap_or_else(|_| {
            fs::create_dir(dir.path().join("ws")).unwrap();
            fs::canonicalize(dir.path().join("ws")).unwrap()
        });
        let outside = fs::canonicalize(dir.path()).unwrap().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join(TMP_A), "x").unwrap();
        fs::write(ws.join(TMP_B), "x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ws.join("linked-dir")).unwrap();
            std::os::unix::fs::symlink(
                outside.join(TMP_A),
                ws.join(".werk-33333333-3333-4333-8333-333333333333.tmp"),
            )
            .unwrap();
        }
        let mut budget = 1_000;
        assert_eq!(
            werk_tmp_leftovers(&ws, &mut budget, 1_000).0,
            vec![ws.join(TMP_B)]
        );
    }

    #[test]
    fn the_tmp_walk_has_one_entry_budget_across_all_workspaces() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let mut all = Vec::new();
        for name in ["one", "two"] {
            let ws = base.join(name);
            fs::create_dir(&ws).unwrap();
            for tmp in [TMP_A, TMP_B] {
                fs::write(ws.join(tmp), "x").unwrap();
            }
            all.push(ws);
        }
        let mut budget = 1_000;
        let first = werk_tmp_leftovers(&all[0], &mut budget, 1_000).0;
        let second = werk_tmp_leftovers(&all[1], &mut budget, 1_000).0;
        assert_eq!((first.len(), second.len()), (2, 2));
        // Three entries in total: the second workspace is cut off, and it is said so.
        let mut budget = 3;
        let first = werk_tmp_leftovers(&all[0], &mut budget, 1_000);
        let second = werk_tmp_leftovers(&all[1], &mut budget, 1_000);
        assert_eq!((first.0.len(), second.0.len()), (2, 1));
        assert_eq!(budget, 0);
        assert_eq!((first.1, second.1), (false, true));
    }

    #[test]
    fn the_tmp_walk_reports_a_per_workspace_cutoff_and_a_complete_walk() {
        let dir = tempfile::tempdir().unwrap();
        let ws = fs::canonicalize(dir.path()).unwrap();
        for index in 0..5 {
            fs::write(ws.join(format!("file-{index}")), "x").unwrap();
        }
        // The workspace has 5 entries: a limit of 3 cuts it off and says so, and the shared
        // budget is still far from used up.
        let mut budget = 1_000;
        let (_, cut) = werk_tmp_leftovers(&ws, &mut budget, 3);
        assert!(cut);
        assert!(budget > 900);
        // A limit that covers everything is a complete walk.
        let mut budget = 1_000;
        let (_, cut) = werk_tmp_leftovers(&ws, &mut budget, 5);
        assert!(!cut);
    }

    /// The user host list, its lock file and the temporary files of its writes (task 5, M-5).
    /// Every list is created through `user_hosts::add`, so the folders and files are private
    /// (Unix modes, protected ACLs on Windows) and pass the trust check on every platform.
    mod network_hosts {
        use super::*;
        use std::time::Duration;
        use werk_worker::net_proxy::{allowlist::grant_for, user_hosts};

        const TMP_NAME: &str = "network-hosts.json.0123456789abcdef0123456789abcdef.tmp";

        struct Fx {
            _dir: tempfile::TempDir,
            folder: PathBuf,
            list: PathBuf,
            loc: Locations,
        }

        fn fx() -> Fx {
            let dir = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(dir.path()).unwrap();
            let folder = base.join("cfg/werkworker");
            let list = folder.join(user_hosts::FILE_NAME);
            let loc = Locations {
                config_dir: Some(folder.clone()),
                network_hosts: Some(list.clone()),
                network_hosts_wait: Some(Duration::from_millis(300)),
                ..Default::default()
            };
            Fx {
                _dir: dir,
                folder,
                list,
                loc,
            }
        }

        impl Fx {
            fn add(&self, hosts: &[&str]) {
                let grants: Vec<_> = hosts
                    .iter()
                    .map(|h| {
                        let mut grant = grant_for(h);
                        grant.preapproved = true;
                        grant
                    })
                    .collect();
                user_hosts::add(&self.list, &grants).unwrap();
            }
            fn lock(&self) -> PathBuf {
                user_hosts::lock_path(&self.list)
            }
            fn tmp(&self) -> PathBuf {
                self.folder.join(TMP_NAME)
            }
            async fn kind(&self) -> KindReport {
                collect_all(&self.loc, Some(DataKind::NetworkHosts))
                    .await
                    .into_iter()
                    .next()
                    .unwrap()
            }
            async fn purge(
                &self,
                kind: DataKind,
                selector: &Selector,
                include_config: bool,
                dry_run: bool,
            ) -> Result<PurgeReport> {
                run_purge(&self.loc, kind, selector, include_config, dry_run).await
            }
        }

        fn all() -> Selector {
            Selector {
                id: None,
                all: true,
                expired: false,
                orphaned: false,
            }
        }

        fn orphaned() -> Selector {
            Selector {
                id: None,
                all: false,
                expired: false,
                orphaned: true,
            }
        }

        fn by_name<'a>(report: &'a KindReport, name: &str) -> &'a Item {
            report
                .entries
                .iter()
                .find(|e| e.path.file_name().is_some_and(|n| n == name))
                .unwrap_or_else(|| panic!("{name} is not listed"))
        }

        #[test]
        fn the_kind_has_its_own_name_and_stays_apart_from_the_legacy_files() {
            assert_eq!(DataKind::NetworkHosts.name(), "network-hosts");
            assert_eq!(DataKind::NetworkGrants.name(), "network-grants");
            assert!(DataKind::LISTED.contains(&DataKind::NetworkHosts));
            assert!(DataKind::PURGEABLE.contains(&DataKind::NetworkHosts));
            let hint = DataKind::NetworkHosts.remove_with();
            assert!(
                hint.contains("--kind network-hosts --orphaned")
                    && hint.contains("--all --include-config"),
                "{hint}"
            );
            assert!(
                !DataKind::NetworkGrants
                    .remove_with()
                    .contains("network-hosts")
            );
        }

        #[tokio::test]
        async fn the_list_its_lock_and_its_temporary_files_are_listed() {
            let fx = fx();
            fx.add(&["github.com", "pypi.org"]);
            fs::write(fx.tmp(), "token-abc-secret").unwrap();
            let report = fx.kind().await;
            assert_eq!(report.kind, DataKind::NetworkHosts);
            assert_eq!(report.items, 3, "{:?}", report.entries.len());
            // The report shows paths without the Windows `\\?\` prefix (`plain`); the canonical
            // `fx.list` has it there. On Unix `plain` changes nothing.
            assert_eq!(report.path, Some(plain(fx.list.clone())));
            let list = by_name(&report, user_hosts::FILE_NAME);
            assert_eq!(list.state, "present");
            assert_eq!(list.detail.as_deref(), Some("loaded with 2 hosts"));
            assert!(list.protected.is_none());
            let lock = by_name(&report, user_hosts::LOCK_NAME);
            assert_eq!(
                lock.state, "present",
                "a list exists, so the lock is in use"
            );
            let tmp = by_name(&report, TMP_NAME);
            assert_eq!(tmp.state, "stray");
            // Never more than the state and the counts: no host name, no file content.
            let text = serde_json::to_string(&report).unwrap();
            assert!(!text.contains("token-abc-secret"), "{text}");
            assert!(!text.contains("github.com"), "{text}");
            assert!(text.contains("network-hosts"), "{text}");
            // One host reads as singular.
            fs::remove_file(fx.tmp()).unwrap();
            assert!(user_hosts::remove(&fx.list, "pypi.org").unwrap());
            let one = fx.kind().await;
            assert_eq!(
                by_name(&one, user_hosts::FILE_NAME).detail.as_deref(),
                Some("loaded with 1 host")
            );
        }

        /// F-3: a list that cannot be inspected is listed with the reason (`cannot inspect <path>:
        /// <error>`),
        /// never skipped as "no list". Catches: a stat failure other than "not found" that is
        /// read as "absent".
        #[cfg(unix)]
        #[tokio::test]
        async fn a_list_that_cannot_be_inspected_is_listed_with_the_reason() {
            use std::os::unix::fs::PermissionsExt;
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } == 0 {
                return;
            }
            let fx = fx();
            fx.add(&["github.com"]);
            // No search permission on the folder: the list is there but cannot be inspected.
            /// Puts the folder back to 0700 when the test ends, also when an assertion failed,
            /// so the fixture can be removed.
            struct Restore(std::path::PathBuf);
            impl Drop for Restore {
                fn drop(&mut self) {
                    let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
                }
            }
            let _restore = Restore(fx.folder.clone());
            fs::set_permissions(&fx.folder, fs::Permissions::from_mode(0o000)).unwrap();
            let report = fx.kind().await;
            fs::set_permissions(&fx.folder, fs::Permissions::from_mode(0o700)).unwrap();
            let list = by_name(&report, user_hosts::FILE_NAME);
            assert_eq!(list.state, "untrusted");
            let detail = list.detail.as_deref().unwrap();
            assert!(detail.starts_with("cannot inspect "), "{detail}");
        }

        #[tokio::test]
        async fn the_legacy_kind_and_the_stray_kind_never_list_them() {
            let fx = fx();
            fx.add(&["github.com"]);
            fs::write(fx.tmp(), "x").unwrap();
            // A settings leftover stays a stray one.
            fs::write(fx.folder.join("config.json.1.tmp"), "x").unwrap();
            let reports = collect_all(&fx.loc, None).await;
            let report = |kind: DataKind| reports.iter().find(|r| r.kind == kind).unwrap();
            assert_eq!(report(DataKind::NetworkGrants).items, 0);
            assert_eq!(report(DataKind::Access).items, 0);
            let stray = collect_all(&fx.loc, Some(DataKind::Stray)).await;
            let names: Vec<_> = stray[0]
                .entries
                .iter()
                .map(|e| e.path.file_name().unwrap().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names, ["config.json.1.tmp"], "listed twice: {names:?}");
            assert_eq!(report(DataKind::NetworkHosts).items, 3);
        }

        #[tokio::test]
        async fn a_lock_without_a_list_is_orphaned() {
            let fx = fx();
            fx.add(&["github.com"]);
            assert!(user_hosts::remove(&fx.list, "github.com").unwrap());
            let report = fx.kind().await;
            assert_eq!(report.items, 1);
            assert_eq!(report.state, "orphaned");
            let lock = by_name(&report, user_hosts::LOCK_NAME);
            assert_eq!(lock.state, "orphaned");
            assert!(
                lock.detail.as_deref().unwrap().contains("no host list"),
                "{:?}",
                lock.detail
            );
        }

        #[tokio::test]
        async fn nothing_stored_is_absent() {
            let fx = fx();
            let report = fx.kind().await;
            assert_eq!((report.items, report.state.as_str()), (0, "absent"));
            // The folder does not even exist; the listing creates nothing.
            assert!(!fx.folder.exists());
        }

        #[tokio::test]
        async fn without_a_configuration_folder_the_kind_says_so() {
            let loc = Locations::default();
            let report = collect_all(&loc, Some(DataKind::NetworkHosts))
                .await
                .remove(0);
            assert_eq!(report.items, 0);
            assert!(report.path.is_none());
            let note = report.note.as_deref().unwrap();
            assert!(note.contains("no absolute configuration folder"), "{note}");
            // Purging it has nothing to remove and fails nothing.
            let purged = run_purge(&loc, DataKind::NetworkHosts, &orphaned(), false, false)
                .await
                .unwrap();
            assert!(purged.entries.is_empty() && purged.errors.is_empty());
        }

        #[tokio::test]
        async fn an_invalid_list_is_listed_with_its_reason_and_never_rewritten() {
            let fx = fx();
            fx.add(&["github.com"]);
            let bad = br#"{"version": 9, "grants": [], "token": "secret-x"}"#;
            fs::write(&fx.list, bad).unwrap();
            let report = fx.kind().await;
            let list = by_name(&report, user_hosts::FILE_NAME);
            assert_eq!(list.state, "invalid");
            let detail = list.detail.as_deref().unwrap();
            // The state and where to read the reason; the reason itself can quote entries.
            assert!(detail.contains("ww sandbox net list"), "{detail}");
            assert!(!serde_json::to_string(&report).unwrap().contains("secret-x"));
            assert!(!detail.contains("version 9"), "{detail}");
            assert_eq!(
                fs::read(&fx.list).unwrap(),
                bad,
                "listing never rewrites it"
            );
            assert_eq!(report.state, "1 invalid", "the lock file is listed too");
        }

        /// F5: a list with a host-like entry that is not an exact host (the reason of the list
        /// reader quotes it) never reaches the listing, in text or in JSON.
        #[tokio::test]
        async fn an_invalid_list_never_shows_its_entries_in_the_listing() {
            let fx = fx();
            fx.add(&["github.com"]);
            let bad = br#"{"version":1,"grants":[{"tool":"net.proxy","version":"1","resource":"https://evil.example","arguments_hash":null,"expires_at_ms":null,"preapproved":true}]}"#;
            fs::write(&fx.list, bad).unwrap();
            // The reader itself does quote it (this is what the listing must not print).
            let reader_reason =
                match crate::cli_sandbox_net::HostListView::read(Some(fx.list.clone())).state {
                    crate::cli_sandbox_net::HostListState::Invalid(reason) => reason,
                    other => panic!("unexpected state {other:?}"),
                };
            assert!(reader_reason.contains("evil.example"), "{reader_reason}");
            let report = fx.kind().await;
            let list = by_name(&report, user_hosts::FILE_NAME);
            assert_eq!(list.state, "invalid");
            let json = serde_json::to_string(&report).unwrap();
            assert!(!json.contains("evil.example"), "{json}");
            // The text listing prints the state, the path, the detail and the note only.
            for entry in &report.entries {
                let detail = entry.detail.as_deref().unwrap_or("");
                assert!(!detail.contains("evil.example"), "{detail}");
            }
            let note = report.note.as_deref().unwrap_or("");
            assert!(!note.contains("evil.example"), "{note}");
            assert_eq!(
                fs::read(&fx.list).unwrap(),
                bad,
                "listing never rewrites it"
            );
            assert_eq!(report.state, "1 invalid", "the lock file is listed too");
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn an_untrusted_list_is_listed_as_untrusted() {
            use std::os::unix::fs::PermissionsExt;
            let fx = fx();
            fx.add(&["github.com"]);
            fs::set_permissions(&fx.list, fs::Permissions::from_mode(0o666)).unwrap();
            let report = fx.kind().await;
            let list = by_name(&report, user_hosts::FILE_NAME);
            assert_eq!(list.state, "untrusted");
            assert!(
                list.detail
                    .as_deref()
                    .unwrap()
                    .contains("network-hosts.json")
            );
        }

        #[tokio::test]
        async fn the_dry_run_lists_exactly_what_the_real_purge_removes_and_removes_nothing() {
            let fx = fx();
            fx.add(&["github.com"]);
            fs::write(fx.tmp(), "x").unwrap();
            let dry = fx
                .purge(DataKind::NetworkHosts, &all(), true, true)
                .await
                .unwrap();
            assert!(dry.dry_run && dry.removed.is_empty() && dry.errors.is_empty());
            assert!(fx.list.exists() && fx.lock().exists() && fx.tmp().exists());
            let actions: Vec<(String, String)> = dry
                .entries
                .iter()
                .map(|o| {
                    (
                        o.item
                            .path
                            .file_name()
                            .unwrap()
                            .to_string_lossy()
                            .into_owned(),
                        o.action.clone(),
                    )
                })
                .collect();
            assert_eq!(actions.len(), 3, "{actions:?}");
            assert!(
                actions.iter().all(|(_, a)| a == "would remove"),
                "{actions:?}"
            );
            let real = fx
                .purge(DataKind::NetworkHosts, &all(), true, false)
                .await
                .unwrap();
            assert!(real.errors.is_empty(), "{:?}", real.errors);
            let mut removed: Vec<String> = real
                .removed
                .iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect();
            let mut planned: Vec<String> = actions.into_iter().map(|(n, _)| n).collect();
            removed.sort();
            planned.sort();
            assert_eq!(removed, planned, "the dry run named what the purge removed");
            assert!(!fx.list.exists() && !fx.lock().exists() && !fx.tmp().exists());
            // The folder this tool created is tidied once it is empty.
            assert!(!fx.folder.exists());
        }

        #[tokio::test]
        async fn the_dry_run_keeps_the_lock_of_a_list_that_stays() {
            let fx = fx();
            fx.add(&["github.com"]);
            // `--all` without `--include-config` is refused (the same error as `access`).
            let error = fx
                .purge(DataKind::NetworkHosts, &all(), false, true)
                .await
                .err()
                .unwrap();
            assert_eq!(error.code, "data_include_config");
            assert!(error.message.contains("network-hosts"), "{}", error.message);
            assert!(
                error.message.contains("--include-config"),
                "{}",
                error.message
            );
            // `--orphaned` needs no confirmation and keeps the lock of a list that exists.
            let dry = fx
                .purge(DataKind::NetworkHosts, &orphaned(), false, true)
                .await
                .unwrap();
            assert!(
                dry.entries.is_empty(),
                "no orphan, no stray file: {:?}",
                dry.entries.len()
            );
            assert!(fx.list.exists() && fx.lock().exists());
        }

        #[tokio::test]
        async fn the_list_needs_include_config_and_kind_all_keeps_it() {
            let fx = fx();
            fx.add(&["github.com"]);
            fs::write(fx.tmp(), "x").unwrap();
            let error = fx
                .purge(DataKind::NetworkHosts, &all(), false, false)
                .await
                .err()
                .unwrap();
            assert_eq!(error.code, "data_include_config");
            assert!(fx.list.exists() && fx.tmp().exists(), "nothing was deleted");
            // `--kind all --all`: the list and its lock stay, the stray file goes, and it is said.
            let report = fx.purge(DataKind::All, &all(), false, false).await.unwrap();
            assert!(fx.list.exists() && fx.lock().exists());
            assert!(!fx.tmp().exists());
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|s| s.starts_with("network-hosts:") && s.contains("--include-config")),
                "{:?}",
                report.skipped
            );
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            assert_eq!(user_hosts::load(&fx.list).grants().len(), 1);
            // With the confirmation `--kind all --all` removes everything.
            let report = fx.purge(DataKind::All, &all(), true, false).await.unwrap();
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            assert!(!fx.list.exists() && !fx.lock().exists());
        }

        #[tokio::test]
        async fn orphaned_removes_the_lock_without_a_list_and_the_temporary_files() {
            let fx = fx();
            fx.add(&["github.com"]);
            assert!(user_hosts::remove(&fx.list, "github.com").unwrap());
            fs::write(fx.tmp(), "x").unwrap();
            let dry = fx
                .purge(DataKind::NetworkHosts, &orphaned(), false, true)
                .await
                .unwrap();
            assert_eq!(dry.entries.len(), 2);
            assert!(fx.lock().exists() && fx.tmp().exists());
            let real = fx
                .purge(DataKind::NetworkHosts, &orphaned(), false, false)
                .await
                .unwrap();
            assert!(real.errors.is_empty(), "{:?}", real.errors);
            assert!(!fx.lock().exists() && !fx.tmp().exists());
            // A second run finds nothing.
            let again = fx
                .purge(DataKind::NetworkHosts, &orphaned(), false, false)
                .await
                .unwrap();
            assert!(again.entries.is_empty());
        }

        #[tokio::test]
        async fn orphaned_never_touches_a_list_or_the_lock_of_a_list() {
            let fx = fx();
            fx.add(&["github.com"]);
            fs::write(fx.tmp(), "x").unwrap();
            let real = fx
                .purge(DataKind::NetworkHosts, &orphaned(), false, false)
                .await
                .unwrap();
            assert!(real.errors.is_empty(), "{:?}", real.errors);
            assert!(fx.list.exists() && fx.lock().exists());
            assert!(!fx.tmp().exists());
            assert_eq!(user_hosts::load(&fx.list).grants().len(), 1);
        }

        #[tokio::test]
        async fn an_id_selects_one_entry_and_the_list_still_needs_the_confirmation() {
            let fx = fx();
            fx.add(&["github.com"]);
            fs::write(fx.tmp(), "x").unwrap();
            let report = fx.kind().await;
            let id_of = |name: &str| by_name(&report, name).id.clone();
            let select = |id: String| Selector {
                id: Some(id),
                all: false,
                expired: false,
                orphaned: false,
            };
            let error = fx
                .purge(
                    DataKind::NetworkHosts,
                    &select(id_of(user_hosts::FILE_NAME)),
                    false,
                    false,
                )
                .await
                .err()
                .unwrap();
            assert_eq!(error.code, "data_include_config");
            assert!(fx.list.exists());
            fx.purge(
                DataKind::NetworkHosts,
                &select(id_of(TMP_NAME)),
                false,
                false,
            )
            .await
            .unwrap();
            assert!(!fx.tmp().exists() && fx.list.exists());
            // The lock of a list that exists is selectable but stays.
            let kept = fx
                .purge(
                    DataKind::NetworkHosts,
                    &select(id_of(user_hosts::LOCK_NAME)),
                    false,
                    false,
                )
                .await
                .unwrap();
            assert!(fx.lock().exists(), "{:?}", kept.entries.len());
            assert!(
                kept.entries[0].action.starts_with("kept:"),
                "{}",
                kept.entries[0].action
            );
            // And with the confirmation the list goes, then its lock.
            fx.purge(
                DataKind::NetworkHosts,
                &select(id_of(user_hosts::FILE_NAME)),
                true,
                false,
            )
            .await
            .unwrap();
            assert!(
                !fx.list.exists() && fx.lock().exists(),
                "the lock is deleted only when asked"
            );
        }

        /// The purge takes the list lock first: while another process holds it, nothing is
        /// deleted and every entry is reported as in use (`network_hosts_lock_timeout`).
        #[tokio::test]
        async fn a_held_lock_means_nothing_is_deleted_and_the_entries_are_in_use() {
            let fx = fx();
            fx.add(&["github.com"]);
            fs::write(fx.tmp(), "x").unwrap();
            let held = user_hosts::PurgeLock::acquire(&fx.list, Duration::from_secs(1)).unwrap();
            let report = fx
                .purge(DataKind::NetworkHosts, &all(), true, false)
                .await
                .unwrap();
            assert!(report.removed.is_empty());
            assert_eq!(report.entries.len(), 3);
            for outcome in &report.entries {
                assert!(
                    outcome.action.starts_with("protected: in use"),
                    "{}",
                    outcome.action
                );
                assert!(outcome.action.contains("network_hosts_lock_timeout"));
                assert!(outcome.item.protected.is_some());
            }
            assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
            assert!(report.errors[0].contains("in use"), "{:?}", report.errors);
            assert!(fx.list.exists() && fx.lock().exists() && fx.tmp().exists());
            // As part of `--kind all` it is skipped, not an error.
            let report = fx.purge(DataKind::All, &all(), true, false).await.unwrap();
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|s| s.starts_with("network-hosts:") && s.contains("in use")),
                "{:?}",
                report.skipped
            );
            assert!(fx.list.exists() && fx.tmp().exists());
            // The dry run does not take the lock.
            let dry = fx
                .purge(DataKind::NetworkHosts, &all(), true, true)
                .await
                .unwrap();
            assert!(dry.entries.iter().all(|o| o.action == "would remove"));
            drop(held);
            let report = fx
                .purge(DataKind::NetworkHosts, &all(), true, false)
                .await
                .unwrap();
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            assert!(!fx.list.exists() && !fx.lock().exists() && !fx.tmp().exists());
        }

        /// A list that is a link is not ours to delete: listed, protected, kept.
        #[cfg(unix)]
        #[tokio::test]
        async fn a_list_that_is_a_link_is_listed_but_never_deleted() {
            let fx = fx();
            fx.add(&["github.com"]);
            let target = fx.folder.join("target.json");
            fs::rename(&fx.list, &target).unwrap();
            std::os::unix::fs::symlink(&target, &fx.list).unwrap();
            let report = fx.kind().await;
            let list = by_name(&report, user_hosts::FILE_NAME);
            assert!(list.protected.is_some(), "{:?}", list.protected);
            assert_eq!(list.state, "untrusted");
            let result = fx
                .purge(DataKind::NetworkHosts, &all(), true, false)
                .await
                .unwrap();
            assert!(fx.list.exists() && target.exists(), "{:?}", result.errors);
            assert!(
                fx.lock().exists(),
                "the lock stays while something is at the list path"
            );
        }

        /// Smoke test, not the proof of the lock re-check (that is
        /// `two_writers_a_purge_of_the_lock_file_and_a_folder_tidier_never_lose_an_update` in
        /// `user_hosts`): one writer adds while `ww data purge --kind network-hosts --orphaned`
        /// runs in a loop and only ever deletes the lock file (and tidies the folder). With a
        /// single writer no read-modify-write can interleave, so the list and all its entries
        /// survive with or without the re-check. Only the end state is asserted.
        #[cfg(unix)]
        #[test]
        fn one_writer_and_a_purge_of_the_orphaned_lock_keep_the_list_and_its_entries() {
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::{Arc, Barrier};
            let fx = fx();
            fx.add(&["seed.example.com"]);
            assert!(user_hosts::remove(&fx.list, "seed.example.com").unwrap());
            let barrier = Arc::new(Barrier::new(2));
            // Set by a thread that panics, so the other stops; every thread is joined before
            // anything is asserted, while the temporary folder still exists (review net-5 M-2).
            let stop = Arc::new(AtomicBool::new(false));
            struct StopOnPanic(Arc<AtomicBool>);
            impl Drop for StopOnPanic {
                fn drop(&mut self) {
                    if std::thread::panicking() {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
            }
            let purger = {
                let (loc, barrier, stop) = (fx.loc.clone(), barrier.clone(), stop.clone());
                std::thread::spawn(move || {
                    let _guard = StopOnPanic(stop.clone());
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    barrier.wait();
                    for _ in 0..60 {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let result = runtime.block_on(run_purge(
                            &loc,
                            DataKind::NetworkHosts,
                            &orphaned(),
                            false,
                            false,
                        ));
                        // The lock is not fair: the writer may keep it for the whole wait. That
                        // is reported as in use, and nothing else may go wrong.
                        let report = result.unwrap();
                        assert!(
                            report.errors.iter().all(|e| e.contains("in use")),
                            "{:?}",
                            report.errors
                        );
                    }
                })
            };
            let adder = {
                let (list, barrier, stop) = (fx.list.clone(), barrier.clone(), stop.clone());
                std::thread::spawn(move || {
                    let _guard = StopOnPanic(stop.clone());
                    barrier.wait();
                    for i in 1..=40 {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let mut grant = grant_for(&format!("y{i}.example.com"));
                        grant.preapproved = true;
                        user_hosts::add(&list, &[grant]).unwrap();
                    }
                })
            };
            let results = [purger.join(), adder.join()];
            for result in results {
                result.unwrap();
            }
            assert_eq!(user_hosts::load(&fx.list).grants().len(), 40);
        }

        /// Review net-5 N-5: the dry run and the real purge say the same about a lock file that
        /// stays because a list stays.
        #[tokio::test]
        async fn a_lock_kept_for_a_list_has_one_text_in_the_dry_run_and_the_real_purge() {
            let fx = fx();
            fx.add(&["github.com"]);
            let report = fx.kind().await;
            let lock_id = by_name(&report, user_hosts::LOCK_NAME).id.clone();
            let select = || Selector {
                id: Some(lock_id.clone()),
                all: false,
                expired: false,
                orphaned: false,
            };
            let dry = fx
                .purge(DataKind::NetworkHosts, &select(), false, true)
                .await
                .unwrap();
            let real = fx
                .purge(DataKind::NetworkHosts, &select(), false, false)
                .await
                .unwrap();
            assert_eq!(dry.entries[0].action, real.entries[0].action);
            assert_eq!(
                real.entries[0].action,
                format!("kept: {}", user_hosts::KEPT_WITH_LIST)
            );
            assert!(fx.lock().exists());
        }

        /// Review net-5 N-4: the delete of the list and its temporary files goes through the
        /// retrying remover, after the checks of `remove_file_only` (never for a folder or a
        /// link). The Windows retry itself needs a Windows machine; this pins the wiring.
        #[test]
        fn the_purge_deletes_through_the_retrying_remover_after_the_checks() {
            let fx = fx();
            fx.add(&["github.com"]);
            let calls = std::cell::RefCell::new(Vec::new());
            let remover = |path: &Path| {
                calls.borrow_mut().push(path.to_owned());
                Ok(())
            };
            let root = fs::canonicalize(&fx.folder).unwrap();
            // A folder in the place of a file is refused before the remover runs.
            let folder = root.join("a-folder");
            fs::create_dir(&folder).unwrap();
            assert!(remove_file_only_with(&root, &folder, remover).is_err());
            assert!(calls.borrow().is_empty());
            // A plain file reaches the remover exactly once.
            let tmp = root.join(TMP_NAME);
            fs::write(&tmp, "x").unwrap();
            remove_file_only_with(&root, &tmp, remover).unwrap();
            assert_eq!(*calls.borrow(), [tmp]);
            // A link is refused before the remover runs.
            #[cfg(unix)]
            {
                let link = root.join("link.tmp");
                std::os::unix::fs::symlink(root.join(user_hosts::FILE_NAME), &link).unwrap();
                calls.borrow_mut().clear();
                assert!(remove_file_only_with(&root, &link, remover).is_err());
                assert!(calls.borrow().is_empty());
            }
            // The real remover treats a missing file as the raw `NotFound` the purge ignores.
            assert_eq!(
                user_hosts::remove_file_retrying(&root.join("nothing"))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
        }

        /// Review net-5 M-3: the listing reads the list the way `ww sandbox net list` does, from
        /// the configured path, so a link as the list's folder is judged by the same reader. The
        /// list's folder itself is the link (as in `%APPDATA%\werkworker` -> `D:\cfg`). On Unix
        /// both readers follow it (the list is loaded); on Windows the reader refuses the junction
        /// (untrusted), and so does the listing, which before the fix read the list through the
        /// canonical path and showed it as loaded. The Windows case runs on the Windows CI only.
        #[tokio::test]
        async fn a_list_behind_a_linked_folder_is_listed_with_the_state_the_reader_gives() {
            use crate::cli_sandbox_net::{HostListState, HostListView};
            let dir = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(dir.path()).unwrap();
            let real = base.join("real/werkworker");
            let real_list = real.join(user_hosts::FILE_NAME);
            let mut grant = grant_for("github.com");
            grant.preapproved = true;
            user_hosts::add(&real_list, &[grant]).unwrap();
            let linked = base.join("linked");
            #[cfg(unix)]
            std::os::unix::fs::symlink(&real, &linked).unwrap();
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let out = std::process::Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(&linked)
                    .arg(&real)
                    .creation_flags(0x0800_0000)
                    .output()
                    .unwrap();
                assert!(out.status.success());
            }
            let configured = linked.join(user_hosts::FILE_NAME);
            let loc = Locations {
                config_dir: Some(linked.clone()),
                network_hosts: Some(configured.clone()),
                ..Default::default()
            };
            let expected = match HostListView::read(Some(configured)).state {
                HostListState::Loaded(hosts) => {
                    ("present", format!("loaded with {} host", hosts.len()))
                }
                HostListState::Untrusted(reason) => ("untrusted", format!("untrusted: {reason}")),
                other => panic!("unexpected state {other:?}"),
            };
            let report = collect_all(&loc, Some(DataKind::NetworkHosts))
                .await
                .remove(0);
            let list = by_name(&report, user_hosts::FILE_NAME);
            assert_eq!(list.state, expected.0);
            assert!(
                list.detail.as_deref().unwrap().starts_with(&expected.1),
                "{:?} vs {}",
                list.detail,
                expected.1
            );
            // One rule on every platform (design D-H6): a link at the anchor makes the list
            // untrusted. On Unix the folder of the list used to be followed ("present").
            assert_eq!(list.state, "untrusted");
        }

        #[tokio::test]
        async fn legacy_files_say_they_name_hosts_that_are_not_used() {
            let dir = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(dir.path()).unwrap();
            let cfg = base.join("cfg/werkworker");
            let access = cfg.join("workspace-access");
            fs::create_dir_all(&access).unwrap();
            let grants = r#"{"workspace_identity":"w","grants":[{"tool":"net.proxy","resource":"github.com:443"},{"tool":"net.proxy","resource":"pypi.org:443"}]}"#;
            fs::write(access.join("net-v2-def.json"), grants).unwrap();
            fs::write(
                access.join("net-v2-one.json"),
                r#"{"workspace_identity":"w","grants":[{"tool":"net.proxy","resource":"github.com:443"}]}"#,
            )
            .unwrap();
            // A saved policy that still holds net.proxy entries: not read either.
            fs::write(
                access.join("v2-abc.json"),
                r#"{"workspace_identity":"w","policy":{"grants":[{"tool":"net.proxy","resource":"github.com:443"}],"remembered_grants":[]}}"#,
            )
            .unwrap();
            fs::write(
                access.join("v2-plain.json"),
                r#"{"workspace_identity":"w"}"#,
            )
            .unwrap();
            let loc = Locations {
                config_dir: Some(cfg),
                ..Default::default()
            };
            let reports = collect_all(&loc, None).await;
            let report = |kind: DataKind| reports.iter().find(|r| r.kind == kind).unwrap();
            let detail =
                |kind: DataKind, name: &str| by_name(report(kind), name).detail.clone().unwrap();
            let two = detail(DataKind::NetworkGrants, "net-v2-def.json");
            assert!(two.ends_with("· names 2 hosts, not used"), "{two}");
            let one = detail(DataKind::NetworkGrants, "net-v2-one.json");
            assert!(one.ends_with("· names 1 host, not used"), "{one}");
            assert!(!one.contains("approved"), "{one}");
            let access = detail(DataKind::Access, "v2-abc.json");
            assert!(
                access.ends_with("· holds 1 net.proxy entry, not read"),
                "{access}"
            );
            assert!(!access.contains("approved"), "{access}");
            let plain = detail(DataKind::Access, "v2-plain.json");
            assert!(
                !plain.contains("net.proxy") && !plain.contains("host"),
                "{plain}"
            );
        }
    }
}
