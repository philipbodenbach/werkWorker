//! `ww sandbox net allow|list|revoke|presets`: the hosts approved for every project.
//!
//! The approvals live in the user host list (`<config root>/werkworker/network-hosts.json`, see
//! `net_proxy::user_hosts`). It is found only through `user_hosts::default_path()`, never
//! through a workspace: none of these commands opens one or needs a folder identity, so they
//! behave the same on every platform and file system. There are two routes to a host:
//!
//! - `ww sandbox net allow --global <host>`: stored in the list, applies to every project and
//!   every `ww run`, `ww tui` and `ww resume` (and `ww rpc` with `--net-user-hosts`);
//! - `--net-allow <host>` / `--net-preset <name>` on `ww run`, `ww tui`, `ww resume` and
//!   `ww rpc`: this process only, nothing is stored.
//!
//! Saved per-project approvals (`--project`, `--session`) were removed; the two flags stay as
//! hidden options that fail with an explanation. A host is one exact `host:port` (default 443),
//! never a wildcard.
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use werk_worker::{
    net_proxy::{
        PRESETS, Preset,
        allowlist::{Host, TargetError, grant_for, parse_authority},
        user_hosts::{self, UserHosts},
    },
    policy::CapabilityGrant,
    *,
};

#[derive(Clone, Debug, Args)]
pub struct NetArgs {
    #[command(subcommand)]
    pub action: NetAction,
}

#[derive(Clone, Debug, Subcommand)]
pub enum NetAction {
    /// Approve one exact host for the sandbox's local proxy, for every project (default port 443;
    /// no wildcards). Needs `--global`; for one run only use `--net-allow` on `ww run` or `ww tui`.
    Allow {
        /// `host` or `host:port`, for example `github.com` or `files.pythonhosted.org`.
        #[arg(required_unless_present = "preset", conflicts_with = "preset")]
        host: Option<String>,
        /// Approve a suggested group of hosts instead (`rust`, `python`, `github`; see `presets`).
        #[arg(long)]
        preset: Option<String>,
        /// Approve for every project and every run, including repositories you do not trust.
        /// Stored in your user host list; you are asked to confirm every time.
        #[arg(long)]
        global: bool,
        /// Removed: saved per-project approvals no longer exist.
        #[arg(long, hide = true)]
        project: bool,
        /// Removed: saved per-project approvals no longer exist.
        #[arg(long, hide = true)]
        session: bool,
        /// Do not ask for confirmation (the text is still shown).
        #[arg(long)]
        yes: bool,
    },
    /// Show the suggested host groups (none is active until you approve it).
    Presets,
    /// Show the user host list: where it is and the hosts approved for every project.
    List,
    /// Withdraw the approval of one host from the user host list (needs `--global`).
    Revoke {
        host: String,
        /// Revoke from the user host list (the only list there is).
        #[arg(long)]
        global: bool,
    },
}

fn invalid(message: impl Into<String>) -> WorkerError {
    WorkerError::new("net_grant_invalid", message)
}

/// The suggested group of this name from the one table (`net_proxy::PRESETS`). Never active on
/// its own: `allow --global --preset` approves it after the list was shown and confirmed.
pub fn preset(name: &str) -> Result<&'static Preset> {
    let wanted = name.trim().to_ascii_lowercase();
    PRESETS.iter().find(|p| p.id == wanted).ok_or_else(|| {
        let shown: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .take(32)
            .collect();
        WorkerError::new(
            "net_preset_unknown",
            format!(
                "There is no preset named '{shown}'. Available: {}.",
                PRESETS.iter().map(|p| p.id).collect::<Vec<_>>().join(", ")
            ),
        )
    })
}

/// Text of `ww sandbox net presets`. The last line names the scope flag.
pub fn presets_text() -> String {
    let mut text = String::from(
        "Suggested host groups (none is active until you approve it; exact hosts, port 443, no wildcards):\n",
    );
    for p in PRESETS {
        text.push_str(&format!("  {:<8} {}\n", p.id, p.summary));
        text.push_str(&format!("           {}\n", p.hosts.join(", ")));
        text.push_str(&format!("           {}\n", p.note));
    }
    text.push_str(
        "Approve one for every project with: ww sandbox net allow --global --preset <name>   (for one run only: --net-preset <name> on ww run or ww tui)\n",
    );
    text
}

/// Canonical `host:port` text of a user-typed host, or a plain-text reason.
pub fn normalize(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.contains(['/', '*', ' ', '\\']) || raw.contains("://") {
        return Err(invalid(
            "Give a plain host such as github.com or github.com:443. URLs, paths and wildcards are not accepted; every host is approved exactly.",
        ));
    }
    let target = parse_authority(raw, 443).map_err(|reason| {
        invalid(match reason {
            TargetError::Empty => "The host is empty.",
            TargetError::Userinfo => "A host cannot carry a user name or password.",
            TargetError::NonAscii => {
                "Use the ASCII (punycode) form of the host name; Unicode names are not accepted."
            }
            TargetError::Invalid => "That is not a valid host name.",
        })
    })?;
    Ok(match &target.host {
        Host::Ip(ip) if ip.is_ipv6() => format!("[{ip}]:{}", target.port),
        host => format!("{}:{}", host.canonical(), target.port),
    })
}

// ---------------------------------------------------------------------------------------------
// The state of the user host list (shared by `list`, `ww sandbox doctor` and the TUI panel)
// ---------------------------------------------------------------------------------------------

/// How the process that shows the list uses it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ListUse {
    /// A command without a session: `ww sandbox doctor`, `ww sandbox net list`, the setup
    /// self-checks. The text names which processes read the list.
    #[default]
    NoSession,
    /// This session reads the list.
    Read,
    /// This session does not read the list; the text says why.
    NotRead(&'static str),
}

/// One approved host of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedHost {
    pub resource: String,
    pub expires_at_ms: Option<u64>,
}

/// What the list file is right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostListState {
    /// No absolute configuration folder: the list has no place and approves nothing.
    Unavailable,
    /// No file: nothing is approved for every project.
    Missing,
    Loaded(Vec<ListedHost>),
    /// The file or its folder failed a trust check, or cannot be read.
    Untrusted(String),
    /// The file does not parse, has an unknown version, or exceeds a limit.
    Invalid(String),
}

/// The resolved path of the list and its state. Never holds file content, only the reason a
/// check gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostListView {
    pub path: Option<PathBuf>,
    pub state: HostListState,
}

impl HostListView {
    /// Reads the list at `path` (`None`: unavailable). Blocks (file I/O).
    pub fn read(path: Option<PathBuf>) -> Self {
        let state = match &path {
            None => HostListState::Unavailable,
            Some(path) => match user_hosts::load(path) {
                UserHosts::Missing => HostListState::Missing,
                UserHosts::Loaded(grants) => HostListState::Loaded(
                    grants
                        .into_iter()
                        .map(|g| ListedHost {
                            resource: g.resource,
                            expires_at_ms: g.expires_at_ms,
                        })
                        .collect(),
                ),
                UserHosts::Untrusted(reason) => HostListState::Untrusted(reason),
                UserHosts::Invalid(reason) => HostListState::Invalid(reason),
            },
        };
        Self { path, state }
    }

    /// The list of this machine, found the one way every command finds it.
    pub fn read_default() -> Self {
        Self::read(user_hosts::default_path())
    }

    /// The code with which the processes that read the list (`ww run`, `ww tui`, `ww resume`,
    /// `ww rpc --net-user-hosts`, unless their `--grants` file denies `net.proxy`) refuse every
    /// sandboxed process start while the list is in this state (design D12), if any. Other
    /// processes do not read the list and refuse nothing because of it.
    pub fn refusal_code(&self) -> Option<&'static str> {
        match self.state {
            HostListState::Untrusted(_) => Some("network_hosts_untrusted"),
            HostListState::Invalid(_) => Some("network_hosts_invalid"),
            _ => None,
        }
    }

    /// Why the list cannot be used, with the path.
    pub fn problem(&self) -> Option<&str> {
        match &self.state {
            HostListState::Untrusted(reason) | HostListState::Invalid(reason) => Some(reason),
            _ => None,
        }
    }

    pub fn state_name(&self) -> &'static str {
        match self.state {
            HostListState::Unavailable => "unavailable",
            HostListState::Missing => "missing",
            HostListState::Loaded(_) => "loaded",
            HostListState::Untrusted(_) => "untrusted",
            HostListState::Invalid(_) => "invalid",
        }
    }

    /// Plain text, every line indented by two spaces: the path, the state, and for a list that
    /// cannot be used the consequence (who refuses, see [`ListUse`]) and the fix. A session that
    /// does not read the list says so in every state.
    pub fn text(&self, now_ms: u64, list_use: ListUse) -> String {
        let mut out = String::new();
        match &self.path {
            Some(path) => out.push_str(&format!("  User host list: {}\n", path.display())),
            None => out
                .push_str("  User host list: no place for it (no absolute configuration folder)\n"),
        }
        match &self.state {
            HostListState::Unavailable => out.push_str(&format!(
                "  State: unavailable. {} No host is approved for every project.\n",
                NO_ROOT
            )),
            HostListState::Missing => out.push_str(
                "  State: missing (never created, or the last host was revoked). No host is approved for every project.\n",
            ),
            HostListState::Loaded(hosts) if hosts.is_empty() => out.push_str(
                "  State: loaded, no host is approved for every project.\n",
            ),
            HostListState::Loaded(hosts) => {
                out.push_str(&format!(
                    "  State: loaded, {} {} approved for every project (exact names, through the local proxy):\n",
                    hosts.len(),
                    if hosts.len() == 1 { "host" } else { "hosts" }
                ));
                for host in hosts {
                    out.push_str(&format!("    {}\n", describe(host, now_ms)));
                }
            }
            HostListState::Untrusted(reason) => {
                out.push_str(&format!("  State: NOT USABLE, untrusted: {reason}\n"));
            }
            HostListState::Invalid(reason) => {
                out.push_str(&format!("  State: NOT USABLE, invalid: {reason}\n"));
            }
        }
        if let ListUse::NotRead(why) = list_use {
            out.push_str(&format!(
                "  This session does not read the list ({why}): it neither adds hosts nor refuses process starts here.\n"
            ));
        }
        match &self.state {
            HostListState::Untrusted(_) => {
                out.push_str(&refusal_text(
                    "network_hosts_untrusted",
                    FIX_UNTRUSTED,
                    list_use,
                ));
            }
            HostListState::Invalid(_) => {
                out.push_str(&refusal_text(
                    "network_hosts_invalid",
                    FIX_INVALID,
                    list_use,
                ));
            }
            _ => {}
        }
        out
    }

    /// The machine-readable form (doctor `--json`): the path, the state, the hosts or the
    /// reason, and whether the processes that read the list refuse sandboxed process starts.
    pub fn json(&self) -> Value {
        let mut value = json!({
            "path": self.path.as_ref().map(|p| p.display().to_string()),
            "state": self.state_name(),
            // True when processes that read the list (`ww run`, `ww tui`, `ww resume`,
            // `ww rpc --net-user-hosts`, unless their `--grants` file denies `net.proxy`)
            // refuse every sandboxed start (design D12). `ww sandbox doctor` itself reads
            // nothing and refuses nothing.
            "readers_refuse_sandboxed_starts": self.refusal_code().is_some(),
            "refusal_code": self.refusal_code(),
            "routes": {
                "this_run": "ww run --net-allow <host> | ww tui --net-allow <host> (also --net-preset <name>)",
                "every_project": "ww sandbox net allow --global <host>",
            },
        });
        match &self.state {
            HostListState::Loaded(hosts) => {
                value["hosts"] = json!(
                    hosts
                        .iter()
                        .map(|h| json!({"resource": h.resource, "expires_at_ms": h.expires_at_ms}))
                        .collect::<Vec<_>>()
                );
            }
            HostListState::Untrusted(reason) | HostListState::Invalid(reason) => {
                value["reason"] = json!(reason);
                value["fix"] = json!(if matches!(self.state, HostListState::Untrusted(_)) {
                    FIX_UNTRUSTED
                } else {
                    FIX_INVALID
                });
            }
            _ => {}
        }
        value
    }
}

/// What to do when there is no absolute configuration folder; one text for every place that
/// reports that state (`allow`, `revoke`, `list`, `--net-user-hosts`).
pub(crate) const NO_ROOT: &str = if cfg!(windows) {
    "Set APPDATA to an absolute path."
} else {
    "Set XDG_CONFIG_HOME or HOME to an absolute path."
};

const FIX_UNTRUSTED: &str = "Make the file and its folder yours and writable only by you, and not a link (on macOS and Linux for example `chmod 600` on the file and `chmod 700` on the folder; on Windows the owner must be you and nobody else may have write access), or delete the file (and its lock file) and approve again with `ww sandbox net allow --global <host>`.";
const FIX_INVALID: &str = "Correct the file by hand, or delete it and approve again with `ww sandbox net allow --global <host>`. It is never rewritten while it is invalid.";

/// Who refuses a sandboxed process start while the list is unusable, and the fix. Only the
/// processes that read the list refuse (design D12); the text says which.
fn refusal_text(code: &str, fix: &str, list_use: ListUse) -> String {
    let consequence = match list_use {
        ListUse::NoSession => format!(
            "  While the list is in this state, `ww run`, `ww tui`, `ww resume` and `ww rpc --net-user-hosts` refuse every sandboxed process start ({code}), even one that needs no network; a process whose --grants file denies net.proxy does not read the list. No host from this list is used.\n"
        ),
        ListUse::Read => format!(
            "  While the list is in this state, this session refuses every sandboxed process start ({code}), even one that needs no network. No host from this list is used.\n"
        ),
        ListUse::NotRead(_) => format!(
            "  Processes that read it (`ww run`, `ww tui`, `ww resume`, `ww rpc --net-user-hosts`) refuse every sandboxed process start ({code}) while it is in this state.\n"
        ),
    };
    format!("{consequence}  Fix: {fix}\n")
}

/// One approved host with its expiry.
fn describe(host: &ListedHost, now: u64) -> String {
    match host.expires_at_ms {
        None => format!("{}  until revoked", host.resource),
        Some(t) => format!(
            "{}  expires in {}",
            host.resource,
            crate::cli_sandbox::human_ms(t.saturating_sub(now) / 60_000 * 60_000)
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

/// What `allow --global` is about to approve.
struct Approval {
    /// Canonical `host:port` of every host.
    resources: Vec<String>,
    /// "github.com:443" or "the 'rust' preset".
    label: String,
    /// Plain-text limits of a preset.
    note: Option<&'static str>,
}

fn approval_of(host: Option<&str>, chosen: Option<&str>) -> Result<Approval> {
    if let Some(name) = chosen {
        let p = preset(name)?;
        let resources = p
            .hosts
            .iter()
            .map(|h| normalize(h))
            .collect::<Result<Vec<_>>>()?;
        return Ok(Approval {
            resources,
            label: format!("the '{}' preset", p.id),
            note: Some(p.note),
        });
    }
    let resource = normalize(host.unwrap_or_default())?;
    Ok(Approval {
        label: resource.clone(),
        resources: vec![resource],
        note: None,
    })
}

/// What is shown before anything is written to the user host list: the hosts, the file, the
/// scope and what the approval allows. `--yes` shows it too.
pub fn global_prompt(
    approval_hosts: &[String],
    label: &str,
    note: Option<&str>,
    path: &Path,
) -> String {
    let mut text =
        format!("Approving {label} for EVERY project. Hosts (exact names, no wildcards):\n");
    for host in approval_hosts {
        text.push_str(&format!("  {host}\n"));
    }
    text.push_str(&format!("User host list: {}\n", path.display()));
    text.push_str("Scope: applies to every project and every `ww run`, `ww tui` and `ww resume` (and `ww rpc` with `--net-user-hosts`), including repositories you do not trust.\n");
    text.push_str("Programs in the sandbox can send data to every approved host, not only download from it. The tunnel is CONNECT only, so the proxy never sees the content.\n");
    if let Some(note) = note {
        text.push_str(note);
        text.push('\n');
    }
    text
}

/// Only an explicit yes approves.
fn answered_yes(input: &mut dyn BufRead) -> Result<bool> {
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn scope_required(message: impl Into<String>) -> WorkerError {
    WorkerError::new("net_scope_required", message)
}

const ROUTES_LONG: &str = "For every project and every run: `ww sandbox net allow --global <host>` (stored in your user host list; you confirm every time). For this run only: `ww run --net-allow <host>` or `ww tui --net-allow <host>` (nothing is stored).";

fn unavailable() -> WorkerError {
    WorkerError::new(
        "network_hosts_unavailable",
        format!(
            "The user host list has no place: no absolute configuration folder was found. {NO_ROOT} Nothing was changed."
        ),
    )
}

/// The list file of this machine, or the plain error when there is no place for it.
fn require(path: Option<&Path>) -> Result<&Path> {
    path.ok_or_else(unavailable)
}

/// Why the sandbox this machine's saved profile selects cannot serve approved hosts, or `None`
/// when it can (design 3.8, D13, D7-12). The same answer on every platform for the same
/// situation: it asks `Sandbox::network_support` of the sandbox built from the saved host
/// configuration, which on the Windows tree reads the provisioning manifest as the hint
/// always did. The engine check after admission stays the authority.
fn support_problem() -> Option<WorkerError> {
    // Documented exception to "never treat an inspection failure as no file" (design F-3,
    // D-H9): this is a hint shown to the user, not authority. A host file that fails a check
    // gives the default sandbox here, and the engine check after admission (which loads the
    // file loudly at the start) decides.
    let config = werk_worker::native_host_config::load_default()
        .ok()
        .flatten();
    let (native, limits) =
        werk_worker::native_host_config::sandbox_parts(config.as_ref(), None, None);
    let sandbox = werk_worker::runtime::Sandbox {
        native,
        limits,
        ..Default::default()
    };
    sandbox.network_support().err()
}

/// The one hint of `net allow --global` and `net list` when the sandbox cannot serve hosts.
fn support_hint(problem: &WorkerError) -> String {
    format!(
        "Note: a process that uses approved hosts refuses every sandboxed start with this sandbox. {}",
        problem.message
    )
}

/// Runs the command on the real terminal and the user host list of this machine.
pub fn run(args: &NetArgs) -> Result<()> {
    let path = user_hosts::default_path();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    // The question goes to stdout and the answer comes from stdin: it is asked only when the
    // user can see the one and give the other.
    let interactive =
        std::io::IsTerminal::is_terminal(&stdin) && std::io::IsTerminal::is_terminal(&stdout);
    let config_dir = crate::cli_data::default_config_dir();
    // Only the commands that end with the hint look at the sandbox.
    let support = matches!(
        &args.action,
        NetAction::Allow { global: true, .. } | NetAction::List
    )
    .then(support_problem)
    .flatten();
    execute(
        &args.action,
        path.as_deref(),
        config_dir.as_deref(),
        interactive,
        support.as_ref(),
        &mut stdin.lock(),
        &mut stdout.lock(),
    )
}

/// The commands, with the list path, the configuration folder (where `ww data` finds the
/// files of older versions), the terminal and the streams injected (tests use them). `path` is
/// `None` when there is no absolute configuration folder. `support` is why the sandbox cannot
/// serve approved hosts (`None`: it can, or it was not asked): `allow --global` and `list` end
/// with a hint then.
fn execute(
    action: &NetAction,
    path: Option<&Path>,
    config_dir: Option<&Path>,
    interactive: bool,
    support: Option<&WorkerError>,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<()> {
    match action {
        NetAction::Presets => write!(out, "{}", presets_text())?,
        NetAction::Allow {
            host,
            preset: chosen,
            global,
            project,
            session,
            yes,
        } => {
            if *project || *session {
                return Err(scope_required(format!(
                    "--project and --session were removed: saved per-project approvals no longer exist, so no folder, repository or identity can grant a host any more. {ROUTES_LONG} Approvals saved earlier are not read; `ww data list --kind network-grants` shows the old files and `ww data purge --kind network-grants --all` removes them."
                )));
            }
            if !*global {
                return Err(scope_required(format!(
                    "`ww sandbox net allow` needs a scope: a habitual command must never become a global approval. {ROUTES_LONG}"
                )));
            }
            let approval = approval_of(host.as_deref(), chosen.as_deref())?;
            let path = require(path)?;
            // Refuse an unusable list before anything is asked (read-only, no lock); the
            // authoritative check under the lock stays in `add`.
            user_hosts::check_usable(path)?;
            let prompt = global_prompt(&approval.resources, &approval.label, approval.note, path);
            if *yes {
                writeln!(out, "{prompt}")?;
            } else if !interactive {
                return Err(WorkerError::new(
                    "invalid_arguments",
                    "No terminal to ask for confirmation (standard input and output must both be a terminal), so nothing was approved. Pass --yes to approve without asking.",
                ));
            } else {
                write!(out, "{prompt}\nApprove for every project? [y/N] ")?;
                out.flush()?;
                if !answered_yes(input)? {
                    writeln!(out, "Nothing was approved.")?;
                    return Ok(());
                }
            }
            // The list lock is taken inside `add`, after the confirmation.
            let grants: Vec<CapabilityGrant> = approval
                .resources
                .iter()
                .map(|resource| {
                    let mut grant = grant_for(resource);
                    grant.preapproved = true;
                    grant
                })
                .collect();
            user_hosts::add(path, &grants)?;
            writeln!(
                out,
                "Approved {} for every project, until you revoke it (`ww sandbox net revoke --global <host>`).",
                approval.label
            )?;
            writeln!(
                out,
                "Programs reach it only through the sandbox's local proxy, and only that exact host. Runs that already started keep the hosts they started with."
            )?;
            if let Some(problem) = support {
                writeln!(out, "{}", support_hint(problem))?;
            }
        }
        NetAction::List => {
            let view = HostListView::read(path.map(Path::to_path_buf));
            write!(
                out,
                "Hosts approved for every project:\n{}",
                view.text(now_ms(), ListUse::NoSession)
            )?;
            let legacy = crate::cli_data::legacy_network_grant_files(config_dir).len();
            if legacy > 0 {
                writeln!(
                    out,
                    "  {legacy} saved per-project approval {} of an older version {} no longer read (per-project approvals were removed). `ww data list --kind network-grants` shows them; `ww data purge --kind network-grants --all` removes them.",
                    if legacy == 1 { "file" } else { "files" },
                    if legacy == 1 { "is" } else { "are" },
                )?;
            }
            writeln!(
                out,
                "Hosts of one run (--net-allow, --net-preset) are not listed: they live only as long as that process."
            )?;
            if let Some(problem) = support {
                writeln!(out, "{}", support_hint(problem))?;
            }
        }
        NetAction::Revoke { host, global } => {
            if !*global {
                return Err(scope_required(
                    "`ww sandbox net revoke` needs `--global`: saved per-project approvals no longer exist, so the only list to revoke from is the user host list: `ww sandbox net revoke --global <host>`. Hosts given with `--net-allow` or `--net-preset` end with their process and need no revoke.",
                ));
            }
            let resource = normalize(host)?;
            let path = require(path)?;
            if user_hosts::remove(path, &resource)? {
                writeln!(
                    out,
                    "Revoked {resource}. It applies from the next tool call; runs that already started keep the hosts they started with."
                )?;
                if !path.exists() {
                    writeln!(
                        out,
                        "No host is approved for every project any more; the list file was deleted. Its lock file stays; `ww data purge --kind network-hosts --orphaned` removes it."
                    )?;
                }
            } else {
                writeln!(out, "{resource} was not approved for every project.")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn list_in(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("werkworker").join(user_hosts::FILE_NAME)
    }

    /// Runs one action on a list path; returns the output text or the error.
    fn exec(
        action: &NetAction,
        path: Option<&Path>,
        interactive: bool,
        input: &str,
    ) -> (Result<()>, String) {
        exec_in(action, path, None, interactive, input)
    }

    /// [`exec`] with the configuration folder that holds the files of older versions.
    fn exec_in(
        action: &NetAction,
        path: Option<&Path>,
        config_dir: Option<&Path>,
        interactive: bool,
        input: &str,
    ) -> (Result<()>, String) {
        let mut out = Vec::new();
        let result = execute(
            action,
            path,
            config_dir,
            interactive,
            None,
            &mut input.as_bytes(),
            &mut out,
        );
        (result, String::from_utf8(out).unwrap())
    }

    /// The hint when the sandbox cannot serve approved hosts (design 3.8, D7-12): the same
    /// words on every platform, after `allow --global` and after `list`, and absent when the
    /// sandbox can serve them.
    #[test]
    fn a_sandbox_that_cannot_serve_hosts_adds_one_hint_to_allow_and_list() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("network-hosts.json");
        // Only the message of the problem is shown; the fixture needs no network code.
        let problem = WorkerError::new("sandbox_unavailable", "FIX TEXT");
        for (action, input) in [
            (allow("example.com", true, true), ""),
            (NetAction::List, ""),
        ] {
            let mut with = Vec::new();
            execute(
                &action,
                Some(&list),
                None,
                false,
                Some(&problem),
                &mut input.as_bytes(),
                &mut with,
            )
            .unwrap();
            let with = String::from_utf8(with).unwrap();
            assert_eq!(
                with.matches("Note: a process that uses approved hosts")
                    .count(),
                1
            );
            assert!(with.contains("FIX TEXT"), "{with}");
            let (result, without) = exec(&action, Some(&list), false, input);
            result.unwrap();
            assert!(
                !without.contains("Note: a process that uses approved hosts"),
                "{without}"
            );
        }
    }

    fn allow(host: &str, global: bool, yes: bool) -> NetAction {
        NetAction::Allow {
            host: Some(host.into()),
            preset: None,
            global,
            project: false,
            session: false,
            yes,
        }
    }

    fn allow_preset(name: &str) -> NetAction {
        NetAction::Allow {
            host: None,
            preset: Some(name.into()),
            global: true,
            project: false,
            session: false,
            yes: false,
        }
    }

    fn revoke(host: &str, global: bool) -> NetAction {
        NetAction::Revoke {
            host: host.into(),
            global,
        }
    }

    fn resources(path: &Path) -> Vec<String> {
        user_hosts::load(path)
            .grants()
            .iter()
            .map(|g| g.resource.clone())
            .collect()
    }

    #[test]
    fn hosts_are_normalized_to_exact_host_and_port() {
        assert_eq!(normalize("GitHub.com").unwrap(), "github.com:443");
        assert_eq!(normalize(" github.com:8443 ").unwrap(), "github.com:8443");
        assert_eq!(
            normalize("files.pythonhosted.org.").unwrap(),
            "files.pythonhosted.org:443"
        );
        assert_eq!(normalize("[::1]:443").unwrap(), "[::1]:443");
        for bad in [
            "",
            "https://github.com",
            "github.com/path",
            "*.github.com",
            "user@github.com",
            "git hub.com",
            "bücher.example",
            "-bad-.example",
            "github.com:0",
            "github.com:99999",
        ] {
            let error = normalize(bad).unwrap_err();
            assert_eq!(error.code, "net_grant_invalid", "{bad}");
        }
    }

    #[test]
    fn presets_expand_to_exact_hosts_on_port_443_and_nothing_else() {
        let hosts = |name: &str| approval_of(None, Some(name)).unwrap().resources;
        // D9: the API host `crates.io` (it accepts `cargo publish`) is not in the group.
        assert_eq!(
            hosts("rust"),
            ["index.crates.io:443", "static.crates.io:443"]
        );
        assert_eq!(
            hosts("python"),
            ["pypi.org:443", "files.pythonhosted.org:443"]
        );
        assert_eq!(
            hosts("github"),
            [
                "github.com:443",
                "codeload.github.com:443",
                "objects.githubusercontent.com:443"
            ]
        );
        for p in PRESETS {
            assert!(p.hosts.iter().all(|h| !h.contains('*') && !h.contains(':')));
            assert!(
                !p.hosts.is_empty() && p.hosts.len() <= 3,
                "{}: presets stay small",
                p.id
            );
        }
        assert_eq!(preset("Rust").unwrap().id, "rust");
        // One table: the CLI lookup is the library's entry (there is no second definition).
        for p in PRESETS {
            let found = preset(p.id).unwrap();
            let library = net_proxy::preset(p.id).unwrap();
            assert_eq!(found.id, library.id);
            assert_eq!(found.hosts, library.hosts);
            assert_eq!(found.summary, library.summary);
            assert_eq!(found.note, library.note);
        }
        let error = preset("everything").unwrap_err();
        assert_eq!(error.code, "net_preset_unknown");
        assert!(error.message.contains("rust") && error.message.contains("github"));
    }

    #[test]
    fn the_listing_of_presets_ends_with_the_global_route() {
        let listing = presets_text();
        assert!(
            listing.contains("rust") && listing.contains("python") && listing.contains("github")
        );
        let last = listing.lines().last().unwrap();
        assert!(
            last.contains("ww sandbox net allow --global --preset <name>"),
            "{last}"
        );
        assert!(last.contains("--net-preset <name>"), "{last}");
        // `presets` needs no list, no terminal, no workspace.
        let (result, out) = exec(&NetAction::Presets, None, false, "");
        result.unwrap();
        assert_eq!(out, listing);
    }

    #[test]
    fn only_an_explicit_yes_approves() {
        for yes in ["y", "YES\n", " yes \n"] {
            assert!(answered_yes(&mut yes.as_bytes()).unwrap(), "{yes:?}");
        }
        for no in ["", "n\n", "no", "yess", "\n"] {
            assert!(!answered_yes(&mut no.as_bytes()).unwrap(), "{no:?}");
        }
    }

    #[test]
    fn allow_without_global_is_refused_with_both_routes_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        for yes in [false, true] {
            let (result, out) = exec(&allow("github.com", false, yes), Some(&path), true, "y\n");
            let error = result.unwrap_err();
            assert_eq!(error.code, "net_scope_required");
            for route in [
                "ww sandbox net allow --global <host>",
                "ww run --net-allow <host>",
                "ww tui --net-allow <host>",
            ] {
                assert!(error.message.contains(route), "{route}: {}", error.message);
            }
            assert!(out.is_empty(), "{out}");
        }
        assert!(!path.exists());
        assert!(!path.parent().unwrap().exists(), "not even the folder");
        // The same for a preset.
        let (result, _) = exec(
            &NetAction::Allow {
                host: None,
                preset: Some("rust".into()),
                global: false,
                project: false,
                session: false,
                yes: true,
            },
            Some(&path),
            true,
            "",
        );
        assert_eq!(result.unwrap_err().code, "net_scope_required");
        assert!(!path.exists());
    }

    #[test]
    fn the_hidden_project_and_session_flags_explain_and_write_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        for (project, session) in [(true, false), (false, true), (true, true)] {
            for global in [false, true] {
                let action = NetAction::Allow {
                    host: Some("github.com".into()),
                    preset: None,
                    global,
                    project,
                    session,
                    yes: true,
                };
                let (result, out) = exec(&action, Some(&path), true, "y\n");
                let error = result.unwrap_err();
                assert_eq!(error.code, "net_scope_required");
                assert!(error.message.contains("removed"), "{}", error.message);
                assert!(error.message.contains("--global"), "{}", error.message);
                assert!(error.message.contains("--net-allow"), "{}", error.message);
                assert!(out.is_empty());
            }
        }
        assert!(!path.exists());
    }

    #[test]
    fn the_flags_are_hidden_in_the_help_and_parse() {
        use clap::CommandFactory;
        #[derive(clap::Parser)]
        struct Wrapper {
            #[command(flatten)]
            net: NetArgs,
        }
        let mut command = Wrapper::command();
        let allow = command.find_subcommand_mut("allow").unwrap();
        let help = allow.render_long_help().to_string();
        assert!(help.contains("--global"), "{help}");
        assert!(
            !help.contains("--project") && !help.contains("--session"),
            "{help}"
        );
        let parsed =
            <Wrapper as clap::Parser>::try_parse_from(["net", "allow", "github.com", "--project"])
                .unwrap();
        assert!(matches!(
            parsed.net.action,
            NetAction::Allow { project: true, .. }
        ));
    }

    #[test]
    fn global_without_a_terminal_and_without_yes_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        let (result, out) = exec(&allow("github.com", true, false), Some(&path), false, "y\n");
        let error = result.unwrap_err();
        assert_eq!(error.code, "invalid_arguments");
        assert_eq!(
            error.message,
            "No terminal to ask for confirmation (standard input and output must both be a terminal), so nothing was approved. Pass --yes to approve without asking."
        );
        assert!(out.is_empty(), "no question without a terminal: {out}");
        assert!(!path.exists());
        assert!(!path.parent().unwrap().exists());
    }

    #[test]
    fn yes_writes_and_still_shows_the_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        let (result, out) = exec(&allow("GitHub.com", true, true), Some(&path), false, "");
        result.unwrap();
        assert_eq!(resources(&path), ["github.com:443"]);
        assert!(out.contains("github.com:443"), "{out}");
        assert!(out.contains(&path.display().to_string()), "{out}");
        assert!(
            out.contains("Approved github.com:443 for every project"),
            "{out}"
        );
        assert!(!out.contains("[y/N]"), "{out}");
    }

    #[test]
    fn a_no_answer_writes_nothing_and_a_yes_answer_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        for answer in ["n\n", "", "\n", "maybe\n"] {
            let (result, out) = exec(&allow("github.com", true, false), Some(&path), true, answer);
            result.unwrap();
            assert!(out.contains("Nothing was approved."), "{out}");
            assert!(!path.exists(), "{answer:?}");
        }
        let (result, out) = exec(
            &allow("github.com", true, false),
            Some(&path),
            true,
            "yes\n",
        );
        result.unwrap();
        assert!(out.contains("[y/N]"), "even one host is asked: {out}");
        assert_eq!(resources(&path), ["github.com:443"]);
    }

    #[test]
    fn the_confirmation_names_hosts_path_scope_and_the_data_warning() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        let (result, out) = exec(&allow_preset("rust"), Some(&path), true, "n\n");
        result.unwrap();
        for host in ["index.crates.io:443", "static.crates.io:443"] {
            assert!(out.contains(&format!("\n  {host}\n")), "{out}");
        }
        // The API host is not approved by the group (D9), and the note says why.
        assert!(!out.contains("\n  crates.io:443\n"), "{out}");
        assert!(
            out.contains("`crates.io` itself is the API host of `cargo publish`"),
            "{out}"
        );
        assert!(out.contains(&path.display().to_string()), "{out}");
        assert!(
            out.contains(
                "applies to every project and every `ww run`, `ww tui` and `ww resume` (and `ww rpc` with `--net-user-hosts`), including repositories you do not trust"
            ),
            "{out}"
        );
        assert!(
            out.contains("can send data to every approved host, not only download")
                && out.contains("CONNECT only, so the proxy never sees the content"),
            "{out}"
        );
        // The honest note of the preset stays.
        assert!(
            out.contains("own TLS")
                && out.contains("cargo stays offline")
                && out.contains("ww sandbox fetch"),
            "{out}"
        );
        assert!(!path.exists());
    }

    /// Design 3.6: `github.com` accepts pushes, and the confirmation says so (also in the
    /// listing of the groups).
    #[test]
    fn the_github_confirmation_names_pushes() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        let (result, out) = exec(&allow_preset("github"), Some(&path), true, "n\n");
        result.unwrap();
        assert!(out.contains("\n  github.com:443\n"), "{out}");
        assert!(
            out.contains("`github.com` accepts pushes")
                && out.contains("code in the sandbox that holds a token could upload"),
            "{out}"
        );
        assert!(presets_text().contains("`github.com` accepts pushes"));
        assert!(!path.exists());
    }

    #[test]
    fn a_preset_adds_all_its_hosts_and_keeps_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        exec(&allow("example.org", true, true), Some(&path), false, "")
            .0
            .unwrap();
        let (result, out) = exec(&allow_preset("python"), Some(&path), true, "y\n");
        result.unwrap();
        assert!(out.contains("the 'python' preset"), "{out}");
        assert_eq!(
            resources(&path),
            [
                "example.org:443",
                "files.pythonhosted.org:443",
                "pypi.org:443"
            ]
        );
        let (result, _) = exec(&allow_preset("nothing"), Some(&path), true, "y\n");
        assert_eq!(result.unwrap_err().code, "net_preset_unknown");
        let (result, _) = exec(&allow("*.example.org", true, true), Some(&path), false, "");
        assert_eq!(result.unwrap_err().code, "net_grant_invalid");
        assert_eq!(resources(&path).len(), 3);
    }

    #[test]
    fn revoke_needs_global_removes_one_host_and_deletes_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        for host in ["github.com", "pypi.org"] {
            exec(&allow(host, true, true), Some(&path), false, "")
                .0
                .unwrap();
        }
        let (result, _) = exec(&revoke("github.com", false), Some(&path), true, "");
        let error = result.unwrap_err();
        assert_eq!(error.code, "net_scope_required");
        assert!(error.message.contains("--global"), "{}", error.message);
        assert_eq!(resources(&path).len(), 2);

        let (result, out) = exec(&revoke("GITHUB.com", true), Some(&path), false, "");
        result.unwrap();
        assert!(out.contains("Revoked github.com:443"), "{out}");
        assert_eq!(resources(&path), ["pypi.org:443"]);
        let (result, out) = exec(&revoke("github.com", true), Some(&path), false, "");
        result.unwrap();
        assert!(out.contains("github.com:443 was not approved"), "{out}");
        let (result, out) = exec(&revoke("pypi.org", true), Some(&path), false, "");
        result.unwrap();
        assert!(!path.exists(), "the file goes with the last host");
        assert!(out.contains("file was deleted"), "{out}");
        assert!(
            out.contains(
                "Its lock file stays; `ww data purge --kind network-hosts --orphaned` removes it."
            ),
            "{out}"
        );
        assert!(user_hosts::lock_path(&path).exists(), "the lock file stays");
        let (result, _) = exec(&revoke("a b", true), Some(&path), false, "");
        assert_eq!(result.unwrap_err().code, "net_grant_invalid");
    }

    #[test]
    fn list_shows_the_path_and_each_state_without_a_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        let list = |path: Option<&Path>| exec(&NetAction::List, path, false, "").1;
        // Missing.
        let text = list(Some(&path));
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(text.contains("State: missing"), "{text}");
        // Loaded.
        exec(&allow("github.com", true, true), Some(&path), false, "")
            .0
            .unwrap();
        let text = list(Some(&path));
        assert!(text.contains("State: loaded, 1 host approved"), "{text}");
        assert!(text.contains("github.com:443  until revoked"), "{text}");
        // Invalid: the reason, no raw content.
        std::fs::write(&path, br#"{"version":9,"grants":[],"secret-marker":"x"}"#).unwrap();
        let text = list(Some(&path));
        assert!(text.contains("State: NOT USABLE, invalid"), "{text}");
        // `list` starts no session: it names the processes that read the list.
        assert!(
            text.contains(
                "  While the list is in this state, `ww run`, `ww tui`, `ww resume` and `ww rpc --net-user-hosts` refuse every sandboxed process start (network_hosts_invalid), even one that needs no network; a process whose --grants file denies net.proxy does not read the list. No host from this list is used.\n"
            ),
            "{text}"
        );
        assert!(!text.contains("This session"), "{text}");
        assert!(text.contains("Fix:"), "{text}");
        // Unavailable.
        let text = list(None);
        assert!(text.contains("State: unavailable"), "{text}");
        assert!(text.contains("No host is approved"), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn list_names_an_untrusted_list_with_the_reason() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        exec(&allow("github.com", true, true), Some(&path), false, "")
            .0
            .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let text = exec(&NetAction::List, Some(&path), false, "").1;
        assert!(text.contains("State: NOT USABLE, untrusted"), "{text}");
        assert!(text.contains("(network_hosts_untrusted)"), "{text}");
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(
            !text.contains("github.com:443"),
            "no host of an untrusted list: {text}"
        );
        // add and revoke refuse to touch it.
        let (result, _) = exec(&allow("pypi.org", true, true), Some(&path), false, "");
        assert_eq!(result.unwrap_err().code, "network_hosts_untrusted");
        let (result, _) = exec(&revoke("github.com", true), Some(&path), false, "");
        assert_eq!(result.unwrap_err().code, "network_hosts_untrusted");
    }

    #[test]
    fn without_a_config_folder_allow_and_revoke_say_so_and_list_reports_it() {
        let (result, out) = exec(&allow("github.com", true, true), None, true, "y\n");
        let error = result.unwrap_err();
        assert_eq!(error.code, "network_hosts_unavailable");
        assert!(error.message.contains("absolute"), "{}", error.message);
        assert!(out.is_empty());
        let (result, _) = exec(&revoke("github.com", true), None, true, "");
        assert_eq!(result.unwrap_err().code, "network_hosts_unavailable");
        let view = HostListView::read(None);
        assert_eq!(view.state_name(), "unavailable");
        assert_eq!(view.json()["path"], serde_json::Value::Null);
        assert_eq!(view.json()["readers_refuse_sandboxed_starts"], false);
        assert!(view.json().get("sandboxed_starts_refused").is_none());
    }

    #[test]
    fn the_json_names_path_state_reason_and_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        let json = HostListView::read(Some(path.clone())).json();
        assert_eq!(json["state"], "missing");
        assert_eq!(json["path"], path.display().to_string());
        exec(&allow("github.com", true, true), Some(&path), false, "")
            .0
            .unwrap();
        let json = HostListView::read(Some(path.clone())).json();
        assert_eq!(json["state"], "loaded");
        assert_eq!(json["hosts"][0]["resource"], "github.com:443");
        std::fs::write(&path, b"{ not json").unwrap();
        let json = HostListView::read(Some(path.clone())).json();
        assert_eq!(json["state"], "invalid");
        assert_eq!(json["refusal_code"], "network_hosts_invalid");
        assert_eq!(json["readers_refuse_sandboxed_starts"], true);
        assert!(
            json["reason"]
                .as_str()
                .unwrap()
                .contains(&path.display().to_string())
        );
        assert!(json["fix"].as_str().unwrap().contains("delete"));
        assert!(
            json["routes"]["every_project"]
                .as_str()
                .unwrap()
                .contains("--global")
        );
    }

    fn bad_view() -> HostListView {
        HostListView {
            path: Some(PathBuf::from("/cfg/werkworker/network-hosts.json")),
            state: HostListState::Invalid("it does not parse".into()),
        }
    }

    /// Review net-3 I-1: who refuses depends on the process that shows the list.
    #[test]
    fn the_refusal_names_who_refuses_for_each_use_of_the_list() {
        let view = bad_view();
        let code = "network_hosts_invalid";
        let readers = format!(
            "  Processes that read it (`ww run`, `ww tui`, `ww resume`, `ww rpc --net-user-hosts`) refuse every sandboxed process start ({code}) while it is in this state.\n"
        );
        let text = view.text(0, ListUse::NoSession);
        assert!(
            text.contains(&format!(
                "  While the list is in this state, `ww run`, `ww tui`, `ww resume` and `ww rpc --net-user-hosts` refuse every sandboxed process start ({code}), even one that needs no network; a process whose --grants file denies net.proxy does not read the list. No host from this list is used.\n  Fix: {FIX_INVALID}\n"
            )),
            "{text}"
        );
        assert!(!text.contains("This session"), "{text}");

        let text = view.text(0, ListUse::Read);
        assert!(
            text.contains(&format!(
                "  While the list is in this state, this session refuses every sandboxed process start ({code}), even one that needs no network. No host from this list is used.\n  Fix: {FIX_INVALID}\n"
            )),
            "{text}"
        );
        assert!(!text.contains("does not read the list"), "{text}");

        let why = "its --grants file denies net.proxy";
        let text = view.text(0, ListUse::NotRead(why));
        assert!(text.contains(&readers), "{text}");
        assert!(
            text.contains(&format!(
                "  This session does not read the list ({why}): it neither adds hosts nor refuses process starts here.\n"
            )),
            "{text}"
        );
        assert!(!text.contains("this session refuses"), "{text}");
        // The line comes right after the state line, and the fix still follows.
        let lines: Vec<&str> = text.lines().collect();
        let state = lines.iter().position(|l| l.contains("State:")).unwrap();
        assert!(
            lines[state + 1].contains("does not read the list"),
            "{text}"
        );
        assert!(text.contains("  Fix: "), "{text}");

        // A session that does not read the list says so in every state.
        for state in [
            HostListState::Missing,
            HostListState::Unavailable,
            HostListState::Loaded(vec![ListedHost {
                resource: "github.com:443".into(),
                expires_at_ms: None,
            }]),
            HostListState::Untrusted("it is writable by others".into()),
        ] {
            let view = HostListView { path: None, state };
            let text = view.text(0, ListUse::NotRead(why));
            assert!(
                text.contains(&format!("This session does not read the list ({why})")),
                "{text}"
            );
            for other in [ListUse::NoSession, ListUse::Read] {
                assert!(
                    !view.text(0, other).contains("does not read the list ("),
                    "{other:?}"
                );
            }
        }
    }

    /// Review net-3 M-3: neither a revoke that changes nothing nor `list` creates anything.
    #[test]
    fn a_revoke_that_changes_nothing_and_list_create_nothing() {
        let root = tempfile::tempdir().unwrap();
        let path = list_in(&root);
        let (result, out) = exec(&revoke("github.com", true), Some(&path), false, "");
        result.unwrap();
        assert!(
            out.contains("github.com:443 was not approved for every project."),
            "{out}"
        );
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
        let view = HostListView::read(Some(path.clone()));
        assert_eq!(view.state_name(), "missing");
        let (result, _) = exec(&NetAction::List, Some(&path), false, "");
        result.unwrap();
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    /// Review net-3 N-4: an unusable list is refused before the question is asked.
    #[test]
    fn allow_refuses_an_unusable_list_before_asking() {
        let dir = tempfile::tempdir().unwrap();
        let path = list_in(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                path.parent().unwrap(),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        std::fs::write(&path, br#"{"version":9,"grants":[]}"#).unwrap();
        let before = std::fs::read(&path).unwrap();
        for yes in [false, true] {
            let (result, out) = exec(&allow("github.com", true, yes), Some(&path), true, "y\n");
            let error = result.unwrap_err();
            assert_eq!(error.code, "network_hosts_invalid", "{}", error.message);
            assert!(!out.contains("[y/N]"), "{out}");
            assert!(!out.contains("Approving"), "{out}");
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    /// Review net-3 N-9: `list` says that per-project files of an older version are not read.
    #[test]
    fn list_counts_the_saved_files_of_an_older_version() {
        let root = tempfile::tempdir().unwrap();
        let path = list_in(&root);
        let config = root.path().join("werkworker");
        let access = config.join("workspace-access");
        std::fs::create_dir_all(&access).unwrap();
        // A saved permission file of the current kind is not a legacy network file.
        std::fs::write(access.join("v2-abc.json"), "{}").unwrap();
        let none = exec_in(&NetAction::List, Some(&path), Some(&config), false, "").1;
        assert!(!none.contains("no longer read"), "{none}");
        std::fs::write(access.join("net-v2-abc.json"), "{}").unwrap();
        let one = exec_in(&NetAction::List, Some(&path), Some(&config), false, "").1;
        assert!(
            one.contains("  1 saved per-project approval file of an older version is no longer read (per-project approvals were removed). `ww data list --kind network-grants` shows them; `ww data purge --kind network-grants --all` removes them.\n"),
            "{one}"
        );
        std::fs::write(access.join("NET-V2-def.json"), "{}").unwrap();
        let two = exec_in(&NetAction::List, Some(&path), Some(&config), false, "").1;
        assert!(
            two.contains(
                "  2 saved per-project approval files of an older version are no longer read"
            ),
            "{two}"
        );
        // No configuration folder: no line.
        let text = exec_in(&NetAction::List, Some(&path), None, false, "").1;
        assert!(!text.contains("no longer read"), "{text}");
    }

    /// Review net-3 N-2: the purge command in a message must work as written.
    #[test]
    fn the_removed_flag_message_names_a_purge_command_that_works() {
        let dir = tempfile::tempdir().unwrap();
        let action = NetAction::Allow {
            host: Some("github.com".into()),
            preset: None,
            global: true,
            project: true,
            session: false,
            yes: true,
        };
        let error = exec(&action, Some(&list_in(&dir)), true, "").0.unwrap_err();
        assert!(
            error
                .message
                .contains("`ww data purge --kind network-grants --all` removes them"),
            "{}",
            error.message
        );
    }
}
