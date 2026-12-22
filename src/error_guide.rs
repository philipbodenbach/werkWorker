//! Central catalog that turns machine-readable error codes into plain text.
//!
//! Codes themselves never change (scripts and `--json` depend on them). This module only adds
//! a title, a one-sentence cause, one actionable next step and a metrics category for display.
use crate::WorkerError;
use std::borrow::Cow;

/// Bounded category used for metrics and grouping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCategory {
    SandboxDeniedWrite,
    SandboxDeniedNetwork,
    LimitProcess,
    LimitMemory,
    LimitTime,
    LimitOutput,
    SetupRequired,
    CleanupRequired,
    Approval,
    Provider,
    InvalidInput,
    Workspace,
    Internal,
}
impl ErrorCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SandboxDeniedWrite => "sandbox_denied_write",
            Self::SandboxDeniedNetwork => "sandbox_denied_network",
            Self::LimitProcess => "limit_process",
            Self::LimitMemory => "limit_memory",
            Self::LimitTime => "limit_time",
            Self::LimitOutput => "limit_output",
            Self::SetupRequired => "setup_required",
            Self::CleanupRequired => "cleanup_required",
            Self::Approval => "approval",
            Self::Provider => "provider",
            Self::InvalidInput => "invalid_input",
            Self::Workspace => "workspace",
            Self::Internal => "internal",
        }
    }
}

/// Plain-text explanation of one error code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorGuide {
    pub code: String,
    pub title: Cow<'static, str>,
    pub cause: Cow<'static, str>,
    pub next_step: Cow<'static, str>,
    pub doc: Option<&'static str>,
    pub category: ErrorCategory,
    /// False when the code has no catalog entry and the generic fallback is used.
    pub known: bool,
}

use ErrorCategory as C;
const WIN_DOC: &str = "docs/windows-process-tree-provisioning.md";
#[cfg(target_os = "linux")]
const LINUX_DOC: &str = "docs/linux-process-tree.md";
const SEC: &str = "docs/security.md";
const CLEAN: &str = "docs/cleanup.md";
const BROWSER: &str = "docs/browser-agent-review.md";
const PROVIDER: &str = "docs/provider-routing.md";
const SUB: &str = "docs/subagents.md";
const RECOVERY: &str = "docs/recovery.md";
const PROJECT: &str = "docs/project-configuration.md";
const SETUP: &str = "docs/setup.md";

struct Group {
    codes: &'static [&'static str],
    category: ErrorCategory,
    title: &'static str,
    cause: &'static str,
    next_step: &'static str,
    doc: &'static str,
}
macro_rules! g {
    ($codes:expr, $cat:expr, $title:expr, $cause:expr, $next:expr) => {
        g!($codes, $cat, $title, $cause, $next, "")
    };
    ($codes:expr, $cat:expr, $title:expr, $cause:expr, $next:expr, $doc:expr) => {
        Group {
            codes: &$codes,
            category: $cat,
            title: $title,
            cause: $cause,
            next_step: $next,
            doc: $doc,
        }
    };
}

/// `sandbox_unavailable` is shown on every platform; the way out differs per platform.
#[cfg(windows)]
const SANDBOX_NEXT: &str = "Run `ww sandbox status` to see what is missing and `ww sandbox doctor` for details. On Windows `ww sandbox setup` sets up the process sandbox; or choose a profile that does not need process tools.";
#[cfg(target_os = "linux")]
const SANDBOX_NEXT: &str = "Run `ww sandbox status` to see what is missing and `ww sandbox doctor` for details. On Linux the process-tree profile needs bubblewrap and a systemd user session (see the doc); `ww sandbox setup --toolchain <dir>` selects it. Or choose a profile that does not need process tools.";
#[cfg(not(any(windows, target_os = "linux")))]
const SANDBOX_NEXT: &str = "Run `ww sandbox status` to see what is missing and `ww sandbox doctor` for details. `ww sandbox setup` sets up the process-tree sandbox on macOS (see the doc); or choose a profile that does not need process tools.";
#[cfg(windows)]
const SANDBOX_DOC: &str = WIN_DOC;
#[cfg(target_os = "linux")]
const SANDBOX_DOC: &str = LINUX_DOC;
#[cfg(not(any(windows, target_os = "linux")))]
const SANDBOX_DOC: &str = SEC;

// The network failure rule (design 3.8, D13): a start with approved hosts that the sandbox cannot
// serve fails before the program runs. The cause and the next step differ per platform; the
// way out (`--net-off`, revoking the hosts) is the same everywhere.
#[cfg(windows)]
const NET_UNAVAILABLE_CAUSE: &str = "The run carries approved hosts, but the sandbox could not provide the network, so the program did not start. The message names the reason: the sandbox was set up without the network option, its filters, exemption or setup files no longer match, the network check failed, or the proxy could not start. This folder may also use the single-process profile, which has no network at all.";
#[cfg(target_os = "linux")]
const NET_UNAVAILABLE_CAUSE: &str = "The run carries approved hosts, but the sandbox could not provide the network, so the program did not start. The message names the reason: the single bubblewrap profile has no network, or the host proxy or its listener in the job's network namespace could not start.";
#[cfg(not(any(windows, target_os = "linux")))]
const NET_UNAVAILABLE_CAUSE: &str = "The run carries approved hosts, but the sandbox could not provide the network, so the program did not start. The message names the reason: the single Seatbelt profile has no network, or the host proxy or its loopback listeners could not start.";
#[cfg(windows)]
const NET_UNAVAILABLE_NEXT: &str = "Run `ww sandbox doctor`. If the sandbox was set up without the network option or its setup changed, run `ww sandbox remove`, then `ww sandbox setup --network`. To work without the approved hosts, start ww with --net-off or revoke them (`ww sandbox net revoke --global <host>`).";
#[cfg(target_os = "linux")]
const NET_UNAVAILABLE_NEXT: &str = "Select the process-tree profile with `ww sandbox setup --toolchain <dir>` (the single profile has no network) or run `ww sandbox doctor`. To work without the approved hosts, start ww with --net-off or revoke them (`ww sandbox net revoke --global <host>`).";
#[cfg(not(any(windows, target_os = "linux")))]
const NET_UNAVAILABLE_NEXT: &str = "Select the process-tree profile with `ww sandbox setup` (the single profile has no network) or run `ww sandbox doctor`. To work without the approved hosts, start ww with --net-off or revoke them (`ww sandbox net revoke --global <host>`).";
#[cfg(windows)]
const NET_CA_CAUSE: &str = "The network option copies a bundle of trusted certificate authorities into the sandbox at setup. That copy is missing or changed since, or none was found in the Git for Windows folder of Program Files when the sandbox was set up. A run with approved hosts did not start.";
#[cfg(target_os = "linux")]
const NET_CA_CAUSE: &str = "A run with approved hosts needs the system bundle of trusted certificate authorities (/etc/ssl/certs/ca-certificates.crt), owned by root and not writable by others, and it is missing or not trusted. The run did not start.";
#[cfg(not(any(windows, target_os = "linux")))]
const NET_CA_CAUSE: &str = "A run with approved hosts needs the system bundle of trusted certificate authorities (/private/etc/ssl/cert.pem), owned by root and not writable by others, and it is missing or not trusted. The run did not start.";
#[cfg(windows)]
const NET_CA_NEXT: &str = "Run `ww sandbox remove`, then `ww sandbox setup --network` (install Git for Windows or pass `--ca-bundle <file.pem>` if none is found). To work without the approved hosts, start ww with --net-off.";
#[cfg(target_os = "linux")]
const NET_CA_NEXT: &str = "Install the `ca-certificates` package so that /etc/ssl/certs/ca-certificates.crt exists, owned by root. To work without the approved hosts, start ww with --net-off.";
#[cfg(not(any(windows, target_os = "linux")))]
const NET_CA_NEXT: &str = "Restore /private/etc/ssl/cert.pem, owned by root and not writable by others. To work without the approved hosts, start ww with --net-off.";
#[cfg(windows)]
const NET_DOC: &str = WIN_DOC;
#[cfg(target_os = "linux")]
const NET_DOC: &str = LINUX_DOC;
#[cfg(not(any(windows, target_os = "linux")))]
const NET_DOC: &str = SEC;

#[rustfmt::skip]
static CATALOG: &[Group] = &[
    // Sandbox and setup
    g!(["sandbox_unavailable"], C::SetupRequired, "Sandbox not available",
        "The process sandbox required by this profile is not set up or failed its probe on this machine.",
        SANDBOX_NEXT, SANDBOX_DOC),
    g!(["audit_unsupported"], C::SetupRequired, "Sandbox audit not available here",
        "The write-surface audit measures the Windows process-tree sandbox, so it needs Windows and a set-up process sandbox.",
        "Run it on the Windows computer where `ww sandbox setup` was done, or use `ww sandbox doctor` here.", SEC),
    g!(["audit_logon_failed"], C::SetupRequired, "Audit could not log on the sandbox account",
        "The audit builds the sandbox token the same way a launch does, but Windows refused to log the sandbox account on (the account may be disabled, locked or changed).",
        "Run `ww sandbox doctor`; if it reports the sandbox as broken, `ww sandbox remove` and `ww sandbox setup` again.", SEC),
    g!(["audit_failed"], C::Internal, "Audit stopped",
        "Windows refused one of the read-only steps the audit needs, so no result was produced.",
        "Retry in a normal (not elevated) terminal; the message names the step. Nothing was changed on this computer.", SEC),
    g!(["audit_out_exists"], C::InvalidInput, "Audit report file already exists",
        "The audit never overwrites a file, so it did not write the report to the path you gave.",
        "Choose a path that does not exist yet, or delete the old report first.", SEC),
    g!(["sandbox_toolchain_missing"], C::SetupRequired, "Build tools not found for the sandbox",
        "The Rust toolchain, the Visual Studio C++ tools or the Windows SDK needed to set up the process sandbox were not found.",
        "Install what the message names, then run `ww sandbox setup` again.", WIN_DOC),
    g!(["sandbox_setup_unsupported"], C::SetupRequired, "Guided sandbox setup not available here",
        "This sandbox step is not available on this system: `ww sandbox setup`, `remove`, `status` and `review` exist on Windows, Linux and macOS; `attach`, `detach` and `fetch` exist only on Windows.",
        "Use the sandbox mode that fits this system; see `ww sandbox doctor`.", WIN_DOC),
    g!(["sandbox_already_provisioned"], C::SetupRequired, "Sandbox already set up",
        "A process sandbox is already recorded for this user.",
        "Check it with `ww sandbox status`; to start over run `ww sandbox remove` first.", WIN_DOC),
    g!(["sandbox_workspace_exists"], C::SetupRequired, "Workspace folder already exists",
        "Setup creates the workspace folder itself and never adopts an existing one; a folder is already there (for example the empty workspace that `ww sandbox remove` kept).",
        "Delete that folder yourself if it is not needed, or run `ww sandbox setup --workspace <new folder>` with a folder that does not exist yet.", WIN_DOC),
    g!(["sandbox_setup_cancelled"], C::SetupRequired, "Setup cancelled",
        "The administrator prompt was declined, so nothing was changed.",
        "Run `ww sandbox setup` again and approve the prompt when you are ready.", WIN_DOC),
    g!(["sandbox_remove_cancelled"], C::SetupRequired, "Removal cancelled",
        "The administrator prompt was declined, so nothing was removed.",
        "Run `ww sandbox remove` again and approve the prompt when you are ready.", WIN_DOC),
    g!(["sandbox_attach_cancelled"], C::SetupRequired, "Attach cancelled",
        "The administrator prompt was declined, so nothing was attached.",
        "Run `ww sandbox attach <folder>` again and approve the prompt when you are ready.", WIN_DOC),
    g!(["sandbox_detach_cancelled"], C::SetupRequired, "Detach cancelled",
        "The administrator prompt was declined, so nothing was detached.",
        "Run `ww sandbox detach <folder>` again and approve the prompt when you are ready.", WIN_DOC),
    g!(["sandbox_wait_interrupted"], C::SetupRequired, "Stopped waiting for the administrator step",
        "You stopped waiting; the administrator step itself was not stopped and may still be running.",
        "Wait a minute, then check the result with `ww sandbox status`.", WIN_DOC),
    g!(["sandbox_setup_failed"], C::SetupRequired, "Sandbox setup failed",
        "The administrator step stopped before the sandbox was complete.",
        "Read the message above, fix the cause and run `ww sandbox setup` again; leftovers are listed with the command to remove them.", WIN_DOC),
    // Network proxy (allowlist)
    g!(["proxy_host_denied"], C::SandboxDeniedNetwork, "Host not allowed",
        "The network proxy only connects to hosts you approved for this run (exact host and port), and it checks the TLS server name against the requested host.",
        "Approve the host and retry; the run receipt lists the denied hosts.", SEC),
    g!(["proxy_private_address"], C::SandboxDeniedNetwork, "Host resolves to a private address",
        "The host name resolved to an address that is not public (private, loopback, link-local or reserved), which the proxy never connects to.",
        "Use a host that resolves to public addresses only.", SEC),
    g!(["proxy_auth_failed"], C::SandboxDeniedNetwork, "Proxy credentials missing or wrong",
        "The request did not carry the per-run proxy token, so the proxy refused it.",
        "Use the proxy settings that werkWorker provides for this run; do not reuse them from another run.", SEC),
    g!(["proxy_limit"], C::SandboxDeniedNetwork, "Proxy limit reached",
        "The run reached the proxy limit for open connections or total transferred bytes.",
        "Retry after running connections finish, or start a new run.", SEC),
    g!(["proxy_bind_failed"], C::SandboxDeniedNetwork, "Network proxy could not start",
        "The loopback port or socket for the allowlist proxy was not available, so a run with approved hosts did not start.",
        "Free the port or choose another port range, then retry. To work without the approved hosts, start ww with --net-off.", SEC),
    g!(["network_range_busy"], C::SandboxDeniedNetwork, "Sandbox proxy port is in use, run not started",
        "The sandbox is allowed to reach the local proxy ports on this computer, so werkWorker holds all of them during every run. Another program is already using one of those ports (the message names it), so the run was not started rather than let the sandbox reach that program. This also happens while another werkWorker process, or a networked run of another sandbox with the same or an overlapping port range, is running: those runs hold the ports too and refuse each other.",
        "Find the program with `netstat -ano | findstr :<port>` (the port is in the message) and stop it, or wait for the other run to end, or run `ww sandbox doctor`; then retry. If the message shows os error 10013 (common with Hyper-V, WSL or Docker), Windows reserved the port: check `netsh interface ipv4 show excludedportrange protocol=tcp` and `netsh interface ipv6 show excludedportrange protocol=tcp`, then choose a proxy range outside those ranges.", WIN_DOC),
    g!(["network_permit_changed"], C::SandboxDeniedNetwork, "Sandbox network filter was changed, run not started",
        "A network filter recorded at sandbox setup still exists but no longer matches what werkWorker installed, so the sandbox network rules cannot be trusted and the run was not started.",
        "Run `ww sandbox remove`, then `ww sandbox setup --network` to set the sandbox up again.", WIN_DOC),
    g!(["sandbox_reprovision_required"], C::SetupRequired, "Sandbox must be set up again, run not started",
        "This sandbox was set up by an older version of werkWorker whose setup (filters or runner) no longer matches this version (the details name the reason), so the sandbox was not used.",
        "Run `ww sandbox remove` (it detaches attached folders itself), then `ww sandbox setup` again (add `--network` if you used it), and attach your folders again with `ww sandbox attach`.", WIN_DOC),
    g!(["network_probe_failed"], C::SandboxDeniedNetwork, "Network check failed, the run did not start",
        "Before the first run with approved hosts werkWorker checks from inside the sandbox that external addresses and other local ports stay blocked and that the proxy port works. That check failed or could not run, so the run did not start. A failed result is kept until ww restarts.",
        "Run `ww sandbox doctor`; if it persists, remove the sandbox and set it up again with `ww sandbox setup --network`. To work without the approved hosts, start ww with --net-off.", WIN_DOC),
    g!(["network_unavailable"], C::SandboxDeniedNetwork, "Approved hosts cannot be served, the run did not start",
        NET_UNAVAILABLE_CAUSE, NET_UNAVAILABLE_NEXT, NET_DOC),
    g!(["net_grant_invalid"], C::InvalidInput, "Host cannot be approved",
        "An approved host must be one exact name with an optional port, for example github.com or github.com:443. URLs, paths and wildcards are not accepted.",
        "Give a plain host name, for example `ww sandbox net allow --global github.com` (every project) or `ww run --net-allow github.com` (this run only).", SEC),
    g!(["net_scope_required"], C::InvalidInput, "Say where a host approval applies",
        "A host approval has no default scope, so that a habitual command never becomes a global approval. Saved per-project approvals (`--project`, `--session`) no longer exist. The two routes are: `ww sandbox net allow --global <host>` (stored in your user list; applies to every project, including repositories you do not trust; asks for confirmation) and `--net-allow <host>` or `--net-preset <name>` on `ww run`, `ww tui`, `ww resume` or `ww rpc` (this process only, nothing is stored).",
        "For this run only, start it with `ww run --net-allow <host>` or `ww tui --net-allow <host>`. For every project, run `ww sandbox net allow --global <host>`.", SEC),
    g!(["network_hosts_unavailable"], C::SetupRequired, "No place for the approved hosts list",
        "The list of hosts you approved for every project is stored in the werkworker folder of your configuration folder, and no absolute configuration folder was found (XDG_CONFIG_HOME is empty or relative and HOME is not set or not absolute; on Windows APPDATA is not set or not absolute). Nothing was changed, and no host counts as approved for every project.",
        "Set XDG_CONFIG_HOME or HOME to an absolute path (on Windows: APPDATA), then try again. For one run only, `--net-allow <host>` on `ww run` or `ww tui` needs no list.", SEC),
    g!(["network_hosts_read_failed"], C::Internal, "Approved hosts could not be read",
        "Reading the approved hosts for this tool call stopped unexpectedly, so the call was not started.",
        "Retry the call. If it keeps failing, run `ww sandbox doctor`.", SEC),
    g!(["network_hosts_untrusted"], C::InvalidInput, "Approved hosts list is not trusted",
        "The list of hosts you approved for every project (network-hosts.json in the werkworker folder of your configuration folder) was not used because it failed a safety check: it is a link, is owned by another user, can be written by others, lies in a folder that others can write, or cannot be opened (the same checks apply to its lock file network-hosts.lock, which must be an ordinary file). The message names the file and the reason. No host from this list is allowed until it is fixed.",
        "Make the file the message names and its folder writable only by you (on macOS and Linux for example `chmod 600` on the file and `chmod 700` on the folder), or delete that file (the list or its lock file). The list is not rewritten for you.", SEC),
    g!(["network_hosts_invalid"], C::InvalidInput, "Approved hosts list is invalid",
        "The list of hosts you approved for every project (network-hosts.json) does not parse, has an unsupported version, has more than 256 entries, is larger than 64 KiB, or holds an entry that is not one exact host name with an optional port. The message names the file and the reason. No host from this list is allowed until it is fixed.",
        "Fix or delete the file; it is not rewritten.", SEC),
    g!(["network_hosts_limit"], C::InvalidInput, "Approved hosts list would be too long",
        "The list of hosts you approved for every project holds at most 256 entries and 64 KiB. The change you asked for would go over that, so nothing was changed.",
        "Remove hosts that you no longer need, then try again.", SEC),
    g!(["network_hosts_lock_timeout"], C::Workspace, "Approved hosts list is busy",
        "Another werkWorker process was changing the list of approved hosts and did not finish within the time limit, so nothing was changed.",
        "Try again in a moment. If it keeps happening, check that no stuck werkWorker process is running.", SEC),
    g!(["trusted_file_untrusted"], C::InvalidInput, "Configuration file failed a safety check",
        "A small file that carries authority (for example config.json, saved access, a profile, the exporter key, native-sandbox.json or network-hosts.json, mostly in the werkworker configuration folder) is a link, is owned by another user, can be written by others, lies in a folder that others can write, or could not be opened as a plain file. The message names the file or folder and, where one exists, the command that fixes it (a link, a foreign owner and a Windows access list have a fix in words instead).",
        "Run the command the message gives, or make the file and its folders writable only by you, or delete the file and create it again.", SEC),
    g!(["trusted_file_too_large"], C::InvalidInput, "A trusted file is too large",
        "A small file that carries authority (a setting, a profile, saved access, a host list or a key) is larger than the limit for that file. The message names the file and the limit.",
        "Delete the file and create it again, or remove entries from it.", SEC),
    g!(["net_preset_unknown"], C::InvalidInput, "Unknown host preset",
        "A preset is a fixed, named group of hosts. The name you gave is not one of them.",
        "Run `ww sandbox net presets` to see the groups, then `ww sandbox net allow --global --preset <name>` (every project) or `--net-preset <name>` on `ww run` or `ww tui` (this run only).", SEC),
    g!(["sandbox_network_ca_missing"], C::SetupRequired, "No trusted CA bundle for the network option",
        NET_CA_CAUSE, NET_CA_NEXT, NET_DOC),
    // Attached project folders
    g!(["attach_refused"], C::InvalidInput, "Folder cannot be attached",
        "The folder is not allowed or not suitable for the sandbox (for example a drive root, your profile folder, AppData, a network or cloud folder, or not owned by you), or a deny file was given for a folder that is already attached (a repeated attach never changes its protections).",
        "Choose a project folder you own on a local NTFS drive, outside AppData, .ssh, .aws and .gnupg; see `ww sandbox attach --help`. To change the protections of an attached folder, detach it and attach it again with the deny file.", WIN_DOC),
    g!(["attach_too_large"], C::InvalidInput, "Folder too large to attach",
        "The folder holds more than 1,000,000 files and folders, which is the limit for applying sandbox permissions.",
        "Attach a smaller project folder.", WIN_DOC),
    g!(["attach_confirmation_required"], C::SetupRequired, "Confirmation needed for a large folder",
        "The folder holds more than 100,000 files and folders, so applying permissions takes a while and needs your explicit confirmation.",
        "Run `ww sandbox attach` at a terminal and confirm, or pass --yes.", WIN_DOC),
    g!(["attach_in_use"], C::CleanupRequired, "Sandbox is in use",
        "A werkWorker session still uses the sandbox, so its settings cannot be changed.",
        "Close every werkWorker session that uses the sandbox, then try again.", WIN_DOC),
    g!(["attach_pending"], C::SetupRequired, "Attach or detach unfinished",
        "An earlier attach or detach of this folder was interrupted and its journal is still open.",
        "Finish it with `ww sandbox attach <folder>` or roll it back with `ww sandbox detach <folder>`; `ww sandbox list` shows the state.", WIN_DOC),
    g!(["attach_journal_missing"], C::SetupRequired, "Attached folder has no journal",
        "The folder is recorded as attached, but the journal that holds its original permissions is missing or unreadable, so attaching it again could not be undone safely.",
        "Run `ww sandbox detach <folder>`: without a readable journal it removes every permission entry of the sandbox from the folder and drops the record, but cannot restore the original permissions (the message names the journal file). Then run `ww sandbox attach <folder>` again.", WIN_DOC),
    g!(["attach_sandbox_entries"], C::SetupRequired, "Folder still has sandbox entries",
        "The folder is not recorded as attached, but it already carries permission entries of this sandbox (an earlier attach lost its journal, the folder was moved out of an attached folder, or a parent folder that is not attached passes them on), so they would be saved as the folder's original permissions.",
        "Run `ww sandbox detach` on the folder the message names (this folder, or the parent folder its entries come from) to remove them, then run `ww sandbox attach <folder>` again. If the message says a parent folder's permissions cannot be read, make them readable for your account first and repeat the attach.", WIN_DOC),
    g!(["attach_placeholder"], C::SetupRequired, "Protected folder needs review",
        "A folder that attach protects (such as .git or .vscode) is not the empty folder attach created: it is not empty, not owned by you, or no longer a folder.",
        "Look at the folder named in the message. If you did not put it there, delete it; then run `ww sandbox detach <folder>` and `ww sandbox attach <folder>` again.", WIN_DOC),
    g!(["attach_privilege"], C::SetupRequired, "Administrator token lacks a privilege",
        "The administrator token does not hold the restore privilege that attaching needs to give new folders to your account.",
        "Run the elevated step from a normal administrator prompt (not a restricted or filtered token) and repeat `ww sandbox attach <folder>`; `ww sandbox detach <folder>` still works without it to roll back.", WIN_DOC),
    g!(["attach_failed"], C::SetupRequired, "Attaching the folder failed",
        "Permissions could not be applied to some files or folders; the journal was kept so nothing is lost.",
        "Close programs that lock the folder, then repeat `ww sandbox attach <folder>` to resume, or run `ww sandbox detach <folder>` to roll back.", WIN_DOC),
    g!(["attach_identity_mismatch"], C::Workspace, "Folder is not the attached one",
        "The folder at this path was replaced or moved since it was attached (or since its attach was started), or the attached folder now lives at another path, so no permissions, journal or record were touched.",
        "Rename or move the attached folder back to its recorded path (the message names both paths), then run `ww sandbox detach <folder>` or `ww sandbox attach <folder>` there. Only if the original folder no longer exists anywhere: move the folder at the recorded path aside and run `ww sandbox detach <folder>`; it first checks that the original is gone, then only removes the record.", WIN_DOC),
    g!(["detach_failed"], C::CleanupRequired, "Detaching the folder failed",
        "The folder could not be detached: either a check refused before anything was changed (for example the folder was moved, its drive is not connected, its journal cannot be read right now, or it is not attached), or some permissions could not be restored or removed; in both cases whatever records the folder (its journal and its record in the sandbox's manifest) is kept, so nothing is lost.",
        "Read the message and fix the cause it names (move the folder back, connect the drive, make a parent folder readable, close programs that lock files; an object named with a permission entry that cannot be read must be deleted, or its permissions reset from an elevated terminal with `icacls \"<path>\" /reset /L`), then repeat `ww sandbox detach <folder>`. Only for a folder that is lost for good, or an object that can be neither deleted nor reset, `ww sandbox remove --keep-unrestorable-attachments` removes the sandbox and leaves that folder as it is.", WIN_DOC),
    g!(["attachment_invalid"], C::SetupRequired, "Attached folder not usable",
        "The attached folder no longer matches what was recorded (changed permissions, replaced folder, missing journal or protection), or it was attached by an older version that lacks newer protections. Every run checks all attached folders of the sandbox (a run can write into any of them), so one folder that cannot be verified stops every run.",
        "Run `ww sandbox list` to see the state. An interrupted attach (journal pending) is completed by `ww sandbox attach <folder>`; a folder whose permissions or journal changed, or one attached by an older version, needs `ww sandbox detach <folder>` and then `ww sandbox attach <folder>` again.", WIN_DOC),
    g!(["attach_metadata_unsafe"], C::SetupRequired, "Repository metadata needs review",
        "Repository or editor metadata in the attached folder (a .git, .husky, .vscode, .werkworker or .github/workflows object, or a folder git would open as a repository) could not be protected against the sandbox: it is a link, owned by someone other than you, Administrators, SYSTEM or the sandbox, cannot be read, leads outside the folder, or holds objects that could not be protected (for example ones the sandbox wrote). The run was not started, and `ww sandbox review` lists the object.",
        "Run `ww sandbox review` and look at the object. Delete it if you did not create it. If it is yours, run `ww sandbox review --accept-id <id>` (the id the listing shows; never paste a listed path into a command line): that retries the protection and, if something is still in the way, names it and what to do: delete what the sandbox wrote, or, if deleting is refused, move it (or the folder that holds it) out of the project folder to a folder of yours on the same drive with `move \"<path>\" \"<that folder>\"` (that needs no ownership; never take ownership of it or of anything inside it, and never use its content); for objects of another owner delete them or take ownership with `takeown /f \"<path>\" /r /d y`, in an elevated prompt if needed.", WIN_DOC),
    g!(["attach_sandbox_object"], C::SetupRequired, "Attach refused: protected configuration needs attention",
        "Before an attach changes anything, werkWorker checks the protected configuration of the folder (a .git, .husky, .vscode, .werkworker, .github/workflows, .npmrc or .cargo/config.toml object and the like). The check found an object the sandbox account wrote (it could change it again at any time, and your editor or tools would run what it contains), a link inside such a folder (it can point anywhere), or an object it cannot read. Nothing was attached or recorded, and `ww sandbox review` lists nothing.",
        "The message names the first object and how many more there are. Delete it (`del \"<path>\"` for a file, `rmdir /s /q \"<path>\"` for a folder). If deleting is refused, move it, or the folder that holds it, out of the project folder to a folder of yours on the same drive (`move \"<path>\" \"<that folder>\"`): that needs no ownership. Never take ownership of it or of anything inside it (links inside it can point anywhere else), and never use its content. For a link, remove only the link, as the message says (`rmdir \"<path>\"` for a folder link, `del \"<path>\"` for a file link, in Command Prompt; never `rmdir /s`, `del` on a folder link, or PowerShell `Remove-Item` on a link, because these can delete what the link points to). For an object that cannot be read, fix its permissions or delete it. Then run `ww sandbox attach <folder>` again.", WIN_DOC),
    g!(["attach_scan_limit"], C::SetupRequired, "Folder too large to verify",
        "Before every run in an attached folder werkWorker checks it for repository metadata created since the attach (a cloned repository, a new .vscode folder). This folder has more than 1,000,000 entries (or the check took too long), and an unchecked folder is not used. Build output the sandbox made (a `target` folder) is the usual cause.",
        "Delete what you do not need (the message names the largest folder), or detach it with `ww sandbox detach <folder>` and attach a smaller project folder.", WIN_DOC),
    g!(["attach_findings_pending"], C::SetupRequired, "Sandbox-made repository metadata needs review",
        "A run in an attached folder of this sandbox (a run anywhere can write into every attached folder) created repository or editor configuration (a .git file or folder, a bare repository, a link named .git or .vscode) that your own git or editor could run, or a launch found such metadata and could not protect it. Further runs are blocked until you have looked at it.",
        "Run `ww sandbox review` to list it, inspect or delete the objects, then `ww sandbox review --accept-id <id>` for each one you keep (the id the listing shows; accepting protects it, or names what is still in the way).", WIN_DOC),
    g!(["attach_baseline_large"], C::SetupRequired, "Too many repository-like objects to record",
        "Before a run in an attached folder werkWorker records every repository-like object it sees (including git dependencies inside node_modules) so it can tell afterwards what the run created. This folder has more than fit the record.",
        "Remove the repository-like folders you do not need (for example git dependencies in node_modules), or detach the folder with `ww sandbox detach <folder>`.", WIN_DOC),
    g!(["review_not_found"], C::InvalidInput, "Nothing to review there",
        "The path or id is not one of the unreviewed findings of an attached folder.",
        "Run `ww sandbox review` and pass the id of one of the listed findings to `--accept-id`, or a listed path to `--accept`.", WIN_DOC),
    g!(["review_unresolved"], C::SetupRequired, "Finding cannot be accepted yet",
        "Accepting retries the protection the launch check applies, and something is still in the way: a link, an object owned by another account, a folder that still looks like a git repository, or a commondir that leads somewhere unchecked. The next run would only be refused again, so the finding was kept.",
        "Read the message: it names what is in the way and what to do. On Windows, objects owned by the sandbox account, or whose owner cannot be read, count as written by the sandbox: delete them; if deleting is refused, move them (or the folder that holds them) out of the project folder to a folder of yours on the same drive with `move \"<path>\" \"<that folder>\"`, which needs no ownership. Never take ownership of them or of anything inside them (links inside them can point anywhere else), and never use their content. Objects you own but cannot change: delete them, or give yourself back the right to change their permissions. Objects of Administrators, SYSTEM or another account: delete them; only if you made it yourself (for example from an elevated prompt), take ownership with `takeown /f \"<path>\" /r /d y`, in an elevated prompt if needed. Then run `ww sandbox review --accept-id <id>` again. On macOS and Linux the finding comes back at the next launch while its cause is there: a link named like metadata (delete the link), a multi-link file (delete the other name), or a `.git` file or `commondir` that cannot be followed (fix or delete it); the message says which.", WIN_DOC),
    g!(["review_ambiguous"], C::InvalidInput, "Several findings match that path",
        "The path matches more than one unreviewed finding as `ww sandbox review` printed it (on Windows their names differ only in invisible characters shown as `?`; on macOS and Linux the same path is listed for two folders that were at one place). Nothing was accepted.",
        "On every platform pass one of the ids the listing prints: `ww sandbox review --accept-id <id>`. The sandbox chose these names, so never paste a listed path into a command line.", WIN_DOC),
    g!(["project_untrusted"], C::Workspace, "Project settings not trusted",
        "The .werkworker folder of this project (its API key and endpoint settings) is a link, owned by neither you, Administrators nor SYSTEM, or - in an attached folder - not protected against the sandbox, so it could have been written by a sandboxed program. It was not read.",
        "Read the message: it names the file or folder and its owner. Owned by the sandbox account: the sandbox wrote it, delete it and set up the project settings again; on Windows, if deleting is refused, move it (or the folder that holds it) out of the project folder to a folder of yours on the same drive with `move \"<path>\" \"<that folder>\"` (never take ownership of it or of anything inside it, and never use its content: its settings could send your API key elsewhere). Owned by another account: if you did not create it yourself, delete it; only if you made it from another account of yours, give it back to this account (the message shows how). In an attached folder without the protection, detach and attach the project folder again. On Linux and macOS the settings are refused while the sandbox review store holds an open finding, an interrupted run or a live writable run for this folder: run `ww sandbox review`, look at what it lists, accept what you keep, and read the settings again once no other werkWorker process runs a sandboxed command there.", WIN_DOC),
    g!(["attach_run_unchecked"], C::SetupRequired, "Last sandbox run not checked yet",
        "The check that runs after every sandbox run in attached folders has not run for the last run (it may have been stopped). A folder attached now would not be covered by that check.",
        "Start any sandbox run once (its first step finishes that check; review what it finds with `ww sandbox review`), reconnect an attached folder that is missing, or detach it with `ww sandbox detach <folder>`; then attach the folder.", WIN_DOC),
    g!(["sandbox_workspace_holds_ww_state"], C::SetupRequired, "Workspace contains werkWorker's own data",
        "The folder you use as workspace contains werkWorker's own settings, data, state or session store (for example a home directory used as workspace), or the workspace itself lies inside such a folder (`.werkworker` or werkWorker's own settings, data or state folders). A command could read or change them, so no sandboxed command was started. File tools refuse a workspace that lies inside such a folder and still work where the workspace only contains it.",
        "Use the project folder as workspace instead of a folder that holds werkWorker's settings and data or lies inside them, or move the store (`--store`) out of the workspace.", SEC),
    g!(["sandbox_scan_limit"], C::SetupRequired, "Workspace too large to verify",
        "Before every sandboxed command werkWorker walks the workspace to find the repository metadata, tool configuration and secret files it must protect. This workspace has more than 1,000,000 entries, more than 4,000 protected objects, or folders nested more than 128 levels deep, and an unchecked workspace is not used. Build output (`target`, `node_modules`) and copies of repositories are the usual cause.",
        "Delete what you do not need, or use a smaller project folder as workspace. Create projects without version control inside the workspace (`cargo new --vcs none`), or clone or run `git init` on the host outside the sandbox. `HUSKY=0` is set by werkWorker for commands.", SEC),
    g!(["sandbox_scan_unsafe"], C::SetupRequired, "Workspace cannot be verified completely",
        "The check before a sandboxed command found something it cannot judge safely, so no command was started: another file system below the workspace (a mount point or subvolume), a folder you may search but not list, a folder you own but cannot search, a protected path that is not valid UTF-8 or holds control characters, a folder that changed while it was checked, or a workspace that itself lies inside a protected folder (`.git`, `.github`, `.cargo`, `.vscode`, `.idea`, `.husky`, `.devcontainer`). The message names it.",
        "Move or rename the named path, fix its permissions (`chmod u+x` on a folder you own, or remove it), open the project folder instead of a protected folder inside it, or leave the mounted folder out of the workspace (use a project folder on one file system); then run the command again.", SEC),
    g!(["sandbox_review_required"], C::SetupRequired, "Sandbox-made changes need review",
        "The check after a sandboxed command (the post-run check) found something the sandbox changed or created that your own git or editor could run (repository or editor configuration, a replaced or removed protected file or folder, a link named like such a file), or a check could not be completed. Further sandboxed commands in this workspace are blocked until you have looked at it.",
        "Run `ww sandbox review` to list the findings, inspect or delete the objects, then `ww sandbox review --accept <path>` for each one you keep.", SEC),
    g!(["sandbox_review_store_unusable"], C::SetupRequired, "Sandbox review store cannot be used",
        "The folder where werkWorker keeps the findings of the post-run check (`werk-worker/sandbox-review` in the state directory), or one of its files, cannot be used: it belongs to another user, is a link, cannot be locked (or stays locked by another werkWorker process), or cannot be written. No sandboxed command was started. The message names the path and the reason.",
        "Fix the owner and permissions of the named path (it must belong to you and must not be a link), stop the other werkWorker process that holds the lock, or move the state directory to a local file system; then run the command again.", SEC),
    g!(["invocation_lock_unusable"], C::SetupRequired, "Sandbox lock cannot be used",
        "The invocation lock of the sandbox (invocation.lock in its provisioning folder) cannot be opened or is not an ordinary file, so werkWorker cannot tell whether a sandbox run is active. Nothing was changed.",
        "Run `ww sandbox doctor` to check the provisioning. If the lock file was replaced by a folder or a link, `ww sandbox remove` still works (it does not follow the link); then run `ww sandbox setup` again. If the file only cannot be opened, fix its owner and permissions first (it must be accessible by the Windows user who ran setup).", WIN_DOC),
    g!(["invocation_lock_denied"], C::SetupRequired, "Sandbox lock cannot be opened",
        "The invocation lock file of the sandbox (invocation.lock in its provisioning folder) exists but cannot be opened, so the removal cannot tell whether a sandbox run is active. Nothing was changed.",
        "Fix the owner and permissions of the file (it must belong to the Windows user who ran setup), or delete it when no sandbox run is active, then run `ww sandbox remove` again.", WIN_DOC),
    g!(["observe_key", "observe_key_exists", "observe_key_missing"], C::SetupRequired, "Exporter key problem",
        "The key file of the metrics exporter could not be created, read or removed.",
        "Use `ww observe key show-path` to find the file, then `ww observe key generate` or `ww observe key remove`.", "docs/cleanup.md"),
    g!(["observe_listen"], C::InvalidInput, "Exporter cannot listen",
        "The metrics exporter could not listen on the requested address.",
        "Choose a free local address and port, then start the exporter again.", "docs/cleanup.md"),
    g!(["sandbox_probe_failed"], C::SetupRequired, "Sandbox self-check failed",
        "A small test program could not run inside the sandbox.",
        "Run `ww sandbox doctor` and fix the first reported problem.", WIN_DOC),
    g!(["sandbox_requirement_unavailable"], C::SetupRequired, "Required sandbox feature missing",
        "The configuration demands a sandbox guarantee this machine cannot provide.",
        "Run `ww sandbox doctor`, then relax the requirement or provision the missing feature.", WIN_DOC),
    g!(["sandbox_contract_changed"], C::SetupRequired, "Sandbox setup changed",
        "The sandbox configuration, its provisioning or the reachable hosts (user host list, --net-allow, --net-preset, --grants) no longer match what was prepared or approved. Nothing ran.",
        "Run the action again to see and approve the current setup; if the backend changed unexpectedly, run `ww sandbox doctor`.", WIN_DOC),
    g!(["sandbox_workspace_unprepared"], C::SetupRequired, "Workspace not prepared for the sandbox",
        "The workspace has not been prepared so the sandbox account can use it.",
        "Prepare it with `ww sandbox create-workspace` or use a workspace created that way.", WIN_DOC),
    g!(["fetch_refused"], C::InvalidInput, "Dependency load refused",
        "`ww sandbox fetch` only loads dependencies it can check beforehand: a Cargo.lock whose packages come from crates.io or an allowed https git host, manifests inside the workspace, and a clean sandbox cache.",
        "Read the listed reasons; fix the lock file or manifests, or run `ww sandbox fetch --dry-run` to see the plan. Nothing was downloaded.", WIN_DOC),
    g!(["fetch_failed", "fetch_cleanup_failed"], C::Internal, "Dependency load failed",
        "`cargo fetch --locked` did not finish, or its temporary folder could not be removed.",
        "Check the network, then run `ww sandbox fetch` again. The temporary copy holds only manifests and can be deleted.", WIN_DOC),
    g!(["sandbox_busy"], C::Workspace, "Sandbox is busy",
        "A sandboxed command that conflicts with this one is running. On Windows: a sandbox run is active, or a werkWorker session is running a sandboxed tool call (the session takes the sandbox with its first sandboxed tool call and keeps it while that call or a background process it started is running; an idle session that has made no sandboxed call does not hold it); another run, attaching or detaching a folder must wait for it, and removing the sandbox is refused until it is free. On macOS and Linux: a sandboxed command is running in the same workspace (or in a workspace inside it or around it), started by another werkWorker process or by this one, or processes of an interrupted run are still alive; an exclusive command waits for every other one, and every command waits for an exclusive one; `ww uninstall` keeps the review store while one runs. Nothing is changed.",
        "Wait for the run or tool call to finish (or stop it, or cancel the session's background process), then try again. On macOS and Linux `ww sandbox status` shows what still runs.", SANDBOX_DOC),
    g!(["background_process_active"], C::Workspace, "Background process still running",
        "A sandboxed process that this werkWorker session started in the background is still running, so no further sandboxed tool call is admitted until it has finished. This is not a crash; nothing needs to be repaired.",
        "Check it with `process.status`, wait for it with `process.wait` or stop it with `process.cancel`, then continue. Do not run `ww sandbox remove` for this.", WIN_DOC),
    g!(["admin_required"], C::SetupRequired, "Administrator step required",
        "This one-time setup step needs administrator rights, which werkWorker never takes on its own.",
        "Run `ww sandbox setup` (or `ww sandbox remove`); it asks for the administrator approval itself. Advanced: run `ww-windows-provision` from an elevated terminal as described in the setup guide.", WIN_DOC),
    g!(["invalid_limits", "invalid_generation_limits", "profile_limit", "project_limit"], C::InvalidInput, "Invalid limits",
        "A limit value is missing, zero, too large or inconsistent.",
        "Correct the limit in the flag or configuration and try again.", SETUP),
    g!(["invalid_sandbox_config"], C::InvalidInput, "Invalid sandbox configuration",
        "The sandbox configuration file could not be read or contains unsupported values.",
        "Fix the file or regenerate it, then check it with `ww sandbox doctor`. For the saved host configuration run `ww sandbox remove` or delete the file native-sandbox.json in the werkworker folder of %APPDATA%, then `ww sandbox setup`.", WIN_DOC),
    g!(["unsafe_boundary", "unsafe_workspace"], C::Workspace, "Unsafe workspace boundary",
        "The workspace or path crosses a boundary werkWorker refuses to trust (for example a link out of the workspace).",
        "Use a plain directory you own as the workspace and avoid links that leave it.", SEC),
    // Cleanup
    g!(["cleanup_in_progress"], C::CleanupRequired, "Cleanup still running",
        "A previous sandboxed run is still being cleaned up.",
        "Wait a moment and retry; if it persists run `ww sandbox doctor`.", CLEAN),
    g!(["cleanup_required"], C::CleanupRequired, "Cleanup required first",
        "A previous run left sandbox objects whose removal was not confirmed, or (macOS) processes of an earlier run in this workspace are still alive after their host was lost.",
        "Run `ww sandbox status` first: if it says a sandbox run is active, wait for that run (nothing is wrong). Only when it reports no active run, the receipt (incomplete-run.json) is from a crash: run `ww sandbox remove` and then `ww sandbox setup` again. On macOS `ww sandbox status` lists the left-over job directories and their processes, and `ww sandbox remove` ends them and deletes the directories.", CLEAN),
    g!(["cleanup_failed", "cleanup_blocked"], C::CleanupRequired, "Cleanup failed",
        "Some data could not be removed, usually because it is in use or protected.",
        "Close programs using the files and run the cleanup command again.", CLEAN),
    g!(["cleanup_home", "cleanup_manifest", "cleanup_not_found", "cleanup_path"], C::InvalidInput, "Cleanup target rejected",
        "The cleanup target is missing, not recognised or outside the managed area.",
        "List what exists with `ww tmp list` or `ww cache list` and pick an entry from there.", CLEAN),
    g!(["data_include_config"], C::InvalidInput, "Settings need explicit confirmation",
        "This removal would delete saved settings or permissions, which are kept unless you ask for them.",
        "Add `--include-config` to the `ww data purge` command, after checking `ww data list`.", CLEAN),
    g!(["data_protected_path"], C::InvalidInput, "Path is protected",
        "The data or program file lies inside a git repository or below a `target` directory, which werkWorker never deletes from.",
        "Remove it by hand if you are sure, or point `WERK_WORKER_INSTALL_DIR` and the store options at a location outside the repository.", CLEAN),
    g!(["data_workspace_not_empty"], C::CleanupRequired, "Workspace folder not removed",
        "The kept sandbox workspace is your folder: purge only removes it while it is an empty, plain folder, and it is not (it has content, is a link, or changed since it was listed).",
        "Look at the folder yourself and delete it by hand if it is not needed, or set up with `ww sandbox setup --workspace <new folder>`.", CLEAN),
    g!(["uninstall_provisioned"], C::CleanupRequired, "Sandbox still set up",
        "A Windows process sandbox is still provisioned. Uninstalling now would delete the helper needed to remove it.",
        "Run `ww sandbox remove` first, then `ww uninstall` again.", CLEAN),
    g!(["uninstall_failed"], C::CleanupRequired, "Uninstall incomplete",
        "Some programs, data or the PATH entry could not be removed, usually because they are in use.",
        "Close programs using them and run `ww uninstall` again; `--dry-run` shows what is left.", CLEAN),
    // Limits
    g!(["resource_limit"], C::LimitMemory, "Resource limit reached",
        "The process hit its memory or CPU budget and was stopped.",
        "Reduce the work or raise the limit with `--process-limits` if the host allows it.", SEC),
    g!(["file_limit", "listing_limit"], C::LimitOutput, "Too many files",
        "The operation touched more files or entries than the safety limit allows.",
        "Narrow the path or pattern and retry."),
    g!(["body_limit", "output_limit", "input_limit", "network_limit", "search_page_limit"], C::LimitOutput, "Size limit reached",
        "The data was larger than the safety limit for one request or result.",
        "Ask for a smaller range or use a narrower query."),
    g!(["job_limit", "agent_limit", "agent_capacity", "queue_limit", "session_limit", "skill_limit", "browser_limit", "browser_action_limit", "browser_network_limit", "browser_step_too_large", "agents_active"], C::LimitProcess, "Concurrency or count limit reached",
        "Too many jobs, agents, sessions or actions are active at once.",
        "Wait for running work to finish or stop some of it, then retry."),
    g!(["artifact_limit"], C::LimitOutput, "Artifact limit reached",
        "The run stored more artifacts than the limit allows.",
        "Remove or reuse existing artifacts, or request fewer outputs."),
    g!(["timeout", "command_timeout", "connection_timeout", "network_timeout", "transport_timeout", "admission_timeout", "token_count_timeout", "reasoning_timeout", "generation_limits_timeout"], C::LimitTime, "Timed out",
        "The operation did not finish within its time limit.",
        "Retry, or raise the time limit if the work legitimately needs longer."),
    g!(["wall_budget", "step_budget", "tool_budget", "request_budget"], C::LimitTime, "Run budget used up",
        "The run used its allowed time, steps, tools or requests.",
        "Start a new run or raise the budget in the run limits."),
    // Filesystem and workspace
    g!(["path_denied"], C::SandboxDeniedWrite, "Path not allowed",
        "The path is outside the workspace or is protected from this action.",
        "Use a path inside the workspace; writes are allowed only in the workspace and its private temp directory.", SEC),
    g!(["write_conflict", "workspace_conflict", "artifact_conflict", "tool_conflict", "tool_version_conflict", "scope_conflict", "command_conflict"], C::Workspace, "Conflicting change",
        "The file or state changed since it was last read, or another action holds it.",
        "Read the current state again and redo the change on top of it."),
    g!(["filesystem_unsupported"], C::Workspace, "File system not supported",
        "The workspace file system lacks features werkWorker needs to isolate it safely.",
        "Move the workspace to a local NTFS, APFS or ext4 drive.", WIN_DOC),
    g!(["workspace_identity_unavailable"], C::Workspace, "Workspace identity unavailable",
        "This folder has no durable identity, so the features that remember a folder cannot work here: saved tool permissions (\"save access\") and session resume. This is a fixed limit of the file system, not a temporary error: it is always the case on macOS and on Linux on every file system except ext4 with file birth times (ext4 created with 256-byte inodes, the default; ext2 and ext3 mounted through the ext4 driver have none), while Windows NTFS provides a durable identity.",
        "Retrying does not help. Work in this folder without saved permissions and session resume (permissions are asked again each session), or use a folder on a file system that provides a durable identity."),
    g!(["workspace_busy", "busy", "session_busy"], C::Workspace, "Already in use",
        "Another run or session currently owns this workspace or session.",
        "Wait for it to finish, or stop it with `ww sessions` before continuing."),
    g!(["root_required", "config_path", "project_path", "artifact_denied", "artifact_unavailable", "artifacts_unavailable"], C::Workspace, "Path problem",
        "A required directory, file or artifact is missing or not usable.",
        "Check the path and permissions, then retry.", PROJECT),
    g!(["binary_file", "encoding_error", "project_encoding"], C::InvalidInput, "Not readable as text",
        "The file is binary or not valid UTF-8.",
        "Use a tool that handles binary files, or convert the file to UTF-8."),
    g!(["io_error", "store_error"], C::Internal, "File operation failed",
        "The operating system rejected a read or write.",
        "Check disk space and permissions, then retry."),
    // Processes
    g!(["invalid_argv", "invalid_stdin", "invalid_process_invocation", "process_io"], C::InvalidInput, "Invalid process request",
        "The command, its arguments or its input could not be used as given.",
        "Pass the program and each argument separately and keep input as plain text."),
    g!(["cancelled", "closed", "already_terminal", "not_interrupted"], C::Internal, "Run ended or cancelled",
        "The run was cancelled or had already finished.",
        "Start a new run if more work is needed."),
    g!(["outcome_unknown"], C::Internal, "Outcome unknown",
        "The action was interrupted, so it may or may not have taken effect.",
        "Inspect the real state before repeating the action.", RECOVERY),
    g!(["unsupported_capability", "unsupported", "unsupported_option", "browser_streaming_unsupported"], C::SetupRequired, "Not supported here",
        "This platform, profile or provider does not support the requested capability.",
        "Choose another profile or provider, or skip this feature."),
    g!(["unknown_native_tool", "unknown_tool", "unknown_command", "unknown_method", "unknown_request", "unknown_profile", "unknown_skill"], C::InvalidInput, "Unknown name",
        "The tool, command, profile or request name does not exist.",
        "Use the list command for that kind (for example `ww tools list` or `ww profiles list`) and pick a valid name."),
    g!(["unknown_job", "job_denied"], C::InvalidInput, "Job not available",
        "The job does not exist or belongs to another run.",
        "Use a job id returned by this run."),
    // Network
    g!(["url_denied", "origin_denied", "browser_site", "browser_scope"], C::SandboxDeniedNetwork, "Address not allowed",
        "The URL or site is not on the allowed list for this run.",
        "Approve the exact origin when asked, or use an allowed address.", BROWSER),
    g!(["network_denied", "redirect_denied", "method_denied", "transport_denied", "route_denied"], C::SandboxDeniedNetwork, "Network access blocked",
        "The policy blocks this network request, redirect, method or insecure transport.",
        "Use an allowed HTTPS address (or loopback HTTP) or change the network policy deliberately.", SEC),
    g!(["invalid_url"], C::InvalidInput, "Invalid URL",
        "The value is not an absolute HTTP(S) URL.",
        "Give a full URL such as https://example.com/path."),
    g!(["http_client", "network_error", "transport_error", "transport_lost", "lost_connection", "connection_task", "not_connected", "interrupted_stream"], C::Provider, "Connection problem",
        "The network connection failed or dropped.",
        "Check that the server is reachable and retry.", PROVIDER),
    // Browser
    g!(["browser_unavailable", "browser_disabled", "browser_session_missing", "browser_workspace"], C::SetupRequired, "Browser not available",
        "The browser runtime is not installed, disabled or has no open session.",
        "Install or enable the browser runtime as described in the setup guide.", BROWSER),
    g!(["browser_action_failed", "browser_failed", "browser_changed", "browser_download", "browser_image", "browser_protocol", "browser_takeover", "browser_already_open", "browser_busy", "browser_strategy_recovery"], C::Internal, "Browser action failed",
        "The browser could not complete the requested action.",
        "Take a fresh snapshot of the page and try a different action or element.", BROWSER),
    g!(["invalid_browser_target", "invalid_browser_action", "invalid_browser_coordinates", "browser_mode", "browser_command"], C::InvalidInput, "Invalid browser target",
        "The element, coordinates or action does not match the current page.",
        "Take a fresh snapshot and choose a target from it.", BROWSER),
    g!(["browser_approval", "browser_permission", "browser_script_approval", "browser_control_denied", "browser_denied", "browser_settings", "browser_settings_changed"], C::Approval, "Browser approval needed",
        "The browser action needs approval or the approved settings changed.",
        "Approve the action when prompted or review the browser settings.", BROWSER),
    // Policy and approvals
    g!(["capability_denied", "ancestor_denied", "agent_denied", "agent_scope", "delegation_disabled", "delegation_level", "reasoning_scope"], C::Approval, "Not permitted by policy",
        "The active profile or parent run does not allow this capability.",
        "Switch to a profile that allows it, or run without that tool.", SEC),
    g!(["protected_path"], C::Approval, "Protected path",
        "The target holds werkWorker, repository or user-configuration data that this tool may not change; `.werkworker` and werkWorker's own data may not be read either. `werk.fetch_output` and the on-disk check also refuse the paths that otherwise need a one-time approval (secret files such as `.env*`, `*.pem` and `*.key` for reading and writing; auto-run names such as `.vscode`, `.husky`, `.github/workflows`, `.idea`, `.devcontainer`, `.npmrc` and `.cargo/config.toml` for writing). The same applies to every path when the workspace itself lies inside such a folder. No profile unlocks it.",
        "Choose another path, or use the project folder as workspace instead of a folder inside protected data. For a path that needs approval, use the file tools and answer Allow once, or change it yourself outside ww.", SEC),
    g!(["protected_path_approval"], C::Approval, "Protected path needs approval",
        "This path needs a fresh one-time approval every time: writing an auto-run name, or reading or writing a secret file.",
        "Answer with Allow once or Deny.", SEC),
    g!(["approval_denied"], C::Approval, "Approval denied",
        "The request was denied, so the action did not run.",
        "Ask again and approve it if you want it to proceed."),
    g!(["approval_expired", "approval_pending", "stale_request", "grant_revoked", "permission_command", "interaction_required", "confirmation_required"], C::Approval, "Approval needed or expired",
        "An approval or answer is pending, expired or was withdrawn.",
        "Respond to the pending prompt, or repeat the action to get a fresh one."),
    // Provider
    g!(["auth_error", "missing_key", "project_credentials"], C::Provider, "Authentication problem",
        "The server rejected the key or no key is configured.",
        "Set the correct API key (for example with `ww setup`) and retry.", SETUP),
    g!(["provider_error", "provider_unavailable", "model_unavailable", "inference_unresolved", "model_empty_response", "model_feedback_echo", "invalid_response", "invalid_stream"], C::Provider, "Model provider problem",
        "The model server failed or returned an unusable answer.",
        "Check that the model server is running and retry.", PROVIDER),
    g!(["provider_required", "conflicting_provider", "provider_route_pinned", "provider_disclosure_denied", "invalid_provider_routing", "invalid_deployment", "invalid_service", "protocol_mismatch", "invalid_model_catalog"], C::Provider, "Provider configuration problem",
        "The provider choice, routing or server type is missing or not allowed.",
        "Run `ww setup` or fix the provider settings, then retry.", PROVIDER),
    g!(["context_overflow", "context_limit_unknown", "context_limit_updated", "compaction_no_progress", "compaction_rejected", "model_output_limit", "model_output_recovery_stalled"], C::Provider, "Model context limit",
        "The conversation or answer did not fit the model's context window.",
        "Start a new session or switch to a model with a larger context."),
    g!(["images_unsupported", "image_limit", "image_request_rejected", "image_answer", "invalid_image"], C::InvalidInput, "Image problem",
        "The model or request cannot use these images.",
        "Use a model with image support, or attach fewer and smaller images."),
    g!(["output_limit_exceeded"], C::Provider, "Output length rejected",
        "The server refused the requested answer length because it exceeds what the model allows.",
        "Lower the maximum output tokens in `ww setup`, or pick a model with a larger output limit."),
    g!(["unsupported_tool_calling"], C::Provider, "Tool calling not supported",
        "The server reports that this model cannot call tools.",
        "Pick a model with tool calling in `ww setup`, or use a profile that needs no tools.", PROVIDER),
    g!(["unsupported_image_input"], C::InvalidInput, "Image input not supported",
        "The server reports that this model or backend cannot read images.",
        "Use a model with vision support (and its projector/mmproj file), or send the task without images."),
    g!(["unsupported_chat_options", "unsupported_api_options"], C::Provider, "Request option rejected",
        "The server does not support one of the request options this model route was given.",
        "Remove custom options such as temperature or stop from the provider settings in `ww setup`, then retry.", PROVIDER),
    g!(["unknown_output"], C::InvalidInput, "Output not known to this session",
        "The output id was not reported by a job of this session on this Werk server (with this credential). Only outputs listed by `werk.get_job` or a finished native task can be saved; ids from other sessions, subagents or servers are refused.",
        "Run `werk.get_job` for the job again to list its outputs, then use an id from that list."),
    g!(["output_too_large"], C::Provider, "Output too large",
        "The output is larger than the 64 MiB download limit (or the server declared a larger size).",
        "Fetch it another way, or ask the server for a smaller output. Nothing was written."),
    g!(["output_incomplete"], C::Provider, "Output not completely received",
        "The download failed, was cut short, or its length did not match what the server declared (no Content-Length, a different Content-Length, or another size than the job listed). The whole download must finish within the connection's timeout_ms (at most 600000 ms = 600 s).",
        "Retry `werk.fetch_output`; on a slow link to a remote server raise `timeout_ms` first (at most 600 s). On a very slow link a large output cannot be fetched with this tool: 64 MiB at 100 KiB/s needs about 11 minutes. Nothing was written."),
    g!(["output_unavailable"], C::Provider, "Output no longer available",
        "The server no longer has this output (expired or removed), or the job does not list it.",
        "Run the job again, or `werk.get_job` to see which outputs exist. Nothing was written."),
    g!(["reasoning_pending", "reasoning_unavailable", "invalid_reasoning_effort", "invalid_reasoning_profile", "invalid_reasoning_tier"], C::Provider, "Reasoning setting problem",
        "The requested reasoning level is not available for this model.",
        "Pick a reasoning level the model supports in `ww setup` or the TUI."),
    g!(["subagent_model", "subagent_model_unavailable", "subagent_model_unsupported", "agent_one_shot", "agent_recovery", "delegated_report_missing"], C::Provider, "Subagent problem",
        "A subagent could not start or finish with the chosen model or mode.",
        "Check the subagent settings and retry.", SUB),
    // Progress guards
    g!(["repetition_limit", "check_no_progress", "read_no_progress", "repair_no_progress", "repair_cycle_exhausted", "review_no_progress", "script_exhausted", "completion_failed", "completion_stalled", "completion_state", "deadlock_detected"], C::Internal, "Run stopped: no progress",
        "The run repeated itself or made no progress, so it was stopped on purpose.",
        "Give the agent a more specific instruction or change the approach, then start a new run.", RECOVERY),
    g!(["work_cycle_check_required", "verification_runtime_error", "invalid_verification"], C::Internal, "Check required",
        "A required check could not run or has not passed yet.",
        "Run the project's check and fix what it reports.", "docs/work-cycle.md"),
    // Store and sessions
    g!(["store_owned"], C::Workspace, "Session store in use",
        "Another werkWorker process owns this session store.",
        "Close the other werkWorker window or use a different `--store`."),
    g!(["store_conflict", "store_corrupt", "store_version", "invalid_store", "message_invariant", "outcome_conflict", "principal_conflict"], C::Internal, "Session store problem",
        "The stored session data is inconsistent, from another version or changed concurrently.",
        "Retry; if it persists export the session with `ww sessions export` and start a new one."),
    g!(["not_found", "invalid_id", "invalid_cursor", "invalid_title", "not_started", "not_initialized", "resume_required", "session_required"], C::InvalidInput, "Not found or not ready",
        "The session, run, item, file or folder does not exist or is not in the right state.",
        "Check the id (`ww sessions list`) or the path you gave, then retry."),
    // Input validation
    g!(["invalid_arguments", "invalid_params", "invalid_pattern", "invalid_schema", "invalid_output", "invalid_envelope", "invalid_metadata", "invalid_resource", "invalid_tool_calls", "invalid_reconciliation", "validation_error", "invalid_discovery", "invalid_harness", "harness_version"], C::InvalidInput, "Invalid input",
        "The request did not match the expected format.",
        "Check the arguments against the tool or API reference and retry."),
    g!(["invalid_profile", "invalid_skill", "skill_conflict", "similar_disabled"], C::InvalidInput, "Invalid profile or skill",
        "The profile or skill definition is invalid or conflicts with another.",
        "Fix or rename it and list the available ones with `ww profiles list` or `ww skills list`."),
    g!(["project_config", "project_connection", "project_context_hash", "project_context_version", "project_instructions_required", "defaults_save_failed"], C::Workspace, "Project configuration problem",
        "The project settings are missing, changed or could not be saved.",
        "Review the project configuration and approve or fix it.", PROJECT),
    g!(["setup_requires_tui", "terminal_required", "engine_required"], C::SetupRequired, "Interactive terminal required",
        "This step needs an interactive terminal or an engine that is not available here.",
        "Run it in a normal terminal, or pass the settings as command-line options.", SETUP),
    // Internal
    g!(["internal", "test_error", "actor_failed"], C::Internal, "Internal error",
        "werkWorker hit an unexpected internal condition.",
        "Retry; if it persists report it with the session export from `ww sessions export`."),
];

fn find(code: &str) -> Option<&'static Group> {
    CATALOG.iter().find(|group| group.codes.contains(&code))
}

/// All codes with a catalog entry.
pub fn known_codes() -> impl Iterator<Item = &'static str> {
    CATALOG.iter().flat_map(|group| group.codes.iter().copied())
}

/// Look up the guide for a code. Unknown codes get a generic entry (`known == false`).
pub fn guide(code: &str) -> ErrorGuide {
    match find(code) {
        Some(group) => ErrorGuide {
            code: code.into(),
            title: group.title.into(),
            cause: group.cause.into(),
            next_step: group.next_step.into(),
            doc: (!group.doc.is_empty()).then_some(group.doc),
            category: group.category,
            known: true,
        },
        None => ErrorGuide {
            code: code.into(),
            title: "Operation failed".into(),
            cause: "werkWorker reported an error that has no plain-language description yet."
                .into(),
            next_step: "Read the details below, retry, and report the code if it persists.".into(),
            doc: None,
            category: ErrorCategory::Internal,
            known: false,
        },
    }
}

/// Metrics category for a code.
pub fn category(code: &str) -> ErrorCategory {
    guide(code).category
}

/// Multi-line text for the CLI. Always keeps the code in brackets and the original message.
pub fn render_error(error: &WorkerError) -> String {
    let guide = guide(&error.code);
    if !guide.known {
        return format!("Error [{}]: {}", error.code, error.message);
    }
    let mut text = format!("Error [{}]: {}\n", error.code, guide.title);
    text.push_str(&format!("  Cause: {}\n", guide.cause));
    text.push_str(&format!("  Next step: {}\n", guide.next_step));
    if !error.message.is_empty() {
        text.push_str(&format!("  Details: {}\n", error.message));
    }
    if let Some(doc) = guide.doc {
        text.push_str(&format!("  See: {doc}\n"));
    }
    text.truncate(text.trim_end().len());
    text
}

/// One-line text for a failed tool result: title and next step, code in brackets.
pub fn render_tool_error(code: &str) -> String {
    let guide = guide(code);
    if !guide.known {
        return format!("Failed [{code}]");
    }
    format!("{} - {} [{code}]", guide.title, guide.next_step)
}

/// Plain-text note for a finished process tool result with a non-zero exit code.
pub fn process_exit_note(result: &crate::ToolResult) -> Option<String> {
    let code = result.data.get("exit_code")?.as_i64()?;
    let hint = exit_code_hint(code)?;
    let shown = if (0..=255).contains(&code) {
        code.to_string()
    } else {
        format!("{:#X}", code as u32)
    };
    Some(format!("exit code {shown}: {hint}"))
}

/// Value of `data.hint` when cargo could not find dependencies because the sandbox is offline.
pub const HINT_DEPENDENCIES_MISSING_OFFLINE: &str = "dependencies_missing_offline";

/// True when a process's stderr shows cargo failing because `CARGO_NET_OFFLINE` is set and the
/// dependencies are not in the cargo cache. Content-free: only this boolean is kept.
pub fn dependencies_missing_offline(stderr: &str) -> bool {
    let text = stderr.to_ascii_lowercase();
    if text.contains("attempting to make an http request, but --offline was specified") {
        return true;
    }
    text.contains("offline")
        && [
            "failed to download",
            "no matching package named",
            "failed to load source for dependency",
        ]
        .iter()
        .any(|phrase| text.contains(phrase))
}

/// Value of `data.hint` when a program failed to remove or rename a folder in an attached folder.
pub const HINT_EXISTING_FOLDER_KEPT: &str = "existing_folder_kept";

/// True when a process's stderr looks like a program being refused while removing, renaming or
/// moving something. Content-free: only this boolean is kept (and only for attached folders).
pub fn existing_folder_kept(stderr: &str) -> bool {
    let text = stderr.to_ascii_lowercase();
    let refused = [
        "access is denied",
        "os error 5",
        "permission denied",
        "eacces",
        "eperm",
    ]
    .iter()
    .any(|phrase| text.contains(phrase));
    refused
        && [
            "remov", "delet", "renam", "rmdir", "unlink", "move", "clean",
        ]
        .iter()
        .any(|verb| text.contains(verb))
}

/// Plain text for a bounded `data.hint` value of a process tool result.
pub fn process_hint_text(hint: &str) -> Option<&'static str> {
    match hint {
        HINT_DEPENDENCIES_MISSING_OFFLINE => Some(
            "Dependencies not downloaded: Builds in the sandbox run offline; the dependencies of this project are not in the cargo cache yet. Run `ww sandbox fetch` in this project folder, then run the command again.",
        ),
        HINT_EXISTING_FOLDER_KEPT => Some(
            "Folder kept: The command was refused while removing or renaming something. If that was a folder that already existed when this project folder was attached, the sandbox may not rename or delete it (it can still change and delete the files inside it). Delete or rename that folder yourself, or let the sandbox create it after attaching (for example a `target` folder that the sandbox made).",
        ),
        _ => None,
    }
}

/// Plain-text note for a process tool result carrying a known `data.hint`.
pub fn process_hint_note(result: &crate::ToolResult) -> Option<String> {
    process_hint_text(result.data.get("hint")?.as_str()?).map(str::to_owned)
}

/// Translate a Windows NTSTATUS / Win32 exit code of a sandboxed program into plain text.
pub fn windows_status_text(code: i64) -> Option<&'static str> {
    Some(match code as u32 {
        0xC000_0142 => {
            "A program could not initialize under the sandbox (a required DLL failed to start). Run `ww sandbox doctor`."
        }
        0xC000_0135 => {
            "A program could not start because a required DLL was not found. The sandbox exposes only the provisioned toolchain."
        }
        0xC000_0005 => "The program crashed with an access violation.",
        0xC000_013A => "The program was terminated (Ctrl-C or console close).",
        0xC000_0409 => "The program aborted after a stack buffer overrun or fail-fast check.",
        0xC000_00FD => "The program crashed with a stack overflow.",
        0xC000_0022 => {
            "Access was denied by the sandbox: writes are allowed only in the workspace and its private temp directory."
        }
        5 => {
            "Access was blocked by the sandbox: writes are allowed only in the workspace and its private temp directory."
        }
        2 | 3 => "The program could not find a file or path it needs inside the sandbox.",
        _ => return None,
    })
}

/// Hint for a process exit code on any platform; `None` when nothing useful is known.
pub fn exit_code_hint(code: i64) -> Option<&'static str> {
    if code == 0 {
        return None;
    }
    windows_status_text(code).or(match code {
        126 => Some("The program was found but could not be executed."),
        127 => Some("The program was not found."),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn collect_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_files(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    fn is_code(code: &str) -> bool {
        !code.is_empty()
            && code
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    }

    /// Finds `"code"` literals right after constructors, across line breaks.
    fn scan_codes(text: &str) -> Vec<String> {
        let mut found = vec![];
        for needle in [
            "WorkerError::new(",
            "WorkerError::transient(",
            "ToolResult::error(",
            "error_code = Some(",
        ] {
            for (at, _) in text.match_indices(needle) {
                let mut rest = text[at + needle.len()..].trim_start();
                if needle == "ToolResult::error(" && !rest.starts_with('"') {
                    // ToolResult::error(Outcome::X, "code")
                    match rest.find(',') {
                        Some(comma) => rest = rest[comma + 1..].trim_start(),
                        None => continue,
                    }
                }
                if let Some(rest) = rest.strip_prefix('"')
                    && let Some(end) = rest.find('"')
                    && is_code(&rest[..end])
                {
                    found.push(rest[..end].to_string());
                }
            }
        }
        // browser_control.rs helper: error("code", "message")
        for (at, _) in text.match_indices("error(\"") {
            let before = text[..at].chars().last();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ':' || c == '.') {
                continue;
            }
            let rest = &text[at + 7..];
            if let Some(end) = rest.find('"')
                && rest[end..].starts_with("\", \"")
                && is_code(&rest[..end])
            {
                found.push(rest[..end].to_string());
            }
        }
        found
    }

    #[test]
    fn every_source_error_code_has_a_catalog_entry() {
        let mut files = vec![];
        collect_files(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        let known: HashSet<&str> = known_codes().collect();
        let mut missing = std::collections::BTreeSet::new();
        let mut total = 0;
        for file in files {
            if file.ends_with("error_guide.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            for code in scan_codes(&text) {
                total += 1;
                if !known.contains(code.as_str()) {
                    missing.insert(format!("{code} ({})", file.display()));
                }
            }
        }
        assert!(total > 200, "scan looks broken: only {total} codes found");
        assert!(
            missing.is_empty(),
            "codes without catalog entry: {missing:#?}"
        );
    }

    #[test]
    fn catalog_has_no_duplicate_codes_and_complete_text() {
        let mut seen = HashSet::new();
        for group in CATALOG {
            assert!(!group.title.is_empty() && !group.cause.is_empty());
            assert!(group.next_step.ends_with('.') && group.cause.ends_with('.'));
            for code in group.codes {
                assert!(seen.insert(*code), "duplicate catalog code {code}");
            }
        }
    }

    /// The failure rule (design 3.8, D13): the network codes name a run that did not start, give a
    /// way out that exists on every platform, and never say the run went on without network.
    #[test]
    fn the_network_failure_codes_describe_a_run_that_did_not_start() {
        for code in [
            "network_unavailable",
            "sandbox_network_ca_missing",
            "network_probe_failed",
            "proxy_bind_failed",
        ] {
            let guide = guide(code);
            assert!(guide.known, "{code}");
            let text =
                format!("{} {} {}", guide.title, guide.cause, guide.next_step).to_lowercase();
            for stale in [
                "started without network",
                "without network",
                "has no network for this run",
            ] {
                assert!(!text.contains(stale), "{code}: {stale}");
            }
            assert!(text.contains("did not start"), "{code}: {text}");
            assert!(guide.next_step.contains("--net-off"), "{code}");
        }
        // This platform's cause and fix, not another one's.
        let unavailable = guide("network_unavailable");
        let ca = guide("sandbox_network_ca_missing");
        #[cfg(target_os = "macos")]
        {
            assert!(unavailable.cause.contains("Seatbelt"));
            assert!(ca.cause.contains("/private/etc/ssl/cert.pem"));
            assert!(!unavailable.next_step.contains("--network"));
        }
        #[cfg(target_os = "linux")]
        {
            assert!(unavailable.cause.contains("bubblewrap"));
            assert!(ca.next_step.contains("ca-certificates"));
            assert!(!unavailable.next_step.contains("--network"));
        }
        #[cfg(windows)]
        {
            assert!(unavailable.next_step.contains("ww sandbox setup --network"));
            assert!(ca.next_step.contains("--ca-bundle"));
        }
    }

    #[test]
    fn protected_path_codes_have_their_own_guides() {
        let blocked = guide("protected_path");
        assert_eq!(blocked.title, "Protected path");
        assert!(blocked.cause.contains("No profile unlocks it"));
        assert!(blocked.cause.contains("`.werkworker`"));
        assert!(blocked.cause.contains("`werk.fetch_output`"));
        assert!(blocked.next_step.contains("Choose another path"));
        assert!(blocked.next_step.contains("Allow once"));
        assert!(blocked.next_step.contains("outside ww"));
        let asked = guide("protected_path_approval");
        assert!(asked.cause.contains("fresh one-time approval"));
        assert!(asked.next_step.contains("Allow once or Deny"));
        assert_ne!(blocked.title, guide("capability_denied").title);
    }

    #[test]
    fn the_windows_attach_refusal_has_its_own_guide_with_the_way_out() {
        let attach = guide("attach_sandbox_object");
        assert_ne!(attach.title, guide("attach_metadata_unsafe").title);
        assert!(attach.cause.contains("Nothing was attached or recorded"));
        assert!(attach.cause.contains("`ww sandbox review` lists nothing"));
        assert!(attach.next_step.contains("`move "));
        assert!(attach.next_step.contains("Never take ownership"));
        assert!(
            attach
                .next_step
                .contains("`ww sandbox attach <folder>` again")
        );
        // The guides that speak about objects the sandbox wrote give the same way out.
        for code in [
            "attach_metadata_unsafe",
            "review_unresolved",
            "project_untrusted",
        ] {
            let text = guide(code).next_step;
            assert!(text.contains("`move "), "{code}: {text}");
            assert!(
                !text.contains("never take ownership of it)"),
                "{code}: {text}"
            );
        }
        // review_unresolved is shared with macOS and Linux: the Windows sentence says so.
        assert!(
            guide("review_unresolved")
                .next_step
                .contains("On Windows, objects owned by")
        );
    }

    #[test]
    fn catalog_docs_exist() {
        for group in CATALOG {
            if !group.doc.is_empty() {
                let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(group.doc);
                assert!(path.exists(), "missing doc {}", group.doc);
            }
        }
    }

    #[test]
    fn windows_status_translation() {
        assert!(
            windows_status_text(0xC000_0142)
                .unwrap()
                .contains("initialize under the sandbox")
        );
        // Negative i32 exit codes map to the same status.
        assert!(windows_status_text(0xC000_0142u32 as i32 as i64).is_some());
        assert!(
            windows_status_text(0xC000_0135)
                .unwrap()
                .contains("DLL was not found")
        );
        assert!(
            windows_status_text(0xC000_0005)
                .unwrap()
                .contains("access violation")
        );
        assert!(
            windows_status_text(0xC000_013A)
                .unwrap()
                .contains("terminated")
        );
        assert!(
            windows_status_text(0xC000_0409)
                .unwrap()
                .contains("fail-fast")
        );
        assert!(
            windows_status_text(0xC000_00FD)
                .unwrap()
                .contains("stack overflow")
        );
        assert!(
            windows_status_text(5)
                .unwrap()
                .contains("blocked by the sandbox")
        );
        assert_eq!(windows_status_text(1), None);
        let mut result =
            crate::ToolResult::ok(serde_json::json!({"exit_code": 0xC000_0142u32 as i32}));
        assert_eq!(
            process_exit_note(&result).unwrap(),
            "exit code 0xC0000142: A program could not initialize under the sandbox (a required DLL failed to start). Run `ww sandbox doctor`."
        );
        result.data = serde_json::json!({"exit_code": 0});
        assert_eq!(process_exit_note(&result), None);
        assert_eq!(exit_code_hint(0), None);
        assert_eq!(exit_code_hint(127), Some("The program was not found."));
    }

    #[test]
    fn existing_folder_hint_detection_and_rendering() {
        for stderr in [
            "error: failed to remove build artifact

Caused by:
  Access is denied. (os error 5)",
            "rm: cannot remove 'target': Permission denied",
            "EPERM: operation not permitted, rmdir 'dist'",
            "Error: EACCES: permission denied, rename 'build' -> 'old'",
        ] {
            assert!(existing_folder_kept(stderr), "{stderr}");
        }
        for stderr in [
            "",
            "error[E0425]: cannot find value `x` in this scope",
            "Access is denied. (os error 5) while opening the file",
            "test result: FAILED. 1 passed; 1 failed",
        ] {
            assert!(!existing_folder_kept(stderr), "{stderr}");
        }
        let result = crate::ToolResult::ok(
            serde_json::json!({"exit_code": 101, "hint": HINT_EXISTING_FOLDER_KEPT}),
        );
        let note = process_hint_note(&result).unwrap();
        assert!(
            note.contains("may not rename or delete it")
                && note.contains("Delete or rename that folder yourself"),
            "{note}"
        );
    }

    #[test]
    fn offline_dependency_hint_detection_and_rendering() {
        for stderr in [
            "error: failed to get `serde` as a dependency of package `a v0.1.0`

Caused by:
  attempting to make an HTTP request, but --offline was specified",
            "error: no matching package named `serde` found
location searched: registry `crates-io`
as a reminder, you're using offline mode (--offline) which can sometimes cause surprising resolution failures",
            "error: failed to download `serde v1.0.0`
Caused by: unable to get packages from source, offline",
            "error: failed to load source for dependency `rand`
Caused by: offline mode",
        ] {
            assert!(dependencies_missing_offline(stderr), "{stderr}");
        }
        for stderr in [
            "",
            "error[E0425]: cannot find value `x` in this scope",
            "error: failed to download `serde` (connection reset)",
            "error: no matching package named `x` found",
            "test result: FAILED. 1 passed; 1 failed",
        ] {
            assert!(!dependencies_missing_offline(stderr), "{stderr}");
        }
        let mut result = crate::ToolResult::ok(
            serde_json::json!({"exit_code": 101, "hint": HINT_DEPENDENCIES_MISSING_OFFLINE}),
        );
        assert_eq!(
            process_hint_note(&result).unwrap(),
            "Dependencies not downloaded: Builds in the sandbox run offline; the dependencies of this project are not in the cargo cache yet. Run `ww sandbox fetch` in this project folder, then run the command again."
        );
        result.data = serde_json::json!({"hint": "unknown"});
        assert_eq!(process_hint_note(&result), None);
    }

    #[test]
    fn the_busy_guide_covers_macos_and_linux_and_links_the_platform_doc() {
        let text = render_error(&WorkerError::new("sandbox_busy", "x"));
        assert!(text.contains("macOS") && text.contains("Linux"), "{text}");
        assert!(text.contains("same workspace"), "{text}");
        assert!(text.ends_with(&format!("See: {SANDBOX_DOC}")), "{text}");
    }

    #[test]
    fn cli_rendering_snapshots() {
        let error = WorkerError::new("sandbox_unavailable", "probe failed");
        assert_eq!(
            render_error(&error),
            format!(
                "Error [sandbox_unavailable]: Sandbox not available\n  Cause: The process sandbox required by this profile is not set up or failed its probe on this machine.\n  Next step: {SANDBOX_NEXT}\n  Details: probe failed\n  See: {SANDBOX_DOC}"
            )
        );
        #[cfg(target_os = "linux")]
        assert!(
            SANDBOX_NEXT.contains("setup --toolchain")
                && SANDBOX_DOC == "docs/linux-process-tree.md"
        );
        #[cfg(windows)]
        assert!(SANDBOX_NEXT.contains("On Windows `ww sandbox setup`") && SANDBOX_DOC == WIN_DOC);
        #[cfg(not(any(windows, target_os = "linux")))]
        assert!(SANDBOX_NEXT.contains("`ww sandbox setup`"));
        assert_eq!(
            render_error(&WorkerError::new("sandbox_setup_unsupported", "x")),
            format!(
                "Error [sandbox_setup_unsupported]: Guided sandbox setup not available here\n  Cause: This sandbox step is not available on this system: `ww sandbox setup`, `remove`, `status` and `review` exist on Windows, Linux and macOS; `attach`, `detach` and `fetch` exist only on Windows.\n  Next step: Use the sandbox mode that fits this system; see `ww sandbox doctor`.\n  Details: x\n  See: {WIN_DOC}"
            )
        );
        let cleanup = render_error(&WorkerError::new("cleanup_required", "x"));
        assert!(cleanup.contains("`ww sandbox status`") && cleanup.contains("`ww sandbox remove`"));
        let unknown = WorkerError::new("brand_new_code", "something odd");
        assert_eq!(
            render_error(&unknown),
            "Error [brand_new_code]: something odd"
        );
        assert_eq!(
            render_tool_error("path_denied"),
            "Path not allowed - Use a path inside the workspace; writes are allowed only in the workspace and its private temp directory. [path_denied]"
        );
        assert_eq!(render_tool_error("zzz"), "Failed [zzz]");
        assert_eq!(category("timeout"), ErrorCategory::LimitTime);
        assert_eq!(category("zzz"), ErrorCategory::Internal);
        assert_eq!(
            ErrorCategory::SandboxDeniedNetwork.as_str(),
            "sandbox_denied_network"
        );
    }
}
