#[path = "cli_cleanup.rs"]
mod cli_cleanup;
#[path = "cli_config.rs"]
mod cli_config;
#[path = "cli_config_files.rs"]
mod cli_config_files;
#[path = "cli_console.rs"]
mod cli_console;
#[path = "cli_data.rs"]
mod cli_data;
#[path = "cli_effort.rs"]
mod cli_effort;
#[path = "cli_net_flags.rs"]
mod cli_net_flags;
#[path = "cli_observe.rs"]
mod cli_observe;
#[path = "cli_sandbox.rs"]
mod cli_sandbox;
#[path = "cli_sandbox_fetch.rs"]
mod cli_sandbox_fetch;
#[cfg(target_os = "linux")]
mod cli_sandbox_linux;
#[cfg(target_os = "macos")]
#[path = "cli_sandbox_macos.rs"]
mod cli_sandbox_macos;
#[path = "cli_sandbox_net.rs"]
mod cli_sandbox_net;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "cli_sandbox_review.rs"]
mod cli_sandbox_review;
#[path = "cli_sandbox_setup.rs"]
mod cli_sandbox_setup;
#[path = "cli_sandbox_tui.rs"]
mod cli_sandbox_tui;
#[path = "cli_setup.rs"]
mod cli_setup;
#[path = "cli_start.rs"]
mod cli_start;
#[path = "cli_transcript.rs"]
mod cli_transcript;
#[path = "cli_tui.rs"]
mod cli_tui;
#[path = "cli_uninstall.rs"]
mod cli_uninstall;
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use std::{io::IsTerminal, path::PathBuf, sync::Arc};
use werk_worker::{
    error_guide,
    profiles::AgentProfile,
    providers::{
        EnvironmentSecrets, ModelProvider, ProviderRouting, ProviderTransport, ScriptedProvider,
        ScriptedTurn, SecretResolver, WerkConfig, WerkProvider,
    },
    runtime::{ArtifactStore, Sandbox},
    sessions::SqliteStore,
    transport::RpcHost,
    *,
};

#[derive(Clone, Parser)]
#[command(
    name = env!("CARGO_BIN_NAME"),
    version,
    about = "werkWorker general-purpose local agent engine"
)]
struct Cli {
    /// Plain output: ASCII separators instead of typographic characters (also set by NO_COLOR).
    #[arg(long, global = true)]
    plain: bool,
    /// Open the interactive connection setup, even with an explicit configuration.
    #[arg(long)]
    setup: bool,
    #[arg(long)]
    store: Option<PathBuf>,
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    #[arg(long)]
    grants: Option<PathBuf>,
    // The network flags in front of the command (`ww --net-allow h run ...`); `tui`, `run`,
    // `resume` and `rpc` accept the same flags after their name, and both places are merged.
    // Not `global`: clap would drop the values of one place when the other repeats the flag.
    #[command(flatten)]
    net: NetFlags,
    /// Host-owned inference and subagent limits JSON.
    #[arg(long)]
    execution_config: Option<PathBuf>,
    /// Run without aggregate step/request/time cutoffs (default in interactive mode).
    #[arg(long, conflicts_with = "limits")]
    continuous: bool,
    /// Explicit run budgets JSON; overrides the interactive continuous default.
    #[arg(long)]
    limits: Option<PathBuf>,
    /// Legacy option, migrated to adaptive for new runs.
    #[arg(long, hide = true, value_parser = ["classic", "minimal", "adaptive"])]
    harness: Option<String>,
    /// Optional completion criteria and explicit host guidance JSON.
    #[arg(long, conflicts_with = "harness")]
    harness_config: Option<PathBuf>,
    /// Bubblewrap executable; defaults to the system or per-user installation.
    #[arg(long)]
    bubblewrap: Option<PathBuf>,
    /// Trusted native sandbox configuration JSON; never read from the workspace.
    #[arg(long)]
    native_sandbox_config: Option<PathBuf>,
    /// Trusted process resource limits JSON, separate from agent run budgets.
    #[arg(long)]
    process_limits: Option<PathBuf>,
    /// Explicit Werk transport/model configuration JSON; no credentials inside.
    #[arg(long)]
    werk_config: Option<PathBuf>,
    /// Explicit third-party OpenAI-compatible configuration, with its own origin and credential.
    #[arg(long, conflicts_with_all = ["werk_config", "setup", "script"])]
    openai_compatible_config: Option<PathBuf>,
    /// Host environment variable containing an ordered provider routing and disclosure policy.
    #[arg(long, conflicts_with_all = ["werk_config", "openai_compatible_config", "setup", "script", "secret_env"])]
    provider_routing_env: Option<String>,
    #[arg(long)]
    secret_env: Option<String>,
    /// Explicit deterministic offline responses, never a provider fallback.
    #[arg(long)]
    script: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}
// The network flags (design 3.1). They stand in front of the command and, flattened, after
// `tui`, `run`, `resume` and `rpc`; `cli_net_flags` merges both places. (A plain comment: a doc
// comment here would become the help text of those commands.)
#[derive(Clone, Default, clap::Args)]
struct NetFlags {
    /// Allow the sandbox network to reach this exact host (default port 443; no wildcards) in
    /// this process only; nothing is stored. Repeatable.
    #[arg(long, value_name = "HOST[:PORT]")]
    net_allow: Vec<String>,
    /// Allow the hosts of a suggested group (`rust`, `python`, `github`; see `ww sandbox net
    /// presets`) in this process only; nothing is stored. Repeatable.
    #[arg(long, value_name = "NAME")]
    net_preset: Vec<String>,
    /// Let `ww rpc` also use your own approved host list (network-hosts.json). `tui`, `run` and
    /// `resume` use it without this flag, unless `--net-off` or a `net.proxy` deny in `--grants`
    /// switches it off; a host that wants exact control of its sessions leaves this off.
    #[arg(long)]
    net_user_hosts: bool,
    /// Use no approved network hosts in this process: not your host list, no `--net-allow`, and
    /// no `net.proxy` grant of `--grants` or of a session. Nothing is stored. The way out when
    /// the sandbox cannot serve approved hosts and you want to work without them.
    #[arg(long)]
    net_off: bool,
}
impl Cli {
    /// The command to run; without one, the interactive UI.
    fn effective_command(&self) -> Command {
        self.command.clone().unwrap_or_else(Command::default_tui)
    }
}
impl Command {
    fn default_tui() -> Self {
        Command::Tui {
            input: None,
            profile: "general-readonly".into(),
            demo: false,
            session: None,
            run_id: None,
            net: NetFlags::default(),
        }
    }
}
/// Whether the host chose the session policy itself (`--grants`): then no saved tool policy
/// is used. `--net-allow` and `--net-preset` are not a policy and do not change this.
fn explicit_policy(cli: &Cli) -> bool {
    cli.grants.is_some()
}
#[derive(Clone, Subcommand)]
enum Command {
    /// Inspect and remove old WerkWorker temporary files.
    #[command(visible_alias = "temp")]
    Tmp {
        #[command(subcommand)]
        action: cli_cleanup::TmpCommand,
    },
    /// Inspect and remove build files, backups and explicitly selected shared caches.
    Cache {
        #[command(subcommand)]
        action: cli_cleanup::CacheCommand,
    },
    /// List and remove everything werkWorker stores: sessions, artifacts, settings, tools.
    Data {
        #[command(subcommand)]
        action: cli_data::DataCommand,
    },
    /// Remove stored data, the installed binaries and (Windows) the PATH entry the installer added.
    Uninstall(cli_uninstall::UninstallArgs),
    /// Opt-in metrics exporter (read-only, loopback, content-free) and its key.
    Observe {
        #[command(subcommand)]
        action: cli_observe::ObserveCommand,
    },
    /// Interactive agent UI (the default when no command is supplied).
    Tui {
        input: Option<String>,
        #[arg(long, default_value = "general-readonly")]
        profile: String,
        #[arg(long)]
        demo: bool,
        /// Open a saved conversation; optionally resume a specific interrupted run.
        #[arg(long)]
        session: Option<String>,
        #[arg(long, requires = "session")]
        run_id: Option<String>,
        #[command(flatten)]
        net: NetFlags,
    },
    Run {
        input: String,
        #[arg(long, default_value = "general-readonly")]
        profile: String,
        #[arg(long)]
        demo: bool,
        #[command(flatten)]
        net: NetFlags,
    },
    Resume {
        session_id: String,
        run_id: String,
        #[command(flatten)]
        net: NetFlags,
    },
    Sessions {
        #[command(subcommand)]
        action: SessionCommand,
    },
    Tools {
        #[command(subcommand)]
        action: ListCommand,
    },
    Skills {
        #[command(subcommand)]
        action: InspectCommand,
    },
    Profiles {
        #[command(subcommand)]
        action: InspectCommand,
    },
    Sandbox {
        #[command(subcommand)]
        action: DoctorCommand,
    },
    Diagnose,
    Rpc {
        #[command(flatten)]
        net: NetFlags,
    },
}
#[derive(Clone, Subcommand)]
enum SessionCommand {
    List,
    Inspect {
        id: String,
    },
    Export {
        id: String,
    },
    /// Rename a saved conversation (1..80 characters).
    Rename {
        id: String,
        title: String,
    },
    /// Delete a conversation and its subagent sessions; keep workspace files.
    Delete {
        id: String,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Delete conversations (with subagents) idle for N days, and artifacts no remaining session references.
    Prune {
        #[arg(long)]
        older_than_days: u64,
        /// Show what would be deleted without deleting anything.
        #[arg(long)]
        dry_run: bool,
    },
}
#[derive(Clone, Subcommand)]
enum ListCommand {
    List,
}
#[derive(Clone, Subcommand)]
enum InspectCommand {
    List,
    Inspect { name: String },
}
#[derive(Clone, Subcommand)]
enum DoctorCommand {
    /// Check the process sandbox. Prints a short summary; exits with status 3 when process
    /// tools are unavailable. `--json` prints the full machine-readable report (exit 0).
    Doctor {
        /// Print the full JSON report instead of the summary.
        #[arg(long)]
        json: bool,
        /// Include identifiers (account, container, paths) and error details in the summary.
        #[arg(long)]
        verbose: bool,
        /// Measure what the sandbox payload could write on this host (read-only, Windows
        /// process-tree sandbox): volume roots and their first-level folders, shared folders,
        /// registry roots and key devices, checked with the real restricted token.
        #[arg(long)]
        audit: bool,
        /// With `--audit`: also save the JSON report to this new file (never overwritten).
        #[arg(long, requires = "audit")]
        out: Option<PathBuf>,
    },
    /// Create a NEW dedicated Windows AppContainer workspace (never adopt an existing directory).
    CreateWorkspace { path: PathBuf },
    /// Remove dedicated Windows AppContainer profile storage after all workspace engines have closed;
    /// also restores the workspace ACL and integrity label that `create-workspace` set when they are unchanged.
    RemoveWorkspaceProfiles { path: PathBuf },
    /// List LPAC AppContainer profiles and the process-tree provisioning (read-only).
    List {
        #[arg(long)]
        json: bool,
    },
    /// Windows: guided one-time setup of the process sandbox (one administrator prompt); Linux and macOS: select the process-tree profile.
    Setup(cli_sandbox_setup::SetupArgs),
    /// Windows, Linux or macOS: remove the process sandbox set up by `ww sandbox setup`.
    Remove(cli_sandbox_setup::RemoveArgs),
    /// Windows, Linux or macOS: show whether the process sandbox is set up and usable (read-only).
    Status(cli_sandbox_setup::StatusArgs),
    /// Windows: use an existing project folder as a sandbox workspace (adds permissions; one administrator prompt).
    Attach(cli_sandbox_setup::AttachArgs),
    /// Windows: restore an attached project folder's original permissions (one administrator prompt).
    Detach(cli_sandbox_setup::DetachArgs),
    /// List the protected files, folders and links that a sandboxed run created or that a launch could not protect (blocks further runs in that folder until reviewed); `--accept-id <id>` or `--accept <path>` marks one as reviewed. Windows, macOS and Linux.
    Review(cli_sandbox_setup::ReviewArgs),
    /// Windows: load the project's dependencies into the sandbox's offline cargo cache (runs `cargo fetch --locked` outside the sandbox; copies only manifests; no project code runs).
    Fetch(cli_sandbox_fetch::FetchArgs),
    /// Approve, list or revoke the exact hosts the sandbox's local proxy may reach (git, pip) for every project (`allow --global`). For one run only, use `--net-allow` on `ww run` or `ww tui`.
    Net(cli_sandbox_net::NetArgs),
}
#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    cli_console::init(cli.plain);
    let result = execute(cli).await;
    if let Err(error) = result {
        eprintln!("{}", error_guide::render_error(&error));
        cli_console::restore();
        std::process::exit(
            if matches!(
                error.code.as_str(),
                "sandbox_unavailable" | "capability_denied"
            ) {
                3
            } else {
                1
            },
        );
    }
    cli_console::restore();
}
async fn execute(mut cli: Cli) -> Result<()> {
    loop {
        if !execute_once(cli.clone()).await? {
            return Ok(());
        }
        if cli.provider_routing_env.is_some() {
            return Err(WorkerError::new(
                "provider_route_pinned",
                "Restart with an explicitly selected connection to change a routed session's provider",
            ));
        }
        cli.setup = true;
        if let Some(Command::Tui {
            input,
            session,
            run_id,
            ..
        }) = &mut cli.command
        {
            *input = None;
            *session = None;
            *run_id = None;
        }
    }
}
async fn execute_once(cli: Cli) -> Result<bool> {
    let command = cli.effective_command();
    cli_net_flags::check_command(&cli, &command)?;
    if matches!(
        &command,
        Command::Tui { demo: true, .. } | Command::Run { demo: true, .. }
    ) && (cli.provider_routing_env.is_some()
        || cli.werk_config.is_some()
        || cli.openai_compatible_config.is_some()
        || cli.setup)
    {
        return Err(WorkerError::new(
            "conflicting_provider",
            "Offline demo cannot use an inference connection",
        ));
    }
    match &command {
        Command::Tmp { action } => {
            cli_cleanup::temporary(action)?;
            return Ok(false);
        }
        Command::Cache { action } => {
            cli_cleanup::cache(action, &cli.workspace)?;
            return Ok(false);
        }
        Command::Data { action } => {
            cli_data::run(action, cli.store.clone()).await?;
            return Ok(false);
        }
        Command::Uninstall(args) => {
            cli_uninstall::run(args, cli.store.clone()).await?;
            return Ok(false);
        }
        Command::Sandbox {
            action: DoctorCommand::List { json },
        } => {
            cli_data::sandbox_list(&cli_data::Locations::from_env(cli.store.clone()), *json)
                .await?;
            return Ok(false);
        }
        Command::Sandbox {
            action: DoctorCommand::Setup(args),
        } => {
            cli_sandbox_setup::setup(args, cli.plain).await?;
            return Ok(false);
        }
        Command::Sandbox {
            action: DoctorCommand::Remove(args),
        } => {
            cli_sandbox_setup::remove(args, cli.plain).await?;
            return Ok(false);
        }
        Command::Sandbox {
            action: DoctorCommand::Status(args),
        } => {
            cli_sandbox_setup::status(args, cli.plain).await?;
            return Ok(false);
        }
        Command::Sandbox {
            action: DoctorCommand::Attach(args),
        } => {
            cli_sandbox_setup::attach(args, cli.plain).await?;
            return Ok(false);
        }
        Command::Sandbox {
            action: DoctorCommand::Detach(args),
        } => {
            cli_sandbox_setup::detach(args, cli.plain).await?;
            return Ok(false);
        }
        Command::Sandbox {
            action: DoctorCommand::Review(args),
        } => {
            cli_sandbox_setup::review(args, cli.plain).await?;
            return Ok(false);
        }
        Command::Sandbox {
            action: DoctorCommand::Fetch(args),
        } => {
            cli_sandbox_fetch::fetch(args, cli.plain).await?;
            return Ok(false);
        }
        Command::Sandbox {
            action: DoctorCommand::Net(args),
        } => {
            cli_sandbox_net::run(args)?;
            return Ok(false);
        }
        Command::Observe { action } => {
            cli_observe::run(
                action,
                cli.store.clone().or_else(|| default_store_path().ok()),
            )
            .await?;
            return Ok(false);
        }
        _ => {}
    }
    if matches!(&command, Command::Tui { .. })
        && (!std::io::stdin().is_terminal() || !std::io::stdout().is_terminal())
    {
        return Err(WorkerError::new(
            "terminal_required",
            "TUI requires an interactive terminal; use run or rpc for pipes",
        ));
    }
    if let Command::Sessions { action } = &command {
        manage_sessions(cli.store.clone().unwrap_or(default_store_path()?), action).await?;
        return Ok(false);
    }
    if let Command::Profiles { action } = &command {
        match action {
            InspectCommand::List => println!("{}", serde_json::to_string(&AgentProfile::names())?),
            InspectCommand::Inspect { name } => println!(
                "{}",
                serde_json::to_string_pretty(&AgentProfile::bundled(name)?)?
            ),
        }
        return Ok(false);
    }
    if let Command::Tools { .. } = &command {
        println!(
            "{}",
            serde_json::to_string_pretty(&tools::ToolRegistry::builtins()?.definitions())?
        );
        return Ok(false);
    }
    if let Command::Skills { action } = &command {
        let skills = skills::SkillRegistry::bundled()?;
        match action {
            InspectCommand::List => println!("{}", serde_json::to_string_pretty(&skills.list())?),
            InspectCommand::Inspect { name } => {
                println!("{}", serde_json::to_string_pretty(skills.get(name)?)?)
            }
        }
        return Ok(false);
    }
    if cli.setup && !matches!(&command, Command::Tui { .. }) {
        return Err(WorkerError::new(
            "setup_requires_tui",
            "--setup requires the interactive TUI",
        ));
    }
    // Trusted host configuration (native-sandbox.json in the werkworker folder of %APPDATA%)
    // applies only when the
    // matching flag is absent; flags always override. Never read from a workspace.
    let mut host_config = if cli.native_sandbox_config.is_none() || cli.process_limits.is_none() {
        werk_worker::native_host_config::load_default()?
    } else {
        None
    };
    // The saved tree profile is bound to its provisioned workspace; elsewhere the default
    // single-process profile stays active and doctor explains how to use the tree profile.
    let outside_tree_workspace = host_config.as_ref().and_then(|config| {
        werk_worker::native_host_config::outside_provisioned_workspace(config, &cli.workspace)
    });
    let outside_manifest = outside_tree_workspace
        .as_ref()
        .and(host_config.as_ref())
        .and_then(|config| config.windows_process_tree.as_ref())
        .map(|tree| tree.provisioning.clone());
    if outside_tree_workspace.is_some() {
        host_config = None;
    }
    cli_sandbox::set_outside_tree_workspace(
        outside_tree_workspace.filter(|_| cli.native_sandbox_config.is_none()),
        outside_manifest.as_deref(),
    );
    let native_override = if let Some(path) = &cli.native_sandbox_config {
        let metadata = tokio::fs::metadata(path).await?;
        if !metadata.is_file() || metadata.len() > 16_384 {
            return Err(WorkerError::new(
                "invalid_sandbox_config",
                "Native sandbox configuration must be a bounded JSON file",
            ));
        }
        Some(serde_json::from_slice(&tokio::fs::read(path).await?)?)
    } else {
        None
    };
    let limits_override = if let Some(path) = &cli.process_limits {
        let metadata = tokio::fs::metadata(path).await?;
        if !metadata.is_file() || metadata.len() > 16_384 {
            return Err(WorkerError::new(
                "invalid_limits",
                "Process limits must be a bounded JSON file",
            ));
        }
        Some(serde_json::from_slice(&tokio::fs::read(path).await?)?)
    } else {
        None
    };
    // On macOS the saved limits belong to the process-tree profile only (design D12).
    let (native, limits) = werk_worker::native_host_config::sandbox_parts(
        host_config.as_ref(),
        native_override,
        limits_override,
    );
    let mut sandbox = Sandbox {
        bubblewrap: cli
            .bubblewrap
            .clone()
            .unwrap_or_else(|| Sandbox::default().bubblewrap),
        limits,
        native,
    };
    // The process-wide network inputs, all in `cli_net_flags` (design 3.1): the `--grants`
    // file is read once (only by the commands that start sessions), then one function sets the
    // session hosts, the user host list file and the startup view of the sandbox, and returns
    // the policy the sessions get.
    let grants = cli_net_flags::read_grants(&cli, &command).await?;
    let user_hosts_path = werk_worker::net_proxy::user_hosts::default_path();
    // The one decision whether this process reads the user host list, made once from the same
    // inputs `wire` uses (it calls the same function), and recorded for the TUI panel.
    let list_use =
        cli_net_flags::list_use(&cli, &command, grants.as_ref(), user_hosts_path.as_deref());
    let mut grants_policy =
        cli_net_flags::wire(&cli, &command, grants, user_hosts_path, &mut sandbox)?;
    cli_net_flags::announce(&sandbox);
    cli_sandbox::set_host_sandbox(&sandbox);
    cli_sandbox::set_host_list_use(list_use);
    if let Command::Sandbox { action } = &command {
        match action {
            DoctorCommand::Doctor {
                json,
                audit: true,
                out,
                ..
            } => {
                // The saved profile applies to any folder; the audit is about the whole host.
                let provisioning = sandbox
                    .native
                    .windows_process_tree
                    .as_ref()
                    .map(|config| config.provisioning.clone())
                    .or_else(|| {
                        // Documented exception to "never treat an inspection failure as no
                        // file" (design F-3, D-H9): this is only the fallback of the audit,
                        // which is about the whole host. The normal start loads the host file
                        // loudly (`load_default()?` above), so a file that fails a check is
                        // reported there, except when both `--native-sandbox-config` and
                        // `--process-limits` are given: then the start does not load the host
                        // file at all, and this is the only read of it.
                        werk_worker::native_host_config::load_default()
                            .ok()
                            .flatten()
                            .and_then(|config| config.windows_process_tree)
                            .map(|config| config.provisioning)
                    });
                cli_sandbox::audit(provisioning, *json, out.as_deref())?;
            }
            DoctorCommand::Doctor { json, verbose, .. } => {
                if *json {
                    let mut report = sandbox.doctor().await?;
                    // `null`: no provisioning, or it cannot be told; see `ww sandbox status`.
                    let run_active = sandbox
                        .native
                        .windows_process_tree
                        .as_ref()
                        .and_then(|tree| tree.provisioning.parent())
                        .and_then(cli_sandbox::run_active_in);
                    // The user host list is reported on its own, like the text form does: its
                    // path, its state and, when it is unusable, the reason and the fix (the
                    // processes that read the list refuse every sandboxed start then).
                    let network_hosts = cli_sandbox_net::HostListView::read_default().json();
                    if let Some(object) = report.as_object_mut() {
                        object.insert("run_active".into(), serde_json::json!(run_active));
                        object.insert("network_hosts".into(), network_hosts);
                    }
                    println!("{report}");
                } else {
                    let report = sandbox.doctor().await?;
                    // `ww sandbox doctor` starts no session and reads no list.
                    let ctx = cli_sandbox::context_for_blocking(
                        &sandbox,
                        cli_sandbox_net::ListUse::NoSession,
                    )
                    .await;
                    print!("{}", cli_sandbox::render_doctor(&report, &ctx, *verbose));
                    if !cli_sandbox::process_available(&report) {
                        cli_console::restore();
                        std::process::exit(3);
                    }
                }
            }
            DoctorCommand::CreateWorkspace { path } => {
                let workspace = sandbox.create_native_workspace(path).await?;
                println!(
                    "{}",
                    serde_json::json!({"workspace":workspace.path,"identity":workspace.identity,"prepared":true})
                );
            }
            // Handled before the sandbox is built.
            DoctorCommand::Setup(_)
            | DoctorCommand::Remove(_)
            | DoctorCommand::Status(_)
            | DoctorCommand::Attach(_)
            | DoctorCommand::Detach(_)
            | DoctorCommand::Review(_)
            | DoctorCommand::Fetch(_)
            | DoctorCommand::Net(_)
            | DoctorCommand::List { .. } => {}
            DoctorCommand::RemoveWorkspaceProfiles { path } => {
                let workspace = werk_worker::runtime::Workspace::open(path).await?;
                let restore = sandbox.remove_native_workspace_profiles_and_acl(&workspace)?;
                let (restored, note) = match restore {
                    werk_worker::runtime::AclRestore::Restored => (true, None),
                    werk_worker::runtime::AclRestore::Left(note) => (false, Some(note)),
                };
                println!(
                    "{}",
                    serde_json::json!({"workspace":workspace.path,"profiles_removed":true,"acl_restored":restored,"acl_note":note})
                );
            }
        }
        return Ok(false);
    }
    let execution = if let Some(path) = &cli.execution_config {
        serde_json::from_slice::<parallel::ExecutionConfig>(&tokio::fs::read(path).await?)?
    } else {
        parallel::ExecutionConfig::default()
    };
    execution.validate()?;
    let mut setup_limits = Limits::default();
    let mut setup_profile = None;
    let mut reuse_project_access = true;
    let explicit_policy = explicit_policy(&cli);
    let host_workspace = if matches!(&command, Command::Tui { .. } | Command::Run { .. }) {
        Some(runtime::Workspace::open(&cli.workspace).await?)
    } else {
        None
    };
    let mut setup_access = if matches!(&command, Command::Tui { .. }) {
        project::Access::Ask
    } else {
        project::Access::None
    };
    let project = if matches!(&command, Command::Tui { .. } | Command::Run { .. }) {
        project::Project::load(&cli.workspace).await?
    } else {
        project::Project::default()
    };
    let explicit_profile = match &command {
        Command::Tui { profile, .. } if profile != "general-readonly" => Some(profile.as_str()),
        _ => None,
    };
    let use_setup = matches!(&command, Command::Tui { demo: false, .. })
        && cli.script.is_none()
        && cli.openai_compatible_config.is_none()
        && cli.provider_routing_env.is_none()
        && (cli.setup || cli.werk_config.is_none() || cli.secret_env.is_none());
    let provider: Arc<dyn ModelProvider> = if cli.setup || use_setup {
        let seed = if let Some(path) = &cli.werk_config {
            Some(serde_json::from_slice(&tokio::fs::read(path).await?)?)
        } else {
            None
        };
        let Some(connected) = cli_setup::show(
            seed,
            cli.secret_env.clone(),
            explicit_policy,
            &cli.workspace,
            &project,
            explicit_profile,
            cli.setup,
        )
        .await?
        else {
            return Ok(false);
        };
        setup_limits = connected.limits;
        setup_profile = Some(connected.profile);
        setup_access = connected.access;
        reuse_project_access = connected.reuse_project_access;
        connected.provider
    } else if cli.provider_routing_env.is_some()
        || cli.werk_config.is_some()
        || cli.openai_compatible_config.is_some()
    {
        let provider = if let Some(reference) = &cli.provider_routing_env {
            let raw = EnvironmentSecrets.resolve(reference)?.ok_or_else(|| {
                WorkerError::new(
                    "invalid_provider_routing",
                    "Routing policy environment variable is missing",
                )
            })?;
            if raw.len() > 65536 {
                return Err(WorkerError::new(
                    "invalid_provider_routing",
                    "Routing policy exceeds 64 KiB",
                ));
            }
            serde_json::from_str::<ProviderRouting>(&raw)?
                .connect(&EnvironmentSecrets)
                .await?
        } else {
            let path = cli
                .werk_config
                .as_ref()
                .or(cli.openai_compatible_config.as_ref())
                .expect("explicit provider configuration");
            let config: WerkConfig = serde_json::from_slice(&tokio::fs::read(path).await?)?;
            let secret = cli
                .secret_env
                .as_deref()
                .map(|r| EnvironmentSecrets.resolve(r))
                .transpose()?
                .flatten();
            let transport = if cli.openai_compatible_config.is_some() {
                ProviderTransport::OpenAiCompatible
            } else {
                ProviderTransport::Werk
            };
            WerkProvider::connect_explicit(transport, config, secret, cli.secret_env.as_deref())
                .await?
        };
        if matches!(command, Command::Diagnose) {
            println!(
                "{}",
                serde_json::json!({"runtime_capabilities":provider.runtime_capabilities,"discovery":provider.discovery,"context_tokens":provider.capabilities().context_tokens,"context_limit_source":provider.context_limit_source,"inference_concurrency":provider.inference_concurrency,"effective_model_requests":execution.effective_requests(&provider.inference_concurrency),"execution":execution})
            );
            return Ok(false);
        }
        Arc::new(provider)
    } else if let Some(path) = &cli.script {
        Arc::new(ScriptedProvider::new(serde_json::from_slice(
            &tokio::fs::read(path).await?,
        )?))
    } else if matches!(
        &command,
        Command::Run { demo: true, .. } | Command::Tui { demo: true, .. }
    ) {
        Arc::new(ScriptedProvider::new(vec![ScriptedTurn::text(
            "werkWorker offline demo completed. This is a scripted infrastructure check, not a model response.",
        )]))
    } else if matches!(&command, Command::Sessions { .. }) {
        Arc::new(ScriptedProvider::default())
    } else if matches!(&command, Command::Tui { .. }) {
        return cli_tui::show(None, None, None, Limits::default())
            .await
            .map(|exit| matches!(exit, cli_tui::Exit::Setup));
    } else {
        return Err(WorkerError::new(
            "provider_required",
            "Select --werk-config, --openai-compatible-config or --script; run --demo is explicitly offline",
        ));
    };
    // The `--grants` policy was read at startup, without its `net.proxy` grants.
    let policy = match grants_policy.take() {
        Some(policy) => policy,
        None => setup_access.policy(),
    };
    let store_path = match cli.store {
        Some(path) => path,
        None => default_store_path()?,
    };
    werk_worker::protected_paths::add_store_hard_dirs(&store_path);
    if let Some(path) = &cli.limits {
        setup_limits = serde_json::from_slice(&tokio::fs::read(path).await?)?;
    } else if cli.continuous || matches!(&command, Command::Tui { .. }) {
        setup_limits.remove_run_cutoffs();
    }
    setup_limits.validate()?;
    let store = Arc::new(SqliteStore::open(&store_path).await?);
    let artifacts = ArtifactStore::open(
        store_path
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .join("artifacts"),
    )
    .await?;
    let harness = if let Some(path) = &cli.harness_config {
        serde_json::from_slice(&tokio::fs::read(path).await?)?
    } else if cli.harness.as_deref() == Some("minimal") {
        harness::HarnessConfig::minimal()
    } else if cli.harness.as_deref() == Some("classic") {
        harness::HarnessConfig {
            mode: harness::HarnessMode::Classic,
            ..Default::default()
        }
    } else {
        harness::HarnessConfig::default()
    };
    let engine = WorkerEngine::builder(provider)
        .harness(harness)
        .execution(execution)
        .store(store.clone())
        .sandbox(sandbox)
        .artifacts(artifacts)
        .build()
        .await?;
    let mut configure = false;
    let result = match command {
        Command::Tui {
            mut input,
            profile,
            session: session_id,
            run_id,
            ..
        } => {
            let profile = match setup_profile {
                Some(profile) => profile,
                None => {
                    project
                        .scoped_profile(
                            if profile == "general-readonly" {
                                project.config.profile.as_deref().unwrap_or(&profile)
                            } else {
                                &profile
                            },
                            &cli.workspace,
                            &cli_config_files::config_anchor()?,
                        )
                        .await?
                }
            };
            let mut choice = match session_id {
                Some(id) => cli_start::SessionChoice::Previous(id),
                None if input.is_none() && !cli.setup => {
                    cli_start::sessions(store.as_ref(), &engine, &cli.workspace, false).await?
                }
                None => cli_start::SessionChoice::New,
            };
            let mut explicit_run = run_id;
            let mut current: Option<SessionHandle> = None;
            let mut first_new_session = true;
            loop {
                let session = match choice {
                    cli_start::SessionChoice::Back => match current.take() {
                        Some(session) => session,
                        None => break Ok(()),
                    },
                    cli_start::SessionChoice::New => {
                        // Reload defaults after /sessions as well as after restart.
                        let selected_workspace = host_workspace
                            .as_ref()
                            .expect("TUI workspace allocated")
                            .clone();
                        let project = project::Project::load(&cli.workspace).await?;
                        let mut next_profile = if first_new_session {
                            profile.clone()
                        } else {
                            project
                                .scoped_profile(
                                    project.config.profile.as_deref().unwrap_or(&profile.name),
                                    &cli.workspace,
                                    &cli_config_files::config_anchor()?,
                                )
                                .await?
                        };
                        let next_policy =
                            if !explicit_policy && (!first_new_session || reuse_project_access) {
                                cli_config::load_policy(&selected_workspace)
                                    .await?
                                    .unwrap_or_else(|| policy.clone())
                            } else {
                                policy.clone()
                            };
                        if next_policy.request_approvals {
                            if project.config.tools.is_none() {
                                next_profile.tools =
                                    engine.tools().into_iter().map(|t| t.name).collect();
                            }
                            if project.config.skills.is_none() {
                                next_profile.skills =
                                    engine.skills().into_iter().map(|s| s.name).collect();
                            }
                        }
                        let metadata =
                            cli_config::session_metadata(&project, &selected_workspace).await?;
                        engine
                            .create_session_in_workspace(
                                next_profile,
                                selected_workspace,
                                next_policy,
                                metadata,
                            )
                            .await?
                    }
                    cli_start::SessionChoice::Previous(ref id) => {
                        match engine.open_session(id).await {
                            Ok(session) => session,
                            Err(error) => {
                                if cli_start::choose(
                                    "Cannot open session",
                                    &error.to_string(),
                                    &["Back to sessions".into()],
                                )
                                .await?
                                .is_none()
                                {
                                    break Ok(());
                                }
                                choice = cli_start::sessions(
                                    store.as_ref(),
                                    &engine,
                                    &cli.workspace,
                                    true,
                                )
                                .await?;
                                continue;
                            }
                        }
                    }
                };
                let data = session.snapshot().await?;
                let mut active = match data.runs.last() {
                    Some(run) => Some(session.run(&run.id).await?),
                    None => None,
                };
                if let Some(run_id) = explicit_run.take() {
                    active = Some(engine.resume_run(&data.id, &run_id).await?);
                } else if let Some(run) = data
                    .runs
                    .last()
                    .filter(|r| r.status == RunStatus::Interrupted)
                {
                    let mut detail = format!("{}\nThe previous run was interrupted.", run.input);
                    while let Some(0) = cli_start::choose(
                        "Interrupted session",
                        &detail,
                        &[
                            "Resume interrupted run".into(),
                            "Open history without resuming".into(),
                        ],
                    )
                    .await?
                    {
                        match engine.resume_run(&data.id, &run.id).await {
                            Ok(handle) => {
                                active = Some(handle);
                                break;
                            }
                            Err(error) => detail = error.to_string(),
                        }
                    }
                }
                match cli_tui::show(
                    Some(session.clone()),
                    input.take(),
                    active,
                    setup_limits.clone(),
                )
                .await?
                {
                    cli_tui::Exit::Quit => break Ok(()),
                    cli_tui::Exit::Setup => {
                        configure = true;
                        break Ok(());
                    }
                    cli_tui::Exit::Sessions => {
                        first_new_session = false;
                        current = Some(session);
                        choice = cli_start::sessions(store.as_ref(), &engine, &cli.workspace, true)
                            .await?;
                        if let Some(previous) = &current
                            && previous.snapshot().await.is_err()
                        {
                            current = None;
                        }
                    }
                }
            }
        }
        Command::Rpc { .. } => {
            RpcHost::new(engine.clone(), cli.workspace, policy)
                .serve(
                    tokio::io::BufReader::new(tokio::io::stdin()),
                    tokio::io::stdout(),
                )
                .await
        }
        Command::Run { input, profile, .. } => {
            let selected_workspace = host_workspace
                .as_ref()
                .expect("Run workspace allocated")
                .clone();
            let metadata = cli_config::session_metadata(&project, &selected_workspace).await?;
            let session = engine
                .create_session_in_workspace(
                    project
                        .scoped_profile(
                            if profile == "general-readonly" {
                                project.config.profile.as_deref().unwrap_or(&profile)
                            } else {
                                &profile
                            },
                            &cli.workspace,
                            &cli_config_files::config_anchor()?,
                        )
                        .await?,
                    selected_workspace,
                    policy,
                    metadata,
                )
                .await?;
            let run = session
                .submit(input, &id("command"), setup_limits, None)
                .await?;
            display(&run).await
        }
        Command::Resume {
            session_id, run_id, ..
        } => {
            let run = engine.resume_run(&session_id, &run_id).await?;
            display(&run).await
        }
        _ => Ok(()),
    };
    engine.close().await?;
    result?;
    Ok(configure)
}
async fn manage_sessions(path: PathBuf, action: &SessionCommand) -> Result<()> {
    use werk_worker::sessions::SessionStore;
    let artifacts_dir = path
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .join("artifacts");
    if matches!(action, SessionCommand::Prune { .. }) && !path.exists() {
        // Pruning never creates a store.
        println!(
            "{}",
            serde_json::json!({"sessions":[],"artifacts":[],"skipped":[]})
        );
        return Ok(());
    }
    let store = Arc::new(SqliteStore::open(path).await?);
    let engine = WorkerEngine::builder(Arc::new(ScriptedProvider::new(vec![])))
        .store(store.clone())
        .build()
        .await?;
    let result: Result<()> = async {
        match action {
            SessionCommand::List => println!("{}", serde_json::to_string_pretty(&store.list().await?)?),
            SessionCommand::Inspect { id } | SessionCommand::Export { id } => {
                validate_id(id)?;
                println!("{}", serde_json::to_string_pretty(&store.load(id).await?)?);
            }
            SessionCommand::Rename { id, title } => {
                engine.rename_session(id, title).await?;
                println!("{}", serde_json::json!({"session_id":id,"title":title.trim()}));
            }
            SessionCommand::Prune { older_than_days, dry_run } => {
                let report = werk_worker::data_lifecycle::prune_sessions(&engine, &*store, &artifacts_dir, *older_than_days, *dry_run).await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            SessionCommand::Delete { id, yes } => {
                validate_id(id)?;
                let data = store.load(id).await?;
                if !yes {
                    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
                        return Err(WorkerError::new("confirmation_required", "Deletion requires --yes outside an interactive terminal"));
                    }
                    let detail = format!("{}\n{}\nDelete conversation history, images and subagent sessions permanently? Workspace files and shared artifacts remain.", data.title.as_deref().unwrap_or("Saved conversation"), id);
                    if cli_start::choose("Delete session?", &detail, &["Cancel".into(), "Delete permanently".into()]).await? != Some(1) {
                        println!("{}", serde_json::json!({"deleted":false}));
                        return Ok(());
                    }
                }
                println!("{}", serde_json::json!({"deleted":engine.delete_session(id).await?}));
            }
        }
        Ok(())
    }.await;
    engine.close().await?;
    result
}

async fn display(run: &RunHandle) -> Result<()> {
    eprintln!("run {}", run.id);
    let mut events = run.events(0);
    let mut input = tokio::io::BufReader::new(tokio::io::stdin());
    use tokio::io::AsyncBufReadExt;
    loop {
        tokio::select! {
            _=tokio::signal::ctrl_c()=>{run.cancel("Ctrl-C",&id("cancel")).await?;},
            event=events.next()=>match event{
                None=>break,
                Some(Err(error))=>return Err(error),
                Some(Ok(event))=>match event.event{
                    EventKind::TextDelta{text,..}=>print!("{text}"),
                    EventKind::ToolCompleted{result,..}=>{if let Some(line)=failed_tool_line(&result){eprintln!("
        {line}");}
                        if let Some(line)=cli_sandbox::receipt_line(&result.data){eprintln!("{line}");}},
                    EventKind::ApprovalRequested{request}=>{
                        if let Some(lines)=cli_sandbox::approval_prompt_lines(&request.description){eprintln!("{lines}");}
                        eprintln!("\nApproval {}:\n{}\nAllow once? [y/N]",request.request_id,serde_json::to_string_pretty(&request.description)?);
                        let mut line=String::new();tokio::select!{_=tokio::signal::ctrl_c()=>{run.cancel("Ctrl-C",&id("cancel")).await?;},_=input.read_line(&mut line)=>{run.respond_to_approval(&request.request_id,if line.trim()=="y"{ApprovalDecision::AllowOnce}else{ApprovalDecision::Deny},&id("approval_command")).await?;}}
                    },
                    EventKind::InteractionRequested{request}=>{
                        eprintln!("\n{} {:?}",request.question,request.choices);let mut answer=String::new();
                        tokio::select!{_=tokio::signal::ctrl_c()=>{run.cancel("Ctrl-C",&id("cancel")).await?;},_=input.read_line(&mut answer)=>{run.respond_to_interaction(&request.request_id,answer.trim(),&id("answer_command")).await?;}}
                    },_=>{},
                }
            }
        }
    }
    let result = run.wait().await?;
    println!();
    eprintln!("{:?}", result.status);
    if let Some(error) = result.error {
        return Err(error);
    }
    Ok(())
}

fn failed_tool_line(result: &ToolResult) -> Option<String> {
    let mut line = match result.error_code.as_deref() {
        Some(code) => format!("Tool failed: {}", error_guide::render_tool_error(code)),
        None => String::new(),
    };
    if result.error_code.is_some()
        && let Some(detail) = cli_sandbox::tool_error_detail(&result.data)
    {
        line.push_str(&format!(" Detail: {detail}"));
    }
    if let Some(note) = error_guide::process_exit_note(result) {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(&format!("Process: {note}"));
    }
    if let Some(note) = error_guide::process_hint_note(result) {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(&note);
    }
    (!line.is_empty()).then_some(line)
}

fn default_store_path() -> Result<PathBuf> {
    werk_worker::user_dirs::state_home()
        .join("werk-worker/sessions.sqlite")
        .ok_or_else(|| {
            WorkerError::new(
                "invalid_store",
                "Set --store or configure the user's state directory",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_tool_results_render_guide_text() {
        let failed = ToolResult::error(Outcome::Failed, "path_denied");
        assert_eq!(
            failed_tool_line(&failed).unwrap(),
            "Tool failed: Path not allowed - Use a path inside the workspace; writes are allowed only in the workspace and its private temp directory. [path_denied]"
        );
        let mut crashed = ToolResult::ok(serde_json::json!({"exit_code": 0xC000_0005u32 as i32}));
        crashed.status = Outcome::Succeeded;
        assert_eq!(
            failed_tool_line(&crashed).unwrap(),
            "Process: exit code 0xC0000005: The program crashed with an access violation."
        );
        assert!(failed_tool_line(&ToolResult::ok(serde_json::json!({"exit_code": 0}))).is_none());
    }

    /// A background job's finished status (what `process.wait`/`process.status` return) carries
    /// the receipt and the opaque ids of the local notes. The real `ww run` path is engine event
    /// then `receipt_line`: the engine must hand them through (also when the result is so large
    /// that it is cut down to an excerpt) and the console line must show the local text.
    struct JobStatusProbe(serde_json::Value);
    #[async_trait::async_trait]
    impl werk_worker::tools::Tool for JobStatusProbe {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "fixture.job_status".into(),
                version: "1".into(),
                description: "A finished job status".into(),
                input_schema: serde_json::json!({"type":"object"}),
                effect: Effect::Internal,
                timeout_ms: 1000,
                output_limit: 2048,
                concurrency_safe: true,
            }
        }
        async fn execute(
            &self,
            _: serde_json::Value,
            _: &werk_worker::tools::ToolContext,
        ) -> Result<ToolResult> {
            Ok(ToolResult::ok(self.0.clone()))
        }
    }

    #[tokio::test]
    async fn a_job_status_reaches_the_console_receipt_line_through_the_engine() {
        let id_hosts =
            werk_worker::runtime::network_notes::stash(&["other.example:443".into()]).unwrap();
        let id_scan = werk_worker::runtime::attach_notes::stash(&[
            "protected new repository metadata: C:/p/sub/.git".into(),
        ])
        .unwrap();
        let base = serde_json::json!({"job_id":"job_1","status":"finished",
            "output":{"exit_code":0},
            "sandbox_receipt":{"schema":1,"backend":"windows-account-job-tree",
                "exit_class":"zero","network":{"allowed_connections":1,"denied_connections":1}},
            "net_note":id_hosts,"attach_note":id_scan});
        let mut huge = base.clone();
        huge["output"]["stdout"] = serde_json::json!("x".repeat(20_000));
        for (label, data) in [("small", base), ("oversized", huge)] {
            // Declared before the engine so it drops after it: the engine's open workspace
            // holds a directory handle that blocks removing the folder until the engine is gone.
            let dir = tempfile::tempdir().unwrap();
            let mut tools = tools::ToolRegistry::default();
            tools.register(Arc::new(JobStatusProbe(data))).unwrap();
            let engine = WorkerEngine::builder(Arc::new(ScriptedProvider::new(vec![
                ScriptedTurn::calls(
                    "",
                    vec![ToolCall {
                        id: id("call"),
                        name: "fixture.job_status".into(),
                        arguments: serde_json::json!({}),
                    }],
                ),
                ScriptedTurn::text("done"),
            ])))
            .tools(tools)
            .build()
            .await
            .unwrap();
            let session = engine
                .create_session(
                    AgentProfile {
                        schema_version: 1,
                        name: "fixture".into(),
                        prompt: "fixture".into(),
                        tools: vec!["fixture.job_status".into()],
                        skills: vec![],
                    },
                    dir.path(),
                    werk_worker::policy::HostPolicy::default(),
                    serde_json::Value::Null,
                )
                .await
                .unwrap();
            let run = session
                .submit("go", "c", Limits::default(), None)
                .await
                .unwrap();
            let mut events = run.events(0);
            let mut line = None;
            while let Some(event) = events.next().await {
                if let EventKind::ToolCompleted { result, .. } = event.unwrap().event {
                    line = cli_sandbox::receipt_line(&result.data);
                    break;
                }
            }
            let line = line.unwrap_or_else(|| panic!("{label}: no receipt line"));
            for part in [
                "network: 1 allowed",
                "1 denied host",
                "denied hosts (requested by the sandbox, not verified): other.example:443",
                "`ww run --net-allow other.example:443`",
                "ww sandbox net allow --global",
                "protected new repository metadata: C:/p/sub/.git",
            ] {
                assert!(line.contains(part), "{label}: {part}\n{line}");
            }
            engine.close().await.unwrap();
        }
    }

    /// The guide says "the port is in the message": the console line must carry that message.
    #[test]
    fn a_failed_tool_line_carries_the_tool_message_cleaned_and_bounded() {
        let mut busy = ToolResult::error(Outcome::Failed, "network_range_busy");
        busy.data = serde_json::json!({"message":
            "Port 47825 of the sandbox proxy range 47820-47830 is used by another program (found on 127.0.0.1 / IPv4: x)"});
        let line = failed_tool_line(&busy).unwrap();
        assert!(
            line.starts_with("Tool failed: Sandbox proxy port is in use"),
            "{line}"
        );
        assert!(line.ends_with("[network_range_busy] Detail: Port 47825 of the sandbox proxy range 47820-47830 is used by another program (found on 127.0.0.1 / IPv4: x)"), "{line}");
        // Escape sequences, line breaks and bidi controls cannot reach the console; length is bounded.
        busy.data = serde_json::json!({"message": format!("a\u{1b}[31mred\nnext\u{202e}b {}", "z".repeat(900))});
        let line = failed_tool_line(&busy).unwrap();
        assert!(
            !line.contains('\u{1b}') && !line.contains('\u{202e}') && !line.contains('\n'),
            "{line:?}"
        );
        assert!(line.contains("Detail: a [31mred nextb zzz"), "{line}");
        assert!(
            line.split("Detail: ").nth(1).unwrap().chars().count() <= 403,
            "{line}"
        );
        // No message, or a message on a result that did not fail: nothing is added.
        let plain = ToolResult::error(Outcome::Failed, "path_denied");
        assert!(!failed_tool_line(&plain).unwrap().contains("Detail"));
        let mut ok = ToolResult::ok(serde_json::json!({"message": "hello", "exit_code": 0}));
        ok.status = Outcome::Succeeded;
        assert!(failed_tool_line(&ok).is_none());
    }
}
