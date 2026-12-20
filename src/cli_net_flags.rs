//! `--net-allow`, `--net-preset` and `--net-user-hosts`, and the split of `net.proxy` grants out
//! of a `--grants` policy (network approvals design 3.1).
//!
//! Everything here is **process-wide, in memory**: the hosts end up in
//! `NativeSandboxConfig::net_session_hosts`, never in a `HostPolicy`, so they are never stored
//! with a session, never touched by the saved tool policy or the TUI access editor, and end
//! with the process. The merge with the session policy and the user host list is
//! `net_proxy::effective_network`, the same for every caller.
//!
//! The flags stand in front of the command (`Cli::net`) and after `tui`, `run`, `resume` and
//! `rpc` (`NetFlags` flattened into them). Both places are merged, top level first.
//! [`wire`] is the one function `main` calls; `main` has no network logic of its own.
use crate::{Cli, Command, NetFlags, cli_sandbox_net::ListUse};
use std::path::PathBuf;
use werk_worker::{
    net_proxy::{
        allowlist::grant_for, allowlist::network_denied, strip_net_proxy_grants, user_hosts,
    },
    policy::{CapabilityGrant, HostPolicy},
    runtime::Sandbox,
    *,
};

/// The commands that create or reopen sessions and therefore take the network flags.
pub(crate) const COMMANDS: &str = "tui (also the default), run, resume and rpc";

/// The flags a command carries after its name; `None` for the commands that take none.
fn command_flags(command: &Command) -> Option<&NetFlags> {
    match command {
        Command::Tui { net, .. }
        | Command::Run { net, .. }
        | Command::Resume { net, .. }
        | Command::Rpc { net } => Some(net),
        _ => None,
    }
}

/// Whether `command` creates or reopens sessions in this process.
pub(crate) fn accepts_flags(command: &Command) -> bool {
    command_flags(command).is_some()
}

/// The flags of both places, top level first.
struct Merged {
    allow: Vec<String>,
    presets: Vec<String>,
    user_hosts: bool,
    /// `--net-off`: no approved hosts at all in this process (design 3.1, D14).
    off: bool,
}

fn merged(cli: &Cli, command: &Command) -> Merged {
    let after = command_flags(command);
    let chain = |top: &[String], after: Option<&[String]>| {
        top.iter()
            .chain(after.unwrap_or_default())
            .cloned()
            .collect::<Vec<_>>()
    };
    Merged {
        allow: chain(&cli.net.net_allow, after.map(|n| n.net_allow.as_slice())),
        presets: chain(&cli.net.net_preset, after.map(|n| n.net_preset.as_slice())),
        user_hosts: cli.net.net_user_hosts || after.is_some_and(|n| n.net_user_hosts),
        off: cli.net.net_off || after.is_some_and(|n| n.net_off),
    }
}

/// A flag in front of a command that runs no session would be a silent no-op, which hides
/// mistakes. (After such a command clap itself rejects the flags.)
pub(crate) fn check_command(cli: &Cli, command: &Command) -> Result<()> {
    let top = &cli.net;
    let used = !top.net_allow.is_empty()
        || !top.net_preset.is_empty()
        || top.net_user_hosts
        || top.net_off;
    if used && !accepts_flags(command) {
        return Err(WorkerError::new(
            "invalid_arguments",
            format!(
                "--net-allow, --net-preset, --net-user-hosts and --net-off apply only to the commands that start or reopen sessions: {COMMANDS}. This command ignores them."
            ),
        ));
    }
    Ok(())
}

/// The grant a flag stands for: one exact canonical `host:port`, approved by the user.
fn session_grant(resource: &str) -> CapabilityGrant {
    CapabilityGrant {
        preapproved: true,
        ..grant_for(resource)
    }
}

/// Adds `grant` unless the same host with the same expiry is already there.
fn push_unique(hosts: &mut Vec<CapabilityGrant>, grant: CapabilityGrant) {
    let key = |g: &CapabilityGrant| {
        (
            user_hosts::canonical_resource(&g.resource).unwrap_or_else(|_| g.resource.clone()),
            g.expires_at_ms,
        )
    };
    if !hosts.iter().any(|existing| key(existing) == key(&grant)) {
        hosts.push(grant);
    }
}

/// The process session hosts of `--net-allow` and `--net-preset`, canonical and without
/// duplicates. An invalid host or an unknown preset fails here, before any session starts,
/// with the codes `ww sandbox net` gives for them (`net_grant_invalid`, `net_preset_unknown`).
pub(crate) fn session_hosts(allow: &[String], presets: &[String]) -> Result<Vec<CapabilityGrant>> {
    let mut hosts = Vec::new();
    for host in allow {
        push_unique(
            &mut hosts,
            session_grant(&crate::cli_sandbox_net::normalize(host)?),
        );
    }
    for name in presets {
        for host in crate::cli_sandbox_net::preset(name)?.hosts {
            push_unique(
                &mut hosts,
                session_grant(&crate::cli_sandbox_net::normalize(host)?),
            );
        }
    }
    Ok(hosts)
}

/// Reads and parses the `--grants` file **once**, for the commands that start sessions. Every
/// other command ignores `--grants`, as it always did.
pub(crate) async fn read_grants(cli: &Cli, command: &Command) -> Result<Option<HostPolicy>> {
    match &cli.grants {
        Some(path) if accepts_flags(command) => {
            Ok(Some(serde_json::from_slice(&tokio::fs::read(path).await?)?))
        }
        _ => Ok(None),
    }
}

/// Moves the `net.proxy` grants out of the parsed `--grants` policy (its denies stay) and runs
/// each through the normalizer `--net-allow` uses, so both inputs behave the same. Expiry and
/// the other fields are kept; only the resource becomes canonical.
fn moved_grants(cli: &Cli, policy: &mut HostPolicy) -> Result<Vec<CapabilityGrant>> {
    let mut moved = Vec::new();
    for grant in strip_net_proxy_grants(policy) {
        let resource = crate::cli_sandbox_net::normalize(&grant.resource).map_err(|error| {
            WorkerError::new(
                "net_grant_invalid",
                format!(
                    "The --grants file {} holds a net.proxy grant that is not an exact host: {:?}. {}",
                    cli.grants
                        .as_deref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    grant.resource,
                    error.message
                ),
            )
        })?;
        moved.push(CapabilityGrant { resource, ..grant });
    }
    Ok(moved)
}

/// Why a process does not read the user host list (the words after "it", see
/// [`ListUse::NotRead`]).
pub(crate) const REASON_DENY: &str = "its --grants file denies net.proxy";
pub(crate) const REASON_RPC: &str = "it was started without --net-user-hosts";
pub(crate) const REASON_NO_ROOT: &str = "no absolute configuration folder was found";
pub(crate) const REASON_NET_OFF: &str = "it was started with --net-off";

/// The one decision whether, and if not why not, this process reads the user host list. `wire`
/// sets `net_user_hosts_file` from it (`Some` exactly for [`ListUse::Read`]) and `main` records
/// the same value for the doctor and the TUI panel, so what is shown and what the process does
/// cannot disagree.
///
/// - `grants`: the parsed `--grants` policy (a `net.proxy` deny or hard-deny switches the whole
///   process off the list);
/// - `user_hosts_path`: the resolved list path, `None` without an absolute configuration folder.
///
/// A process that fails at startup (a deny together with host flags, `--net-user-hosts` without
/// a folder) never uses the result.
pub(crate) fn list_use(
    cli: &Cli,
    command: &Command,
    grants: Option<&HostPolicy>,
    user_hosts_path: Option<&std::path::Path>,
) -> ListUse {
    if !accepts_flags(command) {
        return ListUse::NoSession;
    }
    if merged(cli, command).off {
        return ListUse::NotRead(REASON_NET_OFF);
    }
    if grants.is_some_and(network_denied) {
        return ListUse::NotRead(REASON_DENY);
    }
    if matches!(command, Command::Rpc { .. }) && !merged(cli, command).user_hosts {
        return ListUse::NotRead(REASON_RPC);
    }
    if user_hosts_path.is_none() {
        return ListUse::NotRead(REASON_NO_ROOT);
    }
    ListUse::Read
}

/// The one wiring of the network inputs of a process (design 3.1). Sets
/// `net_session_hosts`, `net_user_hosts_file` and the startup view (`net_allowlist`,
/// `net_setup_error`) of `sandbox`, and returns the policy the sessions get: the parsed
/// `--grants` policy **without** its `net.proxy` grants (they moved into the session hosts; its
/// `net.proxy` denies and hard-denies stay). `None` without `--grants`.
///
/// - `grants`: the parsed `--grants` policy (see [`read_grants`]).
/// - `user_hosts_path`: the user host list file of this machine; the caller passes
///   `user_hosts::default_path()`. `tui`, `run` and `resume` read it by default, `rpc` only with
///   `--net-user-hosts` (a trusted host keeps exact control of what its sessions may reach).
///   `--net-user-hosts` without a path fails.
/// - A `net.proxy` deny or hard-deny in `--grants` applies to the whole process: no session
///   hosts, no user list. Flags that add hosts (`--net-allow`,
///   `--net-preset`, `--net-user-hosts`) together with it contradict it and fail, before the
///   config-root check.
///
/// The startup view comes from the merge function every tool call uses, so a reopened session
/// and a new one see the same rules.
pub(crate) fn wire(
    cli: &Cli,
    command: &Command,
    grants: Option<HostPolicy>,
    user_hosts_path: Option<PathBuf>,
    sandbox: &mut Sandbox,
) -> Result<Option<HostPolicy>> {
    let mut policy = grants.filter(|_| accepts_flags(command));
    let mut hosts = Vec::new();
    // Read before the policy is changed below: a deny stays in it, so the answer is the same.
    let reads_list =
        list_use(cli, command, policy.as_ref(), user_hosts_path.as_deref()) == ListUse::Read;
    if accepts_flags(command) {
        let flags = merged(cli, command);
        // Every `net.proxy` grant of the file leaves the policy and goes through the normalizer.
        let moved = match policy.as_mut() {
            Some(policy) => moved_grants(cli, policy)?,
            None => Vec::new(),
        };
        if flags.off {
            // `--net-off`: no approved host from any source in this process. The hosts of a
            // `--grants` file are dropped (they already left the policy), and the flags that
            // add hosts contradict it. Nothing is stored (D14).
            if !flags.allow.is_empty() || !flags.presets.is_empty() || flags.user_hosts {
                return Err(WorkerError::new(
                    "invalid_arguments",
                    "--net-allow, --net-preset and --net-user-hosts add hosts, but --net-off switches approved hosts off for the whole process. Drop --net-off, or drop the flags that add hosts.",
                ));
            }
            drop(moved);
        } else if policy.as_ref().is_some_and(network_denied) {
            // The host switched the network off for this process: nothing adds hosts back.
            if !flags.allow.is_empty() || !flags.presets.is_empty() || flags.user_hosts {
                return Err(WorkerError::new(
                    "invalid_arguments",
                    "--net-allow, --net-preset and --net-user-hosts add hosts, but the --grants file denies net.proxy for the whole process. Drop the flags, or remove the net.proxy deny from the --grants file.",
                ));
            }
        } else {
            hosts = session_hosts(&flags.allow, &flags.presets)?;
            for grant in moved {
                push_unique(&mut hosts, grant);
            }
            if flags.user_hosts && user_hosts_path.is_none() {
                // The code `allow --global` gives for the same state (one condition, one code).
                return Err(WorkerError::new(
                    "network_hosts_unavailable",
                    format!(
                        "--net-user-hosts needs the folder of your werkworker configuration, and none was found. {}",
                        crate::cli_sandbox_net::NO_ROOT
                    ),
                ));
            }
        }
    }
    let user_file = user_hosts_path.filter(|_| reads_list);
    // The startup view (doctor, the engine's base sandbox) comes from the merge function every
    // tool call uses; sessions add their own policy on top.
    let base_policy = policy.clone().unwrap_or_default();
    let net_off = accepts_flags(command) && merged(cli, command).off;
    let view = net_proxy::effective_hosts_for_process(
        net_off,
        &base_policy,
        &hosts,
        user_file.as_deref(),
        now_ms(),
    );
    sandbox.native.net_off = net_off;
    sandbox.native.net_session_hosts = hosts;
    sandbox.native.net_user_hosts_file = user_file;
    sandbox.native.apply_effective_hosts(view);
    Ok(policy)
}

/// Shows the full reason (with the path) why the user host list is unusable, locally on stderr,
/// once at startup. The model and the stored session only get the fixed text without the path.
/// Stderr is used for every command, the TUI included: its start shows no notices of its own,
/// so the line stands above the interface.
pub(crate) fn announce(sandbox: &Sandbox) {
    if let Some(error) = &sandbox.native.net_setup_error {
        eprintln!("{}", error_guide::render_error(error));
    }
    // Approved hosts that the sandbox of this process cannot serve (design 3.8, D13): every
    // start with hosts fails, so say it once up front, with the fix and the way out. The answer
    // is the same on every platform (`Sandbox::network_support`); the engine check at each
    // start stays the authority.
    if !sandbox.native.net_allowlist.is_empty()
        && let Err(error) = sandbox.network_support()
    {
        eprintln!("{}", error_guide::render_error(&error));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};
    use werk_worker::net_proxy::Allowlist;
    use werk_worker::policy::ToolPermission;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("ww").chain(args.iter().copied())).unwrap()
    }

    fn resources(hosts: &[CapabilityGrant]) -> Vec<&str> {
        hosts.iter().map(|g| g.resource.as_str()).collect()
    }

    fn proxy_grant(resource: &str) -> CapabilityGrant {
        session_grant(resource)
    }

    /// `wire` for `args` with an injected user list path and a parsed `--grants` policy.
    fn wired(
        args: &[&str],
        grants: Option<HostPolicy>,
        path: Option<PathBuf>,
    ) -> (Result<Option<HostPolicy>>, Sandbox) {
        let mut sandbox = Sandbox::default();
        let cli = parse(args);
        let result = wire(&cli, &cli.effective_command(), grants, path, &mut sandbox);
        (result, sandbox)
    }

    fn deny(hard: bool) -> HostPolicy {
        let mut policy = HostPolicy {
            grants: vec![proxy_grant("g.example:443")],
            ..Default::default()
        };
        if hard {
            policy.hard_denied_tools.push("net.proxy".into());
        } else {
            policy
                .tool_permissions
                .insert("net.proxy".into(), ToolPermission::Deny);
        }
        policy
    }

    /// A user list file with `host`, in a private folder of its own.
    fn user_list(host: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("werkworker").join("network-hosts.json");
        user_hosts::add(&path, &[grant_for(host)]).unwrap();
        (dir, path)
    }

    /// A list file that cannot be used (version 9; on Windows it may count as untrusted
    /// instead), in `root`. Either way the startup view holds a `network_hosts_*` error.
    fn broken_list(root: &std::path::Path) -> PathBuf {
        let path = root.join("werkworker").join("network-hosts.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, br#"{"version":9,"grants":[]}"#).unwrap();
        path
    }

    #[test]
    fn hosts_are_canonical_with_port_443_unless_a_port_is_given() {
        let hosts =
            session_hosts(&["Example.COM".into(), "other.example:8443".into()], &[]).unwrap();
        assert_eq!(resources(&hosts), ["example.com:443", "other.example:8443"]);
        // The grant has exactly the shape of a `--grants` entry.
        assert_eq!(
            serde_json::to_value(&hosts[0]).unwrap(),
            serde_json::json!({"tool":"net.proxy","version":"1","resource":"example.com:443",
                "arguments_hash":null,"expires_at_ms":null,"preapproved":true})
        );
    }

    #[test]
    fn an_invalid_host_and_an_unknown_preset_fail_with_the_codes_of_ww_sandbox_net() {
        for bad in [
            "https://example.com",
            "*.example.com",
            "a b",
            "user@example.com",
            "",
        ] {
            let error = session_hosts(&[bad.into()], &[]).unwrap_err();
            assert_eq!(error.code, "net_grant_invalid", "{bad:?}");
        }
        let error = session_hosts(&[], &["nope".into()]).unwrap_err();
        assert_eq!(error.code, "net_preset_unknown");
        // One bad entry fails the whole list: no session starts with a part of it.
        assert!(session_hosts(&["ok.example".into(), "bad host".into()], &[]).is_err());
    }

    #[test]
    fn presets_expand_to_their_hosts_and_duplicates_collapse() {
        let hosts = session_hosts(
            &[
                "Index.Crates.IO".into(),
                "index.crates.io:443".into(),
                "index.crates.io".into(),
            ],
            &["rust".into(), "RUST".into(), "python".into()],
        )
        .unwrap();
        assert_eq!(
            resources(&hosts),
            [
                "index.crates.io:443",
                "static.crates.io:443",
                "pypi.org:443",
                "files.pythonhosted.org:443"
            ]
        );
        assert!(hosts.iter().all(|g| g.preapproved && g.tool == "net.proxy"));
    }

    /// The flags work in front of the command and after it; both places are merged (top level
    /// first). clap's `global` would have dropped the values of one place.
    #[test]
    fn the_flags_of_both_places_are_merged_top_level_first() {
        for args in [
            &[
                "--net-allow",
                "a.example",
                "--net-preset",
                "python",
                "run",
                "hi",
                "--demo",
                "--net-allow",
                "b.example",
                "--net-preset",
                "rust",
            ][..],
            &[
                "run",
                "hi",
                "--demo",
                "--net-allow",
                "b.example",
                "--net-preset",
                "rust",
            ][..],
        ] {
            let (result, sandbox) = wired(args, None, None);
            result.unwrap();
            let have = resources(&sandbox.native.net_session_hosts);
            assert!(have.contains(&"b.example:443"), "{have:?}");
            assert!(have.contains(&"static.crates.io:443"), "{have:?}");
            assert!(!have.contains(&"crates.io:443"), "{have:?}");
            // Top-level values come first.
            assert_eq!(have.contains(&"a.example:443"), args[0] == "--net-allow");
            assert_eq!(have.contains(&"pypi.org:443"), args[0] == "--net-allow");
            if args[0] == "--net-allow" {
                assert_eq!(have[0], "a.example:443");
            }
        }
        // `--net-user-hosts` counts when either place sets it.
        let (_dir, path) = user_list("user.example");
        for args in [
            &["--net-user-hosts", "rpc"][..],
            &["rpc", "--net-user-hosts"][..],
        ] {
            let (result, sandbox) = wired(args, None, Some(path.clone()));
            result.unwrap();
            assert_eq!(sandbox.native.net_user_hosts_file.as_ref(), Some(&path));
        }
        assert!(parse(&["--net-user-hosts"]).net.net_user_hosts);
        assert!(parse(&["--net-allow", "a.example"]).command.is_none());
    }

    /// A bad value in either place fails, whatever the order (the review's silent loss: the
    /// bad value in front of the command was dropped when the command repeated the flag).
    #[test]
    fn a_bad_value_in_either_place_fails() {
        for (args, code) in [
            (
                &[
                    "--net-allow",
                    "bad host",
                    "run",
                    "x",
                    "--net-allow",
                    "ok.example",
                ][..],
                "net_grant_invalid",
            ),
            (
                &[
                    "--net-allow",
                    "ok.example",
                    "run",
                    "x",
                    "--net-allow",
                    "bad host",
                ][..],
                "net_grant_invalid",
            ),
            (
                &["--net-preset", "nope", "run", "x", "--net-preset", "rust"][..],
                "net_preset_unknown",
            ),
            (
                &["--net-preset", "rust", "run", "x", "--net-preset", "nope"][..],
                "net_preset_unknown",
            ),
            (
                &[
                    "--net-allow",
                    "bad host",
                    "tui",
                    "--net-allow",
                    "ok.example",
                ][..],
                "net_grant_invalid",
            ),
            (
                &[
                    "--net-allow",
                    "bad host",
                    "rpc",
                    "--net-allow",
                    "ok.example",
                ][..],
                "net_grant_invalid",
            ),
            (
                &[
                    "--net-allow",
                    "bad host",
                    "resume",
                    "s",
                    "r",
                    "--net-allow",
                    "ok.example",
                ][..],
                "net_grant_invalid",
            ),
        ] {
            let (result, _) = wired(args, None, None);
            assert_eq!(result.unwrap_err().code, code, "{args:?}");
        }
    }

    #[test]
    fn the_flags_in_front_of_other_commands_are_refused_and_after_them_a_usage_error() {
        for args in [
            &["--net-allow", "a.example", "diagnose"][..],
            &["--net-preset", "rust", "sessions", "list"][..],
            &["--net-user-hosts", "tools", "list"][..],
            &["--net-allow", "a.example", "sandbox", "doctor"][..],
            &["--net-allow", "a.example", "data", "list"][..],
        ] {
            let cli = parse(args);
            let error = check_command(&cli, &cli.effective_command()).unwrap_err();
            assert_eq!(error.code, "invalid_arguments", "{args:?}");
            for name in ["tui", "run", "resume", "rpc"] {
                assert!(error.message.contains(name), "{}", error.message);
            }
        }
        // After another command the flag does not exist: a clap usage error.
        for args in [
            &["profiles", "list", "--net-allow", "a.example"][..],
            &["data", "list", "--net-preset", "rust"][..],
            &["diagnose", "--net-user-hosts"][..],
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("ww").chain(args.iter().copied())).is_err(),
                "{args:?}"
            );
        }
        // Accepted: the four session commands, and the default command (tui).
        for args in [
            &["--net-allow", "a.example"][..],
            &["--net-allow", "a.example", "tui"][..],
            &["--net-allow", "a.example", "run", "x"][..],
            &["--net-allow", "a.example", "resume", "s", "r"][..],
            &["--net-user-hosts", "rpc"][..],
            &["diagnose"][..],
        ] {
            let cli = parse(args);
            check_command(&cli, &cli.effective_command()).unwrap();
        }
    }

    /// The help of the other commands no longer lists flags they refuse; the four session
    /// commands and the top level do.
    #[test]
    fn only_the_session_commands_and_the_top_level_list_the_flags() {
        let help = |path: &[&str]| {
            let mut command = Cli::command();
            let mut current = &mut command;
            for name in path {
                current = current.find_subcommand_mut(name).unwrap();
            }
            current.render_long_help().to_string()
        };
        for path in [
            &[][..],
            &["tui"][..],
            &["run"][..],
            &["resume"][..],
            &["rpc"][..],
        ] {
            let text = help(path);
            for flag in ["--net-allow", "--net-preset", "--net-user-hosts"] {
                assert!(text.contains(flag), "{path:?} lacks {flag}");
            }
        }
        for path in [
            &["data", "list"][..],
            &["data"][..],
            &["diagnose"][..],
            &["sandbox", "doctor"][..],
            &["sessions", "list"][..],
            &["profiles"][..],
        ] {
            let text = help(path);
            assert!(!text.contains("--net-"), "{path:?}: {text}");
        }
    }

    /// tui (also the default), run, resume and rpc, with and without `--net-user-hosts`:
    /// the session hosts, the user list file and the startup view.
    #[test]
    fn the_fields_per_command() {
        let (_dir, path) = user_list("user.example");
        let some = Some(path.clone());
        for (args, reads_list) in [
            (&[][..], true),
            (&["tui"][..], true),
            (&["run", "x"][..], true),
            (&["resume", "s", "r"][..], true),
            (&["rpc"][..], false),
            (&["rpc", "--net-user-hosts"][..], true),
            (&["--net-user-hosts", "rpc"][..], true),
            (&["--net-user-hosts"][..], true),
            (&["diagnose"][..], false),
            (&["sandbox", "doctor"][..], false),
        ] {
            let mut full: Vec<&str> = args.to_vec();
            let flagged = !matches!(args.first(), Some(&"diagnose") | Some(&"sandbox"));
            if flagged {
                full.extend(["--net-allow", "flag.example"]);
            }
            let (result, sandbox) = wired(&full, None, some.clone());
            assert!(result.unwrap().is_none(), "{args:?}");
            assert_eq!(
                sandbox.native.net_user_hosts_file,
                reads_list.then(|| path.clone()),
                "{args:?}"
            );
            assert_eq!(
                resources(&sandbox.native.net_session_hosts),
                if flagged {
                    vec!["flag.example:443"]
                } else {
                    vec![]
                },
                "{args:?}"
            );
            // The startup view is the merge of the same inputs.
            let mut expected = Vec::new();
            if flagged {
                expected.push("flag.example:443");
            }
            if reads_list {
                expected.push("user.example:443");
            }
            assert_eq!(
                sandbox.native.net_allowlist,
                Allowlist::from_entries(expected),
                "{args:?}"
            );
            assert!(sandbox.native.net_setup_error.is_none(), "{args:?}");
        }
    }

    /// The path comes from the caller: `None` gives no list and no dependence on the machine.
    #[test]
    fn the_injected_path_is_used_and_none_means_no_list() {
        let (_dir, path) = user_list("user.example");
        let (result, with) = wired(&["run", "x"], None, Some(path.clone()));
        result.unwrap();
        assert_eq!(with.native.net_user_hosts_file, Some(path));
        assert_eq!(
            with.native.net_allowlist,
            Allowlist::from_entries(["user.example:443"])
        );
        // The origins are set together with the list (same keys), here from the user list.
        assert_eq!(
            with.native.net_allowlist_origins.keys().collect::<Vec<_>>(),
            ["user.example:443"]
        );
        assert_eq!(
            with.native.net_allowlist_origins["user.example:443"]
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [net_proxy::NetHostOrigin::UserList]
        );
        let (result, without) = wired(&["run", "x"], None, None);
        result.unwrap();
        assert!(without.native.net_user_hosts_file.is_none());
        assert!(without.native.net_allowlist.is_empty());
        assert!(without.native.net_allowlist_origins.is_empty());
        assert!(without.native.net_setup_error.is_none());
    }

    /// An unusable list shows up in the startup view as the setup error (nothing else).
    #[test]
    fn an_unusable_list_is_the_startup_setup_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = broken_list(dir.path());
        let (result, sandbox) = wired(&["run", "x"], None, Some(path));
        result.unwrap();
        let error = sandbox.native.net_setup_error.unwrap();
        assert!(error.code.starts_with("network_hosts_"), "{}", error.code);
        // A missing list is no error.
        let (_, sandbox) = wired(
            &["run", "x"],
            None,
            Some(dir.path().join("nothing").join("network-hosts.json")),
        );
        assert!(sandbox.native.net_setup_error.is_none());
    }

    #[test]
    fn grants_net_proxy_entries_move_into_the_session_hosts_and_denies_stay() {
        let mut policy = HostPolicy {
            grants: vec![proxy_grant("g.example:443")],
            remembered_grants: vec![proxy_grant("r.example:8443")],
            workspace_writable: true,
            hard_denied_tools: vec!["process.run".into()],
            ..Default::default()
        };
        policy.grants.push(CapabilityGrant {
            tool: "files.write".into(),
            resource: "src".into(),
            ..proxy_grant("x.example:443")
        });
        let (result, sandbox) = wired(
            &[
                "--grants",
                "g.json",
                "--net-allow",
                "flag.example",
                "run",
                "x",
            ],
            Some(policy),
            None,
        );
        let policy = result.unwrap().unwrap();
        assert_eq!(
            resources(&sandbox.native.net_session_hosts),
            ["flag.example:443", "g.example:443", "r.example:8443"]
        );
        assert_eq!(policy.grants.len(), 1);
        assert_eq!(policy.grants[0].tool, "files.write");
        assert!(policy.remembered_grants.is_empty());
        assert!(policy.workspace_writable);
        assert_eq!(policy.hard_denied_tools, ["process.run"]);
        // Without --grants there is no policy to give the sessions.
        assert!(
            wired(&["--net-allow", "a.example", "run", "x"], None, None)
                .0
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_grants_host_that_is_also_a_flag_counts_once() {
        let policy = HostPolicy {
            grants: vec![proxy_grant("Flag.Example:443")],
            ..Default::default()
        };
        let (result, sandbox) = wired(
            &[
                "--grants",
                "g.json",
                "--net-allow",
                "flag.example",
                "run",
                "x",
            ],
            Some(policy),
            None,
        );
        result.unwrap();
        assert_eq!(
            resources(&sandbox.native.net_session_hosts),
            ["flag.example:443"]
        );
    }

    /// A moved grant goes through the normalizer of `--net-allow` (design 3.1): it is canonical
    /// afterwards, keeps its expiry, and an invalid one fails loudly naming the file.
    #[test]
    fn moved_grants_are_normalized_like_net_allow() {
        let mut grant = proxy_grant("G.Example");
        grant.expires_at_ms = Some(4_000_000_000_000);
        let policy = HostPolicy {
            remembered_grants: vec![grant],
            ..Default::default()
        };
        let (result, sandbox) = wired(&["--grants", "g.json", "run", "x"], Some(policy), None);
        result.unwrap();
        assert_eq!(
            resources(&sandbox.native.net_session_hosts),
            ["g.example:443"]
        );
        assert_eq!(
            sandbox.native.net_session_hosts[0].expires_at_ms,
            Some(4_000_000_000_000)
        );
        for bad in ["bad host", "https://x.example", "*.example", ""] {
            for remembered in [false, true] {
                let mut policy = HostPolicy::default();
                let list = if remembered {
                    &mut policy.remembered_grants
                } else {
                    &mut policy.grants
                };
                list.push(proxy_grant(bad));
                let (result, _) = wired(&["--grants", "g.json", "run", "x"], Some(policy), None);
                let error = result.unwrap_err();
                assert_eq!(error.code, "net_grant_invalid", "{bad:?}");
                assert!(error.message.contains("g.json"), "{}", error.message);
            }
        }
    }

    /// A `net.proxy` deny or hard-deny in `--grants` applies to the whole process: no session
    /// hosts (not even the grants of the same file), no user list, an empty startup view, and
    /// no setup error even when the list is broken. The deny itself stays in the policy.
    #[test]
    fn a_net_proxy_deny_in_grants_applies_to_the_whole_process() {
        let (_dir, path) = user_list("user.example");
        let broken = tempfile::tempdir().unwrap();
        let broken_path = broken_list(broken.path());
        for hard in [false, true] {
            for list in [&path, &broken_path] {
                for args in [
                    &["--grants", "g.json", "run", "x"][..],
                    &["--grants", "g.json", "tui"][..],
                    &["--grants", "g.json", "resume", "s", "r"][..],
                    &["--grants", "g.json", "rpc"][..],
                ] {
                    let (result, sandbox) = wired(args, Some(deny(hard)), Some(list.clone()));
                    let policy = result.unwrap().unwrap();
                    assert!(network_denied(&policy), "{args:?}");
                    assert!(
                        policy.grants.is_empty(),
                        "the grant moved out, then was dropped"
                    );
                    assert!(sandbox.native.net_session_hosts.is_empty(), "{args:?}");
                    assert!(sandbox.native.net_user_hosts_file.is_none(), "{args:?}");
                    assert!(sandbox.native.net_allowlist.is_empty(), "{args:?}");
                    assert!(sandbox.native.net_setup_error.is_none(), "{args:?}");
                }
            }
        }
    }

    /// Flags that add hosts contradict a `--grants` deny: refused, naming the flags and the file.
    #[test]
    fn net_allow_or_a_preset_together_with_a_grants_deny_is_refused() {
        for hard in [false, true] {
            for args in [
                &["--grants", "g.json", "--net-allow", "h.example", "run", "x"][..],
                &["--grants", "g.json", "run", "x", "--net-allow", "h.example"][..],
                &["--grants", "g.json", "--net-preset", "rust", "tui"][..],
                &["--grants", "g.json", "rpc", "--net-preset", "rust"][..],
            ] {
                let (result, _) = wired(args, Some(deny(hard)), None);
                let error = result.unwrap_err();
                assert_eq!(error.code, "invalid_arguments", "{args:?}");
                assert!(error.message.contains("--net-allow"), "{}", error.message);
                assert!(error.message.contains("--net-preset"), "{}", error.message);
                assert!(error.message.contains("--grants"), "{}", error.message);
            }
        }
        // The deny with no host flag is fine, and so are the flags without a deny.
        wired(&["--grants", "g.json", "run", "x"], Some(deny(false)), None)
            .0
            .unwrap();
        wired(
            &["--grants", "g.json", "--net-allow", "h.example", "run", "x"],
            Some(HostPolicy::default()),
            None,
        )
        .0
        .unwrap();
    }

    /// `--net-user-hosts` contradicts a `--grants` deny too (review net-2b M-c, D-8), in either
    /// place, on all four commands, with or without a config root. The contradiction is checked
    /// before the config-root check, so the message is never the missing-root one.
    #[test]
    fn net_user_hosts_together_with_a_grants_deny_is_refused() {
        let (_dir, path) = user_list("user.example");
        for hard in [false, true] {
            for args in [
                &["--grants", "g.json", "--net-user-hosts", "tui"][..],
                &["--grants", "g.json", "tui", "--net-user-hosts"][..],
                &["--grants", "g.json", "--net-user-hosts"][..],
                &["--grants", "g.json", "--net-user-hosts", "run", "x"][..],
                &["--grants", "g.json", "run", "x", "--net-user-hosts"][..],
                &["--grants", "g.json", "--net-user-hosts", "resume", "s", "r"][..],
                &["--grants", "g.json", "resume", "s", "r", "--net-user-hosts"][..],
                &["--grants", "g.json", "--net-user-hosts", "rpc"][..],
                &["--grants", "g.json", "rpc", "--net-user-hosts"][..],
            ] {
                for list in [Some(path.clone()), None] {
                    let (result, _) = wired(args, Some(deny(hard)), list.clone());
                    let error = result.unwrap_err();
                    assert_eq!(error.code, "invalid_arguments", "{args:?}");
                    assert!(
                        error.message.contains("--net-user-hosts"),
                        "{}",
                        error.message
                    );
                    assert!(error.message.contains("--grants"), "{}", error.message);
                    assert!(
                        !error.message.contains("XDG_CONFIG_HOME")
                            && !error.message.contains("APPDATA"),
                        "{}",
                        error.message
                    );
                }
            }
        }
    }

    /// Review net-3 I-1: one function says whether and why a process reads the list, and `wire`
    /// sets `net_user_hosts_file` from the same answer, so the two cannot disagree.
    #[test]
    fn one_decision_says_whether_and_why_a_process_reads_the_list() {
        let (_dir, path) = user_list("user.example");
        let cases: &[(&[&str], bool, bool, ListUse)] = &[
            // (args, grants deny, has path, expected)
            (&["run", "x"], false, true, ListUse::Read),
            (&["tui"], false, true, ListUse::Read),
            (&[], false, true, ListUse::Read),
            (&["resume", "s", "r"], false, true, ListUse::Read),
            (&["rpc", "--net-user-hosts"], false, true, ListUse::Read),
            (&["--net-user-hosts", "rpc"], false, true, ListUse::Read),
            (&["rpc"], false, true, ListUse::NotRead(REASON_RPC)),
            (&["rpc"], false, false, ListUse::NotRead(REASON_RPC)),
            (&["run", "x"], true, true, ListUse::NotRead(REASON_DENY)),
            (&["tui"], true, true, ListUse::NotRead(REASON_DENY)),
            (&["rpc"], true, true, ListUse::NotRead(REASON_DENY)),
            (&["run", "x"], true, false, ListUse::NotRead(REASON_DENY)),
            (
                &["run", "x"],
                false,
                false,
                ListUse::NotRead(REASON_NO_ROOT),
            ),
            (&["tui"], false, false, ListUse::NotRead(REASON_NO_ROOT)),
            (&["sandbox", "doctor"], false, true, ListUse::NoSession),
            (&["sandbox", "doctor"], true, true, ListUse::NoSession),
            (&["sandbox", "doctor"], false, false, ListUse::NoSession),
            (&["diagnose"], false, true, ListUse::NoSession),
        ];
        for (args, denied, with_path, expected) in cases {
            for hard in [false, true] {
                let grants = denied.then(|| deny(hard));
                let path = with_path.then(|| path.clone());
                let cli = parse(args);
                let command = cli.effective_command();
                let decision = list_use(&cli, &command, grants.as_ref(), path.as_deref());
                assert_eq!(
                    decision, *expected,
                    "{args:?} deny={denied} path={with_path}"
                );
                let (result, sandbox) = wired(args, grants, path);
                result.unwrap();
                assert_eq!(
                    sandbox.native.net_user_hosts_file.is_some(),
                    decision == ListUse::Read,
                    "{args:?} deny={denied} path={with_path}"
                );
            }
        }
        // The reasons are the texts the views show.
        assert_eq!(REASON_DENY, "its --grants file denies net.proxy");
        assert_eq!(REASON_RPC, "it was started without --net-user-hosts");
        assert_eq!(REASON_NO_ROOT, "no absolute configuration folder was found");
    }

    /// Internal notes must not become user-facing help (review net-2b M-b).
    #[test]
    fn no_help_text_carries_internal_notes() {
        fn walk(command: &clap::Command, path: &str, found: &mut Vec<String>) {
            for text in [command.get_about(), command.get_long_about()]
                .into_iter()
                .flatten()
            {
                let text = text.to_string();
                for needle in ["design 3.1", "flattened", "cli_net_flags"] {
                    if text.contains(needle) {
                        found.push(format!("{path}: {needle}"));
                    }
                }
            }
            for sub in command.get_subcommands() {
                walk(sub, &format!("{path} {}", sub.get_name()), found);
            }
        }
        let mut found = Vec::new();
        walk(&Cli::command(), "ww", &mut found);
        assert!(found.is_empty(), "{found:?}");
    }

    /// `--net-user-hosts` is an explicit request; without a config root it fails and says what
    /// is missing, with the code `allow --global` gives for the same state (review net-3 M-2).
    /// The default reading of tui, run and resume stays "no root, no approvals".
    #[test]
    fn net_user_hosts_without_a_config_root_fails_loudly() {
        for args in [
            &["rpc", "--net-user-hosts"][..],
            &["--net-user-hosts", "rpc"][..],
            &["tui", "--net-user-hosts"][..],
            &["run", "x", "--net-user-hosts"][..],
            &["--net-user-hosts"][..],
        ] {
            let (result, _) = wired(args, None, None);
            let error = result.unwrap_err();
            assert_eq!(error.code, "network_hosts_unavailable", "{args:?}");
            assert!(
                error.message.contains("--net-user-hosts"),
                "{}",
                error.message
            );
            assert!(
                error.message.ends_with(crate::cli_sandbox_net::NO_ROOT),
                "{}",
                error.message
            );
            let missing = if cfg!(windows) {
                "APPDATA"
            } else {
                "XDG_CONFIG_HOME or HOME"
            };
            assert!(error.message.contains(missing), "{}", error.message);
        }
        for args in [
            &[][..],
            &["run", "x"][..],
            &["resume", "s", "r"][..],
            &["rpc"][..],
        ] {
            let (result, sandbox) = wired(args, None, None);
            result.unwrap();
            assert!(sandbox.native.net_user_hosts_file.is_none(), "{args:?}");
        }
    }

    /// `--net-allow` and `--net-preset` do not make the policy explicit: only `--grants` does,
    /// so the saved tool policy is still loaded (design M2).
    #[test]
    fn net_flags_alone_leave_the_saved_tool_policy_in_use() {
        let flags = parse(&[
            "--net-allow",
            "a.example",
            "--net-preset",
            "rust",
            "--net-user-hosts",
            "tui",
        ]);
        assert!(!crate::explicit_policy(&flags));
        assert!(crate::explicit_policy(&parse(&["--grants", "p.json"])));
    }

    /// `--grants` is read by the commands that start sessions, once, and by no other command
    /// (`ww --grants missing.json diagnose` ignores it, as before).
    #[tokio::test]
    async fn read_grants_reads_the_file_only_for_session_commands() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("grants.json");
        std::fs::write(
            &file,
            serde_json::to_vec(&serde_json::json!({
                "grants":[
                    {"tool":"net.proxy","version":"1","resource":"g.example:443","arguments_hash":null,"expires_at_ms":null,"preapproved":true},
                    {"tool":"files.write","version":"1","resource":"src","arguments_hash":null,"expires_at_ms":null,"preapproved":true}
                ],
                "hard_denied_tools":["process.start"]
            }))
            .unwrap(),
        )
        .unwrap();
        let path = file.to_str().unwrap();
        for args in [&["run", "x"][..], &["tui"][..], &[][..], &["rpc"][..]] {
            let cli = parse(&[&["--grants", path][..], args].concat());
            let policy = read_grants(&cli, &cli.effective_command())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(policy.grants.len(), 2, "{args:?}");
        }
        // The split is then done by `wire`, from the parsed value.
        let cli = parse(&["--grants", path, "--net-allow", "f.example", "run", "x"]);
        let command = cli.effective_command();
        let grants = read_grants(&cli, &command).await.unwrap();
        let mut sandbox = Sandbox::default();
        let policy = wire(&cli, &command, grants, None, &mut sandbox)
            .unwrap()
            .unwrap();
        assert_eq!(
            resources(&sandbox.native.net_session_hosts),
            ["f.example:443", "g.example:443"]
        );
        assert_eq!(policy.grants.len(), 1);
        assert_eq!(policy.hard_denied_tools, ["process.start"]);
        // Commands that run no session never read the file.
        for args in [
            &["sandbox", "doctor"][..],
            &["diagnose"][..],
            &["sessions", "list"][..],
        ] {
            let cli = parse(&[&["--grants", "/does/not/exist"][..], args].concat());
            assert!(
                read_grants(&cli, &cli.effective_command())
                    .await
                    .unwrap()
                    .is_none(),
                "{args:?}"
            );
        }
        // A bad file fails early for a session command.
        let cli = parse(&["--grants", "/does/not/exist", "run", "x"]);
        assert!(read_grants(&cli, &cli.effective_command()).await.is_err());
    }

    // T8 (D14): `--net-off` switches approved hosts off for this process.

    /// The flag is accepted on the four session commands, before or after the command, and
    /// merged like the other `--net-*` flags; every other command refuses it.
    #[test]
    fn net_off_is_accepted_on_the_session_commands_and_refused_elsewhere() {
        for args in [
            &["--net-off", "run", "x"][..],
            &["run", "x", "--net-off"][..],
            &["--net-off", "tui"][..],
            &["tui", "--net-off"][..],
            &["--net-off"][..],
            &["--net-off", "resume", "s", "r"][..],
            &["resume", "s", "r", "--net-off"][..],
            &["--net-off", "rpc"][..],
            &["rpc", "--net-off"][..],
        ] {
            let cli = parse(args);
            let command = cli.effective_command();
            check_command(&cli, &command).unwrap_or_else(|e| panic!("{args:?}: {}", e.message));
            assert!(merged(&cli, &command).off, "{args:?}");
        }
        for args in [
            &["--net-off", "sandbox", "doctor"][..],
            &["--net-off", "diagnose"][..],
            &["--net-off", "sessions", "list"][..],
        ] {
            let cli = parse(args);
            let error = check_command(&cli, &cli.effective_command())
                .expect_err(&format!("{args:?} must be refused"));
            assert_eq!(error.code, "invalid_arguments", "{args:?}");
            assert!(error.message.contains("--net-off"), "{}", error.message);
        }
    }

    /// With `--net-off` no list is read, whatever else is true, and the reason is the flag.
    #[test]
    fn net_off_gives_the_list_use_its_own_reason() {
        let (_dir, path) = user_list("user.example");
        for args in [
            &["--net-off", "run", "x"][..],
            &["--net-off", "tui"][..],
            &["--net-off", "--net-user-hosts", "tui"][..],
            &["--net-off", "resume", "s", "r"][..],
            &["--net-off", "rpc"][..],
        ] {
            let cli = parse(args);
            let command = cli.effective_command();
            for with_path in [true, false] {
                assert_eq!(
                    list_use(&cli, &command, None, with_path.then_some(path.as_path())),
                    ListUse::NotRead(REASON_NET_OFF),
                    "{args:?}"
                );
            }
            assert_eq!(
                list_use(&cli, &command, Some(&deny(true)), Some(path.as_path())),
                ListUse::NotRead(REASON_NET_OFF),
                "the flag is named before a deny: {args:?}"
            );
        }
        assert_eq!(REASON_NET_OFF, "it was started with --net-off");
    }

    /// A process under `--net-off` has no hosts from any source: the `--grants` `net.proxy`
    /// grants are dropped (and leave the policy), the list is not read, nothing is a session
    /// host, and the process carries the flag for the engine's merge.
    #[test]
    fn net_off_leaves_no_host_from_any_source() {
        let (_dir, path) = user_list("user.example");
        let policy = HostPolicy {
            grants: vec![proxy_grant("g.example:443")],
            ..Default::default()
        };
        let (result, sandbox) = wired(&["--net-off", "run", "x"], Some(policy), Some(path.clone()));
        let policy = result.unwrap().unwrap();
        assert!(
            policy.grants.is_empty(),
            "the net.proxy grant left the policy"
        );
        assert!(sandbox.native.net_allowlist.is_empty());
        assert!(sandbox.native.net_session_hosts.is_empty());
        assert!(sandbox.native.net_user_hosts_file.is_none());
        assert!(sandbox.native.net_setup_error.is_none());
        assert!(sandbox.native.net_off);
        // A list that cannot be used does not matter either: it is not read.
        let dir = tempfile::tempdir().unwrap();
        let broken = broken_list(dir.path());
        let (result, sandbox) = wired(&["--net-off", "tui"], None, Some(broken));
        result.unwrap();
        assert!(sandbox.native.net_setup_error.is_none());
        assert!(sandbox.native.net_allowlist.is_empty());
        // Without the flag the same list and policy give hosts.
        let policy = HostPolicy {
            grants: vec![proxy_grant("g.example:443")],
            ..Default::default()
        };
        let (result, sandbox) = wired(&["run", "x"], Some(policy), Some(path));
        result.unwrap();
        assert!(!sandbox.native.net_off);
        assert_eq!(sandbox.native.net_allowlist.len(), 2);
    }

    /// Each flag that adds hosts contradicts `--net-off` and is refused with `invalid_arguments`
    /// (a silent winner would hide a mistake).
    #[test]
    fn net_off_with_a_flag_that_adds_hosts_is_refused() {
        let (_dir, path) = user_list("user.example");
        for args in [
            &["--net-off", "--net-allow", "example.com", "run", "x"][..],
            &["--net-off", "--net-preset", "rust", "tui"][..],
            &["--net-off", "--net-user-hosts", "tui"][..],
            &["rpc", "--net-off", "--net-allow", "example.com"][..],
        ] {
            let (result, _) = wired(args, None, Some(path.clone()));
            let error = result.expect_err(&format!("{args:?} must be refused"));
            assert_eq!(error.code, "invalid_arguments", "{args:?}");
            assert!(error.message.contains("--net-off"), "{}", error.message);
        }
    }
}
