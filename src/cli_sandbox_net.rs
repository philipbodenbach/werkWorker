//! `ww sandbox net allow|list|revoke`: exact-host `net.proxy` grants for the allowlist proxy.
//!
//! Grants are stored per workspace in the user's configuration folder
//! (`workspace-access/net-v2-<id>.json`), next to the saved permissions; `ww data list` shows
//! them as their own kind and `ww data purge` removes them. A grant is
//! one `host:port` (default 443), never a wildcard. `--session` grants expire after eight
//! hours; `--project` grants stay until revoked. Nothing here changes the sandbox itself.
use clap::{Args, Subcommand};
use std::io::BufRead;
use std::path::{Path, PathBuf};
use werk_worker::{
    net_proxy::{
        allowlist::{Host, TargetError, grant_for, parse_authority},
        grants::{NetGrants, file_for, is_active as active, load, write_atomic},
    },
    policy::CapabilityGrant,
    runtime::Workspace,
    *,
};

/// How long a `--session` grant lives.
const SESSION_MS: u64 = 8 * 60 * 60 * 1000;
const MAX_GRANTS: usize = 256;

#[derive(Clone, Debug, Args)]
pub struct NetArgs {
    #[command(subcommand)]
    pub action: NetAction,
}

#[derive(Clone, Debug, Subcommand)]
pub enum NetAction {
    /// Approve one exact host for the sandbox's local proxy (default port 443; no wildcards).
    Allow {
        /// `host` or `host:port`, for example `github.com` or `files.pythonhosted.org`.
        #[arg(required_unless_present = "preset", conflicts_with = "preset")]
        host: Option<String>,
        /// Approve a suggested group of hosts instead (`rust`, `python`, `github`; see `presets`).
        #[arg(long)]
        preset: Option<String>,
        /// Keep the approval for this project until it is revoked.
        #[arg(long, conflicts_with = "session")]
        project: bool,
        /// Approve for eight hours only (the default).
        #[arg(long)]
        session: bool,
        /// Do not ask before approving a preset.
        #[arg(long)]
        yes: bool,
    },
    /// Show the suggested host groups (none is active until you approve it).
    Presets,
    /// List the approved hosts of this project.
    List,
    /// Withdraw the approval of one host.
    Revoke { host: String },
}

fn invalid(message: impl Into<String>) -> WorkerError {
    WorkerError::new("net_grant_invalid", message)
}

/// A suggested group of hosts. Never active on its own: `allow --preset` approves it after
/// the list was shown and confirmed. Every entry is one exact host on port 443.
#[derive(Debug)]
pub struct Preset {
    pub name: &'static str,
    pub summary: &'static str,
    pub hosts: &'static [&'static str],
    /// Plain-text limits of what the group does.
    pub note: &'static str,
}

pub const PRESETS: [Preset; 3] = [
    Preset {
        name: "rust",
        summary: "crates.io index and downloads",
        hosts: &["index.crates.io", "static.crates.io", "crates.io"],
        note: "For tools with their own TLS (for example git or pip fetching from crates.io mirrors). On Windows cargo stays offline in the sandbox (load dependencies with `ww sandbox fetch`); in the Linux process-tree profile cargo downloads go through the run's proxy while index.crates.io and static.crates.io are approved.",
    },
    Preset {
        name: "python",
        summary: "PyPI index and package files",
        hosts: &["pypi.org", "files.pythonhosted.org"],
        note: "For pip and other tools with their own TLS.",
    },
    Preset {
        name: "github",
        summary: "GitHub git, source archives and release files",
        hosts: &[
            "github.com",
            "codeload.github.com",
            "objects.githubusercontent.com",
        ],
        note: "For git (OpenSSL backend) and other tools with their own TLS.",
    },
];

pub fn preset(name: &str) -> Result<&'static Preset> {
    let wanted = name.trim().to_ascii_lowercase();
    PRESETS.iter().find(|p| p.name == wanted).ok_or_else(|| {
        let shown: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .take(32)
            .collect();
        WorkerError::new(
            "net_preset_unknown",
            format!(
                "There is no preset named '{shown}'. Available: {}.",
                PRESETS
                    .iter()
                    .map(|p| p.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    })
}

/// Text of `ww sandbox net presets`.
pub fn presets_text() -> String {
    let mut text = String::from(
        "Suggested host groups (none is active until you approve it; exact hosts, port 443, no wildcards):\n",
    );
    for p in &PRESETS {
        text.push_str(&format!("  {:<8} {}\n", p.name, p.summary));
        text.push_str(&format!("           {}\n", p.hosts.join(", ")));
        text.push_str(&format!("           {}\n", p.note));
    }
    text.push_str("Approve one with: ww sandbox net allow --preset <name> [--project]\n");
    text
}

/// What is shown before a preset is approved.
pub fn preset_prompt(p: &Preset) -> String {
    let mut text = format!(
        "The '{}' preset approves these hosts on port 443 (exact names, no wildcards):\n",
        p.name
    );
    for host in p.hosts {
        text.push_str(&format!("  {host}\n"));
    }
    text.push_str(p.note);
    text.push('\n');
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

/// Shows the preset and asks. `--yes` skips the question; without a terminal and without
/// `--yes` nothing is approved.
fn confirm_preset(
    p: &Preset,
    yes: bool,
    interactive: bool,
    input: &mut dyn BufRead,
) -> Result<bool> {
    if yes {
        println!("{}", preset_prompt(p));
        return Ok(true);
    }
    if !interactive {
        return Err(WorkerError::new(
            "invalid_arguments",
            "No terminal to ask for confirmation; pass --yes to approve the preset without asking.",
        ));
    }
    print!("{}Approve these hosts? [y/N] ", preset_prompt(p));
    std::io::Write::flush(&mut std::io::stdout())?;
    answered_yes(input)
}

/// Adds (or renews) every host of a preset; nothing is added when one does not fit.
fn apply_preset(
    grants: &mut Vec<CapabilityGrant>,
    p: &Preset,
    expires_at_ms: Option<u64>,
    now: u64,
) -> Result<Vec<String>> {
    let mut staged = grants.clone();
    let mut added = Vec::new();
    for host in p.hosts {
        added.push(add(&mut staged, host, expires_at_ms, now)?);
    }
    *grants = staged;
    Ok(added)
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

fn config_dir() -> Result<PathBuf> {
    Ok(crate::cli_setup::settings_path()?
        .parent()
        .expect("config parent")
        .to_path_buf())
}

/// The grants file of a workspace (its identity names the file).
pub(crate) fn grants_file_of(workspace: &Workspace) -> Option<PathBuf> {
    config_dir()
        .ok()
        .map(|dir| file_for(&dir, &workspace.identity))
}

fn read_file(path: &Path, identity: &str) -> Result<NetGrants> {
    Ok(load(path, identity)?)
}

/// Adds (or renews) one approval. Returns the canonical resource.
fn add(
    grants: &mut Vec<CapabilityGrant>,
    host: &str,
    expires_at_ms: Option<u64>,
    now: u64,
) -> Result<String> {
    let resource = normalize(host)?;
    grants.retain(|g| active(g, now) && g.resource != resource);
    if grants.len() >= MAX_GRANTS {
        return Err(invalid(format!(
            "At most {MAX_GRANTS} hosts can be approved; revoke some first."
        )));
    }
    let mut grant = grant_for(&resource);
    grant.expires_at_ms = expires_at_ms;
    grant.preapproved = true;
    grants.push(grant);
    Ok(resource)
}

/// Removes the approval; returns whether one existed.
fn remove(grants: &mut Vec<CapabilityGrant>, host: &str) -> Result<bool> {
    let resource = normalize(host)?;
    let before = grants.len();
    grants.retain(|g| g.resource != resource);
    Ok(grants.len() != before)
}

fn describe(grant: &CapabilityGrant, now: u64) -> String {
    match grant.expires_at_ms {
        None => format!("{}  until revoked", grant.resource),
        Some(t) => format!(
            "{}  expires in {}",
            grant.resource,
            crate::cli_sandbox::human_ms(t.saturating_sub(now) / 60_000 * 60_000)
        ),
    }
}

#[cfg(windows)]
fn provisioned_with_proxy() -> Option<bool> {
    let config = werk_worker::native_host_config::load_default().ok()??;
    let manifest = config.windows_process_tree?.provisioning;
    let bytes = std::fs::read(manifest).ok()?;
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    Some(json.get("network_proxy").is_some_and(|v| v.is_object()))
}
#[cfg(not(windows))]
fn provisioned_with_proxy() -> Option<bool> {
    None
}

const SETUP_HINT: &str = "This sandbox was set up without network support. To use approved hosts, remove it and set it up again: ww sandbox remove, then ww sandbox setup --network.";

pub async fn run(args: &NetArgs, workspace_path: &Path) -> Result<()> {
    if matches!(args.action, NetAction::Presets) {
        print!("{}", presets_text());
        return Ok(());
    }
    let workspace = Workspace::open(workspace_path).await?;
    workspace.require_persistent_identity()?;
    let path = file_for(&config_dir()?, &workspace.identity);
    let mut saved = read_file(&path, &workspace.identity)?;
    let now = now_ms();
    match &args.action {
        NetAction::Presets => unreachable!("handled before the workspace is opened"),
        NetAction::Allow {
            host,
            preset: chosen,
            project,
            session: _,
            yes,
        } => {
            let expires = (!*project).then(|| now + SESSION_MS);
            let what = if let Some(name) = chosen {
                let p = preset(name)?;
                let terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
                if !confirm_preset(p, *yes, terminal, &mut std::io::stdin().lock())? {
                    println!("Nothing was approved.");
                    return Ok(());
                }
                let added = apply_preset(&mut saved.grants, p, expires, now)?;
                format!("{} ({} preset)", added.join(", "), p.name)
            } else {
                let host = host.as_deref().unwrap_or_default();
                add(&mut saved.grants, host, expires, now)?
            };
            write_atomic(&path, &saved)?;
            println!(
                "Approved {what} for this project {}.",
                if *project {
                    "until you revoke it".to_owned()
                } else {
                    "for eight hours (use --project to keep it)".to_owned()
                }
            );
            println!(
                "Programs reach it only through the sandbox's local proxy, and only that exact host."
            );
            if provisioned_with_proxy() == Some(false) {
                println!("{SETUP_HINT}");
            }
        }
        NetAction::List => {
            let list: Vec<_> = saved.grants.iter().filter(|g| active(g, now)).collect();
            if list.is_empty() {
                println!(
                    "No hosts are approved for this project. Approve one with: ww sandbox net allow <host>"
                );
            } else {
                println!("Approved hosts (exact names, through the local proxy):");
                for grant in list {
                    println!("  {}", describe(grant, now));
                }
            }
            if provisioned_with_proxy() == Some(false) {
                println!("{SETUP_HINT}");
            }
        }
        NetAction::Revoke { host } => {
            let removed = remove(&mut saved.grants, host)?;
            if saved.grants.is_empty() {
                // Nothing left to keep: the file goes away so `ww data list` stays tidy.
                let _ = tokio::fs::remove_file(&path).await;
            } else {
                write_atomic(&path, &saved)?;
            }
            println!(
                "{}",
                if removed {
                    format!("Revoked {}.", normalize(host)?)
                } else {
                    format!("{} was not approved.", normalize(host)?)
                }
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use werk_worker::net_proxy::Allowlist;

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
    fn add_renews_expires_and_revokes_without_touching_other_hosts() {
        let now = 1_000_000;
        let mut grants = Vec::new();
        assert_eq!(
            add(&mut grants, "github.com", None, now).unwrap(),
            "github.com:443"
        );
        add(&mut grants, "pypi.org", Some(now + SESSION_MS), now).unwrap();
        assert_eq!(grants.len(), 2);
        assert!(
            grants
                .iter()
                .all(|g| g.tool == "net.proxy" && g.preapproved)
        );
        // Adding the same host again replaces it (renewal), never duplicates it.
        add(&mut grants, "PYPI.org:443", Some(now + 5), now).unwrap();
        assert_eq!(grants.len(), 2);
        assert_eq!(
            grants
                .iter()
                .find(|g| g.resource == "pypi.org:443")
                .unwrap()
                .expires_at_ms,
            Some(now + 5)
        );
        // Expired grants are dropped on the next change and never count as active.
        add(&mut grants, "crates.io", None, now + 10).unwrap();
        assert!(grants.iter().all(|g| g.resource != "pypi.org:443"));
        assert!(!active(&grant_with_expiry(Some(now)), now));
        assert!(active(&grant_with_expiry(None), now));
        // Revoke removes exactly one host.
        assert!(remove(&mut grants, "github.com").unwrap());
        assert!(!remove(&mut grants, "github.com").unwrap());
        assert_eq!(grants.len(), 1);
        // The cap is a hard limit.
        let mut many = Vec::new();
        for n in 0..MAX_GRANTS {
            add(&mut many, &format!("h{n}.example"), None, now).unwrap();
        }
        assert!(add(&mut many, "one-more.example", None, now).is_err());
    }

    #[test]
    fn presets_expand_to_exact_hosts_on_port_443_and_nothing_else() {
        let hosts = |name: &str| -> Vec<String> {
            let mut grants = Vec::new();
            apply_preset(&mut grants, preset(name).unwrap(), None, 1).unwrap();
            grants.into_iter().map(|g| g.resource).collect()
        };
        assert_eq!(
            hosts("rust"),
            [
                "index.crates.io:443",
                "static.crates.io:443",
                "crates.io:443"
            ]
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
                p.name
            );
        }
        assert_eq!(preset("Rust").unwrap().name, "rust");
        let error = preset("everything").unwrap_err();
        assert_eq!(error.code, "net_preset_unknown");
        assert!(error.message.contains("rust") && error.message.contains("github"));
    }

    #[test]
    fn a_preset_keeps_other_approvals_and_follows_the_expiry_choice() {
        let now = 5_000;
        let mut grants = Vec::new();
        add(&mut grants, "example.org", None, now).unwrap();
        add(&mut grants, "pypi.org", None, now).unwrap();
        let added =
            apply_preset(&mut grants, preset("python").unwrap(), Some(now + 10), now).unwrap();
        assert_eq!(added.len(), 2);
        assert_eq!(grants.len(), 3);
        assert!(grants.iter().any(|g| g.resource == "example.org:443"));
        let pypi = grants
            .iter()
            .find(|g| g.resource == "pypi.org:443")
            .unwrap();
        assert_eq!(
            pypi.expires_at_ms,
            Some(now + 10),
            "renewed, not duplicated"
        );
        assert!(
            grants
                .iter()
                .all(|g| g.tool == "net.proxy" && g.preapproved)
        );
        // The cap still holds: a preset that does not fit adds nothing.
        let mut full = Vec::new();
        for n in 0..MAX_GRANTS - 1 {
            add(&mut full, &format!("h{n}.example"), None, now).unwrap();
        }
        let before = full.len();
        assert!(apply_preset(&mut full, preset("github").unwrap(), None, now).is_err());
        assert_eq!(full.len(), before);
    }

    #[test]
    fn the_confirmation_lists_the_hosts_and_is_honest_about_cargo() {
        let rust = preset_prompt(preset("rust").unwrap());
        for host in ["index.crates.io", "static.crates.io", "crates.io"] {
            assert!(rust.contains(host), "{rust}");
        }
        assert!(
            rust.contains("own TLS")
                && rust.contains("cargo stays offline")
                && rust.contains("go through the run's proxy while index.crates.io and static.crates.io are approved")
                && rust.contains("ww sandbox fetch"),
            "{rust}"
        );
        assert!(
            rust.contains("port 443") && rust.contains("no wildcards"),
            "{rust}"
        );
        let listing = presets_text();
        assert!(
            listing.contains("rust") && listing.contains("python") && listing.contains("github")
        );
        assert!(
            listing.contains("ww sandbox net allow --preset"),
            "{listing}"
        );
        // Only an explicit yes confirms.
        for yes in ["y", "YES\n", " yes \n"] {
            assert!(answered_yes(&mut yes.as_bytes()).unwrap(), "{yes:?}");
        }
        for no in ["", "n\n", "no", "yess", "\n"] {
            assert!(!answered_yes(&mut no.as_bytes()).unwrap(), "{no:?}");
        }
        assert_eq!(
            confirm_preset(preset("rust").unwrap(), false, false, &mut "yes".as_bytes())
                .unwrap_err()
                .code,
            "invalid_arguments"
        );
        assert!(confirm_preset(preset("rust").unwrap(), true, false, &mut "".as_bytes()).unwrap());
        assert!(
            !confirm_preset(preset("rust").unwrap(), false, true, &mut "n".as_bytes()).unwrap()
        );
    }

    fn grant_with_expiry(expires_at_ms: Option<u64>) -> CapabilityGrant {
        CapabilityGrant {
            expires_at_ms,
            ..grant_for("example.org")
        }
    }

    #[test]
    fn grants_become_the_proxy_allowlist_and_nothing_else() {
        let mut grants = Vec::new();
        add(&mut grants, "github.com", None, 1).unwrap();
        add(&mut grants, "pypi.org:443", None, 1).unwrap();
        let mut policy = werk_worker::policy::HostPolicy::default();
        policy.grants.extend(grants);
        let list = Allowlist::from_policy(&policy, 2);
        assert_eq!(list.len(), 2);
        // A policy that hard-denies the tool yields nothing, whatever was approved.
        policy.hard_denied_tools.push("net.proxy".into());
        assert!(Allowlist::from_policy(&policy, 2).is_empty());
    }

    #[test]
    fn the_grants_file_is_per_workspace_identity_and_survives_a_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = file_for(dir.path(), "workspace-a");
        assert!(path.starts_with(dir.path().join("workspace-access")));
        assert!(
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("net-v2-")
        );
        assert_ne!(path, file_for(dir.path(), "workspace-b"));
        let mut saved = read_file(&path, "workspace-a").unwrap();
        assert!(saved.grants.is_empty());
        add(&mut saved.grants, "github.com", None, 1).unwrap();
        write_atomic(&path, &saved).unwrap();
        let again = read_file(&path, "workspace-a").unwrap();
        assert_eq!(again.grants.len(), 1);
        // A different directory object never inherits the approvals.
        assert!(read_file(&path, "workspace-b").unwrap().grants.is_empty());
        // The file is plain JSON that `ww data list` can read.
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(json["workspace_identity"], "workspace-a");
        assert_eq!(json["grants"][0]["tool"], "net.proxy");
    }
}
