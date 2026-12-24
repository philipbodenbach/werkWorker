//! The one merge function of the network approvals (design 3, 3.8): every place that needs
//! the hosts of a tool call (`SessionHandle::context_for`, the startup view in `main`) calls
//! [`effective_network`] (or [`effective_network_from_files`], which reads the files first),
//! so the semantics cannot differ between platforms or callers.
use super::allowlist::{Allowlist, network_denied};
use super::user_hosts::{self, UserHosts};
use crate::core::WorkerError;
use crate::policy::{CapabilityGrant, HostPolicy};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The hosts a tool call may reach and, separately, why the user host list cannot be used.
/// This function only computes the pair; it does not refuse anything. The caller stores the
/// list in `NativeSandboxConfig::net_allowlist` and the error in
/// `NativeSandboxConfig::net_setup_error`; the engine refuses every sandboxed start while it
/// is set (`Sandbox::refuse_unusable_network_hosts`, design D12).
///
/// - `net.proxy` denied or hard-denied in `policy`: an empty list and **no** error. The host
///   switched the network off, whatever the state of the user list.
/// - Otherwise the union of `policy.grants`, `policy.remembered_grants`, `session_hosts`, the
///   grants of a loaded user list. Expired grants are skipped; entries are deduplicated by
///   their canonical `host:port`. Per-folder saved approvals (`net-v2-*.json`) are not an
///   input any more (design E1); `ww data` still lists them as "legacy, no longer read".
/// - A user list that exists but cannot be used contributes nothing and yields an error whose
///   message is the reason, including the path of the file. The code names the cause:
///   `network_hosts_untrusted` (untrusted, unreadable, not safely openable) or
///   `network_hosts_invalid` (does not parse, wrong version, over a limit).
pub fn effective_network(
    policy: &HostPolicy,
    session_hosts: &[CapabilityGrant],
    user_hosts: &UserHosts,
    now_ms: u64,
) -> (Allowlist, Option<WorkerError>) {
    let view = effective_hosts(policy, session_hosts, user_hosts, now_ms);
    (view.allowlist, view.error)
}

/// Where a host of the allowlist came from (design 3.5). Display only: it changes nothing
/// about what is reachable and is never part of an approval hash.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NetHostOrigin {
    /// A `net.proxy` grant of the session policy (grants and remembered grants).
    SessionPolicy,
    /// The process session hosts (`--net-allow`, `--net-preset`, `--grants`).
    ThisProcess,
    /// The user host list (`network-hosts.json`, every project).
    UserList,
}

/// The origins of every host: canonical `host:port` (the form of
/// [`Allowlist::canonical_entries`]) to the ordered set of sources that granted it.
pub type NetHostOrigins = BTreeMap<String, BTreeSet<NetHostOrigin>>;

/// The result of the one merge: the allowlist, where each entry came from, and why the user
/// list cannot be used (see [`effective_network`] for the rules).
#[derive(Debug, Clone, Default)]
pub struct EffectiveHosts {
    pub allowlist: Allowlist,
    /// Same keys as `allowlist.canonical_entries()`; empty on a deny or hard deny.
    pub origins: NetHostOrigins,
    pub error: Option<WorkerError>,
}

/// The merge itself, in one pass: [`effective_network`] is a thin wrapper that drops the origins.
pub fn effective_hosts(
    policy: &HostPolicy,
    session_hosts: &[CapabilityGrant],
    user_hosts: &UserHosts,
    now_ms: u64,
) -> EffectiveHosts {
    if network_denied(policy) {
        return EffectiveHosts::default();
    }
    let mut origins = NetHostOrigins::new();
    let mut record = |entries: Vec<String>, origin: NetHostOrigin| {
        for entry in entries {
            origins.entry(entry).or_default().insert(origin);
        }
    };
    let (mut allowlist, from_policy) = Allowlist::from_policy_with_entries(policy, now_ms);
    record(from_policy, NetHostOrigin::SessionPolicy);
    record(
        allowlist.extend_active(session_hosts, now_ms),
        NetHostOrigin::ThisProcess,
    );
    record(
        allowlist.extend_active(user_hosts.grants(), now_ms),
        NetHostOrigin::UserList,
    );
    // The code names the cause, as `add` and `remove` do for the same file.
    let error = match user_hosts {
        UserHosts::Untrusted(reason) => {
            Some(WorkerError::new("network_hosts_untrusted", reason.clone()))
        }
        UserHosts::Invalid(reason) => {
            Some(WorkerError::new("network_hosts_invalid", reason.clone()))
        }
        UserHosts::Missing | UserHosts::Loaded(_) => None,
    };
    EffectiveHosts {
        allowlist,
        origins,
        error,
    }
}

/// The merged view of one process: [`effective_hosts_from_files`], except that a process
/// started with `--net-off` (`net_off`, design 3.1, D14) gets an **empty** view from every host
/// source it has: the session policy (also one with `net.proxy` grants that an RPC or SDK host
/// configures), the process session hosts and the user list, which is not even read. This is
/// the one place the flag takes effect, for the startup view of `wire` and for every tool call
/// of `SessionHandle::context_for`. The flag is process state: it is an argument of this merge,
/// never written into a `HostPolicy` or stored with a session, so a session reopened by a
/// process without the flag gets its hosts again.
pub fn effective_hosts_for_process(
    net_off: bool,
    policy: &HostPolicy,
    session_hosts: &[CapabilityGrant],
    user_file: Option<&Path>,
    now_ms: u64,
) -> EffectiveHosts {
    if net_off {
        return EffectiveHosts::default();
    }
    effective_hosts_from_files(policy, session_hosts, user_file, now_ms)
}

/// Reads the user list at `user_file` (`None` is `Missing`) and merges. **Blocks** (file I/O,
/// and on Windows short retries). The per-call path (`SessionHandle::context_for`) runs it with
/// `spawn_blocking`; the one-time call at startup in `main` runs it inline.
pub fn effective_network_from_files(
    policy: &HostPolicy,
    session_hosts: &[CapabilityGrant],
    user_file: Option<&Path>,
    now_ms: u64,
) -> (Allowlist, Option<WorkerError>) {
    let view = effective_hosts_from_files(policy, session_hosts, user_file, now_ms);
    (view.allowlist, view.error)
}

/// [`effective_hosts`] after reading the user list; the origins come from the same pass (the
/// file is read once). **Blocks**, like [`effective_network_from_files`].
pub fn effective_hosts_from_files(
    policy: &HostPolicy,
    session_hosts: &[CapabilityGrant],
    user_file: Option<&Path>,
    now_ms: u64,
) -> EffectiveHosts {
    if network_denied(policy) {
        return EffectiveHosts::default();
    }
    let user = user_file.map_or(UserHosts::Missing, |path| user_hosts::load_at(path, now_ms));
    effective_hosts(policy, session_hosts, &user, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_proxy::allowlist::{TOOL, grant_for};
    use crate::policy::ToolPermission;

    const NOW: u64 = 1_000;

    fn grant(resource: &str) -> CapabilityGrant {
        grant_for(resource)
    }

    fn expiring(resource: &str, at: u64) -> CapabilityGrant {
        CapabilityGrant {
            expires_at_ms: Some(at),
            ..grant(resource)
        }
    }

    fn hosts(list: &Allowlist) -> Vec<String> {
        ["a", "b", "c", "d", "e", "f"]
            .into_iter()
            .map(|n| format!("{n}.example.com"))
            .filter(|h| {
                let target = crate::net_proxy::allowlist::parse_authority(h, 443).unwrap();
                list.allows(&target)
            })
            .collect()
    }

    fn policy(grants: Vec<CapabilityGrant>) -> HostPolicy {
        HostPolicy {
            grants,
            ..Default::default()
        }
    }

    fn untrusted() -> UserHosts {
        UserHosts::Untrusted("/x/network-hosts.json is not trusted".into())
    }

    fn user(resources: &[&str]) -> UserHosts {
        UserHosts::Loaded(resources.iter().map(|r| grant(r)).collect())
    }

    #[test]
    fn deny_and_hard_deny_empty_every_input_and_give_no_error() {
        let mut denied = policy(vec![grant("a.example.com")]);
        denied
            .tool_permissions
            .insert(TOOL.into(), ToolPermission::Deny);
        let mut hard = policy(vec![grant("a.example.com")]);
        hard.hard_denied_tools.push(TOOL.into());
        for policy in [&denied, &hard] {
            for list in [
                user(&["b.example.com"]),
                untrusted(),
                UserHosts::Invalid("bad".into()),
                UserHosts::Missing,
            ] {
                let (allowlist, error) =
                    effective_network(policy, &[grant("c.example.com")], &list, NOW);
                assert!(allowlist.is_empty());
                assert!(error.is_none());
            }
        }
    }

    #[test]
    fn an_untrusted_or_invalid_list_gives_the_error_and_contributes_nothing() {
        for (list, code) in [
            (untrusted(), "network_hosts_untrusted"),
            (
                UserHosts::Invalid("it does not parse".into()),
                "network_hosts_invalid",
            ),
        ] {
            let (allowlist, error) = effective_network(
                &policy(vec![grant("a.example.com")]),
                &[grant("b.example.com")],
                &list,
                NOW,
            );
            let error = error.unwrap();
            assert_eq!(error.code, code);
            assert_eq!(error.message, list.problem().unwrap());
            // The other inputs still count; the engine refuses sandboxed starts on the error.
            assert_eq!(hosts(&allowlist), ["a.example.com", "b.example.com"]);
        }
    }

    #[test]
    fn a_missing_list_is_no_error() {
        let (allowlist, error) = effective_network(&policy(vec![]), &[], &UserHosts::Missing, NOW);
        assert!(allowlist.is_empty());
        assert!(error.is_none());
    }

    #[test]
    fn the_inputs_are_united_and_deduplicated() {
        let mut policy = policy(vec![grant("a.example.com"), grant("b.example.com")]);
        policy.remembered_grants.push(grant("c.example.com"));
        let (allowlist, error) = effective_network(
            &policy,
            &[grant("b.example.com")],
            &user(&[
                "b.example.com",
                "d.example.com",
                "e.example.com",
                "a.example.com",
            ]),
            NOW,
        );
        assert!(error.is_none());
        assert_eq!(allowlist.len(), 5);
        assert_eq!(
            hosts(&allowlist),
            [
                "a.example.com",
                "b.example.com",
                "c.example.com",
                "d.example.com",
                "e.example.com"
            ]
        );
    }

    #[test]
    fn remembered_grants_and_session_hosts_each_count_alone() {
        let mut remembered = policy(vec![]);
        remembered.remembered_grants.push(grant("a.example.com"));
        let (allowlist, _) = effective_network(&remembered, &[], &UserHosts::Missing, NOW);
        assert_eq!(hosts(&allowlist), ["a.example.com"]);
        let (allowlist, _) = effective_network(
            &policy(vec![]),
            &[grant("b.example.com")],
            &UserHosts::Missing,
            NOW,
        );
        assert_eq!(hosts(&allowlist), ["b.example.com"]);
    }

    #[test]
    fn expired_grants_and_other_tools_are_skipped_in_every_input() {
        let mut other = grant("f.example.com");
        other.tool = "http.fetch".into();
        let (allowlist, _) = effective_network(
            &policy(vec![expiring("a.example.com", NOW)]),
            &[
                expiring("b.example.com", NOW - 1),
                expiring("c.example.com", NOW + 1),
            ],
            &UserHosts::Loaded(vec![expiring("d.example.com", NOW), other]),
            NOW,
        );
        assert_eq!(hosts(&allowlist), ["c.example.com"]);
    }

    #[test]
    fn the_error_of_a_bad_list_file_names_the_reason_and_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("werkworker").join("network-hosts.json");
        crate::trusted_file::write_trusted(&list, br#"{"version":9,"grants":[]}"#).unwrap();
        let (_, error) = effective_network_from_files(
            &policy(vec![grant("a.example.com")]),
            &[],
            Some(&list),
            NOW,
        );
        let error = error.unwrap();
        assert_eq!(error.code, "network_hosts_invalid");
        assert!(error.message.contains("version 9"), "{}", error.message);
        assert!(
            error.message.contains(&list.display().to_string()),
            "{}",
            error.message
        );
    }

    fn origins_of(view: &EffectiveHosts) -> Vec<(String, Vec<NetHostOrigin>)> {
        view.origins
            .iter()
            .map(|(host, set)| (host.clone(), set.iter().copied().collect()))
            .collect()
    }

    fn all_three() -> (HostPolicy, Vec<CapabilityGrant>, UserHosts) {
        (
            policy(vec![grant("a.example.com"), grant("s.example.com")]),
            vec![grant("a.example.com"), grant("p.example.com")],
            user(&["a.example.com", "u.example.com"]),
        )
    }

    #[test]
    fn a_host_in_all_three_sources_has_all_three_origins() {
        use NetHostOrigin::*;
        let (policy, session, user) = all_three();
        let view = effective_hosts(&policy, &session, &user, NOW);
        assert!(view.error.is_none());
        assert_eq!(
            origins_of(&view),
            [
                (
                    "a.example.com:443".to_string(),
                    vec![SessionPolicy, ThisProcess, UserList]
                ),
                ("p.example.com:443".to_string(), vec![ThisProcess]),
                ("s.example.com:443".to_string(), vec![SessionPolicy]),
                ("u.example.com:443".to_string(), vec![UserList]),
            ]
        );
        // The origins and the allowlist name the same hosts.
        assert_eq!(
            view.origins.keys().cloned().collect::<Vec<_>>(),
            view.allowlist.canonical_entries()
        );
    }

    /// The origins keys and `canonical_entries()` are the same list in the same (byte) order,
    /// also where the byte order differs from the (host, port) tuple order.
    #[test]
    fn the_origin_keys_equal_the_canonical_entries_in_byte_order() {
        for entries in [
            &["a.com:80", "a.com:443"][..],
            &["a.example:443", "a.example-x:443"][..],
        ] {
            let grants: Vec<CapabilityGrant> = entries.iter().map(|e| grant(e)).collect();
            let view = effective_hosts(&policy(grants), &[], &UserHosts::Missing, NOW);
            let keys: Vec<String> = view.origins.keys().cloned().collect();
            assert_eq!(keys, view.allowlist.canonical_entries(), "{entries:?}");
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(keys, sorted, "{entries:?}");
        }
    }

    #[test]
    fn remembered_grants_count_as_the_session_policy() {
        let mut remembered = policy(vec![]);
        remembered
            .remembered_grants
            .push(grant("r.example.com:8443"));
        let view = effective_hosts(&remembered, &[], &UserHosts::Missing, NOW);
        assert_eq!(
            origins_of(&view),
            [(
                "r.example.com:8443".to_string(),
                vec![NetHostOrigin::SessionPolicy]
            )]
        );
    }

    #[test]
    fn origins_use_the_canonical_host_and_port_text() {
        let view = effective_hosts(
            &policy(vec![grant("A.Example.COM"), grant("[::1]")]),
            &[],
            &UserHosts::Missing,
            NOW,
        );
        assert_eq!(
            view.origins.keys().cloned().collect::<Vec<_>>(),
            ["[::1]:443", "a.example.com:443"]
        );
    }

    #[test]
    fn deny_and_hard_deny_give_no_origins() {
        let (mut denied, session, user) = all_three();
        denied
            .tool_permissions
            .insert(TOOL.into(), ToolPermission::Deny);
        let (mut hard, _, _) = all_three();
        hard.hard_denied_tools.push(TOOL.into());
        for policy in [&denied, &hard] {
            let view = effective_hosts(policy, &session, &user, NOW);
            assert!(view.allowlist.is_empty());
            assert!(view.origins.is_empty());
            assert!(view.error.is_none());
        }
    }

    #[test]
    fn an_expired_grant_gives_no_entry_and_no_origin() {
        let view = effective_hosts(
            &policy(vec![expiring("a.example.com", NOW)]),
            &[expiring("b.example.com", NOW - 1), grant("c.example.com")],
            &UserHosts::Loaded(vec![expiring("d.example.com", NOW), grant("e.example.com")]),
            NOW,
        );
        assert_eq!(
            view.origins.keys().cloned().collect::<Vec<_>>(),
            ["c.example.com:443", "e.example.com:443"]
        );
        assert_eq!(view.allowlist.len(), 2);
    }

    #[test]
    fn an_unusable_list_keeps_the_origins_of_the_other_two_sources_and_the_error() {
        use NetHostOrigin::*;
        for (list, code) in [
            (untrusted(), "network_hosts_untrusted"),
            (UserHosts::Invalid("bad".into()), "network_hosts_invalid"),
        ] {
            let (policy, session, _) = all_three();
            let view = effective_hosts(&policy, &session, &list, NOW);
            assert_eq!(view.error.as_ref().unwrap().code, code);
            assert_eq!(
                origins_of(&view),
                [
                    (
                        "a.example.com:443".to_string(),
                        vec![SessionPolicy, ThisProcess]
                    ),
                    ("p.example.com:443".to_string(), vec![ThisProcess]),
                    ("s.example.com:443".to_string(), vec![SessionPolicy]),
                ]
            );
        }
    }

    #[test]
    fn the_origin_names_are_snake_case_and_the_wrappers_agree_with_the_merge() {
        assert_eq!(
            serde_json::to_value([
                NetHostOrigin::SessionPolicy,
                NetHostOrigin::ThisProcess,
                NetHostOrigin::UserList
            ])
            .unwrap(),
            serde_json::json!(["session_policy", "this_process", "user_list"])
        );
        let (policy, session, user) = all_three();
        let view = effective_hosts(&policy, &session, &user, NOW);
        let (allowlist, error) = effective_network(&policy, &session, &user, NOW);
        assert_eq!(view.allowlist, allowlist);
        assert_eq!(view.error.is_none(), error.is_none());
    }

    #[test]
    fn the_file_variant_gives_the_origins_too() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("werkworker").join("network-hosts.json");
        user_hosts::add(&list, &[grant("u.example.com")]).unwrap();
        let view = effective_hosts_from_files(
            &policy(vec![grant("a.example.com")]),
            &[grant("p.example.com")],
            Some(&list),
            NOW,
        );
        assert_eq!(
            origins_of(&view),
            [
                (
                    "a.example.com:443".to_string(),
                    vec![NetHostOrigin::SessionPolicy]
                ),
                (
                    "p.example.com:443".to_string(),
                    vec![NetHostOrigin::ThisProcess]
                ),
                (
                    "u.example.com:443".to_string(),
                    vec![NetHostOrigin::UserList]
                ),
            ]
        );
        let mut hard = policy(vec![grant("a.example.com")]);
        hard.hard_denied_tools.push(TOOL.into());
        let view = effective_hosts_from_files(&hard, &[], Some(&list), NOW);
        assert!(view.allowlist.is_empty() && view.origins.is_empty() && view.error.is_none());
    }

    #[test]
    fn the_file_variant_reads_the_user_list_and_ignores_a_leftover_per_folder_file() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("werkworker").join("network-hosts.json");
        user_hosts::add(&list, &[grant("b.example.com")]).unwrap();
        // A per-folder file of an older version (E1: no longer read), where older versions
        // really wrote it and where `ww data list --kind network-grants` looks: the
        // `workspace-access` folder inside the folder of `config.json`, here
        // `<root>/werkworker/workspace-access/net-v2-x.json` (the list is `<root>/werkworker/
        // network-hosts.json`).
        let body = serde_json::json!({
            "workspace_identity": "identity",
            "grants": [grant("c.example.com")],
        })
        .to_string();
        let access = dir.path().join("werkworker").join("workspace-access");
        std::fs::create_dir_all(&access).unwrap();
        std::fs::write(access.join("net-v2-x.json"), &body).unwrap();
        let (allowlist, error) = effective_network_from_files(
            &policy(vec![grant("a.example.com")]),
            &[grant("d.example.com")],
            Some(&list),
            NOW,
        );
        assert!(error.is_none());
        assert_eq!(
            hosts(&allowlist),
            ["a.example.com", "b.example.com", "d.example.com"],
            "c.example.com only sits in a leftover file"
        );
        // No list file configured, and a deny: the file is not even read.
        let (allowlist, error) = effective_network_from_files(&policy(vec![]), &[], None, NOW);
        assert!(allowlist.is_empty() && error.is_none());
        let mut hard = policy(vec![grant("a.example.com")]);
        hard.hard_denied_tools.push(TOOL.into());
        let (allowlist, error) =
            effective_network_from_files(&hard, &[grant("d.example.com")], Some(&list), NOW);
        assert!(allowlist.is_empty() && error.is_none());
    }
}
