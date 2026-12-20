//! Per-folder saved `net.proxy` approvals (`workspace-access/net-v2-<id>.json`) are gone
//! (design E1): nothing reads or writes them any more, and nothing in a repository or a
//! folder can grant a host. What stays here is the name pattern, so that `ww data` can still
//! list and purge the files an older version left behind, marked "legacy, no longer read".
//! The network approvals are the user host list ([`super::user_hosts`]) and the hosts of the
//! process (`--net-allow`, `--net-preset`).

/// File name prefix of the legacy per-folder files (lower case).
pub const LEGACY_FILE_PREFIX: &str = "net-v2-";

/// Whether a file name belongs to the legacy per-folder approvals (case-insensitive).
pub fn is_legacy_file_name(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with(LEGACY_FILE_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_old_per_folder_names_are_legacy_files() {
        assert!(is_legacy_file_name("net-v2-abc.json"));
        assert!(is_legacy_file_name("NET-V2-ABC.JSON"));
        assert!(!is_legacy_file_name("v2-abc.json"));
        assert!(!is_legacy_file_name("network-hosts.json"));
    }
}
