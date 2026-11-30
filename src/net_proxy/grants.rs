//! Saved `net.proxy` grants of one workspace (`ww sandbox net allow`), kept in a small JSON
//! file next to the saved permissions: `workspace-access/net-v2-<id>.json`. The host re-reads
//! the file for every tool call, so a `revoke` from another terminal takes effect at once, and
//! the CLI writes it atomically (temporary file, then rename over the old one).
use super::TOOL;
use crate::policy::CapabilityGrant;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 65_536;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetGrants {
    pub workspace_identity: String,
    pub grants: Vec<CapabilityGrant>,
}

/// File of one workspace identity below the user's configuration folder.
pub fn file_for(config_dir: &Path, identity: &str) -> PathBuf {
    config_dir.join("workspace-access").join(format!(
        "net-v2-{}.json",
        crate::core::fingerprint(&identity)
    ))
}

pub fn is_active(grant: &CapabilityGrant, now_ms: u64) -> bool {
    grant.tool == TOOL && grant.expires_at_ms.is_none_or(|t| t > now_ms)
}

/// Opens the file; `None` when it is missing. While another process replaces the file
/// (`write_atomic`), a Windows open can fail for a moment with a sharing violation (32) or
/// access denied (5) while the old file is deleted, or find nothing between the two names: those
/// cases are retried a few times, briefly. Any other error, and the same error after the last
/// attempt, is returned as it is (an unreadable file still means "no grants": fail closed).
fn open_retrying(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    const ATTEMPTS: u32 = 6;
    let mut attempt = 0;
    loop {
        match std::fs::File::open(path) {
            Ok(file) => return Ok(Some(file)),
            Err(e) => {
                attempt += 1;
                let missing = e.kind() == std::io::ErrorKind::NotFound;
                let transient = cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32));
                if attempt >= ATTEMPTS || !(missing || transient) {
                    return if missing { Ok(None) } else { Err(e) };
                }
                std::thread::sleep(std::time::Duration::from_millis(if missing {
                    2
                } else {
                    10
                }));
            }
        }
    }
}

/// Reads the file. A missing file, or one that belongs to another directory object, is an
/// empty list; anything unreadable is an error.
pub fn load(path: &Path, identity: &str) -> std::io::Result<NetGrants> {
    let empty = || NetGrants {
        workspace_identity: identity.to_owned(),
        grants: Vec::new(),
    };
    let Some(file) = open_retrying(path)? else {
        return Ok(empty());
    };
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX_BYTES + 1), &mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "net grants file too large",
        ));
    }
    let saved: NetGrants = serde_json::from_slice(&bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    // A replaced directory never inherits the approvals of its predecessor.
    Ok(if saved.workspace_identity == identity {
        saved
    } else {
        empty()
    })
}

/// The grants that count right now; every problem reads as "none approved".
pub fn active(path: &Path, identity: &str, now_ms: u64) -> Vec<CapabilityGrant> {
    load(path, identity)
        .map(|saved| {
            saved
                .grants
                .into_iter()
                .filter(|g| is_active(g, now_ms))
                .collect()
        })
        .unwrap_or_default()
}

/// Writes the file without ever leaving it missing or half written: a temporary file in the
/// same folder is flushed and then renamed over the old one (the rename replaces on Windows).
pub fn write_atomic(path: &Path, saved: &NetGrants) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid grants path")
    })?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!("net-grants-{}.tmp", uuid::Uuid::new_v4().simple()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(
            &serde_json::to_vec_pretty(saved)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
        )?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_proxy::allowlist::grant_for;

    fn saved(identity: &str, hosts: &[&str]) -> NetGrants {
        NetGrants {
            workspace_identity: identity.into(),
            grants: hosts.iter().map(|h| grant_for(h)).collect(),
        }
    }

    #[test]
    fn missing_foreign_or_broken_files_mean_no_grants() {
        let dir = tempfile::tempdir().unwrap();
        let path = file_for(dir.path(), "ws-a");
        assert!(active(&path, "ws-a", 1).is_empty());
        write_atomic(&path, &saved("ws-a", &["github.com"])).unwrap();
        assert_eq!(active(&path, "ws-a", 1).len(), 1);
        assert!(
            active(&path, "ws-b", 1).is_empty(),
            "another directory object"
        );
        std::fs::write(&path, b"{ not json").unwrap();
        assert!(active(&path, "ws-a", 1).is_empty());
        assert!(load(&path, "ws-a").is_err());
        std::fs::write(&path, vec![b' '; 70_000]).unwrap();
        assert!(load(&path, "ws-a").is_err());
    }

    #[test]
    fn expired_and_foreign_tool_grants_do_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let path = file_for(dir.path(), "ws");
        let mut file = saved("ws", &["github.com", "pypi.org"]);
        file.grants[1].expires_at_ms = Some(10);
        let mut other = grant_for("evil.example");
        other.tool = "files.read".into();
        file.grants.push(other);
        write_atomic(&path, &file).unwrap();
        let live = active(&path, "ws", 20);
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].resource, "github.com:443");
    }

    #[test]
    fn a_change_is_visible_immediately_and_the_write_is_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = file_for(dir.path(), "ws");
        write_atomic(&path, &saved("ws", &["github.com"])).unwrap();
        // A reader that polls while the file is replaced always sees a complete file.
        let reader = {
            let path = path.clone();
            std::thread::spawn(move || {
                for _ in 0..300 {
                    let seen = load(&path, "ws").expect("never missing or half written");
                    assert!(!seen.grants.is_empty());
                }
            })
        };
        for n in 0..300 {
            let host = if n % 2 == 0 { "pypi.org" } else { "github.com" };
            write_atomic(&path, &saved("ws", &[host])).unwrap();
        }
        reader.join().unwrap();
        // Revoking elsewhere is seen by the next read; no temporary file stays behind.
        write_atomic(&path, &saved("ws", &[])).unwrap();
        assert!(active(&path, "ws", 1).is_empty());
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn a_reader_waits_out_a_sharing_violation_but_not_other_errors() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = file_for(dir.path(), "ws");
        write_atomic(&path, &saved("ws", &["github.com"])).unwrap();
        // Another process holds the file without any sharing (error 32) for a short while.
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(25));
            drop(held);
        });
        assert_eq!(load(&path, "ws").unwrap().grants.len(), 1);
        release.join().unwrap();
        // A directory in place of the file stays an error (fail closed), and a missing file
        // stays an empty list.
        let folder = dir.path().join("folder.json");
        std::fs::create_dir(&folder).unwrap();
        assert!(load(&folder, "ws").is_err());
        assert!(
            load(&dir.path().join("none.json"), "ws")
                .unwrap()
                .grants
                .is_empty()
        );
    }
}
