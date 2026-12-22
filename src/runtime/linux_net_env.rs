//! Environment and CA validation for tree-profile jobs that are offered the network.
//!
//! The host sets these variables before the payload exists (bubblewrap fixes the environment
//! at spawn), so a run with approved hosts always carries the same, exact set; a run without
//! approved hosts carries none of them.
use super::{Result, WorkerError};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// CA bundle inside the sandbox, from the read-only `/etc/ssl/certs` mount.
pub(super) const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Directory mounted read-only into network runs.
pub(super) const CA_DIR: &str = "/etc/ssl/certs";

/// The proxy and certificate variables of a network run, in a fixed order; with `cargo` also
/// Cargo's proxy and CA file (otherwise the caller keeps `CARGO_NET_OFFLINE=true`).
pub(super) fn build(token: &str, port: u16, cargo: bool) -> Vec<(&'static str, String)> {
    let proxy = format!("http://run:{token}@127.0.0.1:{port}");
    let mut env = vec![
        ("HTTPS_PROXY", proxy.clone()),
        ("HTTP_PROXY", proxy.clone()),
        ("https_proxy", proxy.clone()),
        ("http_proxy", proxy.clone()),
        ("PIP_PROXY", proxy.clone()),
        ("NO_PROXY", String::new()),
        ("no_proxy", String::new()),
        ("SSL_CERT_FILE", CA_BUNDLE.to_owned()),
        ("GIT_SSL_CAINFO", CA_BUNDLE.to_owned()),
        ("GIT_TERMINAL_PROMPT", "0".to_owned()),
        ("GIT_CEILING_DIRECTORIES", "/".to_owned()),
        ("PIP_DISABLE_PIP_VERSION_CHECK", "1".to_owned()),
    ];
    if cargo {
        env.push(("CARGO_HTTP_PROXY", proxy));
        env.push(("CARGO_HTTP_CAINFO", CA_BUNDLE.to_owned()));
    }
    env
}

/// The `--setenv NAME VALUE` triples of `env` as the NUL-terminated argument list bubblewrap
/// reads from `--args FD`. Passing them this way keeps the token out of every command line.
pub(super) fn setenv_args(env: &[(&'static str, String)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (name, value) in env {
        for part in ["--setenv", name, value] {
            bytes.extend_from_slice(part.as_bytes());
            bytes.push(0);
        }
    }
    bytes
}

fn missing(detail: &'static str) -> WorkerError {
    super::net_failure::ca_missing(super::net_failure::Detail::Fixed(detail))
}

/// The CA bundle file the network option trusts: the system bundle. Unit tests may name
/// another path with [`override_ca`]; it still goes through every check of [`ca_bundle_ok`],
/// so it can only make the check fail, never skip it.
pub(super) fn ca_bundle_path() -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(path) = CA_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return path;
    }
    std::path::PathBuf::from(CA_BUNDLE)
}

/// The CA check of the network option, on the path of [`ca_bundle_path`].
pub(super) fn ca_readiness() -> Result<()> {
    ca_bundle_ok(&ca_bundle_path())
}

#[cfg(test)]
static CA_OVERRIDE: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);
#[cfg(test)]
static CA_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Held by every test that starts or prepares a tree run with approved hosts, so that none of
/// them reads the CA path while another test has it overridden.
#[cfg(test)]
pub(super) fn ca_test_lock() -> std::sync::MutexGuard<'static, ()> {
    CA_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Names another CA bundle file until the guard drops (a drop guard resets it, also when the
/// test panics). Takes the lock of [`ca_test_lock`] itself, so a test that overrides must not
/// take it too.
#[cfg(test)]
pub(super) struct CaOverride(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

#[cfg(test)]
pub(super) fn override_ca(path: std::path::PathBuf) -> CaOverride {
    let guard = ca_test_lock();
    *CA_OVERRIDE.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    CaOverride(guard)
}

#[cfg(test)]
impl Drop for CaOverride {
    fn drop(&mut self) {
        *CA_OVERRIDE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Owned by root and not writable by group or others.
fn root_private(owner: u32, mode: u32) -> bool {
    owner == 0 && mode & 0o022 == 0
}

/// The CA bundle the sandbox will trust must be one a local user cannot have planted: a
/// regular file (after resolving links) owned by root and not group/other writable, in
/// directories that are all owned by root and not group/other writable.
pub(super) fn ca_bundle_ok(path: &Path) -> Result<()> {
    let real = std::fs::canonicalize(path).map_err(|_| missing("the file does not exist"))?;
    // Only /etc/ssl/certs is mounted (and /usr, which is always there); a bundle that resolves
    // elsewhere would not exist in the sandbox.
    let mounted = [CA_DIR, "/usr"]
        .iter()
        .filter_map(|dir| std::fs::canonicalize(dir).ok())
        .any(|dir| real.starts_with(dir));
    if !mounted {
        return Err(missing(
            "the file does not resolve into the certificate directories the sandbox mounts",
        ));
    }
    ca_file_ok(&real)
}

/// Owner and mode checks of the resolved bundle and of every directory above it.
fn ca_file_ok(real: &Path) -> Result<()> {
    let metadata = std::fs::metadata(real).map_err(|_| missing("the file cannot be read"))?;
    if !metadata.is_file() {
        return Err(missing("it is not a regular file"));
    }
    if !root_private(metadata.uid(), metadata.mode()) {
        return Err(missing(
            "the file must be owned by root and not writable by others",
        ));
    }
    for directory in real.ancestors().skip(1) {
        let metadata = std::fs::metadata(directory)
            .map_err(|_| missing("a parent directory cannot be read"))?;
        if !root_private(metadata.uid(), metadata.mode()) {
            return Err(missing(
                "a parent directory must be owned by root and not writable by others",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn env_has_exact_keys_and_values() {
        let env = build("tok123", 47820, false);
        let url = "http://run:tok123@127.0.0.1:47820";
        let expected: Vec<(&str, &str)> = vec![
            ("HTTPS_PROXY", url),
            ("HTTP_PROXY", url),
            ("https_proxy", url),
            ("http_proxy", url),
            ("PIP_PROXY", url),
            ("NO_PROXY", ""),
            ("no_proxy", ""),
            ("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt"),
            ("GIT_SSL_CAINFO", "/etc/ssl/certs/ca-certificates.crt"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_CEILING_DIRECTORIES", "/"),
            ("PIP_DISABLE_PIP_VERSION_CHECK", "1"),
        ];
        let actual: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        assert_eq!(actual, expected);
    }

    // The rule that decides `cargo` is `net_proxy::cargo_online`; its tests are in
    // `net_proxy::allowlist::preset_tests`.
    #[test]
    fn cargo_env_only_when_online() {
        let off = build("tok123", 47820, false);
        assert!(off.iter().all(|(k, _)| !k.starts_with("CARGO_")));
        let on = build("tok123", 47820, true);
        let url = "http://run:tok123@127.0.0.1:47820";
        let get = |key: &str| on.iter().find(|(k, _)| *k == key).map(|(_, v)| v.as_str());
        assert_eq!(get("CARGO_HTTP_PROXY"), Some(url));
        assert_eq!(
            get("CARGO_HTTP_CAINFO"),
            Some("/etc/ssl/certs/ca-certificates.crt")
        );
        assert_eq!(get("CARGO_NET_OFFLINE"), None);
        let rest: Vec<_> = on
            .iter()
            .filter(|(k, _)| !k.starts_with("CARGO_"))
            .collect();
        assert_eq!(rest.len(), off.len());
        assert!(rest.iter().zip(&off).all(|(a, b)| *a == b));
    }

    #[test]
    fn ca_bundle_rejects_writable_or_foreign_owner() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bundle.crt");
        std::fs::write(&file, b"x").unwrap();
        // Missing and not a regular file.
        assert_eq!(
            ca_file_ok(&dir.path().join("absent")).unwrap_err().code,
            "sandbox_network_ca_missing"
        );
        assert_eq!(
            ca_file_ok(dir.path()).unwrap_err().code,
            "sandbox_network_ca_missing"
        );
        // Writable by group or others.
        for mode in [0o664, 0o646, 0o666] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let error = ca_file_ok(&file).unwrap_err();
            assert_eq!(error.code, "sandbox_network_ca_missing", "{mode:o}");
        }
        // A file of this (non-root) user is foreign even when its mode is fine.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            let error = ca_file_ok(&file).unwrap_err();
            assert!(error.message.contains("owned by root"), "{}", error.message);
        }
    }

    #[test]
    fn a_bundle_outside_the_mounted_directories_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bundle.crt");
        std::fs::write(&file, b"x").unwrap();
        let error = ca_bundle_ok(&file).unwrap_err();
        assert_eq!(error.code, "sandbox_network_ca_missing");
        assert!(
            error.message.contains("does not resolve"),
            "{}",
            error.message
        );
        // A link from inside the mounted directory to somewhere else does not help.
        if Path::new(CA_BUNDLE).exists() {
            let real = std::fs::canonicalize(CA_BUNDLE).unwrap();
            assert!(real.starts_with("/etc/ssl/certs") || real.starts_with("/usr"));
        }
    }

    #[test]
    fn setenv_pairs_are_nul_separated_arguments() {
        let env = vec![("A", "1".to_owned()), ("B", String::new())];
        assert_eq!(
            setenv_args(&env),
            b"--setenv\0A\0\x31\0--setenv\0B\0\0".to_vec()
        );
        assert!(setenv_args(&[]).is_empty());
    }

    #[test]
    fn the_hosts_own_bundle_is_accepted_when_it_is_root_owned() {
        let bundle = Path::new(CA_BUNDLE);
        if !bundle.exists() {
            eprintln!("SKIP: {CA_BUNDLE} is missing on this host");
            return;
        }
        ca_bundle_ok(bundle).unwrap();
    }

    #[test]
    fn only_root_private_entries_are_trusted() {
        assert!(root_private(0, 0o644));
        assert!(root_private(0, 0o755));
        assert!(!root_private(0, 0o664));
        assert!(!root_private(0, 0o757));
        assert!(!root_private(1000, 0o644));
    }
}
