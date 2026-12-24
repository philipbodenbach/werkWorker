//! Exporter API key: generation, protected storage, lookup, removal.
//!
//! The key is the only thing the exporter stores. It lives in one file in the trusted
//! configuration folder (`<config root>/werkworker`, design D-H4), and every read and write goes
//! through [`crate::trusted_file`]:
//!
//! - `generate` without `force` creates the file exclusively
//!   ([`trusted_file::create_new_trusted_in`]): an existing file, or a link at the path, is
//!   `observe_key_exists` and is never replaced;
//! - `generate` with `force` replaces the key atomically with the trusted writer;
//! - `load` reads it with the trusted reader: a file that fails the folder rule (a link, another
//!   owner, group or other write access, on macOS an ACL entry that lets another account write)
//!   is a loud error that carries the fix of design D-H14; a missing file is
//!   `observe_key_missing`.
//!
//! The file gets mode 0600 on Unix and a protected ACL on Windows (SYSTEM, Administrators and the
//! current user, no inheritance). The key is never logged; callers print it only once, from
//! `generate`.
use crate::core::{Result, WorkerError};
use crate::trusted_file::{self, Created};
use std::path::{Path, PathBuf};

/// Environment override; takes precedence over the key file.
pub const ENV_KEY: &str = "WERKWORKER_OBSERVE_API_KEY";
const MIN_KEY_LEN: usize = 16;
const MAX_KEY_LEN: usize = 256;
/// The most the key file may hold: the key (at most [`MAX_KEY_LEN`] characters) and white space.
const MAX_FILE_BYTES: u64 = 4_096;

pub fn default_key_path() -> Result<PathBuf> {
    crate::user_dirs::config_anchor()
        .join("observe-api-key")
        .ok_or_else(|| {
            WorkerError::new(
                "observe_key",
                "No user configuration directory is available for the exporter key",
            )
        })
}

/// A usable key is 16 to 256 printable ASCII characters without whitespace.
pub fn validate_key(key: &str) -> Result<()> {
    if (MIN_KEY_LEN..=MAX_KEY_LEN).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic())
    {
        Ok(())
    } else {
        Err(WorkerError::new(
            "observe_key",
            "The exporter key must be 16 to 256 printable characters without spaces",
        ))
    }
}

fn random_bytes(buffer: &mut [u8]) -> Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(WorkerError::new(
                "observe_key",
                "The system random generator failed",
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(buffer))
            .map_err(|_| WorkerError::new("observe_key", "The system random generator failed"))
    }
}

/// Text form of a generated key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyFormat {
    /// 64 hexadecimal characters.
    #[default]
    Hex,
    /// 43 URL-safe base64 characters without padding.
    Base64Url,
}

/// A fresh random 256-bit key.
pub fn new_key(format: KeyFormat) -> Result<String> {
    use base64::Engine;
    let mut bytes = [0u8; 32];
    random_bytes(&mut bytes)?;
    Ok(match format {
        KeyFormat::Hex => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        KeyFormat::Base64Url => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
    })
}

/// The anchor of the key file: the real one for the default path, else its own folder.
fn anchor(path: &Path) -> PathBuf {
    crate::user_dirs::anchor_for(path)
}

/// Create a new key file. An existing key (also a link at the path) is `observe_key_exists` and
/// stays as it is, unless `force` is set: then the key is replaced atomically with the trusted
/// writer (a temporary file next to it, then a rename), so the old file is never removed first and
/// the new one is private (mode 0600, protected ACL on Windows) whatever the old one was.
pub fn generate(path: &Path, force: bool, format: KeyFormat) -> Result<String> {
    let key = new_key(format)?;
    let text = format!("{key}\n");
    if force {
        trusted_file::write_trusted_in(&anchor(path), path, text.as_bytes())?;
    } else if trusted_file::create_new_trusted_in(&anchor(path), path, text.as_bytes())?
        == Created::Exists
    {
        return Err(WorkerError::new(
            "observe_key_exists",
            "An exporter key already exists. Use --force to replace it, or `ww observe key remove` first",
        ));
    }
    Ok(key)
}

/// Remove the key file. Returns whether a file existed.
pub fn remove(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Key from the environment override, else from the key file.
pub fn load(path: &Path) -> Result<String> {
    let key = match std::env::var(ENV_KEY) {
        Ok(value) if !value.is_empty() => value,
        _ => read_key_file(path)?,
    };
    validate_key(&key)?;
    Ok(key)
}

/// The key in the file at `path`, read with the trusted reader. A file that is untrusted, too
/// large or unreadable is an error (the code and the message, with the fix, come from
/// `trusted_file` unchanged); only a missing file is `observe_key_missing`.
fn read_key_file(path: &Path) -> Result<String> {
    match trusted_file::read_trusted_in(&anchor(path), path, MAX_FILE_BYTES)? {
        Some(bytes) => Ok(String::from_utf8(bytes)
            .map_err(|_| {
                WorkerError::new(
                    "observe_key",
                    format!(
                        "The exporter key file {} is not valid UTF-8",
                        path.display()
                    ),
                )
            })?
            .trim()
            .to_owned()),
        None => Err(WorkerError::new(
            "observe_key_missing",
            format!("No exporter key. Run `ww observe key generate` or set {ENV_KEY}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_is_exclusive_random_and_removable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg").join("observe-api-key");
        let key = generate(&path, false, KeyFormat::Hex).unwrap();
        assert_eq!(key.len(), 64);
        assert!(key.bytes().all(|b| b.is_ascii_hexdigit()));
        validate_key(&key).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), key);
        assert_eq!(
            generate(&path, false, KeyFormat::Hex).unwrap_err().code,
            "observe_key_exists"
        );
        let second = generate(&path, true, KeyFormat::Hex).unwrap();
        assert_ne!(key, second);
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), second);
        assert!(remove(&path).unwrap());
        assert!(!remove(&path).unwrap());
        assert!(!path.exists());
        let url = generate(&path, false, KeyFormat::Base64Url).unwrap();
        assert_eq!(url.len(), 43);
        validate_key(&url).unwrap();
    }

    #[test]
    fn keys_are_validated() {
        assert!(validate_key("short").is_err());
        assert!(validate_key("has space in the middle of it").is_err());
        assert!(validate_key(&"x".repeat(257)).is_err());
        assert!(validate_key("observability-smoke-fixture").is_ok());
    }

    /// The key file of a private folder, as the CLI would see it.
    fn key_in(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("werkworker").join("observe-api-key")
    }

    /// D-H4, F-10: an existing key is `observe_key_exists` and its content is unchanged.
    #[test]
    fn an_existing_key_is_never_replaced_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let path = key_in(&dir);
        let key = generate(&path, false, KeyFormat::Hex).unwrap();
        let error = generate(&path, false, KeyFormat::Base64Url).unwrap_err();
        assert_eq!(error.code, "observe_key_exists");
        assert_eq!(
            error.message,
            "An exporter key already exists. Use --force to replace it, or `ww observe key remove` first"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), key);
        assert_eq!(read_key_file(&path).unwrap(), key);
    }

    /// A link at the key path is "exists"; the target is untouched and never created.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_key_path_is_exists_and_the_target_is_untouched() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let path = key_in(&dir);
        generate(&path, false, KeyFormat::Hex).unwrap();
        let real = path.with_file_name("real");
        std::fs::rename(&path, &real).unwrap();
        let before = std::fs::read(&real).unwrap();
        symlink(&real, &path).unwrap();
        assert_eq!(
            generate(&path, false, KeyFormat::Hex).unwrap_err().code,
            "observe_key_exists"
        );
        assert_eq!(std::fs::read(&real).unwrap(), before);
        // A dangling link: the file behind it is not created.
        std::fs::remove_file(&path).unwrap();
        let nowhere = path.with_file_name("nowhere");
        symlink(&nowhere, &path).unwrap();
        assert_eq!(
            generate(&path, false, KeyFormat::Hex).unwrap_err().code,
            "observe_key_exists"
        );
        assert!(!nowhere.exists());
        // The reader refuses the link, loudly.
        let error = read_key_file(&path).unwrap_err();
        assert_eq!(error.code, "trusted_file_untrusted", "{}", error.message);
    }

    /// `--force` replaces a key of mode 0666 atomically: the result is 0600 with the new key.
    #[cfg(unix)]
    #[test]
    fn force_replaces_a_key_of_mode_0666_with_a_0600_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = key_in(&dir);
        let old = generate(&path, false, KeyFormat::Hex).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let new = generate(&path, true, KeyFormat::Hex).unwrap();
        assert_ne!(old, new);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), new);
        // Nothing else is left in the folder (no temporary file).
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    /// The old key is never removed first: when the replacement cannot be written, it stays.
    #[cfg(unix)]
    #[test]
    fn a_failed_force_leaves_the_old_key_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = key_in(&dir);
        let old = generate(&path, false, KeyFormat::Hex).unwrap();
        // The folder is group writable, so the chain check refuses before anything changes.
        let folder = path.parent().unwrap();
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o775)).unwrap();
        let error = generate(&path, true, KeyFormat::Hex).unwrap_err();
        assert_eq!(error.code, "trusted_file_untrusted", "{}", error.message);
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), old);
    }

    /// D-H5 row `observe-api-key`: missing is `observe_key_missing`; untrusted is a loud error that
    /// carries the message of `trusted_file` (the fix); a file that does not parse is an error.
    #[cfg(unix)]
    #[test]
    fn the_key_file_is_read_with_the_trusted_reader() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let path = key_in(&dir);
        let folder = path.parent().unwrap().to_path_buf();
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        // Missing: no authority, and reading creates nothing.
        assert_eq!(
            read_key_file(&path).unwrap_err().code,
            "observe_key_missing"
        );
        assert!(!folder.exists());
        let key = generate(&path, false, KeyFormat::Hex).unwrap();
        assert_eq!(read_key_file(&path).unwrap(), key);
        // Mode 0666.
        mode(&path, 0o666);
        let error = read_key_file(&path).unwrap_err();
        assert_eq!(error.code, "trusted_file_untrusted", "{}", error.message);
        assert!(
            error
                .message
                .ends_with(&format!("chmod go-w '{}', or delete it", path.display())),
            "{}",
            error.message
        );
        mode(&path, 0o600);
        // An anchor of mode 0775.
        mode(&folder, 0o775);
        let error = read_key_file(&path).unwrap_err();
        assert_eq!(error.code, "trusted_file_untrusted", "{}", error.message);
        assert!(
            error.message.ends_with(&format!(
                "run: find '{}' -type d -exec chmod go-w {{}} +",
                folder.display()
            )),
            "{}",
            error.message
        );
        mode(&folder, 0o700);
        // A link at the file.
        let real = folder.join("real");
        std::fs::rename(&path, &real).unwrap();
        symlink(&real, &path).unwrap();
        let error = read_key_file(&path).unwrap_err();
        assert!(error.message.contains("is a link"), "{}", error.message);
        std::fs::remove_file(&path).unwrap();
        // Too large, and not UTF-8.
        std::fs::write(&real, vec![b'k'; 4_097]).unwrap();
        assert_eq!(
            read_key_file(&path).err().map(|e| e.code),
            Some("observe_key_missing".to_owned())
        );
        std::fs::rename(&real, &path).unwrap();
        assert_eq!(
            read_key_file(&path).unwrap_err().code,
            "trusted_file_too_large"
        );
        std::fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        assert_eq!(read_key_file(&path).unwrap_err().code, "observe_key");
    }

    /// A folder with an inheritable allow-write entry for `everyone` still gives a new key file
    /// with no extended ACL entries (design F-11): the file is created atomically without them.
    /// The fixture's entry is removed again before the folder is dropped.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_new_key_file_has_no_acl_entries_in_a_folder_with_a_file_inherit_entry() {
        struct Cleared(PathBuf);
        impl Drop for Cleared {
            fn drop(&mut self) {
                let _ = std::process::Command::new("/bin/chmod")
                    .arg("-N")
                    .arg(&self.0)
                    .status();
            }
        }
        let entries = |path: &Path| -> Vec<String> {
            let output = std::process::Command::new("/bin/ls")
                .arg("-lde")
                .arg(path)
                .output()
                .unwrap();
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .skip(1)
                .map(|line| line.trim().to_owned())
                .collect()
        };
        let dir = tempfile::tempdir().unwrap();
        let path = key_in(&dir);
        let folder = path.parent().unwrap().to_path_buf();
        // The folder exists with mode 0700 and carries the inheritable entry.
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&folder)
                .unwrap();
        }
        let _cleared = Cleared(folder.clone());
        let added = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow write,file_inherit,only_inherit"])
            .arg(&folder)
            .output()
            .unwrap();
        assert!(added.status.success(), "{added:?}");
        // The control: a plain file in it inherits the entry.
        let plain = folder.join("plain");
        std::fs::write(&plain, b"p").unwrap();
        assert!(
            entries(&plain)
                .iter()
                .any(|e| e.contains("inherited allow write")),
            "the fixture must show the inheritance"
        );
        let key = generate(&path, false, KeyFormat::Hex).unwrap();
        assert_eq!(entries(&path), Vec::<String>::new());
        assert_eq!(read_key_file(&path).unwrap(), key);
    }

    #[cfg(windows)]
    #[test]
    fn key_file_acl_is_protected_to_system_admins_and_user() {
        let dir = tempfile::tempdir().unwrap();
        // A folder of its own as the anchor: a machine may give the shared temp folder an extra
        // entry in its ACL, which fails the trust rule.
        let path = key_in(&dir);
        generate(&path, false, KeyFormat::Hex).unwrap();
        let output = std::process::Command::new("icacls")
            .arg(&path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        // icacls output is localised; check structure, not account names.
        assert!(text.contains("SYSTEM"), "{text}");
        assert!(!text.contains("(I)"), "inherited entry in {text}");
        // Exactly three entries: SYSTEM, Administrators, the user.
        let entries = text.matches(":(F)").count();
        assert_eq!(entries, 3, "{text}");
    }
}
