//! Exporter API key: generation, protected storage, lookup, removal.
//!
//! The key is the only thing the exporter stores. It lives in one file under the
//! user's configuration directory, created exclusively with a protected ACL on
//! Windows (SYSTEM, Administrators and the current user, no inheritance) or mode
//! 0600 elsewhere. The key is never logged; callers print it only once, from
//! `generate`.
use crate::core::{Result, WorkerError};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

/// Environment override; takes precedence over the key file.
pub const ENV_KEY: &str = "WERKWORKER_OBSERVE_API_KEY";
const MIN_KEY_LEN: usize = 16;
const MAX_KEY_LEN: usize = 256;

pub fn default_key_path() -> Result<PathBuf> {
    #[cfg(windows)]
    let root = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let root = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")));
    root.map(|root| root.join("werkworker").join("observe-api-key"))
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

/// Create the key file exclusively and protected, then write `key` into it.
fn create_private(path: &Path, key: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = open_new_private(path)?;
    let written = file
        .write_all(format!("{key}\n").as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let _ = std::fs::remove_file(path);
        return Err(error.into());
    }
    Ok(())
}

#[cfg(unix)]
fn open_new_private(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(exists_or_io)
}

#[cfg(windows)]
fn open_new_private(path: &Path) -> Result<std::fs::File> {
    use std::{
        os::windows::{ffi::OsStrExt, io::FromRawHandle},
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            },
            GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let fail = |what: &str| WorkerError::new("observe_key", format!("{what} failed"));
    let wide = |text: &std::ffi::OsStr| -> Vec<u16> { text.encode_wide().chain([0]).collect() };
    unsafe {
        // Current user SID as text for the SDDL.
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(fail("Reading the current user"));
        }
        let mut size = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size);
        let mut buffer = vec![0usize; (size as usize).div_ceil(size_of::<usize>()).max(1)];
        let read = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        );
        CloseHandle(token);
        if read == 0 {
            return Err(fail("Reading the current user"));
        }
        let mut sid_text = null_mut();
        if ConvertSidToStringSidW(
            (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            &mut sid_text,
        ) == 0
        {
            return Err(fail("Formatting the current user"));
        }
        let mut length = 0;
        while *sid_text.add(length) != 0 {
            length += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text, length));
        LocalFree(sid_text.cast());
        // Protected DACL: no inheritance, only SYSTEM, Administrators and the user.
        let sddl = wide(std::ffi::OsStr::new(&format!(
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})"
        )));
        let mut descriptor = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(fail("Building the key file permissions"));
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        let create_error = std::io::Error::last_os_error();
        LocalFree(descriptor);
        if handle == INVALID_HANDLE_VALUE {
            return Err(exists_or_io(create_error));
        }
        Ok(std::fs::File::from_raw_handle(handle))
    }
}

fn exists_or_io(error: std::io::Error) -> WorkerError {
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        WorkerError::new(
            "observe_key_exists",
            "An exporter key already exists. Use --force to replace it, or `ww observe key remove` first",
        )
    } else {
        error.into()
    }
}

/// Create a new key file. An existing key is replaced only with `force`; the old
/// file is deleted first so the new one is created with a fresh protected ACL.
pub fn generate(path: &Path, force: bool, format: KeyFormat) -> Result<String> {
    if force {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let key = new_key(format)?;
    create_private(path, &key)?;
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
        _ => match std::fs::read_to_string(path) {
            Ok(text) => text.trim().to_owned(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(WorkerError::new(
                    "observe_key_missing",
                    format!("No exporter key. Run `ww observe key generate` or set {ENV_KEY}"),
                ));
            }
            Err(error) => return Err(error.into()),
        },
    };
    validate_key(&key)?;
    Ok(key)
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

    #[cfg(windows)]
    #[test]
    fn key_file_acl_is_protected_to_system_admins_and_user() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("observe-api-key");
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
