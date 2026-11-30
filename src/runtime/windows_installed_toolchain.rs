//! Read-only admission of administrator-managed toolchain trees on fixed local drives.
use super::*;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const ALL_PACKAGES: &str = "S-1-15-2-1";
const RESTRICTED_PACKAGES: &str = "S-1-15-2-2";

fn machine_owner(sid: &str) -> bool {
    matches!(sid, ADMIN | SYSTEM | TRUSTED_INSTALLER)
}

fn check_descriptor(
    owner: PSID,
    dacl: *mut ACL,
    ancestor: bool,
    require_readers: bool,
) -> Result<()> {
    if !machine_owner(&sid_text(owner)?) || dacl.is_null() {
        return Err(fail(
            "Installed toolchain requires a machine-trusted owner and explicit DACL",
        ));
    }
    let mut readers = [0; 3];
    for index in 0..unsafe { (*dacl).AceCount } {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, index.into(), &mut ace) } == 0 {
            return Err(last("Read installed toolchain ACE"));
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if header.AceType != ALLOW_ACE {
            return Err(fail("Unsupported installed toolchain DACL entry"));
        }
        // Inherit-only entries do not apply here. Every existing descendant
        // is inspected, including inherited grants effective on that descendant.
        if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
            continue;
        }
        let allow = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let principal = sid_text(std::ptr::addr_of!(allow.SidStart).cast_mut().cast())?;
        if machine_owner(&principal) {
            continue;
        }
        let mut mask = allow.Mask;
        if mask & GENERIC_READ != 0 {
            mask = (mask & !GENERIC_READ) | FILE_GENERIC_READ;
        }
        if mask & GENERIC_EXECUTE != 0 {
            mask = (mask & !GENERIC_EXECUTE) | FILE_GENERIC_EXECUTE;
        }
        // A drive root can grant creation of *siblings* without authority
        // to alter, unlink, rename or redirect the existing pinned path.
        let allowed = SANDBOX_RX
            | if ancestor {
                FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY
            } else {
                0
            };
        if mask & !allowed != 0 {
            return Err(fail(
                "Installed toolchain path grants non-administrative write access",
            ));
        }
        for (granted, sid) in readers
            .iter_mut()
            .zip([USERS, ALL_PACKAGES, RESTRICTED_PACKAGES])
        {
            if principal == sid {
                *granted |= mask;
            }
        }
    }
    if require_readers && readers.iter().any(|mask| mask & SANDBOX_RX != SANDBOX_RX) {
        return Err(fail(
            "Installed toolchain requires existing read/execute access for Users and application packages",
        ));
    }
    Ok(())
}

pub(super) fn check_machine_acl(file: &File, ancestor: bool, require_readers: bool) -> Result<()> {
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut sd = null_mut();
    status("Read installed toolchain security descriptor", unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    })?;
    let _sd = Local(sd);
    check_descriptor(owner, dacl, ancestor, require_readers)
}

pub(in crate::runtime) fn reject_named_streams(path: &Path, directory: bool) -> Result<()> {
    let mut stream = WIN32_FIND_STREAM_DATA::default();
    let handle = unsafe {
        FindFirstStreamW(
            wide(path)?.as_ptr(),
            FindStreamInfoStandard,
            (&mut stream as *mut WIN32_FIND_STREAM_DATA).cast(),
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return if directory && unsafe { GetLastError() } == ERROR_HANDLE_EOF {
            Ok(())
        } else {
            Err(last("Enumerate installed toolchain data streams"))
        };
    }
    // Windows returns the unnamed data stream first for a file. Directories
    // only have named data streams. Any additional data lacks a receipt hash.
    let single = !directory
        && stream
            .cStreamName
            .iter()
            .copied()
            .take_while(|&u| u != 0)
            .eq("::$DATA".encode_utf16())
        && unsafe { FindNextStreamW(handle, (&mut stream as *mut WIN32_FIND_STREAM_DATA).cast()) }
            == 0
        && unsafe { GetLastError() } == ERROR_HANDLE_EOF;
    unsafe { FindClose(handle) };
    if single {
        Ok(())
    } else {
        Err(fail(format!(
            "Unexpected data stream on {}",
            path.display()
        )))
    }
}

/// The receipt binds relative names, directory/file types and ordinary file
/// bytes. Keep the validated objects open for the lifetime of the invocation.
pub(super) fn pin(root: &Path, guards: &mut Vec<File>) -> Result<String> {
    let parent = root
        .parent()
        .ok_or_else(|| fail("Expected an installed toolchain below a drive root"))?;
    let first_guard = guards.len();
    pin_chain(parent, guards)?;
    for dir in &guards[first_guard..] {
        check_machine_acl(dir, true, false)?;
    }
    let drive = root
        .ancestors()
        .last()
        .ok_or_else(|| fail("Missing toolchain drive"))?;
    if unsafe { GetDriveTypeW(wide(drive)?.as_ptr()) } != DRIVE_FIXED {
        return Err(fail("Installed toolchain requires a fixed local drive"));
    }
    let canonical = std::fs::canonicalize(root)?;
    let actual = canonical.to_string_lossy();
    let supplied = root.to_string_lossy();
    if actual.strip_prefix(r"\\?\").unwrap_or(&actual)
        != supplied.strip_prefix(r"\\?\").unwrap_or(&supplied)
    {
        return Err(fail(
            "Use the canonical installed toolchain path without aliases",
        ));
    }
    let mut hash = Sha256::new();
    let mut work = vec![root.to_path_buf()];
    let mut buf = [0u8; 65536];
    while let Some(path) = work.pop() {
        let mut file = OpenOptions::new()
            .access_mode(GENERIC_READ | READ_CONTROL)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        let meta = file.metadata()?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (!meta.is_dir() && !meta.is_file())
            || (path == root && !meta.is_dir())
        {
            return Err(fail(
                "Installed toolchain requires ordinary files and directories",
            ));
        }
        check_machine_acl(&file, false, true)
            .map_err(|e| fail(format!("{}: {e}", path.display())))?;
        reject_named_streams(&path, meta.is_dir())?;
        let relative = path
            .strip_prefix(root)
            .map_err(|_| fail("Invalid toolchain entry path"))?;
        let name: Vec<_> = relative.as_os_str().encode_wide().collect();
        hash.update((name.len() as u64).to_le_bytes());
        for unit in name {
            hash.update(unit.to_le_bytes());
        }
        hash.update([u8::from(meta.is_dir())]);
        if meta.is_dir() {
            let mut children = std::fs::read_dir(&path)?
                .map(|entry| entry.map(|item| item.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            children.sort_unstable();
            work.extend(children.into_iter().rev());
        } else {
            hash.update(meta.len().to_le_bytes());
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
            }
        }
        guards.push(file);
    }
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(sddl: &str, ancestor: bool) -> bool {
        let sd = descriptor(sddl).unwrap();
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        unsafe {
            assert_ne!(
                GetSecurityDescriptorOwner(sd.0, &mut owner, &mut defaulted),
                0
            );
            assert_ne!(
                GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted),
                0
            );
        }
        check_descriptor(owner, dacl, ancestor, !ancestor).is_ok()
    }

    #[test]
    fn unmeasured_named_toolchain_streams_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let image = root.path().join("compiler.exe");
        std::fs::write(&image, b"test").unwrap();
        reject_named_streams(root.path(), true).unwrap();
        reject_named_streams(&image, false).unwrap();
        std::fs::write(root.path().join("compiler.exe:extra"), b"other").unwrap();
        assert!(reject_named_streams(&image, false).is_err());
    }

    #[test]
    fn only_machine_principals_may_modify_installed_toolchains() {
        let base = "O:BAD:(A;;FA;;;BA)(A;ID;FRFX;;;BU)(A;;FRFX;;;AC)(A;;FRFX;;;S-1-15-2-2)";
        assert!(check(base, false));
        for extra in [
            "(A;ID;FW;;;BU)",
            "(A;;WD;;;WD)",
            "(A;;SD;;;AU)",
            "(A;;DC;;;BU)",
            "(A;;GA;;;WD)",
        ] {
            assert!(!check(&format!("{base}{extra}"), false), "{extra}");
        }
        assert!(!check(&base.replace("O:BA", "O:BU"), false));
        assert!(!check(&base.replace("(A;;FRFX;;;AC)", ""), false));
        assert!(check("O:SYD:(A;;LC;;;AU)(A;OICIIO;GA;;;CO)", true));
        assert!(!check("O:SYD:(A;;0x40;;;AU)", true)); // FILE_DELETE_CHILD
    }
}
