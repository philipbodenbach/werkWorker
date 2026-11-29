//! Trusted entry point for a provisioned dedicated-account process tree.
//! The host establishes the account and Job before this executable runs. This
//! runner authenticates its pipes and starts only the host's bounded request.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, c_void},
    fs::File,
    io::{self, Read, Write},
    mem::{size_of, zeroed},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{
        Diagnostics::ToolHelp::*, JobObjects::*, Pipes::GetNamedPipeServerProcessId, Threading::*,
    },
};

const CONTROL_LIMIT: usize = 64 * 1024;
#[cfg(test)]
const WIN32K_SYSTEM_CALL_DISABLE: u64 = 1 << 28;
const RUNNER_ERROR: i32 = 125;
const LOGON_ID: u32 = 0xc000_0000;
const SE_GROUP_ENABLED: u32 = 0x4;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
/// Well-known Everyone SID; see `restricted_payload_token`.
pub(super) const EVERYONE: &str = "S-1-1-0";
/// The payload tree owns a console of its own: a payload without one hands every console
/// program it starts a brand-new console whose handles are its standard handles (their output is
/// lost and git for Windows dies with 0xC0000008 under the AppContainer's strict handle checks).
/// The console host (`conhost.exe`) of that console is a full member of the run's Job (memory,
/// CPU-time and UI limits, kill-on-close), but Windows does not count it against the process
/// limit: the limit gates the runner and the payload's processes, and each console adds at most
/// one host, so live members are at most twice the limit. The constant is the payload's own
/// console host, reported as evidence and added to the minimum below (the constants are fixed by
/// the provisioned runner).
pub(super) const CONSOLE_HOST_PROCESSES: u64 = 1;
/// The smallest Job limit (three): the trusted runner and the payload root, with the host's
/// one-process leaf Job below.
pub(super) const MIN_PROCESS_LIMIT: u64 = 2 + CONSOLE_HOST_PROCESSES;
/// At exactly this limit the host binds the payload to a one-process leaf Job
/// (`ActiveProcessLimit` 1) before it is resumed, and that Job refuses further programs. The Job
/// and the limit are resource limits, not a confinement boundary: Windows exempts console hosts
/// from the gate, how the kernel identifies a console host is not characterised, and it is not
/// verified that a payload cannot obtain the same exemption for another image; such a process
/// would still run with the same token, AppContainer, Job (memory, CPU time, UI limits,
/// kill-on-close) and WFP filters. The leaf Job is created, bound and verified by the host; the
/// runner cannot observe it. The payload carries no child-process restriction attribute: that restriction also blocks the start of the payload's
/// own console host and the payload dies in DLL initialisation (0xC0000142). Every larger limit
/// admits `limit - 2` descendants.
pub(super) const FULL_PROCESS_BUDGET: u64 = MIN_PROCESS_LIMIT;
/// `SW_HIDE` (WindowsAndMessaging is not a feature of this crate).
const SW_HIDE: u16 = 0;
/// Creation flags of the payload: suspended until the host verified it, its own console
/// (never `DETACHED_PROCESS`), never `CREATE_DEFAULT_ERROR_MODE` (the runner's silent error mode
/// is inherited).
const PAYLOAD_CREATION_FLAGS: u32 = CREATE_SUSPENDED
    | CREATE_NEW_CONSOLE
    | EXTENDED_STARTUPINFO_PRESENT
    | CREATE_UNICODE_ENVIRONMENT;
/// The payload's standard handles are the three authenticated pipes; its console window, which
/// lives on the private desktop only, is created hidden.
fn payload_startup(
    desktop: *mut u16,
    handles: [HANDLE; 3],
    attributes: LPPROC_THREAD_ATTRIBUTE_LIST,
) -> STARTUPINFOEXW {
    let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.StartupInfo.wShowWindow = SW_HIDE;
    startup.StartupInfo.lpDesktop = desktop;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = attributes;
    startup
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub version: u32,
    pub host_sid: String,
    pub appcontainer_sid: String,
    pub writer_sid: String,
    pub approved_process_limit: u64,
    pub desktop_nonce: String,
    pub user_sid: String,
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    /// The run's workspace root: the only folder `safe.directory` may name.
    pub workspace: PathBuf,
    pub environment: BTreeMap<String, String>,
}

/// Only the retained trusted runner can connect to these host-authenticated
/// pipes. Both stages require host acknowledgement before payload execution.
#[derive(Serialize, Deserialize)]
#[serde(tag = "stage", deny_unknown_fields)]
pub(super) enum Ready {
    Objects {
        version: u32,
        desktop: String,
        station_handle: u64,
        desktop_handle: u64,
    },
    Payload {
        version: u32,
        pid: u32,
        process_handle: u64,
        thread_handle: u64,
        token_handle: u64,
        namespace_handle: u64,
    },
}

fn handoff(reply: &mut File, ack: &mut File, ready: &Ready, expected: u8) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(ready).map_err(io::Error::other)?;
    bytes.push(b'\n');
    if bytes.len() > 8192 {
        return Err(invalid("Runner handoff exceeds its transport bound"));
    }
    reply.write_all(&bytes)?;
    reply.flush()?;
    let mut value = [0];
    ack.read_exact(&mut value)?;
    if value != [expected] {
        return Err(invalid("Host did not acknowledge verified runner stage"));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn native_error(operation: &'static str) -> io::Error {
    io::Error::other(format!("{operation}: {}", io::Error::last_os_error()))
}
fn wide(value: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut value: Vec<u16> = value.as_ref().encode_wide().collect();
    if value.contains(&0) {
        return Err(invalid("NUL in native runner argument"));
    }
    value.push(0);
    Ok(value)
}
fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}
unsafe fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(native_error("Create native runner handle"));
    }
    // SAFETY: callers transfer a newly owned, non-pseudo handle exactly once.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn arguments() -> io::Result<(String, u32)> {
    let values: Vec<_> = std::env::args_os().skip(1).collect();
    if values.len() != 4 || values[0] != "--pipe-prefix" || values[2] != "--host-pid" {
        return Err(invalid("Expected --pipe-prefix PIPE --host-pid PID"));
    }
    let prefix = values[1]
        .to_str()
        .ok_or_else(|| invalid("Pipe prefix must be Unicode"))?;
    let suffix = prefix
        .strip_prefix(r"\\.\pipe\werk-tree-")
        .ok_or_else(|| invalid("Invalid runner pipe namespace"))?;
    // Keep this local-only name distinct from paths, UNC servers and aliases.
    if suffix.len() != 36 || uuid::Uuid::parse_str(suffix).is_err() {
        return Err(invalid("Runner pipe name must end in a canonical UUID"));
    }
    let host = values[3]
        .to_str()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|pid| *pid != 0)
        .ok_or_else(|| invalid("Invalid trusted host process ID"))?;
    Ok((prefix.to_owned(), host))
}

fn open_pipe(
    prefix: &str,
    suffix: &str,
    access: u32,
    inherit: bool,
    host: u32,
) -> io::Result<OwnedHandle> {
    let path = wide(format!("{prefix}.{suffix}"))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: i32::from(inherit),
    };
    // Identification prevents a pipe server from impersonating this account.
    let handle = unsafe {
        owned(CreateFileW(
            path.as_ptr(),
            access,
            0,
            &attributes,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        ))?
    };
    let mut server = 0;
    if unsafe { GetNamedPipeServerProcessId(raw(&handle), &mut server) } == 0 {
        return Err(native_error("Authenticate native runner pipe"));
    }
    if server != host {
        return Err(invalid("Runner pipe belongs to a different host process"));
    }
    let mut flags = 0;
    if unsafe { GetHandleInformation(raw(&handle), &mut flags) } == 0 {
        return Err(native_error("Inspect native pipe inheritance"));
    }
    if (flags & HANDLE_FLAG_INHERIT != 0) != inherit {
        return Err(invalid("Unexpected native pipe inheritance"));
    }
    Ok(handle)
}

fn verify_host_containment() -> io::Result<()> {
    let process = unsafe { GetCurrentProcess() };
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(native_error("Inspect runner account"));
    }
    let token = unsafe { owned(token)? };
    let mut elevation: TOKEN_ELEVATION = unsafe { zeroed() };
    let mut size = 0;
    if unsafe {
        GetTokenInformation(
            raw(&token),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
    } == 0
    {
        return Err(native_error("Query runner elevation"));
    }
    if elevation.TokenIsElevated != 0 {
        return Err(invalid("An elevated account cannot execute the runner"));
    }
    let mut member = 0;
    if unsafe { IsProcessInJob(process, null_mut(), &mut member) } == 0 {
        return Err(native_error("Inspect runner Job membership"));
    }
    if member == 0 {
        return Err(invalid("Runner was not assigned to a Job before execution"));
    }
    // QueryInformationJobObject(NULL) describes the immediate job, which may be
    // a different job in the logon-created hierarchy. Native cross-account
    // startup returned zero limits there while the host verified this same
    // process in its finite, non-breakaway, kill-on-close owned Job. The host
    // checks that exact Job's limits and this suspended runner's membership
    // before resuming it. Do not pass a Job handle here to repeat those checks:
    // a handle held by the tree would defeat kill-on-close on abrupt host exit.
    Ok(())
}

fn read_request(control: OwnedHandle) -> io::Result<Request> {
    let mut bytes = Vec::new();
    let mut control = File::from(control);
    let mut chunk = [0u8; 4096];
    loop {
        match control.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                if bytes.len() + count > CONTROL_LIMIT {
                    return Err(invalid("Runner control request exceeds 64 KiB"));
                }
                bytes.extend_from_slice(&chunk[..count]);
            }
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    drop(control);
    let request: Request = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("Malformed native runner control request"))?;
    if request.version != 5
        || !(MIN_PROCESS_LIMIT..=4096).contains(&request.approved_process_limit)
        || request.host_sid.len() > 184
        || request.host_sid.is_empty()
        || request.appcontainer_sid.len() > 184
        || request.writer_sid.len() > 184
        || request.argv.is_empty()
        || request.argv.len() > 128
        || request
            .argv
            .iter()
            .any(|value| value.len() > 8192 || value.contains('\0'))
        || !Path::new(&request.argv[0]).is_absolute()
        || !Path::new(&request.argv[0])
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
        || !request.cwd.is_absolute()
        || !request.workspace.is_absolute()
    {
        return Err(invalid(
            "Invalid native runner request version, argv or working directory",
        ));
    }
    // The host checks this against the canonical workspace; the runner does not rely on it.
    if !cwd_within_workspace(&request.cwd, &request.workspace) {
        return Err(invalid(
            "Native runner working directory is outside the request workspace",
        ));
    }
    Ok(request)
}

/// True when `cwd` is `workspace` or lies below it. Purely lexical (the runner must not touch
/// the file system on behalf of an unverified path): both are split into components with the
/// `\\?\` spelling of a local drive treated like the plain one (the host strips it from the
/// working directory only), names compared ASCII case-insensitively like Windows does, and a
/// `..` component anywhere, or a path that is not a local drive path, is never accepted. A
/// shorter prefix of a name (`C:\ws2` against `C:\ws`) is a different folder.
fn cwd_within_workspace(cwd: &Path, workspace: &Path) -> bool {
    use std::path::{Component, Prefix};
    fn parts(path: &Path) -> Option<Vec<String>> {
        let mut parts = Vec::new();
        for component in path.components() {
            match component {
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                        parts.push(format!("{}:", (drive as char).to_ascii_lowercase()));
                    }
                    _ => return None,
                },
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => {
                    let name = name.to_str()?;
                    // Win32 normalises some spellings to another name than the lexical one
                    // (trailing dots and spaces are dropped, `:` opens an alternate data
                    // stream), so such components are never accepted. The host only sends
                    // canonical long names, which cannot contain any of them. A `~` (8.3
                    // short name) is not refused: it is a legal character of a long name too.
                    if name.ends_with(['.', ' ']) || name.contains(':') {
                        return None;
                    }
                    parts.push(name.to_ascii_lowercase());
                }
                Component::ParentDir => return None,
            }
        }
        // A bare drive prefix is not a workspace to be inside of.
        (parts.len() > 1).then_some(parts)
    }
    match (parts(cwd), parts(workspace)) {
        (Some(cwd), Some(workspace)) => cwd.starts_with(&workspace),
        _ => false,
    }
}

/// Windows CRT argument quoting; lpApplicationName is always supplied explicitly.
fn quote_arg(value: &OsStr) -> Vec<u16> {
    let plain: Vec<u16> = value.encode_wide().collect();
    if !plain.is_empty() && !plain.iter().any(|c| matches!(*c, 9 | 32 | 34)) {
        return plain;
    }
    let mut quoted = vec![b'"' as u16];
    let mut slashes = 0;
    for ch in value.encode_wide() {
        if ch == b'\\' as u16 {
            slashes += 1;
            continue;
        }
        quoted.extend(std::iter::repeat_n(
            b'\\' as u16,
            if ch == b'"' as u16 {
                slashes * 2 + 1
            } else {
                slashes
            },
        ));
        slashes = 0;
        quoted.push(ch);
    }
    quoted.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
    quoted.push(b'"' as u16);
    quoted
}
fn approved_environment_temp<'a>(
    values: &'a BTreeMap<String, String>,
    windows: &Path,
) -> io::Result<&'a Path> {
    for (name, value) in values {
        if name == super::windows_provision::OFFLINE_ENVIRONMENT_KEY
            && value != super::windows_provision::OFFLINE_ENVIRONMENT_VALUE
        {
            return Err(invalid("CARGO_NET_OFFLINE must be exactly true"));
        }
        if !super::windows_provision::is_approved_payload_environment_key(name)
            && !matches!(
                name.as_str(),
                "SystemRoot" | "WINDIR" | "TEMP" | "TMP" | "HOME" | "USERPROFILE"
            )
        {
            // The host already validated toolchain values against the read-only
            // roots (windows_provision::validate_environment); only keys are checked here.
            return Err(invalid("Unapproved payload environment variable"));
        }
        // Only NO_PROXY is meant to be empty (network option: no host bypasses the proxy).
        if value.is_empty()
            && !super::windows_net_env::may_be_empty(name)
            && !super::windows_git_env::may_be_empty(name, values)
        {
            return Err(invalid("Empty payload environment variable"));
        }
    }
    // The network option's variables are all-or-none with strictly validated values
    // (loopback proxy URL with a 256-bit token, one CA bundle path, one ceiling directory).
    super::windows_net_env::validate_runner(values).map_err(invalid)?;
    for name in ["SystemRoot", "WINDIR"] {
        if values.get(name).map(Path::new) != Some(windows) {
            return Err(invalid(
                "Payload system path differs from the Windows directory",
            ));
        }
    }
    let temp = values
        .get("TEMP")
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| invalid("Missing absolute private TEMP directory"))?;
    for name in ["TMP", "HOME", "USERPROFILE"] {
        if values.get(name).map(Path::new) != Some(temp) {
            return Err(invalid(
                "Payload profile and temp paths must use the same private directory",
            ));
        }
    }
    if values.get("CARGO_NET_OFFLINE").map(String::as_str) != Some("true") {
        return Err(invalid("Payload must set CARGO_NET_OFFLINE=true"));
    }
    if values.get("CARGO_HOME").map(Path::new) != Some(temp.join("cargo").as_path()) {
        return Err(invalid(
            "Cargo home must be the provisioned private temp's cargo directory",
        ));
    }
    Ok(temp)
}

fn environment(values: &BTreeMap<String, String>) -> io::Result<Vec<u16>> {
    let mut entries: Vec<_> = values.iter().collect();
    entries.sort_by_key(|(name, _)| name.to_ascii_uppercase());
    let mut previous = None;
    let mut block = Vec::new();
    for (name, value) in entries {
        let folded = name.to_ascii_uppercase();
        if name.is_empty()
            || !name.is_ascii()
            || name.contains(['=', '\0'])
            || value.contains('\0')
            || previous.as_ref() == Some(&folded)
        {
            return Err(invalid("Invalid or duplicate native environment variable"));
        }
        previous = Some(folded);
        block.extend(wide(format!("{name}={value}"))?);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    if block.len() > 32767 {
        return Err(invalid("Native environment exceeds 32767 UTF-16 units"));
    }
    Ok(block)
}

struct Attributes {
    _storage: Vec<usize>,
    pointer: LPPROC_THREAD_ATTRIBUTE_LIST,
}
impl Attributes {
    fn with_capacity(count: u32) -> io::Result<Self> {
        let mut size = 0;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size);
        }
        if size == 0 {
            return Err(native_error("Size native process attributes"));
        }
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let pointer = storage.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(pointer, count, 0, &mut size) } == 0 {
            return Err(native_error("Initialize native process attributes"));
        }
        Ok(Self {
            _storage: storage,
            pointer,
        })
    }
    fn set<T>(&mut self, attribute: u32, value: &T) -> io::Result<()> {
        if unsafe {
            UpdateProcThreadAttribute(
                self.pointer,
                0,
                attribute as usize,
                (value as *const T).cast(),
                size_of::<T>(),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(native_error("Apply native process attribute"));
        }
        Ok(())
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.pointer);
        }
    }
}
struct Payload {
    process: OwnedHandle,
    thread: OwnedHandle,
    finished: bool,
}
impl Drop for Payload {
    fn drop(&mut self) {
        if !self.finished {
            // Only the retained CreateProcess handle is used, never a reopened
            // PID. Host timeout/termination still owns the containing Job.
            unsafe {
                TerminateProcess(raw(&self.process), RUNNER_ERROR as u32);
                WaitForSingleObject(raw(&self.process), INFINITE);
            }
        }
    }
}

struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
pub(super) fn token_information(
    token: HANDLE,
    class: TOKEN_INFORMATION_CLASS,
) -> io::Result<Vec<usize>> {
    let mut bytes = 0;
    unsafe {
        GetTokenInformation(token, class, null_mut(), 0, &mut bytes);
    }
    if bytes == 0 || bytes > 1024 * 1024 {
        return Err(native_error("Size payload token information"));
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    if unsafe { GetTokenInformation(token, class, storage.as_mut_ptr().cast(), bytes, &mut bytes) }
        == 0
    {
        return Err(native_error("Read payload token information"));
    }
    Ok(storage)
}
pub(super) fn token_groups(storage: &[usize]) -> io::Result<&[SID_AND_ATTRIBUTES]> {
    let count = unsafe { *storage.as_ptr().cast::<u32>() } as usize;
    let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    if count > 4096
        || offset + count * size_of::<SID_AND_ATTRIBUTES>() > std::mem::size_of_val(storage)
    {
        return Err(invalid("Malformed native token SID list"));
    }
    Ok(unsafe {
        std::slice::from_raw_parts(storage.as_ptr().cast::<u8>().add(offset).cast(), count)
    })
}
fn sid_text(sid: PSID) -> io::Result<String> {
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(invalid("Invalid token SID"));
    }
    let mut pointer = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut pointer) } == 0 {
        return Err(native_error("Format token SID"));
    }
    let _memory = LocalAllocation(pointer.cast());
    let mut length = 0;
    unsafe {
        while *pointer.add(length) != 0 {
            length += 1;
        }
    }
    Ok(String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(pointer, length)
    }))
}
fn parse_sid(text: &str) -> io::Result<LocalAllocation> {
    let mut sid = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(text)?.as_ptr(), &mut sid) } == 0 {
        return Err(native_error("Parse trusted host SID"));
    }
    Ok(LocalAllocation(sid))
}
fn change_notify_privilege() -> io::Result<LUID> {
    let mut luid = LUID::default();
    if unsafe {
        LookupPrivilegeValueW(null(), wide("SeChangeNotifyPrivilege")?.as_ptr(), &mut luid)
    } == 0
    {
        return Err(native_error("Resolve traversal privilege"));
    }
    Ok(luid)
}
fn verify_restricted_token(token: HANDLE, writer_sid: &str) -> io::Result<()> {
    if unsafe { IsTokenRestricted(token) } == 0 {
        return Err(invalid("Payload token lacks restricting SIDs"));
    }
    let storage = token_information(token, TokenRestrictedSids)?;
    let mut restricted = token_groups(&storage)?
        .iter()
        .map(|entry| sid_text(entry.Sid))
        .collect::<io::Result<Vec<_>>>()?;
    restricted.sort();
    let mut expected = vec![EVERYONE.to_owned(), writer_sid.to_owned()];
    expected.sort();
    if restricted != expected {
        return Err(invalid(
            "Payload restricting SIDs differ from the provisioned writer and Everyone",
        ));
    }
    let ordinary = token_information(token, TokenGroups)?;
    for entry in token_groups(&ordinary)? {
        if sid_text(entry.Sid)? == writer_sid {
            return Err(invalid(
                "The write-restricting group also grants ordinary account access",
            ));
        }
        if entry.Attributes & LOGON_ID == LOGON_ID
            && (entry.Attributes & SE_GROUP_ENABLED != 0
                || entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0)
        {
            return Err(invalid("Payload retained an enabled inherited logon SID"));
        }
    }
    let elevation = token_information(token, TokenElevation)?;
    if unsafe { *elevation.as_ptr().cast::<u32>() } != 0 {
        return Err(invalid("Payload token is elevated"));
    }
    let privileges = token_information(token, TokenPrivileges)?;
    let count = unsafe { *privileges.as_ptr().cast::<u32>() } as usize;
    let offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
    if count > 512
        || offset + count * size_of::<LUID_AND_ATTRIBUTES>()
            > std::mem::size_of_val(privileges.as_slice())
    {
        return Err(invalid("Malformed payload privilege list"));
    }
    let privileges = unsafe {
        std::slice::from_raw_parts(
            privileges
                .as_ptr()
                .cast::<u8>()
                .add(offset)
                .cast::<LUID_AND_ATTRIBUTES>(),
            count,
        )
    };
    let change_notify = change_notify_privilege()?;
    let mut enabled = false;
    for privilege in privileges {
        if privilege.Luid.LowPart != change_notify.LowPart
            || privilege.Luid.HighPart != change_notify.HighPart
        {
            return Err(invalid("Unexpected privilege survived payload restriction"));
        }
        enabled |= privilege.Attributes & SE_PRIVILEGE_ENABLED != 0;
    }
    if !enabled {
        return Err(invalid("Payload lacks enabled traversal privilege"));
    }
    Ok(())
}
/// Writes must pass the extra check against the provisioned writer group or
/// Everyone, in addition to the account and AppContainer checks.
fn restricted_payload_token(
    host_sid: &str,
    package_sid: &str,
    writer_sid: &str,
) -> io::Result<OwnedHandle> {
    let mut base = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY
                | TOKEN_DUPLICATE
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_PRIVILEGES,
            &mut base,
        )
    } == 0
    {
        return Err(native_error("Open runner token for restriction"));
    }
    let base = unsafe { owned(base)? };
    restricted_token_from(raw(&base), host_sid, package_sid, writer_sid)
}
/// Builds the payload token from `base`, a token of the dedicated account. The runner passes its
/// own token; the read-only sandbox audit passes a fresh logon token of the same account, so both
/// go through this one construction and its verification.
pub(super) fn restricted_token_from(
    base: HANDLE,
    host_sid: &str,
    package_sid: &str,
    writer_sid: &str,
) -> io::Result<OwnedHandle> {
    let host = parse_sid(host_sid)?;
    let host = sid_text(host.0)?;
    let package = parse_sid(package_sid)?;
    if !package_sid.starts_with("S-1-15-2-")
        || unsafe { *GetSidSubAuthorityCount(package.0) } != 8
        || sid_text(package.0)? != package_sid
    {
        return Err(invalid(
            "Expected one canonical individual AppContainer SID",
        ));
    }
    let user = token_information(base, TokenUser)?;
    let user_sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let groups = token_information(base, TokenGroups)?;
    // CreateProcessWithLogonW(NULL desktop) can copy the host's interactive
    // logon SID into this trusted bootstrap. Mandatory groups may be disabled
    // with CreateRestrictedToken: none may grant authority to the payload.
    let disabled: Vec<_> = token_groups(&groups)?
        .iter()
        .filter(|entry| entry.Attributes & LOGON_ID == LOGON_ID)
        .map(|entry| SID_AND_ATTRIBUTES {
            Sid: entry.Sid,
            Attributes: 0,
        })
        .collect();
    if disabled.is_empty() {
        return Err(invalid("Runner token has no logon SID"));
    }
    let user_text = sid_text(user_sid)?;
    let writer = parse_sid(writer_sid)?;
    if !writer_sid.starts_with("S-1-5-21-")
        || unsafe { *GetSidSubAuthorityCount(writer.0) } != 5
        || sid_text(writer.0)? != writer_sid
        || writer_sid == user_text
        || writer_sid == host
    {
        return Err(invalid(
            "Expected an independent local write-restriction group",
        ));
    }
    // Everyone is a required restricting SID. System DLL initialization opens
    // devices for write access: bcrypt.dll opens \Device\KsecDD with
    // FILE_WRITE_DATA, granted to Everyone and ALL APPLICATION PACKAGES but never
    // to a private writer group. With the writer as sole restricting SID every
    // Rust/MSVC tool that imports bcrypt.dll ends with STATUS_DLL_INIT_FAILED.
    // The payload also runs in an AppContainer, whose access check ignores
    // Everyone ACEs, so ordinary host objects writable by Everyone stay closed.
    // A write now needs a package/AC grant, the account check, and a grant to
    // Everyone or the private writer. This matches OpenAI Codex's restricted
    // SID list (Everyone, logon, synthetic writer); logon SIDs remain deny-only.
    let everyone = parse_sid(EVERYONE)?;
    let restrictions = [
        SID_AND_ATTRIBUTES {
            Sid: writer.0,
            Attributes: 0,
        },
        SID_AND_ATTRIBUTES {
            Sid: everyone.0,
            Attributes: 0,
        },
    ];
    let mut token = null_mut();
    // Values are defined by CreateRestrictedToken / winnt.h. WRITE_RESTRICTED
    // restricts write checks only; native tests must not mistake it for LPAC.
    const FLAGS: u32 = 0x1 | 0x4 | 0x8; // DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED
    if unsafe {
        CreateRestrictedToken(
            base,
            FLAGS,
            disabled.len() as u32,
            disabled.as_ptr(),
            0,
            null(),
            restrictions.len() as u32,
            restrictions.as_ptr(),
            &mut token,
        )
    } == 0
    {
        return Err(native_error("Create restricted dedicated-account token"));
    }
    let token = unsafe { owned(token)? };
    // OWNER RIGHTS removes the shared account owner's implicit WRITE_DAC.
    // The sandbox account retains access to its own payload objects. The host can inspect,
    // synchronize and terminate descendants without receiving sandbox handles.
    let descriptor = wide(format!(
        "D:(A;;GA;;;{user_text})(A;;GA;;;{package_sid})(A;;GA;;;{writer_sid})(A;;0x101001;;;{host})(A;;RC;;;OW)"
    ))?;
    let mut sd = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(native_error("Create restricted default object DACL"));
    }
    let _sd = LocalAllocation(sd);
    let mut dacl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0
        || present == 0
        || dacl.is_null()
    {
        return Err(invalid("Restricted default DACL is absent"));
    }
    let default_dacl = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
    if unsafe {
        SetTokenInformation(
            raw(&token),
            TokenDefaultDacl,
            (&default_dacl as *const TOKEN_DEFAULT_DACL).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    } == 0
    {
        return Err(native_error("Set restricted default object DACL"));
    }
    let adjustment = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: change_notify_privilege()?,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    unsafe {
        SetLastError(ERROR_SUCCESS);
    }
    if unsafe { AdjustTokenPrivileges(raw(&token), 0, &adjustment, 0, null_mut(), null_mut()) } == 0
        || unsafe { GetLastError() } != ERROR_SUCCESS
    {
        return Err(native_error("Enable payload traversal privilege"));
    }
    verify_restricted_token(raw(&token), writer_sid)?;
    Ok(token)
}
fn verify_payload_token(token: HANDLE, expected: HANDLE, writer_sid: &str) -> io::Result<()> {
    verify_restricted_token(token, writer_sid)?;
    let expected_user = token_information(expected, TokenUser)?;
    let actual_user = token_information(token, TokenUser)?;
    if unsafe {
        EqualSid(
            (*expected_user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            (*actual_user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
        )
    } == 0
    {
        return Err(invalid(
            "Suspended payload user differs from the restricted token",
        ));
    }
    let expected_groups = token_information(expected, TokenRestrictedSids)?;
    let actual_groups = token_information(token, TokenRestrictedSids)?;
    for expected in token_groups(&expected_groups)? {
        if !token_groups(&actual_groups)?
            .iter()
            .any(|actual| unsafe { EqualSid(actual.Sid, expected.Sid) } != 0)
        {
            return Err(invalid("Suspended payload restricting SID differs"));
        }
    }
    Ok(())
}

/// Verify the effective broker-facing identity before allowing payload code.
fn open_payload_token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // The runner impersonates this primary token only to inspect its package registry.
    // The host duplicates only TOKEN_QUERY and no payload inherits this handle.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) } == 0 {
        return Err(native_error("Read suspended AppContainer token"));
    }
    unsafe { owned(token) }
}

pub(super) fn verify_appcontainer_token(
    token: HANDLE,
    user: &str,
    package: &str,
    writer: &str,
) -> io::Result<()> {
    verify_restricted_token(token, writer)?;
    let account = token_information(token, TokenUser)?;
    let account = unsafe { (*account.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let appcontainer = token_information(token, TokenIsAppContainer)?;
    let identity = token_information(token, TokenAppContainerSid)?;
    let actual =
        unsafe { (*identity.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>()).TokenAppContainer };
    let capabilities = token_information(token, TokenCapabilities)?;
    let integrity = token_information(token, TokenIntegrityLevel)?;
    let label = unsafe {
        (*integrity.as_ptr().cast::<TOKEN_MANDATORY_LABEL>())
            .Label
            .Sid
    };
    if unsafe { *appcontainer.as_ptr().cast::<u32>() } != 1
        || actual.is_null()
        || sid_text(actual)? != package
        || sid_text(account)? != user
        || !token_groups(&capabilities)?.is_empty()
        || sid_text(label)? != "S-1-16-4096"
    {
        return Err(invalid(
            "The suspended payload lacks its required Low AppContainer identity or has capabilities",
        ));
    }
    Ok(())
}

fn object_dacl(descriptor: &str) -> io::Result<(LocalAllocation, *mut ACL)> {
    let mut sd = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(descriptor)?.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(native_error("Create trusted runner object DACL"));
    }
    let memory = LocalAllocation(sd);
    let mut dacl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0
        || present == 0
        || dacl.is_null()
    {
        return Err(invalid("Trusted runner object DACL is absent"));
    }
    Ok((memory, dacl))
}
fn kernel_dacl_matches(handle: HANDLE, dacl: *const ACL) -> io::Result<bool> {
    let mut actual_dacl = null_mut();
    let mut actual_sd = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut actual_dacl,
            null_mut(),
            &mut actual_sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _actual_sd = LocalAllocation(actual_sd);
    Ok(!actual_dacl.is_null()
        && unsafe { (*actual_dacl).AclSize == (*dacl).AclSize }
        && unsafe {
            std::slice::from_raw_parts(actual_dacl.cast::<u8>(), (*actual_dacl).AclSize as usize)
                == std::slice::from_raw_parts(dacl.cast::<u8>(), (*dacl).AclSize as usize)
        })
}
fn seal_kernel_object(handle: HANDLE, descriptor: &str) -> io::Result<()> {
    let (_memory, dacl) = object_dacl(descriptor)?;
    let status = unsafe {
        SetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if !kernel_dacl_matches(handle, dacl)? {
        return Err(invalid("Trusted runner object DACL did not persist"));
    }
    Ok(())
}

fn seal_runner_threads(host: &str) -> io::Result<()> {
    let descriptor = format!(
        "D:P(A;;{THREAD_ALL_ACCESS:#x};;;SY)(A;;{THREAD_ALL_ACCESS:#x};;;{host})(A;;RC;;;OW)"
    );
    let (_memory, dacl) = object_dacl(&descriptor)?;
    let snapshot = unsafe { owned(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0))? };
    let mut entry: THREADENTRY32 = unsafe { zeroed() };
    entry.dwSize = size_of::<THREADENTRY32>() as u32;
    if unsafe { Thread32First(raw(&snapshot), &mut entry) } == 0 {
        return Err(native_error("Enumerate trusted runner threads"));
    }
    let pid = unsafe { GetCurrentProcessId() };
    let mut count = 0;
    loop {
        if entry.th32OwnerProcessID == pid {
            count += 1;
            let observer = unsafe { owned(OpenThread(READ_CONTROL, 0, entry.th32ThreadID))? };
            // New threads already have the hardened primary-token default.
            // Do not ask them for WRITE_DAC, which that default intentionally denies.
            if !kernel_dacl_matches(raw(&observer), dacl)? {
                let thread = unsafe {
                    owned(OpenThread(
                        READ_CONTROL | WRITE_DAC | THREAD_QUERY_LIMITED_INFORMATION,
                        0,
                        entry.th32ThreadID,
                    ))?
                };
                if unsafe { GetProcessIdOfThread(raw(&thread)) } != pid {
                    return Err(invalid("Runner thread identity changed during protection"));
                }
                seal_kernel_object(raw(&thread), &descriptor)?;
            }
        }
        if unsafe { Thread32Next(raw(&snapshot), &mut entry) } == 0 {
            if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
                return Err(native_error("Finish trusted runner thread enumeration"));
            }
            break;
        }
    }
    if count == 0 {
        return Err(invalid("Runner thread enumeration was empty"));
    }
    Ok(())
}

/// A payload shares the dedicated account with the trusted runner. Remove
/// account/logon grants and implicit owner WRITE_DAC from the runner's live
/// objects before a payload can execute. Retained handles remain usable.
fn seal_current_runner(host_sid: &str, payload_token: HANDLE) -> io::Result<()> {
    let host = parse_sid(host_sid)?;
    let host = sid_text(host.0)?;
    let user = token_information(payload_token, TokenUser)?;
    let user = sid_text(unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid })?;
    let mut token = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            READ_CONTROL | WRITE_DAC | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &mut token,
        )
    } == 0
    {
        return Err(native_error("Open runner token for protection"));
    }
    let token = unsafe { owned(token)? };
    // Set this before the thread snapshot: any thread created concurrently or
    // later starts protected. The separately derived payload token retains its
    // own dedicated-account default DACL.
    let (_default_sd, default_acl) =
        object_dacl(&format!("D:(A;;GA;;;SY)(A;;GA;;;{host})(A;;RC;;;OW)"))?;
    let default_dacl = TOKEN_DEFAULT_DACL {
        DefaultDacl: default_acl,
    };
    if unsafe {
        SetTokenInformation(
            raw(&token),
            TokenDefaultDacl,
            (&default_dacl as *const TOKEN_DEFAULT_DACL).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    } == 0
    {
        return Err(native_error("Protect future runner object defaults"));
    }
    let actual_default = token_information(raw(&token), TokenDefaultDacl)?;
    let actual_default =
        unsafe { (*actual_default.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    if actual_default.is_null()
        || unsafe { (*actual_default).AclSize != (*default_acl).AclSize }
        || unsafe {
            std::slice::from_raw_parts(
                actual_default.cast::<u8>(),
                (*actual_default).AclSize as usize,
            ) != std::slice::from_raw_parts(
                default_acl.cast::<u8>(),
                (*default_acl).AclSize as usize,
            )
        }
    {
        return Err(invalid("Trusted runner default DACL did not persist"));
    }
    seal_kernel_object(
        unsafe { GetCurrentProcess() },
        &format!(
            "D:P(A;;{PROCESS_ALL_ACCESS:#x};;;SY)(A;;0x101001;;;{host})(A;;0x101000;;;{user})(A;;RC;;;OW)"
        ),
    )?;
    seal_runner_threads(&host)?;
    seal_kernel_object(
        raw(&token),
        &format!("D:P(A;;{TOKEN_ALL_ACCESS:#x};;;SY)(A;;0x8;;;{host})(A;;RC;;;OW)"),
    )?;
    Ok(())
}
fn execute(
    mut request: Request,
    input: OwnedHandle,
    output: OwnedHandle,
    errors: &File,
    reply: &mut File,
    ack: &mut File,
) -> io::Result<i32> {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
    };
    // This single-use runner and its descendants run on a noninteractive desktop.
    // Return loader failures to the supervisor instead of waiting for a dialog, and
    // let a crash end the process without a hard-error box on the user's desktop.
    // The payload is created without CREATE_DEFAULT_ERROR_MODE so it inherits this
    // mode; the Job's DIE_ON_UNHANDLED_EXCEPTION limit enforces the same independently.
    unsafe {
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
    // Validate the authenticated request before creating objects for its SIDs.
    let system = super::windows_process_tree::system_directory().map_err(io::Error::other)?;
    let windows = system
        .parent()
        .ok_or_else(|| invalid("Missing Windows directory"))?;
    let temp = approved_environment_temp(&request.environment, windows)?.to_owned();
    // The git settings: the host's exact list, `safe.directory` only for this very workspace.
    super::windows_git_env::validate_runner(&request.environment, &request.workspace)
        .map_err(invalid)?;
    let local_app_data = super::windows_provision::verified_runner_local_app_data(
        &request.user_sid,
        &request.appcontainer_sid,
        &temp,
    )
    .map_err(io::Error::other)?
    .into_os_string()
    .into_string()
    .map_err(|_| invalid("Dedicated LocalAppData must be Unicode"))?;
    request
        .environment
        .insert("LOCALAPPDATA".into(), local_app_data);
    let environment = environment(&request.environment)?;
    // Only trusted bootstrap code runs before this barrier. The host owns the
    // finite Job already, pulls these new objects and installs their exact ACLs
    // plus UI restrictions before acknowledging any untrusted execution.
    let resources = super::windows_tree_desktop::BootstrapResources::create(
        &request.desktop_nonce,
        &request.host_sid,
        &request.user_sid,
    )
    .map_err(io::Error::other)?;
    let qualified = resources.qualified_name().map_err(io::Error::other)?;
    handoff(
        reply,
        ack,
        &Ready::Objects {
            version: 1,
            desktop: qualified.clone(),
            station_handle: resources.station_raw() as usize as u64,
            desktop_handle: resources.desktop_raw() as usize as u64,
        },
        1,
    )?;
    resources
        .verify_hardened(
            &qualified,
            &request.host_sid,
            &request.user_sid,
            &request.appcontainer_sid,
            &request.writer_sid,
        )
        .map_err(io::Error::other)?;
    let mut desktop = wide(&qualified)?;
    let token = restricted_payload_token(
        &request.host_sid,
        &request.appcontainer_sid,
        &request.writer_sid,
    )?;
    let package = parse_sid(&request.appcontainer_sid)?;
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: package.0,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    seal_current_runner(&request.host_sid, raw(&token))?;
    let executable = wide(&request.argv[0])?;
    let cwd = wide(&request.cwd)?;
    let mut command = Vec::new();
    for (index, argument) in request.argv.iter().enumerate() {
        if index != 0 {
            command.push(b' ' as u16);
        }
        command.extend(quote_arg(OsStr::new(argument)));
    }
    command.push(0);
    if command.len() > 32767 {
        return Err(invalid("Native command line exceeds 32767 UTF-16 units"));
    }
    let handles = [raw(&input), raw(&output), errors.as_raw_handle()];
    // No child-process restriction at any limit: at the smallest one the host's one-process leaf
    // Job refuses every further program (see `FULL_PROCESS_BUDGET`).
    let mut attributes = Attributes::with_capacity(2)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities)?;
    let startup = payload_startup(desktop.as_mut_ptr(), handles, attributes.pointer);
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    if unsafe {
        CreateProcessAsUserW(
            raw(&token),
            executable.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            PAYLOAD_CREATION_FLAGS,
            environment.as_ptr().cast(),
            cwd.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    } == 0
    {
        return Err(native_error("Create suspended native payload"));
    }
    let mut payload = Payload {
        process: unsafe { owned(info.hProcess)? },
        thread: unsafe { owned(info.hThread)? },
        finished: false,
    };
    let payload_token = open_payload_token(raw(&payload.process))?;
    verify_payload_token(raw(&payload_token), raw(&token), &request.writer_sid)?;
    verify_appcontainer_token(
        raw(&payload_token),
        &request.user_sid,
        &request.appcontainer_sid,
        &request.writer_sid,
    )?;
    super::windows_provision::verify_appcontainer_storage(
        raw(&payload_token),
        &request.user_sid,
        &request.appcontainer_sid,
        &temp,
    )
    .map_err(io::Error::other)?;
    let namespace = super::windows_tree_package_namespace::open_for_payload(
        raw(&payload_token),
        &request.appcontainer_sid,
    )
    .map_err(io::Error::other)?;
    let mut member = 0;
    if unsafe { IsProcessInJob(raw(&payload.process), null_mut(), &mut member) } == 0 {
        return Err(native_error("Verify suspended payload Job membership"));
    }
    if member == 0 {
        return Err(invalid("Suspended payload did not inherit a Job"));
    }
    handoff(
        reply,
        ack,
        &Ready::Payload {
            version: 3,
            pid: info.dwProcessId,
            process_handle: raw(&payload.process) as usize as u64,
            thread_handle: raw(&payload.thread) as usize as u64,
            token_handle: raw(&payload_token) as usize as u64,
            namespace_handle: raw(&namespace) as usize as u64,
        },
        2,
    )?;
    // Version 3 acknowledgement means the host resumed this exact thread.
    drop(input);
    drop(output);
    if unsafe { WaitForSingleObject(raw(&payload.process), INFINITE) } != WAIT_OBJECT_0 {
        return Err(native_error("Wait for native payload"));
    }
    payload.finished = true;
    let mut exit = 0;
    if unsafe { GetExitCodeProcess(raw(&payload.process), &mut exit) } == 0 {
        return Err(native_error("Read native payload exit code"));
    }
    Ok(exit as i32)
}

fn run(stderr: &mut Option<File>) -> io::Result<i32> {
    let (prefix, host) = arguments()?;
    *stderr = Some(File::from(open_pipe(
        &prefix,
        "stderr",
        GENERIC_WRITE,
        true,
        host,
    )?));
    verify_host_containment()?;
    let input = open_pipe(&prefix, "stdin", GENERIC_READ, true, host)?;
    let output = open_pipe(&prefix, "stdout", GENERIC_WRITE, true, host)?;
    let control = open_pipe(&prefix, "control", GENERIC_READ, false, host)?;
    let mut reply = File::from(open_pipe(&prefix, "ready", GENERIC_WRITE, false, host)?);
    let mut ack = File::from(open_pipe(&prefix, "ack", GENERIC_READ, false, host)?);
    let request = read_request(control)?;
    execute(
        request,
        input,
        output,
        stderr.as_ref().unwrap(),
        &mut reply,
        &mut ack,
    )
}

pub(super) fn main() -> i32 {
    let mut stderr = None;
    match run(&mut stderr) {
        Ok(code) => code,
        Err(error) => {
            if let Some(mut output) = stderr {
                let _ = writeln!(output, "Native process-tree runner: {error}");
            } else {
                eprintln!("Native process-tree runner: {error}");
            }
            RUNNER_ERROR
        }
    }
}

#[cfg(test)]
mod restricted_token_tests {
    use super::*;
    const TEST_PACKAGE: &str = "S-1-15-2-1-2-3-4-5-6-7";
    const TEST_WRITER: &str = "S-1-5-21-3987231234-3987231235-3987231236-212345";
    #[test]
    fn the_runner_accepts_only_a_working_directory_inside_the_request_workspace() {
        let inside =
            |cwd: &str, workspace: &str| cwd_within_workspace(Path::new(cwd), Path::new(workspace));
        // Inside, equal, deeper, and the host's two spellings of the same drive path.
        for cwd in [
            r"C:\ws",
            r"C:\ws\",
            r"C:\ws\sub",
            r"C:\ws\sub\deep dir",
            r"\\?\C:\ws\sub",
            r"c:\WS\Sub",
        ] {
            assert!(inside(cwd, r"C:\ws"), "{cwd}");
            assert!(inside(cwd, r"\\?\C:\ws"), "{cwd}");
        }
        // Outside: a sibling, the parent, another drive, a name that only starts the same.
        for cwd in [
            r"C:\ws2",
            r"C:\ws2\sub",
            r"C:\wsx",
            r"C:\w",
            r"C:\",
            r"D:\ws",
            r"D:\ws\sub",
            r"\\?\D:\ws",
            r"C:\other\ws",
        ] {
            assert!(!inside(cwd, r"C:\ws"), "{cwd}");
        }
        // Parent components are never resolved: refused wherever they are.
        for cwd in [
            r"C:\ws\..",
            r"C:\ws\..\other",
            r"C:\ws\sub\..\..\x",
            r"C:\ws\..\ws",
        ] {
            assert!(!inside(cwd, r"C:\ws"), "{cwd}");
        }
        assert!(!inside(r"C:\ws", r"C:\ws\.."));
        // Components Win32 would normalise to another name are refused, on either side.
        for cwd in [
            r"C:\ws\sub.",
            r"C:\ws\sub ",
            r"C:\ws\sub\...",
            r"C:\ws\.. ",
            r"C:\ws\. ",
            r"C:\ws\file:stream",
            r"C:\ws\sub::$INDEX_ALLOCATION",
        ] {
            assert!(!inside(cwd, r"C:\ws"), "{cwd}");
        }
        assert!(!inside(r"C:\ws\sub", r"C:\ws\sub."));
        // A legal long name with dots inside, spaces inside or a tilde is fine: only the ends of
        // a component and `:` matter, and the host's canonical path may contain `~`.
        for cwd in [
            r"C:\ws\a.b",
            r"C:\ws\a b",
            r"C:\ws\PROGRA~1",
            r"C:\ws\.hidden",
            r"C:\ws\v1~2\x",
        ] {
            assert!(inside(cwd, r"C:\ws"), "{cwd}");
        }
        // Not a local drive path (UNC, verbatim UNC, relative), or a drive alone: refused.
        for cwd in [r"\\server\share\ws", r"\\?\UNC\server\share\ws", r"ws\sub"] {
            assert!(!inside(cwd, r"C:\ws"), "{cwd}");
        }
        assert!(!inside(r"C:\ws", r"\\server\share\ws"));
        assert!(!inside(r"C:\ws", r"C:\"));
        // A longer workspace does not contain its own parent.
        assert!(!inside(r"C:\ws", r"C:\ws\sub"));
    }

    #[test]
    fn receiver_checks_approved_payload_environment_before_bootstrap() {
        let windows = Path::new(r"C:\Windows");
        let temp = r"C:\private\AC\Temp";
        let mut values: BTreeMap<String, String> = [
            ("SystemRoot", r"C:\Windows"),
            ("WINDIR", r"C:\Windows"),
            ("TEMP", temp),
            ("TMP", temp),
            ("HOME", temp),
            ("USERPROFILE", temp),
            ("PATH", r"C:\Toolchain\bin"),
            ("LIB", r"C:\Toolchain\lib"),
            ("INCLUDE", r"C:\Toolchain\include"),
            ("LIBPATH", r"C:\Toolchain\lib"),
            ("RUSTUP_HOME", r"C:\Toolchain\rust"),
            ("CARGO_HOME", r"C:\private\AC\Temp\cargo"),
            ("CARGO_NET_OFFLINE", "true"),
            ("RUSTC", r"C:\Toolchain\bin\rustc.exe"),
            (
                "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER",
                r"C:\Toolchain\link.exe",
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
        assert_eq!(
            approved_environment_temp(&values, windows).unwrap(),
            Path::new(temp)
        );
        for bad in ["false", "TRUE", "1", "", " true", "true ", "true;"] {
            values.insert("CARGO_NET_OFFLINE".into(), bad.into());
            assert!(
                approved_environment_temp(&values, windows).is_err(),
                "{bad:?}"
            );
        }
        values.remove("CARGO_NET_OFFLINE");
        assert!(approved_environment_temp(&values, windows).is_err());
        values.insert("CARGO_NET_OFFLINE".into(), "true".into());
        for name in [
            "LOCALAPPDATA",
            "RUSTC_WRAPPER",
            "ALL_PROXY",
            "http_proxy",
            "Path",
            "Windir",
        ] {
            values.insert(name.into(), "unapproved".into());
            assert!(
                approved_environment_temp(&values, windows).is_err(),
                "{name}"
            );
            values.remove(name);
        }
        for name in [
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
            "HOME",
            "USERPROFILE",
            "CARGO_HOME",
            "CARGO_NET_OFFLINE",
        ] {
            let expected = values.remove(name).unwrap();
            assert!(
                approved_environment_temp(&values, windows).is_err(),
                "{name}"
            );
            values.insert(name.into(), r"C:\unapproved".into());
            assert!(
                approved_environment_temp(&values, windows).is_err(),
                "{name}"
            );
            values.insert(name.into(), expected);
        }
    }

    #[test]
    fn network_variables_are_accepted_only_as_the_complete_validated_set() {
        let windows = Path::new(r"C:\Windows");
        let temp = r"C:\private\AC\Temp";
        let base: BTreeMap<String, String> = [
            ("SystemRoot", r"C:\Windows"),
            ("WINDIR", r"C:\Windows"),
            ("TEMP", temp),
            ("TMP", temp),
            ("HOME", temp),
            ("USERPROFILE", temp),
            ("CARGO_HOME", r"C:\private\AC\Temp\cargo"),
            ("CARGO_NET_OFFLINE", "true"),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
        approved_environment_temp(&base, windows).unwrap();
        let token = "ab".repeat(32);
        let url = format!("http://run:{token}@127.0.0.1:60081");
        let ca = r"C:\root\toolchains\net\ca-bundle.crt";
        let mut full = base.clone();
        for (k, v) in [
            ("HTTPS_PROXY", url.as_str()),
            ("HTTP_PROXY", url.as_str()),
            ("PIP_PROXY", url.as_str()),
            ("NO_PROXY", ""),
            ("GIT_SSL_CAINFO", ca),
            ("PIP_CERT", ca),
            ("SSL_CERT_FILE", ca),
            ("GIT_CEILING_DIRECTORIES", r"C:\work"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_CONFIG_COUNT", "3"),
            ("GIT_CONFIG_KEY_0", "credential.helper"),
            ("GIT_CONFIG_VALUE_0", ""),
            ("GIT_CONFIG_KEY_1", "http.sslBackend"),
            ("GIT_CONFIG_VALUE_1", "openssl"),
            ("GIT_CONFIG_KEY_2", "http.proxyAuthMethod"),
            ("GIT_CONFIG_VALUE_2", "basic"),
            ("PIP_DISABLE_PIP_VERSION_CHECK", "1"),
        ] {
            full.insert(k.into(), v.into());
        }
        approved_environment_temp(&full, windows).unwrap();
        // The git list is checked against the request's workspace right after.
        super::super::windows_git_env::validate_runner(&full, Path::new(r"C:\work\proj")).unwrap();
        // The empty credential helper is the one allowed empty git value.
        let mut helper = full.clone();
        helper.insert("GIT_CONFIG_VALUE_1".into(), String::new());
        assert!(approved_environment_temp(&helper, windows).is_err());
        // A foreign proxy, a partial set or an empty value elsewhere is refused.
        let mut other = full.clone();
        other.insert(
            "HTTPS_PROXY".into(),
            "http://run:x@evil.example:3128".into(),
        );
        assert!(approved_environment_temp(&other, windows).is_err());
        let mut partial = full.clone();
        partial.remove("PIP_CERT");
        assert!(approved_environment_temp(&partial, windows).is_err());
        let mut lone = base.clone();
        lone.insert("HTTP_PROXY".into(), url.clone());
        assert!(approved_environment_temp(&lone, windows).is_err());
        let mut empty = full.clone();
        empty.insert("PIP_CERT".into(), String::new());
        assert!(approved_environment_temp(&empty, windows).is_err());
    }

    #[test]
    fn bootstrap_rejects_an_identity_different_from_its_primary_token() {
        let error = super::super::windows_provision::verified_runner_local_app_data(
            "S-1-0-0",
            TEST_PACKAGE,
            Path::new(r"C:\private\AC\Temp"),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Dedicated profile token or package identity differs")
        );
    }
    #[test]
    fn native_token_restricts_privileges_and_default_objects() {
        let mut base = null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut base) },
            0
        );
        let base = unsafe { owned(base).unwrap() };
        let user = token_information(raw(&base), TokenUser).unwrap();
        let host_sid = sid_text(unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid }).unwrap();
        let token = restricted_payload_token(&host_sid, TEST_PACKAGE, TEST_WRITER).unwrap();
        verify_restricted_token(raw(&token), TEST_WRITER).unwrap();
        let restricted = token_information(raw(&token), TokenRestrictedSids).unwrap();
        let sids: Vec<_> = token_groups(&restricted)
            .unwrap()
            .iter()
            .map(|entry| sid_text(entry.Sid).unwrap())
            .collect();
        assert_eq!(sids.len(), 2);
        assert!(sids.iter().any(|sid| sid == TEST_WRITER));
        assert!(sids.iter().any(|sid| sid == EVERYONE));
        assert!(!sids.iter().any(|sid| sid.starts_with("S-1-5-5-")));
        let groups = token_information(raw(&token), TokenGroups).unwrap();
        for entry in token_groups(&groups)
            .unwrap()
            .iter()
            .filter(|entry| entry.Attributes & LOGON_ID == LOGON_ID)
        {
            assert_eq!(entry.Attributes & SE_GROUP_ENABLED, 0);
            assert_ne!(entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY, 0);
        }
        let dacl = token_information(raw(&token), TokenDefaultDacl).unwrap();
        let dacl = unsafe { (*dacl.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
        assert!(!dacl.is_null());
        assert_eq!(unsafe { (*dacl).AceCount }, 5);
        let mut writer_grant = false;
        let mut package_grant = false;
        let mut owner_rights = false;
        let mut host_observer = false;
        for index in 0..5 {
            let mut ace = null_mut();
            assert_ne!(unsafe { GetAce(dacl, index, &mut ace) }, 0);
            let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            let sid = sid_text(std::ptr::addr_of!(ace.SidStart).cast_mut().cast()).unwrap();
            if sid == TEST_WRITER {
                assert_eq!(ace.Mask, GENERIC_ALL);
                writer_grant = true;
            }
            if sid == TEST_PACKAGE {
                assert_eq!(ace.Mask, GENERIC_ALL);
                package_grant = true;
            }
            if sid == "S-1-3-4" {
                assert_eq!(ace.Mask, READ_CONTROL);
                owner_rights = true;
            }
            if sid == host_sid && ace.Mask != GENERIC_ALL {
                assert_eq!(ace.Mask, 0x101001);
                host_observer = true;
            }
        }
        assert!(owner_rights && host_observer && package_grant && writer_grant);
    }
    /// Root cause of the earlier `0xC0000142` Cargo failures, reproduced without
    /// provisioning: a write-restricted token whose only restricting SID is a
    /// private writer cannot initialize bcrypt.dll. Adding Everyone fixes it.
    #[test]
    fn native_bcrypt_import_requires_everyone_restricting_sid() {
        // Cargo sets CARGO to the real toolchain executable, which imports bcrypt.dll.
        let cargo = PathBuf::from(env!("CARGO"));
        let mut base = null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                    &mut base,
                )
            },
            0
        );
        let base = unsafe { owned(base).unwrap() };
        let writer = parse_sid(TEST_WRITER).unwrap();
        let everyone = parse_sid(EVERYONE).unwrap();
        // Cargo also imports user32.dll, whose initialization needs desktop
        // access. The default desktop grants the logon SID; the product payload
        // uses a private desktop that grants its writer instead. Keeping the
        // logon SID in both arms isolates the bcrypt.dll device check.
        let groups = token_information(raw(&base), TokenGroups).unwrap();
        let logon = token_groups(&groups)
            .unwrap()
            .iter()
            .find(|entry| entry.Attributes & LOGON_ID == LOGON_ID)
            .expect("interactive test token has a logon SID")
            .Sid;
        let run = |restricting: &[PSID]| -> u32 {
            let sids: Vec<_> = restricting
                .iter()
                .map(|sid| SID_AND_ATTRIBUTES {
                    Sid: *sid,
                    Attributes: 0,
                })
                .collect();
            let mut token = null_mut();
            assert_ne!(
                unsafe {
                    CreateRestrictedToken(
                        raw(&base),
                        0x1 | 0x4 | 0x8,
                        0,
                        null(),
                        0,
                        null(),
                        sids.len() as u32,
                        sids.as_ptr(),
                        &mut token,
                    )
                },
                0,
                "{}",
                io::Error::last_os_error()
            );
            let token = unsafe { owned(token).unwrap() };
            let mut command = quote_arg(cargo.as_os_str());
            command.extend(" --version".encode_utf16());
            command.push(0);
            let mut startup: STARTUPINFOW = unsafe { zeroed() };
            startup.cb = size_of::<STARTUPINFOW>() as u32;
            let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
            assert_ne!(
                unsafe {
                    CreateProcessAsUserW(
                        raw(&token),
                        wide(&cargo).unwrap().as_ptr(),
                        command.as_mut_ptr(),
                        null(),
                        null(),
                        0,
                        DETACHED_PROCESS,
                        null(),
                        null(),
                        &startup,
                        &mut info,
                    )
                },
                0,
                "{}",
                io::Error::last_os_error()
            );
            let mut payload = Payload {
                process: unsafe { owned(info.hProcess).unwrap() },
                thread: unsafe { owned(info.hThread).unwrap() },
                finished: false,
            };
            assert_eq!(
                unsafe { WaitForSingleObject(raw(&payload.process), 60_000) },
                WAIT_OBJECT_0
            );
            payload.finished = true;
            let mut exit = 0;
            assert_ne!(
                unsafe { GetExitCodeProcess(raw(&payload.process), &mut exit) },
                0
            );
            exit
        };
        const STATUS_DLL_INIT_FAILED: u32 = 0xC000_0142;
        assert_eq!(run(&[writer.0, logon]), STATUS_DLL_INIT_FAILED);
        assert_eq!(run(&[writer.0, logon, everyone.0]), 0);
    }

    #[test]
    fn native_same_account_restricted_process_creation() {
        restricted_process_creation(false, 1);
    }

    #[test]
    fn native_sealed_runner_denies_payload_injection() {
        // Seal only a disposable test subprocess: never alter the test suite's
        // process, thread, or primary-token DACLs.
        let fixture = format!(
            "{}::sealed_runner_fixture",
            module_path!().split_once("::").unwrap().1
        );
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &fixture, "--ignored", "--nocapture"])
            .env("WW_SEALED_RUNNER_FIXTURE", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("SEALED_RUNNER_FIXTURE_PASSED"), "{stdout}");
    }

    #[test]
    #[ignore = "Only the disposable native sealing test subprocess invokes this fixture"]
    fn sealed_runner_fixture() {
        assert_eq!(
            std::env::var("WW_SEALED_RUNNER_FIXTURE").as_deref(),
            Ok("1")
        );
        restricted_process_creation(true, 1);
        println!("SEALED_RUNNER_FIXTURE_PASSED");
    }

    #[test]
    fn native_restricted_payload_starts_at_every_limit() {
        for limit in [FULL_PROCESS_BUDGET, 8] {
            restricted_process_creation(false, limit);
        }
    }

    fn restricted_process_creation(seal: bool, process_limit: u64) {
        // This proves the restricted-token API path under the current account,
        // not administrator provisioning or the cross-account launcher path.
        let mut base = null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut base) },
            0
        );
        let base = unsafe { owned(base).unwrap() };
        let user = token_information(raw(&base), TokenUser).unwrap();
        let host = sid_text(unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid }).unwrap();
        let token = restricted_payload_token(&host, TEST_PACKAGE, TEST_WRITER).unwrap();
        if seal {
            let pid = unsafe { GetCurrentProcessId() };
            let tid = unsafe { GetCurrentThreadId() };
            let thread_fixture = || {
                let (send_id, receive_id) = std::sync::mpsc::channel();
                let (finish, receive_finish) = std::sync::mpsc::channel::<()>();
                let thread = std::thread::spawn(move || {
                    send_id.send(unsafe { GetCurrentThreadId() }).unwrap();
                    let _ = receive_finish.recv();
                });
                (receive_id.recv().unwrap(), finish, thread)
            };
            let before = thread_fixture();
            // Positive control proves the original same-account object grants
            // the dangerous access being tested. SYSTEM is the trusted host
            // stand-in, so this fixture's account receives only sandbox rights.
            drop(unsafe {
                owned(OpenProcess(PROCESS_VM_WRITE | PROCESS_DUP_HANDLE, 0, pid)).unwrap()
            });
            drop(unsafe {
                owned(OpenThread(
                    THREAD_SET_CONTEXT | THREAD_IMPERSONATE,
                    0,
                    before.0,
                ))
                .unwrap()
            });
            seal_current_runner("S-1-5-18", raw(&token)).unwrap();
            let after = thread_fixture();
            struct Revert;
            impl Drop for Revert {
                fn drop(&mut self) {
                    assert_ne!(unsafe { RevertToSelf() }, 0);
                }
            }
            assert_ne!(
                unsafe { ImpersonateLoggedOnUser(raw(&token)) },
                0,
                "{}",
                io::Error::last_os_error()
            );
            let revert = Revert;
            for access in [
                PROCESS_VM_WRITE,
                PROCESS_DUP_HANDLE,
                PROCESS_CREATE_THREAD,
                WRITE_DAC,
            ] {
                let denied = unsafe { OpenProcess(access, 0, pid) };
                assert!(
                    denied.is_null(),
                    "Runner process access unexpectedly granted: {access:#x}"
                );
                assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);
            }
            drop(unsafe {
                owned(OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    0,
                    pid,
                ))
                .unwrap()
            });
            for thread in [tid, before.0, after.0] {
                for access in [THREAD_SET_CONTEXT, THREAD_IMPERSONATE, WRITE_DAC] {
                    let denied = unsafe { OpenThread(access, 0, thread) };
                    assert!(
                        denied.is_null(),
                        "Runner thread {thread} access unexpectedly granted: {access:#x}"
                    );
                    assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);
                }
            }
            let mut denied = null_mut();
            assert_eq!(
                unsafe {
                    OpenProcessToken(
                        GetCurrentProcess(),
                        TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
                        &mut denied,
                    )
                },
                0
            );
            assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);
            drop(revert);
            for (_, finish, thread) in [before, after] {
                finish.send(()).unwrap();
                thread.join().unwrap();
            }
        }
        let job = unsafe { owned(CreateJobObjectW(null(), null())).unwrap() };
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = process_limit as u32;
        assert_ne!(
            unsafe {
                SetInformationJobObject(
                    raw(&job),
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            },
            0
        );
        let security = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let nul = unsafe {
            owned(CreateFileW(
                wide("NUL").unwrap().as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &security,
                OPEN_EXISTING,
                0,
                null_mut(),
            ))
            .unwrap()
        };
        let inherited = [raw(&nul)];
        let jobs = [raw(&job)];
        let mut attributes = Attributes::with_capacity(3).unwrap();
        attributes
            .set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &inherited)
            .unwrap();
        attributes
            .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
            .unwrap();
        attributes
            .set(
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                &WIN32K_SYSTEM_CALL_DISABLE,
            )
            .unwrap();
        let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = raw(&nul);
        startup.StartupInfo.hStdOutput = raw(&nul);
        startup.StartupInfo.hStdError = raw(&nul);
        startup.lpAttributeList = attributes.pointer;
        let system_root = std::env::var("SystemRoot").unwrap();
        let exe = Path::new(&system_root).join("System32").join("cmd.exe");
        let mut command = quote_arg(exe.as_os_str());
        command.extend(" /d /c exit 23".encode_utf16());
        command.push(0);
        let env = environment(&BTreeMap::from([(
            "SystemRoot".into(),
            system_root.clone(),
        )]))
        .unwrap();
        let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
        let created = unsafe {
            CreateProcessAsUserW(
                raw(&token),
                wide(&exe).unwrap().as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_SUSPENDED
                    | DETACHED_PROCESS
                    | EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT,
                env.as_ptr().cast(),
                wide(system_root).unwrap().as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        };
        assert_ne!(
            created,
            0,
            "{}",
            native_error("Native restricted CreateProcessAsUserW")
        );
        let mut payload = Payload {
            process: unsafe { owned(info.hProcess).unwrap() },
            thread: unsafe { owned(info.hThread).unwrap() },
            finished: false,
        };
        let payload_token = open_payload_token(raw(&payload.process)).unwrap();
        verify_payload_token(raw(&payload_token), raw(&token), TEST_WRITER).unwrap();
        let mut member = 0;
        assert_ne!(
            unsafe { IsProcessInJob(raw(&payload.process), raw(&job), &mut member) },
            0
        );
        assert_eq!(member, 1);
        assert_eq!(unsafe { ResumeThread(raw(&payload.thread)) }, 1);
        assert_eq!(
            unsafe { WaitForSingleObject(raw(&payload.process), 10_000) },
            WAIT_OBJECT_0
        );
        payload.finished = true;
        let mut exit = 0;
        assert_ne!(
            unsafe { GetExitCodeProcess(raw(&payload.process), &mut exit) },
            0
        );
        assert_eq!(exit, 23);
        // The job's process count can lag a moment behind the exit of its last process
        // (seen under heavy load), so it is polled against a deadline.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        loop {
            assert_ne!(
                unsafe {
                    QueryInformationJobObject(
                        raw(&job),
                        JobObjectBasicAccountingInformation,
                        (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                        size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                        null_mut(),
                    )
                },
                0
            );
            if accounting.ActiveProcesses == 0 || std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(accounting.ActiveProcesses, 0);
    }
}

#[cfg(test)]
mod console_tests {
    use super::*;
    #[test]
    fn payload_creation_flags_give_it_its_own_console() {
        let flags = PAYLOAD_CREATION_FLAGS;
        assert_ne!(flags & CREATE_NEW_CONSOLE, 0);
        assert_eq!(
            flags & DETACHED_PROCESS,
            0,
            "a detached payload has no console"
        );
        assert_eq!(
            flags & CREATE_DEFAULT_ERROR_MODE,
            0,
            "the runner's silent error mode must be inherited, not reset"
        );
        for required in [
            CREATE_SUSPENDED,
            EXTENDED_STARTUPINFO_PRESENT,
            CREATE_UNICODE_ENVIRONMENT,
        ] {
            assert_eq!(flags & required, required);
        }
        // Nothing else: a new flag here is a new launch property that needs review.
        assert_eq!(
            flags,
            CREATE_SUSPENDED
                | CREATE_NEW_CONSOLE
                | EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT
        );
    }
    #[test]
    fn payload_startup_hides_the_console_and_keeps_the_pipes() {
        let mut desktop = wide("station-desktop").unwrap();
        let handles = [1usize as HANDLE, 2usize as HANDLE, 3usize as HANDLE];
        let startup = payload_startup(desktop.as_mut_ptr(), handles, null_mut());
        let info = &startup.StartupInfo;
        assert_eq!(info.cb as usize, size_of::<STARTUPINFOEXW>());
        assert_eq!(
            info.dwFlags,
            STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW,
            "only stdio handles and the hidden-window request"
        );
        assert_eq!(info.wShowWindow, 0, "SW_HIDE");
        assert_eq!(info.hStdInput, handles[0]);
        assert_eq!(info.hStdOutput, handles[1]);
        assert_eq!(info.hStdError, handles[2]);
        assert_eq!(info.lpDesktop, desktop.as_mut_ptr());
    }
    #[test]
    fn process_budget_reserves_one_slot_for_the_console_host() {
        // The minimum is three: runner, payload root and one spare slot at exactly three that the
        // host's one-process leaf Job closes (the console host is a Job member outside the
        // limit's gate).
        assert_eq!(MIN_PROCESS_LIMIT, 3);
        assert_eq!(FULL_PROCESS_BUDGET, MIN_PROCESS_LIMIT);
        assert_eq!(CONSOLE_HOST_PROCESSES, 1);
    }
    /// The console host of a `CREATE_NEW_CONSOLE` process starts inside the creator's Job and
    /// is a full member of it, outside the process limit's gate. Runs hidden, as
    /// the current user, with a private Job; no sandbox, no provisioning.
    #[test]
    fn native_console_host_joins_the_job() {
        let system_root = std::env::var("SystemRoot").unwrap();
        let exe = Path::new(&system_root).join("System32").join("cmd.exe");
        for limit in [MIN_PROCESS_LIMIT - 1, MIN_PROCESS_LIMIT - 2] {
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            limits.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            limits.BasicLimitInformation.ActiveProcessLimit = limit as u32;
            let job = unsafe { owned(CreateJobObjectW(null(), null())).unwrap() };
            assert_ne!(
                unsafe {
                    SetInformationJobObject(
                        raw(&job),
                        JobObjectExtendedLimitInformation,
                        (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                        size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    )
                },
                0
            );
            let jobs = [raw(&job)];
            let mut attributes = Attributes::with_capacity(1).unwrap();
            attributes
                .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
                .unwrap();
            let mut startup = payload_startup(null_mut(), [null_mut(); 3], attributes.pointer);
            startup.StartupInfo.dwFlags = STARTF_USESHOWWINDOW;
            let mut command = quote_arg(exe.as_os_str());
            command.extend(" /d /c exit 23".encode_utf16());
            command.push(0);
            let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
            let created = unsafe {
                CreateProcessW(
                    wide(&exe).unwrap().as_ptr(),
                    command.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    PAYLOAD_CREATION_FLAGS,
                    null(),
                    null(),
                    &startup.StartupInfo,
                    &mut info,
                )
            };
            println!("CONSOLE_HOST_JOB limit={limit} created={created}");
            if created == 0 {
                continue;
            }
            let payload = Payload {
                process: unsafe { owned(info.hProcess).unwrap() },
                thread: unsafe { owned(info.hThread).unwrap() },
                finished: false,
            };
            assert_eq!(unsafe { ResumeThread(raw(&payload.thread)) }, 1);
            assert_eq!(
                unsafe { WaitForSingleObject(raw(&payload.process), 10_000) },
                WAIT_OBJECT_0
            );
            let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
            assert_ne!(
                unsafe {
                    QueryInformationJobObject(
                        raw(&job),
                        JobObjectBasicAccountingInformation,
                        (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                        size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                        null_mut(),
                    )
                },
                0
            );
            println!(
                "CONSOLE_HOST_JOB limit={limit} total_processes={}",
                accounting.TotalProcesses
            );
            // The kernel starts the console host outside the limit's gate (at limit 1 it still
            // joins), so only the guaranteed case is asserted: the host is always a member.
            if limit == MIN_PROCESS_LIMIT - 1 {
                assert_eq!(
                    accounting.TotalProcesses, 2,
                    "payload plus its console host are the Job's processes"
                );
            }
        }
    }
    /// Runs `cmd.exe /d /c <script>` the way the runner starts the payload at the smallest
    /// limit: a hidden `CREATE_NEW_CONSOLE` process, suspended, in an outer Job of limit three
    /// (the Job list attribute), with no child-process restriction, optionally bound to a
    /// one-process leaf Job while suspended. Returns its exit code. Plain user, no sandbox.
    fn run_at_full_budget(script: &str, leaf: bool) -> u32 {
        let new_job = |limit: u32| {
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            limits.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            limits.BasicLimitInformation.ActiveProcessLimit = limit;
            let job = unsafe { owned(CreateJobObjectW(null(), null())).unwrap() };
            assert_ne!(
                unsafe {
                    SetInformationJobObject(
                        raw(&job),
                        JobObjectExtendedLimitInformation,
                        (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                        size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    )
                },
                0
            );
            job
        };
        let outer = new_job(FULL_PROCESS_BUDGET as u32);
        let jobs = [raw(&outer)];
        let mut attributes = Attributes::with_capacity(1).unwrap();
        attributes
            .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
            .unwrap();
        let mut startup = payload_startup(null_mut(), [null_mut(); 3], attributes.pointer);
        startup.StartupInfo.dwFlags = STARTF_USESHOWWINDOW;
        let system_root = std::env::var("SystemRoot").unwrap();
        let exe = Path::new(&system_root).join("System32").join("cmd.exe");
        let mut command = quote_arg(exe.as_os_str());
        command.extend(format!(" /d /c {script}").encode_utf16());
        command.push(0);
        let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
        assert_ne!(
            unsafe {
                CreateProcessW(
                    wide(&exe).unwrap().as_ptr(),
                    command.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    PAYLOAD_CREATION_FLAGS,
                    null(),
                    null(),
                    &startup.StartupInfo,
                    &mut info,
                )
            },
            0,
            "{}",
            io::Error::last_os_error()
        );
        let payload = Payload {
            process: unsafe { owned(info.hProcess).unwrap() },
            thread: unsafe { owned(info.hThread).unwrap() },
            finished: false,
        };
        let leaf_job = leaf.then(|| new_job(1));
        if let Some(leaf_job) = &leaf_job {
            assert_ne!(
                unsafe { AssignProcessToJobObject(raw(leaf_job), raw(&payload.process)) },
                0,
                "{}",
                io::Error::last_os_error()
            );
        }
        assert_eq!(unsafe { ResumeThread(raw(&payload.thread)) }, 1);
        assert_eq!(
            unsafe { WaitForSingleObject(raw(&payload.process), 20_000) },
            WAIT_OBJECT_0
        );
        let mut exit = 0;
        assert_ne!(
            unsafe { GetExitCodeProcess(raw(&payload.process), &mut exit) },
            0
        );
        exit
    }

    /// LT14: with the child-process restriction the payload's own console host could not start
    /// and the payload died with 0xC0000142; without it the payload starts, and the leaf Job
    /// alone refuses every further (non-console) program.
    #[test]
    fn native_full_budget_payload_starts_and_the_leaf_job_refuses_children() {
        let child = r#""%SystemRoot%\System32\whoami.exe" >nul 2>nul && exit 5 || exit 9"#;
        // Both the outer limit of three and the console host are present in every run.
        assert_eq!(run_at_full_budget("exit 23", true), 23);
        // Positive control: the outer Job's gate leaves the spare slot, so the child starts.
        assert_eq!(run_at_full_budget(child, false), 5);
        // The one-process leaf Job refuses the child; the payload itself still runs.
        assert_eq!(run_at_full_budget(child, true), 9);
    }
}
