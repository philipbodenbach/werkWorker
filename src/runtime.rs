//! Narrow filesystem, process, artifact and HTTP capabilities.
use crate::{core::*, policy::relative_path};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use std::process::Stdio;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
#[cfg(target_os = "linux")]
use tokio::io::AsyncWriteExt;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;

#[doc(hidden)]
pub mod attach_notes;
pub(crate) mod net_failure;
pub mod network_notes;
#[cfg(target_os = "macos")]
mod workspace_macos;
#[cfg(windows)]
mod workspace_windows;
#[cfg(target_os = "macos")]
use workspace_macos as native_workspace;
#[cfg(windows)]
use workspace_windows as native_workspace;

#[derive(Clone)]
pub struct Workspace {
    root: Arc<File>,
    // Windows directory handles deny delete sharing. Retaining the full chain
    // prevents ancestor moves while the workspace is allocated.
    _ancestors: Arc<Vec<File>>,
    ancestor_ids: Arc<Vec<String>>,
    persistent_identity: bool,
    execution_identity: String,
    pub path: PathBuf,
    pub identity: String,
}

fn workspace_file_identity(file: &File) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        Ok(format!("{}:{}", metadata.dev(), metadata.ino()))
    }
    #[cfg(windows)]
    {
        workspace_windows::identity(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(WorkerError::new(
            "sandbox_unavailable",
            "No native workspace identity implementation",
        ))
    }
}

/// A live inode ID is safe while held open, but may be recycled after deletion.
/// Only an immutable incarnation may authorize state loaded by a later host.
fn workspace_persistent_identity(file: &File) -> Result<Option<String>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut filesystem) } != 0
            || filesystem.f_type != libc::EXT4_SUPER_MAGIC
        {
            // Only ext4's immutable, nanosecond crtime is supported here.
            // Unknown/coarse filesystems retain live operations, never saved
            // authority. ext2/ext3 share this magic but provide no BTIME below.
            return Ok(None);
        }
        let mut info: libc::statx = unsafe { std::mem::zeroed() };
        // Query the pinned descriptor, never its mutable path. Linux btime is
        // set on creation and cannot be changed by ordinary inode writes or
        // utimensat; ctime/mtime are deliberately excluded.
        let result = unsafe {
            libc::syscall(
                libc::SYS_statx,
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                libc::STATX_INO | libc::STATX_BTIME,
                &mut info,
            )
        };
        if result != 0
            || info.stx_mask & (libc::STATX_INO | libc::STATX_BTIME)
                != libc::STATX_INO | libc::STATX_BTIME
            || info.stx_btime.tv_nsec >= 1_000_000_000
        {
            // Existing pinned file/process operations remain available, but
            // saved authority and recovery cannot rely on a recycled inode.
            return Ok(None);
        }
        let metadata = file.metadata()?;
        if metadata.ino() != info.stx_ino {
            return Err(WorkerError::new(
                "workspace_conflict",
                "Inconsistent workspace inode identity",
            ));
        }
        Ok(Some(format!(
            "linux-v2:{}:{}:{}:{}",
            metadata.dev(),
            info.stx_ino,
            info.stx_btime.tv_sec,
            info.stx_btime.tv_nsec
        )))
    }
    #[cfg(windows)]
    {
        // NTFS's file ID includes its allocation sequence. CreationTime is
        // mutable by the owner and must never become a live lease key.
        workspace_windows::identity(file).map(Some)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = file;
        // getattrlist(2): fid_generation is zero for non-root callers, even
        // for OBJPERMANENTID; CRTIME is writable. Neither inode+birthtime nor
        // public Foundation fileIdentifier proves a durable incarnation.
        Ok(None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = file;
        Ok(None)
    }
}

#[cfg(unix)]
fn workspace_ancestors(root: &File) -> Result<Vec<File>> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let mut current = root.try_clone()?;
    let mut ancestors = Vec::new();
    for _ in 0..256 {
        #[cfg(target_os = "linux")]
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: current remains open, and the fixed parent component is not
        // model input. Ancestors identify lease overlap; they grant no access.
        let fd = unsafe { libc::openat(current.as_raw_fd(), c"..".as_ptr(), flags) };
        if fd < 0 {
            return Err(WorkerError::new(
                "workspace_conflict",
                "Cannot identify workspace ancestors",
            ));
        }
        let parent = unsafe { File::from_raw_fd(fd) };
        if workspace_file_identity(&parent)? == workspace_file_identity(&current)? {
            return Ok(ancestors);
        }
        current = parent.try_clone()?;
        ancestors.push(parent);
    }
    Err(WorkerError::new(
        "workspace_conflict",
        "Workspace ancestry exceeds supported depth",
    ))
}
impl std::fmt::Debug for Workspace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Workspace")
            .field("identity", &self.identity)
            .finish()
    }
}
#[cfg(target_os = "linux")]
fn open_beneath(root: &File, path: &str, flags: i32, mode: u32) -> Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    relative_path(path)?;
    let path =
        std::ffi::CString::new(path).map_err(|_| WorkerError::new("path_denied", "NUL in path"))?;
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    // RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV.
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64,
        mode: mode as u64,
        resolve: 0x08 | 0x04 | 0x01,
    };
    // SAFETY: pointers refer to live NUL-terminated path and kernel ABI struct.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Err(WorkerError::new(
                "not_found",
                "Workspace file or parent directory does not exist",
            ));
        }
        return Err(WorkerError::new(
            "path_denied",
            "Workspace path is unsafe or inaccessible",
        ));
    }
    // SAFETY: successful syscall returns a newly owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

impl Workspace {
    /// Bounded discovery through pinned descriptors; never follow symlinks.
    pub(crate) async fn discover(
        &self,
        path: &str,
        recursive: bool,
        hidden: bool,
    ) -> Result<(Vec<String>, bool)> {
        #[cfg(target_os = "linux")]
        {
            let root = self.root.clone();
            let base = self.path.clone();
            let path = path.to_owned();
            tokio::task::spawn_blocking(move || {
                use std::os::fd::AsRawFd;
                let first = open_beneath(&root, &path, libc::O_RDONLY, 0)?;
                if first.metadata()?.is_file() {
                    return Ok((vec![path], false));
                }
                if !first.metadata()?.is_dir() {
                    return Err(WorkerError::new(
                        "path_denied",
                        "Expected a regular file or directory",
                    ));
                }
                let filter = crate::protected_paths::DiscoveryFilter::new(&base);
                let mut pending = vec![(path, 0)];
                let mut files = Vec::new();
                let mut scanned = 0;
                let mut incomplete = false;
                while let Some((dir, depth)) = pending.pop() {
                    let fd = open_beneath(&root, &dir, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
                    let mut entries = Vec::new();
                    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", fd.as_raw_fd()))? {
                        scanned += 1;
                        if scanned > 20_000 {
                            incomplete = true;
                            break;
                        }
                        let entry = entry?;
                        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                            incomplete = true;
                            continue;
                        };
                        let kind = entry.file_type()?;
                        if kind.is_symlink()
                            || matches!(
                                name.as_str(),
                                ".git" | ".hg" | ".svn" | "node_modules" | "target" | "__pycache__"
                            )
                            || (!hidden && name.starts_with('.'))
                        {
                            continue;
                        }
                        let child = if dir == "." {
                            name.clone()
                        } else {
                            format!("{dir}/{name}")
                        };
                        if filter.hides(&child) {
                            continue;
                        }
                        entries.push((name, child, kind));
                    }
                    entries.sort_by(|a, b| a.0.cmp(&b.0));
                    for (_, child, kind) in entries {
                        if kind.is_file() {
                            files.push(child);
                        } else if recursive && kind.is_dir() {
                            if depth < 32 {
                                pending.push((child, depth + 1));
                            } else {
                                incomplete = true;
                            }
                        }
                    }
                    if scanned > 20_000 {
                        break;
                    }
                }
                files.sort();
                Ok((files, incomplete))
            })
            .await
            .map_err(|_| WorkerError::new("io_error", "Discovery worker failed"))?
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            let root = self.root.clone();
            let base = self.path.clone();
            let ancestors = self._ancestors.clone();
            let path = path.to_owned();
            tokio::task::spawn_blocking(move || {
                let _ancestors = ancestors;
                native_workspace::discover(&root, &base, &path, recursive, hidden)
            })
            .await
            .map_err(|_| WorkerError::new("io_error", "Discovery worker failed"))?
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (path, recursive, hidden);
            Err(WorkerError::new(
                "sandbox_unavailable",
                "Secure discovery requires Linux openat2",
            ))
        }
    }
    /// macOS and Windows: refuse when the object the path really opens lies under a
    /// protected name (case-, normalization- and 8.3-alias-insensitive volumes resolve other
    /// spellings to the stored name, which is the name the matcher must judge).
    pub async fn refuse_if_protected_on_disk(&self, path: &str, write: bool) -> Result<()> {
        #[cfg(any(target_os = "macos", windows))]
        {
            let root = self.root.clone();
            let base = self.path.clone();
            let target = path.to_owned();
            let real = tokio::task::spawn_blocking(move || {
                let real = native_workspace::real_relative(&root, &base, &target)?;
                // The kernel reported this name for the opened object, so it holds no symlink.
                let is_dir = real.as_deref().is_some_and(|real| base.join(real).is_dir());
                Ok::<_, WorkerError>(real.map(|real| (real, is_dir)))
            })
            .await
            .map_err(|_| WorkerError::new("io_error", "Workspace worker failed"))??;
            if let Some((real, is_dir)) = real {
                on_disk_verdict(path, &real, &self.path, write, is_dir)?;
            }
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        let _ = (path, write);
        Ok(())
    }
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            #[cfg(target_os = "macos")]
            let (root, path) = workspace_macos::open_root(&path)?;
            #[cfg(windows)]
            let (root, path, mut ancestors) = workspace_windows::open_root(&path)?;
            #[cfg(not(any(target_os = "macos", windows)))]
            let (root, path) = {
                let path = std::fs::canonicalize(path)?;
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
                }
                let root = opts.open(&path)?;
                (root, path)
            };
            let metadata = root.metadata()?;
            if !metadata.is_dir() {
                return Err(WorkerError::new(
                    "workspace_conflict",
                    "Workspace must be a directory",
                ));
            }
            let live_identity = workspace_file_identity(&root)?;
            let durable_identity = workspace_persistent_identity(&root)?;
            let persistent_identity = durable_identity.is_some();
            let identity = durable_identity
                .unwrap_or_else(|| format!("live-v1:{}:{live_identity}", std::env::consts::OS));
            let execution_identity = if persistent_identity {
                identity.clone()
            } else {
                format!(
                    "allocation-v1:{live_identity}:{}",
                    id("workspace_execution")
                )
            };
            #[cfg(unix)]
            let ancestors = workspace_ancestors(&root)?;
            #[cfg(windows)]
            ancestors.reverse();
            #[cfg(not(any(unix, windows)))]
            let ancestors: Vec<File> = Vec::new();
            let mut ancestor_ids = vec![live_identity];
            for ancestor in &ancestors {
                ancestor_ids.push(workspace_file_identity(ancestor)?);
            }
            Ok(Self {
                root: Arc::new(root),
                _ancestors: Arc::new(ancestors),
                ancestor_ids: Arc::new(ancestor_ids),
                persistent_identity,
                execution_identity,
                path,
                identity,
            })
        })
        .await
        .map_err(|_| WorkerError::new("io_error", "Workspace worker failed"))?
    }
    pub async fn revalidate(&self) -> Result<()> {
        let current = Self::open(&self.path).await?;
        if current.identity != self.identity || current.ancestor_ids != self.ancestor_ids {
            return Err(WorkerError::new(
                "workspace_conflict",
                "Workspace root identity changed",
            ));
        }
        Ok(())
    }
    /// Stable object identities for this root followed by its parents. Paths
    /// may have case/short-name aliases; these IDs are the lease comparison key.
    pub(crate) fn ancestor_identities(&self) -> &[String] {
        &self.ancestor_ids
    }
    /// Immutable directory-object key while this workspace holds its handle.
    pub(crate) fn live_identity(&self) -> &str {
        &self.ancestor_ids[0]
    }
    /// Whether this filesystem exposes an immutable incarnation suitable for
    /// restoring saved authority after all original handles have closed.
    pub fn supports_persistent_identity(&self) -> bool {
        self.persistent_identity
    }
    /// Fail closed before restoring or saving durable workspace permissions.
    pub fn require_persistent_identity(&self) -> Result<()> {
        if self.persistent_identity {
            return Ok(());
        }
        Err(WorkerError::new(
            "workspace_identity_unavailable",
            "This workspace has no trustworthy persistent incarnation; saved permissions and session recovery are unavailable",
        ))
    }
    /// Approval binding. When durable identity is unavailable, new allocations
    /// receive distinct nonces; clones of the same open workspace retain it.
    pub fn execution_identity(&self) -> &str {
        &self.execution_identity
    }
    /// Check a trusted control path by its nearest existing directory object.
    /// The path may be a not-yet-created SQLite or artifact leaf.
    pub(crate) async fn contains_path(&self, candidate: &Path) -> Result<bool> {
        let mut candidate = if candidate.is_absolute() {
            candidate.to_owned()
        } else {
            std::env::current_dir()?.join(candidate)
        };
        loop {
            match tokio::fs::canonicalize(&candidate).await {
                Ok(resolved) => {
                    let directory = if tokio::fs::metadata(&resolved).await?.is_dir() {
                        resolved
                    } else {
                        resolved
                            .parent()
                            .ok_or_else(|| {
                                WorkerError::new("workspace_conflict", "Control path has no parent")
                            })?
                            .to_owned()
                    };
                    let opened = Self::open(directory).await?;
                    return Ok(opened
                        .ancestor_identities()
                        .iter()
                        .any(|id| id == self.live_identity()));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if !candidate.pop() {
                        return Err(WorkerError::new(
                            "workspace_conflict",
                            "Cannot resolve control path ancestry",
                        ));
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    /// Create one directory below a pinned parent, or validate an existing real
    /// directory. This does not create missing parents or follow links.
    pub(crate) async fn create_directory(&self, path: &str) -> Result<()> {
        relative_path(path)?;
        let root = self.root.clone();
        let ancestors = self._ancestors.clone();
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let _ancestors = ancestors;
            #[cfg(any(target_os = "macos", windows))]
            {
                native_workspace::create_directory(&root, &path)
            }
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                let path = Path::new(&path);
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| WorkerError::new("path_denied", "Invalid directory name"))?;
                let parent = open_beneath(
                    &root,
                    &parent.to_string_lossy(),
                    libc::O_RDONLY | libc::O_DIRECTORY,
                    0,
                )?;
                let name_c = std::ffi::CString::new(name)
                    .map_err(|_| WorkerError::new("path_denied", "NUL in directory name"))?;
                let result = unsafe { libc::mkdirat(parent.as_raw_fd(), name_c.as_ptr(), 0o700) };
                if result != 0
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
                {
                    return Err(std::io::Error::last_os_error().into());
                }
                let _created = open_beneath(&parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
                Ok(())
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            {
                let _ = (root, path);
                Err(WorkerError::new(
                    "sandbox_unavailable",
                    "No native directory creation backend",
                ))
            }
        })
        .await
        .map_err(|_| WorkerError::new("io_error", "Directory worker failed"))?
    }
    /// Read a bounded regular file. Callers other than the file tools (project files, hashes of
    /// verification files) accept a file with several names.
    pub async fn read(&self, path: &str, max: usize) -> Result<Vec<u8>> {
        self.read_with(path, max, true).await
    }
    /// [`Self::read`] for the file tools. With `several_names_ok` false, a regular file with more
    /// than one name (st_nlink > 1 of the OPENED descriptor, never of the path) is refused with
    /// `protected_path`: another name of it may be a protected file. Windows judges the link
    /// count itself and refuses every file with several names.
    #[cfg(target_os = "linux")]
    pub async fn read_with(
        &self,
        path: &str,
        max: usize,
        several_names_ok: bool,
    ) -> Result<Vec<u8>> {
        let root = self.root.clone();
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let file = open_beneath(&root, &path, libc::O_RDONLY, 0)?;
            let m = file.metadata()?;
            if !m.is_file() || m.len() > max as u64 {
                return Err(WorkerError::new("file_limit", "Not a regular bounded file"));
            }
            if !several_names_ok && std::os::unix::fs::MetadataExt::nlink(&m) > 1 {
                return Err(crate::protected_paths::several_names_error());
            }
            let mut data = Vec::new();
            file.take(max as u64 + 1).read_to_end(&mut data)?;
            if data.len() > max {
                return Err(WorkerError::new("file_limit", "File grew beyond limit"));
            }
            Ok(data)
        })
        .await
        .map_err(|_| WorkerError::new("io_error", "File worker failed"))?
    }
    #[cfg(target_os = "linux")]
    pub async fn list(&self, path: &str, max: usize) -> Result<Vec<String>> {
        let root = self.root.clone();
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let dir = open_beneath(&root, &path, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                let mut names = Vec::new();
                // /proc/self/fd identifies the pinned descriptor, not a model path.
                for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
                    let entry = entry?;
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with('.') || entry.file_type()?.is_symlink() {
                        continue;
                    }
                    names.push(name);
                    if names.len() > max {
                        return Err(WorkerError::new(
                            "listing_limit",
                            "Directory has too many entries; choose a narrower path",
                        ));
                    }
                }
                names.sort();
                Ok(names)
            }
            #[cfg(not(target_os = "linux"))]
            {
                drop(dir);
                Err(WorkerError::new(
                    "sandbox_unavailable",
                    "Filesystem backend requires Linux",
                ))
            }
        })
        .await
        .map_err(|_| WorkerError::new("io_error", "File worker failed"))?
    }
    /// Atomic replacement in a pinned parent directory. expected=None is create-only.
    #[cfg(target_os = "linux")]
    pub async fn write(&self, path: &str, bytes: Vec<u8>, expected: Option<String>) -> Result<()> {
        relative_path(path)?;
        let root = self.root.clone();
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let p = Path::new(&path);
            let parent = p
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| WorkerError::new("path_denied", "Invalid filename"))?;
            let dir = open_beneath(
                &root,
                &parent.to_string_lossy(),
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
            match (&expected, open_beneath(&dir, name, libc::O_RDONLY, 0)) {
                (Some(expected), Ok(mut old)) => {
                    let meta = old.metadata()?;
                    if !meta.is_file() || meta.len() > 1_048_576 {
                        return Err(WorkerError::new(
                            "write_conflict",
                            "Patch base is not a bounded regular file",
                        ));
                    }
                    let mut content = Vec::new();
                    Read::by_ref(&mut old)
                        .take(1_048_577)
                        .read_to_end(&mut content)?;
                    if hash(content) != *expected {
                        return Err(WorkerError::new(
                            "write_conflict",
                            "File changed since patch preparation",
                        ));
                    }
                }
                (Some(_), Err(_)) => {
                    return Err(WorkerError::new(
                        "write_conflict",
                        "Expected file is missing or inaccessible",
                    ));
                }
                (None, Ok(_)) => {
                    return Err(WorkerError::new(
                        "write_conflict",
                        "Target already exists. Preserve it and use files.edit with the latest observed expected_hash and a unique nonempty old anchor. Use files.write for replacement only if its advertised schema allows expected_hash.",
                    ));
                }
                (None, Err(error)) if error.code == "not_found" => {}
                (None, Err(error)) => return Err(error),
            }
            let temp = format!(".werk-{}.tmp", uuid::Uuid::new_v4());
            let mut file = open_beneath(
                &dir,
                &temp,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )?;
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                let from = std::ffi::CString::new(temp).unwrap();
                struct Temporary<'a> {
                    parent: &'a File,
                    name: &'a std::ffi::CStr,
                    published: bool,
                }
                impl Drop for Temporary<'_> {
                    fn drop(&mut self) {
                        if !self.published {
                            // SAFETY: the borrowed directory and name outlive
                            // this guard, including write/sync error returns.
                            unsafe { libc::unlinkat(self.parent.as_raw_fd(), self.name.as_ptr(), 0) };
                        }
                    }
                }
                let mut temporary = Temporary { parent: &dir, name: &from, published: false };
                file.write_all(&bytes)?;
                file.sync_all()?;
                let to = std::ffi::CString::new(name).unwrap();
                let flags = if expected.is_none() {
                    libc::RENAME_NOREPLACE
                } else {
                    0
                };
                // SAFETY: parent descriptor and path CStrings stay alive during syscall.
                let rc = unsafe {
                    libc::renameat2(
                        dir.as_raw_fd(),
                        from.as_ptr(),
                        dir.as_raw_fd(),
                        to.as_ptr(),
                        flags,
                    )
                };
                if rc != 0 {
                    return Err(WorkerError::new(
                        "write_conflict",
                        "Atomic file replacement failed",
                    ));
                }
                temporary.published = true;
                dir.sync_all()?;
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err(WorkerError::new(
                    "sandbox_unavailable",
                    "Atomic filesystem backend requires Linux",
                ))
            }
        })
        .await
        .map_err(|_| WorkerError::new("io_error", "File worker failed"))?
    }
    #[cfg(any(target_os = "macos", windows))]
    pub async fn read_with(
        &self,
        path: &str,
        max: usize,
        several_names_ok: bool,
    ) -> Result<Vec<u8>> {
        let root = self.root.clone();
        let ancestors = self._ancestors.clone();
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let _ancestors = ancestors;
            native_workspace::read(&root, &path, max, several_names_ok)
        })
        .await
        .map_err(|_| WorkerError::new("io_error", "File worker failed"))?
    }
    #[cfg(any(target_os = "macos", windows))]
    pub async fn list(&self, path: &str, max: usize) -> Result<Vec<String>> {
        let root = self.root.clone();
        let ancestors = self._ancestors.clone();
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let _ancestors = ancestors;
            native_workspace::list(&root, &path, max)
        })
        .await
        .map_err(|_| WorkerError::new("io_error", "File worker failed"))?
    }
    #[cfg(any(target_os = "macos", windows))]
    pub async fn write(&self, path: &str, bytes: Vec<u8>, expected: Option<String>) -> Result<()> {
        let root = self.root.clone();
        let ancestors = self._ancestors.clone();
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let _ancestors = ancestors;
            native_workspace::write(&root, &path, &bytes, expected.as_deref())
        })
        .await
        .map_err(|_| WorkerError::new("io_error", "File worker failed"))?
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    pub async fn read_with(&self, _: &str, _: usize, _: bool) -> Result<Vec<u8>> {
        Err(WorkerError::new(
            "sandbox_unavailable",
            "Secure filesystem tools require Linux openat2",
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    pub async fn list(&self, _: &str, _: usize) -> Result<Vec<String>> {
        Err(WorkerError::new(
            "sandbox_unavailable",
            "Secure filesystem tools require Linux openat2",
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    pub async fn write(&self, _: &str, _: Vec<u8>, _: Option<String>) -> Result<()> {
        Err(WorkerError::new(
            "sandbox_unavailable",
            "Secure filesystem tools require Linux openat2",
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessLimits {
    pub timeout_ms: u64,
    pub memory_bytes: u64,
    pub cpu_seconds: u64,
    pub processes: u64,
    /// Chromium uses a larger bounded thread allowance than command tools.
    pub browser_processes: u64,
    /// Persistent browser sessions retain multiple tabs and browser services.
    pub browser_session_memory_bytes: u64,
    pub browser_session_cpu_seconds: u64,
    pub output_bytes: usize,
}
impl Default for ProcessLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 30_000,
            memory_bytes: 1_073_741_824,
            cpu_seconds: 30,
            processes: 128,
            browser_processes: 512,
            browser_session_memory_bytes: 2_147_483_648,
            browser_session_cpu_seconds: 300,
            output_bytes: 1_048_576,
        }
    }
}
/// Trusted host configuration only; never loaded from workspace preferences.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NativeSandboxConfig {
    /// Explicitly select the fork-denied Seatbelt mode only for workspaces
    /// without hostile external renames. Native paths are not inode mounts.
    pub macos_path_based_workspace: bool,
    /// Accept the inherited system taskgated send right after the native
    /// launcher authenticates it. This exception permits user-space access to
    /// that system service; it does not permit arbitrary inherited Mach ports.
    pub macos_system_task_access: bool,
    /// Opt in to the separately provisioned Windows account/process-tree backend.
    /// Never inferred from workspace files; absent preserves single-process LPAC.
    pub windows_process_tree: Option<WindowsProcessTreeConfig>,
    /// Opt in to the Linux process-tree profile (`bubblewrap-tree`): one systemd user scope
    /// with cgroup v2 limits per job and a read-only toolchain. Never inferred from workspace
    /// files. Skipped when absent so default descriptors and approval hashes stay unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_process_tree: Option<LinuxProcessTreeConfig>,
    /// Opt in to the macOS process-tree profile (`seatbelt-tree`). Never inferred from
    /// workspace files. Skipped when absent so default descriptors and approval hashes stay
    /// unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_process_tree: Option<MacosProcessTreeConfig>,
    /// Opt-in directories the macOS process-tree profile may read and execute from (for
    /// example `/opt/homebrew`), see [`toolchain_dirs`]. Never inferred from workspace files.
    /// Skipped when empty so default descriptors and approval hashes stay unchanged; the
    /// approval descriptor lists the validated canonical list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macos_toolchain_dirs: Vec<PathBuf>,
    /// Hosts approved for the allowlist proxy: the merge of the session policy's `net.proxy`
    /// grants, the process session hosts and the user host list
    /// (`net_proxy::effective_network`), computed by the host per tool call (and once at
    /// startup for the doctor's view); never configuration, so it is neither read from
    /// nor written to JSON. Empty means no network. With hosts in it, a start whose sandbox cannot
    /// serve them fails before the payload (`Sandbox::refuse_unavailable_network`, design 3.8,
    /// D13): it never runs offline instead.
    #[serde(skip)]
    pub net_allowlist: crate::net_proxy::Allowlist,
    /// Where each host of [`Self::net_allowlist`] came from (session policy, this process, user
    /// list), from the same merge pass and set together with it. Display only (the approval
    /// dialog lists the hosts with it); never configuration, so it is neither read from nor
    /// written to JSON, and it is no part of the execution description or any hash.
    #[serde(skip)]
    pub net_allowlist_origins: crate::net_proxy::NetHostOrigins,
    /// The user host list file (`network-hosts.json`, see `net_proxy::user_hosts`) this process
    /// reads for every tool call. `None` means the list is not used. Set by the trusted host,
    /// never configuration.
    #[serde(skip)]
    pub net_user_hosts_file: Option<std::path::PathBuf>,
    /// `net.proxy` grants the host chose for this process only (`--net-allow` and the like);
    /// kept in memory, never stored with a session.
    #[serde(skip)]
    pub net_session_hosts: Vec<crate::policy::CapabilityGrant>,
    /// `--net-off` (design 3.1, D14): this process uses no approved hosts at all. The merged view
    /// ([`crate::net_proxy::effective_hosts_for_process`]) is empty for every host source of the
    /// process, a session policy with `net.proxy` grants included, and the user list is not
    /// read. Process state only: it is an input of that one merge, never written into a
    /// `HostPolicy` and never stored with a session, so a process without the flag gets the
    /// hosts of a reopened session again. Never configuration.
    #[serde(skip)]
    pub net_off: bool,
    /// Why the user host list cannot be used: code `network_hosts_untrusted` (failed a trust
    /// check or cannot be read) or `network_hosts_invalid` (its content is unusable); the
    /// message holds the reason and the path of the file. Set together with `net_allowlist` by
    /// `net_proxy::effective_network` (in `SessionHandle::context_for` for each tool call and
    /// in `main` for the startup view); `None` when the list is fine, missing, or the network
    /// is denied.
    ///
    /// **Enforced (design D12):** while it is set, every tool call that would start a sandboxed
    /// process (process tools, browser tools, the browser broker) fails before the payload
    /// starts, even when the allowlist is empty. The error carries this code and a fixed text
    /// without the path; this field keeps the full message (reason and path), which the user
    /// sees locally at startup. The check lives once in the engine
    /// ([`Sandbox::refuse_unusable_network_hosts`], called from the `prepare` of the process
    /// and browser tools and from every launch of every backend); backends do not read this
    /// field. Tool calls that start no process (file reads and edits) are not affected, and
    /// neither is `doctor`, which probes the sandbox itself.
    #[serde(skip)]
    pub net_setup_error: Option<crate::core::WorkerError>,
    /// Internal; this package's own tests only (the `test-support` feature), unsupported. The
    /// folder of the sandbox review store (macOS and Linux). Production always uses
    /// `Settings::standard()` (`$XDG_STATE_HOME` or `~/.local/state`, then
    /// `werk-worker/sandbox-review`), for the guard and for the project gate alike; a process
    /// that wants another place sets `XDG_STATE_HOME`. Never configuration, so it is neither
    /// read from nor written to JSON, and not part of any descriptor.
    #[cfg(feature = "test-support")]
    #[serde(skip)]
    pub review_store: Option<std::path::PathBuf>,
}

impl NativeSandboxConfig {
    /// The one way a merged view of the network approvals reaches a sandbox: sets
    /// `net_allowlist`, `net_allowlist_origins` and `net_setup_error` together from one
    /// [`crate::net_proxy::EffectiveHosts`]. `SessionHandle::context_for` (every tool call), the
    /// startup view of the CLI flags and the real-sandbox tests all use it, so the three fields
    /// can never be assigned out of step.
    pub fn apply_effective_hosts(&mut self, view: crate::net_proxy::EffectiveHosts) {
        self.net_allowlist = view.allowlist;
        self.net_allowlist_origins = view.origins;
        self.net_setup_error = view.error;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsProcessTreeConfig {
    /// Admin-provisioned manifest; its ACLs and active OS policy are revalidated.
    pub provisioning: PathBuf,
}

/// Trusted host configuration of the macOS process-tree profile (`seatbelt-tree`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacosProcessTreeConfig {
    /// Rust toolchain directory (`bin/cargo`, `bin/rustc`). Validated again at every launch.
    pub toolchain: PathBuf,
    /// The developer directory as `xcode-select -p` prints it.
    pub developer_dir: PathBuf,
    /// The helper executable; default: `ww-macos-tree-supervisor` next to the running binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor: Option<PathBuf>,
}

/// Trusted host configuration of the Linux process-tree profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxProcessTreeConfig {
    /// Rust toolchain directory (`bin/cargo`, `bin/rustc`), mounted read-only at
    /// `/opt/toolchain`. Validated again at every launch.
    pub toolchain: PathBuf,
    /// Test hook: replaces `/run/user/<uid>` to prove the unavailable-session path. Never
    /// read from or written to configuration (a skipped field is also rejected on input).
    #[serde(skip)]
    #[doc(hidden)]
    pub runtime_dir: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
mod linux_net_env;
#[cfg(target_os = "linux")]
mod linux_netns;
#[cfg(target_os = "linux")]
mod linux_review;
#[cfg(target_os = "linux")]
mod linux_seccomp;
#[cfg(target_os = "linux")]
mod linux_tree;
// Real-bubblewrap tests of the single profile's start gate (design 16.3); they run in CI.
#[cfg(all(test, target_os = "linux"))]
mod linux_single_tests;
#[cfg(target_os = "linux")]
pub use linux_tree::{Session as LinuxSession, check_toolchain as check_linux_toolchain};
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod macos_tree;
#[cfg(target_os = "macos")]
mod macos_tree_cli;
#[cfg(target_os = "macos")]
pub use macos_tree_cli::{
    OrphanOutcome as MacosTreeOrphanOutcome, TreeOrphan as MacosTreeOrphan,
    TreeProcess as MacosTreeProcess, TreeProfileCheck as MacosTreeProfileCheck,
    check_tree_profile as check_macos_tree_profile,
    check_tree_profile_scratch as check_macos_tree_profile_scratch,
    list_tree_orphans as list_macos_tree_orphans,
    list_tree_orphans_in as list_macos_tree_orphans_in,
    membership_available as macos_membership_available,
    orphan_blocker as macos_tree_orphan_blocker, remove_tree_orphan as remove_macos_tree_orphan,
    remove_tree_orphan_in as remove_macos_tree_orphan_in, tree_area as macos_tree_area,
    workspace_free as macos_workspace_free, workspace_free_in as macos_workspace_free_in,
};
#[cfg(target_os = "macos")]
mod macos_tree_membership;
#[cfg(target_os = "macos")]
mod macos_tree_profile;
#[cfg(target_os = "macos")]
mod macos_tree_spawn;
#[cfg(target_os = "macos")]
mod macos_tree_supervisor;
#[cfg(target_os = "macos")]
#[doc(hidden)]
pub use macos_tree_supervisor::macos_tree_supervisor_main;
mod git_shape;
#[cfg(all(target_os = "macos", feature = "test-support"))]
#[doc(hidden)]
pub mod macos_tree_test_support;
#[cfg(unix)]
mod payload_env;
// The pure part of the Linux protection mounts; compiled everywhere unix so that it is tested
// on every development machine.
#[cfg(unix)]
mod linux_mounts;
// The namespace init of a Linux run and the waits for its end; the polls are tested everywhere.
#[cfg(unix)]
mod linux_init;
// The launch scan, the review store, the run guard and the post-run check of the macOS and Linux
// sandboxes; the backends and the review commands use them.
#[cfg(unix)]
pub mod launch_scan;
mod redact;
#[cfg(unix)]
pub(crate) mod review_check;
#[cfg(unix)]
pub mod review_guard;
#[cfg(unix)]
pub mod review_ops;
#[cfg(unix)]
pub mod review_render;
#[cfg(unix)]
pub mod review_store;
mod sandbox_contract;
pub use sandbox_contract::AclRestore;
pub mod toolchain_dirs;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub mod windows_audit;
#[cfg(windows)]
mod windows_git_env;
#[cfg(windows)]
mod windows_net_env;
#[cfg(windows)]
mod windows_net_probe;
#[cfg(windows)]
mod windows_net_run;
#[cfg(windows)]
mod windows_process_tree;
#[cfg(windows)]
#[doc(hidden)]
pub mod windows_provision;
#[cfg(windows)]
mod windows_tree_desktop;
#[cfg(windows)]
mod windows_tree_launcher;
#[cfg(windows)]
mod windows_tree_members;
#[cfg(windows)]
mod windows_tree_package_namespace;
#[cfg(windows)]
mod windows_tree_runner;

#[cfg(windows)]
#[doc(hidden)]
pub fn windows_process_tree_runner() -> i32 {
    let first = std::env::args_os().nth(1);
    if first.as_ref().is_some_and(|arg| arg == "--host-launcher") {
        windows_tree_launcher::main()
    } else if first.as_ref().is_some_and(|arg| arg == "--net-probe") {
        // Payload mode of the provisioned network probe: plain TCP checks, one JSON line.
        windows_net_probe::main()
    } else {
        windows_tree_runner::main()
    }
}

#[derive(Debug, Clone)]
pub struct Sandbox {
    pub bubblewrap: PathBuf,
    pub limits: ProcessLimits,
    pub native: NativeSandboxConfig,
}
impl Default for Sandbox {
    fn default() -> Self {
        let system = PathBuf::from("/usr/bin/bwrap");
        let local = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/share")))
            .map(|p| p.join("werk-worker/tools/bubblewrap/usr/bin/bwrap"));
        Self {
            bubblewrap: if system.is_file() {
                system
            } else {
                local.filter(|p| p.is_file()).unwrap_or(system)
            },
            limits: ProcessLimits::default(),
            native: NativeSandboxConfig::default(),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub cancelled: bool,
    pub timed_out: bool,
    /// Backend-observed, content-free facts for the sandbox receipt. Never
    /// serialized into the process result itself.
    #[serde(skip)]
    pub observations: ProcessObservations,
    /// Proxy facts of a run that was offered the network (counts plus local-only host names).
    #[serde(skip)]
    pub network: Option<NetworkObservation>,
    /// Lines of the launch scan of an attached folder ("protected new configuration (repository,
    /// editor or tool settings): <path>"). Folder names can come from the sandbox, so the tool
    /// result carries an opaque note id only (see `attach_notes`).
    #[serde(skip)]
    pub attachment_notes: Vec<String>,
}
impl ProcessOutput {
    /// The local-only notes of a finished sandbox run as tool-result fields: `attach_note`
    /// (launch scan of an attached folder) and `net_note` (hosts the proxy refused). The host
    /// names and folder names come from the sandbox, so only opaque ids of the in-memory stores
    /// are returned;
    /// the local console looks the text up. Used by a foreground run and by a managed job alike.
    pub fn local_notes(&self) -> serde_json::Map<String, Value> {
        let mut notes = serde_json::Map::new();
        if let Some(id) = attach_notes::stash(&self.attachment_notes) {
            notes.insert("attach_note".into(), json!(id));
        }
        if let Some(net) = &self.network
            && let Some(id) = network_notes::stash(&net.denied_hosts)
        {
            notes.insert("net_note".into(), json!(id));
        }
        notes
    }
}
/// What the allowlist proxy saw during one run. Counts feed the content-free receipt. The
/// refused host names are untrusted text from the sandbox: they stay in this process (see
/// `network_notes`; the tool result carries an opaque id only), never in metrics, results or
/// stored sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkObservation {
    pub allowed_connections: u64,
    pub denied_connections: u64,
    /// Distinct denied `host:port` targets (bounded).
    pub denied_hosts: Vec<String>,
    /// Number of approved hosts the run started with.
    pub hosts_approved: u64,
}
/// The totals and local-only host list of a finished proxy as the run's observation; shared by
/// the Windows and the Linux network runs.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn network_observation(handle: &crate::net_proxy::ProxyHandle, hosts: usize) -> NetworkObservation {
    let totals = handle.totals();
    let receipt = handle.receipt();
    NetworkObservation {
        allowed_connections: totals.connections_allowed,
        denied_connections: totals.connections_denied.values().sum(),
        denied_hosts: receipt.denied_hosts.into_iter().map(|d| d.host).collect(),
        hosts_approved: hosts as u64,
    }
}
/// Facts a backend could measure; `None` means unknown, never zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessObservations {
    /// Peak/lifetime process count of the owned job, where measurable.
    pub total_processes: Option<u64>,
    /// `process`, `memory` or `cpu` when the backend observed the limit being hit.
    pub limit: Option<&'static str>,
}
/// The tools that start a sandboxed process or browser and are therefore refused while the
/// user host list is unusable (design 3.8, D12). The engine checks this list before the
/// workspace lease, `prepare` and any approval; `Builtin::prepare` uses it as well.
pub(crate) const NETWORK_GATED_TOOLS: [&str; 4] = [
    "process.run",
    "process.start",
    "browser.check",
    "browser.open",
];
impl Sandbox {
    /// The one enforcement of an unusable user host list (design 3.8, D12): when
    /// [`NativeSandboxConfig::net_setup_error`] is set, no sandboxed process starts. The error
    /// has the **code** of `net_setup_error` and a **fixed text without the path** of the file:
    /// the absolute config path holds the user name, and results that reach the model and the
    /// stored session keep host-side details out. The full message (reason and path) stays in
    /// `net_setup_error` and is shown to the user locally at startup. It holds even when the
    /// allowlist is empty, because a tampered or broken list is a signal, not something to run
    /// offline around.
    ///
    /// Called from every place a sandboxed start passes before any backend code:
    /// - the engine's invocation path, for [`NETWORK_GATED_TOOLS`], once per invocation (also
    ///   when a stored `prepared` is reused after recovery), before the workspace lease,
    ///   `prepare` and any approval, so a request is not shown for a start that would be
    ///   refused;
    /// - the `prepare` of those tools (the guarantee for callers outside the engine);
    /// - `run_observed` (foreground runs, managed jobs, browser runs, all backends),
    ///   `start_managed` (so a `process.start` fails at the call instead of in the job's
    ///   status), the browser-control open action, and the Linux browser broker
    ///   (`browser_command`). Backends never check it.
    ///
    /// A list that breaks while a request is pending is caught by the engine, not here: after
    /// every wait and before the start is announced it computes the network view again
    /// (`SessionHandle::refresh_network_view`) and applies this same rule to it. The checks
    /// above are the guarantee for callers outside the engine.
    pub(crate) fn refuse_unusable_network_hosts(&self) -> Result<()> {
        let Some(error) = &self.native.net_setup_error else {
            return Ok(());
        };
        const WHERE_: &str = "The approved network hosts list (network-hosts.json in the werkworker configuration folder)";
        const THEN: &str = "so no sandboxed process starts until the user fixes or deletes it. `ww sandbox doctor` names the file and the reason.";
        Err(match error.code.as_str() {
            "network_hosts_untrusted" => crate::core::WorkerError::new(
                "network_hosts_untrusted",
                format!("{WHERE_} failed a safety check, {THEN}"),
            ),
            "network_hosts_invalid" => crate::core::WorkerError::new(
                "network_hosts_invalid",
                format!("{WHERE_} cannot be used as written, {THEN}"),
            ),
            // Only the two codes above come from the merge; any other code keeps itself.
            _ => crate::core::WorkerError::new(
                &error.code,
                format!("{WHERE_} cannot be used as written, {THEN}"),
            ),
        })
    }
    /// Whether this sandbox can serve approved hosts, whether or not any exist right now (design
    /// 3.8, D13). `Ok` means a run with hosts can start; the error is the one a start with hosts
    /// would fail with (`network_unavailable` with a reason and a fix, or
    /// `sandbox_network_ca_missing`):
    /// - macOS and Linux process-tree profiles: the CA bundle check the backend itself uses;
    /// - Windows process tree: what the provisioning and the lease say (a lease without a
    ///   provisioning is passed: the backend decides at launch);
    /// - every other profile (the single-process profiles, Windows LPAC): no network support.
    ///
    /// Static facts only. The proxy bind, the listener and the Windows fence probe are checked
    /// by the backend at launch with the same constructor (`net_failure`).
    pub fn network_readiness(&self, lease: Option<&crate::parallel::WorkspaceLease>) -> Result<()> {
        #[cfg(target_os = "macos")]
        if self.native.macos_process_tree.is_some() {
            let _ = lease;
            return macos_tree::ca_readiness();
        }
        #[cfg(target_os = "linux")]
        if self.native.linux_process_tree.is_some() {
            let _ = lease;
            return linux_net_env::ca_readiness();
        }
        #[cfg(windows)]
        if self.native.windows_process_tree.is_some() {
            return windows_process_tree::network_readiness(lease);
        }
        let _ = lease;
        Err(net_failure::unavailable(net_failure::Reason::NoSupport, ""))
    }

    /// The answer of [`Self::network_readiness`] without a lease, for the places that have none
    /// (the startup notice and the hint of `ww sandbox net`): can the sandbox this process uses
    /// serve approved hosts? The same answer on every platform for the same situation. On the
    /// Windows tree it reads the provisioning manifest the way the hint always did (no
    /// admission, no verification); the engine check after the admission stays the authority.
    pub fn network_support(&self) -> Result<()> {
        #[cfg(windows)]
        if self.native.windows_process_tree.is_some() {
            return windows_process_tree::network_support(self);
        }
        self.network_readiness(None)
    }

    /// The failure rule (design 3.8, D13): approved hosts that this sandbox cannot serve fail
    /// the start before the payload. With an empty allowlist this passes and changes nothing.
    /// Never called for a browser run (browsers never use the allowlist) and never for the
    /// doctor's own probe runs, which use a clone without hosts.
    ///
    /// Called at fixed gates, in this order everywhere: the engine (after the lease and the
    /// Windows admission, before `protect_process`, `prepare` and approval, also for a recovered
    /// approval), the `prepare` and `execute` of the process tools, `run_observed` (after the
    /// limits check) and `start_managed`.
    pub(crate) fn refuse_unavailable_network(
        &self,
        lease: Option<&crate::parallel::WorkspaceLease>,
    ) -> Result<()> {
        if self.native.net_allowlist.is_empty() {
            return Ok(());
        }
        self.network_readiness(lease)
    }

    #[cfg(target_os = "linux")]
    /// `scratch` is the doctor's own `werk_doctor_*` folder; it and this probe's
    /// sub-folder in it are removed by the caller on every path.
    async fn linux_probe(&self, scratch: &Path) -> Result<Value> {
        // The probe workspace and its private review store sit side by side in the scratch
        // folder and go away together; the probe runs through the guarded launch path
        // (D-impl-92), so the doctor never touches the review store of the user.
        let dir = scratch.join("process");
        tokio::fs::create_dir(&dir).await?;
        let ws = dir.join("ws");
        tokio::fs::create_dir(&ws).await?;
        let workspace = Workspace::open(&ws).await?;
        let store = dir.join("store");
        if self.native.linux_process_tree.is_some() {
            let result =
                review_guard::with_private_store(store, linux_tree::probe(self, &workspace)).await;
            drop(workspace);
            return result;
        }
        let result = review_guard::with_private_store(
            store,
            self.run(
                &workspace,
                false,
                &["/bin/true".into()],
                ".",
                CancellationToken::new(),
            ),
        )
        .await;
        drop(workspace);
        let output = result?;
        if output.exit_code != Some(0) {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Bubblewrap namespace/mount setup failed",
            ));
        }
        Ok(
            json!({"backend":"bubblewrap","network":"isolated","host_home":false,"root_mount":false,"resource_limits":self.limits}),
        )
    }
    pub async fn run(
        &self,
        workspace: &Workspace,
        writable: bool,
        argv: &[String],
        cwd: &str,
        cancel: CancellationToken,
    ) -> Result<ProcessOutput> {
        self.run_observed(
            workspace, writable, argv, cwd, cancel, None, false, None, None,
        )
        .await
    }
    /// Supply literal input to a single sandboxed command. EOF is delivered
    /// after the bounded input; cancellation and resource limits still apply.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_with_stdin(
        &self,
        workspace: &Workspace,
        writable: bool,
        argv: &[String],
        cwd: &str,
        cancel: CancellationToken,
        stdin: &str,
    ) -> Result<ProcessOutput> {
        if stdin.len() > crate::process_input::STDIN_LIMIT {
            return Err(WorkerError::new(
                "invalid_stdin",
                "Standard input exceeds 32768 bytes; use a workspace script for larger programs",
            ));
        }
        self.run_observed(
            workspace,
            writable,
            argv,
            cwd,
            cancel,
            None,
            false,
            Some(stdin),
            None,
        )
        .await
    }
    /// Dispatch a host-owned invocation while its native supervisor retains the
    /// lease through confirmed cleanup, even if the calling future is dropped.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_managed(
        &self,
        workspace: &Workspace,
        writable: bool,
        argv: &[String],
        cwd: &str,
        cancel: CancellationToken,
        stdin: Option<&str>,
        lease: Option<Arc<crate::parallel::WorkspaceLease>>,
    ) -> Result<ProcessOutput> {
        if stdin.is_some_and(|input| input.len() > crate::process_input::STDIN_LIMIT) {
            return Err(WorkerError::new(
                "invalid_stdin",
                "Standard input exceeds 32768 bytes; use a workspace script for larger programs",
            ));
        }
        self.run_observed(
            workspace, writable, argv, cwd, cancel, None, false, stdin, lease,
        )
        .await
    }
    pub(crate) async fn run_browser(
        &self,
        workspace: &Workspace,
        argv: &[String],
        cancel: CancellationToken,
        script: &str,
    ) -> Result<ProcessOutput> {
        // Bound expensive Chromium launches across main/child engines in this
        // process. Waiting is cancellable and consumes no inference request.
        static BROWSER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _permit = tokio::select! {
            permit = BROWSER.lock() => permit,
            _ = cancel.cancelled() => return Err(WorkerError::new("cancelled", "Browser wait cancelled")),
        };
        self.run_observed(
            workspace,
            false,
            argv,
            ".",
            cancel,
            None,
            true,
            Some(script),
            None,
        )
        .await
    }
    /// Browser broker uses an empty workspace and private network namespace.
    #[cfg(target_os = "linux")]
    pub(crate) async fn browser_command(&self) -> Result<tokio::process::Command> {
        // The broker is a sandboxed start like every other (design D12).
        self.refuse_unusable_network_hosts()?;
        let mut browser = self.clone();
        browser.limits.cpu_seconds = self.limits.browser_session_cpu_seconds;
        browser.command(None, false, &[], ".", true, true).await
    }

    #[cfg(target_os = "linux")]
    async fn command(
        &self,
        workspace: Option<&Workspace>,
        writable: bool,
        argv: &[String],
        cwd: &str,
        browser: bool,
        pipe_stdin: bool,
    ) -> Result<tokio::process::Command> {
        self.build_command(
            workspace, writable, argv, cwd, browser, pipe_stdin, None, None, None,
        )
        .await
    }

    /// The bubblewrap command line. `tree` selects the process-tree profile: the same shared
    /// argument list, started through `systemd-run --scope` with the toolchain and the start
    /// gate added. `mounts` are the protection mounts of the launch plan (design 4.2); they
    /// follow the workspace bind through the `--args` memfd. `single` are the report and start
    /// gate pipes of a guarded single-profile launch: its payload starts through the same
    /// script gate as the tree's (design 16.3).
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    async fn build_command(
        &self,
        workspace: Option<&Workspace>,
        writable: bool,
        argv: &[String],
        cwd: &str,
        browser: bool,
        pipe_stdin: bool,
        tree: Option<&linux_tree::TreePlan>,
        mounts: Option<&linux_review::Mounts>,
        single: Option<&linux_init::SinglePipes>,
    ) -> Result<tokio::process::Command> {
        if !self.bubblewrap.is_absolute() {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Bubblewrap must be a trusted absolute executable path",
            ));
        }
        relative_path(cwd)?;
        if let Some(workspace) = workspace {
            workspace.revalidate().await?;
        }
        let launcher = tokio::fs::canonicalize(&self.bubblewrap)
            .await
            .map_err(|_| {
                WorkerError::new(
                    "sandbox_unavailable",
                    "Configured Bubblewrap launcher is unavailable; no host fallback",
                )
            })?;
        let mut command = if let Some(tree) = tree {
            let mut command = tokio::process::Command::new(tree.program());
            command.args(tree.systemd_args(&self.limits)).arg(&launcher);
            command
        } else {
            tokio::process::Command::new(&launcher)
        };
        command.env_clear();
        if let Some(tree) = tree {
            // The only variable systemd-run needs to find the user bus.
            command.env("XDG_RUNTIME_DIR", tree.runtime_dir());
        }
        command
            .stdin(if pipe_stdin {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command.args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/home",
            "--dir",
            "/run",
        ]);
        use std::os::fd::AsRawFd;
        let workspace_fd = workspace.map(|w| w.root.as_raw_fd());
        if let Some(fd) = workspace_fd {
            command
                .arg(if writable {
                    "--bind-fd"
                } else {
                    "--ro-bind-fd"
                })
                .arg(fd.to_string())
                .arg("/workspace");
        } else {
            command.args(["--dir", "/workspace"]);
        }
        command.args([
            "--chdir",
            &format!("/workspace/{cwd}"),
            "--setenv",
            "PATH",
            if tree.is_some() {
                linux_tree::TREE_PATH
            } else {
                "/usr/bin:/bin"
            },
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "LANG",
            "C.UTF-8",
        ]);
        // No network, or a network that is not for Cargo: make cargo fail at once and clearly.
        if tree.is_none_or(linux_tree::TreePlan::cargo_offline) {
            command.args(["--setenv", "CARGO_NET_OFFLINE", "true"]);
        }
        // Git and hook runners inside the sandbox are kept from running project code through
        // environment entries only (design 4.1 and 4.2), never through the workspace.
        if workspace.is_some() && !browser {
            for (name, value) in payload_env::pairs("/workspace") {
                command.args(["--setenv", name]).arg(value);
            }
        }
        // One `--args` memfd carries everything that must not be on a command line or may hold
        // any byte but NUL: the protection mounts (paths of the workspace) and, in the tree
        // profile, the proxy variables with their token. Bubblewrap reads only one.
        let mut args_bytes: Vec<u8> = mounts.map_or_else(Vec::new, |m| m.args().to_vec());
        if let Some(tree) = tree {
            args_bytes.extend_from_slice(tree.net_args());
        }
        let args_fd: Option<std::os::fd::OwnedFd> = if args_bytes.is_empty() {
            None
        } else {
            Some(
                linux_seccomp::sealed_bytes_memfd(c"ww-args", &args_bytes).map_err(|_| {
                    WorkerError::new("sandbox_unavailable", "Cannot create the argument list")
                })?,
            )
        };
        if let Some(fd) = &args_fd {
            command.arg("--args").arg(fd.as_raw_fd().to_string());
        }
        let mount_fds: Vec<std::os::fd::RawFd> = mounts.map(|m| m.raw_fds()).unwrap_or_default();
        if browser {
            let runtime = crate::browser::runtime_path().ok_or_else(|| {
                WorkerError::new(
                    "browser_unavailable",
                    "Install the WW browser runtime with scripts/install-browser.sh",
                )
            })?;
            command
                .args(["--ro-bind"])
                .arg(runtime)
                .arg("/opt/werk-browser");
            command.args([
                "--ro-bind-try",
                "/etc/fonts",
                "/etc/fonts",
                "--setenv",
                "PYTHONPATH",
                "/opt/werk-browser/python",
                "--setenv",
                "PLAYWRIGHT_BROWSERS_PATH",
                "/opt/werk-browser/browsers",
            ]);
            // Optional private library bundle, installed by the host. No model
            // arguments can choose loader paths or executable directories.
            #[cfg(target_arch = "x86_64")]
            let multiarch = "x86_64-linux-gnu";
            #[cfg(target_arch = "aarch64")]
            let multiarch = "aarch64-linux-gnu";
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            command.args([
                "--setenv", "LD_LIBRARY_PATH",
                &format!("/opt/werk-browser/deps/usr/lib/{multiarch}:/opt/werk-browser/deps/lib/{multiarch}"),
                "--setenv", "XDG_DATA_DIRS", "/opt/werk-browser/deps/usr/share:/usr/share",
                "--setenv", "GIO_EXTRA_MODULES", &format!("/opt/werk-browser/deps/usr/lib/{multiarch}/gio/modules"),
                "--setenv", "GST_PLUGIN_PATH_1_0", &format!("/opt/werk-browser/deps/usr/lib/{multiarch}/gstreamer-1.0"),
            ]);
        }
        if browser && workspace.is_none() {
            for path in crate::browser_control::BROWSER_INSTALL_DIRS {
                if std::path::Path::new(path).is_dir() {
                    command.args(["--ro-bind", path, path]);
                }
            }
        }
        if browser && std::env::var("WERK_WORKER_BROWSER_DEBUG").as_deref() == Ok("1") {
            command.args(["--setenv", "DEBUG", "pw:browser"]);
        }
        let gate_fd = tree
            .and_then(linux_tree::TreePlan::gate_fd)
            .or_else(|| single.and_then(linux_init::SinglePipes::gate_fd));
        let info_fd = tree
            .and_then(linux_tree::TreePlan::info_fd)
            .or_else(|| single.and_then(linux_init::SinglePipes::info_fd));
        if let Some(tree) = tree {
            command.args(tree.bwrap_args());
        }
        if let (Some(info), Some(gate)) = (
            single.and_then(linux_init::SinglePipes::info_fd),
            single.and_then(linux_init::SinglePipes::gate_fd),
        ) {
            // The report names the namespace init. The payload starts as
            // `/bin/sh /opt/ww-gate <argv...>`; the script is read from the gate pipe and
            // stays empty until the host has recorded the stamps of the run (design 16.3).
            command.args([
                "--info-fd".to_owned(),
                info.to_string(),
                "--ro-bind-data".to_owned(),
                gate.to_string(),
                linux_tree::GATE_PATH.to_owned(),
            ]);
        }
        // Every non-browser run gets the seccomp filter: a sealed memfd that bubblewrap loads
        // with `--seccomp`. The closure below owns it, so dropping the command after the
        // spawn closes it in the host.
        let mut seccomp_fd: Option<std::os::fd::OwnedFd> = None;
        if !browser && let Some(program) = linux_seccomp::program() {
            let fd = linux_seccomp::sealed_memfd(&program).map_err(|_| {
                WorkerError::new("sandbox_unavailable", "Cannot create the seccomp filter")
            })?;
            command.arg("--seccomp").arg(fd.as_raw_fd().to_string());
            seccomp_fd = Some(fd);
        }
        command.arg("--");
        if let Some(tree) = tree {
            // The payload starts through the gate script bubblewrap reads from the gate pipe.
            command.args(tree.payload_prefix());
        } else if single.is_some() {
            command.args(["/bin/sh", linux_tree::GATE_PATH]);
        }
        command.args(argv);
        let limits = self.limits.clone();
        // RLIMIT_NPROC is charged to the real host UID, including threads,
        // not to the PID namespace. Reserve a bounded allowance above the
        // current UID baseline. This is a UID-wide ceiling, not a cgroup.
        let process_ceiling = if tree.is_some() {
            0
        } else {
            host_task_baseline().await?.saturating_add(if browser {
                limits.browser_processes
            } else {
                limits.processes
            })
        };
        // The tree profile replaces RLIMIT_NPROC (a UID-wide ceiling) and RLIMIT_AS (virtual
        // size, which breaks rustc/LLVM arenas) with the per-job cgroup limits that the host
        // verifies before the payload starts. CPU, file size, descriptors and core dumps stay
        // per-process limits.
        let tree_profile = tree.is_some();
        let rlimits = if tree_profile {
            vec![
                (libc::RLIMIT_CPU, limits.cpu_seconds),
                (libc::RLIMIT_FSIZE, 1 << 30),
                (libc::RLIMIT_NOFILE, 1024),
                (libc::RLIMIT_CORE, 0),
            ]
        } else {
            vec![
                // Chromium/V8 reserve large *virtual* address arenas.
                // Browser RSS is independently bounded below.
                (
                    libc::RLIMIT_AS,
                    if browser {
                        64 * 1024_u64.pow(4)
                    } else {
                        limits.memory_bytes
                    },
                ),
                (libc::RLIMIT_CPU, limits.cpu_seconds),
                (libc::RLIMIT_NPROC, process_ceiling),
                (libc::RLIMIT_FSIZE, 16 * 1024 * 1024),
                // Firefox's per-tab IPC brokers need more than 128 FDs.
                (libc::RLIMIT_NOFILE, if browser { 1024 } else { 128 }),
                (libc::RLIMIT_CORE, 0),
            ]
        };
        // SAFETY: only async-signal-safe libc calls before exec; no allocation/locks.
        unsafe {
            command.pre_exec(move || {
                // Do not inherit the embedding host's control sockets/pipes.
                // Only the descriptors bwrap needs are passed: the pinned
                // workspace, the seccomp memfd and the --args memfd (both Linux
                // profiles), the pinned protection mounts, and in the tree
                // and single profile also the gate read end and the --info-fd write end.
                // bwrap consumes and closes all of them before exec.
                if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if workspace_fd.is_some_and(|fd| libc::fcntl(fd, libc::F_SETFD, 0) < 0)
                    || gate_fd.is_some_and(|fd| libc::fcntl(fd, libc::F_SETFD, 0) < 0)
                    || info_fd.is_some_and(|fd| libc::fcntl(fd, libc::F_SETFD, 0) < 0)
                    || args_fd
                        .as_ref()
                        .is_some_and(|fd| libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) < 0)
                    || mount_fds
                        .iter()
                        .any(|fd| libc::fcntl(*fd, libc::F_SETFD, 0) < 0)
                    || seccomp_fd
                        .as_ref()
                        .is_some_and(|fd| libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) < 0)
                {
                    return Err(std::io::Error::last_os_error());
                }
                if browser {
                    // Keep software rendering from occupying the host CPU.
                    let mut allowed: libc::cpu_set_t = std::mem::zeroed();
                    let mut bounded: libc::cpu_set_t = std::mem::zeroed();
                    if libc::sched_getaffinity(
                        0,
                        std::mem::size_of::<libc::cpu_set_t>(),
                        &mut allowed,
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    let mut count = 0;
                    for cpu in 0..libc::CPU_SETSIZE as usize {
                        if libc::CPU_ISSET(cpu, &allowed) {
                            libc::CPU_SET(cpu, &mut bounded);
                            count += 1;
                            if count == 2 {
                                break;
                            }
                        }
                    }
                    if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &bounded)
                        != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                for &(resource, value) in &rlimits {
                    let limit = libc::rlimit {
                        rlim_cur: value,
                        rlim_max: value,
                    };
                    if libc::setrlimit(resource, &limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(command)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_observed(
        &self,
        workspace: &Workspace,
        writable: bool,
        argv: &[String],
        cwd: &str,
        cancel: CancellationToken,
        live: Option<Arc<LiveOutput>>,
        browser: bool,
        stdin: Option<&str>,
        lease: Option<Arc<crate::parallel::WorkspaceLease>>,
    ) -> Result<ProcessOutput> {
        let _lease = lease;
        self.refuse_unusable_network_hosts()?;
        #[cfg(not(windows))]
        if self.native.windows_process_tree.is_some() {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "The selected Windows process-tree profile requires native Windows",
            ));
        }
        #[cfg(not(target_os = "linux"))]
        if self.native.linux_process_tree.is_some() {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "The selected Linux process-tree profile requires Linux",
            ));
        }
        #[cfg(not(target_os = "macos"))]
        if self.native.macos_process_tree.is_some() {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "The selected macOS process-tree profile requires macOS",
            ));
        }
        if self.limits.timeout_ms == 0
            || self.limits.memory_bytes == 0
            || self.limits.cpu_seconds == 0
            || self.limits.processes == 0
        {
            return Err(WorkerError::new(
                "invalid_limits",
                "Mandatory process limits must be nonzero",
            ));
        }
        // The failure rule (design 3.8): approved hosts that this sandbox cannot serve fail the
        // start here, for every caller (the doctor's probes use a clone without hosts). Browser
        // runs never use the allowlist.
        if !browser {
            self.refuse_unavailable_network(_lease.as_deref())?;
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            if browser {
                return Err(WorkerError::new(
                    "sandbox_unavailable",
                    "Native process isolation does not provide browser network/proxy isolation",
                ));
            }
            #[cfg(target_os = "macos")]
            {
                if self.native.macos_process_tree.is_some() {
                    return macos_tree::run(
                        self, workspace, writable, argv, cwd, cancel, live, stdin, _lease,
                    )
                    .await;
                }
                return macos::run(self, workspace, writable, argv, cwd, cancel, live, stdin).await;
            }
            #[cfg(windows)]
            {
                if self.native.windows_process_tree.is_some() {
                    return windows_process_tree::run(
                        self, workspace, writable, argv, cwd, cancel, live, stdin, _lease,
                    )
                    .await;
                }
                return windows::run(self, workspace, writable, argv, cwd, cancel, live, stdin)
                    .await;
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (workspace, writable, argv, cwd, cancel, live, browser, stdin);
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Only Linux bubblewrap is supported",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            if cancel.is_cancelled() {
                return Err(WorkerError::new(
                    "cancelled",
                    "Process was cancelled before start",
                ));
            }
            if argv.is_empty()
                || argv.len() > 128
                || argv.iter().any(|a| a.len() > 8192 || a.contains('\0'))
            {
                return Err(WorkerError::new("invalid_argv", "Invalid program/argv"));
            }
            let mut tree_plan = if self.native.linux_process_tree.is_some() {
                if browser {
                    return Err(WorkerError::new(
                        "sandbox_unavailable",
                        "The Linux process-tree profile does not provide browser isolation",
                    ));
                }
                Some(linux_tree::prepare(self, workspace)?)
            } else {
                None
            };
            // The review guard (design P, 4.2 and 13): findings or a pending check refuse the
            // launch here, before anything starts, and every path below ends in the post-run
            // check. That check may block up to the lock wait of the review store; a
            // cancellation therefore waits for it as well (the run is already over by then).
            // The liveness check of earlier runs is inside `begin`: a run counts as live while
            // its run file is locked or while a process it recorded exists, namely bubblewrap
            // and its namespace init (both backends, design 15.1). A dropped future leaves an
            // orphan run file with both stamps, which the next launch settles (15.2): there is
            // no drop guard on Linux.
            let mut reviewed = linux_review::begin(self, workspace, writable).await?;
            // `Waiting` once a path could not confirm that every process of the run is gone.
            let mut ended = linux_review::Ended::Confirmed;
            let result = self
                .run_linux_launched(
                    workspace,
                    writable,
                    argv,
                    cwd,
                    cancel,
                    live,
                    browser,
                    stdin,
                    &mut tree_plan,
                    &mut reviewed,
                    &mut ended,
                )
                .await;
            reviewed.conclude(result, ended).await
        }
    }

    /// The launch of a run that passed the review guard, up to the point where its processes
    /// are gone. `ended` is set to `Waiting` when that cannot be shown.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    async fn run_linux_launched(
        &self,
        workspace: &Workspace,
        writable: bool,
        argv: &[String],
        cwd: &str,
        cancel: CancellationToken,
        live: Option<Arc<LiveOutput>>,
        browser: bool,
        stdin: Option<&str>,
        tree_plan: &mut Option<linux_tree::TreePlan>,
        reviewed: &mut linux_review::Reviewed,
        ended: &mut linux_review::Ended,
    ) -> Result<ProcessOutput> {
        {
            // The single profile holds its payload at the tree's script gate until the stamps
            // of the run are recorded (design 16.3); the tree profile has its own gate.
            let mut single = match tree_plan {
                Some(_) => None,
                None => Some(linux_init::SinglePipes::new().map_err(|_| {
                    WorkerError::new("sandbox_unavailable", "Cannot create the start gate")
                })?),
            };
            let mut command = self
                .build_command(
                    Some(workspace),
                    writable,
                    argv,
                    cwd,
                    browser,
                    stdin.is_some(),
                    tree_plan.as_ref(),
                    Some(&reviewed.mounts),
                    single.as_ref(),
                )
                .await?;
            let mut child = command.spawn().map_err(|_| {
                WorkerError::new(
                    "sandbox_unavailable",
                    "Cannot start bubblewrap; no host fallback",
                )
            })?;
            // The seccomp and argument memfds live in the command's pre-exec closure; the
            // child has its own copies. The same holds for the pinned mount descriptors.
            drop(command);
            reviewed.mounts.release();
            // Only the child keeps the read end of the start gate.
            if let Some(plan) = tree_plan.as_mut() {
                plan.close_child_ends();
            }
            if let Some(pipes) = single.as_mut() {
                pipes.close_child_ends();
            }
            // The stamps of the run, recorded in its run file before the payload can run:
            // bubblewrap, then its namespace init (design 15.1; the init's exit includes the
            // kernel's kill of every process left in the namespace, bubblewrap's does not).
            let mut stamps: Vec<review_store::ProcStamp> = child
                .id()
                .and_then(|pid| review_store::ProcStamp::of(pid as i32))
                .into_iter()
                .collect();
            let mut init: Option<linux_init::InitWatch> = None;
            let run_deadline =
                tokio::time::Instant::now() + Duration::from_millis(self.limits.timeout_ms);
            let started = match single.as_mut() {
                Some(pipes) => {
                    Self::start_single(
                        &mut child,
                        pipes,
                        reviewed,
                        &cancel,
                        run_deadline,
                        &mut init,
                        &mut stamps,
                    )
                    .await
                }
                None => match stamps.first() {
                    // The tree profile has not opened its start gate yet, so no payload ran
                    // unrecorded; its init is recorded at admission, before the gate opens.
                    Some(stamp) => reviewed
                        .record_processes(vec![*stamp])
                        .await
                        .map(|()| SingleStart::Open),
                    None => Err(WorkerError::new(
                        "sandbox_review_store_unusable",
                        "The start time of bubblewrap cannot be read from /proc",
                    )),
                },
            };
            // Every path that does not open the gate ends here (design 16.3): the gate is
            // closed empty first, then bubblewrap and the init are killed and waited for.
            let mut cancelled = false;
            let mut timed_out = false;
            match started {
                Err(error) => {
                    // Without the record the guarantee cannot be given; the payload has not
                    // run. A bubblewrap that has already exited failed its own setup (a
                    // refused uid map, a failed mount): its stderr says why (design 17.3).
                    let exited = single.is_some() && matches!(child.try_wait(), Ok(Some(_)));
                    let error = if exited {
                        let text = linux_init::read_setup_stderr(child.stderr.take()).await;
                        linux_init::setup_failure(error, true, &text)
                    } else {
                        error
                    };
                    // An init that stays is waited for in the background.
                    if !Self::end_unopened(&mut child, single.as_mut(), init.as_ref()).await {
                        *ended = linux_review::Ended::Waiting(linux_init::stamps_gone(stamps));
                    }
                    return Err(error);
                }
                Ok(SingleStart::Open) => {}
                Ok(held) => {
                    cancelled = matches!(held, SingleStart::Cancelled);
                    timed_out = matches!(held, SingleStart::TimedOut);
                    // The normal wait below reports the result of the ended launcher; the
                    // drains reach EOF because the closed gate and the kill ended the init.
                    Self::end_unopened(&mut child, single.as_mut(), init.as_ref()).await;
                }
            }
            let stdout = child.stdout.take().unwrap();
            let mut stderr = child.stderr.take().unwrap();
            // The payload starts only after the host has verified the job scope; any
            // failure here has killed the launcher before it ran anything.
            let tree_scope = match tree_plan.as_mut() {
                Some(plan) => Some(
                    match Self::admit_tree(
                        plan,
                        &mut child,
                        &self.limits,
                        &cancel,
                        &mut stderr,
                        reviewed,
                        &mut stamps,
                    )
                    .await
                    {
                        Ok(scope) => scope,
                        Err(error) => {
                            // The launcher is reaped; only a scope that could not be
                            // confirmed empty leaves the end of the run open.
                            if error.code == "cleanup_failed" {
                                *ended = linux_review::Ended::Waiting(match plan.scope_dir() {
                                    Some(dir) => linux_tree::scope_empty(dir.to_owned()),
                                    None => linux_init::stamps_gone(stamps),
                                });
                            }
                            return Err(error);
                        }
                    },
                ),
                None => None,
            };
            let input = child.stdin.take();
            // Poll input concurrently with process completion and output drains.
            // Dropping this future closes the pipe on exit/timeout/cancellation;
            // a child that never reads cannot leave a detached writer behind.
            let input_task = async move {
                if let Some(mut pipe) = input {
                    let result = pipe.write_all(stdin.unwrap_or_default().as_bytes()).await;
                    drop(pipe);
                    if let Err(error) = result
                        && error.kind() != std::io::ErrorKind::BrokenPipe
                    {
                        return Err(WorkerError::new(
                            "process_io",
                            "Failed to deliver standard input",
                        ));
                    }
                }
                Ok::<(), WorkerError>(())
            };
            tokio::pin!(input_task);
            // The proxy token must never reach a tool result, the session store or the
            // provider, so output is redacted before it is buffered or capped.
            let token = tree_plan.as_ref().and_then(linux_tree::TreePlan::token);
            let mut out_task = tokio::spawn(drain_redacted(
                stdout,
                self.limits.output_bytes,
                live.clone(),
                false,
                run_redactor(token),
            ));
            let mut err_task = tokio::spawn(drain_redacted(
                stderr,
                self.limits.output_bytes,
                live,
                true,
                run_redactor(token),
            ));
            let child_pid = child.id().unwrap_or(0);
            let scope = tree_scope.as_ref();
            // Whether `child.wait()` returned: bubblewrap is gone. The namespace of the single
            // profile is gone only once its init has exited as well.
            let reaped;
            let status = {
                let status_task = async {
                    Ok::<_, WorkerError>(tokio::select! {
                        s = child.wait() => s?,
                        _ = cancel.cancelled() => { cancelled=true; scope.map(linux_tree::TreeScope::kill); init.as_ref().map(linux_init::InitWatch::kill); child.kill().await?; child.wait().await? },
                        _ = tokio::time::sleep(Duration::from_millis(self.limits.timeout_ms)) => { timed_out=true; scope.map(linux_tree::TreeScope::kill); init.as_ref().map(linux_init::InitWatch::kill); child.kill().await?; child.wait().await? },
                        _ = browser_memory_limit(child_pid, self.limits.memory_bytes), if browser => { timed_out=true; init.as_ref().map(linux_init::InitWatch::kill); child.kill().await?; child.wait().await? },
                        _ = linux_tree::TreeScope::sample_loop(scope) => unreachable!(),
                    })
                };
                tokio::pin!(status_task);
                tokio::select! {
                    status = &mut status_task => { reaped = status.is_ok(); status },
                    input_result = &mut input_task => {
                        // A failed input transport is not an application assertion.
                        // Still reap the bounded process and its output tasks.
                        let status = status_task.await;
                        reaped = status.is_ok();
                        input_result.and(status)
                    }
                }
            };
            // The tree profile ends the whole job scope on every path (exit, timeout, cancel,
            // input failure) and waits until it is empty before the lease can be released.
            let teardown = match &tree_scope {
                Some(scope) => scope.teardown().await,
                None => Ok(()),
            };
            // The run is over for the post-run check when the scope is confirmed empty (tree)
            // or when bubblewrap was reaped, the output has ended and the namespace init has
            // exited (single, design 15.1: bubblewrap's own exit proves nothing about the
            // processes left behind). It is decided after the drains (design 16.3), which are
            // bounded after the reap. Otherwise a background task waits for the processes
            // (15.3).
            if status.is_err() || teardown.is_err() {
                *ended = Self::ended_after(
                    tree_scope.as_ref(),
                    reaped,
                    init.as_ref(),
                    teardown.is_ok(),
                    &stamps,
                )
                .await;
            }
            let status = status?;
            teardown?;
            // PID namespace teardown kills all descendants, including detached groups.
            let joined = tokio::time::timeout(linux_init::DRAIN_WAIT, async {
                let out = (&mut out_task).await;
                let err = (&mut err_task).await;
                (out, err)
            })
            .await;
            let (out, err) = match joined {
                Ok((out, err)) => (out, err),
                Err(_) => {
                    out_task.abort();
                    err_task.abort();
                    *ended = match &tree_scope {
                        Some(scope) => linux_review::Ended::Waiting(scope.empty_waiter()),
                        None => linux_review::Ended::Waiting(linux_init::stamps_gone(stamps)),
                    };
                    return Err(WorkerError::new(
                        "cleanup_failed",
                        "The output of the run did not end; the processes of the run are \
                         still being cleaned up",
                    ));
                }
            };
            *ended =
                Self::ended_after(tree_scope.as_ref(), reaped, init.as_ref(), true, &stamps).await;
            let (out, ot) =
                out.map_err(|_| WorkerError::new("process_io", "Output worker failed"))??;
            let (err, et) =
                err.map_err(|_| WorkerError::new("process_io", "Output worker failed"))??;
            Ok(ProcessOutput {
                exit_code: status.code(),
                stdout: String::from_utf8_lossy(&out).into(),
                stderr: String::from_utf8_lossy(&err).into(),
                truncated: ot || et,
                cancelled,
                timed_out,
                observations: tree_scope
                    .as_ref()
                    .map(linux_tree::TreeScope::observations)
                    .unwrap_or_default(),
                network: tree_scope
                    .as_ref()
                    .and_then(linux_tree::TreeScope::network_observation),
                attachment_notes: Vec::new(),
            })
        }
    }

    /// The single profile between the spawn and the payload (design 15.1 and 16.3): read the
    /// namespace init from bubblewrap's report, open a pidfd for it (or fall back to its stamp)
    /// and check that bubblewrap is its parent, record both stamps in the run file, check
    /// `cancel` and the deadline of the run, and only then write the gate script.
    ///
    /// `Ok(Open)`: the script was written. `Ok(other)`: the gate stays shut and the payload has
    /// not run: bubblewrap ended before it started a sandbox, or the run was cancelled or ran
    /// out of time meanwhile. `Err`: the same, with an error. The caller ends every path that
    /// did not open the gate with [`Sandbox::end_unopened`].
    #[cfg(target_os = "linux")]
    async fn start_single(
        child: &mut tokio::process::Child,
        pipes: &mut linux_init::SinglePipes,
        reviewed: &linux_review::Reviewed,
        cancel: &CancellationToken,
        run_deadline: tokio::time::Instant,
        init: &mut Option<linux_init::InitWatch>,
        stamps: &mut Vec<review_store::ProcStamp>,
    ) -> Result<SingleStart> {
        let unusable = |why: &str| WorkerError::new("sandbox_review_store_unusable", why);
        let Some(read) = pipes.take_info() else {
            return Err(unusable("The sandbox report pipe is missing"));
        };
        let mut report = std::fs::File::from(read);
        let bwrap_pid = child.id();
        let deadline = tokio::time::Instant::now() + linux_tree::ADMISSION_TIMEOUT;
        // The bytes read so far stay with the caller: a report that was cut off by an exit or a
        // cancel is completed by `late_report` from them (design 17.2).
        let mut read_so_far = Vec::new();
        let pid = match linux_tree::read_report_from(
            &mut report,
            &mut read_so_far,
            child,
            cancel,
            deadline,
        )
        .await?
        {
            linux_tree::Report::Pid(pid) => pid,
            held @ (linux_tree::Report::Exited | linux_tree::Report::Cancelled) => {
                // A report that arrived after the last poll still names an init to end.
                if let (Some(pid), Some(parent)) =
                    (linux_tree::late_report(&mut report, read_so_far), bwrap_pid)
                {
                    *init = linux_init::InitWatch::open(pid, parent).ok();
                }
                return Ok(if matches!(held, linux_tree::Report::Cancelled) {
                    SingleStart::Cancelled
                } else {
                    SingleStart::Exited
                });
            }
            linux_tree::Report::Incomplete => {
                return Err(unusable("bubblewrap did not report the sandbox process"));
            }
        };
        let Some(bwrap_pid) = bwrap_pid else {
            return Err(unusable("bubblewrap has no process id"));
        };
        // The pidfd first, the stamp after it: the pid cannot have been reused meanwhile. The
        // init of the run is a child of bubblewrap.
        let watch = linux_init::InitWatch::open(pid, bwrap_pid)?;
        let init_stamp = watch.stamp();
        *init = Some(watch);
        if stamps.is_empty() {
            return Err(unusable(
                "The start time of bubblewrap cannot be read from /proc",
            ));
        }
        stamps.push(init_stamp);
        reviewed.record_processes(stamps.clone()).await?;
        // The record may have taken a while (the store lock): a run that was cancelled or is
        // out of time meanwhile never starts its payload.
        if cancel.is_cancelled() {
            return Ok(SingleStart::Cancelled);
        }
        if tokio::time::Instant::now() >= run_deadline {
            return Ok(SingleStart::TimedOut);
        }
        pipes.open_gate().map_err(|_| {
            WorkerError::new(
                "sandbox_unavailable",
                "Cannot release the sandbox; no host fallback",
            )
        })?;
        Ok(SingleStart::Open)
    }

    /// Ends a launch whose gate was not opened (design 16.3), whatever the reason: closes the
    /// gate empty FIRST (so a parked init ends by itself and the output drains can reach EOF),
    /// then kills bubblewrap and the init through its pidfd, and waits for both, bounded.
    /// Whether both are gone. The tree profile has no `pipes` (its gate is closed with its
    /// plan) and no `init` here.
    #[cfg(target_os = "linux")]
    async fn end_unopened(
        child: &mut tokio::process::Child,
        pipes: Option<&mut linux_init::SinglePipes>,
        init: Option<&linux_init::InitWatch>,
    ) -> bool {
        if let Some(pipes) = pipes {
            pipes.close_gate();
        }
        if let Some(init) = init {
            init.kill();
        }
        let killed = child.kill().await.is_ok();
        let init_gone = match init {
            Some(init) => init.wait_gone(linux_init::INIT_WAIT).await,
            None => true,
        };
        killed && init_gone
    }

    /// Whether the end of a run is confirmed for the post-run check (design 15.1 and 15.3):
    /// the tree's scope is empty, or the single profile's bubblewrap was reaped and its init
    /// has exited (bounded). Otherwise the check waits in the background for the stamps.
    #[cfg(target_os = "linux")]
    async fn ended_after(
        tree: Option<&linux_tree::TreeScope>,
        reaped: bool,
        init: Option<&linux_init::InitWatch>,
        teardown_ok: bool,
        stamps: &[review_store::ProcStamp],
    ) -> linux_review::Ended {
        match tree {
            Some(scope) if !teardown_ok => linux_review::Ended::Waiting(scope.empty_waiter()),
            Some(_) => linux_review::Ended::Confirmed,
            None if linux_init::single_confirmed(reaped, init, linux_init::INIT_WAIT).await => {
                linux_review::Ended::Confirmed
            }
            None => linux_review::Ended::Waiting(linux_init::stamps_gone(stamps.to_vec())),
        }
    }

    /// The tree profile's admission with the init recorded before the gate opens (design
    /// 15.1): verify the scope, record the sandbox's pid (checked to live in it), open the
    /// gate. A failure leaves the payload unrun, the launcher reaped and the scope confirmed
    /// empty, or `cleanup_failed`.
    #[cfg(target_os = "linux")]
    async fn admit_tree(
        plan: &mut linux_tree::TreePlan,
        child: &mut tokio::process::Child,
        limits: &ProcessLimits,
        cancel: &CancellationToken,
        stderr: &mut tokio::process::ChildStderr,
        reviewed: &linux_review::Reviewed,
        stamps: &mut Vec<review_store::ProcStamp>,
    ) -> Result<linux_tree::TreeScope> {
        let (mut scope, init_pid) = plan.admit_gated(child, limits, cancel, stderr).await?;
        let recorded = match review_store::ProcStamp::of(init_pid as i32) {
            Some(stamp) => {
                stamps.push(stamp);
                reviewed.record_processes(vec![stamp]).await
            }
            None => Err(WorkerError::new(
                "sandbox_review_store_unusable",
                "The start time of the sandbox process cannot be read from /proc",
            )),
        };
        if let Err(error) = recorded {
            linux_tree::abandon(scope, child).await?;
            return Err(error);
        }
        linux_tree::open_gate(&mut scope, child).await?;
        Ok(scope)
    }
}

/// How the start phase of a single-profile launch ended (design 16.3).
#[cfg(target_os = "linux")]
enum SingleStart {
    /// The gate script was written: the payload starts.
    Open,
    /// Bubblewrap ended before it started a sandbox; the gate stays shut.
    Exited,
    /// The run was cancelled before the gate opened.
    Cancelled,
    /// The run's time was up before the gate opened.
    TimedOut,
}

/// The payload environment of the default Linux profile as its descriptor shows it: the
/// fixed entries of the launch and the shared payload entries (design 4.2).
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_environment_entries() -> Vec<String> {
    let mut entries: Vec<String> = [
        "PATH=/usr/bin:/bin",
        "HOME=/tmp",
        "LANG=C.UTF-8",
        "CARGO_NET_OFFLINE=true",
    ]
    .map(str::to_owned)
    .into();
    entries.extend(payload_env::descriptor_entries());
    entries
}

#[cfg(all(test, unix))]
mod linux_environment_tests {
    use super::linux_environment_entries;

    #[test]
    fn the_descriptor_lists_every_variable_the_default_profile_sets() {
        let entries = linux_environment_entries();
        assert_eq!(
            entries[..4],
            [
                "PATH=/usr/bin:/bin",
                "HOME=/tmp",
                "LANG=C.UTF-8",
                "CARGO_NET_OFFLINE=true"
            ]
        );
        assert!(entries.contains(&"GIT_CONFIG_VALUE_3=<workspace>".to_owned()));
        assert!(entries.contains(&"HUSKY=0".to_owned()));
        assert_eq!(entries.len(), 4 + 11);
    }
}

#[cfg(target_os = "linux")]
async fn host_task_baseline() -> Result<u64> {
    tokio::task::spawn_blocking(|| {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: getuid has no preconditions.
            let uid = unsafe { libc::getuid() };
            let mut count = 0u64;
            for entry in std::fs::read_dir("/proc")? {
                let Ok(entry) = entry else {
                    continue;
                };
                if !entry
                    .file_name()
                    .to_string_lossy()
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                {
                    continue;
                }
                if entry.metadata().is_ok_and(|m| m.uid() == uid)
                    && let Ok(tasks) = std::fs::read_dir(entry.path().join("task"))
                {
                    count = count.saturating_add(tasks.count() as u64);
                }
            }
            if count > 100_000 {
                return Err(WorkerError::new(
                    "resource_limit",
                    "Host UID process baseline exceeds supported bounds",
                ));
            }
            Ok(count.max(1))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(0)
        }
    })
    .await
    .map_err(|_| WorkerError::new("resource_limit", "Unable to count host tasks"))?
}

struct Job {
    run_id: String,
    cancel: CancellationToken,
    output: Arc<Mutex<Option<Result<ProcessOutput>>>>,
    task: Option<tokio::task::JoinHandle<()>>,
    live: Arc<LiveOutput>,
    finished: Arc<tokio::sync::Notify>,
    notified: bool,
    /// Content-free sandbox receipt, set when the job finished.
    receipt: Arc<std::sync::Mutex<Option<Value>>>,
    /// Opaque ids of the local-only notes of the finished job (see `ProcessOutput::local_notes`).
    notes: Arc<std::sync::Mutex<serde_json::Map<String, Value>>>,
}
#[derive(Default)]
struct LogBuffer {
    bytes: Vec<u8>,
    total: usize,
}
#[derive(Default)]
struct LiveOutput {
    stdout: Mutex<LogBuffer>,
    stderr: Mutex<LogBuffer>,
}

#[cfg(any(target_os = "macos", windows))]
async fn drain_live<R: AsyncRead + Unpin>(
    reader: R,
    limit: usize,
    live: Option<Arc<LiveOutput>>,
    stderr: bool,
) -> std::io::Result<(Vec<u8>, bool)> {
    drain_redacted(reader, limit, live, stderr, None).await
}

/// Replacement of the run's secrets before anything else sees the output: the live ring
/// buffer drops from the front and the size cap cuts the end, either of which could leave a
/// recognisable piece of a secret behind if it ran first.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn run_redactor(token: Option<&str>) -> Option<redact::Redactor> {
    use base64::Engine as _;
    let token = token?;
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("run:{token}"));
    Some(redact::Redactor::new(&[token.as_bytes(), basic.as_bytes()]))
}

async fn drain_redacted<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
    live: Option<Arc<LiveOutput>>,
    stderr: bool,
    mut redactor: Option<redact::Redactor>,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut result = Vec::new();
    let mut truncated = false;
    let mut chunk = [0; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        let data: Vec<u8> = match (&mut redactor, n) {
            (Some(redactor), 0) => redactor.finish(),
            (Some(redactor), n) => redactor.push(&chunk[..n]),
            (None, n) => chunk[..n].to_vec(),
        };
        if !data.is_empty() {
            if let Some(live) = &live {
                let mut log = if stderr {
                    live.stderr.lock().await
                } else {
                    live.stdout.lock().await
                };
                log.total += data.len();
                log.bytes.extend_from_slice(&data);
                let excess = log.bytes.len().saturating_sub(65536);
                if excess > 0 {
                    log.bytes.drain(..excess);
                }
            }
            let keep = data.len().min(limit.saturating_sub(result.len()));
            result.extend_from_slice(&data[..keep]);
            truncated |= keep < data.len();
        }
        if n == 0 {
            break;
        }
    }
    Ok((result, truncated))
}

#[cfg(target_os = "linux")]
pub(crate) async fn browser_memory_limit(pid: u32, limit: u64) {
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let rss = tokio::task::spawn_blocking(move || {
            let mut pending = vec![pid];
            let mut seen = std::collections::BTreeSet::new();
            let mut pages = 0_u64;
            while let Some(pid) = pending.pop() {
                if !seen.insert(pid) || seen.len() > 512 {
                    continue;
                }
                if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/statm")) {
                    pages += s
                        .split_whitespace()
                        .nth(1)
                        .and_then(|n| n.parse::<u64>().ok())
                        .unwrap_or(0);
                }
                // Chromium spawns subprocesses from multiple threads. A single
                // /task/<leader>/children would miss those descendants.
                if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
                    for task in tasks.flatten() {
                        if let Ok(s) = std::fs::read_to_string(task.path().join("children")) {
                            pending
                                .extend(s.split_whitespace().filter_map(|n| n.parse::<u32>().ok()));
                        }
                    }
                }
            }
            // Linux supported architectures use a host-provided page size.
            #[cfg(unix)]
            let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
            #[cfg(not(unix))]
            let size = 4096;
            pages.saturating_mul(size)
        })
        .await
        .unwrap_or(u64::MAX);
        if rss > limit {
            return;
        }
    }
}
pub struct ProcessJob {
    pub sandbox: Sandbox,
    pub workspace: Workspace,
    pub writable: bool,
    pub argv: Vec<String>,
    pub cwd: String,
    pub lease: Option<Arc<crate::parallel::WorkspaceLease>>,
    /// Sandbox backend id from the execution description, for the receipt.
    pub backend: Option<String>,
}
type CleanupReceiver = tokio::sync::watch::Receiver<Option<Result<()>>>;

#[derive(Default)]
pub struct JobManager {
    jobs: Mutex<BTreeMap<String, Job>>,
    cleanup_tasks: Arc<Mutex<BTreeMap<String, CleanupReceiver>>>,
    // A failed native cleanup can leave a reaper retaining its workspace lease.
    // Joining the task alone must not turn that uncertainty into success.
    cleanup_failure: Arc<std::sync::Mutex<Option<WorkerError>>>,
}
impl JobManager {
    pub async fn start(
        &self,
        run_id: &str,
        sandbox: Sandbox,
        workspace: Workspace,
        writable: bool,
        argv: Vec<String>,
        cwd: String,
    ) -> Result<String> {
        self.start_managed(
            run_id,
            ProcessJob {
                sandbox,
                workspace,
                writable,
                argv,
                cwd,
                lease: None,
                backend: None,
            },
        )
        .await
    }
    pub async fn start_managed(&self, run_id: &str, job: ProcessJob) -> Result<String> {
        let ProcessJob {
            sandbox,
            workspace,
            writable,
            argv,
            cwd,
            lease,
            backend,
        } = job;
        sandbox.refuse_unusable_network_hosts()?;
        // The failure rule at call time: no job id exists for a start that cannot be served.
        sandbox.refuse_unavailable_network(lease.as_deref())?;
        let cleanup = self.cleanup_tasks.lock().await;
        if cleanup.contains_key(run_id) {
            return Err(WorkerError::new(
                "cleanup_in_progress",
                "This run's previous process jobs are still being reaped",
            ));
        }
        self.verify_cleanup()?;
        let mut jobs = self.jobs.lock().await;
        if jobs.len() >= 16 {
            return Err(WorkerError::new("job_limit", "Too many managed jobs"));
        }
        let job_id = id("job");
        let cancel = CancellationToken::new();
        let child_cancel = cancel.clone();
        let output = Arc::new(Mutex::new(None));
        let sink = output.clone();
        let live = Arc::new(LiveOutput::default());
        let log = live.clone();
        let finished = Arc::new(tokio::sync::Notify::new());
        let wake = finished.clone();
        let cleanup_failure = self.cleanup_failure.clone();
        let receipt = Arc::new(std::sync::Mutex::new(None));
        let receipt_sink = receipt.clone();
        let notes = Arc::new(std::sync::Mutex::new(serde_json::Map::new()));
        let notes_sink = notes.clone();
        let task = tokio::spawn(async move {
            let _lease = lease;
            let started = std::time::Instant::now();
            let result = sandbox
                .run_observed(
                    &workspace,
                    writable,
                    &argv,
                    &cwd,
                    child_cancel,
                    Some(log),
                    false,
                    None,
                    _lease.clone(),
                )
                .await;
            let backend = backend.as_deref().unwrap_or("unknown");
            let elapsed = started.elapsed().as_millis() as u64;
            *receipt_sink.lock().unwrap() = Some(match &result {
                Ok(output) => crate::observability::receipt_for_output(backend, elapsed, output),
                Err(error) => crate::observability::receipt_for_error(backend, elapsed, error),
            });
            if let Ok(output) = &result {
                *notes_sink.lock().unwrap() = output.local_notes();
            }
            if let Err(error) = &result {
                note_cleanup_failure(&cleanup_failure, error);
            }
            // Successful completion releases this owner before notification. A
            // native reaper retains its own lease if cleanup was uncertain.
            drop(_lease);
            *sink.lock().await = Some(result);
            wake.notify_waiters();
        });
        jobs.insert(
            job_id.clone(),
            Job {
                run_id: run_id.into(),
                cancel,
                output,
                task: Some(task),
                live,
                finished,
                notified: false,
                receipt,
                notes,
            },
        );
        drop(cleanup);
        Ok(job_id)
    }
    pub async fn status(&self, run_id: &str, job_id: &str, cancel: bool) -> Result<Value> {
        let jobs = self.jobs.lock().await;
        let job = jobs
            .get(job_id)
            .filter(|j| j.run_id == run_id)
            .ok_or_else(|| WorkerError::new("unknown_job", "Job does not belong to this run"))?;
        if cancel {
            job.cancel.cancel();
        }
        let output = job.output.lock().await;
        let receipt = job.receipt.lock().unwrap().clone();
        let mut status = match output.as_ref() {
            None => json!({"job_id":job_id,"status":"running"}),
            Some(Ok(out)) => json!({"job_id":job_id,"status":"finished","output":out}),
            // The two network codes also carry their message: it is a fixed text written by the
            // host (reason and fix, no host name, no user path), and without it the model
            // would see a bare code for a failure inside the job (design 3.8, M5).
            Some(Err(e)) if net_failure::is_network_failure(&e.code) => {
                json!({"job_id":job_id,"status":"failed","error":e.code,"message":e.message})
            }
            Some(Err(e)) => json!({"job_id":job_id,"status":"failed","error":e.code}),
        };
        if output.is_some()
            && let Some(receipt) = receipt
        {
            status["sandbox_receipt"] = receipt;
            // The local console resolves these ids next to the receipt (denied hosts, launch
            // scan notes); a job's result carries them just like a foreground run's.
            for (key, value) in job.notes.lock().unwrap().iter() {
                status[key] = value.clone();
            }
        }
        Ok(status)
    }
    pub async fn wait(
        &self,
        run_id: &str,
        job_id: &str,
        timeout: u64,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let (finished, output) = {
            let jobs = self.jobs.lock().await;
            let job = jobs
                .get(job_id)
                .filter(|j| j.run_id == run_id)
                .ok_or_else(|| {
                    WorkerError::new("unknown_job", "Job does not belong to this run")
                })?;
            (job.finished.clone(), job.output.clone())
        };
        let wake = finished.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        if output.lock().await.is_none() {
            tokio::select! { _ = &mut wake => {}, _ = tokio::time::sleep(Duration::from_millis(timeout.min(30000))) => {}, _ = cancel.cancelled() => return Err(WorkerError::new("cancelled","Job wait cancelled")) }
        }
        let mut status = self.status(run_id, job_id, false).await?;
        if let Some(output) = status.get_mut("output").and_then(Value::as_object_mut) {
            output.remove("stdout");
            output.remove("stderr");
            output.insert(
                "hint".into(),
                json!("Use process.log for bounded stdout/stderr pages"),
            );
        }
        Ok(status)
    }
    pub async fn log(
        &self,
        run_id: &str,
        job_id: &str,
        stream: &str,
        offset: Option<usize>,
        length: usize,
    ) -> Result<Value> {
        let live = {
            let jobs = self.jobs.lock().await;
            jobs.get(job_id)
                .filter(|j| j.run_id == run_id)
                .map(|j| j.live.clone())
                .ok_or_else(|| WorkerError::new("unknown_job", "Job does not belong to this run"))?
        };
        let log = if stream == "stderr" {
            live.stderr.lock().await
        } else {
            live.stdout.lock().await
        };
        let dropped = log.total - log.bytes.len();
        let mut start = offset
            .unwrap_or(log.total.saturating_sub(length.min(4096)))
            .clamp(dropped, log.total)
            - dropped;
        while start < log.bytes.len() && log.bytes[start] & 0xc0 == 0x80 {
            start += 1;
        }
        let mut end = (start + length.min(4096)).min(log.bytes.len());
        if let Err(e) = std::str::from_utf8(&log.bytes[start..end])
            && e.error_len().is_none()
        {
            end = start + e.valid_up_to();
            // A tiny page must advance over one complete UTF-8 scalar.
            if end == start {
                end = (start + 1).min(log.bytes.len());
                while end < log.bytes.len() && log.bytes[end] & 0xc0 == 0x80 {
                    end += 1;
                }
            }
        }
        Ok(
            json!({"job_id":job_id,"stream":stream,"offset":start+dropped,"next_offset":end+dropped,"total_bytes":log.total,"dropped_before":dropped,"text":String::from_utf8_lossy(&log.bytes[start..end])}),
        )
    }
    pub(crate) async fn completed(&self, run_id: &str) -> Vec<Value> {
        let mut jobs = self.jobs.lock().await;
        let mut events = Vec::new();
        for (id, job) in jobs
            .iter_mut()
            .filter(|(_, j)| j.run_id == run_id && !j.notified)
        {
            let output = job.output.lock().await;
            if let Some(out) = &*output {
                events.push(match out {Ok(out)=>json!({"job_id":id,"exit_code":out.exit_code,"cancelled":out.cancelled,"timed_out":out.timed_out}),Err(e)=>json!({"job_id":id,"error":e.code})});
                job.notified = true;
            }
        }
        events
    }
    pub(crate) async fn running(&self, run_id: &str) -> Vec<String> {
        let jobs = self.jobs.lock().await;
        let mut ids = Vec::new();
        for (id, job) in jobs.iter().filter(|(_, j)| j.run_id == run_id) {
            if job.output.lock().await.is_none() {
                ids.push(id.clone());
            }
        }
        ids
    }
    pub async fn cleanup(&self, run_id: &str) -> Result<()> {
        let mut pending = self.cleanup_tasks.lock().await;
        let mut completion = if let Some(existing) = pending.get(run_id) {
            existing.clone()
        } else {
            let mut jobs = self.jobs.lock().await;
            let ids: Vec<_> = jobs
                .iter()
                .filter(|(_, j)| j.run_id == run_id)
                .map(|(id, _)| id.clone())
                .collect();
            let mut removed = Vec::new();
            for id in ids {
                if let Some(mut job) = jobs.remove(&id) {
                    job.cancel.cancel();
                    if let Some(task) = job.task.take() {
                        removed.push(task);
                    }
                }
            }
            drop(jobs);
            let (sender, receiver) = tokio::sync::watch::channel(None);
            pending.insert(run_id.into(), receiver.clone());
            let cleanup_tasks = self.cleanup_tasks.clone();
            let cleanup_failure = self.cleanup_failure.clone();
            let run_id = run_id.to_owned();
            // The drain owns every removed task even if all callers drop their
            // cleanup futures. Concurrent callers observe the same completion.
            tokio::spawn(async move {
                for task in removed {
                    if task.await.is_err() {
                        cleanup_failure.lock().unwrap().get_or_insert_with(|| {
                            WorkerError::new("cleanup_failed", "Job cleanup task failed")
                        });
                    }
                }
                let result = match cleanup_failure.lock().unwrap().as_ref() {
                    Some(error) => Err(error.clone()),
                    None => Ok(()),
                };
                cleanup_tasks.lock().await.remove(&run_id);
                sender.send_replace(Some(result));
            });
            receiver
        };
        drop(pending);
        loop {
            if let Some(result) = completion.borrow_and_update().clone() {
                return result;
            }
            if completion.changed().await.is_err() {
                let error = WorkerError::new("cleanup_failed", "Process cleanup supervisor failed");
                self.record_cleanup_failure(&error);
                return Err(error);
            }
        }
    }

    pub(crate) async fn cleanup_all(&self) -> Result<()> {
        let pending = self.cleanup_tasks.lock().await;
        let mut runs: std::collections::BTreeSet<String> = pending.keys().cloned().collect();
        runs.extend(
            self.jobs
                .lock()
                .await
                .values()
                .map(|job| job.run_id.clone()),
        );
        drop(pending);
        for run_id in runs {
            // Always drain the other runs, including after an actor has panicked.
            if let Err(error) = self.cleanup(&run_id).await {
                self.record_cleanup_failure(&error);
            }
        }
        self.verify_cleanup()
    }

    pub(crate) fn verify_cleanup(&self) -> Result<()> {
        match self.cleanup_failure.lock().unwrap().as_ref() {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    pub(crate) fn record_cleanup_failure(&self, error: &WorkerError) {
        note_cleanup_failure(&self.cleanup_failure, error);
    }
}

/// Keep the first cleanup failure; the first one also raises the telemetry
/// gauge of unresolved native cleanups (the failure state is sticky).
fn note_cleanup_failure(slot: &std::sync::Mutex<Option<WorkerError>>, error: &WorkerError) {
    if error.code != "cleanup_failed" {
        return;
    }
    let mut slot = slot.lock().unwrap();
    if slot.is_none() {
        *slot = Some(error.clone());
        crate::observability::global().add_cleanup_pending();
    }
}

/// Judge the on-disk (`real`) workspace-relative name of a target that was requested as
/// `requested`. Refused names are refused. A name that needs a one-time approval for the
/// access (auto-run names for writes, secrets for reads and writes) while the requested spelling
/// does not cannot be asked about any more at execution time, so the access is refused.
/// `real_is_dir` is true when the object on disk is a directory, which is never a secret.
// Called by the macOS and Windows file tools; Linux resolves paths with `openat2` instead.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub(crate) fn on_disk_verdict(
    requested: &str,
    real: &str,
    root: &Path,
    write: bool,
    real_is_dir: bool,
) -> Result<()> {
    use crate::protected_paths::{access_in_workspace, protected_on_disk};
    crate::protected_paths::refuse_hard(real, root, write)?;
    let real_level = protected_on_disk(real, cfg!(windows), real_is_dir)
        .map_or(crate::protected_paths::Access::Free, |p| p.access(write));
    if real_level > access_in_workspace(requested, root, write) {
        return Err(crate::protected_paths::protected_error());
    }
    Ok(())
}

#[cfg(test)]
mod linux_tree_config_tests {
    use super::*;

    #[test]
    fn default_native_configuration_serializes_exactly_as_before() {
        // The whole struct is part of the approval hash: with the profile off the JSON must be
        // byte-identical to the one produced before the field existed.
        let text = serde_json::to_string(&NativeSandboxConfig::default()).unwrap();
        assert_eq!(
            text,
            r#"{"macos_path_based_workspace":false,"macos_system_task_access":false,"windows_process_tree":null}"#
        );
        assert!(!text.contains("linux_process_tree"));
    }

    #[test]
    fn the_profile_round_trips_and_rejects_unknown_or_injected_fields() {
        let config: NativeSandboxConfig = serde_json::from_str(
            r#"{"linux_process_tree":{"toolchain":"/home/u/.rustup/toolchains/stable"}}"#,
        )
        .unwrap();
        let tree = config.linux_process_tree.as_ref().unwrap();
        assert_eq!(
            tree.toolchain,
            Path::new("/home/u/.rustup/toolchains/stable")
        );
        assert_eq!(tree.runtime_dir, None);
        let text = serde_json::to_string(&config).unwrap();
        assert!(
            text.contains(
                r#""linux_process_tree":{"toolchain":"/home/u/.rustup/toolchains/stable"}"#
            )
        );
        for bad in [
            r#"{"linux_process_tree":{"toolchain":"/x","extra":1}}"#,
            // The test hook is never accepted from configuration.
            r#"{"linux_process_tree":{"toolchain":"/x","runtime_dir":"/tmp"}}"#,
            r#"{"linux_process_tree":{}}"#,
        ] {
            assert!(
                serde_json::from_str::<NativeSandboxConfig>(bad).is_err(),
                "{bad}"
            );
        }
    }
}

/// The output path of the Linux tree profile: the run's proxy token is redacted before the live
/// buffer and the size cap see the bytes. (Gated to the platforms that have `run_redactor`, so
/// it also compiles and runs on the macOS development host.)
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tree_redaction_wiring_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn the_token_is_redacted_in_final_and_live_output_even_split_and_capped() {
        let token = "t0k3n".repeat(10);
        let (mut writer, reader) = tokio::io::duplex(16);
        let live = Arc::new(LiveOutput::default());
        let task = tokio::spawn(drain_redacted(
            reader,
            // Small cap: a cap applied before the redaction would cut the token in half.
            30,
            Some(live.clone()),
            true,
            run_redactor(Some(&token)),
        ));
        let (first, second) = token.split_at(23);
        writer
            .write_all(format!("x {first}").as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();
        writer
            .write_all(format!("{second} y").as_bytes())
            .await
            .unwrap();
        drop(writer);
        let (bytes, _) = task.await.unwrap().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            !text.contains(&token) && text.starts_with("x <redacted>"),
            "{text}"
        );
        let log = live.stderr.lock().await;
        assert!(!String::from_utf8_lossy(&log.bytes).contains(&token));
    }

    /// The Linux call site hands the plan's token to both drains; this guards the wiring
    /// itself, which a platform-independent test of `drain_redacted` cannot see.
    #[test]
    fn the_linux_tree_path_passes_the_plan_token_to_both_drains() {
        // Only the production code above this module counts (the literals below would too).
        let source = include_str!("runtime.rs");
        let source = source
            .split("mod tree_redaction_wiring_tests {")
            .next()
            .unwrap();
        assert!(source.contains("tree_plan.as_ref().and_then(linux_tree::TreePlan::token)"));
        assert_eq!(
            source.matches("run_redactor(token),").count(),
            2,
            "stdout and stderr both redact"
        );
    }
}

#[cfg(test)]
mod body_capacity_tests {
    use super::body_capacity;

    #[test]
    fn a_known_length_is_reserved_once_but_never_beyond_the_limit() {
        assert_eq!(body_capacity(None, 1024), 0);
        assert_eq!(body_capacity(Some(0), 1024), 0);
        assert_eq!(body_capacity(Some(300), 1024), 300);
        assert_eq!(body_capacity(Some(1024), 1024), 1024);
        assert_eq!(body_capacity(Some(u64::MAX), 1024), 1024);
    }
}

#[cfg(test)]
mod job_cleanup_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn failed_cleanup_still_drains_other_tasks_and_remains_an_error() {
        let manager = JobManager::default();
        let drained = Arc::new(AtomicBool::new(false));
        let marker = drained.clone();
        let failing = tokio::spawn(async { panic!("synthetic backend task failure") });
        let finishing = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            marker.store(true, Ordering::Release);
        });
        for (id, task) in [("a-failure", failing), ("b-drain", finishing)] {
            manager.jobs.lock().await.insert(
                id.into(),
                Job {
                    run_id: "run".into(),
                    cancel: CancellationToken::new(),
                    output: Arc::new(Mutex::new(None)),
                    task: Some(task),
                    live: Arc::new(LiveOutput::default()),
                    finished: Arc::new(tokio::sync::Notify::new()),
                    notified: false,
                    receipt: Default::default(),
                    notes: Default::default(),
                },
            );
        }
        assert_eq!(
            manager.cleanup("run").await.unwrap_err().code,
            "cleanup_failed"
        );
        assert!(drained.load(Ordering::Acquire));
        assert_eq!(
            manager.cleanup("run").await.unwrap_err().code,
            "cleanup_failed"
        );
    }

    #[test]
    fn foreground_cleanup_uncertainty_is_retained_for_engine_shutdown() {
        let manager = JobManager::default();
        manager.record_cleanup_failure(&WorkerError::new("invalid_argv", "no process launched"));
        manager.verify_cleanup().unwrap();
        manager.record_cleanup_failure(&WorkerError::new("cleanup_failed", "Job query failed"));
        manager.record_cleanup_failure(&WorkerError::new("invalid_argv", "later failure"));
        let error = manager.verify_cleanup().unwrap_err();
        assert_eq!(error.code, "cleanup_failed");
        assert_eq!(error.message, "Job query failed");
    }

    fn output_with_local_notes() -> ProcessOutput {
        ProcessOutput {
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            cancelled: false,
            timed_out: false,
            observations: ProcessObservations::default(),
            network: Some(NetworkObservation {
                allowed_connections: 1,
                denied_connections: 1,
                denied_hosts: vec!["other.example:443".into()],
                hosts_approved: 1,
            }),
            attachment_notes: vec!["protected new repository metadata: C:/p/sub/.git".into()],
        }
    }

    #[test]
    fn local_notes_are_opaque_ids_that_resolve_in_the_local_stores() {
        let notes = output_with_local_notes().local_notes();
        let hosts = network_notes::lookup(notes["net_note"].as_str().unwrap()).unwrap();
        assert_eq!(hosts[0].text, "other.example:443");
        let lines = attach_notes::lookup(notes["attach_note"].as_str().unwrap()).unwrap();
        assert!(lines[0].starts_with("protected new repository metadata:"));
        // Nothing the sandbox named is in the fields themselves.
        assert!(
            !serde_json::to_string(&notes)
                .unwrap()
                .contains("other.example")
        );
        // A run without any of it adds nothing.
        let mut plain = output_with_local_notes();
        plain.network = None;
        plain.attachment_notes.clear();
        assert!(plain.local_notes().is_empty());
    }

    /// A background job (`process.start`, then `process.wait`/`process.status`) reports its
    /// denied hosts and launch scan notes like a foreground run: the same ids sit next to the
    /// receipt, so the console can resolve them (it showed only the count before).
    #[tokio::test]
    async fn a_finished_job_status_carries_the_local_note_ids_beside_its_receipt() {
        let manager = JobManager::default();
        let output = output_with_local_notes();
        let receipt =
            crate::observability::receipt_for_output("windows-account-job-tree", 5, &output);
        let notes = output.local_notes();
        manager.jobs.lock().await.insert(
            "job".into(),
            Job {
                run_id: "run".into(),
                cancel: CancellationToken::new(),
                output: Arc::new(Mutex::new(Some(Ok(output)))),
                task: None,
                live: Arc::new(LiveOutput::default()),
                finished: Arc::new(tokio::sync::Notify::new()),
                notified: false,
                receipt: Arc::new(std::sync::Mutex::new(Some(receipt))),
                notes: Arc::new(std::sync::Mutex::new(notes)),
            },
        );
        let status = manager.status("run", "job", false).await.unwrap();
        assert_eq!(
            status["sandbox_receipt"]["network"]["denied_connections"],
            1
        );
        let hosts = network_notes::lookup(status["net_note"].as_str().unwrap()).unwrap();
        assert_eq!(hosts[0].text, "other.example:443");
        assert!(attach_notes::lookup(status["attach_note"].as_str().unwrap()).is_some());
        // A job still running shows neither.
        manager
            .jobs
            .lock()
            .await
            .get("job")
            .unwrap()
            .output
            .lock()
            .await
            .take();
        let running = manager.status("run", "job", false).await.unwrap();
        assert!(running.get("net_note").is_none() && running.get("attach_note").is_none());
    }

    #[tokio::test]
    async fn dropping_a_cleanup_caller_does_not_detach_the_drain() {
        let manager = Arc::new(JobManager::default());
        let directory = tempfile::tempdir().unwrap();
        let workspace = Workspace::open(directory.path()).await.unwrap();
        let access = Arc::new(crate::parallel::WorkspaceAccess::default());
        let lease = access.try_acquire(&workspace, true, "pending-job").unwrap();
        let release = Arc::new(tokio::sync::Notify::new());
        let gate = release.clone();
        let drained = Arc::new(AtomicBool::new(false));
        let marker = drained.clone();
        manager.jobs.lock().await.insert(
            "job".into(),
            Job {
                run_id: "run".into(),
                cancel: CancellationToken::new(),
                output: Arc::new(Mutex::new(None)),
                task: Some(tokio::spawn(async move {
                    let _lease = lease;
                    gate.notified().await;
                    marker.store(true, Ordering::Release);
                })),
                live: Arc::new(LiveOutput::default()),
                finished: Arc::new(tokio::sync::Notify::new()),
                notified: false,
                receipt: Default::default(),
                notes: Default::default(),
            },
        );
        let caller = manager.clone();
        let first = tokio::spawn(async move { caller.cleanup("run").await });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !manager.jobs.lock().await.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), manager.cleanup("run"))
                .await
                .is_err()
        );
        assert!(!drained.load(Ordering::Acquire));
        assert!(access.try_acquire(&workspace, true, "next-call").is_none());
        let replacement = manager
            .start(
                "run",
                Sandbox::default(),
                workspace.clone(),
                false,
                Vec::new(),
                ".".into(),
            )
            .await;
        assert_eq!(replacement.unwrap_err().code, "cleanup_in_progress");
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), manager.cleanup_all())
            .await
            .unwrap()
            .unwrap();
        assert!(drained.load(Ordering::Acquire));
        assert!(access.try_acquire(&workspace, true, "next-call").is_some());
    }
}

#[derive(Clone)]
pub struct ArtifactStore {
    root: Workspace,
}
impl ArtifactStore {
    pub fn root_path(&self) -> &Path {
        &self.root.path
    }
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        tokio::fs::create_dir_all(path).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).await?;
        }
        Ok(Self {
            root: Workspace::open(path).await?,
        })
    }
    pub async fn put(&self, session: &str, run: &str, bytes: Vec<u8>) -> Result<ArtifactRef> {
        if bytes.len() > 4 * 1024 * 1024 {
            return Err(WorkerError::new("artifact_limit", "Artifact exceeds 4 MiB"));
        }
        if self.root.list(".", 1024).await?.len() >= 1024 {
            return Err(WorkerError::new("artifact_limit", "Artifact store is full"));
        }
        let reference = ArtifactRef {
            id: id("artifact"),
            session_id: session.into(),
            run_id: run.into(),
            bytes: bytes.len(),
            sha256: hash(&bytes),
            expires_at_ms: now_ms() + 7 * 86_400_000,
        };
        self.root.write(&reference.id, bytes, None).await?;
        Ok(reference)
    }
    pub async fn read(
        &self,
        reference: &ArtifactRef,
        session: &str,
        offset: usize,
        length: usize,
    ) -> Result<Vec<u8>> {
        validate_id(&reference.id)?;
        if reference.session_id != session || reference.expires_at_ms <= now_ms() || length > 65_536
        {
            return Err(WorkerError::new(
                "artifact_denied",
                "Artifact scope/retention/size violation",
            ));
        }
        let data = self.root.read(&reference.id, 4 * 1024 * 1024).await?;
        if hash(&data) != reference.sha256 {
            return Err(WorkerError::new(
                "artifact_conflict",
                "Artifact content changed",
            ));
        }
        let start = offset.min(data.len());
        let end = start.saturating_add(length).min(data.len());
        Ok(data[start..end].to_vec())
    }
}

pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_unspecified()
                || ip.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0))
        }
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(|v| public_ip(IpAddr::V4(v)))
            .unwrap_or_else(|| {
                let s = ip.segments();
                (s[0] & 0xe000) == 0x2000
                    && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] < 0x0200))
                    && s[0] != 0x2002
            }),
    }
}
/// Room reserved up front for a body: what the server announced, never more than `max`.
fn body_capacity(content_length: Option<u64>, max: usize) -> usize {
    content_length.map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX).min(max))
}
pub async fn bounded_body(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Err(WorkerError::new("body_limit", "HTTP body exceeds limit"));
    }
    // One allocation for a body of known length (a large download is not grown by doubling,
    // which would briefly hold up to twice its size); an announced length is bounded by `max`.
    let mut bytes = Vec::with_capacity(body_capacity(response.content_length(), max));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| WorkerError::transient("network_error"))?
    {
        if bytes.len() + chunk.len() > max {
            return Err(WorkerError::new("body_limit", "HTTP body exceeds limit"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
/// No redirects, no inherited proxy, validated and pinned DNS addresses.
pub async fn fetch(url: &str, method: &str, allow_private_origin: Option<&str>) -> Result<Value> {
    let url =
        reqwest::Url::parse(url).map_err(|_| WorkerError::new("invalid_url", "Invalid URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(WorkerError::new(
            "url_denied",
            "URL credentials, scheme or fragment denied",
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| WorkerError::new("invalid_url", "Missing host"))?;
    let addresses: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, url.port_or_known_default().unwrap())),
    )
    .await
    .map_err(|_| WorkerError::new("timeout", "DNS timeout"))??
    .collect();
    let private_ok = allow_private_origin.is_some_and(|o| o == url.origin().ascii_serialization());
    if addresses.is_empty()
        || addresses.len() > 16
        || (!private_ok && addresses.iter().any(|a| !public_ip(a.ip())))
    {
        return Err(WorkerError::new(
            "network_denied",
            "Resolved address is outside the granted public network",
        ));
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, &addresses)
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| WorkerError::new("http_client", "Cannot build HTTP broker"))?;
    let req = match method {
        "GET" => client.get(url),
        "HEAD" => client.head(url),
        _ => {
            return Err(WorkerError::new(
                "method_denied",
                "Only GET and HEAD are supported",
            ));
        }
    };
    let response = req
        .send()
        .await
        .map_err(|_| WorkerError::new("network_error", "HTTP broker request failed"))?;
    if response.status().is_redirection() {
        return Err(WorkerError::new(
            "redirect_denied",
            "Redirects are not followed",
        ));
    }
    let status = response.status().as_u16();
    let bytes = bounded_body(response, 1_048_576).await?;
    Ok(json!({"status":status,"body":String::from_utf8_lossy(&bytes)}))
}

#[cfg(test)]
mod on_disk_verdict_tests {
    use super::on_disk_verdict;
    use std::path::Path;

    #[test]
    fn hard_real_names_are_refused_whatever_the_requested_spelling() {
        let root = Path::new("/definitely/not/here");
        for write in [false, true] {
            let error = on_disk_verdict("a/b", ".werkworker/x", root, write, false).unwrap_err();
            assert_eq!(error.code, "protected_path");
        }
        // `.git` is write-protected only.
        assert!(on_disk_verdict("a/b", ".git/config", root, false, false).is_ok());
        assert!(on_disk_verdict("a/b", ".git/config", root, true, false).is_err());
    }

    #[test]
    fn a_step_up_real_name_behind_an_unrecognized_spelling_is_refused_for_writes_only() {
        let root = Path::new("/definitely/not/here");
        let error =
            on_disk_verdict("sub/alias", ".vscode/tasks.json", root, true, false).unwrap_err();
        assert_eq!(error.code, "protected_path");
        assert!(on_disk_verdict("sub/alias", ".vscode/tasks.json", root, false, false).is_ok());
        // A recognized spelling goes through the one-time approval instead.
        let same = ".vscode/tasks.json";
        assert!(on_disk_verdict(same, same, root, true, false).is_ok());
        assert!(on_disk_verdict("a.txt", "a.txt", root, true, false).is_ok());
    }

    #[test]
    fn a_secret_real_name_behind_an_unrecognized_spelling_is_refused_for_reads_and_writes() {
        let root = Path::new("/definitely/not/here");
        for write in [false, true] {
            for real in [".env", "sub/Server.pem", "id.key"] {
                let error = on_disk_verdict("sub/alias", real, root, write, false).unwrap_err();
                assert_eq!(error.code, "protected_path", "{real} {write}");
                // The recognized spelling is judged by the approval flow instead.
                assert!(
                    on_disk_verdict(real, real, root, write, false).is_ok(),
                    "{real}"
                );
                // A directory with that name is never a secret.
                assert!(on_disk_verdict("sub/alias", real, root, write, true).is_ok());
            }
        }
        // Reading below `.git` stays free; a secret there is refused for writes outright.
        assert!(on_disk_verdict("a/b", ".git/HEAD", root, false, false).is_ok());
        let error = on_disk_verdict("a/b", ".git/deploy.key", root, true, false).unwrap_err();
        assert_eq!(error.code, "protected_path");
        let error = on_disk_verdict("a/b", ".git/deploy.key", root, false, false).unwrap_err();
        assert_eq!(error.code, "protected_path");
    }
}

#[cfg(test)]
mod net_rule_tests {
    use super::*;
    use crate::net_proxy::Allowlist;

    /// D13: the rule is one function. Without approved hosts it never refuses; with them, a
    /// sandbox that cannot serve them refuses with `network_unavailable` and the reason of its
    /// kind (the default sandbox of every platform has no network support: D7-15).
    #[test]
    fn the_rule_refuses_hosts_that_cannot_be_served_and_nothing_else() {
        let mut sandbox = Sandbox::default();
        assert!(sandbox.refuse_unavailable_network(None).is_ok());
        sandbox.native.net_allowlist = Allowlist::from_entries(["example.com"]);
        let error = sandbox.refuse_unavailable_network(None).unwrap_err();
        assert_eq!(error.code, "network_unavailable");
        assert!(
            error.message.contains("the program did not start"),
            "{}",
            error.message
        );
        assert!(!error.message.contains("example.com"), "{}", error.message);
        // The readiness is the same answer without the allowlist, and `network_support` too.
        assert_eq!(
            sandbox.network_readiness(None).unwrap_err().code,
            error.code
        );
        assert_eq!(
            sandbox.network_support().unwrap_err().message,
            error.message
        );
        sandbox.native.net_allowlist = Allowlist::default();
        assert!(sandbox.refuse_unavailable_network(None).is_ok());
        // The doctor's readiness does not depend on the allowlist.
        assert!(sandbox.network_support().is_err());
    }

    /// `--net-off` is process state: it is never serialized with the configuration.
    #[test]
    fn net_off_is_never_part_of_the_stored_configuration() {
        let mut sandbox = Sandbox::default();
        sandbox.native.net_off = true;
        let text = serde_json::to_string(&sandbox.native).unwrap();
        assert!(!text.contains("net_off"), "{text}");
        let back: NativeSandboxConfig = serde_json::from_str(&text).unwrap();
        assert!(!back.net_off);
    }
}

#[cfg(test)]
mod net_hosts_refusal_tests {
    use super::*;

    fn sandbox_with(code: &str) -> Sandbox {
        let mut sandbox = Sandbox::default();
        sandbox.native.net_setup_error = Some(crate::core::WorkerError::new(
            code,
            "full reason at /home/someone/.config/werkworker/network-hosts.json",
        ));
        sandbox
    }

    /// The refusal that leaves the engine carries the code and a fixed text; the host path in
    /// `net_setup_error` never does (design 3.8, D12).
    #[test]
    fn the_refusal_has_a_fixed_text_without_the_host_path() {
        assert!(Sandbox::default().refuse_unusable_network_hosts().is_ok());
        for (code, phrase) in [
            ("network_hosts_untrusted", "failed a safety check"),
            ("network_hosts_invalid", "cannot be used as written"),
        ] {
            let error = sandbox_with(code)
                .refuse_unusable_network_hosts()
                .unwrap_err();
            assert_eq!(error.code, code);
            assert!(error.message.contains(phrase), "{}", error.message);
            assert!(
                error
                    .message
                    .contains("network-hosts.json in the werkworker configuration folder")
                    && error
                        .message
                        .contains("`ww sandbox doctor` names the file and the reason."),
                "{}",
                error.message
            );
            assert!(
                !error.message.contains("/home/someone"),
                "{}",
                error.message
            );
        }
    }

    /// The Linux browser broker is a sandboxed start like any other (design D12): it fails
    /// with the list's code before bubblewrap is looked for, so no bubblewrap is needed here.
    /// It would catch a `browser_command` that builds the command without the check.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_linux_browser_broker_is_refused_while_the_hosts_list_is_unusable() {
        let mut sandbox = sandbox_with("network_hosts_invalid");
        // A path that cannot exist: without the early refusal the error would be another one.
        sandbox.bubblewrap = "/nonexistent/bwrap".into();
        let error = sandbox.browser_command().await.unwrap_err();
        assert_eq!(error.code, "network_hosts_invalid");
        assert!(
            !error.message.contains("/home/someone"),
            "{}",
            error.message
        );
    }
}
