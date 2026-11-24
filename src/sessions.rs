//! Atomic session state + event persistence. SQLite has one exclusive host owner.
use crate::core::*;
use async_trait::async_trait;
use fs2::FileExt;
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    path::Path,
    sync::{Arc, Mutex},
};

#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Host-control files must never be included in an agent workspace mount.
    fn protected_paths(&self) -> Vec<std::path::PathBuf> {
        vec![]
    }
    async fn load(&self, id: &str) -> Result<SessionData>;
    async fn list(&self) -> Result<Vec<String>>;
    /// expected=None means insert; updates use compare-and-swap on revision.
    async fn save(&self, data: &SessionData, expected: Option<u64>) -> Result<()>;
    /// Atomically remove exactly these revisions, or leave every row unchanged.
    async fn delete(&self, _revisions: &[(String, u64)]) -> Result<()> {
        Err(WorkerError::new(
            "unsupported",
            "This session store does not support deletion",
        ))
    }
    async fn close(&self) -> Result<()>;
}
#[derive(Default)]
pub struct InMemoryStore {
    data: Mutex<BTreeMap<String, SessionData>>,
}
#[async_trait]
impl SessionStore for InMemoryStore {
    async fn delete(&self, revisions: &[(String, u64)]) -> Result<()> {
        let mut all = self.data.lock().unwrap();
        for (id, revision) in revisions {
            if all.get(id).map(|s| s.revision) != Some(*revision) {
                return Err(WorkerError::new(
                    "store_conflict",
                    "Session changed; refresh before deleting",
                ));
            }
        }
        for (id, _) in revisions {
            all.remove(id);
        }
        Ok(())
    }
    async fn load(&self, id: &str) -> Result<SessionData> {
        self.data
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| WorkerError::new("not_found", "Session not found"))
    }
    async fn list(&self) -> Result<Vec<String>> {
        Ok(self.data.lock().unwrap().keys().cloned().collect())
    }
    async fn save(&self, data: &SessionData, expected: Option<u64>) -> Result<()> {
        let mut all = self.data.lock().unwrap();
        if all.get(&data.id).map(|s| s.revision) != expected {
            return Err(WorkerError::new(
                "store_conflict",
                "Session revision conflict",
            ));
        }
        all.insert(data.id.clone(), data.clone());
        Ok(())
    }
    async fn close(&self) -> Result<()> {
        Ok(())
    }
}
pub struct SqliteStore {
    inner: Arc<Mutex<Option<(Connection, File)>>>,
    path: std::path::PathBuf,
}
fn db_error(_: rusqlite::Error) -> WorkerError {
    WorkerError::new(
        "store_error",
        "SQLite operation failed; store was not reset",
    )
}
fn validate(data: SessionData) -> Result<SessionData> {
    if data.schema_version != 1
        || data.events.iter().enumerate().any(|(i, e)| {
            e.schema_version != 1 || e.cursor != i as u64 + 1 || e.session_id != data.id
        })
    {
        return Err(WorkerError::new(
            "store_version",
            "Unsupported or inconsistent session/event schema",
        ));
    }
    Ok(data)
}
/// Result counts of a read-only pass over a store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadStats {
    /// Sessions that parsed and validated.
    pub sessions: u64,
    /// Rows that could not be read, parsed or validated; they are skipped.
    pub unreadable: u64,
}

/// SQLite URI for a strictly read-only open. Only RFC 3986 unreserved bytes and
/// path separators stay literal; everything else is percent-encoded.
fn readonly_uri(path: &Path) -> Result<String> {
    let absolute = std::path::absolute(path)?;
    let text = absolute
        .to_str()
        .ok_or_else(|| WorkerError::new("invalid_store", "Store path is not valid Unicode"))?
        .replace('\\', "/");
    // Windows drive paths need the empty authority: file:///C:/...
    let mut uri = String::from(if text.starts_with('/') {
        "file:"
    } else {
        "file:/"
    });
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'~' | b':') {
            uri.push(byte as char);
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri.push_str("?mode=ro");
    Ok(uri)
}

/// Visit every parsable session of a store without owning it.
///
/// Opens the SQLite file with `SQLITE_OPEN_READ_ONLY` and `mode=ro`, never
/// touches the `*.owner.lock`, never creates, migrates or writes anything, and
/// tolerates a host that is writing concurrently (WAL readers never block the
/// writer). A missing file is an error, not an empty store. Rows that cannot be
/// read, parsed or validated are skipped and counted. Sessions are handed to
/// `visit` one at a time so large stores are not held in memory.
pub fn visit_sessions_readonly(
    path: &Path,
    mut visit: impl FnMut(SessionData),
) -> Result<ReadStats> {
    use rusqlite::OpenFlags;
    let conn = Connection::open_with_flags(
        readonly_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(db_error)?;
    conn.busy_timeout(std::time::Duration::from_secs(2))
        .map_err(db_error)?;
    let version: u32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(db_error)?;
    if version > 1 {
        return Err(WorkerError::new(
            "store_version",
            "Store schema is newer than this worker",
        ));
    }
    let mut stats = ReadStats::default();
    if version == 0 {
        // Never initialised by a host: nothing to read, and nothing is created.
        return Ok(stats);
    }
    let mut query = conn
        .prepare("SELECT data FROM sessions")
        .map_err(db_error)?;
    let mut rows = query.query([]).map_err(db_error)?;
    loop {
        match rows.next() {
            Ok(Some(row)) => match row.get::<_, String>(0) {
                Ok(json) => match serde_json::from_str::<SessionData>(&json)
                    .map_err(|_| ())
                    .and_then(|data| validate(data).map_err(|_| ()))
                {
                    Ok(data) => {
                        stats.sessions += 1;
                        visit(data);
                    }
                    Err(()) => stats.unreadable += 1,
                },
                Err(_) => stats.unreadable += 1,
            },
            Ok(None) => break,
            Err(error) => return Err(db_error(error)),
        }
    }
    Ok(stats)
}

/// Number of stored session rows, read-only (see [`visit_sessions_readonly`]).
/// Rows are counted without parsing them; a never-initialised store has none.
pub fn count_sessions_readonly(path: &Path) -> Result<u64> {
    use rusqlite::OpenFlags;
    let conn = Connection::open_with_flags(
        readonly_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(db_error)?;
    conn.busy_timeout(std::time::Duration::from_secs(2))
        .map_err(db_error)?;
    let version: u32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(db_error)?;
    if version == 0 {
        return Ok(0);
    }
    conn.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get::<_, u64>(0))
        .map_err(db_error)
}

/// Collect every parsable session of a store read-only; see [`visit_sessions_readonly`].
pub fn read_sessions_readonly(path: &Path) -> Result<(Vec<SessionData>, ReadStats)> {
    let mut sessions = Vec::new();
    let stats = visit_sessions_readonly(path, |data| sessions.push(data))?;
    Ok((sessions, stats))
}

impl SqliteStore {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let protected_path = if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()?.join(&path)
        };
        let pair = tokio::task::spawn_blocking(move || -> Result<_> {
            if path == Path::new(":memory:") { return Err(WorkerError::new("invalid_store", "Use InMemoryStore for volatile sessions")); }
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            std::fs::create_dir_all(parent)?;
            let mut opts = OpenOptions::new(); opts.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600).custom_flags(libc::O_NOFOLLOW); }
            let lock = opts.open(path.with_extension("owner.lock"))?;
            lock.try_lock_exclusive().map_err(|_| WorkerError::new("store_owned", "Another host owns this store"))?;
            // Create the DB with private permissions before SQLite opens its journal.
            let db_file = opts.open(&path)?; drop(db_file);
            let mut conn = Connection::open(&path).map_err(db_error)?;
            let version: u32 = conn.pragma_query_value(None,"user_version", |r| r.get(0)).map_err(db_error)?;
            if version > 1 { return Err(WorkerError::new("store_version", "Store schema is newer than this worker")); }
            if version == 0 {
                let tx = conn.transaction().map_err(db_error)?;
                tx.execute_batch("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, revision INTEGER NOT NULL, data TEXT NOT NULL); PRAGMA user_version=1;").map_err(db_error)?;
                tx.commit().map_err(db_error)?;
            }
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=1000;").map_err(db_error)?;
            let integrity: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0)).map_err(db_error)?;
            if integrity != "ok" { return Err(WorkerError::new("store_corrupt", "SQLite integrity check failed")); }
            Ok((conn, lock))
        }).await.map_err(|_| WorkerError::new("store_error", "Store worker failed"))??;
        Ok(Self {
            inner: Arc::new(Mutex::new(Some(pair))),
            path: tokio::fs::canonicalize(protected_path).await?,
        })
    }
    async fn with<T: Send + 'static>(
        &self,
        op: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = inner
                .lock()
                .map_err(|_| WorkerError::new("store_error", "Store poisoned"))?;
            let (conn, _) = guard
                .as_mut()
                .ok_or_else(|| WorkerError::new("closed", "Store is closed"))?;
            op(conn)
        })
        .await
        .map_err(|_| WorkerError::new("store_error", "Store worker failed"))?
    }
}
#[async_trait]
impl SessionStore for SqliteStore {
    async fn delete(&self, revisions: &[(String, u64)]) -> Result<()> {
        let revisions = revisions.to_vec();
        self.with(move |c| {
            let tx = c.transaction().map_err(db_error)?;
            for (id, revision) in revisions {
                if tx
                    .execute(
                        "DELETE FROM sessions WHERE id=? AND revision=?",
                        params![id, revision],
                    )
                    .map_err(db_error)?
                    != 1
                {
                    return Err(WorkerError::new(
                        "store_conflict",
                        "Session changed; refresh before deleting",
                    ));
                }
            }
            tx.commit().map_err(db_error)
        })
        .await
    }
    fn protected_paths(&self) -> Vec<std::path::PathBuf> {
        vec![self.path.clone()]
    }
    async fn load(&self, id: &str) -> Result<SessionData> {
        let id = id.to_owned();
        self.with(move |c| {
            let json: Option<String> = c
                .query_row("SELECT data FROM sessions WHERE id=?", [id], |r| r.get(0))
                .optional()
                .map_err(db_error)?;
            validate(
                serde_json::from_str(
                    &json.ok_or_else(|| WorkerError::new("not_found", "Session not found"))?,
                )
                .map_err(|_| WorkerError::new("store_corrupt", "Invalid stored session"))?,
            )
        })
        .await
    }
    async fn list(&self) -> Result<Vec<String>> {
        self.with(|c| {
            let mut q = c
                .prepare("SELECT id FROM sessions ORDER BY id")
                .map_err(db_error)?;
            q.query_map([], |r| r.get(0))
                .map_err(db_error)?
                .collect::<std::result::Result<_, _>>()
                .map_err(db_error)
        })
        .await
    }
    async fn save(&self, data: &SessionData, expected: Option<u64>) -> Result<()> {
        let data = data.clone();
        self.with(move |c| {
            let json = serde_json::to_string(&data)?;
            if json.len() > 64 * 1024 * 1024 {
                return Err(WorkerError::new("session_limit", "Session exceeds 64 MiB"));
            }
            let tx = c.transaction().map_err(db_error)?;
            let changed = if let Some(revision) = expected {
                tx.execute(
                    "UPDATE sessions SET revision=?, data=? WHERE id=? AND revision=?",
                    params![data.revision, json, data.id, revision],
                )
                .map_err(db_error)?
            } else {
                tx.execute(
                    "INSERT OR IGNORE INTO sessions (id,revision,data) VALUES (?,?,?)",
                    params![data.id, data.revision, json],
                )
                .map_err(db_error)?
            };
            if changed != 1 {
                return Err(WorkerError::new(
                    "store_conflict",
                    "Session revision conflict",
                ));
            }
            tx.commit().map_err(db_error)
        })
        .await
    }
    async fn close(&self) -> Result<()> {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut guard = inner.lock().unwrap();
            if let Some((conn, lock)) = guard.take() {
                conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                    .map_err(db_error)?;
                conn.close().map_err(|(_, e)| db_error(e))?;
                FileExt::unlock(&lock)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| WorkerError::new("store_error", "Store cleanup failed"))?
    }
}

#[cfg(test)]
mod readonly_tests {
    use super::*;
    use crate::observability::tests::stored_session;

    fn fixture(id: &str) -> SessionData {
        stored_session(id)
    }

    #[tokio::test]
    async fn readonly_open_works_while_a_writer_owns_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.sqlite");
        let store = SqliteStore::open(&path).await.unwrap();
        store.save(&fixture("s1"), None).await.unwrap();
        // The owner lock is held exclusively; a second host cannot open the store.
        assert!(SqliteStore::open(&path).await.is_err());
        let (sessions, stats) = read_sessions_readonly(&path).unwrap();
        assert_eq!(
            stats,
            ReadStats {
                sessions: 1,
                unreadable: 0
            }
        );
        assert_eq!(sessions[0].id, "s1");
        // The writer keeps working and a later read sees its commit.
        store.save(&fixture("s2"), None).await.unwrap();
        assert_eq!(read_sessions_readonly(&path).unwrap().1.sessions, 2);
        // The reader did not take over the lock: the writer can still save.
        let mut changed = fixture("s1");
        changed.revision = 1;
        store.save(&changed, Some(0)).await.unwrap();
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn readonly_open_skips_and_counts_unparsable_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.sqlite");
        let store = SqliteStore::open(&path).await.unwrap();
        store.save(&fixture("good"), None).await.unwrap();
        {
            let raw = Connection::open(&path).unwrap();
            raw.busy_timeout(std::time::Duration::from_secs(2)).unwrap();
            raw.execute(
                "INSERT INTO sessions (id,revision,data) VALUES ('bad',0,'{not json')",
                [],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO sessions (id,revision,data) VALUES ('wrong',0,'{\"schema_version\":7}')",
                [],
            )
            .unwrap();
        }
        let (sessions, stats) = read_sessions_readonly(&path).unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(
            stats,
            ReadStats {
                sessions: 1,
                unreadable: 2
            }
        );
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn readonly_open_never_creates_or_modifies_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.sqlite");
        assert!(read_sessions_readonly(&missing).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        let path = dir.path().join("sessions.sqlite");
        let store = SqliteStore::open(&path).await.unwrap();
        store.save(&fixture("s1"), None).await.unwrap();
        store.close().await.unwrap();
        let before = std::fs::read(&path).unwrap();
        let lock = path.with_extension("owner.lock");
        let lock_before = std::fs::metadata(&lock).unwrap().modified().unwrap();
        read_sessions_readonly(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            std::fs::metadata(&lock).unwrap().modified().unwrap(),
            lock_before
        );
        // A host can still take the store afterwards.
        SqliteStore::open(&path)
            .await
            .unwrap()
            .close()
            .await
            .unwrap();
    }

    #[test]
    fn readonly_uri_encodes_special_characters() {
        let uri = readonly_uri(Path::new(if cfg!(windows) {
            "C:\\a b\\x#y.sqlite"
        } else {
            "/a b/x#y.sqlite"
        }))
        .unwrap();
        assert!(uri.ends_with("a%20b/x%23y.sqlite?mode=ro"), "{uri}");
        assert!(uri.starts_with("file:"));
    }
}
