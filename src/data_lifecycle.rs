//! Retention of stored sessions and their artifacts (host CLI maintenance, never an agent tool).
//!
//! `ww sessions prune` and `ww data purge --kind artifacts --expired` are built on these
//! helpers. Artifact files carry no metadata of their own; the references stored in the
//! sessions (`ArtifactRef`) are the only record of which session owns an artifact and when
//! it expires.
use crate::{
    api::WorkerEngine,
    core::{Result, SessionData, now_ms, validate_id},
    sessions::SessionStore,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const DAY_MS: u64 = 86_400_000;
/// Artifacts expire this long after creation (`ArtifactStore::put`).
pub const ARTIFACT_RETENTION_MS: u64 = 7 * DAY_MS;

const REF_KEYS: [&str; 6] = [
    "id",
    "session_id",
    "run_id",
    "bytes",
    "sha256",
    "expires_at_ms",
];

fn collect_refs(value: &Value, out: &mut BTreeMap<String, u64>) {
    match value {
        Value::Object(map) => {
            if REF_KEYS.iter().all(|key| map.contains_key(*key))
                && let (Some(id), Some(expires)) =
                    (map["id"].as_str(), map["expires_at_ms"].as_u64())
            {
                let entry = out.entry(id.to_owned()).or_insert(expires);
                *entry = (*entry).max(expires);
                return;
            }
            map.values().for_each(|v| collect_refs(v, out));
        }
        Value::Array(items) => items.iter().for_each(|v| collect_refs(v, out)),
        _ => {}
    }
}

/// Every artifact reference stored anywhere in `session`, with its expiry.
pub fn artifact_refs(session: &SessionData) -> BTreeMap<String, u64> {
    let mut refs = BTreeMap::new();
    if let Ok(value) = serde_json::to_value(session) {
        collect_refs(&value, &mut refs);
    }
    refs
}

/// Artifact id to the latest expiry referenced by any of `sessions`.
pub fn referenced_artifacts<'a>(
    sessions: impl IntoIterator<Item = &'a SessionData>,
) -> BTreeMap<String, u64> {
    let mut all = BTreeMap::new();
    for session in sessions {
        for (id, expires) in artifact_refs(session) {
            let entry = all.entry(id).or_insert(expires);
            *entry = (*entry).max(expires);
        }
    }
    all
}

/// Latest recorded activity of a session; 0 when it has no timestamps at all.
pub fn last_activity_ms(session: &SessionData) -> u64 {
    session
        .events
        .iter()
        .map(|event| event.timestamp_ms)
        .chain(session.runs.iter().map(|run| run.started_at_ms))
        .max()
        .unwrap_or(0)
}

#[derive(Debug, Serialize)]
pub struct PrunedSession {
    pub id: String,
    pub title: Option<String>,
    pub last_activity_ms: u64,
    pub subagents: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PruneReport {
    pub dry_run: bool,
    pub cutoff_ms: u64,
    pub sessions: Vec<PrunedSession>,
    /// Artifacts referenced only by the pruned sessions.
    pub artifacts: Vec<String>,
    pub artifacts_removed: u64,
    pub skipped: Vec<String>,
}

struct Info {
    id: String,
    parent: Option<String>,
    title: Option<String>,
    activity: u64,
    refs: BTreeSet<String>,
}

/// Delete conversations (with their subagent sessions) whose latest activity is older
/// than `older_than_days`, then the artifacts no remaining session references.
/// The store must be owned by `engine` (the owner lock is held for the whole call).
pub async fn prune_sessions(
    engine: &WorkerEngine,
    store: &dyn SessionStore,
    artifacts_dir: &Path,
    older_than_days: u64,
    dry_run: bool,
) -> Result<PruneReport> {
    let cutoff_ms = now_ms().saturating_sub(older_than_days.saturating_mul(DAY_MS));
    let mut infos = Vec::new();
    for id in store.list().await? {
        let data = store.load(&id).await?;
        infos.push(Info {
            id: data.id.clone(),
            parent: data.parent.as_ref().map(|p| p.session_id.clone()),
            title: data.title.clone(),
            activity: last_activity_ms(&data),
            refs: artifact_refs(&data).into_keys().collect(),
        });
    }
    let mut report = PruneReport {
        dry_run,
        cutoff_ms,
        sessions: vec![],
        artifacts: vec![],
        artifacts_removed: 0,
        skipped: vec![],
    };
    let mut deleted: BTreeSet<String> = BTreeSet::new();
    for root in infos.iter().filter(|i| i.parent.is_none()) {
        let mut group = BTreeSet::from([root.id.clone()]);
        loop {
            let before = group.len();
            for info in &infos {
                if info.parent.as_ref().is_some_and(|p| group.contains(p)) {
                    group.insert(info.id.clone());
                }
            }
            if group.len() == before {
                break;
            }
        }
        let members: Vec<&Info> = infos.iter().filter(|i| group.contains(&i.id)).collect();
        let newest = members.iter().map(|m| m.activity).max().unwrap_or(0);
        if members.iter().any(|m| m.activity == 0) {
            report
                .skipped
                .push(format!("{}: no activity timestamps", root.id));
            continue;
        }
        if newest >= cutoff_ms {
            continue;
        }
        let subagents: Vec<String> = group.iter().filter(|id| **id != root.id).cloned().collect();
        if dry_run {
            deleted.extend(group.iter().cloned());
        } else {
            match engine.delete_session(&root.id).await {
                Ok(ids) => deleted.extend(ids),
                Err(error) => {
                    report
                        .skipped
                        .push(format!("{}: {}", root.id, error.message));
                    continue;
                }
            }
        }
        report.sessions.push(PrunedSession {
            id: root.id.clone(),
            title: root.title.clone(),
            last_activity_ms: newest,
            subagents,
        });
    }
    let kept: BTreeSet<&String> = infos
        .iter()
        .filter(|i| !deleted.contains(&i.id))
        .flat_map(|i| i.refs.iter())
        .collect();
    let unshared: BTreeSet<&String> = infos
        .iter()
        .filter(|i| deleted.contains(&i.id))
        .flat_map(|i| i.refs.iter())
        .filter(|id| !kept.contains(*id))
        .collect();
    for id in unshared {
        if validate_id(id).is_err() {
            continue;
        }
        let path = artifacts_dir.join(id);
        // Only a regular file at exactly this name; a link or directory is left alone.
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            continue;
        }
        report.artifacts.push(id.clone());
        if !dry_run {
            match std::fs::remove_file(&path) {
                Ok(()) => report.artifacts_removed += 1,
                Err(error) => report.skipped.push(format!("artifact {id}: {error}")),
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        core::{ArtifactRef, EventKind, Outcome, ToolResult},
        observability::tests::stored_session,
        providers::{ScriptedProvider, ScriptedTurn},
        sessions::SqliteStore,
    };
    use std::sync::Arc;

    fn reference(id: &str, session: &str, expires: u64) -> ArtifactRef {
        ArtifactRef {
            id: id.into(),
            session_id: session.into(),
            run_id: "run_a".into(),
            bytes: 3,
            sha256: "x".into(),
            expires_at_ms: expires,
        }
    }
    fn aged(id: &str, at: u64, artifacts: Vec<ArtifactRef>) -> SessionData {
        let mut data = stored_session(id);
        data.principal = "local-host".into();
        for event in &mut data.events {
            event.timestamp_ms = at;
        }
        let mut result = ToolResult::ok(serde_json::json!({}));
        result.status = Outcome::Succeeded;
        result.artifacts = artifacts;
        data.events.push(crate::core::WorkerEvent {
            schema_version: 1,
            event_id: format!("evt_art_{id}"),
            session_id: id.into(),
            run_id: Some("run_a".into()),
            cursor: data.events.len() as u64 + 1,
            timestamp_ms: at,
            event: EventKind::ToolCompleted {
                invocation_id: "inv".into(),
                result,
            },
        });
        data
    }

    #[test]
    fn refs_are_found_anywhere_and_keep_the_latest_expiry() {
        let a = aged("s1", 1, vec![reference("artifact_a", "s1", 10)]);
        let b = aged("s2", 1, vec![reference("artifact_a", "s2", 20)]);
        let all = referenced_artifacts([&a, &b]);
        assert_eq!(all.len(), 1);
        assert_eq!(all["artifact_a"], 20);
        assert_eq!(last_activity_ms(&a), 1);
    }

    #[tokio::test]
    async fn prune_removes_old_sessions_and_only_unshared_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.sqlite");
        let artifacts = dir.path().join("artifacts");
        std::fs::create_dir(&artifacts).unwrap();
        for name in [
            "artifact_old",
            "artifact_shared",
            "artifact_new",
            "artifact_loose",
        ] {
            std::fs::write(artifacts.join(name), b"abc").unwrap();
        }
        let old = now_ms() - 40 * DAY_MS;
        let store = Arc::new(SqliteStore::open(&path).await.unwrap());
        let engine =
            WorkerEngine::builder(Arc::new(ScriptedProvider::new(Vec::<ScriptedTurn>::new())))
                .store(store.clone())
                .build()
                .await
                .unwrap();
        store
            .save(
                &aged(
                    "old",
                    old,
                    vec![
                        reference("artifact_old", "old", old + 1),
                        reference("artifact_shared", "old", old + 1),
                    ],
                ),
                None,
            )
            .await
            .unwrap();
        store
            .save(
                &aged(
                    "new",
                    now_ms(),
                    vec![
                        reference("artifact_new", "new", now_ms() + 1),
                        reference("artifact_shared", "new", now_ms() + 1),
                    ],
                ),
                None,
            )
            .await
            .unwrap();
        let dry = prune_sessions(&engine, &*store, &artifacts, 30, true)
            .await
            .unwrap();
        assert_eq!(dry.sessions.len(), 1);
        assert_eq!(dry.artifacts, vec!["artifact_old".to_string()]);
        assert!(artifacts.join("artifact_old").exists());
        assert_eq!(store.list().await.unwrap().len(), 2);
        let real = prune_sessions(&engine, &*store, &artifacts, 30, false)
            .await
            .unwrap();
        assert_eq!(real.sessions[0].id, "old");
        assert_eq!(real.artifacts_removed, 1);
        assert_eq!(store.list().await.unwrap(), vec!["new".to_string()]);
        assert!(!artifacts.join("artifact_old").exists());
        // Shared with a kept session, referenced by nobody, and young: untouched.
        assert!(artifacts.join("artifact_shared").exists());
        assert!(artifacts.join("artifact_new").exists());
        assert!(artifacts.join("artifact_loose").exists());
        engine.close().await.unwrap();
    }
}
