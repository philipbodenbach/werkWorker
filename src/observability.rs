//! Bounded, content-free agent telemetry.
//!
//! One fold function ([`Telemetry::record`]) turns persisted worker events into
//! totals. The live process feeds it from `SessionData::emit`; the Phase C
//! exporter derives the same totals from stored sessions with [`aggregate`].
//!
//! Principles (shared with werk1112): bounded memory, no content (never paths,
//! argv, output, prompts, file names or URLs), missing values are absent and
//! never a fabricated zero, and every label comes from a small fixed set.
use crate::core::{
    ApprovalDecision, EventKind, Outcome, RunStatus, SessionData, WorkerError, WorkerEvent,
};
use crate::runtime::ProcessOutput;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub mod exporter;
pub mod key;
pub mod prometheus;

pub const SCHEMA_VERSION: u32 = 1;
/// Cap of simultaneously tracked runs in a snapshot.
pub const MAX_ACTIVE_RUNS: usize = 128;
/// Ring size of recently finished runs.
pub const MAX_RECENT_RUNS: usize = 64;
const MAX_REQUEST_IDS_PER_RUN: usize = 16;
const MAX_SESSIONS: usize = 256;
const MAX_PENDING_PER_SESSION: usize = 256;
const MAX_COUNTED_JOBS: usize = 1024;
const MAX_ACTIVE_SUBAGENTS: usize = 1024;

/// Tool names that may appear as a label; everything else becomes `other`.
const TOOL_NAMES: &[&str] = &[
    "files.read",
    "files.list",
    "files.search",
    "files.find",
    "files.read_image",
    "files.write",
    "files.edit",
    "files.insert",
    "process.run",
    "process.start",
    "process.status",
    "process.cancel",
    "process.wait",
    "process.log",
    "browser.check",
    "http.fetch",
    "skills.list",
    "skills.load",
    "interaction.ask",
    "task.plan",
    "artifacts.read",
];
/// Sandbox backend ids as reported in the sandbox description.
const BACKENDS: &[&str] = &[
    "windows-account-job-tree",
    "windows-lpac-job",
    "bubblewrap",
    "bubblewrap-tree",
    "seatbelt-single-process",
    "seatbelt-tree",
];
const EXIT_CLASSES: &[&str] = &["zero", "nonzero", "timeout", "cancelled", "start_failed"];
const LIMIT_KINDS: &[&str] = &["process", "memory", "cpu", "output"];

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn pick(value: &str, allowed: &[&'static str], fallback: &'static str) -> &'static str {
    allowed
        .iter()
        .copied()
        .find(|name| *name == value)
        .unwrap_or(fallback)
}
fn tool_label(name: &str) -> &'static str {
    pick(name, TOOL_NAMES, "other")
}
fn backend_label(backend: &str) -> &'static str {
    pick(backend, BACKENDS, "other")
}
fn route_label(route: Option<&str>) -> &'static str {
    match route {
        Some("local") => "local",
        Some("remote") => "remote",
        _ => "unknown",
    }
}
fn status_label(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Queued => "queued",
        RunStatus::Running => "running",
        RunStatus::WaitingApproval => "waiting_approval",
        RunStatus::WaitingInput => "waiting_input",
        RunStatus::Cancelling => "cancelling",
        RunStatus::Completed => "completed",
        RunStatus::Failed => "failed",
        RunStatus::Cancelled => "cancelled",
        RunStatus::Interrupted => "interrupted",
    }
}
fn outcome_label(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Succeeded => "succeeded",
        Outcome::Failed => "failed",
        Outcome::Denied => "denied",
        Outcome::ValidationError => "validation_error",
        Outcome::CancelledBeforeStart => "cancelled_before_start",
        Outcome::OutcomeUnknown => "outcome_unknown",
    }
}
fn decision_label(decision: &ApprovalDecision) -> &'static str {
    match decision {
        ApprovalDecision::AllowOnce => "allow_once",
        ApprovalDecision::Deny => "deny",
        ApprovalDecision::AllowSameArguments => "allow_same_arguments",
        ApprovalDecision::AllowForSession => "allow_for_session",
    }
}
/// A request id is only kept when it is a short, plain identifier.
fn safe_request_id(id: &str) -> Option<&str> {
    (!id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
    .then_some(id)
}

// ---------------------------------------------------------------- receipts

/// Exit class of a finished process.
pub fn exit_class(output: &ProcessOutput) -> &'static str {
    if output.timed_out {
        "timeout"
    } else if output.cancelled {
        "cancelled"
    } else if output.exit_code == Some(0) {
        "zero"
    } else {
        "nonzero"
    }
}

/// Build the `sandbox_receipt` object. The schema is fixed:
/// `{schema, backend, duration_ms, exit_class, limit?, total_processes?, cleanup_confirmed,
/// network?}`. `limit` and `total_processes` are absent when the backend could not know them;
/// `network` (`{allowed_connections, denied_connections}`, counts only) exists only for a run
/// that was offered the allowlist proxy. Host names never appear here.
pub fn sandbox_receipt(
    backend: &str,
    duration_ms: u64,
    exit_class: &str,
    limit: Option<&str>,
    total_processes: Option<u64>,
    cleanup_confirmed: bool,
) -> Value {
    let mut receipt = json!({
        "schema": 1,
        "backend": backend_label(backend),
        "duration_ms": duration_ms,
        "exit_class": pick(exit_class, EXIT_CLASSES, "nonzero"),
        "cleanup_confirmed": cleanup_confirmed,
    });
    if let Some(limit) = limit.filter(|l| LIMIT_KINDS.contains(l)) {
        receipt["limit"] = json!(limit);
    }
    if let Some(total) = total_processes {
        receipt["total_processes"] = json!(total);
    }
    receipt
}

/// Receipt for a process that ran to a result. Every backend returns its output
/// only after confirmed cleanup, so cleanup is confirmed here. A backend-observed
/// limit wins; truncated output reports `output`.
pub fn receipt_for_output(backend: &str, duration_ms: u64, output: &ProcessOutput) -> Value {
    let limit = output
        .observations
        .limit
        .or(output.truncated.then_some("output"));
    let mut receipt = sandbox_receipt(
        backend,
        duration_ms,
        exit_class(output),
        limit,
        output.observations.total_processes,
        true,
    );
    if let Some(net) = output
        .network
        .as_ref()
        .filter(|net| net.unavailable.is_none())
    {
        receipt["network"] = json!({
            "allowed_connections": net.allowed_connections,
            "denied_connections": net.denied_connections,
        });
    }
    receipt
}

/// Receipt for a process that produced no result. Only `cleanup_failed` leaves
/// cleanup unconfirmed; a cancelled tool is `cancelled`, everything else
/// `start_failed`.
pub fn receipt_for_error(backend: &str, duration_ms: u64, error: &WorkerError) -> Value {
    let class = if error.code == "cancelled" {
        "cancelled"
    } else {
        "start_failed"
    };
    sandbox_receipt(
        backend,
        duration_ms,
        class,
        None,
        None,
        error.code != "cleanup_failed",
    )
}

// --------------------------------------------------------------- snapshots

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTotals {
    pub requests: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    pub runs_started: u64,
    pub runs_active: u64,
    pub runs_by_status: BTreeMap<String, u64>,
    pub model_requests_by_route: BTreeMap<String, RouteTotals>,
    pub attempt_failures: u64,
    /// tool name -> outcome -> count
    pub tool_invocations: BTreeMap<String, BTreeMap<String, u64>>,
    pub approvals_by_decision: BTreeMap<String, u64>,
    pub approval_wait_ms: u64,
    /// backend -> exit_class -> count
    pub process_runs: BTreeMap<String, BTreeMap<String, u64>>,
    pub process_duration_ms: BTreeMap<String, u64>,
    /// backend -> error category -> count
    pub sandbox_errors: BTreeMap<String, BTreeMap<String, u64>>,
    /// backend -> limit kind -> count
    pub limit_hits: BTreeMap<String, BTreeMap<String, u64>>,
    pub cleanup_unconfirmed: u64,
    /// backend -> event time (ms) of the last process run, whatever its result.
    #[serde(default)]
    pub last_process_run_ms: BTreeMap<String, u64>,
    /// backend -> event time (ms) of the last run with exit class `zero` and confirmed cleanup.
    #[serde(default)]
    pub last_process_success_ms: BTreeMap<String, u64>,
    pub subagents_active: u64,
    pub subagents_total: u64,
    /// Live gauge of unresolved native cleanups; absent when not observed,
    /// for example when derived from stored sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_pending: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSnapshot {
    pub session_id: String,
    pub run_id: String,
    pub status: String,
    pub started_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub werk_request_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema_version: u32,
    pub observed_at_ms: u64,
    pub totals: Totals,
    pub active_runs: Vec<RunSnapshot>,
    pub recent_runs: Vec<RunSnapshot>,
}

// -------------------------------------------------------------- the folder

#[derive(Default)]
struct SessionTrack {
    tools: BTreeMap<String, &'static str>,
    approvals: BTreeMap<String, u64>,
    jobs_counted: BTreeSet<String>,
}

#[derive(Default)]
struct Records {
    totals: Totals,
    active: BTreeMap<(String, String), RunSnapshot>,
    recent: VecDeque<RunSnapshot>,
    sessions: BTreeMap<String, SessionTrack>,
    subagents: BTreeSet<String>,
}

fn bump(map: &mut BTreeMap<String, u64>, key: &str, by: u64) {
    let slot = map.entry(key.to_owned()).or_default();
    *slot = slot.saturating_add(by);
}

impl Records {
    fn track(&mut self, session: &str) -> Option<&mut SessionTrack> {
        if !self.sessions.contains_key(session) && self.sessions.len() >= MAX_SESSIONS {
            return None;
        }
        Some(self.sessions.entry(session.to_owned()).or_default())
    }

    fn apply(&mut self, e: &WorkerEvent) {
        match &e.event {
            EventKind::RunState { status } => self.run_state(e, *status),
            EventKind::ModelCompleted {
                usage, metadata, ..
            } => {
                let route = route_label(metadata["route"].as_str());
                let entry = self
                    .totals
                    .model_requests_by_route
                    .entry(route.to_owned())
                    .or_default();
                entry.requests = entry.requests.saturating_add(1);
                if let Some(usage) = usage {
                    let add = |slot: &mut u64, n: Option<u64>| {
                        *slot = slot.saturating_add(n.unwrap_or(0))
                    };
                    add(&mut entry.input_tokens, usage.input_tokens);
                    add(&mut entry.output_tokens, usage.output_tokens);
                    add(&mut entry.cached_tokens, usage.cached_tokens);
                }
                if let (Some(run_id), Some(id)) = (
                    e.run_id.as_deref(),
                    metadata["werk_request_id"]
                        .as_str()
                        .and_then(safe_request_id),
                ) && let Some(run) = self
                    .active
                    .get_mut(&(e.session_id.clone(), run_id.to_owned()))
                    && run.werk_request_ids.len() < MAX_REQUEST_IDS_PER_RUN
                    && !run.werk_request_ids.iter().any(|known| known == id)
                {
                    run.werk_request_ids.push(id.to_owned());
                }
            }
            EventKind::AttemptFailed { .. } => {
                self.totals.attempt_failures = self.totals.attempt_failures.saturating_add(1);
            }
            EventKind::ToolPrepared {
                invocation_id,
                name,
            } => {
                if let Some(track) = self.track(&e.session_id)
                    && track.tools.len() < MAX_PENDING_PER_SESSION
                {
                    track.tools.insert(invocation_id.clone(), tool_label(name));
                }
            }
            EventKind::ToolCompleted {
                invocation_id,
                result,
            } => {
                let name = self
                    .sessions
                    .get_mut(&e.session_id)
                    .and_then(|t| t.tools.remove(invocation_id))
                    .unwrap_or("other");
                bump(
                    self.totals
                        .tool_invocations
                        .entry(name.to_owned())
                        .or_default(),
                    outcome_label(&result.status),
                    1,
                );
                self.receipt(&e.session_id, e.timestamp_ms, result);
            }
            EventKind::ApprovalRequested { request } => {
                if let Some(track) = self.track(&e.session_id)
                    && track.approvals.len() < MAX_PENDING_PER_SESSION
                {
                    track
                        .approvals
                        .insert(request.request_id.clone(), e.timestamp_ms);
                }
            }
            EventKind::ApprovalResolved {
                request_id,
                decision,
            } => {
                bump(
                    &mut self.totals.approvals_by_decision,
                    decision_label(decision),
                    1,
                );
                if let Some(since) = self
                    .sessions
                    .get_mut(&e.session_id)
                    .and_then(|t| t.approvals.remove(request_id))
                {
                    self.totals.approval_wait_ms = self
                        .totals
                        .approval_wait_ms
                        .saturating_add(e.timestamp_ms.saturating_sub(since));
                }
            }
            EventKind::Subagent {
                session_id, status, ..
            } => {
                if status.terminal() {
                    if !self.subagents.remove(session_id) {
                        self.totals.subagents_total = self.totals.subagents_total.saturating_add(1);
                    }
                } else if self.subagents.len() < MAX_ACTIVE_SUBAGENTS
                    && self.subagents.insert(session_id.clone())
                {
                    self.totals.subagents_total = self.totals.subagents_total.saturating_add(1);
                }
                self.totals.subagents_active = self.subagents.len() as u64;
            }
            _ => {}
        }
    }

    fn run_state(&mut self, e: &WorkerEvent, status: RunStatus) {
        let Some(run_id) = e.run_id.as_deref() else {
            return;
        };
        let key = (e.session_id.clone(), run_id.to_owned());
        if status.terminal() {
            let mut run = self.active.remove(&key).unwrap_or_else(|| {
                self.totals.runs_started = self.totals.runs_started.saturating_add(1);
                RunSnapshot {
                    session_id: e.session_id.clone(),
                    run_id: run_id.to_owned(),
                    started_ms: e.timestamp_ms,
                    ..RunSnapshot::default()
                }
            });
            run.status = status_label(status).into();
            run.finished_ms = Some(e.timestamp_ms);
            bump(&mut self.totals.runs_by_status, status_label(status), 1);
            if self.recent.len() >= MAX_RECENT_RUNS {
                self.recent.pop_front();
            }
            self.recent.push_back(run);
        } else if let Some(run) = self.active.get_mut(&key) {
            run.status = status_label(status).into();
        } else if self.active.len() < MAX_ACTIVE_RUNS {
            self.totals.runs_started = self.totals.runs_started.saturating_add(1);
            self.active.insert(
                key,
                RunSnapshot {
                    session_id: e.session_id.clone(),
                    run_id: run_id.to_owned(),
                    status: status_label(status).into(),
                    started_ms: e.timestamp_ms,
                    ..RunSnapshot::default()
                },
            );
        } else {
            self.totals.runs_started = self.totals.runs_started.saturating_add(1);
        }
        self.totals.runs_active = self.active.len() as u64;
    }

    /// Fold the content-free `sandbox_receipt` of a process result, once per job.
    fn receipt(&mut self, session: &str, at_ms: u64, result: &crate::core::ToolResult) {
        let Some(receipt) = result.data.get("sandbox_receipt").filter(|r| r.is_object()) else {
            return;
        };
        if let Some(job) = result.data["job_id"].as_str() {
            let Some(track) = self.track(session) else {
                return;
            };
            if track.jobs_counted.contains(job)
                || track.jobs_counted.len() >= MAX_COUNTED_JOBS
                || !track.jobs_counted.insert(job.to_owned())
            {
                return;
            }
        }
        let backend = backend_label(receipt["backend"].as_str().unwrap_or(""));
        let class = pick(
            receipt["exit_class"].as_str().unwrap_or(""),
            EXIT_CLASSES,
            "nonzero",
        );
        bump(
            self.totals
                .process_runs
                .entry(backend.to_owned())
                .or_default(),
            class,
            1,
        );
        let newest = |map: &mut BTreeMap<String, u64>| {
            let slot = map.entry(backend.to_owned()).or_default();
            *slot = (*slot).max(at_ms);
        };
        newest(&mut self.totals.last_process_run_ms);
        if class == "zero" && receipt["cleanup_confirmed"] == Value::Bool(true) {
            newest(&mut self.totals.last_process_success_ms);
        }
        if let Some(ms) = receipt["duration_ms"].as_u64() {
            bump(&mut self.totals.process_duration_ms, backend, ms);
        }
        if let Some(limit) = receipt["limit"]
            .as_str()
            .filter(|l| LIMIT_KINDS.contains(l))
        {
            bump(
                self.totals
                    .limit_hits
                    .entry(backend.to_owned())
                    .or_default(),
                limit,
                1,
            );
        }
        if receipt["cleanup_confirmed"] == Value::Bool(false) {
            self.totals.cleanup_unconfirmed = self.totals.cleanup_unconfirmed.saturating_add(1);
        }
        if let Some(code) = result.error_code.as_deref() {
            // The catalog category is derived from the code, never stored.
            let category = crate::error_guide::category(code).as_str();
            bump(
                self.totals
                    .sandbox_errors
                    .entry(backend.to_owned())
                    .or_default(),
                category,
                1,
            );
        }
    }
}

/// Process-wide or standalone telemetry state.
pub struct Telemetry {
    records: Mutex<Records>,
    /// `u64::MAX` means never observed.
    cleanup_pending: AtomicU64,
}
impl Default for Telemetry {
    fn default() -> Self {
        Self {
            records: Mutex::new(Records::default()),
            cleanup_pending: AtomicU64::new(u64::MAX),
        }
    }
}
impl Telemetry {
    pub fn new() -> Self {
        Self::default()
    }
    fn lock(&self) -> MutexGuard<'_, Records> {
        self.records.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Cheap on the hot path: streaming deltas and bookkeeping events never lock.
    pub fn record(&self, event: &WorkerEvent) {
        if matches!(
            event.event,
            EventKind::TextDelta { .. }
                | EventKind::ToolDelta { .. }
                | EventKind::ModelRequest { .. }
                | EventKind::ContextPlanned { .. }
                | EventKind::StepStarted { .. }
                | EventKind::StepCompleted { .. }
                | EventKind::CommandAccepted { .. }
                | EventKind::PlanUpdated { .. }
                | EventKind::ToolStarted { .. }
        ) {
            return;
        }
        self.lock().apply(event);
    }
    /// Drop the per-session bookkeeping of a session that will not be fed again,
    /// so folding many stored sessions never exhausts the tracked-session cap.
    /// Run counters and active runs are kept.
    pub fn finish_session(&self, session_id: &str) {
        self.lock().sessions.remove(session_id);
    }
    /// Set the number of unresolved native cleanups.
    pub fn set_cleanup_pending(&self, pending: u64) {
        self.cleanup_pending.store(pending, Ordering::Relaxed);
    }
    /// Record one more unresolved native cleanup.
    pub fn add_cleanup_pending(&self) {
        // Explicit CAS loop (MSRV 1.88 has no `try_update`, and newer Rust
        // deprecates `fetch_update`).
        let mut current = self.cleanup_pending.load(Ordering::Relaxed);
        loop {
            let next = if current == u64::MAX {
                1
            } else {
                current.saturating_add(1)
            };
            match self.cleanup_pending.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        let records = self.lock();
        let mut totals = records.totals.clone();
        totals.cleanup_pending = match self.cleanup_pending.load(Ordering::Relaxed) {
            u64::MAX => None,
            n => Some(n),
        };
        Snapshot {
            schema_version: SCHEMA_VERSION,
            observed_at_ms: now_ms(),
            totals,
            active_runs: records.active.values().cloned().collect(),
            recent_runs: records.recent.iter().cloned().collect(),
        }
    }
}

/// Live telemetry of this process, fed from `SessionData::emit`.
pub fn global() -> &'static Telemetry {
    static GLOBAL: OnceLock<Telemetry> = OnceLock::new();
    GLOBAL.get_or_init(Telemetry::new)
}

/// Derive the same totals from persisted sessions, in event order per session.
pub fn aggregate(sessions: &[SessionData]) -> Snapshot {
    let telemetry = Telemetry::new();
    for session in sessions {
        for event in &session.events {
            telemetry.record(event);
        }
        telemetry.finish_session(&session.id);
    }
    telemetry.snapshot()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::core::{ApprovalRequest, ArtifactRef, Usage, WorkerEvent};

    fn ev(session: &str, run: Option<&str>, ts: u64, event: EventKind) -> WorkerEvent {
        WorkerEvent {
            schema_version: 1,
            event_id: format!("evt_{ts}"),
            session_id: session.into(),
            run_id: run.map(str::to_owned),
            cursor: ts,
            timestamp_ms: ts,
            event,
        }
    }
    fn output(
        exit: Option<i32>,
        timed_out: bool,
        cancelled: bool,
        truncated: bool,
    ) -> ProcessOutput {
        ProcessOutput {
            exit_code: exit,
            stdout: "SECRET-STDOUT C:\\Users\\victim\\secret.txt".into(),
            stderr: "SECRET-STDERR".into(),
            truncated,
            cancelled,
            timed_out,
            observations: Default::default(),
            network: None,
            attachment_notes: Vec::new(),
        }
    }
    pub(crate) fn session(id: &str, events: Vec<WorkerEvent>) -> SessionData {
        SessionData {
            title: None,
            parent: None,
            schema_version: 1,
            id: id.into(),
            revision: 0,
            workspace: "C:\\secret\\workspace".into(),
            workspace_identity: "id".into(),
            inference_disclosure_binding: None,
            sandbox_id: "sbx".into(),
            principal: "p".into(),
            profile: crate::profiles::AgentProfile::bundled(
                crate::profiles::AgentProfile::names()[0],
            )
            .unwrap(),
            profile_hash: "h".into(),
            policy: Default::default(),
            metadata: Value::Null,
            messages: vec![],
            runs: vec![],
            commands: BTreeMap::new(),
            events,
            skill_snapshots: BTreeMap::new(),
            compactions: vec![],
        }
    }
    fn tool_result(data: Value, code: Option<&str>) -> crate::core::ToolResult {
        crate::core::ToolResult {
            status: if code.is_some() {
                Outcome::Failed
            } else {
                Outcome::Succeeded
            },
            data,
            error_code: code.map(str::to_owned),
            artifacts: Vec::<ArtifactRef>::new(),
            truncated: false,
            images: vec![],
            ww_receipt: None,
        }
    }

    /// A session as a host would persist it: event cursors are 1..=n.
    pub(crate) fn stored_session(id: &str) -> SessionData {
        let mut data = session(id, stream(id));
        for (i, event) in data.events.iter_mut().enumerate() {
            event.cursor = i as u64 + 1;
        }
        data
    }

    /// A realistic stream, including secret-looking content that must never surface.
    pub(crate) fn stream(session: &str) -> Vec<WorkerEvent> {
        let run = Some("run_a");
        let secret_receipt = receipt_for_output(
            "windows-account-job-tree",
            1500,
            &ProcessOutput {
                observations: crate::runtime::ProcessObservations {
                    total_processes: Some(3),
                    limit: Some("process"),
                },
                ..output(Some(1), false, false, false)
            },
        );
        vec![
            ev(session, None, 1, EventKind::SessionCreated),
            ev(
                session,
                run,
                2,
                EventKind::RunState {
                    status: RunStatus::Running,
                },
            ),
            ev(
                session,
                run,
                3,
                EventKind::TextDelta {
                    attempt_id: "a".into(),
                    text: "SECRET-PROMPT-TEXT".into(),
                },
            ),
            ev(
                session,
                run,
                4,
                EventKind::ModelCompleted {
                    attempt_id: "a".into(),
                    usage: Some(Usage {
                        input_tokens: Some(100),
                        output_tokens: Some(20),
                        cached_tokens: None,
                    }),
                    metadata: json!({"route":"local","transport":"werk_protocol",
                        "route_name":"home","werk_request_id":"req_abc123"}),
                },
            ),
            ev(
                session,
                run,
                5,
                EventKind::AttemptFailed {
                    attempt_id: "b".into(),
                    code: "timeout".into(),
                },
            ),
            ev(
                session,
                run,
                6,
                EventKind::ModelCompleted {
                    attempt_id: "c".into(),
                    usage: None,
                    metadata: json!({"route":"remote"}),
                },
            ),
            ev(
                session,
                run,
                7,
                EventKind::ToolPrepared {
                    invocation_id: "inv1".into(),
                    name: "process.run".into(),
                },
            ),
            ev(
                session,
                run,
                8,
                EventKind::ApprovalRequested {
                    request: ApprovalRequest {
                        request_id: "apr1".into(),
                        session_id: session.into(),
                        run_id: "run_a".into(),
                        invocation_id: "inv1".into(),
                        arguments_hash: "h".into(),
                        description: json!({"argv":["SECRET-ARGV","C:\\secret"]}),
                        expires_at_ms: 0,
                        decision: None,
                    },
                },
            ),
            ev(
                session,
                run,
                2008,
                EventKind::ApprovalResolved {
                    request_id: "apr1".into(),
                    decision: ApprovalDecision::AllowOnce,
                },
            ),
            ev(
                session,
                run,
                2010,
                EventKind::ToolCompleted {
                    invocation_id: "inv1".into(),
                    result: tool_result(
                        json!({"stdout":"SECRET-STDOUT","sandbox_receipt":secret_receipt}),
                        None,
                    ),
                },
            ),
            ev(
                session,
                run,
                2011,
                EventKind::ToolPrepared {
                    invocation_id: "inv2".into(),
                    name: "mcp.SECRET-TOOL-NAME".into(),
                },
            ),
            ev(
                session,
                run,
                2012,
                EventKind::ToolCompleted {
                    invocation_id: "inv2".into(),
                    result: tool_result(
                        json!({"sandbox_receipt": receipt_for_error(
                            "windows-lpac-job", 5, &WorkerError::new("cleanup_failed", "x"))}),
                        Some("cleanup_failed"),
                    ),
                },
            ),
            ev(
                session,
                None,
                2013,
                EventKind::Subagent {
                    session_id: "child1".into(),
                    goal: "SECRET-GOAL".into(),
                    status: RunStatus::Running,
                    error: None,
                },
            ),
            ev(
                session,
                None,
                2014,
                EventKind::Subagent {
                    session_id: "child1".into(),
                    goal: "SECRET-GOAL".into(),
                    status: RunStatus::Completed,
                    error: None,
                },
            ),
            ev(
                session,
                run,
                2020,
                EventKind::RunState {
                    status: RunStatus::Completed,
                },
            ),
            ev(
                session,
                Some("run_b"),
                2021,
                EventKind::RunState {
                    status: RunStatus::Running,
                },
            ),
        ]
    }

    #[test]
    fn route_classification_is_literal_loopback_only() {
        use crate::providers::route_class;
        assert_eq!(route_class("http://127.0.0.1:8080/"), Some("local"));
        assert_eq!(route_class("http://[::1]:8080/"), Some("local"));
        assert_eq!(route_class("https://api.example.com/"), Some("remote"));
        // A name is not a literal loopback address.
        assert_eq!(route_class("http://localhost:8080/"), Some("remote"));
        assert_eq!(
            route_class("http://127.0.0.1.evil.example/"),
            Some("remote")
        );
        assert_eq!(route_class("not a url"), None);
        assert_eq!(route_label(Some("local")), "local");
        assert_eq!(route_label(Some("anything")), "unknown");
        assert_eq!(route_label(None), "unknown");
    }

    #[test]
    fn request_id_recovered_only_from_protocol_error_suffix() {
        use crate::providers::request_id_from_error;
        assert_eq!(
            request_id_from_error("Boom [request req_abc-1]").as_deref(),
            Some("req_abc-1")
        );
        assert_eq!(request_id_from_error("Boom [request ../etc]"), None);
        assert_eq!(request_id_from_error("no id here"), None);
    }

    #[test]
    fn assembler_merges_request_id_with_timing_metadata() {
        use crate::providers::{ModelDelta, ResponseAssembler};
        let mut assembler = ResponseAssembler::default();
        for value in [
            json!({"werk_request_id": "req_1"}),
            json!({"werk": {"timings": {"total_seconds": 1.5}}}),
        ] {
            assembler
                .push(&ModelDelta::Metadata { value }, 1024)
                .unwrap();
        }
        assert_eq!(assembler.metadata["werk_request_id"], "req_1");
        assert_eq!(assembler.metadata["werk"]["timings"]["total_seconds"], 1.5);
    }

    #[test]
    fn the_linux_tree_backend_is_a_known_label() {
        assert_eq!(backend_label("bubblewrap-tree"), "bubblewrap-tree");
        assert_eq!(backend_label("bubblewrap"), "bubblewrap");
        assert_eq!(backend_label("made-up"), "other");
        let out = ProcessOutput {
            observations: crate::runtime::ProcessObservations {
                total_processes: Some(7),
                limit: Some("memory"),
            },
            ..output(Some(137), false, false, false)
        };
        let receipt = receipt_for_output("bubblewrap-tree", 9, &out);
        assert_eq!(receipt["backend"], "bubblewrap-tree");
        assert_eq!(receipt["limit"], "memory");
        assert_eq!(receipt["total_processes"], 7);
    }

    #[test]
    fn receipt_for_each_exit_class() {
        let cases = [
            (output(Some(0), false, false, false), "zero"),
            (output(Some(2), false, false, false), "nonzero"),
            (output(None, false, false, false), "nonzero"),
            (output(Some(1), true, false, false), "timeout"),
            (output(None, false, true, false), "cancelled"),
        ];
        for (out, class) in cases {
            let r = receipt_for_output("bubblewrap", 42, &out);
            assert_eq!(r["schema"], 1);
            assert_eq!(r["backend"], "bubblewrap");
            assert_eq!(r["duration_ms"], 42);
            assert_eq!(r["exit_class"], class);
            assert_eq!(r["cleanup_confirmed"], true);
            assert!(r.get("limit").is_none(), "limit absent unless observed");
            assert!(
                r.get("total_processes").is_none(),
                "unknown is absent, not 0"
            );
        }
        let failed = receipt_for_error(
            "bubblewrap",
            3,
            &WorkerError::new("sandbox_unavailable", "m"),
        );
        assert_eq!(failed["exit_class"], "start_failed");
        assert_eq!(failed["cleanup_confirmed"], true);
        let unclean = receipt_for_error("bubblewrap", 3, &WorkerError::new("cleanup_failed", "m"));
        assert_eq!(unclean["cleanup_confirmed"], false);
        let cancelled = receipt_for_error("bubblewrap", 3, &WorkerError::new("cancelled", "m"));
        assert_eq!(cancelled["exit_class"], "cancelled");
    }

    #[test]
    fn receipt_carries_proxy_counts_but_never_host_names() {
        let mut out = output(Some(0), false, false, false);
        // Without the proxy the receipt is exactly what it was before.
        assert!(
            receipt_for_output("windows-account-job-tree", 1, &out)
                .get("network")
                .is_none()
        );
        out.network = Some(crate::runtime::NetworkObservation {
            allowed_connections: 3,
            denied_connections: 2,
            denied_hosts: vec!["secret-host.example:443".into()],
            hosts_approved: 4,
            unavailable: None,
        });
        let receipt = receipt_for_output("windows-account-job-tree", 1, &out);
        assert_eq!(receipt["schema"], 1);
        assert_eq!(
            receipt["network"],
            json!({"allowed_connections": 3, "denied_connections": 2})
        );
        assert!(!receipt.to_string().contains("secret-host"));
        // A network that was not offered reports no counts at all.
        out.network.as_mut().unwrap().unavailable = Some("probe failed".into());
        assert!(
            receipt_for_output("windows-account-job-tree", 1, &out)
                .get("network")
                .is_none()
        );
    }

    #[test]
    fn limit_mapping_and_unknown_values() {
        let mut out = output(Some(1), false, false, true);
        // Truncated output alone reports "output".
        assert_eq!(receipt_for_output("bubblewrap", 1, &out)["limit"], "output");
        // A backend-observed limit takes precedence.
        for kind in ["process", "memory", "cpu"] {
            out.observations.limit = Some(kind);
            assert_eq!(
                receipt_for_output("windows-account-job-tree", 1, &out)["limit"],
                kind
            );
        }
        out.observations.total_processes = Some(7);
        assert_eq!(
            receipt_for_output("windows-account-job-tree", 1, &out)["total_processes"],
            7
        );
        // Unknown labels are sanitised, never passed through.
        let r = sandbox_receipt(
            "C:\\evil\\backend",
            1,
            "weird",
            Some("secret-limit"),
            None,
            true,
        );
        assert_eq!(r["backend"], "other");
        assert_eq!(r["exit_class"], "nonzero");
        assert!(r.get("limit").is_none());
        let keys: BTreeSet<_> = receipt_for_output("bubblewrap", 1, &out)
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert!(
            keys.is_subset(
                &[
                    "schema",
                    "backend",
                    "duration_ms",
                    "exit_class",
                    "limit",
                    "total_processes",
                    "cleanup_confirmed"
                ]
                .iter()
                .map(|s| s.to_string())
                .collect()
            )
        );
    }

    #[test]
    fn totals_fold_expected_values() {
        let t = Telemetry::new();
        for e in stream("s1") {
            t.record(&e);
        }
        let s = t.snapshot();
        let totals = &s.totals;
        assert_eq!(s.schema_version, 1);
        assert_eq!(totals.runs_by_status["completed"], 1);
        assert_eq!(totals.runs_started, 2);
        assert_eq!(totals.runs_active, 1);
        assert_eq!(totals.model_requests_by_route["local"].requests, 1);
        assert_eq!(totals.model_requests_by_route["local"].input_tokens, 100);
        assert_eq!(totals.model_requests_by_route["remote"].requests, 1);
        assert_eq!(totals.attempt_failures, 1);
        assert_eq!(totals.tool_invocations["process.run"]["succeeded"], 1);
        assert_eq!(totals.tool_invocations["other"]["failed"], 1);
        assert_eq!(totals.approvals_by_decision["allow_once"], 1);
        assert_eq!(totals.approval_wait_ms, 2000);
        assert_eq!(
            totals.process_runs["windows-account-job-tree"]["nonzero"],
            1
        );
        assert_eq!(totals.process_runs["windows-lpac-job"]["start_failed"], 1);
        assert_eq!(totals.limit_hits["windows-account-job-tree"]["process"], 1);
        assert_eq!(totals.cleanup_unconfirmed, 1);
        assert_eq!(
            totals.sandbox_errors["windows-lpac-job"]
                [crate::error_guide::category("cleanup_failed").as_str()],
            1
        );
        assert_eq!(totals.subagents_total, 1);
        assert_eq!(totals.subagents_active, 0);
        assert_eq!(totals.cleanup_pending, None);
        let run = &s.recent_runs[0];
        assert_eq!(run.werk_request_ids, vec!["req_abc123".to_string()]);
        t.add_cleanup_pending();
        assert_eq!(t.snapshot().totals.cleanup_pending, Some(1));
    }

    #[test]
    fn a_job_receipt_is_counted_once_however_often_it_is_polled() {
        let t = Telemetry::new();
        let r = receipt_for_output("bubblewrap", 10, &output(Some(0), false, false, false));
        for i in 0..3 {
            t.record(&ev(
                "s",
                Some("r"),
                i,
                EventKind::ToolCompleted {
                    invocation_id: format!("i{i}"),
                    result: tool_result(
                        json!({"job_id":"job_1","sandbox_receipt":r.clone()}),
                        None,
                    ),
                },
            ));
        }
        assert_eq!(t.snapshot().totals.process_runs["bubblewrap"]["zero"], 1);
    }

    #[test]
    fn live_totals_equal_aggregate_over_persisted_sessions() {
        let sessions = vec![session("s1", stream("s1")), session("s2", stream("s2"))];
        let live = Telemetry::new();
        // The live feed sees the sessions' events interleaved, as concurrent runs would.
        let (a, b) = (&sessions[0].events, &sessions[1].events);
        for i in 0..a.len().max(b.len()) {
            for events in [a, b] {
                if let Some(e) = events.get(i) {
                    live.record(e);
                }
            }
        }
        let live = live.snapshot();
        let derived = aggregate(&sessions);
        assert_eq!(live.totals, derived.totals);
        assert_eq!(live.active_runs, derived.active_runs);
        assert_eq!(live.totals.runs_by_status["completed"], 2);
        assert_eq!(live.totals.model_requests_by_route["local"].requests, 2);
    }

    #[test]
    fn emit_feeds_the_global_telemetry() {
        let mut data = session("session_emit_probe", vec![]);
        data.emit(
            Some("run_emit_probe"),
            EventKind::RunState {
                status: RunStatus::Running,
            },
        );
        let snapshot = global().snapshot();
        assert!(
            snapshot
                .active_runs
                .iter()
                .any(|r| r.run_id == "run_emit_probe")
        );
        data.emit(
            Some("run_emit_probe"),
            EventKind::RunState {
                status: RunStatus::Completed,
            },
        );
        assert!(
            !global()
                .snapshot()
                .active_runs
                .iter()
                .any(|r| r.run_id == "run_emit_probe")
        );
    }

    #[test]
    fn active_runs_and_recent_ring_are_bounded() {
        let t = Telemetry::new();
        for i in 0..(MAX_ACTIVE_RUNS + 50) {
            t.record(&ev(
                "s",
                Some(&format!("run_{i}")),
                i as u64,
                EventKind::RunState {
                    status: RunStatus::Running,
                },
            ));
        }
        let s = t.snapshot();
        assert_eq!(s.active_runs.len(), MAX_ACTIVE_RUNS);
        assert_eq!(s.totals.runs_started, (MAX_ACTIVE_RUNS + 50) as u64);
        for i in 0..(MAX_RECENT_RUNS + 20) {
            t.record(&ev(
                "s2",
                Some(&format!("done_{i}")),
                i as u64,
                EventKind::RunState {
                    status: RunStatus::Failed,
                },
            ));
        }
        let s = t.snapshot();
        assert_eq!(s.recent_runs.len(), MAX_RECENT_RUNS);
        assert_eq!(
            s.recent_runs.last().unwrap().run_id,
            format!("done_{}", MAX_RECENT_RUNS + 19)
        );
        // Request ids per run are capped, too (fresh state: the run table above is full).
        let t = Telemetry::new();
        for i in 0..(MAX_REQUEST_IDS_PER_RUN + 10) {
            t.record(&ev(
                "s3",
                Some("run_ids"),
                0,
                EventKind::RunState {
                    status: RunStatus::Running,
                },
            ));
            t.record(&ev(
                "s3",
                Some("run_ids"),
                1,
                EventKind::ModelCompleted {
                    attempt_id: "a".into(),
                    usage: None,
                    metadata: json!({"werk_request_id": format!("req_{i}")}),
                },
            ));
        }
        let ids = t
            .snapshot()
            .active_runs
            .into_iter()
            .find(|r| r.run_id == "run_ids")
            .unwrap()
            .werk_request_ids;
        assert_eq!(ids.len(), MAX_REQUEST_IDS_PER_RUN);
    }

    #[test]
    fn label_sets_are_bounded_by_whitelists() {
        let t = Telemetry::new();
        for i in 0..500 {
            let id = format!("inv{i}");
            t.record(&ev(
                "s",
                Some("r"),
                1,
                EventKind::ToolPrepared {
                    invocation_id: id.clone(),
                    name: format!("SECRET-tool-{i}"),
                },
            ));
            t.record(&ev("s", Some("r"), 2, EventKind::ToolCompleted {
                invocation_id: id,
                result: tool_result(
                    json!({"sandbox_receipt": sandbox_receipt(&format!("backend-{i}"), 1, &format!("class{i}"), None, None, true)}),
                    None,
                ),
            }));
        }
        let totals = t.snapshot().totals;
        assert_eq!(totals.tool_invocations.len(), 1);
        assert!(totals.tool_invocations.contains_key("other"));
        assert_eq!(totals.process_runs.len(), 1);
        assert!(totals.process_runs.contains_key("other"));
    }

    #[test]
    fn snapshot_is_content_free() {
        let sessions = vec![session("s1", stream("s1"))];
        let json = serde_json::to_string(&aggregate(&sessions)).unwrap();
        let live = Telemetry::new();
        for e in &sessions[0].events {
            live.record(e);
        }
        let live_json = serde_json::to_string(&live.snapshot()).unwrap();
        for text in [json, live_json] {
            for secret in [
                "SECRET",
                "victim",
                "secret.txt",
                "C:\\\\",
                "argv",
                "stdout",
                "stderr",
                "home",
                "werk_protocol",
                "workspace",
            ] {
                assert!(!text.contains(secret), "{secret} leaked into {text}");
            }
        }
    }
}
