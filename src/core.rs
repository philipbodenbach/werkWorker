use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

pub type Result<T> = std::result::Result<T, WorkerError>;

#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
#[error("{code}: {message}")]
pub struct WorkerError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub retry_after_ms: Option<u64>,
}
impl WorkerError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable: false,
            retry_after_ms: None,
        }
    }
    pub fn transient(code: &str) -> Self {
        Self {
            retryable: true,
            ..Self::new(code, "Provider attempt failed")
        }
    }
}
impl From<std::io::Error> for WorkerError {
    fn from(e: std::io::Error) -> Self {
        Self::new("io_error", format!("I/O operation failed ({:?})", e.kind()))
    }
}
impl From<serde_json::Error> for WorkerError {
    fn from(_: serde_json::Error) -> Self {
        Self::new("invalid_json", "Invalid JSON data")
    }
}
pub fn id(prefix: &str) -> String {
    format!("{prefix}_{}", uuid::Uuid::new_v4())
}
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub fn hash(bytes: impl AsRef<[u8]>) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes.as_ref()))
}
pub fn fingerprint(value: &impl Serialize) -> String {
    hash(serde_json::to_vec(value).expect("serializable contract"))
}
pub fn validate_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 160
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
    {
        return Err(WorkerError::new(
            "invalid_id",
            "Identifiers must be 1..160 safe ASCII characters",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    Developer,
    User,
    Assistant,
    Tool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Message {
    pub role: Role,
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<crate::attachments::ImageAttachment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}
impl Message {
    pub fn text(role: Role, content: impl Into<String>) -> Self {
        Self {
            role,
            content: content.into(),
            images: vec![],
            tool_calls: vec![],
            tool_call_id: None,
        }
    }
    pub fn tool(call_id: &str, result: &ToolResult) -> Self {
        let mut text_result = result.clone();
        text_result.images.clear();
        text_result.ww_receipt = None;
        Self {
            role: Role::Tool,
            content: serde_json::to_string(&text_result).expect("tool result"),
            images: result.images.clone(),
            tool_calls: vec![],
            tool_call_id: Some(call_id.into()),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Queued,
    Running,
    WaitingApproval,
    WaitingInput,
    Cancelling,
    Completed,
    Failed,
    Cancelled,
    Interrupted,
}
impl RunStatus {
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::Interrupted
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Ignore aggregate run cutoffs; keep per-request/process limits and all
    /// cancellation/recovery checks. Old snapshots default to finite budgets.
    pub continuous: bool,
    pub max_steps: u32,
    pub max_model_requests: u32,
    pub max_tool_invocations: u32,
    pub max_wall_ms: u64,
    pub max_output_bytes: usize,
    pub context_tokens: usize,
    pub reserve_output_tokens: usize,
    /// Initial reserve may grow up to this ceiling during recovery. None uses
    /// the provider's verified ceiling; unknown providers keep the initial cap.
    pub max_output_tokens: Option<usize>,
    pub max_retries: u32,
    pub max_repeated_calls: usize,
    /// One optional budgeted model summary of old assistant/tool groups.
    pub model_compaction: bool,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            continuous: false,
            max_steps: 48,
            max_model_requests: 60,
            max_tool_invocations: 64,
            max_wall_ms: 900_000,
            max_output_bytes: 65_536,
            context_tokens: 32_768,
            reserve_output_tokens: 2048,
            max_output_tokens: None,
            max_retries: 2,
            max_repeated_calls: 3,
            model_compaction: false,
        }
    }
}
impl Limits {
    /// No automatic aggregate run cutoff. Per-request, sandbox, retry and
    /// cancellation limits still apply; explicit legacy budgets keep their meaning.
    pub fn continuous() -> Self {
        let mut limits = Self::default();
        limits.remove_run_cutoffs();
        limits
    }
    pub fn remove_run_cutoffs(&mut self) {
        self.continuous = true;
    }
    pub(crate) fn steps_exhausted(&self, used: u32) -> bool {
        !self.continuous && used >= self.max_steps
    }
    pub(crate) fn requests_exhausted(&self, used: u32) -> bool {
        !self.continuous && used >= self.max_model_requests
    }
    pub(crate) fn tools_exceeded(&self, used: u32) -> bool {
        !self.continuous && used > self.max_tool_invocations
    }
    pub fn validate(&self) -> Result<()> {
        if self.max_steps == 0
            || self.max_steps > 1000
            || self.max_model_requests == 0
            || self.max_model_requests > 2000
            || self.max_tool_invocations > 4096
            || self.max_wall_ms == 0
            || self.max_wall_ms > 86_400_000
            || !(256..=1_048_576).contains(&self.max_output_bytes)
            || self.reserve_output_tokens == 0
            || self
                .max_output_tokens
                .is_some_and(|cap| cap < self.reserve_output_tokens || cap > 2_000_000)
            || self.context_tokens <= self.reserve_output_tokens.saturating_add(512)
            || self.context_tokens > 2_000_000
            || self.max_retries > 8
        {
            return Err(WorkerError::new(
                "invalid_limits",
                "Run limits are outside supported bounds",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Internal,
    Read,
    Write,
    Process,
    NetworkRead,
    ExternalWrite,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub version: String,
    pub description: String,
    pub input_schema: Value,
    pub effect: Effect,
    pub timeout_ms: u64,
    pub output_limit: usize,
    pub concurrency_safe: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Succeeded,
    Failed,
    Denied,
    ValidationError,
    CancelledBeforeStart,
    OutcomeUnknown,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub id: String,
    pub session_id: String,
    pub run_id: String,
    pub bytes: usize,
    pub sha256: String,
    pub expires_at_ms: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub status: Outcome,
    pub data: Value,
    pub error_code: Option<String>,
    pub artifacts: Vec<ArtifactRef>,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<crate::attachments::ImageAttachment>,
    /// Host-written, content-free link to the native job and outputs this result made known.
    /// It lives beside `data` (never inside it), so a server cannot forge it and truncating
    /// `data` cannot drop it. It is not part of the model-visible tool message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ww_receipt: Option<WwReceipt>,
}
/// What a native (Werk Protocol) result made known: the job and the output ids, bound to the
/// origin and the credential name that obtained them. Holds no content and no secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WwReceipt {
    pub origin: String,
    /// The non-secret name of the credential (secret environment name or settings entry id);
    /// `None` for an unauthenticated connection. Never a hash of the key.
    #[serde(default)]
    pub credential_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default)]
    pub output_ids: Vec<String>,
}
/// A job or output reference as the tools see it: derived from a [`WwReceipt`], or, for a
/// result stored before receipts existed (`legacy`), from the origin the call was prepared for.
/// A legacy reference names jobs only, never outputs, and carries no credential binding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeRef {
    pub origin: String,
    pub credential_ref: Option<String>,
    pub legacy: bool,
    pub job_id: Option<String>,
    pub output_ids: Vec<String>,
}
impl From<&WwReceipt> for NativeRef {
    fn from(receipt: &WwReceipt) -> Self {
        Self {
            origin: receipt.origin.clone(),
            credential_ref: receipt.credential_ref.clone(),
            legacy: false,
            job_id: receipt.job_id.clone(),
            output_ids: receipt.output_ids.clone(),
        }
    }
}
impl ToolResult {
    pub fn ok(data: Value) -> Self {
        Self {
            status: Outcome::Succeeded,
            data,
            error_code: None,
            artifacts: vec![],
            truncated: false,
            images: vec![],
            ww_receipt: None,
        }
    }
    pub fn error(status: Outcome, code: &str) -> Self {
        Self {
            status,
            data: Value::Null,
            error_code: Some(code.into()),
            artifacts: vec![],
            truncated: false,
            images: vec![],
            ww_receipt: None,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InvocationStatus {
    Prepared,
    AwaitingApproval,
    Running,
    Finished,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInvocation {
    /// Additional request-local constraints; the registered definition remains
    /// the authority for tool identity, effects and host permission checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_input_schema: Option<Value>,
    pub invocation_id: String,
    pub step_id: String,
    pub message_index: usize,
    pub call: ToolCall,
    pub definition: Option<ToolDefinition>,
    pub status: InvocationStatus,
    pub prepared: Value,
    pub result: Option<ToolResult>,
    pub approval: Option<ApprovalRequest>,
    pub interaction: Option<InteractionRequest>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub session_id: String,
    pub run_id: String,
    pub invocation_id: String,
    pub arguments_hash: String,
    pub description: Value,
    pub expires_at_ms: u64,
    pub decision: Option<ApprovalDecision>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    AllowOnce,
    Deny,
    AllowSameArguments,
    /// Remember workspace access for this file tool, or exact prepared
    /// arguments (including process sandbox contract) for other effects,
    /// in the owning root session.
    AllowForSession,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteractionRequest {
    pub request_id: String,
    pub question: String,
    pub choices: Vec<String>,
    pub answer: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Metrics {
    pub steps: u32,
    pub model_requests: u32,
    pub tool_invocations: u32,
    pub first_text_ms: Option<u64>,
    pub first_tool_ms: Option<u64>,
    pub approval_wait_ms: u64,
    pub total_ms: Option<u64>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub estimated_input_tokens: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextSnapshot {
    pub id: String,
    pub hash: String,
    pub estimated_tokens: usize,
    pub message_count: usize,
    pub omitted_messages: Vec<usize>,
    pub summary: Option<String>,
    /// Selection checkpoint only; token counts are always revalidated against
    /// the current provider, tools, reasoning and output/context limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ContextSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planning: Option<ContextPlanning>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextPlanning {
    pub reused_selection: bool,
    pub provider_estimates: usize,
    pub input_tokens_before: usize,
    pub compaction_candidates: usize,
    pub ineffective_compaction: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextSource {
    pub message_count: usize,
    pub hash: String,
    /// Only this projection's bounded extractive text. Model summaries are
    /// reconstructed separately from canonical compaction records.
    #[serde(default)]
    pub excerpt: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionRecord {
    pub id: String,
    pub run_id: String,
    pub attempt_id: String,
    pub message_indices: Vec<usize>,
    pub source_hash: String,
    pub summary: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelAttempt {
    pub attempt_id: String,
    pub step_id: String,
    pub started_at_ms: u64,
    pub completed: bool,
    pub error: Option<WorkerError>,
    /// Content-free route facts of a failed attempt (route, transport,
    /// route_name, werk_request_id); absent when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<Value>,
    pub partial_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GenerationRecovery {
    pub target_output_tokens: Option<usize>,
    pub initial_output_tokens: Option<usize>,
    pub last_failed_output_tokens: Option<usize>,
    pub split_required: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Run {
    #[serde(default)]
    pub tree_model_requests: u32,
    #[serde(default)]
    pub children: Vec<crate::agents::ChildRecord>,
    pub id: String,
    pub status: RunStatus,
    pub input: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_images: Vec<crate::attachments::ImageAttachment>,
    pub limits: Limits,
    pub output_schema: Option<Value>,
    pub started_at_ms: u64,
    pub deadline_ms: u64,
    #[serde(default)]
    pub approval_wait_started_at_ms: Option<u64>,
    #[serde(default)]
    pub generation_recovery: GenerationRecovery,
    pub history_start: usize,
    pub final_text: Option<String>,
    pub error: Option<WorkerError>,
    pub metrics: Metrics,
    pub attempts: Vec<ModelAttempt>,
    pub contexts: Vec<ContextSnapshot>,
    pub invocations: Vec<ToolInvocation>,
    pub steering: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steering_messages: Vec<Message>,
    /// Accepted steering is in canonical history but has not reached a model request yet.
    #[serde(default)]
    pub steering_context_pending: bool,
    pub plan: Value,
    pub similar_grants: Vec<String>,
    pub repaired_output: bool,
}
impl Run {
    pub(crate) fn wall_budget_expired(&self, now: u64) -> bool {
        self.approval_wait_started_at_ms.is_none()
            && self.deadline_ms > 0
            && now >= self.deadline_ms
    }
    pub(crate) fn resume_approval_clock(&mut self, now: u64) {
        if let Some(started) = self.approval_wait_started_at_ms.take() {
            let elapsed = now.saturating_sub(started);
            self.metrics.approval_wait_ms = self.metrics.approval_wait_ms.saturating_add(elapsed);
            if self.deadline_ms != 0 {
                self.deadline_ms = self.deadline_ms.saturating_add(elapsed);
            }
        }
    }
    /// Count repetitions in the current workspace revision. A different successful
    /// write/process can change the next result (e.g. edit, then rerun a test).
    /// Process effects are deliberately conservative: even shell commands can write.
    /// Identical commands never reset themselves; overall run budgets still apply.
    pub fn repeated_calls_without_progress(&self, call: &ToolCall) -> usize {
        let mut count = 0;
        for invocation in self.invocations.iter().rev() {
            if invocation.call.name == call.name && invocation.call.arguments == call.arguments {
                count += 1;
            } else if invocation
                .result
                .as_ref()
                .is_some_and(|r| r.status == Outcome::Succeeded)
                && invocation
                    .definition
                    .as_ref()
                    .is_some_and(|d| matches!(d.effect, Effect::Write | Effect::Process))
            {
                break;
            }
        }
        count
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResult {
    pub session_id: String,
    pub run_id: String,
    pub status: RunStatus,
    pub text: Option<String>,
    pub error: Option<WorkerError>,
    pub metrics: Metrics,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStatus {
    Accepted,
    Duplicate,
    Rejected,
    AlreadyTerminal,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandReceipt {
    pub command_id: String,
    pub status: ReceiptStatus,
    pub run_id: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCommand {
    pub payload_hash: String,
    pub receipt: CommandReceipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum EventKind {
    SessionCreated,
    Subagent {
        session_id: String,
        goal: String,
        status: RunStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<WorkerError>,
    },
    SessionResumed,
    SessionForked {
        parent: String,
    },
    CommandAccepted {
        command_id: String,
    },
    RunState {
        status: RunStatus,
    },
    StepStarted {
        step_id: String,
    },
    StepCompleted {
        step_id: String,
    },
    ModelRequest {
        attempt_id: String,
        step_id: String,
        context_hash: String,
    },
    TextDelta {
        attempt_id: String,
        text: String,
    },
    ToolDelta {
        attempt_id: String,
        index: usize,
        arguments: String,
    },
    ModelCompleted {
        attempt_id: String,
        usage: Option<Usage>,
        metadata: Value,
    },
    AttemptFailed {
        attempt_id: String,
        code: String,
    },
    ToolPrepared {
        invocation_id: String,
        name: String,
    },
    ToolStarted {
        invocation_id: String,
    },
    ToolCompleted {
        invocation_id: String,
        result: ToolResult,
    },
    ApprovalRequested {
        request: ApprovalRequest,
    },
    ApprovalResolved {
        request_id: String,
        decision: ApprovalDecision,
    },
    InteractionRequested {
        request: InteractionRequest,
    },
    InteractionAnswered {
        request_id: String,
    },
    SkillLoaded {
        name: String,
        hash: String,
        source: String,
    },
    ContextPlanned {
        snapshot: ContextSnapshot,
    },
    PlanUpdated {
        plan: Value,
    },
    Diagnostic {
        code: String,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerEvent {
    pub schema_version: u32,
    pub event_id: String,
    pub session_id: String,
    pub run_id: Option<String>,
    pub cursor: u64,
    pub timestamp_ms: u64,
    pub event: EventKind,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default)]
    pub parent: Option<crate::agents::ParentLink>,
    pub schema_version: u32,
    pub id: String,
    pub revision: u64,
    pub workspace: PathBuf,
    pub workspace_identity: String,
    /// Host-owned first-hop and model authorization for explicitly routed sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference_disclosure_binding: Option<String>,
    pub sandbox_id: String,
    pub principal: String,
    pub profile: crate::profiles::AgentProfile,
    pub profile_hash: String,
    pub policy: crate::policy::HostPolicy,
    pub metadata: Value,
    pub messages: Vec<Message>,
    pub runs: Vec<Run>,
    pub commands: BTreeMap<String, StoredCommand>,
    pub events: Vec<WorkerEvent>,
    pub skill_snapshots: BTreeMap<String, crate::skills::Skill>,
    pub compactions: Vec<CompactionRecord>,
}
impl SessionData {
    pub fn emit(&mut self, run_id: Option<&str>, event: EventKind) {
        let event = WorkerEvent {
            schema_version: 1,
            event_id: id("evt"),
            session_id: self.id.clone(),
            run_id: run_id.map(str::to_owned),
            cursor: self.events.len() as u64 + 1,
            timestamp_ms: now_ms(),
            event,
        };
        // The single choke point for live telemetry; content-free and cheap.
        crate::observability::global().record(&event);
        self.events.push(event);
    }
    pub fn run(&self, run_id: &str) -> Result<&Run> {
        self.runs
            .iter()
            .find(|r| r.id == run_id)
            .ok_or_else(|| WorkerError::new("not_found", "Run not found"))
    }
    pub fn run_mut(&mut self, run_id: &str) -> Result<&mut Run> {
        self.runs
            .iter_mut()
            .find(|r| r.id == run_id)
            .ok_or_else(|| WorkerError::new("not_found", "Run not found"))
    }
    pub fn command(
        &mut self,
        command_id: &str,
        payload: &Value,
        run_id: Option<&str>,
    ) -> Result<CommandReceipt> {
        validate_id(command_id)?;
        let payload_hash = fingerprint(payload);
        if let Some(previous) = self.commands.get(command_id) {
            if previous.payload_hash != payload_hash {
                return Err(WorkerError::new(
                    "command_conflict",
                    "Command ID was used with a different payload",
                ));
            }
            return Ok(CommandReceipt {
                status: ReceiptStatus::Duplicate,
                ..previous.receipt.clone()
            });
        }
        if self.commands.len() >= 10_000 {
            return Err(WorkerError::new(
                "session_limit",
                "Command capacity reached; fork a new session",
            ));
        }
        let receipt = CommandReceipt {
            command_id: command_id.into(),
            status: ReceiptStatus::Accepted,
            run_id: run_id.map(str::to_owned),
        };
        self.commands.insert(
            command_id.into(),
            StoredCommand {
                payload_hash,
                receipt: receipt.clone(),
            },
        );
        self.emit(
            run_id,
            EventKind::CommandAccepted {
                command_id: command_id.into(),
            },
        );
        Ok(receipt)
    }
}
