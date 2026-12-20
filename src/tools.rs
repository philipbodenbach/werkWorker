//! Explicit trusted-tool registration. Every invocation goes through the engine executor.
use crate::{
    core::*,
    providers::{RuntimeCapability, WerkClient},
    runtime::*,
    skills::Skill,
};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct ToolContext {
    pub workspace_lease: Option<Arc<crate::parallel::WorkspaceLease>>,
    pub session_id: String,
    pub run_id: String,
    pub invocation_id: String,
    pub workspace: Workspace,
    pub writable: bool,
    pub cancel: CancellationToken,
    pub sandbox: Sandbox,
    pub jobs: Arc<JobManager>,
    pub artifacts: Option<ArtifactStore>,
    pub artifact_refs: Vec<ArtifactRef>,
    pub skills: BTreeMap<String, Skill>,
    /// Native jobs and outputs the session knows about, derived from host-written receipts.
    pub native_receipts: Vec<crate::core::NativeRef>,
}
/// B0 hard tier: `.werkworker`, `.git` (writes) and werkWorker's own settings, data and
/// state directories are never reachable through the file tools, in prepare and again in
/// execute. Read-style tools (list, find, search, read_image) are checked on their root.
/// `on_disk` additionally compares the name the opened object really has (macOS and Windows).
async fn refuse_protected(
    tool: &str,
    args: &Value,
    ctx: &ToolContext,
    on_disk: bool,
) -> Result<()> {
    let write = matches!(tool, "files.write" | "files.edit" | "files.insert");
    if !write
        && !matches!(
            tool,
            "files.read" | "files.list" | "files.search" | "files.find" | "files.read_image"
        )
    {
        return Ok(());
    }
    let path = crate::policy::workspace_path(field(args, "path")?)?;
    crate::protected_paths::refuse_hard(path, &ctx.workspace.path, write)?;
    if on_disk {
        ctx.workspace
            .refuse_if_protected_on_disk(path, write)
            .await?;
    }
    Ok(())
}

/// Read a file for a file tool. A regular file with several names (hard links) is refused when
/// it is requested under a Free name outside `.git` and dependency trees (design 19.6), because
/// another name of it may be a protected file. `write` says which access the tool wants.
async fn read_for_tool(ctx: &ToolContext, path: &str, max: usize, write: bool) -> Result<Vec<u8>> {
    let several = crate::protected_paths::several_names_allowed(path, &ctx.workspace.path, write);
    ctx.workspace.read_with(path, max, several).await
}

#[cfg(windows)]
impl ToolContext {
    /// Engine calls retain this guard from preparation through approval and
    /// execution. Direct builtin callers reacquire it for each entry point.
    pub(crate) fn admit_workspace(&self) -> Result<Self> {
        let mut context = self.clone();
        if context.sandbox.native.windows_process_tree.is_some() {
            let lease = context.workspace_lease.get_or_insert_with(|| {
                Arc::new(crate::parallel::WorkspaceAccess::default())
                    .try_acquire(&context.workspace, true, &context.invocation_id)
                    .expect("A new local workspace admission has no competing leases")
            });
            context
                .sandbox
                .admit_windows_workspace(&context.workspace, lease)?;
        }
        Ok(context)
    }
}
#[async_trait]
pub trait Tool: Send + Sync {
    fn definition(&self) -> ToolDefinition;
    /// Pure preparation except scoped reads; must never mutate resources.
    async fn prepare(&self, args: Value, _context: &ToolContext) -> Result<Value> {
        Ok(args)
    }
    async fn execute(&self, prepared: Value, context: &ToolContext) -> Result<ToolResult>;
}
#[derive(Clone, Default)]
pub struct ToolRegistry {
    tools: BTreeMap<String, Arc<dyn Tool>>,
    pub(crate) browsers: Arc<crate::browser_control::BrowserSessions>,
}
impl ToolRegistry {
    pub fn register(&mut self, tool: Arc<dyn Tool>) -> Result<()> {
        let def = tool.definition();
        validate_id(&def.name)?;
        validate_schema(&def.input_schema)?;
        if self.tools.contains_key(&def.name) {
            return Err(WorkerError::new("tool_conflict", "Duplicate tool name"));
        }
        self.tools.insert(def.name, tool);
        Ok(())
    }
    pub fn get(&self, name: &str) -> Result<Arc<dyn Tool>> {
        self.tools
            .get(name)
            .cloned()
            .ok_or_else(|| WorkerError::new("unknown_tool", "Tool not registered"))
    }
    pub fn definitions(&self) -> Vec<ToolDefinition> {
        self.tools.values().map(|t| t.definition()).collect()
    }
    pub fn builtins() -> Result<Self> {
        let mut registry = Self::default();
        for name in [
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
        ] {
            registry.register(Arc::new(Builtin { name: name.into() }))?;
        }
        for name in crate::agents::AGENT_TOOLS {
            registry.register(Arc::new(crate::agents::AgentTool((*name).into())))?;
        }
        let browsers = registry.browsers.clone();
        crate::browser_control::register(&mut registry, browsers)?;
        Ok(registry)
    }
}
pub fn validate_schema(schema: &Value) -> Result<()> {
    fn refs(v: &Value) -> bool {
        match v {
            Value::Object(o) => o.iter().any(|(k, v)| {
                ((k == "$ref" || k == "$dynamicRef")
                    && v.as_str().is_some_and(|s| !s.starts_with('#')))
                    || refs(v)
            }),
            Value::Array(a) => a.iter().any(refs),
            _ => false,
        }
    }
    if schema.to_string().len() > 65_536 || refs(schema) {
        return Err(WorkerError::new(
            "invalid_schema",
            "Schema too large or contains external references",
        ));
    }
    jsonschema::validator_for(schema)
        .map_err(|_| WorkerError::new("invalid_schema", "Invalid JSON Schema"))?;
    Ok(())
}
pub fn validate_arguments(schema: &Value, args: &Value) -> Result<()> {
    let validator = jsonschema::validator_for(schema)
        .map_err(|_| WorkerError::new("invalid_schema", "Invalid tool schema"))?;
    if !validator.is_valid(args) {
        // Report locations/constraints, not instance values (which can include
        // secrets). A bare error code gives the model no correction to make.
        let details = validator
            .iter_errors(args)
            .take(4)
            .map(|e| {
                format!(
                    "argument {} violates schema {}{}",
                    e.instance_path,
                    e.schema_path,
                    constraint_hint(schema, &e.schema_path.to_string()),
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err(WorkerError::new(
            "validation_error",
            format!("Arguments do not match the declared JSON Schema: {details}"),
        ));
    }
    Ok(())
}

/// Explain the declared constraint, never echo the rejected instance (which
/// may contain credentials). Also works for alternatives with no root-level
/// required fields, such as a URL-or-workspace-path target.
fn constraint_hint(schema: &Value, pointer: &str) -> String {
    let Some((parent, keyword)) = pointer.rsplit_once('/') else {
        return String::new();
    };
    let Some(constraint) = schema.pointer(pointer) else {
        return String::new();
    };
    let hint = match keyword {
        "oneOf" | "anyOf" => {
            let alternatives = constraint
                .as_array()
                .map(|branches| {
                    branches
                        .iter()
                        .take(8)
                        .map(|branch| match branch.get("required") {
                            Some(fields) => format!("required fields {fields}"),
                            None => "another declared schema alternative".into(),
                        })
                        .collect::<Vec<_>>()
                        .join(" OR ")
                })
                .unwrap_or_default();
            format!(
                "satisfy {} alternative: {alternatives}",
                if keyword == "oneOf" {
                    "exactly one"
                } else {
                    "at least one"
                }
            )
        }
        "required" => format!("required fields: {constraint}"),
        "type" => format!("expected type: {constraint}"),
        "additionalProperties" => {
            let keys: Vec<_> = schema
                .pointer(parent)
                .and_then(|v| v["properties"].as_object())
                .map(|p| p.keys().take(32).collect())
                .unwrap_or_default();
            format!("allowed fields: {keys:?}")
        }
        "enum" | "const" | "minimum" | "maximum" | "minLength" | "maxLength" | "minItems"
        | "maxItems" => format!("{keyword}: {constraint}"),
        _ => return String::new(),
    };
    format!(" ({})", crate::completion::excerpt(&hint, 512))
}
fn object(props: Value, required: &[&str]) -> Value {
    json!({"type":"object","properties":props,"required":required,"additionalProperties":false})
}
fn string() -> Value {
    json!({"type":"string","maxLength":65536})
}
fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .ok_or_else(|| WorkerError::new("validation_error", format!("Missing string {key}")))
}
struct Builtin {
    name: String,
}
#[async_trait]
impl Tool for Builtin {
    fn definition(&self) -> ToolDefinition {
        let (effect, description, schema) = match self.name.as_str() {
            "files.read" => (
                Effect::Read,
                "Read UTF-8 file text with its hash and line range. Continue with next_start_line, or next_start_byte for a long-line byte page. start_byte cannot be combined with line bounds; byte positions must be UTF-8 boundaries. Do not reread the same truncated range",
                object(
                    json!({"path":string(),"start_line":{"type":"integer","minimum":1},"end_line":{"type":"integer","minimum":1},"start_byte":{"type":"integer","minimum":0}}),
                    &["path"],
                ),
            ),
            "files.list" => (
                Effect::Read,
                "List one workspace directory; hidden files and symlinks excluded",
                object(json!({"path":string()}), &["path"]),
            ),
            "files.search" => (
                Effect::Read,
                "Search a workspace file or directory recursively. Literal by default; regex optional. Returns matched line numbers and bounded context. Follow next_offset with identical arguments; narrow path/include if scan_limited. Example: path=src, query=rotate, include=**/*.js. Read the matched range, not the whole file.",
                object(
                    json!({"path":string(),"query":{"type":"string","minLength":1,"maxLength":1024},"recursive":{"type":"boolean"},"regex":{"type":"boolean"},"case_sensitive":{"type":"boolean"},"hidden":{"type":"boolean"},"include":{"type":"string","maxLength":1024},"context_lines":{"type":"integer","minimum":0,"maximum":3},"offset":{"type":"integer","minimum":0,"maximum":10000},"limit":{"type":"integer","minimum":1,"maximum":100}}),
                    &["path", "query"],
                ),
            ),
            "files.find" => (
                Effect::Read,
                "Find workspace files recursively using *, ** and ? globs. Example: path=., pattern=**/*.html. Heavy dependency/build directories and symlinks are excluded. Follow next_offset; narrow path when scan_limited. No shell required.",
                object(
                    json!({"path":string(),"pattern":{"type":"string","maxLength":1024},"hidden":{"type":"boolean"},"offset":{"type":"integer","minimum":0,"maximum":10000},"limit":{"type":"integer","minimum":1,"maximum":100}}),
                    &["path", "pattern"],
                ),
            ),
            "files.read_image" => (
                Effect::Read,
                "View a bounded local PNG/JPEG image or screenshot. Returns normalized image input, dimensions and file hash; do not read binary images as text.",
                object(json!({"path":string()}), &["path"]),
            ),
            "browser.check" => return crate::browser::definition(),
            "files.write" => (
                Effect::Write,
                "Write a workspace path (relative or /workspace/...); parent directory must already exist (use process.run to create directories). Create-only without expected_hash. Replacing an existing file requires its latest observed SHA-256 as expected_hash",
                object(
                    json!({"path":string(),"content":string(),"expected_hash":string()}),
                    &["path", "content"],
                ),
            ),
            "files.edit" => (
                Effect::Write,
                "Replace exactly one occurrence on a SHA-256-bound file base",
                object(
                    json!({"path":string(),"old":string(),"new":string(),"expected_hash":string()}),
                    &["path", "old", "new", "expected_hash"],
                ),
            ),
            "files.insert" => (
                Effect::Write,
                "Insert one complete section after a numbered line of an existing file, guarded by its latest sha256. after_line=0 prepends; after_line=total_lines appends. Include required newline separators in content; none are added implicitly. Reuse the returned sha256 and next_insert_after_line to append the next section. Never recreate an existing file.",
                object(
                    json!({"path":string(),"expected_hash":string(),"after_line":{"type":"integer","minimum":0},"content":string()}),
                    &["path", "expected_hash", "after_line", "content"],
                ),
            ),
            "process.run" => (
                Effect::Process,
                "Sandboxed literal argv, no implicit shell or network. When the interpreter is available, use argv:[\"python3\",\"-\"] or [\"sh\"] with stdin containing the script; shell syntax otherwise needs [\"sh\",\"-c\",script]. Finish a runnable core, then check behavior. verification.kind must explicitly be behavior for real entry-point assertions; syntax/inspection or omitted kind are diagnostics. Include criteria and relevant paths. A successful corrected check can replace a broken check via verification.replaces=source_invocation; it must cover its paths. Diagnostics do not prove behavior. Workspace files persist. Linux exposes /workspace and a fresh /tmp; native platforms use real workspace paths and private OS temporary storage. Use CWD-relative file paths; argv and stdin are never rewritten. Child creation follows the host-approved sandbox profile.",
                object(
                    json!({"argv":{"type":"array","items":string(),"minItems":1,"maxItems":128},"stdin":{"type":"string","maxLength":32768,"description":"Literal standard input, closed after delivery. Use for scripts instead of shell here-documents or temporary files."},"cwd":{"type":"string"},"verification":{"type":"object","properties":{"kind":{"type":"string","enum":["behavior","syntax","inspection"]},"replaces":{"type":"string","minLength":1,"maxLength":128},"criteria":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"string","minLength":1,"maxLength":512}},"paths":{"type":"array","minItems":1,"maxItems":64,"uniqueItems":true,"items":string()}},"required":["criteria","paths"],"additionalProperties":false}}),
                    &["argv"],
                ),
            ),
            "process.start" => (
                Effect::Process,
                "Sandboxed argv, no network or implicit shell. Keep cross-call files in the workspace. Linux exposes /workspace and fresh /tmp; native platforms use real paths and private OS temporary storage. Use CWD-relative file paths. Child creation follows the host-approved sandbox profile. Shell argv needs explicit approval",
                object(
                    json!({"argv":{"type":"array","items":string(),"minItems":1,"maxItems":128},"cwd":{"type":"string","description":"Relative to workspace; /workspace paths also accepted"},"read_only":{"type":"boolean","description":"Expose workspace read-only; other readers may proceed. Prefer for inspection/watchers. Writers still wait for this job; use process.wait or cancel."}}),
                    &["argv"],
                ),
            ),
            "process.status" | "process.cancel" => (
                Effect::Internal,
                "Inspect or cancel a managed job owned by the current run",
                object(json!({"job_id":string()}), &["job_id"]),
            ),
            "process.wait" => (
                Effect::Internal,
                "Wait for a run-owned background job to exit without spending inference requests on repeated status calls. Returns on exit/cancellation or timeout. Read live output with process.log. Finished output does not itself establish verification.",
                object(
                    json!({"job_id":string(),"timeout_ms":{"type":"integer","minimum":1,"maximum":30000}}),
                    &["job_id"],
                ),
            ),
            "process.log" => (
                Effect::Internal,
                "Read a bounded live stdout/stderr byte page for a run-owned job. Follow next_offset; dropped_before indicates evicted older output. Use process.wait instead of polling unchanged logs.",
                object(
                    json!({"job_id":string(),"stream":{"enum":["stdout","stderr"]},"offset":{"type":"integer","minimum":0},"length":{"type":"integer","minimum":1,"maximum":4096}}),
                    &["job_id"],
                ),
            ),
            "http.fetch" => (
                Effect::NetworkRead,
                "Bounded public HTTP GET/HEAD; pinned DNS and no redirects",
                object(
                    json!({"url":string(),"method":{"enum":["GET","HEAD"]}}),
                    &["url"],
                ),
            ),
            "skills.list" => (
                Effect::Internal,
                "List available immutable skill metadata",
                object(json!({}), &[]),
            ),
            "skills.load" => (
                Effect::Internal,
                "Load one allowed skill as instructions without changing policy",
                object(json!({"name":string()}), &["name"]),
            ),
            "interaction.ask" => (
                Effect::Internal,
                "Ask the host/user for missing information and wait durably",
                object(
                    json!({"question":string(),"choices":{"type":"array","items":string(),"maxItems":12}}),
                    &["question"],
                ),
            ),
            "task.plan" => (
                Effect::Internal,
                "Replace the session plan and checkpoint at phase changes. They are retained in task-state feedback, not a filesystem file. Derive outcomes and acceptance criteria from the task and references; complete only from evidence. Each step records acceptance_criteria and verification_method. For coding, build a runnable version, compare actual behavior/content/visuals, then repair gaps.",
                object(
                    json!({"steps":{"type":"array","maxItems":32,"items":{"type":"object","properties":{"id":string(),"description":string(),"status":{"enum":["pending","in_progress","completed"]},"acceptance_criteria":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"string","minLength":1,"maxLength":512}},"verification_method":{"type":"string","minLength":1,"maxLength":512}},"required":["id","description","status"],"additionalProperties":false}},
                        "checkpoint":{"type":"object","properties":{
                            "next_action":{"type":"string","maxLength":512},
                            "decisions":{"type":"array","maxItems":6,"items":{"type":"string","maxLength":256}}
                        },"required":["next_action"],"additionalProperties":false}}),
                    &["steps"],
                ),
            ),
            "artifacts.read" => (
                Effect::Internal,
                "Read a bounded portion of a session-owned artifact",
                object(
                    json!({"id":string(),"offset":{"type":"integer","minimum":0},"length":{"type":"integer","minimum":1,"maximum":65536}}),
                    &["id"],
                ),
            ),
            _ => unreachable!(),
        };
        ToolDefinition {
            name: self.name.clone(),
            version: "1".into(),
            description: description.into(),
            input_schema: schema,
            effect,
            timeout_ms: 30_000,
            output_limit: 8192,
            concurrency_safe: matches!(
                effect,
                Effect::Read | Effect::Internal | Effect::NetworkRead
            ),
        }
    }
    async fn prepare(&self, mut args: Value, ctx: &ToolContext) -> Result<Value> {
        // First check of `prepare` (design D12): a sandboxed start is refused while the user
        // host list is unusable, before any other work here. The engine refuses the same tools
        // even earlier (before the lease, `prepare` and approval, also on recovery); this check
        // guarantees it for callers outside the engine.
        if crate::runtime::NETWORK_GATED_TOOLS.contains(&self.name.as_str()) {
            ctx.sandbox.refuse_unusable_network_hosts()?;
        }
        #[cfg(windows)]
        let admitted = if self.name.starts_with("files.")
            || matches!(
                self.name.as_str(),
                "process.run" | "process.start" | "browser.check"
            ) {
            ctx.admit_workspace()?
        } else {
            ctx.clone()
        };
        #[cfg(windows)]
        let ctx = &admitted;
        // The failure rule (design 3.8, D13): approved hosts that the sandbox cannot serve
        // refuse the start before any approval. The engine checks the same just before
        // `prepare`; this guarantees it for callers outside the engine.
        if matches!(self.name.as_str(), "process.run" | "process.start") {
            ctx.sandbox
                .refuse_unavailable_network(ctx.workspace_lease.as_deref())?;
        }

        if matches!(
            self.name.as_str(),
            "files.read"
                | "files.list"
                | "files.search"
                | "files.write"
                | "files.edit"
                | "files.insert"
                | "files.find"
                | "files.read_image"
        ) {
            args["path"] = json!(crate::policy::workspace_path(field(&args, "path")?)?);
            refuse_protected(&self.name, &args, ctx, false).await?;
        }
        match self.name.as_str() {
            "browser.check" => return crate::browser::prepare(args, ctx).await,
            "files.insert" => {
                let bytes = read_for_tool(ctx, field(&args, "path")?, 1_048_576, true).await?;
                if hash(&bytes) != field(&args, "expected_hash")? {
                    return Err(WorkerError::new(
                        "write_conflict",
                        "File hash changed before insertion; read the affected section again",
                    ));
                }
                let original = String::from_utf8(bytes)
                    .map_err(|_| WorkerError::new("binary_file", "Insert requires UTF-8 text"))?;
                let line = args["after_line"].as_u64().ok_or_else(|| {
                    WorkerError::new("validation_error", "Missing insertion line")
                })?;
                if line > original.lines().count() as u64 {
                    return Err(WorkerError::new(
                        "write_conflict",
                        "Insertion line is past the end of the observed file",
                    ));
                }
                let offset: usize = original
                    .split_inclusive('\n')
                    .take(line as usize)
                    .map(str::len)
                    .sum();
                let mut content = original.clone();
                let section = field(&args, "content")?;
                content.insert_str(offset, section);
                let next_line = (section.ends_with('\n') || offset == original.len())
                    .then(|| content[..offset + section.len()].lines().count());
                args["next_insert_after_line"] = json!(next_line);
                args["diff"] = json!({"path":args["path"],"before":original,"after":content});
                args["content"] = json!(content);
            }
            "files.edit" => {
                let bytes = read_for_tool(ctx, field(&args, "path")?, 1_048_576, true).await?;
                if hash(&bytes) != field(&args, "expected_hash")? {
                    return Err(WorkerError::new(
                        "write_conflict",
                        "File hash changed before preparation",
                    ));
                }
                let original = String::from_utf8(bytes)
                    .map_err(|_| WorkerError::new("binary_file", "Edit requires UTF-8 text"))?;
                let old = field(&args, "old")?;
                if old.is_empty() || original.matches(old).count() != 1 {
                    return Err(WorkerError::new(
                        "write_conflict",
                        "Edit requires one unique nonempty match",
                    ));
                }
                let content = original.replacen(old, field(&args, "new")?, 1);
                args["content"] = json!(content);
                args["diff"] = json!({"path":args["path"],"before":original,"after":content});
            }
            "files.write" => {
                // Replacing is fine for a file with several names (writes publish a new file by
                // rename), and its old content is never shown. But `expected_hash` would
                // compare a hash of it: for a file that may be a protected one under another
                // name that is an oracle for guessing its content, so it is refused (D-impl-151).
                let original = if args.get("expected_hash").is_some() {
                    let path = field(&args, "path")?;
                    let bytes = match read_for_tool(ctx, path, 1_048_576, true).await {
                        Ok(bytes) => bytes,
                        Err(error) if error.code == "protected_path" => {
                            return Err(WorkerError::new(
                                "protected_path",
                                "The content of a file with several names (hard links) cannot be checked against expected_hash: write it without expected_hash (which only creates a new file), or remove the other name",
                            ));
                        }
                        Err(error) => return Err(error),
                    };
                    if hash(&bytes) != field(&args, "expected_hash")? {
                        return Err(WorkerError::new(
                            "write_conflict",
                            "File hash changed before preparation",
                        ));
                    }
                    String::from_utf8(bytes).map_err(|_| {
                        WorkerError::new("binary_file", "Write replacement requires UTF-8")
                    })?
                } else {
                    String::new()
                };
                args["diff"] =
                    json!({"path":args["path"],"before":original,"after":args["content"]});
            }
            "process.run" | "process.start" => {
                if let Some(issue) = crate::process_input::invocation_issue(&args) {
                    return Err(WorkerError::new("invalid_process_invocation", issue));
                }
                if args["stdin"]
                    .as_str()
                    .is_some_and(|input| input.len() > crate::process_input::STDIN_LIMIT)
                {
                    return Err(WorkerError::new(
                        "invalid_stdin",
                        "Standard input exceeds 32768 bytes; use a workspace script for larger programs",
                    ));
                }
                let cwd = process_cwd(args["cwd"].as_str().unwrap_or("."))?;
                args["cwd"] = json!(cwd);
                args["sandbox"] = ctx
                    .sandbox
                    .execution_description(&ctx.workspace, ctx.writable)
                    .await?;
            }
            _ => {}
        }
        Ok(args)
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolResult> {
        #[cfg(windows)]
        let admitted = if self.name.starts_with("files.")
            || matches!(
                self.name.as_str(),
                "process.run" | "process.start" | "browser.check"
            ) {
            ctx.admit_workspace()?
        } else {
            ctx.clone()
        };
        #[cfg(windows)]
        let ctx = &admitted;

        if matches!(
            self.name.as_str(),
            "files.read"
                | "files.write"
                | "files.edit"
                | "files.insert"
                | "files.list"
                | "files.search"
                | "files.find"
                | "files.read_image"
        ) {
            refuse_protected(&self.name, &args, ctx, true).await?;
        }
        let value=match self.name.as_str(){
            "files.read"=>{
                let path=field(&args,"path")?;let bytes=read_for_tool(ctx,path,1_048_576,false).await?;
                if bytes.contains(&0){return Err(WorkerError::new("binary_file","Binary file is not text"));}
                let text=String::from_utf8(bytes.clone()).map_err(|_|WorkerError::new("encoding_error","File is not UTF-8"))?;
                if let Some(start) = args["start_byte"].as_u64() {
                    if args.get("start_line").is_some() || args.get("end_line").is_some() || start > text.len() as u64 || !text.is_char_boundary(start as usize) {
                        return Err(WorkerError::new("validation_error", "Use start_byte alone at a UTF-8 byte boundary within the file, OR start_line/end_line. Remove the other addressing mode; do not combine byte and line bounds."));
                    }
                    return Ok(ToolResult::ok(json!({"path":path,"sha256":hash(bytes),"content":&text[start as usize..],"start_byte":start,"end_byte":text.len(),"total_bytes":text.len(),"mode":"bytes"})));
                }
                let start=args["start_line"].as_u64().unwrap_or(1) as usize;let end=args["end_line"].as_u64().unwrap_or(u64::MAX) as usize;
                if end<start{return Err(WorkerError::new("validation_error","Reversed line range"));}
                let total_lines=text.lines().count();
                let lines:Vec<_>=text.lines().skip(start-1).take(end.saturating_sub(start).saturating_add(1)).collect();
                let start_byte:usize=text.split_inclusive('\n').take(start-1).map(str::len).sum();
                json!({"path":path,"sha256":hash(bytes),"start_line":start,"start_byte":start_byte,"total_bytes":text.len(),
                    "end_line":start-1+lines.len(),"total_lines":total_lines,"content":lines.join("\n")})
            },
            "files.list"=>json!({"entries":ctx.workspace.list(field(&args,"path")?,1000).await?,"hidden":false,"recursive":false}),
            "files.search" | "files.find" => crate::discovery::execute(&self.name, &args, ctx).await?,
            "files.read_image" => {
                let bytes = read_for_tool(ctx,field(&args,"path")?,crate::attachments::CLIPBOARD_IMAGE_LIMIT,false).await?;
                let image = crate::attachments::ImageAttachment::from_bytes(&bytes)?;
                let mut result = ToolResult::ok(json!({"path":args["path"],"sha256":hash(bytes),"width":image.width,"height":image.height}));
                result.images.push(image); return Ok(result);
            },
            "browser.check" => return crate::browser::execute(args, ctx).await,
            "files.write"|"files.edit"|"files.insert"=>{
                let content=field(&args,"content")?;ctx.workspace.write(field(&args,"path")?,content.as_bytes().to_vec(),args["expected_hash"].as_str().map(str::to_owned)).await?;
                // The full diff remains in the prepared action/approval record.
                // Echoing growing files here exhausts context and can truncate
                // away the hash needed for the next incremental edit.
                json!({"path":args["path"],"sha256":hash(content),"bytes_written":content.len(),"total_lines":content.lines().count(),"next_insert_after_line":if self.name=="files.insert"{args["next_insert_after_line"].clone()}else{json!(content.lines().count())}})
            },
            "process.run"|"process.start"=>{
                ctx.jobs.verify_cleanup()?;
                // The failure rule comes before the descriptor check: a CA that broke after approval
                // flips a tree descriptor, and "approve again" would be the wrong advice (D7-4).
                ctx.sandbox.refuse_unavailable_network(ctx.workspace_lease.as_deref())?;
                ctx.sandbox.verify_execution_description(&ctx.workspace,ctx.writable,&args["sandbox"]).await?;
                let argv:Vec<String>=serde_json::from_value(args["argv"].clone())?;let cwd=args["cwd"].as_str().unwrap_or(".");
                if self.name=="process.start"{json!({"job_id":ctx.jobs.start_managed(&ctx.run_id,ProcessJob { sandbox:ctx.sandbox.clone(),workspace:ctx.workspace.clone(),writable:ctx.writable,argv,cwd:cwd.into(),lease:ctx.workspace_lease.clone(),backend:args["sandbox"]["backend"].as_str().map(str::to_owned) }).await?})}
                else{
                    let before = crate::completion::verification_files(&args, &ctx.workspace).await?;
                    let started = std::time::Instant::now();
                    let output = ctx.sandbox.run_managed(&ctx.workspace,ctx.writable,&argv,cwd,ctx.cancel.clone(),args["stdin"].as_str(),ctx.workspace_lease.clone()).await.inspect_err(|error| ctx.jobs.record_cleanup_failure(error))?;
                    let mut result = serde_json::to_value(&output)?;
                    // Content-free receipt: backend facts only, never paths, argv or output.
                    result["sandbox_receipt"] = crate::observability::receipt_for_output(args["sandbox"]["backend"].as_str().unwrap_or("unknown"), started.elapsed().as_millis() as u64, &output);
                    // Host names the proxy refused come from the sandboxed process: untrusted text that
                    // never enters the result a model sees or a stored session. Only an opaque note id
                    // does; the local console looks the hosts up.
                    for (key, value) in output.local_notes() { result[key] = value; }
                    // A completed zero exit confirms execution. Cancellation can precede payload admission.
                    if output.exit_code == Some(0) && !output.timed_out && !output.cancelled {
                        result["executed"] = json!(true);
                    } else {
                        if crate::error_guide::dependencies_missing_offline(&output.stderr) {
                            result["hint"] = json!(crate::error_guide::HINT_DEPENDENCIES_MISSING_OFFLINE);
                        } else if args["sandbox"]["workspace_attached"].as_bool() == Some(true) && crate::error_guide::existing_folder_kept(&output.stderr) {
                            result["hint"] = json!(crate::error_guide::HINT_EXISTING_FOLDER_KEPT);
                        }
                        result["failure_excerpt"] = json!(crate::completion::diagnostic_excerpt(
                            if output.stderr.is_empty() { &output.stdout } else { &output.stderr }, 1000));
                    }
                    if !before.is_empty() {
                        let after = crate::completion::verification_files(&args, &ctx.workspace).await?;
                        if let Some(reason) = crate::completion::verification_rejection(&args, &result) {
                            result["verification_rejected"] = json!(reason);
                        } else {
                            result["verification"] = json!({"kind":args["verification"]["kind"],"criteria":args["verification"]["criteria"],"files":after,"passed":output.exit_code==Some(0) && !output.timed_out && !output.cancelled && before==after});
                        }
                    }
                    result
                }
            },
            "process.status"|"process.cancel"=>ctx.jobs.status(&ctx.run_id,field(&args,"job_id")?,self.name=="process.cancel").await?,
            "process.wait" => ctx.jobs.wait(&ctx.run_id,field(&args,"job_id")?,args["timeout_ms"].as_u64().unwrap_or(30000),ctx.cancel.clone()).await?,
            "process.log" => ctx.jobs.log(&ctx.run_id,field(&args,"job_id")?,args["stream"].as_str().unwrap_or("stdout"),args["offset"].as_u64().map(|n|n as usize),args["length"].as_u64().unwrap_or(2048) as usize).await?,
            "http.fetch"=>fetch(field(&args,"url")?,args["method"].as_str().unwrap_or("GET"),None).await?,
            "skills.list"=>json!(ctx.skills.values().map(|s|json!({"name":s.name,"description":s.description,"hash":s.hash,"source":s.source})).collect::<Vec<_>>()),
            "skills.load"=>match ctx.skills.get(field(&args,"name")?) { Some(skill) => serde_json::to_value(skill)?, None => json!({"available":false,"name":field(&args,"name")?}) },
            "task.plan"=>args,
            "interaction.ask"=>return Err(WorkerError::new("interaction_required","Interaction must be handled by the engine")),
            "artifacts.read"=>{
                let store=ctx.artifacts.as_ref().ok_or_else(||WorkerError::new("artifact_unavailable","Artifact store is not configured"))?;
                let reference=ctx.artifact_refs.iter().find(|r|Some(r.id.as_str())==args["id"].as_str()).ok_or_else(||WorkerError::new("artifact_denied","Unknown artifact"))?;
                let bytes=store.read(reference,&ctx.session_id,args["offset"].as_u64().unwrap_or(0) as usize,args["length"].as_u64().unwrap_or(8192) as usize).await?;
                json!({"text":String::from_utf8_lossy(&bytes),"bytes":bytes.len()})
            },_=>return Err(WorkerError::new("unknown_tool","Unknown builtin")),
        };
        Ok(ToolResult::ok(value))
    }
}

/// The fixed sandbox mount is a logical workspace path, never a host path.
/// Normalize before approvals so equivalent cwd spellings have one receipt.
fn process_cwd(path: &str) -> Result<&str> {
    crate::policy::workspace_path(path)
}

/// Small example connector. The fixed endpoint and token are host-owned, never
/// input-schema fields. Local HTTP is allowed only when explicitly configured.
pub struct TicketConnector {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    token: Option<String>,
}
impl TicketConnector {
    pub fn new(endpoint: &str, token: Option<String>, allow_loopback: bool) -> Result<Self> {
        let endpoint = reqwest::Url::parse(endpoint)
            .map_err(|_| WorkerError::new("invalid_url", "Invalid ticket endpoint"))?;
        let local = endpoint
            .host_str()
            .is_some_and(|h| h.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback()));
        if !(endpoint.scheme() == "https"
            || (allow_loopback && local && endpoint.scheme() == "http"))
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(WorkerError::new(
                "transport_denied",
                "Connector requires HTTPS or explicit local fake-service opt-in",
            ));
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|_| WorkerError::new("http_client", "Cannot build connector"))?;
        Ok(Self {
            client,
            endpoint,
            token,
        })
    }
}
#[async_trait]
impl Tool for TicketConnector {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "tickets.create".into(),
            version: "1".into(),
            description:
                "Create a draft ticket in the host-selected example API; not a Jira implementation"
                    .into(),
            input_schema: object(
                json!({"title":string(),"description":string(),"acceptance_criteria":{"type":"array","items":string(),"minItems":1},"source":string()}),
                &["title", "description", "acceptance_criteria", "source"],
            ),
            effect: Effect::ExternalWrite,
            timeout_ms: 20_000,
            output_limit: 8192,
            concurrency_safe: false,
        }
    }
    async fn prepare(&self, mut args: Value, _: &ToolContext) -> Result<Value> {
        args["origin"] = json!(self.endpoint.origin().ascii_serialization());
        Ok(args)
    }
    async fn execute(&self, mut args: Value, _: &ToolContext) -> Result<ToolResult> {
        args.as_object_mut().unwrap().remove("origin");
        let mut req = self.client.post(self.endpoint.clone()).json(&args);
        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }
        let response = req.send().await.map_err(|_| {
            WorkerError::new(
                "outcome_unknown",
                "Connector write may have reached the service",
            )
        })?;
        if !response.status().is_success() {
            return Err(WorkerError::new(
                "outcome_unknown",
                "Connector write returned no successful receipt",
            ));
        }
        let bytes = bounded_body(response, 65_536).await.map_err(|_| {
            WorkerError::new(
                "outcome_unknown",
                "Connector receipt was not completely received",
            )
        })?;
        let text = String::from_utf8_lossy(&bytes);
        let text = match &self.token {
            Some(t) if !t.is_empty() => text.replace(t, "[redacted]"),
            _ => text.into_owned(),
        };
        let receipt: Value = serde_json::from_str(&text)
            .map_err(|_| WorkerError::new("outcome_unknown", "Invalid connector receipt"))?;
        Ok(ToolResult::ok(json!({"receipt":receipt})))
    }
}

pub struct WerkNativeTool {
    client: WerkClient,
    definition: ToolDefinition,
    native_name: String,
    ready_models: Vec<String>,
}
impl WerkNativeTool {
    pub async fn discover(
        client: WerkClient,
        allowlist: &[String],
        runtime: &[RuntimeCapability],
        experimental: bool,
    ) -> Result<Vec<Arc<dyn Tool>>> {
        if allowlist.is_empty() {
            return Ok(Vec::new());
        }
        let native_tools_supported = runtime.iter().any(|cap| {
            cap.id == "api.tools"
                && cap.status.executable(experimental)
                && ["list", "tasks", "call"]
                    .iter()
                    .all(|op| cap.operations.iter().any(|advertised| advertised == op))
        });
        if !native_tools_supported {
            return Err(WorkerError::new(
                "unsupported_capability",
                "Werk Protocol native tool discovery and invocation are unavailable",
            ));
        }
        let catalog = client.control("/werk/v1/tools").await?;
        let capabilities = client.control("/werk/v1/tasks").await?;
        if catalog["object"] != "werk.tools"
            || !catalog["tools"].is_array()
            || capabilities["object"] != "werk.capabilities"
            || !capabilities["models"].is_array()
        {
            return Err(WorkerError::new(
                "invalid_discovery",
                "Unexpected Werk tool catalog",
            ));
        }
        let mut tools: Vec<Arc<dyn Tool>> = vec![];
        for name in allowlist {
            validate_id(name)?;
            if let Some(cap) = runtime.iter().find(|c| c.operations.contains(name))
                && !cap.status.executable(experimental)
            {
                return Err(WorkerError::new(
                    "unsupported_capability",
                    "Native operation is not executable",
                ));
            }
            let function = catalog["tools"]
                .as_array()
                .and_then(|a| {
                    a.iter()
                        .find(|t| t["function"]["name"].as_str() == Some(name))
                })
                .map(|t| &t["function"])
                .ok_or_else(|| {
                    WorkerError::new(
                        "unknown_native_tool",
                        "Allowlisted function absent from Werk catalog",
                    )
                })?;
            let schema = function["parameters"].clone();
            validate_schema(&schema)?;
            let ready_models = capabilities["models"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|m| {
                    m["available_tasks"]
                        .as_array()
                        .is_some_and(|tasks| tasks.contains(&json!(name)))
                })
                .filter_map(|m| m["id"].as_str().map(str::to_owned))
                .collect::<Vec<_>>();
            if !matches!(name.as_str(), "get_job" | "cancel_job") && ready_models.is_empty() {
                return Err(WorkerError::new(
                    "unsupported_capability",
                    "No installed model has an executable runtime for the allowlisted native task",
                ));
            }
            tools.push(Arc::new(Self {
                client: client.clone(),
                native_name: name.clone(),
                ready_models,
                definition: ToolDefinition {
                    name: format!("werk.{name}"),
                    version: "1".into(),
                    description: function["description"]
                        .as_str()
                        .unwrap_or("Werk native task")
                        .into(),
                    input_schema: schema,
                    effect: if name == "get_job" {
                        Effect::NetworkRead
                    } else {
                        Effect::ExternalWrite
                    },
                    timeout_ms: 120_000,
                    output_limit: 8192,
                    concurrency_safe: false,
                },
            }));
        }
        // Saving an output needs the job lookup (`get_job`) to have been allowed and the server
        // to advertise executable output reads; otherwise the tool does not exist.
        let outputs_readable = runtime.iter().any(|cap| {
            cap.id == "api.outputs"
                && cap.status.executable(experimental)
                && cap.operations.iter().any(|op| op == "read")
        });
        if outputs_readable && allowlist.iter().any(|name| name == "get_job") {
            tools.push(Arc::new(FetchOutputTool { client }));
        }
        Ok(tools)
    }
}
#[async_trait]
impl Tool for WerkNativeTool {
    fn definition(&self) -> ToolDefinition {
        self.definition.clone()
    }
    async fn prepare(&self, args: Value, context: &ToolContext) -> Result<Value> {
        if matches!(self.native_name.as_str(), "get_job" | "cancel_job") {
            let job = args["id"].as_str().unwrap_or("");
            if !context
                .native_receipts
                .iter()
                .any(|r| r.job_id.as_deref() == Some(job))
            {
                return Err(WorkerError::new(
                    "job_denied",
                    "Native job does not belong to this session",
                ));
            }
        } else if !args["model"]
            .as_str()
            .is_some_and(|model| self.ready_models.iter().any(|id| id == model))
        {
            return Err(WorkerError::new(
                "unsupported_capability",
                "Model is not ready for this native task",
            ));
        }
        Ok(json!({"origin":self.client.origin(),"arguments":args}))
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolResult> {
        let call = json!({
            "id": ctx.invocation_id,
            "type": "function",
            "function": {
                "name": self.native_name,
                "arguments": args["arguments"].to_string(),
            },
        });
        let result = self
            .client
            .control_post_classified("/werk/v1/tools/call", call)
            .await
            .map_err(|failure| match failure {
                // Only a 4xx rejection (not 408) lands here, so nothing was started; keep its
                // classification (retryable, retry_after_ms), e.g. of a 429. 5xx and timeouts are `Unknown`.
                crate::providers::PostFailure::NotAccepted(mut error) => {
                    error.message = format!(
                        "Native task was not accepted; nothing was started: {}",
                        error.message
                    );
                    error
                }
                crate::providers::PostFailure::Unknown(_) => WorkerError::new(
                    "outcome_unknown",
                    "Native task may have been accepted; reconcile its receipt",
                ),
            })?;
        if result["object"] != "werk.tool_result"
            || result["tool_call_id"] != ctx.invocation_id
            || result["name"] != self.native_name
        {
            return Err(WorkerError::new(
                "outcome_unknown",
                "Native receipt correlation mismatch",
            ));
        }
        let mut result = result;
        // A server cannot write host fields: drop any `ww_receipt` key it sent, anywhere.
        strip_ww_receipt(&mut result);
        let (job_id, output_ids) = harvest(&self.native_name, &result);
        let mut outcome = ToolResult::ok(result);
        outcome.ww_receipt = Some(WwReceipt {
            origin: self.client.origin(),
            credential_ref: self.client.credential_ref(),
            job_id,
            output_ids,
        });
        Ok(outcome)
    }
}

/// Remove every `ww_receipt` key from a server-supplied value.
fn strip_ww_receipt(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("ww_receipt");
            map.values_mut().for_each(strip_ww_receipt);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_ww_receipt),
        _ => {}
    }
}

/// The accepted job id and the output ids a native result names: only a job whose `url` is
/// `/werk/v1/jobs/<id>` and outputs whose `url` is `/werk/v1/outputs/<id>` (and whose `id`,
/// when present, is the same). Output ids are taken only together with a valid job id and
/// never from `cancel_job`.
fn harvest(native_name: &str, result: &Value) -> (Option<String>, Vec<String>) {
    let job = &result["result"];
    let job_id = job["id"]
        .as_str()
        .zip(job["url"].as_str())
        .and_then(|(id, url)| {
            let from_url = url
                .strip_prefix("/werk/v1/jobs/")
                .or_else(|| url.strip_prefix("/v1/jobs/"))?;
            (from_url == id && validate_id(id).is_ok()).then(|| id.to_owned())
        });
    let mut output_ids = Vec::new();
    if job_id.is_some() && native_name != "cancel_job" {
        for output in job["outputs"].as_array().into_iter().flatten().take(256) {
            let Some(id) = output["url"]
                .as_str()
                .and_then(|url| url.strip_prefix("/werk/v1/outputs/"))
            else {
                continue;
            };
            let named = output["id"].as_str().is_none_or(|named| named == id);
            if named && validate_id(id).is_ok() && !output_ids.iter().any(|known| known == id) {
                output_ids.push(id.to_owned());
            }
        }
    }
    (job_id, output_ids)
}

/// The job and output references of a session's invocations: a host receipt when the result
/// has one, otherwise (results stored before receipts existed) the job named by the result,
/// bound only to the origin the call was prepared for (empty when none was recorded). A legacy result never names outputs; `FetchOutputTool::job_of` skips legacy entries (`!r.legacy`).
pub(crate) fn native_refs<'a>(
    invocations: impl IntoIterator<Item = &'a crate::core::ToolInvocation>,
) -> Vec<NativeRef> {
    let mut refs = Vec::new();
    for invocation in invocations {
        if !invocation.call.name.starts_with("werk.") {
            continue;
        }
        let Some(result) = &invocation.result else {
            continue;
        };
        if let Some(receipt) = &result.ww_receipt {
            refs.push(NativeRef::from(receipt));
            continue;
        }
        // No origin recorded: an empty one never equals a client's origin. Legacy entries are
        // excluded from `werk.fetch_output` by `!r.legacy` in `FetchOutputTool::job_of`.
        let origin = invocation.prepared["origin"].as_str().unwrap_or("");
        let (job_id, _) = harvest(&invocation.call.name["werk.".len()..], &result.data);
        if job_id.is_some() {
            refs.push(NativeRef {
                origin: origin.to_owned(),
                credential_ref: None,
                legacy: true,
                job_id,
                output_ids: vec![],
            });
        }
    }
    refs
}

/// Largest output `werk.fetch_output` downloads. Not configurable: it bounds memory.
pub const OUTPUT_LIMIT: usize = 64 * 1024 * 1024;

/// `werk.fetch_output {output_id, path}`: save an output of a job this session started or
/// polled into a new workspace file, through the same pinned, create-only, 0600 write path
/// as `files.write`.
pub struct FetchOutputTool {
    client: WerkClient,
}
impl FetchOutputTool {
    const NAME: &'static str = "werk.fetch_output";

    fn definition_value() -> ToolDefinition {
        ToolDefinition {
            name: Self::NAME.into(),
            version: "1".into(),
            description: "Save an output of a Werk job from this session (see werk.get_job) into a new workspace file. Create-only: an existing path is never overwritten. Writes a file; subject to the host's permission policy. The size and type shown are declared by the server."
                .into(),
            input_schema: object(
                json!({"output_id":{"type":"string","maxLength":128},"path":string()}),
                &["output_id", "path"],
            ),
            effect: Effect::Write,
            timeout_ms: 600_000,
            output_limit: 8192,
            concurrency_safe: false,
        }
    }

    /// Validated `(output_id, workspace-relative path)`; refuses escapes and both protected
    /// tiers (nothing can approve a write into repository or werkWorker metadata here).
    async fn target<'a>(
        args: &'a Value,
        ctx: &ToolContext,
        on_disk: bool,
    ) -> Result<(&'a str, &'a str)> {
        let output_id = field(args, "output_id")?;
        validate_id(output_id)?;
        let path = crate::policy::workspace_path(field(args, "path")?)?;
        if path == "." {
            return Err(WorkerError::new("path_denied", "Expected a file path"));
        }
        // Nothing can approve a write here: any write that is not free is refused.
        if crate::protected_paths::access_in_workspace(path, &ctx.workspace.path, true)
            != crate::protected_paths::Access::Free
        {
            return Err(crate::protected_paths::protected_error());
        }
        if on_disk {
            ctx.workspace
                .refuse_if_protected_on_disk(path, true)
                .await?;
        }
        Ok((output_id, path))
    }

    fn job_of(&self, output_id: &str, ctx: &ToolContext) -> Result<String> {
        ctx.native_receipts
            .iter()
            .filter(|r| {
                !r.legacy
                    && r.origin == self.client.origin()
                    && r.credential_ref == self.client.credential_ref()
            })
            .find(|r| r.output_ids.iter().any(|id| id == output_id))
            .and_then(|r| r.job_id.clone())
            .ok_or_else(|| {
                WorkerError::new(
                    "unknown_output",
                    "This output was not reported by a job of this session on this server",
                )
            })
    }
}
#[async_trait]
impl Tool for FetchOutputTool {
    fn definition(&self) -> ToolDefinition {
        Self::definition_value()
    }
    async fn prepare(&self, args: Value, ctx: &ToolContext) -> Result<Value> {
        let (output_id, path) = Self::target(&args, ctx, false).await?;
        // Ids come only from host receipts: an unknown id makes no request at all.
        let job_id = self.job_of(output_id, ctx)?;
        let job = self.client.job(&job_id, false).await?;
        // The job endpoint serves a `JobRecord` (werk1112 src/inference_service/jobs.rs:35,
        // types.rs:75): the outputs are `result.outputs[*]` (`OutputMetadata`), matched by `id`.
        // The record has no output `url`.
        let declared = job["result"]["outputs"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|o| o["id"] == output_id)
            .ok_or_else(|| {
                WorkerError::new("output_unavailable", "The job no longer lists this output")
            })?;
        let size = declared["size_bytes"].as_u64().ok_or_else(|| {
            WorkerError::new(
                "output_unavailable",
                "The server did not declare the size of this output",
            )
        })?;
        if size > OUTPUT_LIMIT as u64 {
            return Err(too_large());
        }
        let mime: String = declared["mime_type"]
            .as_str()
            .unwrap_or("unknown")
            .chars()
            // Shown in an approval prompt: plain ASCII only, so nothing can reorder, hide or
            // forge text (no bidi or zero-width characters, quotes, markup or control codes).
            .filter(|c| c.is_ascii_alphanumeric() || "!#$&^_.+-/;= ".contains(*c))
            .take(100)
            .collect();
        Ok(json!({
            "origin": self.client.origin(),
            "output_id": output_id,
            "path": path,
            "declared_by_server": {
                "mime_type": mime,
                "size_bytes": size,
                "note": "Declared by the server; werkWorker has not verified type or content.",
            },
        }))
    }
    async fn execute(&self, prepared: Value, ctx: &ToolContext) -> Result<ToolResult> {
        if !ctx.writable {
            return Err(WorkerError::new(
                "capability_denied",
                "The workspace is read-only",
            ));
        }
        let (output_id, path) = Self::target(&prepared, ctx, true).await?;
        self.job_of(output_id, ctx)?;
        if prepared["origin"] != self.client.origin().as_str() {
            return Err(WorkerError::new("origin_denied", "Werk origin changed"));
        }
        let size = prepared["declared_by_server"]["size_bytes"]
            .as_u64()
            .ok_or_else(|| WorkerError::new("validation_error", "Missing declared size"))?;
        if size > OUTPUT_LIMIT as u64 {
            return Err(too_large());
        }
        let cancelled = || WorkerError::new("cancelled", "Cancelled before the file was written");
        if ctx.cancel.is_cancelled() {
            return Err(cancelled());
        }
        // Biased: a finished download is judged by the check below, not lost to a race.
        let bytes = tokio::select! {
            biased;
            bytes = self.client.output(output_id, OUTPUT_LIMIT) => bytes?,
            () = ctx.cancel.cancelled() => return Err(cancelled()),
        };
        if bytes.len() as u64 != size {
            return Err(WorkerError::new(
                "output_incomplete",
                "The received size differs from the size the server declared",
            ));
        }
        commit(ctx, path, output_id, bytes, &prepared["declared_by_server"]).await
    }
}
/// The last step of a fetch: nothing exists before it, and cancellation is honoured until
/// the write starts. After that the result says what is known (written, or outcome unknown).
async fn commit(
    ctx: &ToolContext,
    path: &str,
    output_id: &str,
    bytes: Vec<u8>,
    declared: &Value,
) -> Result<ToolResult> {
    if ctx.cancel.is_cancelled() {
        return Err(WorkerError::new(
            "cancelled",
            "Cancelled before the file was written",
        ));
    }
    let digest = hash(&bytes);
    let written = bytes.len();
    match ctx.workspace.write(path, bytes, None).await {
        Ok(()) => Ok(ToolResult::ok(json!({
            "path": path,
            "output_id": output_id,
            "bytes_written": written,
            "sha256": digest,
            "declared_by_server": declared,
        }))),
        Err(error) => Err(classify_write_error(error)),
    }
}

/// Codes `Workspace::write` returns only while nothing has been published yet (path and
/// protection checks, the create-only conflict check, a refused rename).
const DEFINITE_WRITE_CODES: [&str; 5] = [
    "write_conflict",
    "path_denied",
    "protected_path",
    "not_found",
    "sandbox_unavailable",
];

/// Every other write failure (an I/O error while writing, syncing or after the rename, a lost
/// file worker) may have left the file behind: report `outcome_unknown`. Codes only, never
/// message text.
fn classify_write_error(error: WorkerError) -> WorkerError {
    match error.code.as_str() {
        "write_conflict" => WorkerError::new(
            "write_conflict",
            "The path already exists; werk.fetch_output never overwrites, choose a new path",
        ),
        code if DEFINITE_WRITE_CODES.contains(&code) => error,
        _ => WorkerError::new(
            "outcome_unknown",
            "The file write did not finish cleanly; check whether the path now exists",
        ),
    }
}
fn too_large() -> WorkerError {
    WorkerError::new(
        "output_too_large",
        "The output is larger than the 64 MiB download limit",
    )
}

#[cfg(test)]
mod cwd_tests {
    use super::*;

    #[test]
    fn sandbox_workspace_cwd_is_normalized_without_widening_access() {
        for (input, expected) in [
            (".", "."),
            ("src", "src"),
            ("/workspace", "."),
            ("/workspace/", "."),
            ("/workspace/src", "src"),
        ] {
            assert_eq!(process_cwd(input).unwrap(), expected);
        }
        for input in [
            "/etc",
            "/workspace-other",
            "/workspace//etc",
            "/workspace/../etc",
            "../escape",
            "",
            "/workspace/a\\b",
        ] {
            assert_eq!(process_cwd(input).unwrap_err().code, "path_denied");
        }
    }
}

#[cfg(test)]
mod commit_tests {
    use super::*;

    #[test]
    fn only_prechecks_are_definite_and_every_other_write_failure_is_outcome_unknown() {
        for code in [
            "write_conflict",
            "path_denied",
            "protected_path",
            "not_found",
            "sandbox_unavailable",
        ] {
            assert_eq!(classify_write_error(WorkerError::new(code, "x")).code, code);
        }
        // A post-rename directory sync or a late validation failure is an `io_error`; a lost
        // worker carries the same code. The wording of the message never decides.
        for (code, message) in [
            ("io_error", "I/O operation failed (Other)"),
            ("io_error", "File worker failed"),
            ("io_error", "something else entirely"),
            ("validation_error", "post-write validation failed"),
            ("anything_new", "File worker failed"),
        ] {
            assert_eq!(
                classify_write_error(WorkerError::new(code, message)).code,
                "outcome_unknown",
                "{code}/{message}"
            );
        }
    }

    #[tokio::test]
    async fn a_cancel_before_the_write_creates_nothing_and_a_new_path_is_written_0600() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = ToolContext {
            workspace: Workspace::open(dir.path()).await.unwrap(),
            workspace_lease: None,
            session_id: "s".into(),
            run_id: "r".into(),
            invocation_id: "i".into(),
            writable: true,
            cancel: CancellationToken::new(),
            sandbox: Sandbox::default(),
            jobs: Arc::new(JobManager::default()),
            artifacts: None,
            artifact_refs: vec![],
            skills: Default::default(),
            native_receipts: vec![],
        };
        ctx.cancel.cancel();
        let error = commit(&ctx, "a.bin", "out_a", vec![1, 2, 3], &json!({}))
            .await
            .unwrap_err();
        assert_eq!(error.code, "cancelled");
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
        ctx.cancel = CancellationToken::new();
        let result = commit(&ctx, "a.bin", "out_a", vec![1, 2, 3], &json!({}))
            .await
            .unwrap();
        assert_eq!(result.data["bytes_written"], 3);
        assert_eq!(std::fs::read(dir.path().join("a.bin")).unwrap(), [1, 2, 3]);
    }
}

#[cfg(test)]
mod receipt_tests {
    use super::*;

    fn invocation(name: &str, prepared: Value, result: Option<ToolResult>) -> ToolInvocation {
        serde_json::from_value(json!({
            "invocation_id":"i","step_id":"s","message_index":0,
            "call":{"id":"c","name":name,"arguments":{}},
            "status":"finished","prepared":prepared,"result":result,
        }))
        .unwrap()
    }
    fn job_result(outputs: Value) -> Value {
        json!({"object":"werk.tool_result","result":{"id":"job_a","url":"/werk/v1/jobs/job_a","outputs":outputs}})
    }

    #[test]
    fn a_server_supplied_receipt_key_is_removed_everywhere() {
        let mut value = json!({"ww_receipt":{"output_ids":["x"]},
            "result":{"ww_receipt":1,"outputs":[{"ww_receipt":true,"id":"o"}]}});
        strip_ww_receipt(&mut value);
        assert!(!value.to_string().contains("ww_receipt"), "{value}");
        assert_eq!(value["result"]["outputs"][0]["id"], "o");
    }

    #[test]
    fn output_ids_come_only_from_output_urls_of_an_accepted_job() {
        let outputs = json!([
            {"id":"out_a","url":"/werk/v1/outputs/out_a"},
            {"id":"out_b","url":"/werk/v1/outputs/out_other"},
            {"id":"out_c","url":"/elsewhere/out_c"},
            {"url":"/werk/v1/outputs/out_d"},
            {"id":"bad id","url":"/werk/v1/outputs/bad id"},
            {"id":"out_a","url":"/werk/v1/outputs/out_a"}
        ]);
        let (job, ids) = harvest("get_job", &job_result(outputs.clone()));
        assert_eq!(job.as_deref(), Some("job_a"));
        assert_eq!(ids, ["out_a", "out_d"]);
        // Never from a cancelled job, and never without a valid job.
        assert!(
            harvest("cancel_job", &job_result(outputs.clone()))
                .1
                .is_empty()
        );
        let mut foreign = job_result(outputs);
        foreign["result"]["url"] = json!("/werk/v1/jobs/other");
        assert_eq!(harvest("get_job", &foreign), (None, vec![]));
    }

    #[test]
    fn host_receipts_are_used_as_they_are() {
        let mut result = ToolResult::ok(json!({"excerpt":"cut","truncated":true}));
        result.ww_receipt = Some(WwReceipt {
            origin: "http://a".into(),
            credential_ref: Some("reference:K".into()),
            job_id: Some("job_a".into()),
            output_ids: vec!["out_a".into()],
        });
        let refs = native_refs([&invocation("werk.get_job", json!({}), Some(result))]);
        assert_eq!(refs.len(), 1);
        assert!(!refs[0].legacy);
        assert_eq!(refs[0].output_ids, ["out_a"]);
        assert_eq!(refs[0].credential_ref.as_deref(), Some("reference:K"));
    }

    #[test]
    fn a_legacy_result_names_its_job_under_the_origin_it_was_prepared_for_or_none() {
        let legacy = ToolResult::ok(job_result(
            json!([{"id":"out_a","url":"/werk/v1/outputs/out_a"}]),
        ));
        let with_origin = invocation(
            "werk.get_job",
            json!({"origin":"http://a"}),
            Some(legacy.clone()),
        );
        let refs = native_refs([&with_origin]);
        assert_eq!(refs.len(), 1);
        assert!(refs[0].legacy);
        assert_eq!(refs[0].origin, "http://a");
        assert_eq!(refs[0].job_id.as_deref(), Some("job_a"));
        // Output ids are never taken from a legacy result.
        assert!(refs[0].output_ids.is_empty());
        // No prepared origin: the job is still named (get_job / cancel_job accept it), under an
        // empty origin that never satisfies the output binding.
        let refs = native_refs([&invocation("werk.get_job", json!({}), Some(legacy.clone()))]);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].origin, "");
        assert_eq!(refs[0].job_id.as_deref(), Some("job_a"));
        // Other tools' results are not native results.
        assert!(
            native_refs([&invocation(
                "files.read",
                json!({"origin":"http://a"}),
                Some(legacy)
            )])
            .is_empty()
        );
    }
}
