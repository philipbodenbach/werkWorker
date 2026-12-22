//! Interactive host setup. Credentials are deliberately separate from saved settings.
use crate::cli_tui::{BG, BRAND, Restore, TEXT, banner, choice_line, clean, panel, shortcut_text};
use crossterm::event::{
    DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind, KeyModifiers,
};
use futures_util::StreamExt;
use ratatui::{
    layout::{Constraint, Layout},
    style::Style,
    text::Line,
    widgets::{Block, Paragraph, Wrap},
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use werk_worker::{
    error_guide,
    profiles::AgentProfile,
    project::{Access, Project},
    providers::{
        EnvironmentSecrets, ModelProvider, ProviderTransport, ReasoningProfile, ScriptedProvider,
        ScriptedTurn, SecretResolver, Support, WerkConfig, WerkProvider,
    },
    *,
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    version: u32,
    werk: WerkConfig,
    secret_env: Option<String>,
    #[serde(default)]
    no_auth: bool,
    profile: String,
    limits: Limits,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviousConnection {
    settings: Settings,
    access: Access,
}

/// Saves the connection that worked. `None` when it was saved; else the line to show the user
/// (the save stays best effort, the connection is used for this start only).
async fn save_previous_line(
    anchor: &Path,
    path: &Path,
    connection: &PreviousConnection,
) -> Option<String> {
    crate::cli_config_files::write_json(anchor, path, connection)
        .await
        .err()
        .map(|e| {
            format!(
                "The connection could not be saved ({}): {}. It is used for this start only.",
                e.code, e.message
            )
        })
}

async fn previous_path(anchor: &Path, workspace: &Path) -> Result<PathBuf> {
    let workspace = tokio::fs::canonicalize(workspace).await?;
    Ok(anchor
        .join("connections")
        .join(format!("{}.json", fingerprint(&workspace))))
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            version: 1,
            werk: WerkConfig::local(""),
            secret_env: None,
            no_auth: false,
            profile: "general-readonly".into(),
            limits: Limits {
                reserve_output_tokens: 4096,
                ..Default::default()
            },
        }
    }
}
pub struct Connected {
    pub provider: Arc<dyn ModelProvider>,
    pub limits: Limits,
    pub profile: AgentProfile,
    pub access: Access,
    pub reuse_project_access: bool,
}
struct Pending(Option<tokio::task::JoinHandle<Result<WerkProvider>>>);
impl std::ops::Deref for Pending {
    type Target = Option<tokio::task::JoinHandle<Result<WerkProvider>>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for Pending {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}
struct PasteGuard;
impl Drop for PasteGuard {
    fn drop(&mut self) {
        let _ = crossterm::execute!(std::io::stdout(), DisableBracketedPaste);
    }
}
/// What the saved files give the connection form (design D-H5). A file that is missing gives the
/// defaults, or no previous connection, and no message. A file that fails the trust check, is too
/// large or cannot be read is **not used**, and the message names the file, the reason and the fix.
#[derive(Default)]
struct SavedConnection {
    settings: Settings,
    /// The line for the form: why `config.json` was not used. Empty when it was.
    load_error: String,
    previous: Option<PreviousConnection>,
    /// The line for the form: why the connection of this folder was not used.
    previous_error: String,
}

/// Reads `config.json` (`path`) and, when `read_previous`, the connection file `previous_path`,
/// both below `anchor`, with the trusted reader.
async fn load_saved_connection(
    anchor: &Path,
    path: &Path,
    previous_path: &Path,
    read_previous: bool,
) -> SavedConnection {
    use crate::cli_config_files::{MAX_BYTES, read};
    let mut saved = SavedConnection::default();
    match read(anchor, path, MAX_BYTES).await {
        Ok(Some(bytes)) => match serde_json::from_slice::<Settings>(&bytes) {
            Ok(s) if s.version == 1 => saved.settings = s,
            _ => {
                saved.load_error =
                    "Saved connection is invalid. Review settings before saving a replacement."
                        .into();
            }
        },
        Ok(None) => {}
        Err(e) => {
            // A folder fault names the folder, not the file, so the prefix names the file.
            saved.load_error = format!(
                "Saved connection {} is not used. Review settings. {}",
                path.display(),
                e.message
            );
        }
    }
    if read_previous {
        match read(anchor, previous_path, MAX_BYTES).await {
            Ok(Some(bytes)) => match serde_json::from_slice::<PreviousConnection>(&bytes) {
                Ok(p) if p.settings.version == 1 => saved.previous = Some(p),
                _ => {
                    saved.previous_error =
                        "The saved connection for this folder is invalid and not used.".into();
                }
            },
            Ok(None) => {}
            Err(e) => {
                saved.previous_error = format!(
                    "The saved connection {} for this folder is not used. {}",
                    previous_path.display(),
                    e.message
                );
            }
        }
    }
    saved
}

/// Whether "Continue previous" is offered: only a **trusted** connection file of this folder, or a
/// `config.json` that was read without a problem and names a model. An untrusted, too large or
/// unparsable `config.json` never enables it alone (`load_error` is then not empty).
fn can_continue(
    plain_start: bool,
    has_previous: bool,
    config_has_model: bool,
    load_error: &str,
) -> bool {
    plain_start && (has_previous || (config_has_model && load_error.is_empty()))
}

/// The one line for the form and the chooser: why the saved files were not used (design D-H5).
fn combined_load_error(load_error: String, previous_error: String) -> String {
    [load_error, previous_error]
        .into_iter()
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The chooser line when the saved profile of a reconnect cannot be loaded: the code and the
/// message, which names the file and the fix.
fn saved_profile_error(e: &WorkerError) -> String {
    format!(
        "Saved profile cannot be loaded ({}). {} Choose Connect new.",
        e.code, e.message
    )
}

/// The form line when the chosen profile or the project settings cannot be loaded.
fn profile_settings_error(e: &WorkerError) -> String {
    format!(
        "Profile/project settings invalid ({}). {} Check the configured tools, skills and profile.",
        e.code, e.message
    )
}

/// The text of the Continue chooser. `notice` is the load line (why a saved file was not used),
/// which stays visible; `error` is the problem of the last attempt.
fn continue_detail(
    settings: &Settings,
    custom_policy: bool,
    access_label: &str,
    notice: &str,
    error: &str,
) -> String {
    let lines = [notice, error]
        .into_iter()
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "{}\nModel: {} · Profile: {} · Access: {}\nReasoning effort: {}\n{}",
        settings.werk.base_url,
        settings.werk.model,
        settings.profile,
        if custom_policy {
            "explicit grants file"
        } else {
            access_label
        },
        reasoning_label(&settings.werk),
        lines
    )
}
struct ReasoningPending(Option<tokio::task::JoinHandle<Result<Option<ReasoningProfile>>>>);
impl Drop for ReasoningPending {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}
struct Form {
    settings: Settings,
    stage: u8,
    field: usize,
    target: usize,
    auth: usize,
    key: String,
    env_name: String,
    context: String,
    output: String,
    models: Vec<String>,
    selected: usize,
    backend: String,
    reasoning_profile: Option<ReasoningProfile>,
    save: usize,
    error: String,
    busy: bool,
    quit_armed: bool,
    custom_policy: bool,
    workspace: String,
    profiles: Vec<String>,
    access: Access,
    project_notice: String,
}
const REASONING_FIELD: usize = 8;
const SAVE_FIELD: usize = 9;
fn reasoning_label(config: &WerkConfig) -> String {
    if let Some(value) = config
        .options
        .get("reasoning_effort")
        .filter(|v| !v.is_null())
    {
        return format!("Native: {value}");
    }
    match config
        .options
        .get("reasoning_tier")
        .and_then(serde_json::Value::as_str)
    {
        None | Some("default") => "Server default".into(),
        Some(tier) => tier.to_owned(),
    }
}

impl Form {
    fn new(settings: Settings, custom_policy: bool) -> Self {
        let auth = if settings.secret_env.is_some() {
            1
        } else if settings.no_auth {
            2
        } else {
            0
        };
        let target = usize::from(settings.werk.base_url.starts_with("https://"));
        let env_name = settings
            .secret_env
            .clone()
            .unwrap_or_else(|| "WERK_API_KEY".into());
        let context = settings
            .werk
            .capabilities
            .context_tokens
            .map(|n| n.to_string())
            .unwrap_or_default();
        let output = settings.limits.reserve_output_tokens.to_string();
        Self {
            settings,
            stage: 0,
            field: 0,
            target,
            auth,
            key: String::new(),
            env_name,
            context,
            output,
            models: vec![],
            selected: 0,
            backend: String::new(),
            reasoning_profile: None,
            save: 0,
            error: String::new(),
            busy: false,
            quit_armed: false,
            custom_policy,
            workspace: String::new(),
            profiles: AgentProfile::names()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            access: Access::Ask,
            project_notice: String::new(),
        }
    }
    fn fields(&self) -> Vec<(String, String)> {
        match self.stage {
            0 => vec![
                (
                    "Connection".into(),
                    [
                        "Local Werk server",
                        "Remote Werk server (HTTPS)",
                        "Offline demo (scripted)",
                    ][self.target]
                        .into(),
                ),
                ("Continue".into(), "Enter".into()),
            ],
            1 => vec![
                ("Server URL".into(), self.settings.werk.base_url.clone()),
                (
                    "Authentication".into(),
                    [
                        "Enter API key (session only)",
                        "Environment variable",
                        "No authentication",
                    ][self.auth]
                        .into(),
                ),
                (
                    if self.auth == 1 {
                        "Variable name"
                    } else {
                        "API key"
                    }
                    .into(),
                    match self.auth {
                        0 => "*".repeat(self.key.chars().count().min(32)),
                        1 => self.env_name.clone(),
                        _ => "not used".into(),
                    },
                ),
                ("Discover models".into(), "Enter to check server".into()),
            ],
            _ => vec![
                (
                    "Model".into(),
                    self.models.get(self.selected).cloned().unwrap_or_default(),
                ),
                (
                    "Context tokens".into(),
                    if self.context.is_empty() {
                        "auto (or enter per-request server limit)".into()
                    } else {
                        self.context.clone()
                    },
                ),
                (
                    "Initial output tokens (including reasoning)".into(),
                    self.output.clone(),
                ),
                ("Agent profile".into(), self.settings.profile.clone()),
                (
                    "Workspace access (Left/Right to change)".into(),
                    if self.custom_policy {
                        "CLI grants (unchanged)"
                    } else {
                        self.access.label()
                    }
                    .into(),
                ),
                (
                    "Tool calling".into(),
                    if self.settings.werk.capabilities.tool_calling == Support::Supported {
                        "Enabled; server/model must support tools"
                    } else {
                        "Disabled"
                    }
                    .into(),
                ),
                (
                    "Streaming".into(),
                    if self.settings.werk.stream {
                        "Enabled"
                    } else {
                        "Disabled"
                    }
                    .into(),
                ),
                (
                    "Image input".into(),
                    match self.settings.werk.capabilities.images {
                        Support::Unsupported => "Disabled locally; images will not be sent",
                        Support::Unknown => "Auto; server validates model support",
                        Support::Supported => "Enabled; requires a vision model",
                    }
                    .into(),
                ),
                ("Reasoning effort".into(), self.reasoning_label()),
                (
                    "Save settings (never API key)".into(),
                    [
                        "Global connection",
                        "Project model/profile/reasoning/budgets",
                        "Do not save",
                    ][self.save]
                        .into(),
                ),
                ("Connect and start".into(), "Enter".into()),
            ],
        }
    }

    fn reasoning_label(&self) -> String {
        let label = reasoning_label(&self.settings.werk);
        if self
            .settings
            .werk
            .options
            .get("reasoning_effort")
            .is_some_and(|v| !v.is_null())
        {
            return label;
        }
        let Some(profile) = &self.reasoning_profile else {
            return format!("{label} (not reported)");
        };
        let requested = self
            .settings
            .werk
            .options
            .get("reasoning_tier")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("default");
        let id = if requested == "default" {
            profile.default_tier.as_deref()
        } else {
            Some(requested)
        };
        let Some(tier) = profile
            .tiers
            .iter()
            .find(|tier| Some(tier.id.as_str()) == id)
        else {
            return format!("{label} (not reported)");
        };
        let value = if requested == "default" {
            format!("Server default: {}", tier.label)
        } else {
            tier.label.clone()
        };
        let budget = tier
            .reasoning_tokens
            .map(|n| format!("; {n} reasoning tokens"))
            .unwrap_or_default();
        format!(
            "{value}{budget}{}",
            if tier.available {
                ""
            } else {
                " (unavailable at these limits)"
            }
        )
    }
    fn edit(&mut self) -> Option<&mut String> {
        match (self.stage, self.field) {
            (1, 0) => Some(&mut self.settings.werk.base_url),
            (1, 2) if self.auth == 0 => Some(&mut self.key),
            (1, 2) if self.auth == 1 => Some(&mut self.env_name),
            (2, 1) => Some(&mut self.context),
            (2, 2) => Some(&mut self.output),
            _ => None,
        }
    }
    fn cycle(&mut self, forward: bool) {
        let next = |current: usize, len: usize| {
            if forward {
                (current + 1) % len
            } else {
                (current + len - 1) % len
            }
        };
        match (self.stage, self.field) {
            (0, 0) => self.target = next(self.target, 3),
            (1, 1) => {
                self.auth = next(self.auth, 3);
                self.key.clear();
            }
            (2, 0) if !self.models.is_empty() => {
                self.selected = next(self.selected, self.models.len());
                self.context.clear();
            }
            (2, 3) => {
                let names = &self.profiles;
                let i = names
                    .iter()
                    .position(|n| *n == self.settings.profile)
                    .unwrap_or(0);
                self.settings.profile = names[next(i, names.len())].clone();
            }
            (2, 4) if !self.custom_policy => {
                let i = Access::ALL
                    .iter()
                    .position(|v| *v == self.access)
                    .unwrap_or(1);
                self.access = Access::ALL[next(i, Access::ALL.len())];
            }
            (2, 5) => {
                self.settings.werk.capabilities.tool_calling =
                    if self.settings.werk.capabilities.tool_calling == Support::Supported {
                        Support::Unsupported
                    } else {
                        Support::Supported
                    }
            }
            (2, 6) => self.settings.werk.stream = !self.settings.werk.stream,
            (2, 7) => {
                self.settings.werk.capabilities.images =
                    match self.settings.werk.capabilities.images {
                        Support::Unsupported => Support::Unknown,
                        Support::Unknown => Support::Supported,
                        Support::Supported => Support::Unsupported,
                    }
            }
            (2, REASONING_FIELD) => {
                let mut choices = vec!["default".to_owned()];
                if let Some(profile) = &self.reasoning_profile {
                    choices.extend(
                        profile
                            .tiers
                            .iter()
                            .filter(|tier| tier.available)
                            .map(|tier| tier.id.clone()),
                    );
                }
                let current = self
                    .settings
                    .werk
                    .options
                    .get("reasoning_tier")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("default");
                let selected = choices.iter().position(|id| id == current);
                let index = if self
                    .settings
                    .werk
                    .options
                    .get("reasoning_effort")
                    .is_some_and(|v| !v.is_null())
                {
                    0
                } else {
                    selected.map_or(0, |i| next(i, choices.len()))
                };
                self.settings.werk.options.remove("reasoning_effort");
                self.settings
                    .werk
                    .options
                    .insert("reasoning_tier".into(), choices[index].clone().into());
            }
            (2, SAVE_FIELD) => self.save = next(self.save, 3),
            _ => {}
        }
    }
    fn secret(&self) -> Result<Option<String>> {
        match self.auth {
            0 if self.key.trim().is_empty() => Err(WorkerError::new(
                "missing_key",
                "Enter the server API key or select another authentication method",
            )),
            0 => Ok(Some(self.key.clone())),
            1 => EnvironmentSecrets
                .resolve(&self.env_name)?
                .filter(|v| !v.trim().is_empty())
                .map(Some)
                .ok_or_else(|| {
                    WorkerError::new(
                        "missing_key",
                        "The named environment variable is absent or empty",
                    )
                }),
            _ => Ok(None),
        }
    }
}
fn draw(frame: &mut ratatui::Frame, form: &Form) {
    let area = frame.area();
    frame.render_widget(
        Block::default().style(Style::default().bg(BG).fg(TEXT)),
        area,
    );
    let large = area.width >= 94 && area.height >= 30;
    let rows = Layout::vertical([
        Constraint::Length(if large { 8 } else { 2 }),
        Constraint::Min(3),
        Constraint::Length(5),
    ])
    .split(area);
    if large {
        frame.render_widget(Paragraph::new(banner()), rows[0]);
    } else {
        frame.render_widget(
            Paragraph::new(" werkWorker · Connection setup").style(Style::default().fg(BRAND[0])),
            rows[0],
        );
    }
    let fields = form.fields();
    let mut lines = vec![
        Line::styled(
            match form.stage {
                0 => "Choose how to connect",
                1 => "Server and credentials",
                _ => "Model and agent settings",
            },
            Style::default().fg(BRAND[0]).bold(),
        ),
        Line::from(""),
    ];
    for (i, (label, value)) in fields.iter().enumerate() {
        lines.push(choice_line(
            format!(
                "{}{label}: {}",
                if i == form.field { " › " } else { "   " },
                clean(value)
            ),
            i == form.field,
            rows[1].width.saturating_sub(2),
        ));
        lines.push(Line::from(""));
    }
    if form.stage == 2 {
        if !form.project_notice.is_empty() {
            lines.push(Line::from(clean(&form.project_notice)));
        }
        lines.push(Line::from(format!(
            "Backend reported by Werk: {}",
            clean(&form.backend)
        )));
    }
    lines.push(Line::from(format!("Workspace: {}", clean(&form.workspace))));
    lines.push(Line::from(
        "Inference backends (CUDA/CPU/etc.) are managed by the Werk server.",
    ));
    let scroll =
        ((form.field * 2).saturating_sub(rows[1].height.saturating_sub(8) as usize)) as u16;
    frame.render_widget(
        Paragraph::new(lines)
            .scroll((scroll, 0))
            .wrap(Wrap { trim: false })
            .block(panel(" Setup ", BRAND[3])),
        rows[1],
    );
    let footer = if form.busy {
        "Checking server... Esc cancels the check. Ctrl-Q exits.".to_owned()
    } else if !form.error.is_empty() {
        form.error.clone()
    } else {
        if form.stage == 2 && form.field == REASONING_FIELD {
            "WerkProtocol supplies model-specific tiers, defaults and limits.\nOnly tiers available within the current output limit can be selected.\nOutput tokens includes reasoning and the answer. Unknown defaults remain unknown.\nLeft/Right: change reasoning · Tab: next field · Enter: next".into()
        } else if form.stage == 2 && matches!(form.field, 3 | 4) {
            "All tools: file changes, sandbox processes and network requests require explicit approval.\nOther access modes restrict the profile's tools to the selected grants.\nLeft/Right: change selection · Tab: next field · Enter: next / action\nExisting sessions: /permissions changes access without reconnecting.".into()
        } else {
            "Tab / Shift-Tab or Up / Down: field · Left / Right: select\nEnter: next / action · Ctrl-U: clear field · Esc: back\nCtrl-Q: exit · Ctrl-C twice: exit · API keys are masked.".into()
        }
    };
    frame.render_widget(
        Paragraph::new(if form.error.is_empty() {
            shortcut_text(&footer)
        } else {
            ratatui::text::Text::styled(clean(&footer), Style::default().fg(BRAND[4]).bold())
        })
        .wrap(Wrap { trim: false }),
        rows[2],
    );
}
fn error_message(error: &WorkerError) -> String {
    match error.code.as_str() {
        "auth_error" => "Authentication failed. Check the key accepted by this server.".into(),
        "invalid_service" | "protocol_version" | "protocol_mismatch" => {
            "This endpoint is not a supported Werk server.".into()
        }
        "transport_denied" => {
            "Use a bare HTTPS server URL, or HTTP on a literal loopback address.".into()
        }
        "missing_key" | "invalid_reasoning_effort" | "invalid_reasoning_tier" => {
            error.message.clone()
        }
        code if error_guide::guide(code).known
            && error_guide::guide(code).category != error_guide::ErrorCategory::Internal =>
        {
            let guide = error_guide::guide(code);
            format!("{} ({code}). {}", guide.title, guide.next_step)
        }
        _ => format!(
            "Connection failed ({}). Check the URL, server and model settings.",
            error.code
        ),
    }
}
fn apply_project_preferences(
    settings: &mut Settings,
    project: &Project,
    explicit_profile: Option<&str>,
) {
    if let Some(model) = &project.config.model {
        settings.werk.model = model.clone();
    }
    if let Some(profile) = &project.config.profile {
        settings.profile = profile.clone();
    }
    if let Some(context) = project.config.context_tokens {
        settings.werk.capabilities.context_tokens = Some(context);
    }
    if let Some(output) = project.config.output_tokens {
        settings.limits.reserve_output_tokens = output;
    }
    if let Some(effort) = &project.config.reasoning_effort {
        settings.werk.options.remove("reasoning_tier");
        settings
            .werk
            .options
            .insert("reasoning_effort".into(), effort.clone());
    }
    if let Some(tier) = &project.config.reasoning_tier {
        settings.werk.options.remove("reasoning_effort");
        settings
            .werk
            .options
            .insert("reasoning_tier".into(), tier.clone());
    }
    if let Some(profile) = explicit_profile {
        settings.profile = profile.into();
    }
}

async fn resolve_settings(
    mut settings: Settings,
    seed: Option<WerkConfig>,
    secret_env: Option<String>,
    workspace: &Path,
    project: &Project,
    explicit_profile: Option<&str>,
) -> Result<(Settings, Option<String>)> {
    let mut api_key = None;
    // An explicit transport bypasses local discovery, including invalid local files.
    if seed.is_none()
        && let Some(connection) = Project::connection_config(workspace).await?
    {
        if settings.werk.base_url != connection.werk.base_url || connection.api_key.is_some() {
            settings.secret_env = None;
            settings.no_auth = false;
        }
        settings.werk = connection.werk;
        api_key = connection.api_key;
    }
    apply_project_preferences(&mut settings, project, explicit_profile);
    if let Some(config) = seed {
        settings.werk = config;
    }
    if let Some(name) = secret_env {
        settings.secret_env = Some(name);
        api_key = None;
    }
    Ok((settings, api_key))
}

/// Optional last step on Windows: the process sandbox. Shown only while the process tree is
/// not set up or not usable; it never elevates, it only names the command to run.
/// `Ok(false)` means the user chose to leave and set it up now.
async fn process_sandbox_step() -> Result<bool> {
    let Some(summary) = crate::cli_sandbox_setup::tui_summary().await else {
        return Ok(true);
    };
    let detail = format!("{summary}\nSetup is optional and never starts from this screen.");
    let choice = crate::cli_start::choose(
        "Process sandbox",
        &detail,
        &[
            "Continue without it\n  Process tools stay limited".into(),
            "Set it up now\n  Close werkWorker, then run `ww sandbox setup` in a terminal".into(),
        ],
    )
    .await?;
    match choice {
        Some(1) => {
            println!("Run `ww sandbox setup` (preview first: `ww sandbox setup --dry-run`).");
            Ok(false)
        }
        _ => Ok(true),
    }
}

pub async fn show(
    seed: Option<WerkConfig>,
    secret_env: Option<String>,
    custom_policy: bool,
    workspace: &Path,
    project: &Project,
    explicit_profile: Option<&str>,
    force_setup: bool,
) -> Result<Option<Connected>> {
    let connected = show_connection(
        seed,
        secret_env,
        custom_policy,
        workspace,
        project,
        explicit_profile,
        force_setup,
    )
    .await?;
    if connected.is_some() && cfg!(windows) && !process_sandbox_step().await? {
        return Ok(None);
    }
    Ok(connected)
}

async fn show_connection(
    seed: Option<WerkConfig>,
    secret_env: Option<String>,
    custom_policy: bool,
    workspace: &Path,
    project: &Project,
    explicit_profile: Option<&str>,
    force_setup: bool,
) -> Result<Option<Connected>> {
    let allocated_workspace = werk_worker::runtime::Workspace::open(workspace).await?;
    // Every file of the configuration folder goes through the trusted reader and writer with this
    // anchor (design D-H4).
    let anchor = crate::cli_config_files::config_anchor()?;
    let path = anchor.join("config.json");
    let previous_path = previous_path(&anchor, workspace).await?;
    let plain_start = !force_setup && seed.is_none() && secret_env.is_none();
    let SavedConnection {
        settings,
        load_error,
        previous,
        previous_error,
    } = load_saved_connection(&anchor, &path, &previous_path, plain_start).await;
    let can_continue = can_continue(
        plain_start,
        previous.is_some(),
        !settings.werk.model.is_empty(),
        &load_error,
    );
    let load_error = combined_load_error(load_error, previous_error);
    let previous_access = previous.as_ref().map_or(Access::Read, |p| p.access);
    let (settings, api_key) = resolve_settings(
        settings,
        seed,
        secret_env,
        workspace,
        project,
        explicit_profile,
    )
    .await?;
    let mut form = Form::new(settings, custom_policy);
    form.key = api_key.unwrap_or_default();
    form.error = load_error.clone();
    form.workspace = workspace.display().to_string();
    if project.config_hash.is_some() {
        form.save = 1;
    }
    let global = anchor.as_path();
    form.profiles = Project::profile_names(workspace, global).await?;
    form.project_notice = format!(
        "Project: {} rule files; access requests never grant rights{}",
        project.instructions.len(),
        project
            .config
            .requested_access
            .map(|a| format!("; requested: {}", a.label()))
            .unwrap_or_default()
    );
    if can_continue {
        // Continue uses the effective transport that actually connected, including
        // verified capability choices. Project transport defaults may still be
        // incomplete or point at a different service. Current project model,
        // reasoning and budget preferences still take precedence on reconnect.
        let mut settings = previous.map_or_else(|| form.settings.clone(), |p| p.settings);
        apply_project_preferences(&mut settings, project, explicit_profile);
        let key = if settings.werk.base_url == form.settings.werk.base_url {
            form.key.clone()
        } else {
            String::new()
        };
        let mut form = Form::new(settings, custom_policy);
        form.key = key;
        let saved_access = crate::cli_config::load_policy(&allocated_workspace).await?;
        let access_label = saved_access
            .as_ref()
            .map(crate::cli_config::policy_label)
            .unwrap_or_else(|| previous_access.label().into());
        let mut error = String::new();
        loop {
            // The load line stays: a saved file that was not used is named before the user
            // chooses to connect (design D-H5).
            let detail = continue_detail(
                &form.settings,
                custom_policy,
                &access_label,
                &load_error,
                &error,
            );
            match crate::cli_start::choose(
                "Connection",
                &detail,
                &[
                    "Continue previous\n  Reconnect to the saved server / service".into(),
                    "Connect new\n  Open connection setup".into(),
                ],
            )
            .await?
            {
                None => return Ok(None),
                Some(1) => break,
                _ => {}
            }
            let secret = match form.secret() {
                Ok(secret) => secret,
                Err(e) => {
                    error = format!(
                        "{} Choose Connect new to enter credentials.",
                        error_message(&e)
                    );
                    continue;
                }
            };
            let outcome = crate::cli_start::connecting(
                &form.settings.werk.base_url,
                WerkProvider::connect_explicit(
                    ProviderTransport::Werk,
                    form.settings.werk.clone(),
                    secret,
                    (form.auth == 1).then_some(form.env_name.as_str()),
                ),
            )
            .await;
            match outcome {
                Ok(None) => continue,
                Err(e) => {
                    error = error_message(&e);
                    continue;
                }
                Ok(Some(provider)) => {
                    let Some(context) = provider.capabilities().context_tokens else {
                        error = "Context limit unknown. Choose Connect new to set it.".into();
                        continue;
                    };
                    form.settings.limits.context_tokens = context.min(2_000_000);
                    if form.settings.limits.validate().is_err()
                        || form.settings.limits.reserve_output_tokens > context / 4
                    {
                        error = "Saved output budget exceeds the current server capacity. Choose Connect new.".into();
                        continue;
                    }
                    let profile = match project
                        .scoped_profile(&form.settings.profile, workspace, global)
                        .await
                    {
                        Ok(profile) => profile,
                        Err(e) => {
                            error = saved_profile_error(&e);
                            continue;
                        }
                    };
                    // Best effort: aborting the start here would waste the connection that just
                    // worked. A failed save is shown as one line, and the connection is used
                    // for this start only.
                    if let Some(line) = save_previous_line(
                        &anchor,
                        &previous_path,
                        &PreviousConnection {
                            settings: form.settings.clone(),
                            access: previous_access,
                        },
                    )
                    .await
                    {
                        eprintln!("{line}");
                    }
                    return Ok(Some(Connected {
                        provider: Arc::new(provider),
                        limits: form.settings.limits,
                        profile,
                        access: previous_access,
                        reuse_project_access: true,
                    }));
                }
            }
        }
    }
    let mut terminal = ratatui::try_init()?;
    let _restore = Restore;
    crossterm::execute!(std::io::stdout(), EnableBracketedPaste)?;
    let _paste = PasteGuard;
    let mut keys = crate::cli_tui::input().await;
    let mut pending = Pending(None);
    let mut reasoning_provider: Option<Arc<WerkProvider>> = None;
    let mut reasoning_key: Option<(String, usize)> = None;
    let mut reasoning_pending = ReasoningPending(None);
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    let mut result = None;
    loop {
        let key = if form.stage == 2 {
            form.output
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=500_000).contains(n))
                .and_then(|output| {
                    form.models
                        .get(form.selected)
                        .map(|model| (model.clone(), output))
                })
        } else {
            None
        };
        if key != reasoning_key {
            if let Some(task) = reasoning_pending.0.take() {
                task.abort();
            }
            form.reasoning_profile = None;
            reasoning_key = key.clone();
            if let (Some(provider), Some((model, output))) = (reasoning_provider.clone(), key) {
                reasoning_pending.0 = Some(tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    tokio::time::timeout(
                        Duration::from_secs(3),
                        provider.reasoning_profile(&model, output),
                    )
                    .await
                    .map_err(|_| {
                        WorkerError::new("reasoning_timeout", "Reasoning profile timed out")
                    })?
                }));
            }
        }
        terminal.draw(|f| draw(f, &form))?;
        tokio::select! {
            _=tick.tick(), if pending.is_some() || reasoning_pending.0.is_some()=>{
                if reasoning_pending.0.as_ref().is_some_and(|task|task.is_finished()) {
                    match reasoning_pending.0.take().unwrap().await {
                        Ok(Ok(profile)) => form.reasoning_profile = profile,
                        Ok(Err(error)) => form.error = format!("Reasoning profile unavailable ({}); server default remains available.", error.code),
                        Err(_) => form.error = "Reasoning profile lookup stopped".into(),
                    }
                }
                if pending.as_ref().is_some_and(|task|task.is_finished()) {
                    let outcome=pending.take().unwrap().await.map_err(|_|WorkerError::new("connection_task","Connection check stopped"))?;
                    form.busy=false;
                    match outcome {
                        Err(error)=>form.error=error_message(&error),
                        Ok(provider) if form.stage==1=>{
                            form.models=provider.discovery["models"]["data"].as_array().into_iter().flatten().filter_map(|v|v["id"].as_str()).filter(|s|!s.is_empty() && s.len()<=512 && !s.chars().any(char::is_control)).take(256).map(str::to_owned).collect();
                            if form.models.is_empty(){form.error="The server returned no usable models. Load/import a model in Werk first.".into();continue;}
                            form.selected=form.models.iter().position(|m|*m==form.settings.werk.model).unwrap_or(0);
                            form.backend=provider.discovery["info"]["active_backend"].as_str().unwrap_or("managed by server").to_owned();
                            form.settings.werk.capabilities.tool_calling=Support::Supported;
                            reasoning_provider=Some(Arc::new(provider));reasoning_key=None;
                            form.stage=2;form.field=0;form.error.clear();
                        },
                        Ok(provider)=>{
                            let Some(context)=provider.capabilities().context_tokens else {form.error="Context limit unknown. Enter the server's per-request context tokens.".into();form.field=1;continue;};
                            form.settings.limits.context_tokens=context.min(2_000_000);
                            if form.settings.limits.validate().is_err() || form.settings.limits.reserve_output_tokens>context/4 {
                                form.error=format!("Output tokens must be 1..{} for this server context ({context}).",context/4);form.field=2;continue;
                            }
                            let saved=match form.save {
                                0=>crate::cli_config_files::write_json(&anchor,&path,&form.settings).await,
                                1=>{
                                    let mut config=project.config.clone();
                                    config.model=Some(form.settings.werk.model.clone());config.profile=Some(form.settings.profile.clone());
                                    config.context_tokens=form.settings.werk.capabilities.context_tokens;config.output_tokens=Some(form.settings.limits.reserve_output_tokens);
                                    config.reasoning_effort=form.settings.werk.options.get("reasoning_effort").filter(|v|!v.is_null()).cloned();
                                    config.reasoning_tier=if config.reasoning_effort.is_some(){None}else{Some(form.settings.werk.options.get("reasoning_tier").cloned().unwrap_or(serde_json::Value::Null))};
                                    project.save_in_workspace(&allocated_workspace,&config).await
                                },
                                _=>Ok(())
                            };
                            if let Err(error)=saved {form.error=format!("Connection works, but saving failed ({}). Choose Do not save to continue. {}",error.code,error.message);form.field=SAVE_FIELD;continue;}
                            if form.save < 2
                                && let Err(error)=crate::cli_config_files::write_json(&anchor,&previous_path,&PreviousConnection{settings:form.settings.clone(),access:form.access}).await {
                                    form.error=format!("Cannot remember connection ({}). Choose Do not save to continue. {}",error.code,error.message);form.field=SAVE_FIELD;continue;
                            }
                            if form.save < 2 && !custom_policy
                                && let Err(error) = crate::cli_config::save_policy(&allocated_workspace, form.access.policy()).await {
                                form.error=format!("Cannot save workspace access: {error}");continue;
                            }
                            result=Some(Connected{provider:Arc::new(provider),limits:form.settings.limits.clone(),profile:project.scoped_profile(&form.settings.profile,workspace,global).await?,access:form.access,reuse_project_access:false});break;
                        }
                    }
                }
            },
            event=keys.next()=>{
                let Some(event)=event else {break;};
                match event? {
                    Event::Paste(value) if !form.busy=>{if let Some(field)=form.edit(){for c in value.chars().filter(|c|!c.is_control()).take(4096){if field.len()+c.len_utf8()<=4096{field.push(c);}}}},
                    Event::Key(key) if key.kind!=KeyEventKind::Release=>{
                        let ctrl=key.modifiers.contains(KeyModifiers::CONTROL);
                        if ctrl && key.code==KeyCode::Char('q'){break;}
                        if ctrl && key.code==KeyCode::Char('c') {
                            if key.kind==KeyEventKind::Repeat{continue;}
                            if form.quit_armed {break;} form.quit_armed=true;form.error="Press Ctrl-C again to exit setup.".into();
                            if let Some(task)=pending.take(){task.abort();let _=task.await;form.busy=false;}
                            continue;
                        }
                        form.quit_armed=false;
                        if key.code==KeyCode::Esc {
                            if let Some(task)=pending.take(){task.abort();let _=task.await;form.busy=false;}
                            else {form.stage=form.stage.saturating_sub(1);form.field=0;}
                            form.error.clear();continue;
                        }
                        if form.busy{continue;}
                        if ctrl && key.code==KeyCode::Char('u'){if let Some(field)=form.edit(){field.clear();}continue;}
                        match key.code {
                            KeyCode::Tab|KeyCode::Down=>form.field=(form.field+1)%form.fields().len(),
                            KeyCode::BackTab|KeyCode::Up=>form.field=(form.field+form.fields().len()-1)%form.fields().len(),
                            KeyCode::Left=>form.cycle(false),KeyCode::Right=>form.cycle(true),
                            KeyCode::Backspace=>{if let Some(field)=form.edit(){field.pop();}},
                            KeyCode::Char(c) if !ctrl && !c.is_control()=>{if let Some(field)=form.edit(){if field.len()+c.len_utf8()<=4096{field.push(c);}}else if c==' ' {form.cycle(true);}},
                            KeyCode::Enter=>{
                                if form.stage==0 {
                                    if form.target==2 {result=Some(Connected{provider:Arc::new(ScriptedProvider::new(vec![ScriptedTurn::text("werkWorker offline demo. No server or model is connected.")])),limits:Limits::default(),profile:AgentProfile::bundled("general-readonly")?,access:Access::None,reuse_project_access:false});break;}
                                    if form.target==1 && form.settings.werk.base_url.starts_with("http://127."){form.settings.werk.base_url="https://".into();}
                                    form.stage=1;form.field=0;form.error.clear();continue;
                                }
                                if form.field+1!=form.fields().len(){form.field+=1;continue;}
                                let secret=match form.secret(){Ok(secret)=>secret,Err(error)=>{form.error=error_message(&error);form.field=2;continue;}};
                                let mut config=form.settings.werk.clone();
                                if form.stage==2 {
                                    let profile=match project.scoped_profile(&form.settings.profile,workspace,global).await {Ok(profile)=>profile,Err(error)=>{form.error=profile_settings_error(&error);form.field=3;continue;}};
                                    config.model=form.models[form.selected].clone();
                                    config.capabilities.context_tokens=if form.context.trim().is_empty(){None}else{match form.context.parse::<usize>(){Ok(n) if (1024..=2_000_000).contains(&n)=>Some(n),_=>{form.error="Context tokens must be 1024..2000000, or empty for discovery.".into();form.field=1;continue;}}};
                                    let output=match form.output.parse::<usize>(){Ok(n) if (1..=500_000).contains(&n)=>n,_=>{form.error="Enter a positive output token budget.".into();form.field=2;continue;}};
                                    if let Some(tier)=config.options.get("reasoning_tier").and_then(serde_json::Value::as_str).filter(|s|*s!="default")
                                        && !form.reasoning_profile.as_ref().is_some_and(|p|p.supported && p.tiers.iter().any(|t|t.id==tier && t.available)) {
                                            form.error="Selected reasoning tier is not available for this model and output limit. Select Server default or an available tier.".into();form.field=REASONING_FIELD;continue;
                                    }
                                    form.settings.limits.reserve_output_tokens=output;
                                    config.capabilities.streaming=if config.stream{Support::Supported}else{Support::Unsupported};
                                    if !profile.tools.is_empty() && config.capabilities.tool_calling!=Support::Supported {form.error="This profile requires tool calling. Enable it for a compatible model.".into();form.field=5;continue;}
                                    form.settings.werk=config.clone();
                                    form.settings.secret_env=if form.auth==1{Some(form.env_name.clone())}else{None};
                                    form.settings.no_auth=form.auth==2;
                                } else {
                                    // Discovery must remain reachable when a saved tier is
                                    // unsupported by the newly selected server. The model
                                    // page keeps the saved preference for correction.
                                    config.options.remove("reasoning_tier");
                                }
                                form.error.clear();form.busy=true;
                                let credential_reference = (form.auth == 1).then(|| form.env_name.clone());
                                pending.0=Some(tokio::spawn(async move {
                                    tokio::time::timeout(
                                        Duration::from_secs(20),
                                        WerkProvider::connect_explicit(ProviderTransport::Werk,config,secret,credential_reference.as_deref()),
                                    ).await.map_err(|_|WorkerError::new("connection_timeout","Connection timed out"))?
                                }));
                            },_=>{}
                        }
                    },_=>{}
                }
            }
        }
    }
    if let Some(task) = pending.take() {
        task.abort();
        let _ = task.await;
    }
    form.key.clear();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(model: &str, output: u64) -> ReasoningProfile {
        serde_json::from_value(serde_json::json!({"schema_version":1,"model":model,"supported":true,
            "default_tier":"low","default_adjusted_to_limits":true,
            "limits":{"context_tokens":32768,"output_tokens":output,"reasoning_tokens":output.saturating_sub(512),"answer_reserve_tokens":512},
            "tiers":[{"id":"low","label":"Low","available":true,"reasoning_tokens":512,"minimum_output_tokens":1024},
                {"id":"ultra","label":"Ultra","available":output>=8704,"reasoning_tokens":8192,"minimum_output_tokens":8704}]})).unwrap()
    }
    #[tokio::test]
    async fn reasoning_selection_persists_and_server_default_clears_inherited_effort() {
        let mut form = Form::new(Settings::default(), false);
        form.stage = 2;
        form.field = REASONING_FIELD;
        assert_eq!(form.reasoning_label(), "Server default (not reported)");
        form.reasoning_profile = Some(profile("known", 10000));
        assert_eq!(
            form.reasoning_label(),
            "Server default: Low; 512 reasoning tokens"
        );
        form.cycle(true);
        assert_eq!(form.settings.werk.options["reasoning_tier"], "low");
        form.cycle(true);
        assert_eq!(form.settings.werk.options["reasoning_tier"], "ultra");
        let dir = tempfile::tempdir().unwrap();
        // The anchor is a folder of its own, not the shared temp folder, whose ACL a machine may
        // have changed (a plain temp folder as anchor fails the trust rule on such a machine).
        let anchor = dir.path().join("werkworker");
        let saved = anchor.join("connection.json");
        crate::cli_config_files::write_json(
            &anchor,
            &saved,
            &PreviousConnection {
                settings: form.settings.clone(),
                access: Access::Read,
            },
        )
        .await
        .unwrap();
        let restored: PreviousConnection = serde_json::from_slice(
            &crate::cli_config_files::read(&anchor, &saved, 65_536)
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(restored.settings.werk.options["reasoning_tier"], "ultra");
        let project = Project {
            config: crate::project::ProjectConfig::parse(br#"{"reasoning_tier":null}"#).unwrap(),
            ..Default::default()
        };
        let (settings, _) =
            resolve_settings(restored.settings, None, None, &anchor, &project, None)
                .await
                .unwrap();
        assert_eq!(reasoning_label(&settings.werk), "Server default");
        form.cycle(true);
        assert_eq!(form.settings.werk.options["reasoning_tier"], "default");
        assert_eq!(form.settings.limits.reserve_output_tokens, 4096);
    }

    #[test]
    fn native_reasoning_values_survive_setup_and_selected_fields_remain_visible() {
        for effort in [serde_json::json!("native-level"), serde_json::json!(0.75)] {
            let mut settings = Settings::default();
            settings
                .werk
                .options
                .insert("reasoning_effort".into(), effort.clone());
            let mut form = Form::new(settings, false);
            form.stage = 2;
            form.field = REASONING_FIELD;
            assert!(form.fields()[REASONING_FIELD].1.starts_with("Native:"));
            assert_eq!(form.settings.werk.options["reasoning_effort"], effort);
            for (width, height) in [(110, 36), (100, 34), (80, 24)] {
                for field in [REASONING_FIELD, SAVE_FIELD, SAVE_FIELD + 1] {
                    form.field = field;
                    let mut terminal =
                        ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height))
                            .unwrap();
                    terminal.draw(|f| draw(f, &form)).unwrap();
                    let screen = terminal
                        .backend()
                        .buffer()
                        .content()
                        .iter()
                        .map(|c| c.symbol())
                        .collect::<String>();
                    assert!(
                        screen.contains(&form.fields()[field].0),
                        "selected field missing at {width}x{height}: {screen}"
                    );
                }
            }
            form.field = REASONING_FIELD;
            form.cycle(true);
            assert_eq!(
                form.fields()[REASONING_FIELD].1,
                "Server default (not reported)"
            );
        }
    }

    #[test]
    fn protocol_limits_filter_choices_without_changing_output_budget() {
        let mut form = Form::new(Settings::default(), false);
        form.stage = 2;
        form.field = REASONING_FIELD;
        form.reasoning_profile = Some(profile("known", 2048));
        assert_eq!(
            form.reasoning_label(),
            "Server default: Low; 512 reasoning tokens"
        );
        assert!(form.settings.werk.options.is_empty());
        form.cycle(true);
        assert_eq!(form.settings.werk.options["reasoning_tier"], "low");
        form.cycle(true);
        assert_eq!(form.settings.werk.options["reasoning_tier"], "default");
        form.settings
            .werk
            .options
            .insert("reasoning_tier".into(), "ultra".into());
        assert!(form.reasoning_label().contains("unavailable"));
        assert_eq!(form.settings.limits.reserve_output_tokens, 4096);
        form.reasoning_profile = None;
        form.cycle(true);
        assert_eq!(form.reasoning_label(), "Server default (not reported)");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn workspace_connection_credentials_and_explicit_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let metadata = dir.path().join(".werkworker");
        std::fs::create_dir(&metadata).unwrap();
        let mut local = WerkConfig::local("local-model");
        local.base_url = "http://127.0.0.1:12345".into();
        std::fs::write(
            metadata.join("werk-config.json"),
            serde_json::to_vec(&local).unwrap(),
        )
        .unwrap();
        std::fs::write(
            metadata.join("secrets.json"),
            r#"{"api_key":"local-fixture-key"}"#,
        )
        .unwrap();
        std::fs::write(
            metadata.join("config.json"),
            r#"{"model":"project-model","output_tokens":3072}"#,
        )
        .unwrap();
        let project = Project::load(dir.path()).await.unwrap();
        let global = Settings {
            secret_env: Some("GLOBAL_KEY".into()),
            ..Default::default()
        };
        let (settings, key) =
            resolve_settings(global.clone(), None, None, dir.path(), &project, None)
                .await
                .unwrap();
        assert_eq!(settings.werk.base_url, local.base_url);
        assert_eq!(settings.werk.model, "project-model");
        assert_eq!(settings.limits.reserve_output_tokens, 3072);
        assert!(settings.secret_env.is_none());
        assert_eq!(key.as_deref(), Some("local-fixture-key"));
        assert!(
            !serde_json::to_string(&settings)
                .unwrap()
                .contains("local-fixture-key")
        );
        assert!(!project.metadata().to_string().contains("local-fixture-key"));

        let (settings, key) = resolve_settings(
            global.clone(),
            None,
            Some("EXPLICIT_KEY".into()),
            dir.path(),
            &project,
            None,
        )
        .await
        .unwrap();
        assert_eq!(settings.secret_env.as_deref(), Some("EXPLICIT_KEY"));
        assert!(key.is_none());

        // A different local endpoint must not inherit the global credential.
        std::fs::remove_file(metadata.join("secrets.json")).unwrap();
        let (settings, _) =
            resolve_settings(global.clone(), None, None, dir.path(), &project, None)
                .await
                .unwrap();
        assert!(settings.secret_env.is_none());

        // Explicit transport overrides also bypass malformed project connection files.
        std::fs::write(metadata.join("werk-config.json"), "invalid json").unwrap();
        assert!(
            resolve_settings(global.clone(), None, None, dir.path(), &project, None)
                .await
                .is_err()
        );
        let (settings, key) = resolve_settings(
            global,
            Some(WerkConfig::local("explicit-model")),
            None,
            dir.path(),
            &project,
            Some("coding-basic"),
        )
        .await
        .unwrap();
        assert_eq!(settings.werk.model, "explicit-model");
        assert_eq!(settings.profile, "coding-basic");
        assert!(key.is_none());
    }

    #[test]
    fn credentials_are_masked_and_never_serialized() {
        let mut form = Form::new(Settings::default(), false);
        form.stage = 1;
        form.key = "sensitive-fixture-key".into();
        assert!(!format!("{:?}", form.fields()).contains(&form.key));
        assert!(
            !serde_json::to_string(&form.settings)
                .unwrap()
                .contains(&form.key)
        );
        for size in [(110, 36), (30, 10), (1, 1)] {
            let mut terminal =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(size.0, size.1)).unwrap();
            terminal.draw(|f| draw(f, &form)).unwrap();
            let screen = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<String>();
            assert!(!screen.contains(&form.key));
        }
    }

    #[tokio::test]
    async fn a_failed_save_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        // The anchor is a folder of its own (see the other tests): the shared temp folder may
        // carry an ACL that fails the trust rule.
        let anchor = dir.path().join("werkworker");
        // The destination is a directory, so the final rename fails after the file was written.
        let target = anchor.join("config.json");
        std::fs::create_dir_all(&target).unwrap();
        assert!(
            crate::cli_config_files::write_json(&anchor, &target, &Settings::default())
                .await
                .is_err()
        );
        let leftovers: Vec<_> = std::fs::read_dir(&anchor)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("config.json")]);
    }

    /// An existing file is replaced by the new one on every platform, with no remove-then-rename.
    /// (Windows CI does not run the `ww` binary tests of this module; the platform-neutral rule
    /// itself is covered by the `trusted_file::` library tests that it does run.)
    #[tokio::test]
    async fn a_save_replaces_an_existing_file_on_every_platform() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("werkworker");
        let path = anchor.join("config.json");
        let mut first = Settings::default();
        first.werk.model = "first".into();
        let mut second = Settings::default();
        second.werk.model = "second".into();
        crate::cli_config_files::write_json(&anchor, &path, &first)
            .await
            .unwrap();
        crate::cli_config_files::write_json(&anchor, &path, &second)
            .await
            .unwrap();
        let saved = load_saved_connection(&anchor, &path, &anchor.join("none.json"), false).await;
        assert_eq!(saved.settings.werk.model, "second");
        assert!(saved.load_error.is_empty(), "{}", saved.load_error);
        let names: Vec<_> = std::fs::read_dir(&anchor)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("config.json")]);
    }

    /// Missing files grant nothing and say nothing (design D-H5, the invariant).
    #[tokio::test]
    async fn missing_files_give_defaults_no_previous_connection_and_no_message() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("werkworker");
        let saved = load_saved_connection(
            &anchor,
            &anchor.join("config.json"),
            &anchor.join("connections").join("x.json"),
            true,
        )
        .await;
        assert!(saved.settings.werk.model.is_empty());
        assert!(saved.load_error.is_empty() && saved.previous_error.is_empty());
        assert!(saved.previous.is_none());
        assert!(!can_continue(
            true,
            false,
            !saved.settings.werk.model.is_empty(),
            &saved.load_error
        ));
        assert!(
            !anchor.exists(),
            "reading creates nothing: {}",
            anchor.display()
        );
    }

    #[test]
    fn continue_needs_a_trusted_connection_or_a_clean_config_with_a_model() {
        // A clean config with a model, or a trusted connection, offers it.
        assert!(can_continue(true, false, true, ""));
        assert!(can_continue(true, true, false, ""));
        // An untrusted or unparsable config never enables it alone, even with a model.
        assert!(!can_continue(
            true,
            false,
            true,
            "Saved connection is not used."
        ));
        assert!(!can_continue(true, false, false, ""));
        // A trusted connection still offers it next to an untrusted config.
        assert!(can_continue(
            true,
            true,
            true,
            "Saved connection is not used."
        ));
        // Seeds, secrets and a forced setup switch it off.
        assert!(!can_continue(false, true, true, ""));
    }

    #[cfg(unix)]
    mod untrusted {
        use super::*;
        use std::os::unix::fs::{PermissionsExt, symlink};

        struct Fixture {
            _dir: tempfile::TempDir,
            anchor: PathBuf,
            config: PathBuf,
            connection: PathBuf,
        }

        fn mode(path: &Path, mode: u32) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn with_model(model: &str) -> Settings {
            let mut settings = Settings::default();
            settings.werk.model = model.into();
            settings
        }

        /// A 0700 anchor with a valid `config.json` and a valid connection file, both 0600.
        async fn fixture() -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let anchor = dir.path().join("werkworker");
            let config = anchor.join("config.json");
            let connection = anchor.join("connections").join("f.json");
            crate::cli_config_files::write_json(&anchor, &config, &with_model("saved"))
                .await
                .unwrap();
            crate::cli_config_files::write_json(
                &anchor,
                &connection,
                &PreviousConnection {
                    settings: with_model("remembered"),
                    access: Access::Read,
                },
            )
            .await
            .unwrap();
            Fixture {
                _dir: dir,
                anchor,
                config,
                connection,
            }
        }

        async fn load(f: &Fixture) -> SavedConnection {
            load_saved_connection(&f.anchor, &f.config, &f.connection, true).await
        }

        #[tokio::test]
        async fn the_baseline_reads_both_files() {
            let f = fixture().await;
            let saved = load(&f).await;
            assert_eq!(saved.settings.werk.model, "saved");
            assert_eq!(saved.previous.unwrap().settings.werk.model, "remembered");
            assert!(saved.load_error.is_empty() && saved.previous_error.is_empty());
        }

        /// D-H5 row `config.json`: a file of mode 0666 is not used. The form starts from the
        /// defaults and its error line names the file, the reason and the fix.
        #[tokio::test]
        async fn a_config_of_mode_0666_is_not_used_and_names_the_fix() {
            let f = fixture().await;
            mode(&f.config, 0o666);
            let saved = load(&f).await;
            assert!(
                saved.settings.werk.model.is_empty(),
                "defaults, not the file"
            );
            assert!(saved.load_error.contains(&f.config.display().to_string()));
            assert!(saved.load_error.contains("writable by group or others"));
            assert!(
                saved
                    .load_error
                    .contains(&format!("chmod go-w '{}'", f.config.display())),
                "{}",
                saved.load_error
            );
            // The connection file is still trusted.
            assert!(saved.previous.is_some() && saved.previous_error.is_empty());
        }

        #[tokio::test]
        async fn a_link_as_config_is_not_used() {
            let f = fixture().await;
            let real = f.anchor.join("real.json");
            std::fs::rename(&f.config, &real).unwrap();
            symlink(&real, &f.config).unwrap();
            let saved = load(&f).await;
            assert!(saved.settings.werk.model.is_empty());
            assert!(
                saved.load_error.contains("is a link"),
                "{}",
                saved.load_error
            );
        }

        #[tokio::test]
        async fn an_anchor_of_mode_0775_makes_both_files_untrusted() {
            let f = fixture().await;
            mode(&f.anchor, 0o775);
            let saved = load(&f).await;
            assert!(saved.settings.werk.model.is_empty());
            assert!(saved.previous.is_none());
            let command = format!(
                "find '{}' -type d -exec chmod go-w {{}} +",
                f.anchor.display()
            );
            assert!(saved.load_error.contains(&command), "{}", saved.load_error);
            assert!(
                saved.previous_error.contains(&command),
                "{}",
                saved.previous_error
            );
            mode(&f.anchor, 0o700);
        }

        #[tokio::test]
        async fn a_config_that_is_too_large_is_not_used_and_one_that_does_not_parse_is_invalid() {
            let f = fixture().await;
            std::fs::write(&f.config, vec![b' '; 65_537]).unwrap();
            mode(&f.config, 0o600);
            let saved = load(&f).await;
            assert!(saved.load_error.contains("is larger than 65536 bytes"));
            std::fs::write(&f.config, b"{ not json").unwrap();
            let saved = load(&f).await;
            assert!(saved.settings.werk.model.is_empty());
            assert!(saved.load_error.starts_with("Saved connection is invalid"));
        }

        /// D-H5 row `connections/<fp>.json`: not used, one line with the reason (new).
        #[tokio::test]
        async fn an_untrusted_connection_is_not_used_and_shows_one_line() {
            let f = fixture().await;
            mode(&f.connection, 0o666);
            let saved = load(&f).await;
            assert!(saved.previous.is_none());
            assert!(saved.load_error.is_empty(), "config.json is trusted");
            assert!(
                saved
                    .previous_error
                    .contains(&format!("chmod go-w '{}'", f.connection.display())),
                "{}",
                saved.previous_error
            );
            assert!(!saved.previous_error.contains('\n'));
            // A link at the file.
            let real = f.anchor.join("real.json");
            std::fs::rename(&f.connection, &real).unwrap();
            symlink(&real, &f.connection).unwrap();
            let saved = load(&f).await;
            assert!(saved.previous.is_none());
            assert!(saved.previous_error.contains("is a link"));
        }

        #[tokio::test]
        async fn an_unparsable_connection_is_not_used_and_shows_one_line() {
            let f = fixture().await;
            std::fs::write(&f.connection, b"{ not json").unwrap();
            let saved = load(&f).await;
            assert!(saved.previous.is_none());
            assert_eq!(
                saved.previous_error,
                "The saved connection for this folder is invalid and not used."
            );
        }

        #[tokio::test]
        async fn a_missing_connection_with_a_trusted_config_gives_no_line() {
            let f = fixture().await;
            std::fs::remove_file(&f.connection).unwrap();
            let saved = load(&f).await;
            assert!(saved.previous.is_none() && saved.previous_error.is_empty());
        }

        /// Continue: an untrusted `config.json` together with a trusted connection allows it; an
        /// untrusted `config.json` without a connection does not.
        #[tokio::test]
        async fn continue_follows_the_trust_of_the_files() {
            let f = fixture().await;
            mode(&f.config, 0o666);
            let saved = load(&f).await;
            assert!(can_continue(
                true,
                saved.previous.is_some(),
                !saved.settings.werk.model.is_empty(),
                &saved.load_error
            ));
            std::fs::remove_file(&f.connection).unwrap();
            let saved = load(&f).await;
            assert!(!can_continue(
                true,
                saved.previous.is_some(),
                !saved.settings.werk.model.is_empty(),
                &saved.load_error
            ));
            // The connection of a 0775 anchor is untrusted as well: nothing offers Continue.
            let f = fixture().await;
            mode(&f.anchor, 0o775);
            let saved = load(&f).await;
            assert!(!can_continue(
                true,
                saved.previous.is_some(),
                !saved.settings.werk.model.is_empty(),
                &saved.load_error
            ));
            mode(&f.anchor, 0o700);
        }

        /// Saving replaces an existing untrusted file when every folder passes; the new file is
        /// 0600 and holds the new settings.
        #[tokio::test]
        async fn a_save_over_an_untrusted_file_in_a_correct_chain_replaces_it() {
            let f = fixture().await;
            mode(&f.config, 0o666);
            crate::cli_config_files::write_json(&f.anchor, &f.config, &with_model("new"))
                .await
                .unwrap();
            assert_eq!(
                std::fs::metadata(&f.config).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let saved = load(&f).await;
            assert_eq!(saved.settings.werk.model, "new");
            assert!(saved.load_error.is_empty());
        }

        /// MI-3: a folder fault names the folder, so the line also names each file.
        #[tokio::test]
        async fn a_folder_fault_names_each_file_in_its_line() {
            let f = fixture().await;
            mode(&f.anchor, 0o775);
            let saved = load(&f).await;
            let config = f.config.display().to_string();
            let connection = f.connection.display().to_string();
            assert!(
                saved
                    .load_error
                    .starts_with(&format!("Saved connection {config} is not used.")),
                "{}",
                saved.load_error
            );
            assert!(
                saved.previous_error.starts_with(&format!(
                    "The saved connection {connection} for this folder is not used."
                )),
                "{}",
                saved.previous_error
            );
            mode(&f.anchor, 0o700);
        }

        /// MI-1: an untrusted `profiles/x.toml` shows the file and the fix in both setup lines.
        #[tokio::test]
        async fn an_untrusted_profile_shows_the_file_and_the_fix_in_the_setup_lines() {
            let f = fixture().await;
            let profiles = f.anchor.join("profiles");
            std::fs::create_dir(&profiles).unwrap();
            mode(&profiles, 0o700);
            let file = profiles.join("x.toml");
            std::fs::write(&file, "name = \"x\"").unwrap();
            mode(&file, 0o666);
            let workspace = tempfile::tempdir().unwrap();
            let error = Project::default()
                .scoped_profile("x", workspace.path(), &f.anchor)
                .await
                .expect_err("an untrusted profile is refused");
            for line in [saved_profile_error(&error), profile_settings_error(&error)] {
                assert!(line.contains(&file.display().to_string()), "{line}");
                assert!(
                    line.contains(&format!("chmod go-w '{}'", file.display())),
                    "{line}"
                );
                assert!(line.contains("trusted_file_untrusted"), "{line}");
            }
        }

        /// MI-2: a trusted `config.json` with a model offers Continue, and the chooser text shows
        /// the line of the connection file that is not used.
        #[tokio::test]
        async fn the_chooser_shows_why_an_ignored_connection_file_was_not_used() {
            let f = fixture().await;
            mode(&f.connection, 0o666);
            let saved = load(&f).await;
            assert!(saved.previous.is_none());
            let can = can_continue(
                true,
                saved.previous.is_some(),
                !saved.settings.werk.model.is_empty(),
                &saved.load_error,
            );
            assert!(can, "the clean config.json with a model offers Continue");
            let line = combined_load_error(saved.load_error, saved.previous_error);
            assert!(line.contains(&f.connection.display().to_string()), "{line}");
            let detail = continue_detail(&saved.settings, false, "Read", &line, "");
            assert!(detail.contains(&line), "{detail}");
            assert!(detail.contains("chmod go-w"), "{detail}");
            // A later failure is added; the load line stays.
            let detail = continue_detail(&saved.settings, false, "Read", &line, "Offline.");
            assert!(
                detail.contains(&line) && detail.ends_with("\nOffline."),
                "{detail}"
            );
        }

        /// n-4: the save after Continue stays best effort, but a failure gives one line with the
        /// code. Catches: a save whose error is dropped without a word.
        #[tokio::test]
        async fn a_failed_save_after_continue_gives_one_line_and_a_good_save_none() {
            let f = fixture().await;
            let connection = || PreviousConnection {
                settings: with_model("n"),
                access: Access::Read,
            };
            assert_eq!(
                save_previous_line(&f.anchor, &f.config, &connection()).await,
                None
            );
            mode(&f.anchor, 0o775);
            let line = save_previous_line(&f.anchor, &f.config, &connection())
                .await
                .unwrap();
            mode(&f.anchor, 0o700);
            assert!(
                line.starts_with("The connection could not be saved (trusted_file_untrusted): "),
                "{line}"
            );
            assert!(
                line.ends_with(". It is used for this start only."),
                "{line}"
            );
            assert!(!line.contains('\n'), "{line}");
        }

        /// A failing folder is reported and never written into.
        #[tokio::test]
        async fn a_save_into_a_0775_anchor_is_refused_and_writes_nothing() {
            let f = fixture().await;
            mode(&f.anchor, 0o775);
            let before: Vec<_> = std::fs::read_dir(&f.anchor)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            let error = crate::cli_config_files::write_json(&f.anchor, &f.config, &with_model("n"))
                .await
                .unwrap_err();
            assert_eq!(error.code, "trusted_file_untrusted", "{}", error.message);
            assert!(error.message.contains("chmod go-w"), "{}", error.message);
            let after: Vec<_> = std::fs::read_dir(&f.anchor)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(before, after, "nothing was written");
            // A 0775 subfolder is refused the same way.
            mode(&f.anchor, 0o700);
            mode(f.connection.parent().unwrap(), 0o775);
            let error =
                crate::cli_config_files::write_json(&f.anchor, &f.connection, &with_model("n"))
                    .await
                    .unwrap_err();
            assert_eq!(error.code, "trusted_file_untrusted", "{}", error.message);
            assert!(
                std::fs::read_dir(f.connection.parent().unwrap())
                    .unwrap()
                    .all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")),
                "no temporary file"
            );
            mode(f.connection.parent().unwrap(), 0o700);
        }
    }
}
