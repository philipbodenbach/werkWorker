//! Full-screen wizards for `ww sandbox setup`, `ww sandbox remove` and `ww sandbox status`.
//!
//! Frame, palette, list selection, progress panels and key hints copy the `werk components`
//! updater: a bordered title bar, a table with a `›` selection on a dark blue bar, a detail
//! panel, a progress gauge, a live-output panel and two cyan hint lines. Below 60 x 18 a short
//! "enlarge the terminal" message replaces the layout; every event redraws, so resizing works.
//!
//! Every screen is a pure state machine: `update(Msg) -> Vec<Effect>` and `draw(Frame)`. The
//! runner executes effects through the injectable [`Env`], so tests drive the screens with fakes
//! and a `TestBackend`, and never elevate.
#![cfg(windows)]

use crate::cli_sandbox_setup::{
    Toolchain, TreeStats, human_size,
    windows::{
        DEFAULT_PROXY_PORTS, FolderPlan, NetworkChoice, PlanInputs, RemovePlan, SetupPlan, Status,
        attachment_route, build_plan, collect_status, doctor_text, elevate, ensure_not_provisioned,
        finish_remove, finish_setup, folder_arguments, kept_workspace_note, load_attach_plan,
        load_detach_plan, load_remove_plan, remove_arguments, render_deprovision_report,
        render_folder_report, render_status, status_summary, tree_stats_excluding,
    },
};
use crate::cli_tui::{
    ACTION_BG, BG, BRAND, ENABLED, ERROR, MUTED, PANEL, RESTRICTED, Restore, TEXT, choice_style,
    input,
};
use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::StreamExt;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Gauge, Paragraph, Row as TableRow, Table, TableState, Wrap,
    },
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use werk_worker::{Result, WorkerError, runtime::ProcessLimits};

// All colours come from the shared werkWorker palette (cli_tui.rs); nothing is defined here,
// so a later shared design module only has to change these aliases.
const CYAN: Color = BRAND[0];
const PINK: Color = BRAND[4];
const GREEN: Color = ENABLED;
const AMBER: Color = RESTRICTED;
const RED: Color = ERROR;
const MIN_WIDTH: u16 = 60;
const MIN_HEIGHT: u16 = 16;
const WIDE: u16 = 90;
const STOPPED_WAITING: &str = "Stopped waiting. The administrator step keeps running on its own; check the result in a minute with `ww sandbox status`.";

// ---------------------------------------------------------------------------------------
// Messages, effects and the injectable environment
// ---------------------------------------------------------------------------------------

/// What happened: a key, a clock tick or the result of an effect.
pub enum Msg {
    Key(KeyEvent),
    /// Milliseconds since the previous tick.
    Tick(u64),
    Detected(std::result::Result<Box<Detected>, String>),
    /// Text from the elevated program's report pipe.
    AdminText(String),
    AdminDone(std::result::Result<elevate::Outcome, WorkerError>),
    Saved(std::result::Result<(), String>),
    Checked(String, bool),
    StatusRead(Box<Status>),
}

/// What a screen asks the runner to do.
pub enum Effect {
    Detect {
        workspace: Option<PathBuf>,
    },
    Elevate(ElevateJob),
    FinishSetup(Box<SetupPlan>),
    FinishRemove(Box<RemovePlan>),
    Check {
        manifest: PathBuf,
        limits: ProcessLimits,
    },
    ReadStatus,
    Quit(Quit),
}

/// The single elevated launch of `ww-windows-provision.exe`.
#[derive(Clone, Debug)]
pub struct ElevateJob {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Setup only: the request written to a protected temporary file and passed as `--request`.
    pub request: Option<Box<werk_worker::runtime::windows_provision::ProvisionRequest>>,
    /// Setup only: parent directory of the runtime folder, created before the launch.
    pub create_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Quit {
    pub message: Option<String>,
    pub failed: bool,
}
impl Quit {
    fn say(message: impl Into<String>) -> Effect {
        Effect::Quit(Quit {
            message: Some(message.into()),
            failed: false,
        })
    }
    fn fail(message: impl Into<String>) -> Effect {
        Effect::Quit(Quit {
            message: Some(message.into()),
            failed: true,
        })
    }
}

/// Everything with side effects. The real implementation is [`SystemEnv`]; tests inject fakes,
/// so no test ever elevates or touches the system.
pub trait Env: Send + Sync + 'static {
    fn detect(&self, workspace: Option<PathBuf>) -> Result<Detected>;
    fn elevate(&self, job: &ElevateJob, on_text: &mut dyn FnMut(&str)) -> Result<elevate::Outcome>;
    fn finish_setup(&self, plan: &SetupPlan) -> Result<()>;
    fn finish_remove(&self, plan: &RemovePlan) -> Result<()>;
    fn check(&self, manifest: &Path, limits: &ProcessLimits) -> (String, bool);
    fn read_status(&self) -> Status;
}

pub trait Screen {
    fn start(&mut self) -> Vec<Effect> {
        Vec::new()
    }
    fn update(&mut self, msg: Msg) -> Vec<Effect>;
    fn draw(&mut self, frame: &mut Frame);
}

/// Toolchain facts, planning inputs and measured sizes gathered by the detect step.
#[derive(Clone)]
pub struct Detected {
    pub toolchain: Toolchain,
    pub inputs: PlanInputs,
    pub stats: HashMap<PathBuf, TreeStats>,
}

// ---------------------------------------------------------------------------------------
// Drawing helpers shared by all screens (the `werk components` frame)
// ---------------------------------------------------------------------------------------

fn is_close(key: &KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'q'))
}

/// Rounded panel with a bold, role-coloured, padded title (same look as the other screens).
fn panel(title: impl Into<Line<'static>>, role: Color) -> Block<'static> {
    Block::default()
        .title(title.into().style(Style::default().fg(role).bold()))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(role))
        .style(Style::default().bg(PANEL).fg(TEXT))
}

fn spinner(tick: u64) -> &'static str {
    ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"][(tick / 100 % 10) as usize]
}

fn clock(ms: u64) -> String {
    format!("{}:{:02}", ms / 60_000, ms / 1000 % 60)
}

/// Title bar, free body, two hint lines. `None` (with a message drawn) when too small.
fn chrome(
    frame: &mut Frame,
    title: &str,
    spin: Option<&str>,
    steps: &[&str],
    current: usize,
    hints: &str,
) -> Option<Rect> {
    let area = frame.area();
    frame.render_widget(
        Block::default().style(Style::default().bg(BG).fg(TEXT)),
        area,
    );
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        frame.render_widget(
            Paragraph::new(format!(
                "Enlarge the terminal to at least {MIN_WIDTH} × {MIN_HEIGHT}."
            ))
            .wrap(Wrap { trim: true }),
            area,
        );
        return None;
    }
    let rows = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(2),
    ])
    .split(area);
    let mut crumbs = Vec::new();
    if area.width >= WIDE {
        for (index, name) in steps.iter().enumerate() {
            let (style, mark) = if index == current {
                (Style::default().fg(BG).bg(CYAN).bold(), "")
            } else if index < current {
                (Style::default().fg(GREEN), "✓ ")
            } else {
                (Style::default().fg(MUTED), "")
            };
            crumbs.push(Span::styled(format!(" {mark}{} {name} ", index + 1), style));
            crumbs.push(Span::raw(" "));
        }
    } else {
        crumbs.push(Span::styled(
            format!(
                "Step {}/{} · {}",
                current + 1,
                steps.len(),
                steps.get(current).copied().unwrap_or("")
            ),
            Style::default().fg(CYAN),
        ));
    }
    let mut heading = vec![Span::styled(
        format!(" WERK / {title} "),
        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
    )];
    if let Some(spin) = spin {
        heading.push(Span::raw(format!(" {spin}")));
    }
    frame.render_widget(
        Paragraph::new(Line::from(crumbs)).block(panel(Line::from(heading), BRAND[0])),
        rows[0],
    );
    frame.render_widget(
        Paragraph::new(hints.to_owned()).style(Style::default().fg(CYAN)),
        rows[2],
    );
    Some(rows[1])
}

fn details(frame: &mut Frame, area: Rect, title: &str, text: Vec<Line<'static>>) {
    frame.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: true })
            .block(panel(title.to_owned(), BRAND[2])),
        area,
    );
}

fn table(
    frame: &mut Frame,
    area: Rect,
    title: String,
    header: &[&str],
    widths: &[Constraint],
    rows: Vec<TableRow<'static>>,
    selected: Option<usize>,
) {
    let mut state = TableState::default().with_selected(selected);
    let widget = Table::new(rows, widths.to_vec())
        .header(
            TableRow::new(header.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>())
                .style(Style::default().fg(CYAN))
                .bottom_margin(1),
        )
        .block(panel(title, BRAND[1]))
        .row_highlight_style(choice_style(true))
        .highlight_symbol("› ");
    frame.render_stateful_widget(widget, area, &mut state);
}

/// Centered confirmation pop-up: `[y] Execute · [n/Esc] Back`.
fn confirm_modal(frame: &mut Frame, area: Rect, title: &str, mut lines: Vec<Line<'static>>) {
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::styled(" [y] Execute ", choice_style(true)),
        Span::raw(" "),
        Span::styled(" [n/Esc] Back ", tone(CYAN).bg(ACTION_BG).bold()),
    ]));
    let width = area.width.saturating_sub(6).min(78);
    let wrapped = Paragraph::new(lines.clone())
        .wrap(Wrap { trim: true })
        .line_count(width.saturating_sub(2).max(1));
    let height = (wrapped as u16 + 2).min(area.height);
    let popup = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    );
    frame.render_widget(ratatui::widgets::Clear, popup);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(panel(format!(" {title} "), PINK)),
        popup,
    );
}

fn tone(color: Color) -> Style {
    Style::default().fg(color)
}

/// Selection movement with the keys of the updater (arrows, PgUp/PgDn, Home/End, j/k).
fn move_selection(selected: &mut usize, key: KeyCode, len: usize, page: usize) -> bool {
    let last = len.saturating_sub(1);
    match key {
        KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => *selected = (*selected + 1).min(last),
        KeyCode::PageUp => *selected = selected.saturating_sub(page.max(1)),
        KeyCode::PageDown => *selected = (*selected + page.max(1)).min(last),
        KeyCode::Home => *selected = 0,
        KeyCode::End => *selected = last,
        _ => return false,
    }
    true
}

// ---------------------------------------------------------------------------------------
// Progress of the elevated step
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowState {
    Pending,
    Running,
    Done,
    Failed,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub label: &'static str,
    pub state: RowState,
    pub detail: String,
    pub fraction: f64,
}

/// One row per step, fed by the text lines the provisioner reports.
#[derive(Clone, Debug)]
pub struct Progress {
    pub rows: Vec<Step>,
    pub log: Vec<String>,
    pub elapsed_ms: u64,
    pub got_text: bool,
    /// Rows are matched by label (the lines of `--deprovision`) instead of by position.
    removal: bool,
    /// Attach or detach of a project folder: rows follow the provisioner's progress lines.
    folder: bool,
}

impl Progress {
    pub fn setup() -> Self {
        Self::with(&[
            "Create sandbox account",
            "Copy toolchain",
            "Install network filters",
            "Verify and finish",
        ])
    }
    /// One row per step of `--deprovision`; the workspace row only when it is requested.
    pub fn remove(with_workspace: bool, workspace_kept: bool) -> Self {
        let mut labels = vec![
            "Verify provisioning",
            "Disable account",
            "Remove network filters",
            "Remove profile",
            "Remove account and group",
        ];
        if with_workspace {
            labels.push("Remove workspace");
        } else if workspace_kept {
            labels.push("Restore workspace permissions");
        }
        labels.push("Remove runtime folder");
        let mut progress = Self::with(&labels);
        progress.removal = true;
        progress
    }
    fn with(labels: &[&'static str]) -> Self {
        Self {
            rows: labels
                .iter()
                .map(|label| Step {
                    label,
                    state: RowState::Pending,
                    detail: String::new(),
                    fraction: 0.0,
                })
                .collect(),
            log: Vec::new(),
            elapsed_ms: 0,
            got_text: false,
            removal: false,
            folder: false,
        }
    }
    /// Rows of `--attach` (`attach`) or `--detach`.
    pub fn folder(attach: bool) -> Self {
        let mut progress = if attach {
            Self::with(&[
                "Check folder",
                "Grant access",
                "Apply permissions",
                "Protect hooks and secrets",
            ])
        } else {
            Self::with(&["Verify", "Restore permissions", "Restore the folder"])
        };
        progress.folder = true;
        progress
    }
    fn activate(&mut self, index: usize) {
        for (i, row) in self.rows.iter_mut().enumerate() {
            if i < index {
                row.state = RowState::Done;
                row.fraction = 1.0;
            } else if i == index && row.state != RowState::Done {
                row.state = RowState::Running;
            }
        }
    }
    /// Understands the progress lines of `windows_provision::provision`.
    pub fn feed(&mut self, text: &str) {
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            self.got_text = true;
            self.log.push(line.to_owned());
            if self.log.len() > 60 {
                self.log.remove(0);
            }
            if self.removal {
                let label = [
                    ("Verifying provisioning", "Verify provisioning"),
                    ("Disabling account", "Disable account"),
                    ("Removing network filters", "Remove network filters"),
                    ("Removing profile", "Remove profile"),
                    ("Removing account and group", "Remove account and group"),
                    ("Removing workspace", "Remove workspace"),
                    (
                        "Restoring workspace permissions",
                        "Restore workspace permissions",
                    ),
                    ("Removing runtime folder", "Remove runtime folder"),
                ]
                .iter()
                .find(|(prefix, _)| line.starts_with(prefix))
                .map(|(_, label)| *label);
                if let Some(index) = label.and_then(|l| self.rows.iter().position(|r| r.label == l))
                {
                    self.activate(index);
                }
            } else if self.folder {
                let attach = self.rows[0].label == "Check folder";
                let (index, fraction) = match line {
                    l if l.starts_with("Counting") => (Some(0), None),
                    l if l.starts_with("Granting access") => (Some(1), None),
                    l if l.starts_with("Applying permissions") && attach => {
                        (Some(2), progress_fraction(l))
                    }
                    l if l.starts_with("Protecting ") && attach => (Some(3), None),
                    l if l.starts_with("Restoring permissions") && !attach => {
                        (Some(1), progress_fraction(l))
                    }
                    l if l.starts_with("Restoring the folder") && !attach => (Some(2), None),
                    _ => (None, None),
                };
                if let Some(index) = index {
                    self.activate(index);
                    if let Some(fraction) = fraction {
                        self.rows[index].fraction = fraction;
                        self.rows[index].detail =
                            line.rsplit("... ").next().unwrap_or("").to_owned();
                    }
                }
            } else if line.starts_with("Creating the sandbox account") {
                self.activate(0);
            } else if let Some(rest) = line.strip_prefix("Copying toolchain ") {
                self.activate(1);
                let rest = rest.trim_end_matches('.');
                if let Some((count, tail)) = rest.split_once(' ')
                    && let Some((index, total)) = count.split_once('/')
                    && let (Ok(index), Ok(total)) = (index.parse::<f64>(), total.parse::<f64>())
                {
                    self.rows[1].fraction = ((index - 1.0) / total.max(1.0)).clamp(0.0, 1.0);
                    self.rows[1].detail = format!("{count} {}", tail.trim_matches(['(', ')']));
                }
            } else if line.starts_with("Installing network filters") {
                self.activate(2);
            } else if line.starts_with("Verifying and finishing") {
                self.activate(3);
            }
        }
    }
    pub fn succeed(&mut self) {
        for row in &mut self.rows {
            row.state = RowState::Done;
            row.fraction = 1.0;
        }
    }
    pub fn fail(&mut self) {
        let running = self.rows.iter().position(|r| r.state == RowState::Running);
        let at = running.or_else(|| self.rows.iter().position(|r| r.state == RowState::Pending));
        if let Some(at) = at {
            self.rows[at].state = RowState::Failed;
        }
    }
    /// Overall ratio: finished steps plus the fraction of the running one.
    pub fn ratio(&self) -> f64 {
        let total = self.rows.len().max(1) as f64;
        self.rows
            .iter()
            .map(|r| match r.state {
                RowState::Done => 1.0,
                RowState::Running => r.fraction.min(0.99),
                _ => 0.0,
            })
            .sum::<f64>()
            / total
    }
    fn current(&self) -> (usize, String) {
        let done = self
            .rows
            .iter()
            .filter(|r| r.state == RowState::Done)
            .count();
        let name = self
            .rows
            .iter()
            .find(|r| r.state == RowState::Running)
            .map_or("waiting for administrator approval", |r| r.label);
        (done, name.to_owned())
    }
}

/// `Applying permissions... 12000/84000` as a fraction.
fn progress_fraction(line: &str) -> Option<f64> {
    let (done, total) = line.rsplit("... ").next()?.split_once('/')?;
    let (done, total) = (
        done.trim().parse::<f64>().ok()?,
        total.trim().parse::<f64>().ok()?,
    );
    Some((done / total.max(1.0)).clamp(0.0, 0.99))
}

/// `werk components` layout for a running operation: step table, details, gauge, live output.
fn draw_progress(frame: &mut Frame, area: Rect, title: &str, progress: &Progress, tick: u64) {
    let areas = Layout::vertical([
        Constraint::Min(4),
        Constraint::Length(if area.height >= 24 { 4 } else { 0 }),
        Constraint::Length(3),
        Constraint::Length(if area.height >= 20 { 6 } else { 0 }),
    ])
    .split(area);
    let rows: Vec<TableRow<'static>> = progress
        .rows
        .iter()
        .map(|row| {
            let (mark, status, color) = match row.state {
                RowState::Pending => ("·", "waiting", MUTED),
                RowState::Running => (spinner(tick), "running", CYAN),
                RowState::Done => ("✓", "done", GREEN),
                RowState::Failed => ("✗", "FAILED", RED),
            };
            TableRow::new(vec![
                mark.to_owned(),
                row.label.to_owned(),
                status.to_owned(),
                row.detail.clone(),
            ])
            .style(tone(color))
        })
        .collect();
    let selected = progress
        .rows
        .iter()
        .position(|r| matches!(r.state, RowState::Running | RowState::Failed));
    let widths: &[Constraint] = if area.width >= WIDE {
        &[
            Constraint::Length(3),
            Constraint::Percentage(38),
            Constraint::Length(10),
            Constraint::Percentage(40),
        ]
    } else {
        &[
            Constraint::Length(3),
            Constraint::Percentage(55),
            Constraint::Length(9),
            Constraint::Percentage(25),
        ]
    };
    table(
        frame,
        areas[0],
        format!(" {title} "),
        &["", "Step", "Status", "Detail"],
        widths,
        rows,
        selected,
    );
    if areas[1].height > 0 {
        let note = if progress.got_text {
            "The administrator step is running; closing this screen does not stop it."
        } else {
            "Approve the Windows administrator prompt (UAC); it may appear behind other windows."
        };
        details(
            frame,
            areas[1],
            " Details ",
            vec![Line::styled(
                note,
                tone(if progress.got_text { MUTED } else { AMBER }),
            )],
        );
    }
    let (done, name) = progress.current();
    frame.render_widget(
        Gauge::default()
            .block(panel(" Progress ".to_owned(), BRAND[3]))
            .gauge_style(Style::default().fg(CYAN))
            .ratio(progress.ratio().clamp(0.0, 1.0))
            .label(format!(
                "{} {done}/{} · {name} · {}",
                spinner(tick),
                progress.rows.len(),
                clock(progress.elapsed_ms)
            )),
        areas[2],
    );
    if areas[3].height > 0 {
        let visible = usize::from(areas[3].height.saturating_sub(2));
        let tail = progress
            .log
            .iter()
            .rev()
            .take(visible)
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        frame.render_widget(
            Paragraph::new(tail)
                .style(tone(MUTED))
                .block(panel(" Live installer output / Results ".to_owned(), MUTED)),
            areas[3],
        );
    }
}

// ---------------------------------------------------------------------------------------
// Setup wizard
// ---------------------------------------------------------------------------------------

const SETUP_STEPS: [&str; 5] = ["Detect", "Review", "Administrator", "Self-check", "Done"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupStep {
    Detect,
    Review,
    Admin,
    Check,
    Done,
    Failed,
}

pub struct SetupWizard {
    pub step: SetupStep,
    workspace_arg: Option<PathBuf>,
    detected: Option<Detected>,
    detect_error: Option<String>,
    pub runtime: String,
    pub workspace: String,
    /// 0 runtime field, 1 workspace field, 2 continue.
    pub focus: usize,
    pub error: Option<String>,
    pub plan: Option<SetupPlan>,
    /// Selected row of the review list / scroll of the text screens.
    pub selected: usize,
    page: usize,
    pub armed: bool,
    pub progress: Progress,
    tick: u64,
    pub check: Option<(String, bool)>,
    failure: Option<String>,
    /// "Allow network for approved hosts (git, pip) through a local proxy" (opt-in, off by
    /// default); toggled with `n` on the Continue row.
    pub network: bool,
    net_choice: NetworkChoice,
}

impl SetupWizard {
    /// Start with the network option chosen on the command line (`--network ...`).
    pub fn with_network(mut self, choice: Option<NetworkChoice>) -> Self {
        if let Some(choice) = choice {
            self.network = true;
            self.net_choice = choice;
        }
        self
    }

    pub fn new(workspace: Option<PathBuf>) -> Self {
        Self {
            step: SetupStep::Detect,
            workspace_arg: workspace,
            detected: None,
            detect_error: None,
            runtime: String::new(),
            workspace: String::new(),
            focus: 0,
            error: None,
            plan: None,
            selected: 0,
            page: 8,
            armed: false,
            progress: Progress::setup(),
            tick: 0,
            check: None,
            failure: None,
            network: false,
            net_choice: NetworkChoice {
                ports: DEFAULT_PROXY_PORTS,
                ca_bundle: None,
                git: Default::default(),
                python: Default::default(),
            },
        }
    }

    fn make_plan(&self) -> Result<SetupPlan> {
        let detected = self
            .detected
            .as_ref()
            .ok_or_else(|| WorkerError::new("invalid_arguments", "Detection has not finished"))?;
        let mut inputs = detected.inputs.clone();
        let absolute = |text: &str| {
            let path = PathBuf::from(text.trim());
            std::path::absolute(&path).unwrap_or(path)
        };
        inputs.runtime = (!self.runtime.trim().is_empty()).then(|| absolute(&self.runtime));
        inputs.workspace = (!self.workspace.trim().is_empty()).then(|| absolute(&self.workspace));
        inputs.network = self.network.then(|| self.net_choice.clone());
        let stats = detected.stats.clone();
        build_plan(&inputs, detected.toolchain.clone(), move |p, excludes| {
            // Git and Python are measured on demand; the base toolchain was measured in detect().
            stats
                .get(p)
                .copied()
                .unwrap_or_else(|| tree_stats_excluding(p, excludes))
        })
    }

    fn on_detected(&mut self, detected: Detected) {
        self.detected = Some(detected);
        match self.make_plan() {
            Ok(plan) => {
                self.runtime = plan.request.provisioning_root.display().to_string();
                self.workspace = plan.request.workspace.display().to_string();
                self.error = None;
            }
            Err(error) => {
                // Defaults are unusable (for example an existing workspace): let the user edit.
                if let Some(d) = &self.detected {
                    self.workspace = d
                        .inputs
                        .workspace
                        .clone()
                        .unwrap_or_else(|| d.inputs.user_profile.join("werkworker-workspace"))
                        .display()
                        .to_string();
                }
                self.error = Some(error.message);
            }
        }
    }

    fn field_mut(&mut self) -> Option<&mut String> {
        match self.focus {
            0 => Some(&mut self.runtime),
            1 => Some(&mut self.workspace),
            _ => None,
        }
    }

    fn detect_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        let cancelled = || vec![Quit::say("Cancelled. Nothing was changed.")];
        if self.detected.is_none() {
            return match key.code {
                KeyCode::Char('r') if self.detect_error.is_some() => {
                    self.detect_error = None;
                    vec![Effect::Detect {
                        workspace: self.workspace_arg.clone(),
                    }]
                }
                KeyCode::Esc | KeyCode::Char('q') => cancelled(),
                _ => Vec::new(),
            };
        }
        match key.code {
            KeyCode::Esc => return cancelled(),
            KeyCode::Char('q') if self.focus == 2 => return cancelled(),
            KeyCode::Char('n') if self.focus == 2 => {
                self.network = !self.network;
                self.error = self.make_plan().err().map(|e| e.message);
            }
            KeyCode::Tab | KeyCode::Down => self.focus = (self.focus + 1) % 3,
            KeyCode::BackTab | KeyCode::Up => self.focus = (self.focus + 2) % 3,
            KeyCode::Backspace => {
                if let Some(field) = self.field_mut() {
                    field.pop();
                }
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if let Some(field) = self.field_mut() {
                    field.clear();
                }
            }
            KeyCode::Char(c)
                if !key.modifiers.contains(KeyModifiers::CONTROL) && self.focus < 2 =>
            {
                if let Some(field) = self.field_mut() {
                    field.push(c);
                }
            }
            KeyCode::Enter if self.focus < 2 => self.focus += 1,
            KeyCode::Enter => match self.make_plan() {
                Ok(plan) => {
                    self.plan = Some(plan);
                    self.error = None;
                    self.step = SetupStep::Review;
                    self.selected = 0;
                    self.armed = false;
                }
                Err(error) => self.error = Some(error.message),
            },
            _ => {}
        }
        if matches!(key.code, KeyCode::Char(_) | KeyCode::Backspace) && self.focus < 2 {
            // Validate while typing so the message is current.
            self.error = self.make_plan().err().map(|e| e.message);
        }
        Vec::new()
    }

    fn review_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        if self.armed {
            // Confirm modal: [y] Execute · [n/Esc] Back.
            match key.code {
                KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                    let Some(plan) = self.plan.clone() else {
                        return Vec::new();
                    };
                    self.armed = false;
                    self.step = SetupStep::Admin;
                    self.progress = Progress::setup();
                    return vec![Effect::Elevate(ElevateJob {
                        program: plan.provisioner.clone(),
                        args: Vec::new(),
                        create_dir: Some(plan.parent.clone()),
                        request: Some(Box::new(plan.request)),
                    })];
                }
                KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => self.armed = false,
                _ => {}
            }
            return Vec::new();
        }
        let len = self.review_rows().len();
        if move_selection(&mut self.selected, key.code, len, self.page) {
            return Vec::new();
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => self.step = SetupStep::Detect,
            KeyCode::Enter => self.armed = true,
            _ => {}
        }
        Vec::new()
    }

    fn confirm_lines(&self) -> Vec<Line<'static>> {
        let Some(plan) = &self.plan else {
            return Vec::new();
        };
        let mut lines = vec![
            Line::raw("Create the sandbox account, group, profile, network filters and folders."),
            Line::styled(
                format!("Runtime   {}", plan.request.provisioning_root.display()),
                tone(MUTED),
            ),
            Line::styled(
                format!("Workspace {}", plan.request.workspace.display()),
                tone(MUTED),
            ),
            Line::styled(
                "One Windows administrator prompt (UAC) follows.",
                tone(AMBER),
            ),
        ];
        if plan.request.network_proxy_ports.is_some() {
            lines.insert(
                1,
                Line::raw("Network: only approved hosts, through a local proxy (git, pip)."),
            );
        }
        lines
    }

    fn fail(&mut self, message: String) {
        self.progress.fail();
        self.failure = Some(message);
        self.step = SetupStep::Failed;
    }

    fn done_message(&self) -> String {
        let workspace = self
            .plan
            .as_ref()
            .map(|p| p.request.workspace.display().to_string())
            .unwrap_or_default();
        format!(
            "Process sandbox set up. Start werkWorker inside the sandbox workspace:\n  ww --workspace \"{workspace}\"\nCheck it with `ww sandbox status`; remove it with `ww sandbox remove`.\nTo work in an existing project folder instead: ww sandbox attach \"<folder>\""
        )
    }

    /// (object, value, note) rows of the review list.
    pub fn review_rows(&self) -> Vec<[String; 3]> {
        let Some(plan) = &self.plan else {
            return Vec::new();
        };
        let (r, t) = (&plan.request, &plan.toolchain);
        let size = |p: &Path| {
            self.detected
                .as_ref()
                .and_then(|d| d.stats.get(p))
                .map_or_else(String::new, |s| human_size(s.bytes))
        };
        let row = |a: &str, b: String, c: String| [a.to_owned(), b, c];
        let mut rows = vec![
            row(
                "Local account",
                "wwbox_<random>".into(),
                "no interactive sign-in; random password kept encrypted".into(),
            ),
            row("Local group", "wwrite_<same random>".into(), "empty".into()),
            row(
                "User profile",
                r"C:\Users\wwbox_<random>".into(),
                "private temp and cargo home".into(),
            ),
            row(
                "Network filters",
                "7 persistent blocks".into(),
                "Windows Filtering Platform, for that account only".into(),
            ),
        ];
        if let (Some(ports), Some(ca)) = (&r.network_proxy_ports, &r.network_ca_bundle) {
            rows.push(row(
                "Network option",
                format!("loopback ports {}-{}", ports.start, ports.end),
                "6 more filters permit 127.0.0.1/::1 on those ports for that account, plus a loopback exemption; only approved hosts, through the proxy".into(),
            ));
            for tool in &plan.extras {
                rows.push(row(
                    &format!("Copy: {}", tool.label),
                    tool.source.display().to_string(),
                    format!("{} · on PATH", human_size(tool.stats.bytes)),
                ));
            }
            if !plan.network_busy.is_empty() {
                rows.push(row(
                    "Warning",
                    format!(
                        "port(s) {} in use",
                        plan.network_busy
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    "the startup check fails while something listens in the range".into(),
                ));
            }
            rows.push(row(
                "CA bundle",
                ca.display().to_string(),
                plan.network_ca
                    .as_ref()
                    .map_or_else(String::new, |(sha, certs)| {
                        format!("{certs} certificates · sha256 {sha}")
                    }),
            ));
        }
        rows.extend([
            row(
                "Runtime folder",
                r.provisioning_root.display().to_string(),
                format!(
                    "new · {} in {} files",
                    human_size(plan.copy.bytes),
                    plan.copy.files
                ),
            ),
            row(
                "Workspace",
                r.workspace.display().to_string(),
                "new · the only place programs can write besides their temp".into(),
            ),
            row(
                "Settings file",
                plan.config_path.display().to_string(),
                "trusted host configuration".into(),
            ),
            row(
                "Copy: Rust",
                t.sysroot.display().to_string(),
                size(&t.sysroot),
            ),
            row(
                "Copy: MSVC",
                t.msvc_bin.display().to_string(),
                format!("{} (linker + libraries)", t.msvc_version),
            ),
            row(
                "Copy: Windows SDK",
                t.sdk_um.display().to_string(),
                format!("{} (um, ucrt)", t.sdk_version),
            ),
            row(
                "Limits",
                format!(
                    "{} processes · {}",
                    plan.limits.processes,
                    human_size(plan.limits.memory_bytes)
                ),
                format!(
                    "{} CPU · {} per command",
                    crate::cli_sandbox::human_ms(plan.limits.cpu_seconds * 1000),
                    crate::cli_sandbox::human_ms(plan.limits.timeout_ms)
                ),
            ),
            row(
                "Not changed",
                "your folders, firewall profile, services, other users".into(),
                "remove everything again with: ww sandbox remove".into(),
            ),
        ]);
        rows
    }
}

impl Screen for SetupWizard {
    fn start(&mut self) -> Vec<Effect> {
        vec![Effect::Detect {
            workspace: self.workspace_arg.clone(),
        }]
    }

    fn update(&mut self, msg: Msg) -> Vec<Effect> {
        match msg {
            Msg::Tick(ms) => {
                self.tick += ms;
                if self.step == SetupStep::Admin {
                    self.progress.elapsed_ms += ms;
                }
                Vec::new()
            }
            Msg::Detected(Ok(detected)) => {
                self.on_detected(*detected);
                Vec::new()
            }
            Msg::Detected(Err(error)) => {
                self.detect_error = Some(error);
                Vec::new()
            }
            Msg::AdminText(text) => {
                self.progress.feed(&text);
                Vec::new()
            }
            Msg::AdminDone(result) => {
                let Some(plan) = self.plan.clone() else {
                    return Vec::new();
                };
                let manifest = plan.request.provisioning_root.join("provisioning.json");
                match result {
                    Ok(outcome) if outcome.exit_code == 0 && manifest.is_file() => {
                        self.progress.succeed();
                        vec![Effect::FinishSetup(Box::new(plan))]
                    }
                    Ok(outcome) => {
                        let root = plan.request.provisioning_root.display();
                        let mut message = format!(
                            "The administrator step failed (exit code {}).\n\n{}",
                            outcome.exit_code,
                            outcome.output.trim_end()
                        );
                        if plan.request.provisioning_root.exists() {
                            message.push_str(&format!(
                                "\n\nPartial state may remain. From an elevated terminal run:\n  {} --deprovision \"{root}\" --remove-workspace",
                                plan.provisioner.display()
                            ));
                        }
                        self.fail(message);
                        Vec::new()
                    }
                    Err(error) => {
                        self.fail(werk_worker::error_guide::render_error(&error));
                        Vec::new()
                    }
                }
            }
            Msg::Saved(Ok(())) => {
                self.step = SetupStep::Check;
                match &self.plan {
                    Some(plan) => vec![Effect::Check {
                        manifest: plan.request.provisioning_root.join("provisioning.json"),
                        limits: plan.limits.clone(),
                    }],
                    None => Vec::new(),
                }
            }
            Msg::Saved(Err(error)) => {
                self.fail(format!(
                    "The sandbox was created, but the settings could not be saved: {error}"
                ));
                Vec::new()
            }
            Msg::Checked(text, ready) => {
                self.check = Some((text, ready));
                self.selected = 0;
                Vec::new()
            }
            Msg::StatusRead(_) => Vec::new(),
            Msg::Key(key) => {
                if is_close(&key) {
                    return match self.step {
                        SetupStep::Admin => vec![Quit::say(STOPPED_WAITING)],
                        _ => vec![Quit::say("Closed.")],
                    };
                }
                let leave = matches!(key.code, KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q'));
                match self.step {
                    SetupStep::Detect => self.detect_key(key),
                    SetupStep::Review => self.review_key(key),
                    SetupStep::Admin if key.code == KeyCode::Esc => {
                        vec![Quit::say(STOPPED_WAITING)]
                    }
                    SetupStep::Check => {
                        match key.code {
                            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
                            KeyCode::Down => self.selected += 1,
                            _ if leave && self.check.is_some() => self.step = SetupStep::Done,
                            _ => {}
                        }
                        Vec::new()
                    }
                    SetupStep::Done if leave => vec![Quit::say(self.done_message())],
                    SetupStep::Failed if leave => vec![Quit::fail(
                        self.failure
                            .clone()
                            .unwrap_or_else(|| "Setup failed.".into()),
                    )],
                    _ => Vec::new(),
                }
            }
        }
    }

    fn draw(&mut self, frame: &mut Frame) {
        let (index, hints, spin) = match self.step {
            SetupStep::Detect => (
                0,
                "↑↓/Tab move · type to edit a folder · Ctrl-U clear · Enter next / continue\nEsc quit · Ctrl-C quit · nothing is changed until you confirm",
                self.detected
                    .is_none()
                    .then(|| format!("{} detecting", spinner(self.tick))),
            ),
            SetupStep::Review if self.armed => (
                1,
                "[y]/Enter execute · [n]/Esc back\nThe Windows administrator prompt (UAC) follows",
                None,
            ),
            SetupStep::Review => (
                1,
                "↑↓/PgUp/PgDn scroll · Enter continue · q/Esc back · Ctrl-C quit\nNothing is changed until you confirm",
                None,
            ),
            SetupStep::Admin => (
                2,
                "Esc / Ctrl-C stop waiting; the administrator step keeps running\nCheck it later with: ww sandbox status",
                Some(format!("{} running", spinner(self.tick))),
            ),
            SetupStep::Check => (
                3,
                "↑↓ scroll · Enter continue",
                self.check
                    .is_none()
                    .then(|| format!("{} checking", spinner(self.tick))),
            ),
            SetupStep::Done => (4, "Enter / Esc finish", None),
            SetupStep::Failed => (2, "Enter / Esc leave", None),
        };
        let Some(body) = chrome(
            frame,
            "Sandbox setup",
            spin.as_deref(),
            &SETUP_STEPS,
            index,
            hints,
        ) else {
            return;
        };
        match self.step {
            SetupStep::Detect => self.draw_detect(frame, body),
            SetupStep::Review => self.draw_review(frame, body),
            SetupStep::Admin => {
                draw_progress(frame, body, "Administrator step", &self.progress, self.tick)
            }
            SetupStep::Check => self.draw_check(frame, body),
            SetupStep::Done => self.draw_done(frame, body),
            SetupStep::Failed => {
                let lines = self
                    .failure
                    .clone()
                    .unwrap_or_default()
                    .lines()
                    .map(|l| Line::raw(l.to_owned()))
                    .collect();
                details(frame, body, " Setup failed ", lines);
            }
        }
    }
}

impl SetupWizard {
    fn draw_detect(&mut self, frame: &mut Frame, body: Rect) {
        let Some(d) = self.detected.clone() else {
            let lines = match &self.detect_error {
                Some(error) => vec![
                    Line::styled("Toolchain not found", tone(AMBER).bold()),
                    Line::raw(""),
                    Line::raw(error.clone()),
                    Line::raw(""),
                    Line::styled("r check again · Esc quit", tone(CYAN)),
                ],
                None => vec![Line::raw(
                    "Looking for Rust, the Visual Studio C++ tools and the Windows SDK, and measuring their size...",
                )],
            };
            details(frame, body, " Components ", lines);
            return;
        };
        let t = &d.toolchain;
        let size = |paths: &[&Path]| {
            human_size(
                paths
                    .iter()
                    .map(|p| d.stats.get(*p).map_or(0, |s| s.bytes))
                    .sum(),
            )
        };
        let rust_name = t
            .sysroot
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let wide = body.width >= WIDE;
        let areas = Layout::vertical([
            Constraint::Min(8),
            Constraint::Length(if body.height >= 22 {
                8
            } else if body.height >= 15 {
                5
            } else {
                0
            }),
            Constraint::Length(0),
        ])
        .split(body);
        let found = |name: &str, version: String, extra: String| {
            TableRow::new(vec!["✓".to_owned(), name.to_owned(), version, extra]).style(tone(GREEN))
        };
        let editable = |name: &str, text: &str, focused: bool| {
            let mut value = text.to_owned();
            if focused {
                value.push('▏');
            }
            TableRow::new(vec![" ".to_owned(), name.to_owned(), value, String::new()])
                .style(tone(if focused { CYAN } else { TEXT }))
        };
        let rows = vec![
            found("Rust", rust_name, size(&[&t.sysroot])),
            found(
                "MSVC",
                t.msvc_version.clone(),
                size(&[&t.msvc_bin, &t.msvc_lib]),
            ),
            found(
                "Windows SDK",
                t.sdk_version.clone(),
                size(&[&t.sdk_um, &t.sdk_ucrt]),
            ),
            editable("Runtime folder", &self.runtime, self.focus == 0),
            editable("Workspace folder", &self.workspace, self.focus == 1),
            TableRow::new(vec![
                "▸".to_owned(),
                "Continue to review".to_owned(),
                String::new(),
                String::new(),
            ])
            .style(tone(CYAN).bold()),
            TableRow::new(vec![
                if self.network { "[x]" } else { "[ ]" }.to_owned(),
                "Network".to_owned(),
                "Allow network for approved hosts (git, pip) through a local proxy".to_owned(),
                "n".to_owned(),
            ])
            .style(tone(if self.network { AMBER } else { MUTED })),
        ];
        let widths: &[Constraint] = if wide {
            &[
                Constraint::Length(3),
                Constraint::Length(18),
                Constraint::Percentage(62),
                Constraint::Length(10),
            ]
        } else {
            &[
                Constraint::Length(3),
                Constraint::Length(20),
                Constraint::Min(10),
                Constraint::Length(0),
            ]
        };
        table(
            frame,
            areas[0],
            " Components and new folders ".to_owned(),
            &["", "Item", "Version / folder", "Size"],
            widths,
            rows,
            Some(3 + self.focus),
        );
        let mut text = vec![
            Line::styled(format!("Rust   {}", t.sysroot.display()), tone(MUTED)),
            Line::styled(format!("MSVC   {}", t.msvc_bin.display()), tone(MUTED)),
            Line::styled(format!("       {}", t.msvc_lib.display()), tone(MUTED)),
            Line::styled(format!("SDK    {}", t.sdk_um.display()), tone(MUTED)),
            Line::styled(format!("       {}", t.sdk_ucrt.display()), tone(MUTED)),
        ];
        if let Some(error) = &self.error {
            text.insert(0, Line::styled(error.clone(), tone(AMBER)));
        }
        details(
            frame,
            areas[1],
            " Details / Paths (read-only copies) ",
            text,
        );
    }

    fn draw_review(&mut self, frame: &mut Frame, body: Rect) {
        let areas = Layout::vertical([
            Constraint::Min(6),
            Constraint::Length(if body.height >= 22 { 5 } else { 0 }),
            Constraint::Length(1),
        ])
        .split(body);
        let rows = self.review_rows();
        self.selected = self.selected.min(rows.len().saturating_sub(1));
        self.page = usize::from(areas[0].height.saturating_sub(4)).max(1);
        let table_rows: Vec<TableRow<'static>> = rows
            .iter()
            .map(|[a, b, c]| {
                let color = if a == "Not changed" { GREEN } else { TEXT };
                TableRow::new(vec![a.clone(), b.clone(), c.clone()]).style(tone(color))
            })
            .collect();
        let widths: &[Constraint] = if body.width >= WIDE {
            &[
                Constraint::Length(20),
                Constraint::Percentage(45),
                Constraint::Percentage(40),
            ]
        } else {
            &[
                Constraint::Length(18),
                Constraint::Min(12),
                Constraint::Length(0),
            ]
        };
        table(
            frame,
            areas[0],
            format!(" Will be created · {} items ", rows.len()),
            &["Object", "Name / location", "Note"],
            widths,
            table_rows,
            Some(self.selected),
        );
        if areas[1].height > 0
            && let Some([a, b, c]) = rows.get(self.selected)
        {
            details(
                frame,
                areas[1],
                " Details ",
                vec![
                    Line::styled(a.clone(), tone(CYAN).bold()),
                    Line::raw(b.clone()),
                    Line::styled(c.clone(), tone(MUTED)),
                ],
            );
        }
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(" Back · Esc ", tone(CYAN).bg(ACTION_BG).bold()),
                Span::raw("  "),
                Span::styled(" Continue · Enter ", choice_style(true)),
            ])),
            areas[2],
        );
        if self.armed {
            confirm_modal(frame, body, "Execute setup", self.confirm_lines());
        }
    }

    fn draw_check(&mut self, frame: &mut Frame, body: Rect) {
        let Some((text, ready)) = &self.check else {
            details(
                frame,
                body,
                " Self-check ",
                vec![Line::raw("Starting a small program inside the sandbox...")],
            );
            return;
        };
        let areas = Layout::vertical([Constraint::Length(3), Constraint::Min(4)]).split(body);
        frame.render_widget(
            Gauge::default()
                .block(panel(" Self-check ".to_owned(), BRAND[3]))
                .gauge_style(tone(if *ready { GREEN } else { AMBER }))
                .ratio(1.0)
                .label(if *ready {
                    "✓ Ready: process tools run inside the sandbox"
                } else {
                    "! Needs attention: follow the next step below"
                }),
            areas[0],
        );
        let total = text.lines().count();
        let visible = usize::from(areas[1].height.saturating_sub(2));
        self.selected = self.selected.min(total.saturating_sub(visible));
        frame.render_widget(
            Paragraph::new(text.clone())
                .scroll((self.selected as u16, 0))
                .wrap(Wrap { trim: false })
                .style(tone(if *ready { TEXT } else { AMBER }))
                .block(panel(" Doctor summary ".to_owned(), BRAND[2])),
            areas[1],
        );
    }

    fn draw_done(&mut self, frame: &mut Frame, body: Rect) {
        let ready = self.check.as_ref().is_some_and(|c| c.1);
        let areas = Layout::vertical([Constraint::Length(3), Constraint::Min(4)]).split(body);
        frame.render_widget(
            Gauge::default()
                .block(panel(" Done ".to_owned(), BRAND[3]))
                .gauge_style(tone(if ready { GREEN } else { AMBER }))
                .ratio(1.0)
                .label(if ready {
                    "✓ The process sandbox is ready"
                } else {
                    "! Set up, but the self-check needs attention (ww sandbox doctor)"
                }),
            areas[0],
        );
        details(
            frame,
            areas[1],
            " Next steps ",
            self.done_message()
                .lines()
                .map(|l| Line::raw(l.to_owned()))
                .collect(),
        );
    }
}

// ---------------------------------------------------------------------------------------
// Remove wizard
// ---------------------------------------------------------------------------------------

const REMOVE_STEPS: [&str; 3] = ["Review", "Administrator", "Report"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoveStep {
    Review,
    Admin,
    Report,
    Failed,
}

pub struct RemoveWizard {
    pub step: RemoveStep,
    pub plan: RemovePlan,
    provisioner: PathBuf,
    pub selected: usize,
    page: usize,
    pub armed: bool,
    pub progress: Progress,
    tick: u64,
    report: String,
    failure: Option<String>,
    /// `--remove-workspace` / `--keep-workspace` was given: the answer is fixed, no checkbox.
    choice_fixed: bool,
}

/// Row index of the workspace checkbox in the review list.
const WORKSPACE_ROW: usize = 5;

impl RemoveWizard {
    pub fn new(mut plan: RemovePlan, provisioner: PathBuf) -> Self {
        // The workspace is user data: always start with "keep".
        plan.remove_workspace = false;
        Self {
            step: RemoveStep::Review,
            plan,
            provisioner,
            selected: 0,
            page: 8,
            armed: false,
            progress: Progress::remove(false, false),
            tick: 0,
            report: String::new(),
            failure: None,
            choice_fixed: false,
        }
    }
    /// Apply `--remove-workspace` (`Some(true)`) or `--keep-workspace` (`Some(false)`): the
    /// answer is preselected and the question is not asked. `None` keeps the default question.
    pub fn with_workspace_choice(mut self, choice: Option<bool>) -> Self {
        if let Some(remove) = choice {
            self.plan.remove_workspace = remove && self.can_toggle();
            self.choice_fixed = true;
        }
        self
    }
    fn confirm_lines(&self) -> Vec<Line<'static>> {
        let mut lines = vec![
            Line::raw(
                "Remove the sandbox account, group, profile, network filters and runtime folder.",
            ),
            Line::styled(
                "One Windows administrator prompt (UAC) follows.",
                tone(AMBER),
            ),
        ];
        match (&self.plan.workspace, self.plan.remove_workspace) {
            (Some(w), true) => lines.push(Line::styled(
                format!("The workspace {} will be DELETED.", w.display()),
                tone(AMBER).bold(),
            )),
            _ => lines.push(Line::styled("The workspace is kept.", tone(GREEN))),
        }
        lines
    }

    fn can_toggle(&self) -> bool {
        self.plan.workspace.as_ref().is_some_and(|w| w.exists())
    }
}

impl Screen for RemoveWizard {
    fn update(&mut self, msg: Msg) -> Vec<Effect> {
        match msg {
            Msg::Tick(ms) => {
                self.tick += ms;
                if self.step == RemoveStep::Admin {
                    self.progress.elapsed_ms += ms;
                }
                Vec::new()
            }
            Msg::AdminText(text) => {
                self.progress.feed(&text);
                Vec::new()
            }
            Msg::AdminDone(result) => {
                match result {
                    Ok(outcome) if outcome.exit_code == 0 => {
                        self.progress.succeed();
                        self.report = render_deprovision_report(&outcome.output);
                        return vec![Effect::FinishRemove(Box::new(self.plan.clone()))];
                    }
                    Ok(outcome) => {
                        self.progress.fail();
                        self.failure = Some(format!(
                            "The administrator step stopped (exit code {}); nothing further was removed.\n\n{}",
                            outcome.exit_code,
                            outcome.output.trim_end()
                        ));
                        self.step = RemoveStep::Failed;
                    }
                    Err(error) => {
                        self.progress.fail();
                        let error = crate::cli_sandbox_setup::windows::cancelled_for(
                            error,
                            crate::cli_sandbox_setup::windows::ElevatedAction::Remove,
                        );
                        self.failure = Some(werk_worker::error_guide::render_error(&error));
                        self.step = RemoveStep::Failed;
                    }
                }
                Vec::new()
            }
            Msg::Saved(Ok(())) => {
                self.step = RemoveStep::Report;
                Vec::new()
            }
            Msg::Saved(Err(error)) => {
                self.failure = Some(format!(
                    "Removed, but the settings could not be updated: {error}"
                ));
                self.step = RemoveStep::Failed;
                Vec::new()
            }
            Msg::Key(key) => {
                if is_close(&key) {
                    return vec![if self.step == RemoveStep::Admin {
                        Quit::say(STOPPED_WAITING)
                    } else {
                        Quit::say("Closed.")
                    }];
                }
                let leave = matches!(key.code, KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q'));
                match self.step {
                    RemoveStep::Review if self.armed => match key.code {
                        KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                            self.armed = false;
                            self.step = RemoveStep::Admin;
                            self.progress =
                                Progress::remove(self.plan.remove_workspace, self.can_toggle());
                            return vec![Effect::Elevate(ElevateJob {
                                program: self.provisioner.clone(),
                                args: remove_arguments(&self.plan),
                                request: None,
                                create_dir: None,
                            })];
                        }
                        KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => self.armed = false,
                        _ => {}
                    },
                    RemoveStep::Review => {
                        let len = self.rows().len();
                        if move_selection(&mut self.selected, key.code, len, self.page) {
                            return Vec::new();
                        }
                        match key.code {
                            KeyCode::Char(' ') | KeyCode::Char('w')
                                if self.can_toggle() && !self.choice_fixed =>
                            {
                                if key.code == KeyCode::Char('w') || self.selected == WORKSPACE_ROW
                                {
                                    self.plan.remove_workspace = !self.plan.remove_workspace;
                                    self.armed = false;
                                }
                            }
                            KeyCode::Esc | KeyCode::Char('q') => {
                                return vec![Quit::say("Cancelled. Nothing was changed.")];
                            }
                            KeyCode::Enter => self.armed = true,
                            _ => {}
                        }
                    }
                    RemoveStep::Admin if key.code == KeyCode::Esc => {
                        return vec![Quit::say(STOPPED_WAITING)];
                    }
                    RemoveStep::Report if leave => {
                        let mut message =
                            String::from("Process sandbox removed. Process tools are off again.");
                        if let Some(note) = kept_workspace_note(&self.plan) {
                            message.push('\n');
                            message.push_str(&note);
                        }
                        return vec![Quit::say(message)];
                    }
                    RemoveStep::Failed if leave => {
                        return vec![Quit::fail(self.failure.clone().unwrap_or_default())];
                    }
                    _ => {}
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn draw(&mut self, frame: &mut Frame) {
        let (index, hints, spin) = match self.step {
            RemoveStep::Review if self.armed => (
                0,
                "[y]/Enter execute · [n]/Esc back\nThe Windows administrator prompt (UAC) follows",
                None,
            ),
            RemoveStep::Review => (
                0,
                "↑↓ scroll · Space on the workspace row (or w) toggles deleting it · Enter continue\nq/Esc quit · Ctrl-C quit · the workspace is kept unless you tick it",
                None,
            ),
            RemoveStep::Admin => (
                1,
                "Esc / Ctrl-C stop waiting; the administrator step keeps running\nCheck it later with: ww sandbox status",
                Some(format!("{} running", spinner(self.tick))),
            ),
            RemoveStep::Report => (2, "Enter / Esc finish", None),
            RemoveStep::Failed => (1, "Enter / Esc leave", None),
        };
        let Some(body) = chrome(
            frame,
            "Sandbox removal",
            spin.as_deref(),
            &REMOVE_STEPS,
            index,
            hints,
        ) else {
            return;
        };
        match self.step {
            RemoveStep::Review => self.draw_review(frame, body),
            RemoveStep::Admin => {
                draw_progress(frame, body, "Administrator step", &self.progress, self.tick)
            }
            RemoveStep::Report => {
                let areas =
                    Layout::vertical([Constraint::Length(3), Constraint::Min(4)]).split(body);
                frame.render_widget(
                    Gauge::default()
                        .block(panel(" Removal ".to_owned(), BRAND[3]))
                        .gauge_style(tone(GREEN))
                        .ratio(1.0)
                        .label("✓ Removed; settings entry deleted, process tools are off again"),
                    areas[0],
                );
                let lines = self
                    .report
                    .lines()
                    .map(|l| {
                        let warn = l.trim_start().starts_with("Warning:");
                        Line::styled(l.to_owned(), tone(if warn { AMBER } else { TEXT }))
                    })
                    .collect();
                details(frame, areas[1], " Report ", lines);
            }
            RemoveStep::Failed => {
                let lines = self
                    .failure
                    .clone()
                    .unwrap_or_default()
                    .lines()
                    .map(|l| Line::raw(l.to_owned()))
                    .collect();
                details(frame, body, " Removal stopped ", lines);
            }
        }
    }
}

impl RemoveWizard {
    fn rows(&self) -> Vec<(String, [String; 3], Color)> {
        let p = &self.plan;
        let row = |mark: &str, a: &str, b: String, c: String, color: Color| {
            (mark.to_owned(), [a.to_owned(), b, c], color)
        };
        let workspace = match &p.workspace {
            Some(w) if w.exists() => {
                let checked = p.remove_workspace;
                row(
                    if checked { "[x]" } else { "[ ]" },
                    "Workspace (user data)",
                    w.display().to_string(),
                    format!(
                        "{} in {} files · {}",
                        human_size(p.workspace_stats.bytes),
                        p.workspace_stats.files,
                        if checked {
                            "will be DELETED"
                        } else if self.choice_fixed {
                            "kept (--keep-workspace)"
                        } else {
                            "kept (Space to delete)"
                        }
                    ),
                    if checked { AMBER } else { GREEN },
                )
            }
            Some(w) => row(
                " · ",
                "Workspace",
                w.display().to_string(),
                "already gone".into(),
                MUTED,
            ),
            None => row(
                " · ",
                "Workspace",
                "unknown (manifest unreadable)".into(),
                "kept".into(),
                MUTED,
            ),
        };
        let mut rows = vec![
            row(
                " · ",
                "Account and group",
                p.username
                    .clone()
                    .unwrap_or_else(|| "read again by the elevated step".into()),
                "local account and its writer group".into(),
                TEXT,
            ),
            row(
                " · ",
                "User profile",
                "of that account".into(),
                String::new(),
                TEXT,
            ),
            row(
                " · ",
                "Network filters",
                if p.networked {
                    "7 deny + 6 permit filters, sublayer".into()
                } else {
                    "7 filters and the sublayer".into()
                },
                if p.networked {
                    "and loopback exemption of that account".into()
                } else {
                    "of that account".into()
                },
                TEXT,
            ),
            row(
                " · ",
                "Runtime folder",
                p.root.display().to_string(),
                format!(
                    "{} in {} files",
                    human_size(p.root_stats.bytes),
                    p.root_stats.files
                ),
                TEXT,
            ),
            row(
                " · ",
                "Settings file",
                p.config_path.display().to_string(),
                "entry removed".into(),
                TEXT,
            ),
            workspace,
            row(
                " · ",
                "Verification",
                "every object is verified again".into(),
                "anything not provably ours is refused".into(),
                MUTED,
            ),
        ];
        // After the fixed rows, so the workspace row keeps its place.
        for folder in &p.attachments {
            rows.push(row(
                " · ",
                "Attached folder",
                folder.display().to_string(),
                format!("detached first: {}; kept", attachment_route(p, folder)),
                TEXT,
            ));
        }
        if !p.attachments.is_empty() {
            rows.push(if p.keep_unrestorable_attachments {
                row(
                    " ! ",
                    "If a detach fails",
                    "--keep-unrestorable-attachments".into(),
                    "folders that cannot be detached keep their sandbox entries; the rest is removed"
                        .into(),
                    AMBER,
                )
            } else {
                row(
                    " · ",
                    "If a detach fails",
                    "the sandbox is not removed".into(),
                    "folders that could be detached stay detached; --keep-unrestorable-attachments overrides this"
                        .into(),
                    MUTED,
                )
            });
        }
        if p.run_active == Some(true) {
            rows.push(row(
                " ! ",
                "Run active",
                crate::cli_sandbox::run_active_refusal("removal"),
                String::new(),
                AMBER,
            ));
        }
        rows
    }

    fn draw_review(&mut self, frame: &mut Frame, body: Rect) {
        let areas = Layout::vertical([
            Constraint::Min(6),
            Constraint::Length(if body.height >= 22 { 5 } else { 0 }),
            Constraint::Length(1),
        ])
        .split(body);
        let rows = self.rows();
        self.selected = self.selected.min(rows.len() - 1);
        self.page = usize::from(areas[0].height.saturating_sub(4)).max(1);
        let table_rows: Vec<TableRow<'static>> = rows
            .iter()
            .map(|(mark, [a, b, c], color)| {
                TableRow::new(vec![mark.clone(), a.clone(), b.clone(), c.clone()])
                    .style(tone(*color))
            })
            .collect();
        let widths: &[Constraint] = if body.width >= WIDE {
            &[
                Constraint::Length(4),
                Constraint::Length(22),
                Constraint::Percentage(40),
                Constraint::Percentage(30),
            ]
        } else {
            &[
                Constraint::Length(4),
                Constraint::Length(24),
                Constraint::Min(10),
                Constraint::Length(0),
            ]
        };
        table(
            frame,
            areas[0],
            " Will be removed ".to_owned(),
            &["", "Object", "Name / location", "Note"],
            widths,
            table_rows,
            Some(self.selected),
        );
        if areas[1].height > 0
            && let Some((_, [a, b, c], _)) = rows.get(self.selected)
        {
            details(
                frame,
                areas[1],
                " Details ",
                vec![
                    Line::styled(a.clone(), tone(CYAN).bold()),
                    Line::raw(b.clone()),
                    Line::styled(c.clone(), tone(MUTED)),
                ],
            );
        }
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(" Quit · Esc ", tone(CYAN).bg(ACTION_BG).bold()),
                Span::raw("  "),
                Span::styled(" Continue · Enter ", choice_style(true)),
            ])),
            areas[2],
        );
        if self.armed {
            confirm_modal(frame, body, "Execute removal", self.confirm_lines());
        }
    }
}

// ---------------------------------------------------------------------------------------
// Attach / detach wizard (existing project folders)
// ---------------------------------------------------------------------------------------

const FOLDER_STEPS: [&str; 3] = ["Review", "Administrator", "Report"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderStep {
    Review,
    Admin,
    Report,
    Failed,
}

/// What the detach preview says about the journal file of a detach without readable journal
/// (the same as the CLI preview).
fn journal_file_note(reason: Option<&str>) -> &'static str {
    if reason == Some("unreadable") {
        "it cannot be used; if you have a backup of it, put it back first, otherwise it is kept beside it as attachment-<id>.unreadable-<time> (detach never deletes it)"
    } else {
        "it is missing"
    }
}

/// `ww sandbox attach` and `ww sandbox detach`: review, one administrator step, report. The
/// folder was already counted and checked (no administrator rights needed for that).
pub struct FolderWizard {
    pub step: FolderStep,
    pub plan: FolderPlan,
    pub selected: usize,
    page: usize,
    pub armed: bool,
    pub progress: Progress,
    tick: u64,
    report: String,
    failure: Option<String>,
}

impl FolderWizard {
    pub fn new(plan: FolderPlan) -> Self {
        let progress = Progress::folder(plan.attach);
        Self {
            step: FolderStep::Review,
            plan,
            selected: 0,
            page: 8,
            armed: false,
            progress,
            tick: 0,
            report: String::new(),
            failure: None,
        }
    }

    fn title(&self) -> &'static str {
        if self.plan.attach {
            "Use existing folder"
        } else {
            "Detach folder"
        }
    }

    fn confirm_lines(&self) -> Vec<Line<'static>> {
        let p = &self.plan;
        if p.attach && p.already_attached {
            vec![
                Line::raw(format!(
                    "{} is already attached; {}. The folder and its files are not touched.",
                    p.folder.display(),
                    if p.ancestors.is_empty() {
                        "all parent-folder entries are in place, the administrator step only checks them again"
                    } else {
                        "only missing parent-folder entries are retried"
                    }
                )),
                Line::styled(
                    "One Windows administrator prompt (UAC) follows.",
                    tone(AMBER),
                ),
            ]
        } else if p.attach {
            let mut lines = vec![
                Line::raw(format!(
                    "Can modify and delete files in {}; denied: {}.",
                    p.folder.display(),
                    denied_summary(p)
                )),
                Line::styled(
                    "One Windows administrator prompt (UAC) follows.",
                    tone(AMBER),
                ),
            ];
            if p.large() {
                lines.push(Line::styled(
                    format!(
                        "This folder has {} files and folders; applying permissions takes a while.",
                        p.objects()
                    ),
                    tone(AMBER).bold(),
                ));
            }
            if p.git_dirty.is_some() {
                lines.push(Line::styled(
                    "The git repository has uncommitted changes.",
                    tone(AMBER).bold(),
                ));
            }
            lines
        } else if p.journal_less.is_some() {
            let mut lines = vec![Line::raw(format!(
                "Remove the sandbox's permission entries from {}. The attach journal is missing or unreadable, so the original permissions cannot be restored. The folder and its files are kept.",
                p.folder.display()
            ))];
            if let Some(file) = &p.journal_file {
                lines.push(Line::styled(
                    format!(
                        "Journal file {}: {}",
                        file.display(),
                        journal_file_note(p.journal_less.as_deref())
                    ),
                    tone(AMBER),
                ));
            }
            lines.push(Line::styled(
                "One Windows administrator prompt (UAC) follows.",
                tone(AMBER),
            ));
            lines
        } else {
            vec![
                Line::raw(format!(
                    "Restore the original permissions of {}. The folder and its files are kept.",
                    p.folder.display()
                )),
                Line::styled(
                    "One Windows administrator prompt (UAC) follows.",
                    tone(AMBER),
                ),
            ]
        }
    }

    /// (object, value, note, colour) rows of the review list.
    pub fn rows(&self) -> Vec<(String, String, String, Color)> {
        let p = &self.plan;
        let row = |a: &str, b: String, c: String, color: Color| (a.to_owned(), b, c, color);
        let mut rows = vec![row(
            "Folder",
            p.folder.display().to_string(),
            String::new(),
            TEXT,
        )];
        if p.attach && p.already_attached {
            rows.push(row(
                "Status",
                "Already attached".into(),
                if p.ancestors.is_empty() {
                    "all parent-folder entries are in place; the folder is not touched".into()
                } else {
                    "only missing parent-folder entries are retried; the folder is not touched"
                        .into()
                },
                TEXT,
            ));
            if !p.ancestors.is_empty() {
                rows.push(row(
                    "Parent folders",
                    p.ancestors
                        .iter()
                        .map(|a| a.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                    "read attributes and pass-through only, for the sandbox".into(),
                    TEXT,
                ));
            }
            rows.push(row(
                "Undo",
                "`ww sandbox detach` restores the original permissions".into(),
                String::new(),
                MUTED,
            ));
        } else if p.attach {
            rows.push(row(
                "Contents",
                format!("{} files in {} folders", p.files, p.directories),
                if p.links > 0 {
                    format!("{} links are never followed or changed", p.links)
                } else {
                    String::new()
                },
                if p.large() { AMBER } else { TEXT },
            ));
            rows.push(row(
                "Permissions",
                "Modify for the sandbox account, package and write group".into(),
                "added to your permissions, never replacing them; plus a Low integrity label"
                    .into(),
                TEXT,
            ));
            if !p.ancestors.is_empty() {
                rows.push(row(
                    "Parent folders",
                    p.ancestors
                        .iter()
                        .map(|a| a.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                    "read attributes and pass-through only, for the sandbox; git needs them".into(),
                    TEXT,
                ));
            }
            rows.push(row(
                "Write-denied",
                list_denied(p, false),
                "hooks, tool configuration, CI workflows".into(),
                GREEN,
            ));
            rows.push(row(
                "Secret files",
                list_denied(p, true),
                "unreadable and unwritable; files created later are not covered".into(),
                GREEN,
            ));
            rows.push(row(
                "Journal",
                "original permissions saved before the first change".into(),
                "`ww sandbox detach` restores them".into(),
                MUTED,
            ));
        } else {
            rows.push(row(
                "State",
                p.state.clone().unwrap_or_default(),
                String::new(),
                TEXT,
            ));
            rows.push(row(
                "Permissions",
                if p.journal_less.is_some() {
                    "every sandbox entry is removed".into()
                } else {
                    "the folder gets exactly its original permissions".into()
                },
                if p.journal_less.is_some() {
                    "original permissions cannot be restored (no journal)".into()
                } else {
                    "only the three sandbox entries are removed below it".into()
                },
                TEXT,
            ));
            if p.journal_less.is_some()
                && let Some(file) = &p.journal_file
            {
                rows.push(row(
                    "Journal file",
                    file.display().to_string(),
                    journal_file_note(p.journal_less.as_deref()).into(),
                    AMBER,
                ));
            }
            rows.push(row(
                "Ownership",
                "files the sandbox created are handed back to you".into(),
                String::new(),
                TEXT,
            ));
            rows.push(row(
                "Parent folders",
                "their read-attributes entry is removed again".into(),
                "kept while another attached folder still needs it".into(),
                TEXT,
            ));
            rows.push(row(
                if p.journal_less.is_some() {
                    "Record"
                } else {
                    "Journal"
                },
                if p.journal_less.is_some() {
                    "dropped last, only if every entry was removed".into()
                } else {
                    "deleted last".into()
                },
                "anything not restorable is reported".into(),
                MUTED,
            ));
        }
        for warning in &p.warnings {
            rows.push(row("Warning", warning.clone(), String::new(), AMBER));
        }
        if p.run_active == Some(true) {
            rows.push(row(
                "Run active",
                crate::cli_sandbox::run_active_refusal(if p.attach { "attach" } else { "detach" }),
                String::new(),
                AMBER,
            ));
        }
        rows
    }
}

fn list_denied(plan: &FolderPlan, secret: bool) -> String {
    let names: Vec<&str> = plan
        .deny
        .iter()
        .filter(|t| t.secret == secret)
        .map(|t| t.path.as_str())
        .collect();
    if names.is_empty() {
        "none present".into()
    } else {
        names.join(", ")
    }
}

/// `.git, .github\workflows, .env* ...`: the folders that exist plus the secret patterns.
fn denied_summary(plan: &FolderPlan) -> String {
    let mut parts: Vec<String> = plan
        .deny
        .iter()
        .filter(|t| !t.secret)
        .map(|t| t.path.clone())
        .collect();
    parts.extend([".env*", "*.pem", "*.key"].map(String::from));
    parts.join(", ")
}

impl Screen for FolderWizard {
    fn update(&mut self, msg: Msg) -> Vec<Effect> {
        match msg {
            Msg::Tick(ms) => {
                self.tick += ms;
                if self.step == FolderStep::Admin {
                    self.progress.elapsed_ms += ms;
                }
                Vec::new()
            }
            Msg::AdminText(text) => {
                self.progress.feed(&text);
                Vec::new()
            }
            Msg::AdminDone(result) => {
                match result {
                    Ok(outcome) if outcome.exit_code == 0 => {
                        self.progress.succeed();
                        self.report = render_folder_report(self.plan.attach, &outcome.output);
                        self.step = FolderStep::Report;
                    }
                    Ok(outcome) => {
                        self.progress.fail();
                        self.failure = Some(format!(
                            "The administrator step stopped (exit code {}). `ww sandbox list` shows the folder's state.\n\n{}",
                            outcome.exit_code,
                            outcome.output.trim_end()
                        ));
                        self.step = FolderStep::Failed;
                    }
                    Err(error) => {
                        self.progress.fail();
                        let action = if self.plan.attach {
                            crate::cli_sandbox_setup::windows::ElevatedAction::Attach
                        } else {
                            crate::cli_sandbox_setup::windows::ElevatedAction::Detach
                        };
                        let error = crate::cli_sandbox_setup::windows::cancelled_for(error, action);
                        self.failure = Some(werk_worker::error_guide::render_error(&error));
                        self.step = FolderStep::Failed;
                    }
                }
                Vec::new()
            }
            Msg::Key(key) => {
                if is_close(&key) {
                    return vec![if self.step == FolderStep::Admin {
                        Quit::say(STOPPED_WAITING)
                    } else {
                        Quit::say("Closed.")
                    }];
                }
                let leave = matches!(key.code, KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q'));
                match self.step {
                    FolderStep::Review if self.armed => match key.code {
                        KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                            self.armed = false;
                            self.step = FolderStep::Admin;
                            return vec![Effect::Elevate(ElevateJob {
                                program: self.plan.provisioner.clone(),
                                args: folder_arguments(&self.plan),
                                request: None,
                                create_dir: None,
                            })];
                        }
                        KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => self.armed = false,
                        _ => {}
                    },
                    FolderStep::Review => {
                        let len = self.rows().len();
                        if move_selection(&mut self.selected, key.code, len, self.page) {
                            return Vec::new();
                        }
                        match key.code {
                            KeyCode::Esc | KeyCode::Char('q') => {
                                return vec![Quit::say("Cancelled. Nothing was changed.")];
                            }
                            KeyCode::Enter => self.armed = true,
                            _ => {}
                        }
                    }
                    FolderStep::Admin if key.code == KeyCode::Esc => {
                        return vec![Quit::say(STOPPED_WAITING)];
                    }
                    FolderStep::Report if leave => {
                        return vec![Quit::say(self.report.trim_end().to_owned())];
                    }
                    FolderStep::Failed if leave => {
                        return vec![Quit::fail(self.failure.clone().unwrap_or_default())];
                    }
                    _ => {}
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn draw(&mut self, frame: &mut Frame) {
        let (index, hints, spin) = match self.step {
            FolderStep::Review if self.armed => (
                0,
                "[y]/Enter execute · [n]/Esc back\nThe Windows administrator prompt (UAC) follows",
                None,
            ),
            FolderStep::Review => (
                0,
                "↑↓ scroll · Enter continue\nq/Esc quit · Ctrl-C quit · nothing changes before you confirm",
                None,
            ),
            FolderStep::Admin => (
                1,
                "Esc / Ctrl-C stop waiting; the administrator step keeps running\nCheck it later with: ww sandbox list",
                Some(format!("{} running", spinner(self.tick))),
            ),
            FolderStep::Report => (2, "Enter / Esc finish", None),
            FolderStep::Failed => (1, "Enter / Esc leave", None),
        };
        let title = self.title();
        let Some(body) = chrome(frame, title, spin.as_deref(), &FOLDER_STEPS, index, hints) else {
            return;
        };
        match self.step {
            FolderStep::Review => self.draw_review(frame, body),
            FolderStep::Admin => {
                draw_progress(frame, body, "Administrator step", &self.progress, self.tick)
            }
            FolderStep::Report => {
                let areas =
                    Layout::vertical([Constraint::Length(3), Constraint::Min(4)]).split(body);
                frame.render_widget(
                    Gauge::default()
                        .block(panel(format!(" {} ", self.title()), BRAND[3]))
                        .gauge_style(tone(GREEN))
                        .ratio(1.0)
                        .label(if self.plan.attach {
                            "✓ Attached; use it with ww --workspace"
                        } else {
                            "✓ Detached; the folder has its original permissions"
                        }),
                    areas[0],
                );
                let lines = self
                    .report
                    .lines()
                    .map(|l| {
                        let warn = l.trim_start().starts_with("Warning:");
                        Line::styled(l.to_owned(), tone(if warn { AMBER } else { TEXT }))
                    })
                    .collect();
                details(frame, areas[1], " Report ", lines);
            }
            FolderStep::Failed => {
                let lines = self
                    .failure
                    .clone()
                    .unwrap_or_default()
                    .lines()
                    .map(|l| Line::raw(l.to_owned()))
                    .collect();
                details(frame, body, " Stopped ", lines);
            }
        }
    }
}

impl FolderWizard {
    fn draw_review(&mut self, frame: &mut Frame, body: Rect) {
        let areas = Layout::vertical([
            Constraint::Min(6),
            Constraint::Length(if body.height >= 22 { 5 } else { 0 }),
            Constraint::Length(1),
        ])
        .split(body);
        let rows = self.rows();
        self.selected = self.selected.min(rows.len() - 1);
        self.page = usize::from(areas[0].height.saturating_sub(4)).max(1);
        let table_rows: Vec<TableRow<'static>> = rows
            .iter()
            .map(|(a, b, c, color)| {
                TableRow::new(vec![a.clone(), b.clone(), c.clone()]).style(tone(*color))
            })
            .collect();
        let widths: &[Constraint] = if body.width >= WIDE {
            &[
                Constraint::Length(14),
                Constraint::Percentage(45),
                Constraint::Percentage(35),
            ]
        } else {
            &[
                Constraint::Length(14),
                Constraint::Min(10),
                Constraint::Length(0),
            ]
        };
        table(
            frame,
            areas[0],
            if self.plan.attach && self.plan.already_attached {
                " Will be retried ".to_owned()
            } else if self.plan.attach {
                " Will be added ".to_owned()
            } else if self.plan.journal_less.is_some() {
                " Will be removed ".to_owned()
            } else {
                " Will be restored ".to_owned()
            },
            &["Object", "Value", "Note"],
            widths,
            table_rows,
            Some(self.selected),
        );
        if areas[1].height > 0
            && let Some((a, b, c, _)) = rows.get(self.selected)
        {
            details(
                frame,
                areas[1],
                " Details ",
                vec![
                    Line::styled(a.clone(), tone(CYAN).bold()),
                    Line::raw(b.clone()),
                    Line::styled(c.clone(), tone(MUTED)),
                ],
            );
        }
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(" Quit · Esc ", tone(CYAN).bg(ACTION_BG).bold()),
                Span::raw("  "),
                Span::styled(" Continue · Enter ", choice_style(true)),
            ])),
            areas[2],
        );
        if self.armed {
            let title = if self.plan.attach {
                "Attach folder"
            } else {
                "Detach folder"
            };
            confirm_modal(frame, body, title, self.confirm_lines());
        }
    }
}

// ---------------------------------------------------------------------------------------
// Status view
// ---------------------------------------------------------------------------------------

pub struct StatusView {
    status: Option<Status>,
    tick: u64,
    selected: usize,
}

impl StatusView {
    pub fn new() -> Self {
        Self {
            status: None,
            tick: 0,
            selected: 0,
        }
    }
    #[cfg(test)]
    pub fn with(status: Status) -> Self {
        Self {
            status: Some(status),
            tick: 0,
            selected: 0,
        }
    }
    /// `key: value` pairs of the plain status text, headline excluded.
    fn facts(status: &Status) -> Vec<(String, String)> {
        render_status(status)
            .lines()
            .skip(2)
            .filter_map(|l| {
                let l = l.trim();
                l.split_once(": ")
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .or_else(|| (!l.is_empty()).then(|| ("Note".to_owned(), l.to_owned())))
            })
            .collect()
    }
}

impl Screen for StatusView {
    fn start(&mut self) -> Vec<Effect> {
        vec![Effect::ReadStatus]
    }
    fn update(&mut self, msg: Msg) -> Vec<Effect> {
        match msg {
            Msg::Tick(ms) => self.tick += ms,
            Msg::StatusRead(status) => self.status = Some(*status),
            Msg::Key(key) => {
                if is_close(&key) || matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                    // Leave the result in the scrollback: the screen itself disappears.
                    return vec![Effect::Quit(Quit {
                        message: self.status.as_ref().map(status_summary),
                        failed: false,
                    })];
                }
                if key.code == KeyCode::Char('r') {
                    self.status = None;
                    return vec![Effect::ReadStatus];
                }
                let len = self.status.as_ref().map_or(0, |s| Self::facts(s).len());
                move_selection(&mut self.selected, key.code, len, 6);
            }
            _ => {}
        }
        Vec::new()
    }
    fn draw(&mut self, frame: &mut Frame) {
        let spin = self
            .status
            .is_none()
            .then(|| format!("{} reading", spinner(self.tick)));
        let Some(body) = chrome(
            frame,
            "Sandbox status",
            spin.as_deref(),
            &["Status"],
            0,
            "↑↓ select · r check again · q quit\nRead-only: nothing is changed and no administrator rights are used",
        ) else {
            return;
        };
        let Some(status) = &self.status else {
            details(
                frame,
                body,
                " Status ",
                vec![Line::raw("Reading the sandbox state (read-only)...")],
            );
            return;
        };
        let usable = matches!(status.verified, Some(Ok(())));
        let healthy = usable && !(status.receipt_present && status.run_active != Some(true));
        let areas = Layout::vertical([Constraint::Length(3), Constraint::Min(5)]).split(body);
        frame.render_widget(
            Gauge::default()
                .block(panel(" Sandbox ".to_owned(), BRAND[3]))
                .gauge_style(tone(if healthy {
                    GREEN
                } else if status.configured {
                    AMBER
                } else {
                    MUTED
                }))
                .ratio(if status.configured { 1.0 } else { 0.0 })
                .label(if healthy {
                    "✓ Provisioned and verified"
                } else if status.configured {
                    "! Provisioned, but needs attention"
                } else {
                    "· Not provisioned"
                }),
            areas[0],
        );
        let facts = Self::facts(status);
        self.selected = self.selected.min(facts.len().saturating_sub(1));
        let rows = facts
            .iter()
            .map(|(k, v)| {
                let color = if k.starts_with("Check failed") || v.contains("PRESENT") {
                    AMBER
                } else {
                    TEXT
                };
                TableRow::new(vec![k.clone(), v.clone()]).style(tone(color))
            })
            .collect();
        table(
            frame,
            areas[1],
            " Facts ".to_owned(),
            &["Item", "Value"],
            &[Constraint::Length(24), Constraint::Min(20)],
            rows,
            Some(self.selected),
        );
    }
}

/// `NO_COLOR` or the global `--plain` flag.
pub fn monochrome() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
        || PLAIN.load(std::sync::atomic::Ordering::Relaxed)
}
static PLAIN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn set_plain(plain: bool) {
    PLAIN.store(plain, std::sync::atomic::Ordering::Relaxed);
}

/// Remove every colour; selected rows and buttons stay visible through reverse video.
pub fn strip_colors(buffer: &mut ratatui::buffer::Buffer) {
    for cell in &mut buffer.content {
        if cell.bg == CYAN || cell.bg == ACTION_BG || cell.bg == PINK {
            cell.modifier |= Modifier::REVERSED;
        }
        cell.fg = Color::Reset;
        cell.bg = Color::Reset;
    }
}

// ---------------------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------------------

/// Executes one effect; results come back as messages.
pub fn spawn_effect(effect: Effect, env: &Arc<dyn Env>, tx: &UnboundedSender<Msg>) {
    let (env, tx) = (env.clone(), tx.clone());
    match effect {
        Effect::Detect { workspace } => {
            tokio::task::spawn_blocking(move || {
                let _ = tx.send(Msg::Detected(
                    env.detect(workspace).map(Box::new).map_err(|e| e.message),
                ));
            });
        }
        Effect::Elevate(job) => {
            // A plain thread: stopping to wait must never block process exit.
            std::thread::spawn(move || {
                let sender = tx.clone();
                let mut forward = |text: &str| {
                    let _ = sender.send(Msg::AdminText(text.to_owned()));
                };
                let _ = tx.send(Msg::AdminDone(env.elevate(&job, &mut forward)));
            });
        }
        Effect::FinishSetup(plan) => {
            tokio::task::spawn_blocking(move || {
                let _ = tx.send(Msg::Saved(env.finish_setup(&plan).map_err(|e| e.message)));
            });
        }
        Effect::FinishRemove(plan) => {
            tokio::task::spawn_blocking(move || {
                let _ = tx.send(Msg::Saved(env.finish_remove(&plan).map_err(|e| e.message)));
            });
        }
        Effect::Check { manifest, limits } => {
            tokio::task::spawn_blocking(move || {
                let (text, ready) = env.check(&manifest, &limits);
                let _ = tx.send(Msg::Checked(text, ready));
            });
        }
        Effect::ReadStatus => {
            tokio::task::spawn_blocking(move || {
                let _ = tx.send(Msg::StatusRead(Box::new(env.read_status())));
            });
        }
        Effect::Quit(_) => {}
    }
}

/// Interactive loop on the real terminal.
pub async fn run<S: Screen>(mut screen: S, env: Arc<dyn Env>) -> Result<Quit> {
    let mut terminal = ratatui::try_init()?;
    let _restore = Restore;
    let mut keys = input().await;
    let (tx, mut rx) = unbounded_channel::<Msg>();
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut effects = screen.start();
    loop {
        for effect in effects.drain(..) {
            if let Effect::Quit(quit) = effect {
                return Ok(quit);
            }
            spawn_effect(effect, &env, &tx);
        }
        let mono = monochrome();
        terminal.draw(|frame| {
            screen.draw(frame);
            if mono {
                strip_colors(frame.buffer_mut());
            }
        })?;
        tokio::select! {
            event = keys.next() => match event {
                None => return Ok(Quit::default()),
                Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => {
                    effects = screen.update(Msg::Key(key));
                }
                // Resize and everything else just redraws.
                Some(_) => {}
            },
            Some(msg) = rx.recv() => effects = screen.update(msg),
            _ = tick.tick() => effects = screen.update(Msg::Tick(100)),
        }
    }
}

// ---------------------------------------------------------------------------------------
// The real environment and the command entry points
// ---------------------------------------------------------------------------------------

pub struct SystemEnv {
    /// Copy the whole sysroot (`--full-toolchain`).
    pub full_toolchain: bool,
}

impl Env for SystemEnv {
    fn detect(&self, workspace: Option<PathBuf>) -> Result<Detected> {
        use crate::cli_sandbox_setup::{
            detect_installed_toolchain, sysroot_excludes,
            windows::{base_inputs, tree_stats_excluding},
        };
        let toolchain = detect_installed_toolchain()?;
        let inputs = base_inputs(workspace, None, self.full_toolchain)?;
        let sysroot_excludes = sysroot_excludes(&toolchain.sysroot);
        let stats = toolchain
            .sources()
            .into_iter()
            .enumerate()
            .map(|(index, path)| {
                // The sysroot is measured as it will be copied (without docs, sources, ...).
                let excludes: &[String] = if index == 0 && !self.full_toolchain {
                    &sysroot_excludes
                } else {
                    &[]
                };
                let stats = tree_stats_excluding(&path, excludes);
                (path, stats)
            })
            .collect();
        Ok(Detected {
            toolchain,
            inputs,
            stats,
        })
    }

    fn elevate(&self, job: &ElevateJob, on_text: &mut dyn FnMut(&str)) -> Result<elevate::Outcome> {
        use crate::cli_sandbox_setup::windows::{RequestFile, cleanup_empty_parents};
        let mut args = job.args.clone();
        let mut request_file = None;
        if let Some(dir) = &job.create_dir {
            std::fs::create_dir_all(dir)?;
        }
        if let Some(request) = &job.request {
            let file = RequestFile::create(request)?;
            args = vec!["--request".into(), file.path.to_string_lossy().into_owned()];
            request_file = Some(file);
        }
        // The program has read the request once it reports progress; drop the file then.
        let mut forward = |text: &str| {
            request_file.take();
            on_text(text);
        };
        let outcome = elevate::run(&job.program, &args, &mut forward);
        drop(request_file);
        if outcome.is_err()
            && let Some(dir) = &job.create_dir
        {
            cleanup_empty_parents(dir);
        }
        outcome
    }

    fn finish_setup(&self, plan: &SetupPlan) -> Result<()> {
        finish_setup(plan).map(drop)
    }

    fn finish_remove(&self, plan: &RemovePlan) -> Result<()> {
        finish_remove(plan)
    }

    fn check(&self, manifest: &Path, limits: &ProcessLimits) -> (String, bool) {
        tokio::runtime::Handle::current().block_on(doctor_text(manifest, limits))
    }

    fn read_status(&self) -> Status {
        collect_status()
    }
}

fn finish(quit: Quit) -> Result<()> {
    if let Some(message) = &quit.message {
        println!("{message}");
    }
    if quit.failed {
        return Err(WorkerError::new(
            "sandbox_setup_failed",
            "The wizard ended with an error (see above)",
        ));
    }
    Ok(())
}

pub async fn run_setup(
    workspace: Option<PathBuf>,
    full_toolchain: bool,
    network: Option<NetworkChoice>,
) -> Result<()> {
    finish(
        run(
            SetupWizard::new(workspace).with_network(network),
            Arc::new(SystemEnv { full_toolchain }),
        )
        .await?,
    )
}

pub async fn run_remove(
    runtime: Option<PathBuf>,
    workspace_choice: Option<bool>,
    keep_unrestorable_attachments: bool,
) -> Result<()> {
    let (mut plan, provisioner) = load_remove_plan(false, runtime)?;
    plan.keep_unrestorable_attachments = keep_unrestorable_attachments;
    crate::cli_sandbox_setup::windows::refuse_while_run_active(&plan)?;
    if !provisioner.is_file() {
        return Err(WorkerError::new(
            "sandbox_toolchain_missing",
            format!("{} was not found next to ww.exe.", provisioner.display()),
        ));
    }
    finish(
        run(
            RemoveWizard::new(plan, provisioner).with_workspace_choice(workspace_choice),
            Arc::new(SystemEnv {
                full_toolchain: false,
            }),
        )
        .await?,
    )
}

/// `ww sandbox attach|detach` at a terminal: the folder is checked and counted first (plain
/// progress text, no administrator rights), then the wizard shows the review.
pub async fn run_folder(attach: bool, folder: PathBuf, deny_file: Option<PathBuf>) -> Result<()> {
    let plan = tokio::task::spawn_blocking(move || {
        if attach {
            let result = load_attach_plan(&folder, deny_file, &mut |n| {
                print!("\r  Counting... {n} objects");
                let _ = std::io::Write::flush(&mut std::io::stdout());
            });
            print!("\r{:40}\r", "");
            result
        } else {
            load_detach_plan(&folder)
        }
    })
    .await
    .map_err(|e| WorkerError::new("internal", e.to_string()))??;
    crate::cli_sandbox_setup::windows::refuse_folder_while_run_active(&plan)?;
    finish(
        run(
            FolderWizard::new(plan),
            Arc::new(SystemEnv {
                full_toolchain: false,
            }),
        )
        .await?,
    )
}

pub async fn run_status() -> Result<()> {
    finish(
        run(
            StatusView::new(),
            Arc::new(SystemEnv {
                full_toolchain: false,
            }),
        )
        .await?,
    )
}

/// Entry from the main TUI (Sandbox tab): runs the wizard and returns a one-line result for
/// the status bar. The caller has already left the main screen.
pub async fn run_from_tui(setup: bool) -> String {
    let result = if setup {
        match ensure_not_provisioned() {
            Ok(()) => {
                run(
                    SetupWizard::new(None),
                    Arc::new(SystemEnv {
                        full_toolchain: false,
                    }),
                )
                .await
            }
            Err(error) => return werk_worker::error_guide::render_error(&error),
        }
    } else {
        match load_remove_plan(false, None) {
            Ok((plan, provisioner)) => {
                if let Err(error) =
                    crate::cli_sandbox_setup::windows::refuse_while_run_active(&plan)
                {
                    return werk_worker::error_guide::render_error(&error);
                }
                run(
                    RemoveWizard::new(plan, provisioner),
                    Arc::new(SystemEnv {
                        full_toolchain: false,
                    }),
                )
                .await
            }
            Err(error) => return werk_worker::error_guide::render_error(&error),
        }
    };
    match result {
        Ok(quit) => quit
            .message
            .map(|m| m.lines().next().unwrap_or_default().to_owned())
            .unwrap_or_else(|| "Sandbox wizard closed.".into()),
        Err(error) => werk_worker::error_guide::render_error(&error),
    }
}

#[cfg(test)]
#[path = "cli_sandbox_tui_tests.rs"]
mod tests;
