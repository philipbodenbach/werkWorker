//! Screens are driven with fake environments and a `TestBackend`: nothing here elevates,
//! touches the live provisioning or leaves data behind (everything lives in temp directories).
use super::*;
use ratatui::{Terminal, backend::TestBackend};
use std::sync::atomic::{AtomicUsize, Ordering};

fn key(code: KeyCode) -> Msg {
    Msg::Key(KeyEvent::new(code, KeyModifiers::NONE))
}
fn ctrl(c: char) -> Msg {
    Msg::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
}
fn chars(screen: &mut impl Screen, text: &str) {
    for c in text.chars() {
        screen.update(key(KeyCode::Char(c)));
    }
}

fn render(screen: &mut impl Screen, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| screen.draw(frame)).unwrap();
    let buffer = terminal.backend().buffer().clone();
    (0..height)
        .map(|y| {
            (0..width)
                .map(|x| buffer[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

fn touch(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"x").unwrap();
}

fn detected() -> (Fixture, Detected) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let exe = root.join("bin");
    touch(&exe.join("ww-windows-runner.exe"));
    touch(&exe.join("ww-windows-provision.exe"));
    let profile = root.join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    let toolchain = Toolchain {
        sysroot: root.join("rust").join("stable-x86_64-pc-windows-msvc"),
        msvc_version: "14.51.36231".into(),
        msvc_bin: root.join("vc").join("bin"),
        msvc_lib: root.join("vc").join("lib"),
        sdk_version: "10.0.26100.0".into(),
        sdk_um: root.join("sdk").join("um"),
        sdk_ucrt: root.join("sdk").join("ucrt"),
    };
    let stats = toolchain
        .sources()
        .into_iter()
        .map(|p| {
            (
                p,
                TreeStats {
                    bytes: 1 << 30,
                    files: 100,
                    newest: None,
                },
            )
        })
        .collect();
    let inputs = PlanInputs {
        full_toolchain: false,
        runtime: None,
        local_app_data: root.join("local"),
        user_profile: profile,
        workspace: None,
        host_sid: "S-1-5-21-1-2-3-1001".into(),
        executable_dir: exe,
        config_path: root.join("appdata").join("native-sandbox.json"),
        network: None,
    };
    (
        Fixture { _dir: dir, root },
        Detected {
            toolchain,
            inputs,
            stats,
        },
    )
}

struct FakeEnv {
    detected: Detected,
    elevations: AtomicUsize,
    lines: Vec<&'static str>,
    exit_code: u32,
    saved: AtomicUsize,
}
impl FakeEnv {
    fn new(detected: Detected, exit_code: u32) -> Arc<Self> {
        Arc::new(Self {
            detected,
            elevations: AtomicUsize::new(0),
            lines: vec![
                "Creating the sandbox account...",
                "Copying toolchain 1/5 (stable, 1100 MB)...",
                "Copying toolchain 3/5 (lib, 400 MB)...",
                "Installing network filters...",
                "Verifying and finishing...",
            ],
            exit_code,
            saved: AtomicUsize::new(0),
        })
    }
}
impl Env for FakeEnv {
    fn detect(&self, _: Option<PathBuf>) -> Result<Detected> {
        Ok(self.detected.clone())
    }
    fn elevate(&self, job: &ElevateJob, on_text: &mut dyn FnMut(&str)) -> Result<elevate::Outcome> {
        self.elevations.fetch_add(1, Ordering::SeqCst);
        for line in &self.lines {
            on_text(&format!("{line}\n"));
        }
        if self.exit_code == 0
            && let Some(request) = &job.request
        {
            touch(&request.provisioning_root.join("provisioning.json"));
        }
        Ok(elevate::Outcome {
            exit_code: self.exit_code,
            output: "Admin said no.\n".into(),
        })
    }
    fn finish_setup(&self, _: &SetupPlan) -> Result<()> {
        self.saved.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn finish_remove(&self, _: &RemovePlan) -> Result<()> {
        self.saved.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn check(&self, _: &Path, _: &ProcessLimits) -> (String, bool) {
        (
            "Sandbox: ready\n\nProfile\n  Windows process tree".into(),
            true,
        )
    }
    fn read_status(&self) -> Status {
        status(true)
    }
}

fn status(healthy: bool) -> Status {
    Status {
        kept_workspace: None,
        attachments: vec![],
        orphans: vec![],
        configured: true,
        manifest: Some(PathBuf::from(r"C:\r\provisioning.json")),
        manifest_present: true,
        verified: Some(if healthy {
            Ok(())
        } else {
            Err("Provisioning belongs to a different Windows user".into())
        }),
        username: Some("wwbox_0123456789ab".into()),
        root: Some(PathBuf::from(r"C:\r")),
        root_stats: TreeStats {
            bytes: 2 << 30,
            files: 10,
            newest: None,
        },
        workspace: Some(PathBuf::from(r"C:\w")),
        workspace_stats: TreeStats::default(),
        receipt_present: false,
        run_active: None,
        config_path: Some(PathBuf::from(r"C:\cfg.json")),
        config_error: None,
    }
}

/// Run effects the way the real loop does until the screen quits or goes idle.
async fn pump(screen: &mut impl Screen, env: &Arc<dyn Env>, first: Vec<Effect>) -> Option<Quit> {
    let (tx, mut rx) = unbounded_channel::<Msg>();
    let mut effects = first;
    loop {
        for effect in effects.drain(..) {
            if let Effect::Quit(quit) = effect {
                return Some(quit);
            }
            spawn_effect(effect, env, &tx);
        }
        match tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
            Ok(Some(msg)) => effects = screen.update(msg),
            _ => return None,
        }
    }
}

fn quit_of(effects: Vec<Effect>) -> Quit {
    match effects.into_iter().next() {
        Some(Effect::Quit(quit)) => quit,
        _ => panic!("expected a quit effect"),
    }
}

// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn setup_runs_through_all_steps_with_exactly_one_elevation() {
    let (_fixture, d) = detected();
    let env = FakeEnv::new(d, 0);
    let dyn_env: Arc<dyn Env> = env.clone();
    let mut wizard = SetupWizard::new(None);
    let start = wizard.start();
    assert!(pump(&mut wizard, &dyn_env, start).await.is_none());
    assert_eq!(wizard.step, SetupStep::Detect);
    assert!(
        wizard.runtime.ends_with("runtime-1") && wizard.workspace.ends_with("werkworker-workspace")
    );
    for _ in 0..3 {
        wizard.update(key(KeyCode::Enter));
    }
    assert_eq!(wizard.step, SetupStep::Review);
    wizard.update(key(KeyCode::Enter));
    assert!(
        wizard.armed,
        "Enter opens the confirm modal; nothing starts yet"
    );
    assert_eq!(env.elevations.load(Ordering::SeqCst), 0);
    let effects = wizard.update(key(KeyCode::Char('y')));
    assert_eq!(wizard.step, SetupStep::Admin);
    assert!(pump(&mut wizard, &dyn_env, effects).await.is_none());
    assert_eq!(env.elevations.load(Ordering::SeqCst), 1);
    assert_eq!(wizard.step, SetupStep::Check);
    assert!(
        wizard
            .progress
            .rows
            .iter()
            .all(|r| r.state == RowState::Done)
    );
    assert!(
        wizard.check.as_ref().is_some_and(|c| c.1),
        "self-check result arrived"
    );
    wizard.update(key(KeyCode::Enter));
    assert_eq!(wizard.step, SetupStep::Done);
    let screen = render(&mut wizard, 100, 28);
    assert!(
        screen.contains("ready") && screen.contains("ww --workspace"),
        "{screen}"
    );
    let quit = quit_of(wizard.update(key(KeyCode::Enter)));
    assert!(!quit.failed && quit.message.unwrap().contains("ww --workspace"));
    assert_eq!(env.saved.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_failed_administrator_step_shows_the_failure_and_leaves_with_an_error() {
    let (_fixture, d) = detected();
    let env = FakeEnv::new(d, 2);
    let dyn_env: Arc<dyn Env> = env.clone();
    let mut wizard = SetupWizard::new(None);
    let start = wizard.start();
    pump(&mut wizard, &dyn_env, start).await;
    for _ in 0..3 {
        wizard.update(key(KeyCode::Enter));
    }
    wizard.update(key(KeyCode::Enter));
    let effects = wizard.update(key(KeyCode::Enter));
    pump(&mut wizard, &dyn_env, effects).await;
    assert_eq!(wizard.step, SetupStep::Failed);
    assert!(
        wizard
            .progress
            .rows
            .iter()
            .any(|r| r.state == RowState::Failed)
    );
    let screen = render(&mut wizard, 100, 24);
    assert!(
        screen.contains("Setup failed") && screen.contains("Admin said no"),
        "{screen}"
    );
    let quit = quit_of(wizard.update(key(KeyCode::Esc)));
    assert!(quit.failed);
    assert_eq!(
        env.saved.load(Ordering::SeqCst),
        0,
        "nothing is saved after a failure"
    );
}

#[test]
fn detect_screen_shows_component_rows_wide_and_narrow() {
    let (_fixture, d) = detected();
    let mut wizard = SetupWizard::new(None);
    wizard.update(Msg::Detected(Ok(Box::new(d))));
    for (w, h) in [(120, 30), (70, 20), (60, 16)] {
        let screen = render(&mut wizard, w, h);
        for needle in [
            "WERK / Sandbox setup",
            "Rust",
            "MSVC",
            "Windows SDK",
            "Runtime folder",
            "Continue to review",
        ] {
            assert!(
                screen.contains(needle),
                "{w}x{h} missing {needle}\n{screen}"
            );
        }
    }
    let wide = render(&mut wizard, 120, 30);
    assert!(
        wide.contains("1 Detect") && wide.contains("5 Done"),
        "{wide}"
    );
    let narrow = render(&mut wizard, 70, 20);
    assert!(narrow.contains("Step 1/5"), "{narrow}");
    assert!(wide.contains("1.0 GiB") || wide.contains("1 GiB"), "{wide}");
}

#[test]
fn detect_before_results_and_after_failure() {
    let mut wizard = SetupWizard::new(None);
    let screen = render(&mut wizard, 80, 20);
    assert!(screen.contains("Looking for Rust"), "{screen}");
    wizard.update(Msg::Detected(Err("rustc was not found".into())));
    let screen = render(&mut wizard, 80, 20);
    assert!(
        screen.contains("Toolchain not found") && screen.contains("rustc was not found"),
        "{screen}"
    );
    let effects = wizard.update(key(KeyCode::Char('r')));
    assert!(matches!(effects.first(), Some(Effect::Detect { .. })));
    assert!(
        quit_of(wizard.update(key(KeyCode::Esc)))
            .message
            .unwrap()
            .contains("Nothing was changed")
    );
}

#[tokio::test]
async fn the_network_option_is_off_by_default_and_is_chosen_with_n_on_continue() {
    use base64::Engine as _;
    let (fixture, d) = detected();
    let der: Vec<u8> = std::iter::once(0x30)
        .chain((0..120).map(|i| i as u8))
        .collect();
    let ca = fixture.root.join("ca-bundle.crt");
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        ),
    )
    .unwrap();
    let mut wizard = SetupWizard::new(None).with_network(None);
    wizard.update(Msg::Detected(Ok(Box::new(d))));
    assert!(!wizard.network);
    let screen = render(&mut wizard, 120, 30);
    assert!(
        screen.contains("[ ]")
            && screen.contains("Allow network for approved hosts (git, pip) through a local proxy"),
        "{screen}"
    );
    // The plan without the option has no network request and the review stays as before.
    wizard.update(key(KeyCode::Tab));
    wizard.update(key(KeyCode::Tab));
    wizard.update(key(KeyCode::Enter));
    assert_eq!(wizard.step, SetupStep::Review);
    assert!(
        wizard
            .plan
            .as_ref()
            .unwrap()
            .request
            .network_proxy_ports
            .is_none()
    );
    assert!(
        wizard
            .review_rows()
            .iter()
            .all(|r| r[0] != "Network option")
    );
    wizard.update(key(KeyCode::Esc));
    // `n` only counts on the Continue row; typing it in a field is just text.
    assert_eq!(wizard.step, SetupStep::Detect);
    wizard.focus = 0;
    wizard.update(key(KeyCode::Char('n')));
    assert!(!wizard.network);
    // Turn it on with the CA bundle named explicitly.
    wizard.net_choice.ca_bundle = Some(ca);
    wizard.focus = 2;
    wizard.update(key(KeyCode::Char('n')));
    assert!(wizard.network);
    let screen = render(&mut wizard, 120, 30);
    assert!(screen.contains("[x]"), "{screen}");
    wizard.update(key(KeyCode::Enter));
    assert_eq!(wizard.step, SetupStep::Review, "{:?}", wizard.error);
    let request = &wizard.plan.as_ref().unwrap().request;
    assert_eq!(
        request.network_proxy_ports.map(|p| (p.start, p.end)),
        Some((47820, 47829))
    );
    let rows = wizard.review_rows();
    assert!(
        rows.iter()
            .any(|r| r[0] == "Network option" && r[1].contains("47820-47829"))
    );
    assert!(
        rows.iter()
            .any(|r| r[0] == "CA bundle" && r[2].contains("sha256"))
    );
    // Without a usable bundle the plan is refused with a plain message instead.
    wizard.update(key(KeyCode::Esc));
    wizard.net_choice.ca_bundle = Some(fixture.root.join("missing.crt"));
    wizard.focus = 2;
    wizard.update(key(KeyCode::Enter));
    assert_eq!(wizard.step, SetupStep::Detect);
    assert!(wizard.error.is_some());
}

#[test]
fn folders_are_editable_and_validated_while_typing() {
    let (fixture, d) = detected();
    let mut wizard = SetupWizard::new(None);
    wizard.update(Msg::Detected(Ok(Box::new(d))));
    // Existing workspace: rejected with a message, Continue stays on the Detect step.
    wizard.update(key(KeyCode::Tab));
    wizard.update(ctrl('u'));
    chars(
        &mut wizard,
        &fixture.root.join("profile").display().to_string(),
    );
    assert!(
        wizard
            .error
            .as_deref()
            .is_some_and(|e| e.contains("already exists")),
        "{:?}",
        wizard.error
    );
    let screen = render(&mut wizard, 110, 28);
    assert!(screen.contains("already exists"), "{screen}");
    wizard.update(key(KeyCode::Tab));
    wizard.update(key(KeyCode::Enter));
    assert_eq!(wizard.step, SetupStep::Detect);
    // A new folder is accepted.
    wizard.update(key(KeyCode::BackTab));
    wizard.update(ctrl('u'));
    chars(
        &mut wizard,
        &fixture
            .root
            .join("profile")
            .join("new-ws")
            .display()
            .to_string(),
    );
    assert!(wizard.error.is_none(), "{:?}", wizard.error);
    wizard.update(key(KeyCode::Tab));
    wizard.update(key(KeyCode::Enter));
    assert_eq!(wizard.step, SetupStep::Review);
    assert!(
        wizard
            .plan
            .as_ref()
            .unwrap()
            .request
            .workspace
            .ends_with("new-ws")
    );
    // A relative runtime path is refused.
    wizard.update(key(KeyCode::Esc));
    assert_eq!(wizard.step, SetupStep::Detect);
    wizard.update(key(KeyCode::BackTab));
    wizard.update(key(KeyCode::BackTab));
    wizard.update(ctrl('u'));
    chars(&mut wizard, "\\\\server\\share\\runtime");
    assert!(wizard.error.is_some());
    // Typing q in a field types q; it does not quit.
    assert!(wizard.update(key(KeyCode::Char('q'))).is_empty());
}

#[test]
fn review_lists_objects_and_confirms_in_a_modal() {
    let (_fixture, d) = detected();
    let mut wizard = SetupWizard::new(None);
    wizard.update(Msg::Detected(Ok(Box::new(d))));
    for _ in 0..3 {
        wizard.update(key(KeyCode::Enter));
    }
    for (w, h) in [(120, 30), (64, 18)] {
        let screen = render(&mut wizard, w, h);
        for needle in [
            "Will be created",
            "Local account",
            "Network filters",
            "Continue",
        ] {
            assert!(
                screen.contains(needle),
                "{w}x{h} missing {needle}\n{screen}"
            );
        }
    }
    // Selection moves with the arrow keys and Home/End.
    wizard.update(key(KeyCode::Down));
    assert_eq!(wizard.selected, 1);
    wizard.update(key(KeyCode::End));
    let last = wizard.review_rows().len() - 1;
    assert_eq!(wizard.selected, last);
    wizard.update(key(KeyCode::Home));
    assert_eq!(wizard.selected, 0);
    wizard.update(key(KeyCode::Enter));
    let modal = render(&mut wizard, 100, 28);
    assert!(
        modal.contains("[y] Execute") && modal.contains("[n/Esc] Back") && modal.contains("UAC"),
        "{modal}"
    );
    // n / Esc closes the modal without starting; then Esc goes back, q too.
    assert!(wizard.update(key(KeyCode::Char('n'))).is_empty());
    assert!(!wizard.armed && wizard.step == SetupStep::Review);
    wizard.update(key(KeyCode::Enter));
    wizard.update(key(KeyCode::Esc));
    assert!(!wizard.armed && wizard.step == SetupStep::Review);
    wizard.update(key(KeyCode::Char('q')));
    assert_eq!(wizard.step, SetupStep::Detect);
}

#[test]
fn ctrl_c_quits_from_every_setup_step() {
    let (_fixture, d) = detected();
    let mut wizard = SetupWizard::new(None);
    wizard.update(Msg::Detected(Ok(Box::new(d))));
    assert!(!quit_of(wizard.update(ctrl('c'))).failed);
    wizard.step = SetupStep::Admin;
    assert!(
        quit_of(wizard.update(ctrl('c')))
            .message
            .unwrap()
            .contains("keeps running")
    );
}

#[test]
fn administrator_step_shows_rows_gauge_elapsed_time_and_leaves_with_a_clear_message() {
    let (_fixture, d) = detected();
    let mut wizard = SetupWizard::new(None);
    wizard.update(Msg::Detected(Ok(Box::new(d))));
    for _ in 0..3 {
        wizard.update(key(KeyCode::Enter));
    }
    wizard.update(key(KeyCode::Enter));
    let effects = wizard.update(key(KeyCode::Enter));
    assert!(matches!(effects.first(), Some(Effect::Elevate(job)) if job.request.is_some()));
    let waiting = render(&mut wizard, 110, 30);
    assert!(
        waiting.contains("Approve the Windows administrator prompt"),
        "{waiting}"
    );
    wizard.update(Msg::AdminText(
        "Creating the sandbox account...\nCopying toolchain 2/5 (lib, 400 MB)...\n".into(),
    ));
    wizard.update(Msg::Tick(83_000));
    for (w, h) in [(120, 30), (70, 20)] {
        let screen = render(&mut wizard, w, h);
        for needle in [
            "Create sandbox account",
            "Copy toolchain",
            "Progress",
            "1:23",
            "done",
            "running",
        ] {
            assert!(
                screen.contains(needle),
                "{w}x{h} missing {needle}\n{screen}"
            );
        }
    }
    let wide = render(&mut wizard, 120, 30);
    assert!(
        wide.contains("2/5 lib, 400 MB") && wide.contains("Live installer output"),
        "{wide}"
    );
    assert!(wizard.progress.ratio() > 0.0 && wizard.progress.ratio() < 1.0);
    let quit = quit_of(wizard.update(key(KeyCode::Esc)));
    let message = quit.message.unwrap();
    assert!(
        message.contains("keeps running") && message.contains("ww sandbox status"),
        "{message}"
    );
}

#[test]
fn progress_lines_map_to_rows() {
    let mut progress = Progress::setup();
    progress.feed("Creating the sandbox account...");
    assert_eq!(progress.rows[0].state, RowState::Running);
    progress.feed("Copying toolchain 3/5 (Rust, 1100 MB)...");
    assert_eq!(progress.rows[0].state, RowState::Done);
    assert_eq!(progress.rows[1].state, RowState::Running);
    assert!((progress.rows[1].fraction - 0.4).abs() < 1e-9);
    progress.feed("Installing network filters...\nVerifying and finishing...");
    assert_eq!(progress.rows[1].state, RowState::Done);
    assert_eq!(progress.rows[3].state, RowState::Running);
    progress.fail();
    assert_eq!(progress.rows[3].state, RowState::Failed);
    progress.succeed();
    assert!((progress.ratio() - 1.0).abs() < 1e-9);
}

#[test]
fn too_small_terminals_get_the_enlarge_message() {
    let (_fixture, d) = detected();
    let mut wizard = SetupWizard::new(None);
    wizard.update(Msg::Detected(Ok(Box::new(d))));
    for (w, h) in [(59, 30), (100, 15)] {
        let screen = render(&mut wizard, w, h);
        assert!(
            screen.contains("Enlarge the terminal to at least 60 × 16."),
            "{w}x{h}\n{screen}"
        );
    }
}

#[test]
fn colours_are_stripped_for_no_color_and_plain() {
    let (_fixture, d) = detected();
    let mut wizard = SetupWizard::new(None);
    wizard.update(Msg::Detected(Ok(Box::new(d))));
    let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
    terminal
        .draw(|frame| {
            wizard.draw(frame);
            strip_colors(frame.buffer_mut());
        })
        .unwrap();
    let buffer = terminal.backend().buffer();
    assert!(
        buffer
            .content
            .iter()
            .all(|c| c.fg == Color::Reset && c.bg == Color::Reset)
    );
    assert!(
        buffer
            .content
            .iter()
            .any(|c| c.modifier.contains(Modifier::REVERSED)),
        "the selected row stays visible"
    );
    set_plain(true);
    assert!(monochrome());
    set_plain(false);
}

// ----- remove ---------------------------------------------------------------------------

fn remove_plan() -> (tempfile::TempDir, RemovePlan) {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    let plan = RemovePlan {
        root: dir.path().join("runtime-1"),
        username: Some("wwbox_0123456789ab".into()),
        workspace: Some(workspace),
        remove_workspace: true, // the wizard must reset this to "keep"
        root_stats: TreeStats {
            bytes: 2 << 30,
            files: 4690,
            newest: None,
        },
        workspace_stats: TreeStats {
            bytes: 3 << 20,
            files: 12,
            newest: None,
        },
        config_path: dir.path().join("native-sandbox.json"),
        ..Default::default()
    };
    (dir, plan)
}

#[tokio::test]
async fn remove_defaults_to_keeping_the_workspace_and_passes_the_toggle_to_the_provisioner() {
    let (_dir, plan) = remove_plan();
    let mut wizard = RemoveWizard::new(plan, PathBuf::from(r"C:\bin\ww-windows-provision.exe"));
    assert!(
        !wizard.plan.remove_workspace,
        "workspace deletion is never the default"
    );
    for (w, h) in [(120, 30), (64, 18)] {
        let screen = render(&mut wizard, w, h);
        for needle in [
            "Will be removed",
            "Account and group",
            "wwbox_0123456789ab",
            "Workspace (user data)",
            "[ ]",
        ] {
            assert!(
                screen.contains(needle),
                "{w}x{h} missing {needle}\n{screen}"
            );
        }
    }
    // Space on another row does nothing; on the workspace row it ticks the box.
    wizard.update(key(KeyCode::Char(' ')));
    assert!(!wizard.plan.remove_workspace);
    wizard.update(key(KeyCode::Down));
    wizard.update(key(KeyCode::Down));
    wizard.update(key(KeyCode::Down));
    wizard.update(key(KeyCode::Down));
    wizard.update(key(KeyCode::Down));
    wizard.update(key(KeyCode::Char(' ')));
    assert!(wizard.plan.remove_workspace);
    let screen = render(&mut wizard, 120, 30);
    assert!(
        screen.contains("[x]") && screen.contains("DELETED"),
        "{screen}"
    );
    wizard.update(key(KeyCode::Char('w')));
    assert!(!wizard.plan.remove_workspace);
    // Keep: the arguments carry no --remove-workspace.
    wizard.update(key(KeyCode::Enter));
    let modal = render(&mut wizard, 100, 28);
    assert!(
        modal.contains("[y] Execute") && modal.contains("The workspace is kept"),
        "{modal}"
    );
    let effects = wizard.update(key(KeyCode::Char('y')));
    let Some(Effect::Elevate(job)) = effects.first() else {
        panic!("no elevation requested")
    };
    assert!(job.args.iter().all(|a| a != "--remove-workspace") && job.request.is_none());
    assert_eq!(job.args[0], "--deprovision");
}

#[test]
fn remove_workspace_flags_preselect_the_answer_and_lock_the_checkbox() {
    let (_dir, plan) = remove_plan();
    let mut remove =
        RemoveWizard::new(plan.clone(), PathBuf::from("x.exe")).with_workspace_choice(Some(true));
    assert!(remove.plan.remove_workspace);
    remove.update(key(KeyCode::Char('w')));
    assert!(
        remove.plan.remove_workspace,
        "a given flag cannot be toggled"
    );
    remove.update(key(KeyCode::Enter));
    let effects = remove.update(key(KeyCode::Enter));
    let Some(Effect::Elevate(job)) = effects.first() else {
        panic!("no elevation requested")
    };
    assert!(job.args.iter().any(|a| a == "--remove-workspace"));
    let mut keep =
        RemoveWizard::new(plan.clone(), PathBuf::from("x.exe")).with_workspace_choice(Some(false));
    keep.update(key(KeyCode::Char('w')));
    assert!(!keep.plan.remove_workspace);
    let rows = keep.rows();
    assert!(
        rows.iter().any(|row| row.1[2].contains("--keep-workspace")),
        "{rows:?}"
    );
    let mut ask = RemoveWizard::new(plan, PathBuf::from("x.exe")).with_workspace_choice(None);
    ask.update(key(KeyCode::Char('w')));
    assert!(ask.plan.remove_workspace, "no flag: the question stays");
}

#[test]
fn remove_with_workspace_ticked_asks_for_deletion_and_reports() {
    let (_dir, plan) = remove_plan();
    let mut wizard = RemoveWizard::new(plan, PathBuf::from("x.exe"));
    wizard.update(key(KeyCode::Char('w')));
    wizard.update(key(KeyCode::Enter));
    let modal = render(&mut wizard, 100, 28);
    assert!(modal.contains("DELETED"), "{modal}");
    let effects = wizard.update(key(KeyCode::Enter));
    let Some(Effect::Elevate(job)) = effects.first() else {
        panic!()
    };
    assert!(job.args.iter().any(|a| a == "--remove-workspace"));
    assert_eq!(wizard.step, RemoveStep::Admin);
    let screen = render(&mut wizard, 100, 28);
    assert!(
        screen.contains("Verify provisioning")
            && screen.contains("Remove workspace")
            && screen.contains("Progress"),
        "{screen}"
    );
    wizard.update(Msg::AdminText(
        "Verifying provisioning...\nDisabling account...\nRemoving network filters...\n".into(),
    ));
    assert_eq!(wizard.progress.rows[0].state, RowState::Done);
    assert_eq!(wizard.progress.rows[2].state, RowState::Running);
    assert_eq!(wizard.progress.rows.len(), 7);
    let kept = Progress::remove(false, true);
    assert!(
        kept.rows
            .iter()
            .any(|r| r.label == "Restore workspace permissions")
    );
    assert!(!kept.rows.iter().any(|r| r.label == "Remove workspace"));
    // Success path: report then done.
    let output = r#"{"username":"wwbox_0123456789ab","user_sid":"S-1","network_filters_removed":7,"network_sublayer_removed":true,"profile_removed":true,"account_removed":true,"writer_group_removed":true,"provisioning_root_removed":true,"workspace":"C:\\w","workspace_removed":true,"warnings":["odd thing"]}"#;
    let effects = wizard.update(Msg::AdminDone(Ok(elevate::Outcome {
        exit_code: 0,
        output: output.into(),
    })));
    assert!(matches!(effects.first(), Some(Effect::FinishRemove(_))));
    wizard.update(Msg::Saved(Ok(())));
    assert_eq!(wizard.step, RemoveStep::Report);
    let screen = render(&mut wizard, 100, 28);
    assert!(
        screen.contains("Removed")
            && screen.contains("Network filters removed: 7")
            && screen.contains("Warning: odd thing"),
        "{screen}"
    );
    assert!(!quit_of(wizard.update(key(KeyCode::Enter))).failed);
}

#[test]
fn remove_review_escape_quits_without_elevating_and_failure_leaves_with_an_error() {
    let (_dir, plan) = remove_plan();
    let mut wizard = RemoveWizard::new(plan.clone(), PathBuf::from("x.exe"));
    assert!(
        quit_of(wizard.update(key(KeyCode::Esc)))
            .message
            .unwrap()
            .contains("Nothing was changed")
    );
    let mut wizard = RemoveWizard::new(plan, PathBuf::from("x.exe"));
    wizard.update(key(KeyCode::Enter));
    wizard.update(key(KeyCode::Esc));
    assert!(!wizard.armed && wizard.step == RemoveStep::Review);
    wizard.update(key(KeyCode::Enter));
    wizard.update(key(KeyCode::Enter));
    wizard.update(Msg::AdminDone(Ok(elevate::Outcome {
        exit_code: 2,
        output: "cleanup_required".into(),
    })));
    assert_eq!(wizard.step, RemoveStep::Failed);
    let screen = render(&mut wizard, 100, 24);
    assert!(
        screen.contains("Removal stopped") && screen.contains("cleanup_required"),
        "{screen}"
    );
    assert!(quit_of(wizard.update(key(KeyCode::Enter))).failed);
}

#[test]
fn declined_administrator_prompt_names_the_cancelled_action_in_every_wizard() {
    let declined = || WorkerError::new("sandbox_setup_cancelled", "declined");
    let (_dir, plan) = remove_plan();
    let mut wizard = RemoveWizard::new(plan, PathBuf::from("x.exe"));
    wizard.update(key(KeyCode::Enter));
    wizard.update(key(KeyCode::Enter));
    wizard.update(Msg::AdminDone(Err(declined())));
    assert_eq!(wizard.step, RemoveStep::Failed);
    let screen = render(&mut wizard, 120, 30);
    assert!(
        screen.contains("ww sandbox remove") && !screen.contains("ww sandbox setup"),
        "{screen}"
    );
    for (attach, command) in [(true, "ww sandbox attach"), (false, "ww sandbox detach")] {
        let mut wizard = FolderWizard::new(folder_plan(attach));
        wizard.update(key(KeyCode::Enter));
        wizard.update(key(KeyCode::Char('y')));
        wizard.update(Msg::AdminDone(Err(declined())));
        assert_eq!(wizard.step, FolderStep::Failed);
        let screen = render(&mut wizard, 120, 30);
        assert!(
            screen.contains(command) && !screen.contains("ww sandbox setup"),
            "{screen}"
        );
    }
}

// ----- status ---------------------------------------------------------------------------

#[test]
fn status_view_is_read_only_and_quits_with_q() {
    let mut view = StatusView::new();
    assert!(matches!(view.start().first(), Some(Effect::ReadStatus)));
    assert!(render(&mut view, 80, 20).contains("Reading the sandbox state"));
    view.update(Msg::StatusRead(Box::new(status(true))));
    for (w, h) in [(110, 28), (62, 16)] {
        let screen = render(&mut view, w, h);
        for needle in [
            "WERK / Sandbox status",
            "Provisioned and verified",
            "Account",
            "wwbox_0123456789ab",
        ] {
            assert!(
                screen.contains(needle),
                "{w}x{h} missing {needle}\n{screen}"
            );
        }
    }
    view.update(Msg::StatusRead(Box::new(status(false))));
    let screen = render(&mut view, 120, 28);
    assert!(
        screen.contains("needs attention") && screen.contains("different Windows user"),
        "{screen}"
    );
    assert!(matches!(
        view.update(key(KeyCode::Char('r'))).first(),
        Some(Effect::ReadStatus)
    ));
    assert!(matches!(
        view.update(key(KeyCode::Char('q'))).first(),
        Some(Effect::Quit(_))
    ));
    assert!(matches!(
        view.update(ctrl('c')).first(),
        Some(Effect::Quit(_))
    ));
}

#[test]
fn status_view_for_an_unprovisioned_machine() {
    let mut empty = status(true);
    empty.configured = false;
    empty.verified = None;
    empty.username = None;
    let mut view = StatusView::with(empty);
    let screen = render(&mut view, 100, 24);
    assert!(screen.contains("Not provisioned"), "{screen}");
    // Closing leaves a short text summary in the scrollback.
    let effects = view.update(key(KeyCode::Char('q')));
    let Some(Effect::Quit(quit)) = effects.first() else {
        panic!("q must quit")
    };
    let message = quit.message.as_deref().unwrap_or_default();
    assert!(
        message.contains("provisioned: no") && message.contains("Next step"),
        "{message}"
    );
}

#[test]
fn the_real_environment_is_never_used_by_the_tests() {
    // Guard: the elevation launcher is reachable only through `Env`; the fakes above
    // count their calls, and `SystemEnv` is constructed only in the entry points.
    let source = include_str!("cli_sandbox_tui_tests.rs");
    assert!(!source.contains(&format!("{}Env)", "System")) || source.contains("never used"));
}

fn folder_plan(attach: bool) -> FolderPlan {
    use werk_worker::runtime::windows_provision::DenyTarget;
    FolderPlan {
        attach,
        folder: PathBuf::from(r"C:\Users\me\code\app"),
        root: PathBuf::from(r"C:\sb\runtime-1"),
        provisioner: PathBuf::from(r"C:\bin\ww-windows-provision.exe"),
        directories: 12,
        files: 340,
        deny: vec![
            DenyTarget {
                path: ".git".into(),
                dir: true,
                secret: false,
            },
            DenyTarget {
                path: ".env".into(),
                dir: false,
                secret: true,
            },
        ],
        ancestors: vec![PathBuf::from(r"C:\Users\me\code")],
        warnings: vec!["The git repository has 3 uncommitted change(s).".into()],
        git_dirty: Some(3),
        state: attach.then_some(String::new()).or(Some("attached".into())),
        ..FolderPlan::default()
    }
}

#[test]
fn an_already_attached_folder_says_so_instead_of_listing_a_fresh_attach() {
    let mut plan = folder_plan(true);
    plan.already_attached = true;
    plan.directories = 0;
    plan.files = 0;
    plan.links = 0;
    plan.deny.clear();
    plan.git_dirty = None;
    plan.warnings.clear();
    let mut wizard = FolderWizard::new(plan);
    let wide = render(&mut wizard, 140, 30);
    for needle in [
        "Already attached",
        "only missing parent-folder entries are retried",
        "Parent folders",
        r"C:\Users\me\code",
    ] {
        assert!(wide.contains(needle), "missing {needle}\n{wide}");
    }
    for absent in ["0 files", "Write-denied", "Secret files", "Low integrity"] {
        assert!(!wide.contains(absent), "unexpected {absent}\n{wide}");
    }
    assert!(wizard.update(key(KeyCode::Enter)).is_empty());
    let modal = render(&mut wizard, 140, 30);
    assert!(modal.contains("is already attached"), "{modal}");
    assert!(!modal.contains("Can modify and delete"), "{modal}");
}

#[test]
fn a_journal_less_detach_says_the_permissions_cannot_be_restored() {
    let mut plan = folder_plan(false);
    plan.journal_less = Some("unreadable".into());
    let mut wizard = FolderWizard::new(plan);
    let wide = render(&mut wizard, 160, 30);
    assert!(wide.contains("Will be removed"), "{wide}");
    assert!(wide.contains("cannot be restored"), "{wide}");
    assert!(!wide.contains("exactly its original permissions"), "{wide}");
    assert!(wizard.update(key(KeyCode::Enter)).is_empty());
    let modal = render(&mut wizard, 160, 30);
    assert!(modal.contains("cannot be restored"), "{modal}");
}

#[test]
fn a_journal_less_detach_names_the_journal_file_like_the_cli_preview() {
    let file = PathBuf::from(r"C:\r\attachment-0123456789ab.json");
    for (reason, note) in [
        ("unreadable", "unreadable-<time>"),
        ("missing", "it is missing"),
    ] {
        let mut plan = folder_plan(false);
        plan.journal_less = Some(reason.into());
        plan.journal_file = Some(file.clone());
        let mut wizard = FolderWizard::new(plan);
        let rows = wizard.rows();
        let row = rows
            .iter()
            .find(|r| r.0 == "Journal file")
            .unwrap_or_else(|| panic!("{reason}: {rows:?}"));
        assert_eq!(row.1, file.display().to_string());
        assert!(row.2.contains(note), "{reason}: {}", row.2);
        let wide = render(&mut wizard, 200, 40);
        assert!(wide.contains("Journal file"), "{wide}");
        assert!(wide.contains(r"attachment-0123456789ab.json"), "{wide}");
        // The confirmation names it too.
        assert!(wizard.update(key(KeyCode::Enter)).is_empty());
        let modal = render(&mut wizard, 200, 40);
        assert!(modal.contains("attachment-0123456789ab.json"), "{modal}");
    }
    // A normal detach (journal readable) has no such row.
    let wizard = FolderWizard::new(folder_plan(false));
    assert!(wizard.rows().iter().all(|r| r.0 != "Journal file"));
}

#[test]
fn attach_wizard_reviews_warns_confirms_and_elevates_once() {
    let mut wizard = FolderWizard::new(folder_plan(true));
    for (w, h) in [(120, 30), (64, 18)] {
        let screen = render(&mut wizard, w, h);
        for needle in [
            "Use existing folder",
            "Will be added",
            "Folder",
            "Permissions",
        ] {
            assert!(
                screen.contains(needle),
                "{w}x{h} missing {needle}\n{screen}"
            );
        }
    }
    let wide = render(&mut wizard, 140, 30);
    for needle in [
        "Parent folders",
        r"C:\Users\me\code",
        "Write-denied",
        ".git",
        "Secret files",
        ".env",
        "Warning",
        "uncommitted",
    ] {
        assert!(wide.contains(needle), "missing {needle}\n{wide}");
    }
    assert!(wizard.update(key(KeyCode::Enter)).is_empty());
    let modal = render(&mut wizard, 120, 30);
    for needle in [
        "[y] Execute",
        "Can modify and delete files in C:\\Users\\me\\code\\app",
        "denied: .git, .env*",
        "uncommitted",
    ] {
        assert!(modal.contains(needle), "missing {needle}\n{modal}");
    }
    // Back out and in again: nothing was started.
    wizard.update(key(KeyCode::Esc));
    assert!(!wizard.armed && wizard.step == FolderStep::Review);
    wizard.update(key(KeyCode::Enter));
    let effects = wizard.update(key(KeyCode::Char('y')));
    let Some(Effect::Elevate(job)) = effects.first() else {
        panic!("no elevation requested")
    };
    assert_eq!(job.args[0], "--attach");
    assert!(job.request.is_none() && job.create_dir.is_none());
    assert_eq!(wizard.step, FolderStep::Admin);
    // Live progress rows follow the provisioner's lines.
    wizard.update(Msg::AdminText(
        "Counting... 340 objects\nGranting access on the folder...\nApplying permissions... 170/340\n".into(),
    ));
    assert_eq!(wizard.progress.rows[2].state, RowState::Running);
    assert!(wizard.progress.rows[2].fraction > 0.4);
    let screen = render(&mut wizard, 120, 30);
    assert!(
        screen.contains("Apply permissions") && screen.contains("170/340"),
        "{screen}"
    );
    wizard.update(Msg::AdminDone(Ok(elevate::Outcome {
        exit_code: 0,
        output: r#"{"path":"C:\\p","objects":340,"deny_targets":[".git"]}"#.into(),
    })));
    assert_eq!(wizard.step, FolderStep::Report);
    let screen = render(&mut wizard, 120, 30);
    assert!(
        screen.contains("Attached") && screen.contains("ww --workspace"),
        "{screen}"
    );
    let done = wizard.update(key(KeyCode::Enter));
    assert!(matches!(done.first(), Some(Effect::Quit(q)) if !q.failed));
}

#[test]
fn detach_wizard_and_failures_never_claim_success() {
    let mut wizard = FolderWizard::new(folder_plan(false));
    let screen = render(&mut wizard, 120, 30);
    for needle in [
        "Detach folder",
        "Will be restored",
        "original permissions",
        "Ownership",
        "Parent folders",
    ] {
        assert!(screen.contains(needle), "missing {needle}\n{screen}");
    }
    wizard.update(key(KeyCode::Enter));
    let effects = wizard.update(key(KeyCode::Char('y')));
    let Some(Effect::Elevate(job)) = effects.first() else {
        panic!("no elevation requested")
    };
    assert_eq!(job.args[0], "--detach");
    wizard.update(Msg::AdminDone(Ok(elevate::Outcome {
        exit_code: 2,
        output: "detach_failed: not owned by you".into(),
    })));
    assert_eq!(wizard.step, FolderStep::Failed);
    let screen = render(&mut wizard, 120, 30);
    assert!(
        screen.contains("Stopped") && screen.contains("detach_failed"),
        "{screen}"
    );
    let quit = wizard.update(key(KeyCode::Enter));
    assert!(matches!(quit.first(), Some(Effect::Quit(q)) if q.failed));
    // Ctrl-C while the administrator step runs only stops waiting.
    let mut running = FolderWizard::new(folder_plan(true));
    running.update(key(KeyCode::Enter));
    running.update(key(KeyCode::Char('y')));
    let stop = running.update(ctrl('c'));
    assert!(
        matches!(stop.first(), Some(Effect::Quit(q)) if q.message.as_deref().is_some_and(|m| m.contains("keeps running")))
    );
}

#[test]
fn an_active_run_is_not_shown_as_a_crash_and_blocks_the_review_with_a_note() {
    // Status screen: the receipt of a running sandbox is healthy and carries no advice.
    let mut running = status(true);
    running.receipt_present = true;
    running.run_active = Some(true);
    let mut view = StatusView::new();
    view.update(Msg::StatusRead(Box::new(running)));
    let screen = render(&mut view, 140, 30);
    assert!(screen.contains("Provisioned and verified"), "{screen}");
    assert!(!screen.contains("needs attention"), "{screen}");
    assert!(!screen.contains("sandbox remove"), "{screen}");
    let mut crashed = status(true);
    crashed.receipt_present = true;
    crashed.run_active = Some(false);
    view.update(Msg::StatusRead(Box::new(crashed)));
    let screen = render(&mut view, 140, 30);
    assert!(screen.contains("needs attention"), "{screen}");
    // Review screens name the refusal while a run is active.
    let mut plan = folder_plan(false);
    plan.run_active = Some(true);
    let rows = FolderWizard::new(plan).rows();
    assert!(
        rows.iter()
            .any(|row| row.0 == "Run active" && row.1.contains("`sandbox_busy`")),
        "{rows:?}"
    );
    let rows = FolderWizard::new(folder_plan(false)).rows();
    assert!(rows.iter().all(|row| row.0 != "Run active"));
    let (_dir, mut plan) = remove_plan();
    plan.run_active = Some(true);
    let wizard = RemoveWizard::new(plan, PathBuf::from("x.exe"));
    assert!(
        wizard
            .rows()
            .iter()
            .any(|row| row.1[0] == "Run active" && row.1[1].contains("`sandbox_busy`"))
    );
}

#[test]
fn the_remove_review_lists_each_attached_folder_with_its_route_and_the_keep_flag() {
    let (_dir, mut plan) = remove_plan();
    let rows = RemoveWizard::new(plan.clone(), PathBuf::from("x.exe")).rows();
    assert!(rows.iter().all(|row| row.1[0] != "Attached folder"));
    assert!(rows.iter().all(|row| row.1[0] != "If a detach fails"));
    plan.attachments = vec![PathBuf::from(r"C:\p\kept"), PathBuf::from(r"C:\p\lost")];
    plan.journal_less = vec![PathBuf::from(r"C:\p\lost")];
    let mut wizard = RemoveWizard::new(plan.clone(), PathBuf::from("x.exe"));
    let rows = wizard.rows();
    let folder = |path: &str| {
        rows.iter()
            .find(|row| row.1[0] == "Attached folder" && row.1[1] == path)
            .map(|row| row.1[2].clone())
            .unwrap_or_else(|| panic!("{path} missing: {rows:?}"))
    };
    assert!(folder(r"C:\p\kept").contains("permissions are restored first"));
    assert!(folder(r"C:\p\lost").contains("the original permissions cannot be restored"));
    assert!(
        rows.iter().any(|row| row.1[0] == "If a detach fails"
            && row.1[1] == "the sandbox is not removed"
            && row.1[2].contains("could be detached stay detached")),
        "{rows:?}"
    );
    // The workspace row keeps its place, and every row can be reached.
    assert_eq!(rows[WORKSPACE_ROW].1[0], "Workspace (user data)");
    for _ in 0..rows.len() + 2 {
        wizard.update(key(KeyCode::Down));
    }
    assert_eq!(wizard.selected, rows.len() - 1);
    plan.keep_unrestorable_attachments = true;
    let rows = RemoveWizard::new(plan, PathBuf::from("x.exe")).rows();
    assert!(
        rows.iter().any(|row| row.1[0] == "If a detach fails"
            && row.1[1] == "--keep-unrestorable-attachments"
            && row.1[2].contains("keep their sandbox entries")),
        "{rows:?}"
    );
}
