//! The doctor and setup probe of the default Linux profile runs through the guarded launch path
//! with a private review store (design 14.2, D-impl-92 and D-impl-98). The route to that store
//! follows the probe's own task: nothing may fall back to the state home of the user.
//!
//! This test is alone in its file because it points `XDG_STATE_HOME` at an empty folder for the
//! whole process; the folder must still be empty after the probe.
#![cfg(target_os = "linux")]

use werk_worker::runtime::Sandbox;

#[test]
fn the_doctor_probe_never_touches_the_state_home() {
    let state = tempfile::tempdir().unwrap();
    // SAFETY: the only test of this binary, and no other thread exists yet: the runtime is
    // built after the variable is set.
    unsafe { std::env::set_var("XDG_STATE_HOME", state.path()) };
    let sandbox = Sandbox {
        bubblewrap: std::env::var_os("WERK_WORKER_BWRAP")
            .map(Into::into)
            .unwrap_or_else(|| Sandbox::default().bubblewrap),
        ..Default::default()
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let outcome = runtime.block_on(sandbox.doctor());
    match &outcome {
        Ok(report) => {
            eprintln!("doctor probe passed: {report}");
            // The probe must have run through the guard, not failed before it.
            if std::env::var_os("REQUIRE_SANDBOX").is_some() {
                assert_eq!(
                    report["capabilities"]["process"]["available"], true,
                    "the process probe was not available: {report}"
                );
            }
        }
        Err(error) => assert!(
            std::env::var_os("REQUIRE_SANDBOX").is_none(),
            "Required real sandbox unavailable: {error}"
        ),
    }
    drop(runtime);
    let left: Vec<_> = std::fs::read_dir(state.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert!(
        left.is_empty(),
        "the probe left something in the state home: {left:?}"
    );
}
