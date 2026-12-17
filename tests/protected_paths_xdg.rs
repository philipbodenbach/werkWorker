//! Design 19.7: the folders that werkWorker's own code resolves for its config and state homes
//! are hard directories for every kind of `XDG_*` value (unset, empty, relative, absolute).
//! Own test binary with one plain `#[test]`, because it changes HOME and the XDG variables.
#![cfg(unix)]
use std::path::PathBuf;
use werk_worker::{native_host_config::user_config_root, protected_paths};

#[test]
fn the_config_and_state_homes_the_code_resolves_are_hard_dirs_for_every_kind_of_value() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    let cwd = std::env::current_dir().unwrap();
    let absolute = |p: PathBuf| if p.is_absolute() { p } else { cwd.join(p) };
    let kinds: [Option<&str>; 4] = [None, Some(""), Some("relative/home"), Some("/abs/home")];
    for config in kinds {
        for state in kinds {
            // SAFETY: the only test of this binary; plain `#[test]`, no thread or runtime is
            // running, so nothing reads or writes the environment concurrently.
            unsafe {
                std::env::set_var("HOME", &home);
                for (name, value) in [("XDG_CONFIG_HOME", config), ("XDG_STATE_HOME", state)] {
                    match value {
                        Some(v) => std::env::set_var(name, v),
                        None => std::env::remove_var(name),
                    }
                }
                std::env::remove_var("XDG_DATA_HOME");
            }
            let dirs = protected_paths::user_hard_dirs();
            // The folder of the host configuration and of config.json.
            let config_dir = absolute(user_config_root().unwrap().join("werkworker"));
            assert!(
                dirs.contains(&config_dir),
                "config {config:?}: {config_dir:?} not in {dirs:?}"
            );
            // The review store lives below the state home.
            let state_dir = absolute(protected_paths::state_home().unwrap().join("werk-worker"));
            assert!(
                dirs.contains(&state_dir),
                "state {state:?}: {state_dir:?} not in {dirs:?}"
            );
        }
    }
}
