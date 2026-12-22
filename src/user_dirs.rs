//! The one place that turns environment variables into the folders werkWorker stores its own
//! files in (design D-H1).
//!
//! The rule is the XDG Base Directory rule on every platform:
//! - A variable counts only when it is set, non-empty and absolute. Otherwise the next fallback
//!   applies. An empty value counts as unset.
//! - A value that is set, non-empty and relative is **ignored** and recorded in
//!   [`Dir::ignored`], so a caller can name it (`ww data list`) or refuse a destructive command
//!   (`ww cache purge`, `ww data purge`, `ww uninstall`).
//! - `HOME`, `USERPROFILE` and `WERK_WORKER_INSTALL_DIR` must be absolute too.
//! - There is no `~` expansion.
//!
//! The `*_from` functions are pure: the platform flag and the variable values are parameters.
//! The functions without that suffix read the process environment. A variable is recorded as
//! ignored only when it was consulted: a usable `XDG_CONFIG_HOME` never looks at `HOME`.
//!
//! Protections (what is refused or protected, see `protected_paths::hard_dirs_from`) do not
//! use this module. They cover the union of every spelling on purpose.
use crate::core::{Result, WorkerError};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Why a variable was not used. Only a relative value is recorded; an empty value is unset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Relative,
}

/// A variable that is set and non-empty but was not used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ignored {
    pub variable: &'static str,
    pub value: OsString,
    pub reason: Reason,
}

impl Ignored {
    fn relative(variable: &'static str, value: OsString) -> Self {
        Self {
            variable,
            value,
            reason: Reason::Relative,
        }
    }
}

/// A folder, or none, with the variables that were ignored on the way.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dir {
    pub path: Option<PathBuf>,
    pub ignored: Vec<Ignored>,
}

impl Dir {
    fn new(path: Option<PathBuf>, ignored: Vec<Ignored>) -> Self {
        Self { path, ignored }
    }

    /// The folder `leaf` below this one, if there is one.
    pub fn join(&self, leaf: impl AsRef<Path>) -> Option<PathBuf> {
        self.path.as_ref().map(|path| path.join(leaf))
    }
}

/// `value` as a path when it is set, non-empty and absolute; a relative value is recorded.
fn usable(
    variable: &'static str,
    value: Option<OsString>,
    ignored: &mut Vec<Ignored>,
) -> Option<PathBuf> {
    let value = value.filter(|value| !value.is_empty())?;
    let path = PathBuf::from(&value);
    if path.is_absolute() {
        Some(path)
    } else {
        ignored.push(Ignored::relative(variable, value));
        None
    }
}

/// Appends the entries of `more` that name a variable `list` does not hold yet.
pub fn merge_ignored(list: &mut Vec<Ignored>, more: &[Ignored]) {
    for entry in more {
        if !list.iter().any(|known| known.variable == entry.variable) {
            list.push(entry.clone());
        }
    }
}

/// The configuration root: `%APPDATA%` on Windows, else `$XDG_CONFIG_HOME` or `$HOME/.config`.
/// The `werkworker` folder below it holds `config.json`, the host file and the key.
pub fn config_root_from(
    windows: bool,
    appdata: Option<OsString>,
    xdg_config: Option<OsString>,
    home: Option<OsString>,
) -> Dir {
    let mut ignored = Vec::new();
    let path = if windows {
        usable("APPDATA", appdata, &mut ignored)
    } else {
        usable("XDG_CONFIG_HOME", xdg_config, &mut ignored)
            .or_else(|| usable("HOME", home, &mut ignored).map(|home| home.join(".config")))
    };
    Dir::new(path, ignored)
}

/// The state home: `%LOCALAPPDATA%` on Windows, else `$XDG_STATE_HOME` or `$HOME/.local/state`.
pub fn state_home_from(
    windows: bool,
    local_appdata: Option<OsString>,
    xdg_state: Option<OsString>,
    home: Option<OsString>,
) -> Dir {
    let mut ignored = Vec::new();
    let path = if windows {
        usable("LOCALAPPDATA", local_appdata, &mut ignored)
    } else {
        usable("XDG_STATE_HOME", xdg_state, &mut ignored)
            .or_else(|| usable("HOME", home, &mut ignored).map(|home| home.join(".local/state")))
    };
    Dir::new(path, ignored)
}

/// The data home: `$XDG_DATA_HOME`, else `$HOME/.local/share`, on every platform. Windows keeps
/// this rule (a Git-Bash `HOME` included); it does not use `%LOCALAPPDATA%`.
pub fn data_home_from(xdg_data: Option<OsString>, home: Option<OsString>) -> Dir {
    let mut ignored = Vec::new();
    let path = usable("XDG_DATA_HOME", xdg_data, &mut ignored)
        .or_else(|| usable("HOME", home, &mut ignored).map(|home| home.join(".local/share")));
    Dir::new(path, ignored)
}

/// The home folder: `%USERPROFILE%` on Windows, else `$HOME`.
pub fn home_from(windows: bool, user_profile: Option<OsString>, home: Option<OsString>) -> Dir {
    let mut ignored = Vec::new();
    let path = if windows {
        usable("USERPROFILE", user_profile, &mut ignored)
    } else {
        usable("HOME", home, &mut ignored)
    };
    Dir::new(path, ignored)
}

/// The cache home: `$XDG_CACHE_HOME`, else `<home>/.cache` (`%USERPROFILE%` on Windows).
pub fn cache_home_from(
    windows: bool,
    xdg_cache: Option<OsString>,
    user_profile: Option<OsString>,
    home: Option<OsString>,
) -> Dir {
    let mut ignored = Vec::new();
    let path = usable("XDG_CACHE_HOME", xdg_cache, &mut ignored).or_else(|| {
        let base = home_from(windows, user_profile, home);
        ignored.extend(base.ignored);
        base.path.map(|home| home.join(".cache"))
    });
    Dir::new(path, ignored)
}

/// `%LOCALAPPDATA%` on Windows; no folder elsewhere.
pub fn local_app_data_from(windows: bool, local_appdata: Option<OsString>) -> Dir {
    let mut ignored = Vec::new();
    let path = if windows {
        usable("LOCALAPPDATA", local_appdata, &mut ignored)
    } else {
        None
    };
    Dir::new(path, ignored)
}

/// The install folder of `ww uninstall`: `WERK_WORKER_INSTALL_DIR`, else
/// `%LOCALAPPDATA%\Programs\werkWorker\bin` on Windows or `$HOME/.local/bin` elsewhere.
pub fn install_dir_from(
    windows: bool,
    install_dir: Option<OsString>,
    local_appdata: Option<OsString>,
    home: Option<OsString>,
) -> Dir {
    let mut ignored = Vec::new();
    let path = usable("WERK_WORKER_INSTALL_DIR", install_dir, &mut ignored).or_else(|| {
        if windows {
            usable("LOCALAPPDATA", local_appdata, &mut ignored)
                .map(|base| base.join("Programs").join("werkWorker").join("bin"))
        } else {
            usable("HOME", home, &mut ignored).map(|home| home.join(".local/bin"))
        }
    });
    Dir::new(path, ignored)
}

fn var(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// [`config_root_from`] for the process environment.
pub fn config_root() -> Dir {
    config_root_from(
        cfg!(windows),
        var("APPDATA"),
        var("XDG_CONFIG_HOME"),
        var("HOME"),
    )
}

/// The name of the trusted folder below the configuration root.
const ANCHOR_NAME: &str = "werkworker";

/// The **anchor** of the trusted configuration tree: `<config root>/werkworker` (design D-H4).
/// Every file ww reads from or writes into this folder or below it goes through `trusted_file`
/// with this folder as the anchor. The one place that spells the folder; every caller uses it.
pub fn config_anchor_from(
    windows: bool,
    appdata: Option<OsString>,
    xdg_config: Option<OsString>,
    home: Option<OsString>,
) -> Dir {
    let root = config_root_from(windows, appdata, xdg_config, home);
    Dir::new(root.join(ANCHOR_NAME), root.ignored)
}

/// [`config_anchor_from`] for the process environment.
pub fn config_anchor() -> Dir {
    config_anchor_from(
        cfg!(windows),
        var("APPDATA"),
        var("XDG_CONFIG_HOME"),
        var("HOME"),
    )
}

/// The anchor for a file at `path`: the real [`config_anchor`] when the file lies inside it, else
/// the folder of the file. A path that a test or an option gives keeps its own folder as the
/// anchor; the real default path of a file below the anchor always gets the real one.
///
/// Files in **subfolders** of the anchor (`connections/`, `workspace-access/`, `profiles/`) must
/// pass [`config_anchor`] explicitly to the readers and writers: when the path is not spelled
/// below the real anchor, this function gives the path's own folder, which would make the
/// subfolder the anchor and skip the check of the folders above it, up to the real anchor.
pub fn anchor_for(path: &Path) -> PathBuf {
    anchor_for_in(config_anchor().path.as_deref(), path)
}

/// [`anchor_for`] with the real anchor given (`None`: there is none).
fn anchor_for_in(real: Option<&Path>, path: &Path) -> PathBuf {
    match real {
        Some(anchor) if path.starts_with(anchor) => anchor.to_path_buf(),
        _ => match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        },
    }
}

/// [`state_home_from`] for the process environment.
pub fn state_home() -> Dir {
    state_home_from(
        cfg!(windows),
        var("LOCALAPPDATA"),
        var("XDG_STATE_HOME"),
        var("HOME"),
    )
}

/// [`data_home_from`] for the process environment.
pub fn data_home() -> Dir {
    data_home_from(var("XDG_DATA_HOME"), var("HOME"))
}

/// [`home_from`] for the process environment.
pub fn home() -> Dir {
    home_from(cfg!(windows), var("USERPROFILE"), var("HOME"))
}

/// [`cache_home_from`] for the process environment.
pub fn cache_home() -> Dir {
    cache_home_from(
        cfg!(windows),
        var("XDG_CACHE_HOME"),
        var("USERPROFILE"),
        var("HOME"),
    )
}

/// [`local_app_data_from`] for the process environment.
pub fn local_app_data() -> Dir {
    local_app_data_from(cfg!(windows), var("LOCALAPPDATA"))
}

/// [`install_dir_from`] for the process environment.
pub fn install_dir() -> Dir {
    install_dir_from(
        cfg!(windows),
        var("WERK_WORKER_INSTALL_DIR"),
        var("LOCALAPPDATA"),
        var("HOME"),
    )
}

/// Refuses a destructive command when a variable it depends on was ignored (design D-H3): a
/// silent fallback must never redirect a deletion. The message names every variable.
pub fn refuse_ignored(ignored: &[Ignored]) -> Result<()> {
    refuse_named(
        ignored
            .iter()
            .map(|entry| (entry.variable, entry.value.to_string_lossy().into_owned())),
    )
}

/// [`refuse_ignored`] for variables given as name and value (all of them relative).
pub fn refuse_named<'a>(entries: impl IntoIterator<Item = (&'a str, String)>) -> Result<()> {
    let named = entries
        .into_iter()
        .map(|(variable, value)| {
            format!("{variable} is relative and ignored ({variable}={value:?})")
        })
        .collect::<Vec<_>>();
    if named.is_empty() {
        return Ok(());
    }
    let named = named.join("; ");
    Err(WorkerError::new(
        "cleanup_path",
        format!(
            "{named}. This command would act on a different folder than the value says; set the \
             variable to an absolute path or unset it, then run the command again"
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(text: &str) -> Option<OsString> {
        Some(text.into())
    }
    fn ig(variable: &'static str, value: &str) -> Ignored {
        Ignored::relative(variable, value.into())
    }
    /// An absolute path on the platform the tests run on (`C:` in front on Windows).
    fn abs(path: &str) -> String {
        if cfg!(windows) {
            format!("C:{}", path.replace('/', "\\"))
        } else {
            path.to_owned()
        }
    }
    fn p(path: &str) -> Option<PathBuf> {
        Some(PathBuf::from(abs(path)))
    }
    fn a(path: &str) -> Option<OsString> {
        o(&abs(path))
    }

    /// Unset, empty, relative and absolute values of one variable.
    fn forms(absolute: &str) -> [(&'static str, Option<OsString>); 4] {
        [
            ("unset", None),
            ("empty", o("")),
            ("relative", o("rel/dir")),
            ("absolute", a(absolute)),
        ]
    }

    #[test]
    fn the_config_root_matrix_on_unix() {
        for (xdg_name, xdg) in forms("/x") {
            for (home_name, home) in forms("/h") {
                let got = config_root_from(false, a("/ad"), xdg.clone(), home.clone());
                let mut ignored = Vec::new();
                let path = match xdg_name {
                    "absolute" => p("/x"),
                    other => {
                        if other == "relative" {
                            ignored.push(ig("XDG_CONFIG_HOME", "rel/dir"));
                        }
                        match home_name {
                            "absolute" => Some(PathBuf::from(abs("/h")).join(".config")),
                            "relative" => {
                                ignored.push(ig("HOME", "rel/dir"));
                                None
                            }
                            _ => None,
                        }
                    }
                };
                assert_eq!(
                    got,
                    Dir::new(path, ignored),
                    "xdg {xdg_name}, home {home_name}"
                );
            }
        }
    }

    /// The anchor is `<config root>/werkworker` with the ignored variables of the root, and none
    /// where the root is unusable.
    #[test]
    fn the_config_anchor_is_the_werkworker_folder_of_the_config_root() {
        for (name, xdg) in forms("/x") {
            for (_, home) in forms("/h") {
                let root = config_root_from(false, None, xdg.clone(), home.clone());
                let anchor = config_anchor_from(false, None, xdg.clone(), home.clone());
                assert_eq!(anchor.path, root.join("werkworker"), "{name}");
                assert_eq!(anchor.ignored, root.ignored, "{name}");
            }
        }
        assert_eq!(
            config_anchor_from(false, None, a("/x"), None).path,
            p("/x/werkworker")
        );
        assert_eq!(
            config_anchor_from(false, None, None, a("/h")).path,
            p("/h/.config/werkworker")
        );
        assert_eq!(config_anchor_from(false, None, None, None).path, None);
        assert_eq!(
            config_anchor_from(true, a("/ad"), a("/x"), a("/h")).path,
            p("/ad/werkworker")
        );
    }

    /// A file below the real anchor gets the real anchor; any other path keeps its own folder.
    #[test]
    fn a_path_inside_the_real_anchor_gets_it_and_any_other_keeps_its_folder() {
        let real = PathBuf::from(abs("/cfg/werkworker"));
        let file = |path: &str| PathBuf::from(abs(path));
        for inside in [
            "/cfg/werkworker/config.json",
            "/cfg/werkworker/connections/a.json",
        ] {
            assert_eq!(anchor_for_in(Some(&real), &file(inside)), real, "{inside}");
        }
        assert_eq!(
            anchor_for_in(Some(&real), &file("/tmp/test/native-sandbox.json")),
            file("/tmp/test")
        );
        // A sibling that only shares the prefix of the name is not inside.
        assert_eq!(
            anchor_for_in(Some(&real), &file("/cfg/werkworker-2/a.json")),
            file("/cfg/werkworker-2")
        );
        assert_eq!(
            anchor_for_in(None, &file("/tmp/test/a.json")),
            file("/tmp/test")
        );
        assert_eq!(
            anchor_for_in(None, Path::new("a.json")),
            PathBuf::from("."),
            "a bare name belongs to the current folder"
        );
    }

    #[test]
    fn the_config_root_on_windows_is_appdata_only() {
        for (name, appdata) in forms("/ad") {
            // XDG_CONFIG_HOME and HOME are not looked at, and so never recorded.
            let got = config_root_from(true, appdata, a("/x"), o("rel"));
            let (path, ignored) = match name {
                "absolute" => (p("/ad"), vec![]),
                "relative" => (None, vec![ig("APPDATA", "rel/dir")]),
                _ => (None, vec![]),
            };
            assert_eq!(got, Dir::new(path, ignored), "appdata {name}");
        }
    }

    #[test]
    fn the_state_home_matrix_on_unix() {
        for (xdg_name, xdg) in forms("/x") {
            for (home_name, home) in forms("/h") {
                let got = state_home_from(false, a("/la"), xdg.clone(), home.clone());
                let mut ignored = Vec::new();
                let path = match xdg_name {
                    "absolute" => p("/x"),
                    other => {
                        if other == "relative" {
                            ignored.push(ig("XDG_STATE_HOME", "rel/dir"));
                        }
                        match home_name {
                            "absolute" => Some(PathBuf::from(abs("/h")).join(".local/state")),
                            "relative" => {
                                ignored.push(ig("HOME", "rel/dir"));
                                None
                            }
                            _ => None,
                        }
                    }
                };
                assert_eq!(
                    got,
                    Dir::new(path, ignored),
                    "xdg {xdg_name}, home {home_name}"
                );
            }
        }
    }

    #[test]
    fn the_state_home_on_windows_is_localappdata_only() {
        for (name, local) in forms("/la") {
            let got = state_home_from(true, local, a("/x"), o("rel"));
            let (path, ignored) = match name {
                "absolute" => (p("/la"), vec![]),
                "relative" => (None, vec![ig("LOCALAPPDATA", "rel/dir")]),
                _ => (None, vec![]),
            };
            assert_eq!(got, Dir::new(path, ignored), "localappdata {name}");
        }
    }

    #[test]
    fn the_data_home_matrix() {
        for (xdg_name, xdg) in forms("/x") {
            for (home_name, home) in forms("/h") {
                let got = data_home_from(xdg.clone(), home.clone());
                let mut ignored = Vec::new();
                let path = match xdg_name {
                    "absolute" => p("/x"),
                    other => {
                        if other == "relative" {
                            ignored.push(ig("XDG_DATA_HOME", "rel/dir"));
                        }
                        match home_name {
                            "absolute" => Some(PathBuf::from(abs("/h")).join(".local/share")),
                            "relative" => {
                                ignored.push(ig("HOME", "rel/dir"));
                                None
                            }
                            _ => None,
                        }
                    }
                };
                assert_eq!(
                    got,
                    Dir::new(path, ignored),
                    "xdg {xdg_name}, home {home_name}"
                );
            }
        }
    }

    #[test]
    fn the_home_follows_userprofile_on_windows_and_home_elsewhere() {
        for (name, value) in forms("/h") {
            let path = (name == "absolute").then(|| PathBuf::from(abs("/h")));
            let ignored = |variable| {
                if name == "relative" {
                    vec![ig(variable, "rel/dir")]
                } else {
                    vec![]
                }
            };
            assert_eq!(
                home_from(true, value.clone(), a("/other")),
                Dir::new(path.clone(), ignored("USERPROFILE")),
                "windows, {name}"
            );
            assert_eq!(
                home_from(false, a("/other"), value),
                Dir::new(path, ignored("HOME")),
                "unix, {name}"
            );
        }
    }

    #[test]
    fn the_cache_home_matrix_for_both_platforms() {
        for windows in [false, true] {
            let (profile_name, home_name) = if windows {
                ("USERPROFILE", "HOME")
            } else {
                ("HOME", "USERPROFILE")
            };
            for (xdg_name, xdg) in forms("/c") {
                for (base_name, base) in forms("/b") {
                    // `base` is the variable the platform uses; the other one must not matter.
                    let (profile, home) = if windows {
                        (base.clone(), o("rel"))
                    } else {
                        (o("rel"), base.clone())
                    };
                    let got = cache_home_from(windows, xdg.clone(), profile, home);
                    let mut ignored = Vec::new();
                    let path = match xdg_name {
                        "absolute" => p("/c"),
                        other => {
                            if other == "relative" {
                                ignored.push(ig("XDG_CACHE_HOME", "rel/dir"));
                            }
                            match base_name {
                                "absolute" => Some(PathBuf::from(abs("/b")).join(".cache")),
                                "relative" => {
                                    ignored.push(ig(profile_name, "rel/dir"));
                                    None
                                }
                                _ => None,
                            }
                        }
                    };
                    assert_eq!(
                        got,
                        Dir::new(path, ignored),
                        "windows {windows}, xdg {xdg_name}, {profile_name} {base_name} \
                         ({home_name} must not matter)"
                    );
                }
            }
        }
    }

    #[test]
    fn local_app_data_exists_on_windows_only() {
        for (name, value) in forms("/la") {
            assert_eq!(
                local_app_data_from(false, value.clone()),
                Dir::default(),
                "unix {name}"
            );
            let (path, ignored) = match name {
                "absolute" => (p("/la"), vec![]),
                "relative" => (None, vec![ig("LOCALAPPDATA", "rel/dir")]),
                _ => (None, vec![]),
            };
            assert_eq!(
                local_app_data_from(true, value),
                Dir::new(path, ignored),
                "windows {name}"
            );
        }
    }

    #[test]
    fn the_install_dir_matrix_for_both_platforms() {
        for (over_name, over) in forms("/inst") {
            for (base_name, base) in forms("/b") {
                for windows in [false, true] {
                    let (local, home) = if windows {
                        (base.clone(), o("rel"))
                    } else {
                        (o("rel"), base.clone())
                    };
                    let got = install_dir_from(windows, over.clone(), local, home);
                    let mut ignored = Vec::new();
                    let path = match over_name {
                        "absolute" => p("/inst"),
                        other => {
                            if other == "relative" {
                                ignored.push(ig("WERK_WORKER_INSTALL_DIR", "rel/dir"));
                            }
                            let name = if windows { "LOCALAPPDATA" } else { "HOME" };
                            match base_name {
                                "absolute" if windows => Some(
                                    PathBuf::from(abs("/b"))
                                        .join("Programs")
                                        .join("werkWorker")
                                        .join("bin"),
                                ),
                                "absolute" => Some(PathBuf::from(abs("/b")).join(".local/bin")),
                                "relative" => {
                                    ignored.push(ig(name, "rel/dir"));
                                    None
                                }
                                _ => None,
                            }
                        }
                    };
                    assert_eq!(
                        got,
                        Dir::new(path, ignored),
                        "windows {windows}, override {over_name}, base {base_name}"
                    );
                }
            }
        }
    }

    /// For absolute values every function returns what the code it replaced returned, with the
    /// results written out as literals (design D-H1, "equal to today"). The old code was:
    /// - `native_host_config::config_root_from`: `%APPDATA%`, else `$XDG_CONFIG_HOME`, else
    ///   `$HOME/.config`;
    /// - `protected_paths::state_home_from`: `%LOCALAPPDATA%`, else `$XDG_STATE_HOME`, else
    ///   `$HOME/.local/state`;
    /// - the data home of `Locations::from_env`, `Sandbox::default` and `browser::runtime_path`:
    ///   `$XDG_DATA_HOME`, else `$HOME/.local/share` on every platform;
    /// - `cli_cleanup`: `$XDG_CACHE_HOME`, else `<home>/.cache` with `%USERPROFILE%` or `$HOME`;
    /// - `cli_uninstall::install_dir`: `WERK_WORKER_INSTALL_DIR`, else
    ///   `%LOCALAPPDATA%\Programs\werkWorker\bin` on Windows, else `$HOME/.local/bin`.
    #[cfg(unix)]
    #[test]
    fn absolute_values_give_the_results_of_the_code_this_replaced() {
        let path = |dir: Dir| dir.path.map(|p| p.display().to_string());
        let s = |text: &str| Some(text.to_owned());
        let (x, h, ad, la, up) = (o("/x"), o("/h"), o("/ad"), o("/la"), o("/up"));
        // (case, got, expected)
        let table = [
            (
                "config unix, xdg",
                path(config_root_from(false, ad.clone(), x.clone(), h.clone())),
                s("/x"),
            ),
            (
                "config unix, home",
                path(config_root_from(false, ad.clone(), None, h.clone())),
                s("/h/.config"),
            ),
            (
                "config windows",
                path(config_root_from(true, ad.clone(), x.clone(), h.clone())),
                s("/ad"),
            ),
            (
                "state unix, xdg",
                path(state_home_from(false, la.clone(), x.clone(), h.clone())),
                s("/x"),
            ),
            (
                "state unix, home",
                path(state_home_from(false, la.clone(), None, h.clone())),
                s("/h/.local/state"),
            ),
            (
                "state windows",
                path(state_home_from(true, la.clone(), x.clone(), h.clone())),
                s("/la"),
            ),
            (
                "data, xdg",
                path(data_home_from(x.clone(), h.clone())),
                s("/x"),
            ),
            (
                "data, home",
                path(data_home_from(None, h.clone())),
                s("/h/.local/share"),
            ),
            (
                "cache unix, xdg",
                path(cache_home_from(false, x.clone(), up.clone(), h.clone())),
                s("/x"),
            ),
            (
                "cache unix, home",
                path(cache_home_from(false, None, up.clone(), h.clone())),
                s("/h/.cache"),
            ),
            (
                "cache windows, xdg",
                path(cache_home_from(true, x.clone(), up.clone(), h.clone())),
                s("/x"),
            ),
            (
                "cache windows, profile",
                path(cache_home_from(true, None, up.clone(), h.clone())),
                s("/up/.cache"),
            ),
            (
                "home unix",
                path(home_from(false, up.clone(), h.clone())),
                s("/h"),
            ),
            (
                "home windows",
                path(home_from(true, up.clone(), h.clone())),
                s("/up"),
            ),
            (
                "local app data windows",
                path(local_app_data_from(true, la.clone())),
                s("/la"),
            ),
            (
                "local app data unix",
                path(local_app_data_from(false, la.clone())),
                None,
            ),
            (
                "install unix, override",
                path(install_dir_from(false, o("/i"), la.clone(), h.clone())),
                s("/i"),
            ),
            (
                "install unix, default",
                path(install_dir_from(false, None, la.clone(), h.clone())),
                s("/h/.local/bin"),
            ),
            (
                "install windows, override",
                path(install_dir_from(true, o("/i"), la.clone(), h.clone())),
                s("/i"),
            ),
            (
                "install windows, default",
                path(install_dir_from(true, None, la.clone(), h.clone())),
                s("/la/Programs/werkWorker/bin"),
            ),
        ];
        for (case, got, expected) in table {
            assert_eq!(got, expected, "{case}");
        }
        // No absolute value is ever recorded as ignored.
        for dir in [
            config_root_from(false, ad, x.clone(), h.clone()),
            state_home_from(false, la, x.clone(), h.clone()),
            data_home_from(x.clone(), h.clone()),
            cache_home_from(false, x, up, h),
        ] {
            assert!(dir.ignored.is_empty(), "{dir:?}");
        }
    }

    /// The same table with `C:` paths; it runs on the Windows CI only, in the step "Test native
    /// platform integration" (`cargo test --locked --lib user_dirs::`).
    #[cfg(windows)]
    #[test]
    fn absolute_values_give_the_results_of_the_code_this_replaced_on_windows() {
        let path = |dir: Dir| dir.path.map(|p| p.display().to_string());
        let (ad, la, up, x, h) = (
            o(r"C:\ad"),
            o(r"C:\la"),
            o(r"C:\up"),
            o(r"C:\x"),
            o(r"C:\h"),
        );
        let s = |text: &str| Some(text.to_owned());
        assert_eq!(
            path(config_root_from(true, ad, x.clone(), h.clone())),
            s(r"C:\ad")
        );
        assert_eq!(
            path(state_home_from(true, la.clone(), x.clone(), h.clone())),
            s(r"C:\la")
        );
        assert_eq!(path(data_home_from(x.clone(), h.clone())), s(r"C:\x"));
        assert_eq!(
            path(data_home_from(None, h.clone())),
            s(r"C:\h\.local/share")
        );
        assert_eq!(
            path(cache_home_from(true, None, up.clone(), h.clone())),
            s(r"C:\up\.cache")
        );
        assert_eq!(path(home_from(true, up, h.clone())), s(r"C:\up"));
        assert_eq!(
            path(install_dir_from(true, None, la, h)),
            s(r"C:\la\Programs\werkWorker\bin")
        );
    }

    #[test]
    fn join_and_merge_helpers() {
        let dir = Dir::new(p("/h"), vec![]);
        assert_eq!(dir.join("x"), Some(PathBuf::from(abs("/h")).join("x")));
        assert_eq!(Dir::default().join("x"), None);
        let mut list = vec![ig("HOME", "a")];
        merge_ignored(&mut list, &[ig("HOME", "b"), ig("XDG_DATA_HOME", "c")]);
        assert_eq!(list, vec![ig("HOME", "a"), ig("XDG_DATA_HOME", "c")]);
    }

    #[test]
    fn the_refusal_names_every_ignored_variable_and_uses_cleanup_path() {
        assert!(refuse_ignored(&[]).is_ok());
        let error =
            refuse_ignored(&[ig("XDG_CACHE_HOME", "cache"), ig("HOME", "rel")]).unwrap_err();
        assert_eq!(error.code, "cleanup_path");
        assert!(
            error
                .message
                .contains("XDG_CACHE_HOME is relative and ignored")
        );
        assert!(error.message.contains("HOME is relative and ignored"));
        assert!(error.message.contains("\"cache\""));
    }
}
