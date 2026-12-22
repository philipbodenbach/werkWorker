//! The one failure rule for approved network hosts (design 3.8, D11, D13).
//!
//! When the effective allowlist is not empty and the sandbox cannot serve it, the process start
//! fails **before the payload** with a clear reason and a fix. Every such error is built here,
//! on every platform, so the codes and the texts cannot drift: `network_unavailable` (with a
//! reason sentence and a fix in the message) and `sandbox_network_ca_missing`.
//!
//! Messages reach the model and the stored session. They are built from fixed words and from
//! `io::ErrorKind` text only: never a host name and never a path below the user's home. The
//! type [`Detail`] enforces it: it has no constructor from a `String`, a `&str` that is not
//! `'static`, or any `Display` value, so text from a lower error cannot get into a message.
//! System paths (for example the CA bundle of the system) are allowed, but only in the fixed
//! `CA_FIX` texts.
//!
//! The user gets the full cause elsewhere: from `ww sandbox doctor` for a persistent cause (a
//! missing bundle, a changed setup, a failed fence check), or from the `ErrorKind` text of a
//! [`Detail::Kind`] for a transient one (a socket that could not be opened).
//!
//! The two codes are built only here (a source scan in the tests keeps it so).

use crate::core::WorkerError;

/// The one piece of variable text of a failure message. Every variant is fixed at compile time
/// or comes from the closed set of `io::ErrorKind` display texts. There is deliberately no
/// `From<String>`, no `From<&str>` and no constructor from `impl Display`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum Detail {
    /// No detail: the reason sentence says it all.
    None,
    /// A fixed sentence written at the call site (a string literal).
    Fixed(&'static str),
    /// The kind of an I/O error, for example "permission denied". Never its message, which
    /// can hold a path.
    Kind(std::io::ErrorKind),
}

impl Detail {
    /// The text inside the parenthesis, `None` when there is none.
    fn text(self) -> Option<String> {
        match self {
            Detail::None => None,
            Detail::Fixed(text) => Some(text.to_owned()),
            Detail::Kind(kind) => Some(kind.to_string()),
        }
    }

    /// The kind of an I/O error as a detail; the error itself (and its path) is dropped.
    #[allow(dead_code)]
    pub(crate) fn of(error: &std::io::Error) -> Self {
        Detail::Kind(error.kind())
    }
}

/// Why approved hosts cannot be served. Each variant has one fixed sentence. Some variants are
/// only built by one platform's backend; the module itself is compiled everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum Reason {
    /// The selected sandbox profile has no network support at all.
    NoSupport,
    /// Windows: the process tree was provisioned without `--network`.
    NotProvisioned,
    /// Windows: the provisioned network setup no longer matches (filters, exemption, files).
    SetupChanged,
    /// The allowlist proxy could not be started or bound.
    ProxyStart,
    /// The loopback listener of the job could not be opened.
    Listener,
    /// Windows: the fence probe ran and its verdict was negative.
    FenceFailed,
    /// Windows: the fence probe could not run, so the fence is unconfirmed.
    FenceUnchecked,
    /// The environment of the run could not be built for the network.
    EnvironmentRefused,
}

impl Reason {
    pub(crate) fn sentence(self) -> &'static str {
        match self {
            Reason::NoSupport => "this sandbox profile has no network support",
            Reason::NotProvisioned => "the sandbox was set up without the network option",
            Reason::SetupChanged => "the network setup no longer matches what was provisioned",
            Reason::ProxyStart => "the allowlist proxy could not be started",
            Reason::Listener => "the loopback listener of the job could not be opened",
            Reason::FenceFailed => {
                "the network fence check failed (the result is kept until ww restarts)"
            }
            Reason::FenceUnchecked => "the network fence check could not run",
            Reason::EnvironmentRefused => "the environment of the run could not be built",
        }
    }

    pub(crate) fn fix(self) -> String {
        match self {
            Reason::NoSupport => format!("{NO_SUPPORT_FIX} {WAY_OUT}"),
            Reason::NotProvisioned => format!("{NOT_PROVISIONED_FIX} {WAY_OUT}"),
            Reason::SetupChanged => format!("{SETUP_CHANGED_FIX} {WAY_OUT}"),
            Reason::ProxyStart | Reason::Listener | Reason::EnvironmentRefused => {
                format!("Run `ww sandbox doctor` and retry. {WAY_OUT}")
            }
            Reason::FenceFailed | Reason::FenceUnchecked => format!(
                "Run `ww sandbox doctor`; if it persists, {NOT_PROVISIONED_FIX_SHORT} {WAY_OUT}"
            ),
        }
    }
}

/// The per-process way out and the permanent one, the same on every platform.
const WAY_OUT: &str = "To run without the approved hosts, start ww with --net-off or revoke them (`ww sandbox net revoke --global <host>`).";

#[cfg(windows)]
const NO_SUPPORT_FIX: &str =
    "Use a folder attached to the network sandbox (`ww sandbox setup --network`).";
#[cfg(target_os = "linux")]
const NO_SUPPORT_FIX: &str = "Select the process-tree profile with `ww sandbox setup --toolchain <dir>`; the single profile has no network.";
#[cfg(not(any(windows, target_os = "linux")))]
const NO_SUPPORT_FIX: &str =
    "Select the process-tree profile with `ww sandbox setup`; the single profile has no network.";

#[cfg(windows)]
const NOT_PROVISIONED_FIX: &str = "Run `ww sandbox remove`, then `ww sandbox setup --network`.";
#[cfg(not(windows))]
const NOT_PROVISIONED_FIX: &str = NO_SUPPORT_FIX;

#[cfg(windows)]
const NOT_PROVISIONED_FIX_SHORT: &str =
    "remove the sandbox and set it up again with `ww sandbox setup --network`.";
#[cfg(not(windows))]
const NOT_PROVISIONED_FIX_SHORT: &str = "run `ww sandbox setup` again.";

#[cfg(windows)]
const SETUP_CHANGED_FIX: &str = "Run `ww sandbox doctor`; remove the sandbox and set it up again with `ww sandbox setup --network`.";
#[cfg(not(windows))]
const SETUP_CHANGED_FIX: &str = "Run `ww sandbox doctor`, then `ww sandbox setup` again.";

#[cfg(windows)]
const CA_FIX: &str = "The copy made at setup is missing or changed: run `ww sandbox remove`, then `ww sandbox setup --network` (optionally with `--ca-bundle <file.pem>`).";
#[cfg(target_os = "linux")]
const CA_FIX: &str = "Install the `ca-certificates` package (it provides /etc/ssl/certs/ca-certificates.crt, owned by root and not writable by others).";
#[cfg(not(any(windows, target_os = "linux")))]
const CA_FIX: &str =
    "Restore /private/etc/ssl/cert.pem (owned by root and not writable by others).";

/// `network_unavailable`: the run did not start because approved hosts cannot be served.
/// `detail` is a fixed sentence or an `io::ErrorKind`; [`Detail::None`] leaves the parenthesis
/// out.
pub(crate) fn unavailable(reason: Reason, detail: Detail) -> WorkerError {
    let detail = detail
        .text()
        .map(|text| format!(" ({text})"))
        .unwrap_or_default();
    WorkerError::new(
        "network_unavailable",
        format!(
            "The approved network could not be set up for this run; the program did not start: {}{detail}. {}",
            reason.sentence(),
            reason.fix()
        ),
    )
}

/// `sandbox_network_ca_missing`: the trusted CA bundle for the network is missing or untrusted.
pub(crate) fn ca_missing(detail: Detail) -> WorkerError {
    let detail = detail
        .text()
        .map(|text| format!(": {text}"))
        .unwrap_or_default();
    WorkerError::new(
        "sandbox_network_ca_missing",
        format!("No trusted CA bundle for the network option{detail}. {CA_FIX}"),
    )
}

/// `sandbox_network_ca_missing` at `ww sandbox setup --network` (Windows): no CA bundle was found
/// to copy. The message is fixed; it is shown to the user at the terminal, not to a model.
pub fn setup_ca_not_found() -> WorkerError {
    WorkerError::new(
        "sandbox_network_ca_missing",
        "No CA bundle was found. Install Git for Windows or pass --ca-bundle <file.pem>.",
    )
}

/// The two codes this module builds; the engine maps them to `failed` (never a validation
/// error) and a failed job status reports their message.
pub(crate) fn is_network_failure(code: &str) -> bool {
    matches!(code, "network_unavailable" | "sandbox_network_ca_missing")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Reason; 8] = [
        Reason::NoSupport,
        Reason::NotProvisioned,
        Reason::SetupChanged,
        Reason::ProxyStart,
        Reason::Listener,
        Reason::FenceFailed,
        Reason::FenceUnchecked,
        Reason::EnvironmentRefused,
    ];

    #[test]
    fn every_reason_has_the_code_the_sentence_and_a_fix_for_this_platform() {
        for reason in ALL {
            let error = unavailable(reason, Detail::Fixed("detail text"));
            assert_eq!(error.code, "network_unavailable", "{reason:?}");
            assert!(error.message.contains(reason.sentence()), "{reason:?}");
            assert!(error.message.contains("(detail text)"), "{reason:?}");
            assert!(error.message.contains("the program did not start"));
            assert!(error.message.contains("--net-off"), "{reason:?}");
            assert!(error.message.contains("ww sandbox"), "{reason:?}");
        }
        let no_support = unavailable(Reason::NoSupport, Detail::None);
        assert!(no_support.message.contains(NO_SUPPORT_FIX));
        assert!(
            !no_support.message.contains("()"),
            "an empty detail is left out"
        );
    }

    #[test]
    fn no_text_says_the_run_goes_on_without_network() {
        for reason in ALL {
            let message = unavailable(reason, Detail::Fixed("x"))
                .message
                .to_lowercase();
            assert!(
                !message.contains("without network"),
                "{reason:?}: {message}"
            );
            assert!(!message.contains("runs without"), "{reason:?}: {message}");
            assert!(
                !message.contains("started without"),
                "{reason:?}: {message}"
            );
        }
        let ca = ca_missing(Detail::Fixed("the file does not exist"))
            .message
            .to_lowercase();
        assert!(!ca.contains("without network"));
    }

    #[test]
    fn no_text_holds_a_user_path_or_a_host_name() {
        let mut messages: Vec<String> = ALL
            .iter()
            .map(|reason| unavailable(*reason, Detail::Fixed("detail")).message)
            .collect();
        messages.push(ca_missing(Detail::Fixed("the file does not exist")).message);
        for message in messages {
            for needle in [
                "/Users/",
                "/home/",
                "C:\\Users",
                ".com",
                "github",
                "crates.io",
            ] {
                assert!(!message.contains(needle), "{needle} in {message}");
            }
        }
    }

    #[test]
    fn the_ca_error_has_its_own_code_and_this_platforms_fix() {
        let error = ca_missing(Detail::Fixed("the file does not exist"));
        assert_eq!(error.code, "sandbox_network_ca_missing");
        assert!(error.message.contains("the file does not exist"));
        assert!(error.message.contains(CA_FIX));
        #[cfg(target_os = "macos")]
        assert!(error.message.contains("/private/etc/ssl/cert.pem"));
        #[cfg(target_os = "linux")]
        assert!(error.message.contains("ca-certificates"));
    }

    #[test]
    fn only_the_two_network_codes_are_network_failures() {
        assert!(is_network_failure("network_unavailable"));
        assert!(is_network_failure("sandbox_network_ca_missing"));
        assert!(!is_network_failure("network_range_busy"));
        assert!(!is_network_failure("sandbox_unavailable"));
    }

    fn details() -> [(Detail, Option<&'static str>); 3] {
        [
            (Detail::None, None),
            (Detail::Fixed("a fixed sentence"), Some("a fixed sentence")),
            (
                Detail::Kind(std::io::ErrorKind::PermissionDenied),
                Some("permission denied"),
            ),
        ]
    }

    /// The renderer: for every reason and every detail variant the message is exactly the fixed
    /// frame, the reason sentence, the detail text and the fix. Nothing else gets in, and the
    /// only slashes and backslashes are those of the fixed fix texts.
    #[test]
    fn the_message_is_the_fixed_frame_plus_the_detail_and_nothing_else() {
        for reason in ALL {
            for (detail, text) in details() {
                let error = unavailable(reason, detail);
                let shown = text.map(|text| format!(" ({text})")).unwrap_or_default();
                let expected = format!(
                    "The approved network could not be set up for this run; the program did not start: {}{shown}. {}",
                    reason.sentence(),
                    reason.fix()
                );
                assert_eq!(error.message, expected, "{reason:?} {detail:?}");
                let rest = error.message.replace(&reason.fix(), "");
                assert!(
                    !rest.contains('/') && !rest.contains('\\'),
                    "{reason:?} {detail:?}: {rest}"
                );
                assert!(!error.message.contains("()"), "an empty detail is left out");
            }
        }
        for (detail, text) in details() {
            let error = ca_missing(detail);
            let shown = text.map(|text| format!(": {text}")).unwrap_or_default();
            assert_eq!(
                error.message,
                format!("No trusted CA bundle for the network option{shown}. {CA_FIX}"),
                "{detail:?}"
            );
            let rest = error.message.replace(CA_FIX, "");
            assert!(
                !rest.contains('/') && !rest.contains('\\'),
                "{detail:?}: {rest}"
            );
        }
    }

    #[test]
    fn a_kind_detail_shows_the_kind_text_and_never_the_message_of_the_error() {
        let error = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied for /Users/someone/secret",
        );
        let detail = Detail::of(&error);
        assert_eq!(detail, Detail::Kind(std::io::ErrorKind::PermissionDenied));
        let message = unavailable(Reason::Listener, detail).message;
        assert!(message.contains("(permission denied)"), "{message}");
        assert!(!message.contains("someone"), "{message}");
    }

    /// Source scan: the codes `network_unavailable` and `sandbox_network_ca_missing` are built
    /// only in this file. A construction is a call `WorkerError::new(` or
    /// `WorkerError::transient(` whose first argument is one of the two literals, or a constant
    /// whose value is one of them. Comparisons (`error.code == "..."`), catalog entries and
    /// codes carried in other types are not constructions.
    #[test]
    fn the_two_network_codes_are_constructed_only_in_this_file() {
        fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    sources(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&root, &mut files);
        assert!(files.len() > 50, "the scan must see the sources");
        let own = std::path::Path::new("runtime").join("net_failure.rs");
        let literals = ["\"network_unavailable\"", "\"sandbox_network_ca_missing\""];
        let mut found = Vec::new();
        for file in files {
            if file.ends_with(&own) {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            // Names of constants that hold one of the codes.
            let mut names = Vec::new();
            for line in text.lines() {
                let line = line.trim_start();
                let line = line.strip_prefix("pub(super) ").unwrap_or(line);
                let line = line.strip_prefix("pub(crate) ").unwrap_or(line);
                let line = line.strip_prefix("pub ").unwrap_or(line);
                if let Some(rest) = line.strip_prefix("const ")
                    && let Some((name, value)) = rest.split_once(": &str =")
                    && literals.iter().any(|l| value.trim() == format!("{l};"))
                {
                    names.push(name.trim().to_owned());
                }
            }
            for call in ["WorkerError::new(", "WorkerError::transient("] {
                for (at, _) in text.match_indices(call) {
                    let argument = text[at + call.len()..].trim_start();
                    let literal = literals.iter().any(|l| argument.starts_with(l));
                    let constant = names.iter().any(|name| {
                        argument.starts_with(name.as_str())
                            && !argument[name.len()..]
                                .starts_with(|c: char| c.is_alphanumeric() || c == '_')
                    });
                    if literal || constant {
                        let line = text[..at].matches('\n').count() + 1;
                        found.push(format!("{}:{line}", file.display()));
                    }
                }
            }
        }
        assert!(
            found.is_empty(),
            "the network codes must be built by net_failure only: {found:?}"
        );
    }
}
