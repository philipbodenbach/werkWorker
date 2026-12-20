//! The one failure rule for approved network hosts (design 3.8, D11, D13).
//!
//! When the effective allowlist is not empty and the sandbox cannot serve it, the process start
//! fails **before the payload** with a clear reason and a fix. Every such error is built here,
//! on every platform, so the codes and the texts cannot drift: `network_unavailable` (with a
//! reason sentence and a fix in the message) and `sandbox_network_ca_missing`.
//!
//! Messages reach the model and the stored session. They are built from fixed words and from
//! `io::ErrorKind`-style text only: never a host name and never a path below the user's home.
//! System paths (for example the CA bundle of the system) are allowed.

use crate::core::WorkerError;
use std::fmt::Display;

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
/// `detail` is built by the caller from fixed words or `io::ErrorKind` text; an empty detail is
/// left out.
pub(crate) fn unavailable(reason: Reason, detail: impl Display) -> WorkerError {
    let detail = detail.to_string();
    let detail = if detail.is_empty() {
        String::new()
    } else {
        format!(" ({detail})")
    };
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
pub(crate) fn ca_missing(detail: impl Display) -> WorkerError {
    WorkerError::new(
        "sandbox_network_ca_missing",
        format!("No trusted CA bundle for the network option: {detail}. {CA_FIX}"),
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
            let error = unavailable(reason, "detail text");
            assert_eq!(error.code, "network_unavailable", "{reason:?}");
            assert!(error.message.contains(reason.sentence()), "{reason:?}");
            assert!(error.message.contains("(detail text)"), "{reason:?}");
            assert!(error.message.contains("the program did not start"));
            assert!(error.message.contains("--net-off"), "{reason:?}");
            assert!(error.message.contains("ww sandbox"), "{reason:?}");
        }
        let no_support = unavailable(Reason::NoSupport, "");
        assert!(no_support.message.contains(NO_SUPPORT_FIX));
        assert!(
            !no_support.message.contains("()"),
            "an empty detail is left out"
        );
    }

    #[test]
    fn no_text_says_the_run_goes_on_without_network() {
        for reason in ALL {
            let message = unavailable(reason, "x").message.to_lowercase();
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
        let ca = ca_missing("the file does not exist").message.to_lowercase();
        assert!(!ca.contains("without network"));
    }

    #[test]
    fn no_text_holds_a_user_path_or_a_host_name() {
        let mut messages: Vec<String> = ALL
            .iter()
            .map(|reason| unavailable(*reason, "detail").message)
            .collect();
        messages.push(ca_missing("the file does not exist").message);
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
        let error = ca_missing("the file does not exist");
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
}
