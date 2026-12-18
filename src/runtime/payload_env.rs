//! Environment entries that keep git and hook runners inside the sandbox from running
//! project-controlled code or leaking credentials (design 4.1, "Payload environment").
//!
//! One list for every backend; the macOS backends use it first, Linux and Windows follow.
#![cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]

/// How the workspace root is named in a descriptor's `environment` list.
pub(crate) const ROOT_PLACEHOLDER: &str = "<workspace>";

/// The `(name, value)` pairs for a payload whose workspace root is `root` (canonical).
pub(crate) fn pairs(root: &str) -> Vec<(&'static str, String)> {
    let settings: [(&str, &str); 4] = [
        ("credential.helper", ""),
        ("core.hooksPath", "/dev/null"),
        ("core.fsmonitor", "false"),
        ("safe.directory", root),
    ];
    let mut out = vec![("GIT_CONFIG_COUNT", settings.len().to_string())];
    for (i, (key, value)) in settings.iter().enumerate() {
        out.push((KEYS[i], (*key).to_owned()));
        out.push((VALUES[i], (*value).to_owned()));
    }
    out.push(("GIT_OPTIONAL_LOCKS", "0".to_owned()));
    out.push(("HUSKY", "0".to_owned()));
    out
}

const KEYS: [&str; 4] = [
    "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_KEY_1",
    "GIT_CONFIG_KEY_2",
    "GIT_CONFIG_KEY_3",
];
const VALUES: [&str; 4] = [
    "GIT_CONFIG_VALUE_0",
    "GIT_CONFIG_VALUE_1",
    "GIT_CONFIG_VALUE_2",
    "GIT_CONFIG_VALUE_3",
];

/// The same entries as `NAME=value` texts for a descriptor, with the root shown as
/// [`ROOT_PLACEHOLDER`].
pub(crate) fn descriptor_entries() -> Vec<String> {
    pairs(ROOT_PLACEHOLDER)
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairs_hold_the_design_entries_in_order() {
        let got: Vec<String> = pairs("/w/s p")
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        assert_eq!(
            got,
            [
                "GIT_CONFIG_COUNT=4",
                "GIT_CONFIG_KEY_0=credential.helper",
                "GIT_CONFIG_VALUE_0=",
                "GIT_CONFIG_KEY_1=core.hooksPath",
                "GIT_CONFIG_VALUE_1=/dev/null",
                "GIT_CONFIG_KEY_2=core.fsmonitor",
                "GIT_CONFIG_VALUE_2=false",
                "GIT_CONFIG_KEY_3=safe.directory",
                "GIT_CONFIG_VALUE_3=/w/s p",
                "GIT_OPTIONAL_LOCKS=0",
                "HUSKY=0",
            ]
        );
    }

    #[test]
    fn descriptor_shows_the_root_as_a_placeholder() {
        let got = descriptor_entries();
        assert_eq!(got.len(), 11);
        assert!(got.contains(&"GIT_CONFIG_VALUE_3=<workspace>".to_owned()));
        assert!(got.iter().all(|e| !e.contains("/w/")));
    }
}
