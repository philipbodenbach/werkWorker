//! Git settings of every payload (LT6). The host passes them as `GIT_CONFIG_COUNT` /
//! `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` (never through a config file the payload could
//! write) and the runner accepts exactly this shape:
//!
//! 1. `credential.helper` = "" (an empty value resets the helper list, so the copied Git's
//!    system config can never start `git credential-manager`: an msys shell cannot run in the
//!    sandbox),
//! 2. only for an attached folder: `safe.directory` = the folder as git compares it (forward
//!    slashes, no trailing slash) and the same with `/*` (repositories below it),
//! 3. only with the network option: `http.sslBackend` = `openssl`, then `http.proxyAuthMethod`
//!    = `basic` (curl otherwise probes the proxy without credentials first, which the proxy
//!    rightly answers with 407 and counts as a denied connection).
use std::collections::BTreeMap;
use std::path::Path;

const COUNT: &str = "GIT_CONFIG_COUNT";
const KEY_PREFIX: &str = "GIT_CONFIG_KEY_";
const VALUE_PREFIX: &str = "GIT_CONFIG_VALUE_";
const CREDENTIAL_HELPER: &str = "credential.helper";
const SAFE_DIRECTORY: &str = "safe.directory";
const SSL_BACKEND: &str = "http.sslBackend";
const PROXY_AUTH_METHOD: &str = "http.proxyAuthMethod";
/// Set by the network option; its presence decides whether `http.sslBackend` is expected.
const NETWORK_MARKER: &str = "HTTPS_PROXY";

fn indexed(name: &str, prefix: &str) -> Option<usize> {
    let digits = name.strip_prefix(prefix)?;
    (!digits.is_empty() && digits.len() <= 2 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

/// Whether the runner treats this variable as one of the git settings.
pub fn is_git_config_key(name: &str) -> bool {
    name == COUNT || indexed(name, KEY_PREFIX).is_some() || indexed(name, VALUE_PREFIX).is_some()
}

/// The value of `GIT_CONFIG_VALUE_n` may be empty only where `GIT_CONFIG_KEY_n` is
/// `credential.helper`.
pub fn may_be_empty(name: &str, values: &BTreeMap<String, String>) -> bool {
    indexed(name, VALUE_PREFIX).is_some_and(|i| {
        values.get(&format!("{KEY_PREFIX}{i}")).map(String::as_str) == Some(CREDENTIAL_HELPER)
    })
}

/// A workspace as git compares `safe.directory` on Windows: forward slashes, no trailing slash,
/// no `\\?\` prefix. `None` unless it is a plain local drive path without wildcard, list or
/// quote characters (then no `safe.directory` entry is passed and git refuses the repository).
pub fn workspace_key(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    let key = text.replace('\\', "/");
    let key = key.trim_end_matches('/');
    let bytes = key.as_bytes();
    let plain = bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/'
        && !key.contains(['*', '?', '"', ';', '%', '\0'])
        && key[3..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
    plain.then(|| key.to_owned())
}

fn entries(attached: Option<&Path>, network: bool) -> Vec<(&'static str, String)> {
    let mut list = vec![(CREDENTIAL_HELPER, String::new())];
    if let Some(key) = attached.and_then(workspace_key) {
        // The folder itself, then the repositories below it.
        list.push((SAFE_DIRECTORY, key.clone()));
        list.push((SAFE_DIRECTORY, format!("{key}/*")));
    }
    if network {
        list.push((SSL_BACKEND, "openssl".to_owned()));
        list.push((PROXY_AUTH_METHOD, "basic".to_owned()));
    }
    list
}

fn to_map(list: &[(&str, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert(COUNT.to_owned(), list.len().to_string());
    for (i, (key, value)) in list.iter().enumerate() {
        map.insert(format!("{KEY_PREFIX}{i}"), (*key).to_owned());
        map.insert(format!("{VALUE_PREFIX}{i}"), value.clone());
    }
    map
}

/// The git settings for one run: `attached` is the workspace when it is an attached folder.
pub fn build(attached: Option<&Path>, network: bool) -> BTreeMap<String, String> {
    to_map(&entries(attached, network))
}

/// The runner's check against the request's workspace root: no git settings at all (and no
/// network option), or exactly the shape [`build`] makes.
pub fn validate_runner(
    values: &BTreeMap<String, String>,
    workspace: &Path,
) -> Result<(), &'static str> {
    const SHAPE: &str = "Git settings do not have the approved shape";
    let network = values.contains_key(NETWORK_MARKER);
    let present = values.keys().filter(|k| is_git_config_key(k)).count();
    let Some(count) = values.get(COUNT) else {
        // No settings: fine offline (the host always sends them; this only keeps the runner
        // tolerant), but the network option's ssl backend entry is then missing.
        return if present == 0 && !network {
            Ok(())
        } else {
            Err(SHAPE)
        };
    };
    if count.is_empty()
        || count.len() > 2
        || !count.bytes().all(|b| b.is_ascii_digit())
        || (count.len() == 2 && count.starts_with('0'))
    {
        return Err(SHAPE);
    }
    let count: usize = count.parse().map_err(|_| SHAPE)?;
    if count == 0 || present != 1 + 2 * count {
        return Err(SHAPE);
    }
    let mut list = Vec::new();
    for i in 0..count {
        let key = values.get(&format!("{KEY_PREFIX}{i}")).ok_or(SHAPE)?;
        let value = values.get(&format!("{VALUE_PREFIX}{i}")).ok_or(SHAPE)?;
        list.push((key.as_str(), value.as_str()));
    }
    // The only shapes: the host's own list, with the workspace pair or without it.
    let plain = entries(None, network);
    let attached = workspace_key(workspace).map(|_| entries(Some(workspace), network));
    let matches = |expected: &[(&str, String)]| {
        expected.len() == list.len()
            && expected
                .iter()
                .zip(&list)
                .all(|((key, value), (k, v))| key == k && value == v)
    };
    if matches(&plain) || attached.as_deref().is_some_and(matches) {
        Ok(())
    } else {
        Err(SHAPE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WS: &str = r"C:\Temp\ww-live\proj";
    const WS_KEY: &str = "C:/Temp/ww-live/proj";

    fn env(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert(COUNT.to_owned(), entries.len().to_string());
        for (i, (k, v)) in entries.iter().enumerate() {
            map.insert(format!("{KEY_PREFIX}{i}"), (*k).to_owned());
            map.insert(format!("{VALUE_PREFIX}{i}"), (*v).to_owned());
        }
        map
    }

    fn network_marker(map: &mut BTreeMap<String, String>) {
        map.insert(NETWORK_MARKER.into(), "http://run:x@127.0.0.1:60081".into());
    }

    fn pair() -> [(&'static str, String); 2] {
        [
            (SAFE_DIRECTORY, WS_KEY.to_owned()),
            (SAFE_DIRECTORY, format!("{WS_KEY}/*")),
        ]
    }

    #[test]
    fn the_host_always_resets_the_credential_helper() {
        let plain = build(None, false);
        assert_eq!(plain, env(&[(CREDENTIAL_HELPER, "")]));
        assert!(plain.keys().all(|k| is_git_config_key(k)));
        validate_runner(&plain, Path::new(WS)).unwrap();
    }

    #[test]
    fn the_safe_directory_pair_exists_only_for_an_attached_workspace() {
        let attached = build(Some(Path::new(WS)), false);
        let [first, second] = pair();
        assert_eq!(
            attached,
            env(&[
                (CREDENTIAL_HELPER, ""),
                (first.0, first.1.as_str()),
                (second.0, second.1.as_str()),
            ])
        );
        validate_runner(&attached, Path::new(WS)).unwrap();
        // The extended-length form names the same folder.
        assert_eq!(
            build(Some(Path::new(r"\\?\C:\Temp\ww-live\proj\")), false),
            attached
        );
        // Never `*`, never another folder.
        assert!(attached.values().all(|v| v != "*"));
        assert!(!build(None, true).values().any(|v| v.contains("ww-live")));
    }

    #[test]
    fn the_ssl_backend_exists_only_with_the_network_option() {
        let net = build(None, true);
        assert_eq!(
            net,
            env(&[
                (CREDENTIAL_HELPER, ""),
                (SSL_BACKEND, "openssl"),
                (PROXY_AUTH_METHOD, "basic"),
            ])
        );
        let both = build(Some(Path::new(WS)), true);
        let [first, second] = pair();
        assert_eq!(
            both,
            env(&[
                (CREDENTIAL_HELPER, ""),
                (first.0, first.1.as_str()),
                (second.0, second.1.as_str()),
                (SSL_BACKEND, "openssl"),
                (PROXY_AUTH_METHOD, "basic"),
            ])
        );
        assert!(
            !build(None, false)
                .values()
                .any(|v| v == "openssl" || v == "basic")
        );
        assert!(
            !build(Some(Path::new(WS)), false)
                .values()
                .any(|v| v == "basic")
        );
        let mut with_net = net;
        network_marker(&mut with_net);
        validate_runner(&with_net, Path::new(WS)).unwrap();
        let mut with_both = both;
        network_marker(&mut with_both);
        validate_runner(&with_both, Path::new(WS)).unwrap();
    }

    #[test]
    fn odd_workspaces_get_no_safe_directory_entry() {
        for odd in [
            r"\\server\share\proj",
            r"\\?\UNC\server\share\proj",
            r"relative\proj",
            r"C:\a;b",
            r#"C:\a"b"#,
            r"C:\a*",
            r"C:\a\..\b",
            r"C:\",
            "",
        ] {
            assert_eq!(workspace_key(Path::new(odd)), None, "{odd}");
            assert_eq!(
                build(Some(Path::new(odd)), false),
                env(&[(CREDENTIAL_HELPER, "")]),
                "{odd}"
            );
        }
        assert_eq!(workspace_key(Path::new(WS)).as_deref(), Some(WS_KEY));
    }

    #[test]
    fn the_runner_accepts_no_git_settings_at_all_without_network() {
        let plain = BTreeMap::from([("PATH".to_owned(), "x".to_owned())]);
        validate_runner(&plain, Path::new(WS)).unwrap();
        let mut net = BTreeMap::new();
        network_marker(&mut net);
        // The network option without its ssl backend entry is incomplete.
        assert!(validate_runner(&net, Path::new(WS)).is_err());
    }

    #[test]
    fn the_runner_rejects_every_other_shape() {
        let ws = Path::new(WS);
        let [first, second] = pair();
        let ok_attached = env(&[
            (CREDENTIAL_HELPER, ""),
            (first.0, first.1.as_str()),
            (second.0, second.1.as_str()),
        ]);
        validate_runner(&ok_attached, ws).unwrap();
        let bad = |map: BTreeMap<String, String>| validate_runner(&map, ws).is_err();
        // Wrong COUNT (too small, too large, not a number).
        for count in ["2", "4", "0", "", "x", "03", "1 "] {
            let mut map = ok_attached.clone();
            map.insert(COUNT.into(), count.into());
            assert!(bad(map), "count {count:?}");
        }
        // A missing entry half.
        for key in ["GIT_CONFIG_KEY_1", "GIT_CONFIG_VALUE_2", "GIT_CONFIG_COUNT"] {
            let mut map = ok_attached.clone();
            map.remove(key);
            assert!(bad(map), "{key}");
        }
        // An entry beyond COUNT.
        let mut extra = ok_attached.clone();
        extra.insert("GIT_CONFIG_KEY_3".into(), "core.pager".into());
        extra.insert("GIT_CONFIG_VALUE_3".into(), "x".into());
        assert!(bad(extra));
        // Unknown keys.
        assert!(bad(env(&[
            (CREDENTIAL_HELPER, ""),
            ("core.fsmonitor", "x")
        ])));
        assert!(bad(env(&[
            (CREDENTIAL_HELPER, ""),
            ("core.sshCommand", "x")
        ])));
        // A credential helper must be the empty reset, and must be there.
        assert!(bad(env(&[(CREDENTIAL_HELPER, "manager")])));
        assert!(bad(env(&[(CREDENTIAL_HELPER, "!sh")])));
        assert!(bad(env(&[(SAFE_DIRECTORY, WS_KEY)])));
        // safe.directory: another path, `*`, a parent, a sibling, other spellings.
        let both = format!("{WS_KEY}/*");
        for other in [
            "*",
            "C:/Temp/ww-live",
            "C:/Temp/ww-live/other",
            "C:/Temp/ww-live/proj/sub",
            "C:/Temp/ww-live/proj/",
            "C:\\Temp\\ww-live\\proj",
            "c:/temp/ww-live/proj",
            "C:/Temp/ww-live/proj/**",
            "C:/Temp/ww-live/proj/*/x",
            "",
            "%(prefix)/x",
            "/*",
        ] {
            assert!(
                bad(env(&[
                    (CREDENTIAL_HELPER, ""),
                    (SAFE_DIRECTORY, other),
                    (SAFE_DIRECTORY, both.as_str())
                ])),
                "{other:?}"
            );
            assert!(
                bad(env(&[
                    (CREDENTIAL_HELPER, ""),
                    (SAFE_DIRECTORY, WS_KEY),
                    (SAFE_DIRECTORY, other)
                ])),
                "{other:?}"
            );
        }
        // Only one of the pair, the pair reversed, or an extra entry.
        assert!(bad(env(&[
            (CREDENTIAL_HELPER, ""),
            (SAFE_DIRECTORY, WS_KEY)
        ])));
        assert!(bad(env(&[
            (CREDENTIAL_HELPER, ""),
            (SAFE_DIRECTORY, both.as_str()),
            (SAFE_DIRECTORY, WS_KEY)
        ])));
        assert!(bad(env(&[
            (CREDENTIAL_HELPER, ""),
            (SAFE_DIRECTORY, WS_KEY),
            (SAFE_DIRECTORY, both.as_str()),
            (SAFE_DIRECTORY, WS_KEY)
        ])));
        // The ssl backend without the network variables, or with another value.
        assert!(bad(env(&[
            (CREDENTIAL_HELPER, ""),
            (SSL_BACKEND, "openssl")
        ])));
        let mut net = env(&[(CREDENTIAL_HELPER, ""), (SSL_BACKEND, "schannel")]);
        network_marker(&mut net);
        assert!(bad(net));
        // The proxy auth method: only `basic`, only after the ssl backend, only with network.
        for method in ["negotiate", "ntlm", "any", "anyauth", "Basic", ""] {
            let mut net = env(&[
                (CREDENTIAL_HELPER, ""),
                (SSL_BACKEND, "openssl"),
                (PROXY_AUTH_METHOD, method),
            ]);
            network_marker(&mut net);
            assert!(bad(net), "{method:?}");
        }
        let mut missing = env(&[(CREDENTIAL_HELPER, ""), (SSL_BACKEND, "openssl")]);
        network_marker(&mut missing);
        assert!(bad(missing));
        let mut swapped = env(&[
            (CREDENTIAL_HELPER, ""),
            (PROXY_AUTH_METHOD, "basic"),
            (SSL_BACKEND, "openssl"),
        ]);
        network_marker(&mut swapped);
        assert!(bad(swapped));
        assert!(bad(env(&[
            (CREDENTIAL_HELPER, ""),
            (SSL_BACKEND, "openssl"),
            (PROXY_AUTH_METHOD, "basic"),
        ])));
        // An empty value anywhere else.
        assert!(bad(env(&[(CREDENTIAL_HELPER, ""), (SSL_BACKEND, "")])));
        // The workspace need not be attached: another workspace never matches the pair.
        assert!(validate_runner(&ok_attached, Path::new(r"C:\Temp\ww-live\other")).is_err());
        assert!(validate_runner(&ok_attached, Path::new(r"\\server\share")).is_err());
    }

    #[test]
    fn only_the_credential_helper_value_may_be_empty() {
        let map = env(&[(CREDENTIAL_HELPER, ""), ("core.x", "")]);
        assert!(may_be_empty("GIT_CONFIG_VALUE_0", &map));
        assert!(!may_be_empty("GIT_CONFIG_VALUE_1", &map));
        assert!(!may_be_empty("GIT_CONFIG_KEY_0", &map));
        assert!(!may_be_empty("GIT_CONFIG_COUNT", &map));
        assert!(!may_be_empty("GIT_CONFIG_VALUE_7", &map));
        assert!(!may_be_empty("PATH", &map));
    }

    #[test]
    fn key_names_are_recognised_exactly() {
        for name in [
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_12",
        ] {
            assert!(is_git_config_key(name), "{name}");
        }
        for name in [
            "GIT_CONFIG_KEY_",
            "GIT_CONFIG_KEY_x",
            "GIT_CONFIG_KEY_123",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG",
            "git_config_count",
        ] {
            assert!(!is_git_config_key(name), "{name}");
        }
    }
}
