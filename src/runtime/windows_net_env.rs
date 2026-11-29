//! Environment of a network-enabled payload (N2). The host sets these variables and nobody
//! else: the runner accepts exactly this key set, all or none, with strictly validated values.
//! Names are upper case because Windows environments are case-insensitive and the runner
//! refuses duplicates after folding.
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

pub const PROXY_KEYS: [&str; 3] = ["HTTPS_PROXY", "HTTP_PROXY", "PIP_PROXY"];
const CA_KEYS: [&str; 3] = ["GIT_SSL_CAINFO", "PIP_CERT", "SSL_CERT_FILE"];
// The git settings of the network option (`http.sslBackend=openssl`) are part of the git
// settings list every run gets (see `windows_git_env`), no longer a fixed entry here.
const FIXED: [(&str, &str); 3] = [
    ("NO_PROXY", ""),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("PIP_DISABLE_PIP_VERSION_CHECK", "1"),
];
const CEILING: &str = "GIT_CEILING_DIRECTORIES";
const PROXY_PREFIX: &str = "http://run:";
const CA_FILE: &str = "ca-bundle.crt";

pub fn is_network_environment_key(name: &str) -> bool {
    PROXY_KEYS.contains(&name)
        || CA_KEYS.contains(&name)
        || name == CEILING
        || FIXED.iter().any(|(key, _)| *key == name)
}

/// Only `NO_PROXY` is meant to be empty (so no host bypasses the proxy).
pub fn may_be_empty(name: &str) -> bool {
    name == "NO_PROXY"
}

/// The per-run proxy token: 64 lower-case hex digits (256 bits).
pub fn token_ok(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn proxy_url(port: u16, token: &str) -> String {
    format!("{PROXY_PREFIX}{token}@127.0.0.1:{port}")
}

/// Port of a well-formed proxy URL (loopback IPv4 only, `run` user, token format).
fn parse_proxy_url(url: &str) -> Result<u16, &'static str> {
    let rest = url
        .strip_prefix(PROXY_PREFIX)
        .ok_or("Proxy URL must be http://run:<token>@127.0.0.1:<port>")?;
    let (token, port) = rest
        .split_once("@127.0.0.1:")
        .ok_or("Proxy URL must name the loopback address")?;
    if !token_ok(token) {
        return Err("Proxy URL carries a malformed run token");
    }
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Proxy URL carries a malformed port");
    }
    match port.parse::<u16>() {
        Ok(port) if port >= 1024 => Ok(port),
        _ => Err("Proxy URL port is outside 1024-65535"),
    }
}

/// A plain absolute drive path: no traversal, list separators, quotes or NUL.
fn plain_absolute(path: &str) -> bool {
    let p = Path::new(path);
    p.is_absolute()
        && !path.starts_with(r"\\")
        && !path.contains([';', '"', '\0', '/', '%'])
        && p.components().all(|c| {
            matches!(
                c,
                Component::Prefix(_) | Component::RootDir | Component::Normal(_)
            )
        })
}

fn is_ca_path(path: &str) -> bool {
    plain_absolute(path)
        && Path::new(path)
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(CA_FILE))
}

/// Shared validation. `None` constraints are the runner's view (shape only); the host passes
/// what it knows: the exact CA file, the exact ceiling directory and the port range.
fn validate(
    values: &BTreeMap<String, String>,
    ports: Option<(u16, u16)>,
    ca: Option<&Path>,
    ceiling: Option<&Path>,
) -> Result<(), &'static str> {
    let present: Vec<_> = values
        .keys()
        .filter(|k| is_network_environment_key(k))
        .collect();
    if present.is_empty() {
        return Ok(());
    }
    let get = |name: &str| values.get(name).map(String::as_str);
    let mut port = None;
    for key in PROXY_KEYS {
        let url = get(key).ok_or("Network environment is incomplete")?;
        let found = parse_proxy_url(url)?;
        if port.replace(found).is_some_and(|earlier| earlier != found)
            || get(PROXY_KEYS[0]) != Some(url)
        {
            return Err("Proxy variables must agree");
        }
    }
    if let (Some(port), Some((start, end))) = (port, ports)
        && !(start..=end).contains(&port)
    {
        return Err("Proxy port is outside the provisioned range");
    }
    let first_ca = get(CA_KEYS[0]).ok_or("Network environment is incomplete")?;
    for key in CA_KEYS {
        let path = get(key).ok_or("Network environment is incomplete")?;
        if path != first_ca || !is_ca_path(path) {
            return Err("CA bundle variables must name one ca-bundle.crt path");
        }
    }
    if let Some(ca) = ca
        && Path::new(first_ca) != ca
    {
        return Err("CA bundle is not the provisioned one");
    }
    let dir = get(CEILING).ok_or("Network environment is incomplete")?;
    if !plain_absolute(dir) {
        return Err("GIT_CEILING_DIRECTORIES must be one plain absolute path");
    }
    if let Some(ceiling) = ceiling
        && Path::new(dir) != ceiling
    {
        return Err("GIT_CEILING_DIRECTORIES must be the workspace's parent");
    }
    for (key, expected) in FIXED {
        if get(key) != Some(expected) {
            return Err("A fixed network variable has another value");
        }
    }
    if present.len() != PROXY_KEYS.len() + CA_KEYS.len() + FIXED.len() + 1 {
        return Err("Network environment is incomplete");
    }
    Ok(())
}

/// The runner's check: the exact key set (all or none) with well-formed values.
pub fn validate_runner(values: &BTreeMap<String, String>) -> Result<(), &'static str> {
    validate(values, None, None, None)
}

/// The workspace's parent in the ordinary spelling git expects (never `\\?\`), checked to be
/// the same directory.
fn ceiling_directory(workspace: &Path) -> Result<PathBuf, &'static str> {
    let parent = workspace
        .parent()
        .ok_or("The workspace has no parent directory")?;
    super::windows_process_tree::ordinary_spelling(parent)
        .ok_or("The workspace's parent changes identity under Windows path normalization")
}

/// The host's check against what it provisioned and started.
pub fn validate_host(
    values: &BTreeMap<String, String>,
    ports: (u16, u16),
    ca: &Path,
    workspace: &Path,
) -> Result<(), &'static str> {
    // Without a parent (a drive root) no ceiling can be set, and no network is offered.
    let ceiling = ceiling_directory(workspace)?;
    validate(values, Some(ports), Some(ca), Some(&ceiling))
}

/// Builds the environment for one run and validates it before it is used.
pub fn build(
    port: u16,
    token: &str,
    ports: (u16, u16),
    ca_bundle: &Path,
    workspace: &Path,
) -> Result<BTreeMap<String, String>, &'static str> {
    let mut values = BTreeMap::new();
    let url = proxy_url(port, token);
    for key in PROXY_KEYS {
        values.insert(key.to_owned(), url.clone());
    }
    for key in CA_KEYS {
        values.insert(key.to_owned(), ca_bundle.to_string_lossy().into_owned());
    }
    let ceiling = ceiling_directory(workspace)?;
    values.insert(CEILING.into(), ceiling.to_string_lossy().into_owned());
    for (key, value) in FIXED {
        values.insert(key.into(), value.into());
    }
    validate_host(&values, ports, ca_bundle, workspace)?;
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const CA: &str = r"C:\root\toolchains\net\ca-bundle.crt";
    const WORKSPACE: &str = r"C:\work\proj";

    fn built() -> BTreeMap<String, String> {
        build(
            60081,
            TOKEN,
            (60080, 60089),
            Path::new(CA),
            Path::new(WORKSPACE),
        )
        .unwrap()
    }

    #[test]
    fn builds_exactly_the_documented_variables() {
        let env = built();
        assert_eq!(env.len(), 10);
        assert_eq!(
            env["HTTPS_PROXY"],
            format!("http://run:{TOKEN}@127.0.0.1:60081")
        );
        assert_eq!(env["HTTP_PROXY"], env["HTTPS_PROXY"]);
        assert_eq!(env["PIP_PROXY"], env["HTTPS_PROXY"]);
        assert_eq!(env["NO_PROXY"], "");
        assert_eq!(env["GIT_SSL_CAINFO"], CA);
        assert_eq!(env["PIP_CERT"], CA);
        assert_eq!(env["SSL_CERT_FILE"], CA);
        assert_eq!(env["GIT_CEILING_DIRECTORIES"], r"C:\work");
        assert_eq!(env["GIT_TERMINAL_PROMPT"], "0");
        // The git settings are not part of this set (windows_git_env builds them).
        assert!(env.keys().all(|k| !k.starts_with("GIT_CONFIG_")));
        assert!(env.keys().all(|k| is_network_environment_key(k)));
        // Names are upper case: the runner folds names and refuses duplicates.
        assert!(env.keys().all(|k| k == &k.to_ascii_uppercase()));
        validate_runner(&env).unwrap();
        // Without any network variable the check is a no-op (the usual offline run).
        validate_runner(&BTreeMap::from([("PATH".into(), "x".into())])).unwrap();
    }

    #[test]
    fn rejects_unsafe_or_partial_environments() {
        let bad = |change: &dyn Fn(&mut BTreeMap<String, String>)| {
            let mut env = built();
            change(&mut env);
            validate_runner(&env).is_err()
                || validate_host(&env, (60080, 60089), Path::new(CA), Path::new(WORKSPACE)).is_err()
        };
        // Not loopback, wrong scheme, user, token or port formats.
        for url in [
            format!("http://run:{TOKEN}@10.0.0.1:60081"),
            format!("http://run:{TOKEN}@localhost:60081"),
            format!("https://run:{TOKEN}@127.0.0.1:60081"),
            format!("http://evil:{TOKEN}@127.0.0.1:60081"),
            "http://run:short@127.0.0.1:60081".to_owned(),
            format!("http://run:{}@127.0.0.1:60081", TOKEN.to_uppercase()),
            format!("http://run:{TOKEN}@127.0.0.1:80"),
            format!("http://run:{TOKEN}@127.0.0.1:99999"),
            format!("http://run:{TOKEN}@127.0.0.1:"),
            format!("http://run:{TOKEN}@127.0.0.1:60081/x"),
            format!("http://run:{TOKEN}@127.0.0.1:60081@evil.example:80"),
            String::new(),
        ] {
            assert!(
                bad(&|e| drop(e.insert("HTTPS_PROXY".into(), url.clone()))),
                "{url}"
            );
        }
        // The proxy variables must agree; the port must lie in the provisioned range.
        assert!(bad(&|e| drop(e.insert(
            "HTTP_PROXY".into(),
            format!("http://run:{TOKEN}@127.0.0.1:60082")
        ))));
        let mut outside = built();
        for key in PROXY_KEYS {
            outside.insert(key.into(), proxy_url(60090, TOKEN));
        }
        validate_runner(&outside).unwrap(); // shape is fine for the runner ...
        assert!(
            validate_host(
                &outside,
                (60080, 60089),
                Path::new(CA),
                Path::new(WORKSPACE)
            )
            .is_err()
        ); // ... but the host knows the range
        // CA paths: other file, traversal, relative, list, different per variable.
        for path in [
            r"C:\root\toolchains\net\other.crt",
            r"C:\root\toolchains\net\..\ca-bundle.crt",
            r"toolchains\net\ca-bundle.crt",
            r"C:\a\ca-bundle.crt;C:\b\ca-bundle.crt",
            "C:/root/ca-bundle.crt",
            r"C:\Users\me\ca-bundle.crt", // plain, but not the provisioned file
        ] {
            let ok_for_runner = {
                let mut env = built();
                for key in CA_KEYS {
                    env.insert(key.into(), path.into());
                }
                validate_runner(&env).is_ok()
            };
            let mut env = built();
            for key in CA_KEYS {
                env.insert(key.into(), path.into());
            }
            assert!(
                validate_host(&env, (60080, 60089), Path::new(CA), Path::new(WORKSPACE)).is_err(),
                "{path}"
            );
            if path != r"C:\Users\me\ca-bundle.crt" {
                assert!(!ok_for_runner, "{path}");
            }
        }
        assert!(bad(&|e| drop(
            e.insert("PIP_CERT".into(), r"C:\x\ca-bundle.crt".into())
        )));
        // Ceiling: relative, list, wrong directory (host only), quotes.
        for dir in ["work", r"C:\a;C:\b", r"C:\a\..\b", r#"C:\a"b"#, ""] {
            assert!(
                bad(&|e| drop(e.insert(CEILING.into(), dir.into()))),
                "{dir}"
            );
        }
        let mut env = built();
        env.insert(CEILING.into(), r"C:\elsewhere".into());
        validate_runner(&env).unwrap();
        assert!(validate_host(&env, (60080, 60089), Path::new(CA), Path::new(WORKSPACE)).is_err());
        // Fixed values and completeness.
        assert!(bad(&|e| drop(
            e.insert("NO_PROXY".into(), "example.org".into())
        )));
        assert!(bad(&|e| drop(
            e.insert("GIT_TERMINAL_PROMPT".into(), "1".into())
        )));
        for key in built().keys() {
            assert!(bad(&|e| drop(e.remove(key))), "{key}");
        }
        // A root workspace has no parent to use as ceiling.
        assert!(
            build(
                60081,
                TOKEN,
                (60080, 60089),
                Path::new(CA),
                Path::new(r"C:\")
            )
            .is_err()
        );
    }

    #[test]
    fn only_no_proxy_may_be_empty_and_tokens_are_hex() {
        assert!(may_be_empty("NO_PROXY"));
        assert!(!may_be_empty("HTTPS_PROXY") && !may_be_empty("PIP_CERT"));
        assert!(token_ok(TOKEN));
        assert!(!token_ok(&TOKEN[1..]) && !token_ok(&TOKEN.replace('0', "g")));
        assert!(!is_network_environment_key("https_proxy"));
        assert!(!is_network_environment_key("PATH"));
    }

    #[test]
    fn the_ceiling_directory_uses_the_ordinary_spelling() {
        // A canonical (verbatim) workspace still yields a plain ceiling.
        let fixture = tempfile::tempdir().unwrap();
        let parent = fixture.path().canonicalize().unwrap();
        let workspace = parent.join("proj");
        std::fs::create_dir(&workspace).unwrap();
        assert!(workspace.to_string_lossy().starts_with(r"\\?\"));
        let env = build(60081, TOKEN, (60080, 60089), Path::new(CA), &workspace).unwrap();
        let ceiling = &env["GIT_CEILING_DIRECTORIES"];
        assert!(!ceiling.starts_with(r"\\"), "{ceiling}");
        assert_eq!(ceiling.as_str(), &parent.to_string_lossy()[4..]);
        // Neither side accepts a verbatim ceiling.
        let mut verbatim = env.clone();
        verbatim.insert(CEILING.into(), parent.to_string_lossy().into_owned());
        assert!(validate_runner(&verbatim).is_err());
        assert!(validate_host(&verbatim, (60080, 60089), Path::new(CA), &workspace).is_err());
        assert!(!plain_absolute(r"\\?\C:\work\"));
        assert!(!plain_absolute(r"\\server\share"));
        assert!(plain_absolute(r"C:\work"));
    }
}
