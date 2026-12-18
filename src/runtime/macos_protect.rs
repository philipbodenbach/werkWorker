//! macOS protection block of the Seatbelt profile (design 4.1 with the 10.2 changes).
//!
//! `block()` generates the static SBPL rules R1-R9 from the protected-path table;
//! `params()` turns a launch plan into `WORKSPACE_RE` plus the 28 slot parameters;
//! `check_exec_size()` refuses an `execve` that would fail with E2BIG. Both macOS backends call
//! them after the review guard began (`macos_review`).
use crate::core::{Result, WorkerError};
use crate::protected_paths::{self, Class, DEPENDENCY_DIRS};
use crate::runtime::launch_scan::LaunchPlan;
use std::path::Path;

// IMPL-BEGIN
/// At most this much text per slot parameter (design 4.1; compiles on macOS 26.6).
pub(super) const SLOT_BYTES: usize = 16 * 1024;
/// At most this much for all slot `-D` values together.
pub(super) const TOTAL_BYTES: usize = 448 * 1024;
pub(super) const SECRET_SLOTS: usize = 16;
pub(super) const PROTECTED_SLOTS: usize = 4;
pub(super) const ANCESTOR_SLOTS: usize = 8;
/// Safety margin below `kern.argmax`: the kernel also counts the executable path, the
/// `apple[]` strings and alignment, which this sum does not see.
pub(super) const EXEC_MARGIN: usize = 64 * 1024;
/// Used when `sysctl kern.argmax` cannot be read (the long-standing 256 KiB macOS value).
const ARGMAX_FALLBACK: usize = 256 * 1024;

fn unsafe_text(why: String) -> WorkerError {
    WorkerError::new("sandbox_scan_unsafe", format!("Seatbelt rule text: {why}"))
}

fn limit(why: String) -> WorkerError {
    WorkerError::new("sandbox_scan_limit", why)
}

/// Escape one text for an SBPL regex (design 4.1): letters, digits, `/`, `-`, `_`, space
/// and every byte >= 0x80 stay; `\` -> `\\`, `^` -> `\^`, `]` -> `[]]`, other ASCII
/// punctuation `c` -> `[c]`. ASCII control characters refuse.
pub(in crate::runtime) fn escape(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            c if c.is_ascii_control() => {
                return Err(unsafe_text(format!(
                    "a control character (U+{:04X}) in a path cannot be put into a profile",
                    c as u32
                )));
            }
            '/' | '-' | '_' => out.push(c),
            '\\' => out.push_str("\\\\"),
            '^' => out.push_str("\\^"),
            ']' => out.push_str("[]]"),
            c if c.is_ascii_punctuation() => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Spellings APFS treats as the same name as the ASCII letter (measured on APFS,
/// case-insensitive): upper and lower case, plus U+212A for `k` and U+017F for `s`. Other
/// look-alikes (dotted/dotless i, full-width, circled, mathematical letters, U+200C,
/// U+00AD, U+FEFF) are different names on APFS and are left out: a group holding every
/// spelling `protected_paths` folds makes sandbox-exec's regex compiler spin.
fn variants(letter: char) -> Vec<char> {
    let lower = letter.to_ascii_lowercase();
    let mut out = vec![lower, lower.to_ascii_uppercase()];
    match lower {
        'k' => out.push('\u{212A}'),
        's' => out.push('\u{17F}'),
        _ => {}
    }
    out
}

/// Full case-folding ligatures that APFS equates with their letter sequence.
const LIGATURES: [(char, &str); 9] = [
    ('\u{FB00}', "ff"),
    ('\u{FB01}', "fi"),
    ('\u{FB02}', "fl"),
    ('\u{FB03}', "ffi"),
    ('\u{FB04}', "ffl"),
    ('\u{FB05}', "st"),
    ('\u{FB06}', "st"),
    ('\u{DF}', "ss"),
    ('\u{1E9E}', "ss"),
];

fn letter_group(c: char) -> String {
    let spellings: Vec<String> = variants(c).iter().map(char::to_string).collect();
    format!("({})", spellings.join("|"))
}

/// Regex of a lower-case sequence: letters as groups, a span that a ligature can spell as
/// an alternation `(lig|letters)`, other characters escaped.
fn sequence(chars: &[char]) -> Result<String> {
    let Some(first) = chars.first() else {
        return Ok(String::new());
    };
    let text: String = chars.iter().collect();
    let longest = LIGATURES
        .iter()
        .filter(|(_, expansion)| text.starts_with(expansion))
        .map(|(_, expansion)| expansion.len())
        .max();
    let Some(len) = longest else {
        let head = if first.is_ascii_alphabetic() {
            letter_group(*first)
        } else {
            escape(&first.to_string())?
        };
        return Ok(head + &sequence(&chars[1..])?);
    };
    Ok(span(&chars[..len])? + &sequence(&chars[len..])?)
}

/// All spellings of a span that starts with a ligature expansion: the whole span as one
/// ligature, a shorter ligature followed by the rest, or the first letter followed by the
/// rest.
fn span(chars: &[char]) -> Result<String> {
    let text: String = chars.iter().collect();
    let mut alternatives: Vec<String> = Vec::new();
    for (ligature, expansion) in LIGATURES {
        if expansion == text {
            alternatives.push(ligature.to_string());
        }
    }
    for (ligature, expansion) in LIGATURES {
        if expansion.len() < text.len() && text.starts_with(expansion) {
            alternatives.push(format!(
                "{ligature}{}",
                sequence(&chars[expansion.len()..])?
            ));
        }
    }
    alternatives.push(letter_group(chars[0]) + &sequence(&chars[1..])?);
    Ok(format!("({})", alternatives.join("|")))
}

/// Regex text of one table name (lower case): see [`variants`] and [`LIGATURES`]; `.` is
/// `[.]`, `/` stays, other punctuation is escaped.
fn name_regex(name: &str) -> Result<String> {
    let chars: Vec<char> = name.chars().collect();
    sequence(&chars)
}

/// `(regex (string-append "^" WORKSPACE_RE "/(.*/)?" "<middle>" "<tail>"))`; the reader
/// refuses a literal over 1023 bytes, so callers pass middles well below that.
fn ws_regex(middle: &str, tail: &str) -> String {
    debug_assert!(middle.len() < 1000);
    format!(
        "(regex (string-append \"^\" (param \"WORKSPACE_RE\") \"/(.*/)?\" \"{middle}\" \"{tail}\"))"
    )
}

/// The static rules R1-R9, generated from the protected-path table. They replace the
/// profile's `.werkworker` line, which comes after the workspace write grant.
pub(in crate::runtime) fn block() -> String {
    let entries = protected_paths::builtin_entries();
    let class_of = |name: &str| protected_paths::classify(name).map(|(class, _)| class);
    let mut out = String::from(
        "; Protected-path block, generated from the table in protected_paths (design 4.1).\n",
    );
    let rule = |op: &str, tail: &str, class: Class, out: &mut String| {
        for (name, _) in entries.iter().filter(|(n, _)| class_of(n) == Some(class)) {
            let middle = name_regex(name).expect("table names contain no control character");
            out.push_str(&format!("(deny {op} {})\n", ws_regex(&middle, tail)));
        }
    };
    out.push_str("; R1 repository folders at any depth\n");
    rule("file-write*", "(/.*)?$", Class::Repository, &mut out);
    out.push_str("; R2 auto-run files and folders at any depth\n");
    rule("file-write*", "(/.*)?$", Class::AutoRun, &mut out);
    out.push_str("; R3 first parts of multi-component entries: no planting by rename or link\n");
    let mut firsts: Vec<&str> = Vec::new();
    for (name, _) in entries {
        if let Some((first, _)) = name.split_once('/')
            && !firsts.contains(&first)
        {
            firsts.push(first);
        }
    }
    for first in firsts {
        let middle = name_regex(first).expect("table names contain no control character");
        out.push_str(&format!("(deny file-write* {})\n", ws_regex(&middle, "$")));
    }
    out.push_str("; R4 dependency trees are not protected by R1-R3 (only inside the workspace)\n");
    let dependency: Vec<String> = DEPENDENCY_DIRS
        .iter()
        .map(|d| escape(d).expect("dependency folder names are plain"))
        .collect();
    out.push_str(&format!(
        "(if (string=? (param \"WRITABLE\") \"true\")\n    (allow file-write* (require-all (subpath (param \"WORKSPACE\")) {})))\n",
        ws_regex(&format!("({})", dependency.join("|")), "/")
    ));
    out.push_str("; R5 werkWorker state: unconditional, any depth, also inside dependency trees\n");
    for (name, _) in entries
        .iter()
        .filter(|(n, _)| class_of(n) == Some(Class::WwState))
    {
        let middle = name_regex(name).expect("table names contain no control character");
        out.push_str(&format!(
            "(deny file-read-data file-read-xattr file-write* {})\n",
            ws_regex(&middle, "(/.*)?$")
        ));
    }
    out.push_str("; R6-R8 per-launch slots, skipped when the parameter is empty\n");
    for (macro_name, ops, prefix, count) in [
        (
            "deny-secret-slot",
            "file-read-data file-read-xattr file-write*",
            "SECRETS_RE_",
            SECRET_SLOTS,
        ),
        (
            "deny-protected-slot",
            "file-write*",
            "PROTECTED_RE_",
            PROTECTED_SLOTS,
        ),
        (
            "deny-ancestor-slot",
            "file-write-unlink file-write-mode file-write-acl file-write-flags",
            "ANCESTORS_RE_",
            ANCESTOR_SLOTS,
        ),
    ] {
        out.push_str(&format!(
            "(define ({macro_name} slot)\n  (if (not (string=? (param slot) \"\"))\n      (deny {ops} (regex (param slot)))))\n"
        ));
        for i in 0..count {
            out.push_str(&format!("({macro_name} \"{prefix}{i}\")\n"));
        }
    }
    out.push_str("; R9 no directory clones\n(deny file-clone (vnode-type DIRECTORY))\n");
    out
}

/// Fill `slots` parameters in order with `^(p1|p2|...)<suffix>`; one slot holds at most
/// [`SLOT_BYTES`]. Unused slots stay empty. `suffix` starts with `)`.
fn pack(items: &[String], suffix: &str, slots: usize, label: &str) -> Result<Vec<String>> {
    let overflow = |what: String| {
        limit(format!(
            "The {label} protection list does not fit the {slots} slots of {SLOT_BYTES} bytes ({what}); the workspace has too many protected paths or names that are too long"
        ))
    };
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    for item in items {
        let alone = 2 + item.len() + suffix.len();
        if alone > SLOT_BYTES {
            return Err(overflow(format!("one path needs {alone} bytes")));
        }
        let joined = if current.is_empty() {
            2
        } else {
            current.len() + 1
        } + item.len()
            + suffix.len();
        if !current.is_empty() && joined > SLOT_BYTES {
            current.push_str(suffix);
            out.push(std::mem::take(&mut current));
        }
        if current.is_empty() {
            current.push_str("^(");
        } else {
            current.push('|');
        }
        current.push_str(item);
    }
    if !current.is_empty() {
        current.push_str(suffix);
        out.push(current);
    }
    if out.len() > slots {
        return Err(overflow(format!("it needs {} slots", out.len())));
    }
    out.resize(slots, String::new());
    Ok(out)
}

/// All slot `-D` values together may not exceed [`TOTAL_BYTES`].
fn check_total(sizes: &[usize]) -> Result<()> {
    let total: usize = sizes.iter().sum();
    if total > TOTAL_BYTES {
        return Err(limit(format!(
            "The protection parameters total {total} bytes; at most {TOTAL_BYTES} (448 KiB) are allowed"
        )));
    }
    Ok(())
}

fn absolute(root: &str, rel: &str) -> Result<String> {
    if rel == "." {
        return Ok(root.to_owned());
    }
    Ok(format!("{}/{}", root.trim_end_matches('/'), escape(rel)?))
}

fn unique(paths: impl Iterator<Item = Result<String>>) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for path in paths {
        let path = path?;
        if !out.contains(&path) {
            out.push(path);
        }
    }
    Ok(out)
}

/// The line of each profile template that the generated block replaces.
const WERKWORKER_LINE: &str =
    "(deny file-write* (subpath (string-append (param \"WORKSPACE\") \"/.werkworker\")))\n";

/// A profile template with its `.werkworker` line replaced by [`block`]. The rest of the
/// template is unchanged. Panics when the template lacks the line exactly once: the
/// templates are constants, and a test covers both.
pub(in crate::runtime) fn generate(template: &str) -> String {
    assert_eq!(
        template.matches(WERKWORKER_LINE).count(),
        1,
        "a profile template must hold the .werkworker line exactly once"
    );
    template.replacen(WERKWORKER_LINE, &block(), 1)
}

/// Every protection `-D` parameter of one launch, for both backends: `WORKSPACE_RE` and the
/// 28 slots, from the launch plan of the review guard.
pub(in crate::runtime) fn launch_params(
    plan: &LaunchPlan,
    root: &Path,
) -> Result<Vec<(String, String)>> {
    params(plan, root)
}

/// `WORKSPACE_RE` and the 28 slot parameters, in a fixed order (secrets, protected,
/// ancestors); an unused slot is `""`. The repository, auto-run and werkWorker objects of
/// the plan are covered by name in [`block`] and need no slot.
pub(super) fn params(plan: &LaunchPlan, root: &Path) -> Result<Vec<(String, String)>> {
    let root_text = root
        .to_str()
        .ok_or_else(|| unsafe_text("the workspace path is not UTF-8".into()))?;
    let root = escape(root_text)?;
    if root.len() > SLOT_BYTES {
        return Err(limit(format!(
            "WORKSPACE_RE needs {} bytes; at most {SLOT_BYTES} are allowed",
            root.len()
        )));
    }
    let secrets = unique(
        plan.objects
            .iter()
            .filter(|o| o.class == Class::Secret)
            .chain(&plan.secret_link_targets)
            .map(|o| absolute(&root, &o.path)),
    )?;
    let protected = unique(
        plan.extra_repository
            .iter()
            .map(|o| absolute(&root, &o.path)),
    )?;
    let ancestors = unique(plan.ancestors.iter().map(|a| absolute(&root, &a.path)))?;
    let mut out = vec![("WORKSPACE_RE".to_owned(), root)];
    for (prefix, label, paths, suffix, count) in [
        ("SECRETS_RE_", "SECRETS", secrets, ")(/.*)?$", SECRET_SLOTS),
        (
            "PROTECTED_RE_",
            "PROTECTED",
            protected,
            ")(/.*)?$",
            PROTECTED_SLOTS,
        ),
        (
            "ANCESTORS_RE_",
            "ANCESTORS",
            ancestors,
            ")$",
            ANCESTOR_SLOTS,
        ),
    ] {
        for (i, value) in pack(&paths, suffix, count, label)?.into_iter().enumerate() {
            out.push((format!("{prefix}{i}"), value));
        }
    }
    let sizes: Vec<usize> = out.iter().skip(1).map(|(_, v)| v.len()).collect();
    check_total(&sizes)?;
    Ok(out)
}

fn argmax() -> usize {
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated; `value` and `size` describe a valid c_int.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.argmax".as_ptr(),
            (&raw mut value).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && value > 0 {
        value as usize
    } else {
        ARGMAX_FALLBACK
    }
}

/// What makes a command line too big (design 13.5 M4): the message names the real cause.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Oversize {
    /// Decide from the sizes: the arguments and environment alone, or the `-D` values.
    Measured,
    /// The payload was checked on its own before; the rest is the profile and its `-D` values.
    Paths,
}

fn cost(len: usize) -> usize {
    // Each string costs its bytes, its NUL and one 8-byte pointer.
    len + 1 + 8
}

#[cfg(test)]
fn check_exec_size_with(
    argmax: usize,
    argv: &[String],
    env: &[String],
    params: &[(String, String)],
) -> Result<()> {
    check_size(argmax, argv, env, params, Oversize::Measured)
}

fn check_size(
    argmax: usize,
    argv: &[String],
    env: &[String],
    params: &[(String, String)],
    cause: Oversize,
) -> Result<()> {
    let own: usize = argv.iter().map(|a| cost(a.len())).sum::<usize>()
        + env.iter().map(|e| cost(e.len())).sum::<usize>();
    let paths: usize = params
        .iter()
        .map(|(k, v)| cost("-D".len()) + cost(k.len() + 1 + v.len()))
        .sum();
    let needed = own + paths;
    let allowed = argmax.saturating_sub(EXEC_MARGIN);
    if needed <= allowed {
        return Ok(());
    }
    if cause == Oversize::Measured && own > allowed {
        return Err(limit(format!(
            "The command's own arguments and environment need {own} bytes, more than kern.argmax \
             {argmax} minus a {EXEC_MARGIN}-byte margin allows; use fewer or shorter arguments"
        )));
    }
    Err(limit(format!(
        "The sandbox-exec command line needs {needed} bytes (arguments, environment and -D \
         values), more than kern.argmax {argmax} minus a {EXEC_MARGIN}-byte margin; the \
         workspace has too many protected paths"
    )))
}

/// Refuse an `execve` of sandbox-exec that would fail with E2BIG. `argv` is the command
/// line without the `-D` pairs, which are added from `params`; `env` is `KEY=VALUE` text. The
/// message names the cause: the command's own arguments, or the protected paths.
#[cfg(test)]
pub(in crate::runtime) fn check_exec_size(
    argv: &[String],
    env: &[String],
    params: &[(String, String)],
) -> Result<()> {
    check_exec_size_with(argmax(), argv, env, params)
}

/// The payload's own arguments and environment, without the profile and its `-D` values: the
/// part the command itself is responsible for.
pub(in crate::runtime) fn check_payload_size(argv: &[String], env: &[String]) -> Result<()> {
    check_size(argmax(), argv, env, &[], Oversize::Measured)
}

/// The whole command line when the profile and the `-D` values are part of `argv` already and
/// the payload alone was checked with [`check_payload_size`]: a failure is the paths' fault.
pub(in crate::runtime) fn check_full_size(argv: &[String], env: &[String]) -> Result<()> {
    check_size(argmax(), argv, env, &[], Oversize::Paths)
}
// IMPL-END

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protected_paths::EntryKind;
    use crate::runtime::launch_scan::{ObjectKind, ScanAncestor, ScanObject};
    use std::path::PathBuf;
    use std::process::Command;

    fn code(r: Result<impl std::fmt::Debug>) -> String {
        r.unwrap_err().code
    }

    // ----------------------------------------------------------------- unit tests

    #[test]
    fn escaping_table() {
        for c in "abcXYZ019/-_ ".chars() {
            assert_eq!(escape(&c.to_string()).unwrap(), c.to_string(), "{c:?}");
        }
        assert_eq!(escape("\\").unwrap(), "\\\\");
        assert_eq!(escape("^").unwrap(), "\\^");
        assert_eq!(escape("]").unwrap(), "[]]");
        for c in (0x21u8..0x7f)
            .map(char::from)
            .filter(char::is_ascii_punctuation)
        {
            if matches!(c, '/' | '-' | '_' | '\\' | '^' | ']') {
                continue;
            }
            assert_eq!(escape(&c.to_string()).unwrap(), format!("[{c}]"), "{c:?}");
        }
        for b in (0u8..0x20).chain([0x7f]) {
            assert_eq!(
                code(escape(&char::from(b).to_string())),
                "sandbox_scan_unsafe",
                "{b}"
            );
        }
        let multi = "sch\u{fc}ssel \u{4e16}\u{1f389}.key";
        assert_eq!(
            escape(multi).unwrap(),
            "sch\u{fc}ssel \u{4e16}\u{1f389}[.]key"
        );
        assert_eq!(
            escape("a[b] c]d e^f g\\h").unwrap(),
            "a[[]b[]] c[]]d e\\^f g\\\\h"
        );
    }

    #[test]
    fn name_groups_are_the_apfs_spellings() {
        assert_eq!(variants('a'), vec!['a', 'A']);
        assert_eq!(variants('k'), vec!['k', 'K', '\u{212A}']);
        assert_eq!(variants('s'), vec!['s', 'S', '\u{17F}']);
        assert_eq!(variants('i'), vec!['i', 'I']);
        assert_eq!(
            name_regex(".husky").unwrap(),
            "[.](h|H)(u|U)(s|S|\u{17F})(k|K|\u{212A})(y|Y)"
        );
        assert_eq!(
            name_regex(".config").unwrap(),
            "[.](c|C)(o|O)(n|N)(\u{FB01}|(f|F)(i|I))(g|G)"
        );
        assert_eq!(
            name_regex("rust").unwrap(),
            "(r|R)(u|U)(\u{FB05}|\u{FB06}|(s|S|\u{17F})(t|T))"
        );
        assert!(
            name_regex("workflows")
                .unwrap()
                .contains("(\u{FB02}|(f|F)(l|L))")
        );
        assert_eq!(
            name_regex("ffi").unwrap(),
            "(\u{FB03}|\u{FB00}(i|I)|(f|F)(\u{FB01}|(f|F)(i|I)))"
        );
        assert_eq!(name_regex("a-b_1").unwrap(), "(a|A)-(b|B)_1");
        assert!(name_regex(".github/workflows").unwrap().contains('/'));
    }

    #[test]
    fn block_holds_only_apfs_spellings() {
        let allowed: std::collections::BTreeSet<char> =
            "\u{212A}\u{17F}\u{FB00}\u{FB01}\u{FB02}\u{FB03}\u{FB04}\u{FB05}\u{FB06}\u{DF}\u{1E9E}"
                .chars()
                .collect();
        let text = block();
        let found: std::collections::BTreeSet<char> =
            text.chars().filter(|c| !c.is_ascii()).collect();
        assert_eq!(
            found.difference(&allowed).collect::<Vec<_>>(),
            Vec::<&char>::new()
        );
        for c in [
            '\u{FB01}', '\u{FB02}', '\u{FB05}', '\u{FB06}', '\u{212A}', '\u{17F}',
        ] {
            assert!(found.contains(&c), "{c:?}");
        }
        for line in text.lines() {
            for literal in line.split('"').skip(1).step_by(2) {
                assert!(
                    literal.len() < 1000,
                    "literal over the reader limit: {literal}"
                );
            }
        }
    }

    #[test]
    fn every_table_entry_and_dependency_dir_is_present() {
        let text = block();
        assert!(!text.is_empty());
        for (name, _) in protected_paths::builtin_entries() {
            let wanted = name_regex(name).unwrap();
            assert!(text.contains(&wanted), "missing table entry {name}");
        }
        for dir in DEPENDENCY_DIRS {
            assert!(text.contains(&escape(dir).unwrap()), "missing {dir}");
        }
        let r4 = text
            .lines()
            .find(|l| l.contains("subpath (param \"WORKSPACE\")"))
            .unwrap();
        assert!(
            r4.contains("(node_modules|site-packages|dist-packages)"),
            "{r4}"
        );
        for slot in 0..SECRET_SLOTS {
            assert!(text.contains(&format!("\"SECRETS_RE_{slot}\"")), "{slot}");
        }
        for slot in 0..PROTECTED_SLOTS {
            assert!(text.contains(&format!("\"PROTECTED_RE_{slot}\"")));
        }
        for slot in 0..ANCESTOR_SLOTS {
            assert!(text.contains(&format!("\"ANCESTORS_RE_{slot}\"")));
        }
        assert!(text.contains("file-write-unlink file-write-mode file-write-acl file-write-flags"));
        assert!(
            text.trim_end()
                .ends_with("(deny file-clone (vnode-type DIRECTORY))")
        );
        assert!(!text.contains("werkworker"), "no name is written by hand");
    }

    #[test]
    fn block_rule_order_and_kinds() {
        let text = block();
        let at = |needle: &str| text.find(needle).unwrap_or_else(|| panic!("{needle}"));
        let r1 = at("(deny file-write* (regex");
        let r4 = at("(allow file-write* (require-all");
        let r5 = at("(deny file-read-data file-read-xattr file-write* (regex");
        let r6 = at("(define (deny-secret-slot");
        let r9 = at("(deny file-clone");
        assert!(r1 < r4 && r4 < r5 && r5 < r6 && r6 < r9);
        // R3 first parts are `$`-anchored without suffix; the others carry (/.*)?$.
        assert!(text.contains(&format!("\"{}\" \"$\"", name_regex(".github").unwrap())));
        assert!(text.contains(&format!("\"{}\" \"$\"", name_regex(".cargo").unwrap())));
        assert!(text.contains(&format!("\"{}\" \"(/.*)?$\"", name_regex(".git").unwrap())));
    }

    #[test]
    fn golden_block() {
        use sha2::{Digest, Sha256};
        let text = block();
        let digest: String = Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest,
            GOLDEN_SHA256,
            "block() changed ({} bytes); new text follows\n{text}",
            text.len()
        );
    }

    fn items(n: usize, len: usize) -> Vec<String> {
        (0..n)
            .map(|i| format!("/{:0>w$}", i, w = len - 1))
            .collect()
    }

    #[test]
    fn packing_boundaries() {
        // One slot: "^(" + items + ")(/.*)?$"; exactly 16 KiB fits, one byte more does not.
        let suffix = ")(/.*)?$";
        let overhead = 2 + suffix.len();
        let pad = |len: usize| format!("/{}", "a".repeat(len - 1));
        let exact = vec![pad(SLOT_BYTES - overhead)];
        let slots = pack(&exact, suffix, 2, "SECRETS").unwrap();
        assert_eq!(slots[0].len(), SLOT_BYTES);
        assert_eq!(slots[1], "");
        let over = vec![pad(SLOT_BYTES - overhead + 1)];
        let error = pack(&over, suffix, 2, "SECRETS").unwrap_err();
        assert_eq!(error.code, "sandbox_scan_limit");
        assert!(error.message.contains("SECRETS"), "{}", error.message);
        // Two items spill into the second slot when the second does not fit by one byte.
        let first = pad(SLOT_BYTES - overhead - 4);
        let spill = vec![first.clone(), "/bb".into(), "/c".into()];
        let slots = pack(&spill, suffix, 2, "SECRETS").unwrap();
        assert!(slots[0].len() <= SLOT_BYTES);
        assert_eq!(slots[1], "^(/c)(/.*)?$");
        // Group overflow: more than `slots` full slots refuses and names the group.
        let many = items(5000, 20);
        let error = pack(&many, suffix, 4, "PROTECTED").unwrap_err();
        assert_eq!(error.code, "sandbox_scan_limit");
        assert!(error.message.contains("PROTECTED") && error.message.contains("16"));
        assert_eq!(pack(&[], suffix, 4, "X").unwrap(), vec![String::new(); 4]);
    }

    #[test]
    fn total_limit_is_448_kib() {
        assert_eq!(TOTAL_BYTES, 448 * 1024);
        check_total(&[TOTAL_BYTES]).unwrap();
        let error = check_total(&[TOTAL_BYTES, 1]).unwrap_err();
        assert_eq!(error.code, "sandbox_scan_limit");
        assert!(error.message.contains("448"), "{}", error.message);
        assert_eq!(SECRET_SLOTS + PROTECTED_SLOTS + ANCESTOR_SLOTS, 28);
        assert_eq!(28 * SLOT_BYTES, TOTAL_BYTES);
    }

    fn object(path: &str, class: Class) -> ScanObject {
        ScanObject {
            path: path.into(),
            class,
            kind: ObjectKind::File,
            dev: 1,
            ino: 2,
            nlink: 1,
            ctime_ns: 0,
            size: 0,
            in_dependency_tree: false,
        }
    }

    fn plan(secrets: &[&str], protected: &[&str], ancestors: &[&str]) -> LaunchPlan {
        LaunchPlan {
            objects: secrets
                .iter()
                .map(|p| object(p, Class::Secret))
                .chain([
                    object(".git", Class::Repository),
                    object(".werkworker", Class::WwState),
                ])
                .collect(),
            ancestors: ancestors
                .iter()
                .map(|p| ScanAncestor {
                    path: (*p).into(),
                    dev: 1,
                    ino: 2,
                })
                .collect(),
            extra_repository: protected
                .iter()
                .map(|p| object(p, Class::Repository))
                .collect(),
            secret_link_targets: Vec::new(),
            walked_entries: 0,
        }
    }

    fn get<'a>(p: &'a [(String, String)], name: &str) -> &'a str {
        &p.iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("{name}"))
            .1
    }

    #[test]
    fn params_layout_suffixes_and_order() {
        let mut p = plan(&["a/.env", "."], &["bare", "x y/z.git"], &["a", "a/b"]);
        p.secret_link_targets
            .push(object("t/key.pem", Class::Secret));
        let out = params(&p, Path::new("/w s/r[1]")).unwrap();
        let names: Vec<&str> = out.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names.len(), 29);
        assert_eq!(names[0], "WORKSPACE_RE");
        assert_eq!(names[1], "SECRETS_RE_0");
        assert_eq!(names[16], "SECRETS_RE_15");
        assert_eq!(names[17], "PROTECTED_RE_0");
        assert_eq!(names[21], "ANCESTORS_RE_0");
        assert_eq!(names[28], "ANCESTORS_RE_7");
        assert_eq!(get(&out, "WORKSPACE_RE"), "/w s/r[[]1[]]");
        assert_eq!(
            get(&out, "SECRETS_RE_0"),
            "^(/w s/r[[]1[]]/a/[.]env|/w s/r[[]1[]]|/w s/r[[]1[]]/t/key[.]pem)(/.*)?$"
        );
        assert_eq!(get(&out, "SECRETS_RE_1"), "");
        assert_eq!(
            get(&out, "PROTECTED_RE_0"),
            "^(/w s/r[[]1[]]/bare|/w s/r[[]1[]]/x y/z[.]git)(/.*)?$"
        );
        // ANCESTORS are exact: no suffix.
        assert_eq!(
            get(&out, "ANCESTORS_RE_0"),
            "^(/w s/r[[]1[]]/a|/w s/r[[]1[]]/a/b)$"
        );
        for n in ["PROTECTED_RE_1", "ANCESTORS_RE_1"] {
            assert_eq!(get(&out, n), "");
        }
        // Empty plan: every slot empty; root "/" does not double the slash.
        let out = params(&plan(&[], &[], &[]), Path::new("/")).unwrap();
        assert!(out.iter().skip(1).all(|(_, v)| v.is_empty()));
        let out = params(&plan(&["x/.env"], &[], &[]), Path::new("/")).unwrap();
        assert_eq!(get(&out, "SECRETS_RE_0"), "^(/x/[.]env)(/.*)?$");
        // Control characters and non-UTF-8 roots refuse.
        assert_eq!(
            code(params(&plan(&["a\nb"], &[], &[]), Path::new("/w"))),
            "sandbox_scan_unsafe"
        );
        let bad = std::ffi::OsString::from_vec_bytes(&[b'/', 0xff]);
        assert_eq!(
            code(params(&plan(&[], &[], &[]), Path::new(&bad))),
            "sandbox_scan_unsafe"
        );
    }

    trait FromVecBytes {
        fn from_vec_bytes(b: &[u8]) -> Self;
    }
    impl FromVecBytes for std::ffi::OsString {
        fn from_vec_bytes(b: &[u8]) -> Self {
            use std::os::unix::ffi::OsStringExt;
            Self::from_vec(b.to_vec())
        }
    }

    #[test]
    fn params_overflow_groups() {
        let names: Vec<String> = (0..2000).map(|i| format!("dir/{i:0>60}/.env")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        // ~2000 * 75 B = 150 KB: needs 10 of the 16 secret slots.
        let out = params(&plan(&refs, &[], &[]), Path::new("/w")).unwrap();
        assert!(!get(&out, "SECRETS_RE_9").is_empty());
        assert!(out.iter().all(|(_, v)| v.len() <= SLOT_BYTES));
        let names: Vec<String> = (0..4000).map(|i| format!("dir/{i:0>60}/.env")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let error = params(&plan(&refs, &[], &[]), Path::new("/w")).unwrap_err();
        assert_eq!(error.code, "sandbox_scan_limit");
        assert!(error.message.contains("SECRETS"), "{}", error.message);
        let names: Vec<String> = (0..2500).map(|i| format!("a/{i:0>60}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let error = params(&plan(&[], &[], &refs), Path::new("/w")).unwrap_err();
        assert!(error.message.contains("ANCESTORS"), "{}", error.message);
        let long = "a".repeat(20_000);
        let error = params(&plan(&[], &[], &[]), Path::new(&format!("/{long}"))).unwrap_err();
        assert_eq!(error.code, "sandbox_scan_limit");
        assert!(error.message.contains("WORKSPACE_RE"));
    }

    #[test]
    fn exec_size_check() {
        let params = vec![("A".to_owned(), "x".repeat(1000))];
        let argv = vec!["sandbox-exec".to_owned(), "-p".into(), "y".repeat(500)];
        let env = vec!["PATH=/usr/bin".to_owned()];
        check_exec_size_with(EXEC_MARGIN + 10_000, &argv, &env, &params).unwrap();
        let error = check_exec_size_with(EXEC_MARGIN + 1_000, &argv, &env, &params).unwrap_err();
        assert_eq!(error.code, "sandbox_scan_limit");
        assert!(error.message.contains("argmax") || error.message.contains("kern.argmax"));
        assert_eq!(
            code(check_exec_size_with(1000, &argv, &env, &params)),
            "sandbox_scan_limit"
        );
        // The real limit of this machine accepts a small command line.
        check_exec_size(&argv, &env, &params).unwrap();
        let huge = vec![("A".to_owned(), "x".repeat(4 * 1024 * 1024))];
        assert_eq!(
            code(check_exec_size(&argv, &env, &huge)),
            "sandbox_scan_limit"
        );
    }

    #[test]
    fn the_size_message_names_the_real_cause() {
        let env = vec!["PATH=/usr/bin".to_owned()];
        let small = vec![("A".to_owned(), "x".repeat(100))];
        let big = vec![("A".to_owned(), "x".repeat(50_000))];
        let argmax = EXEC_MARGIN + 20_000;
        // The payload's own arguments are too big: never blamed on the protected paths.
        let argv = vec!["sandbox-exec".to_owned(), "y".repeat(30_000)];
        let error = check_exec_size_with(argmax, &argv, &env, &small).unwrap_err();
        assert!(error.message.contains("own arguments"), "{}", error.message);
        assert!(
            !error.message.contains("protected paths"),
            "{}",
            error.message
        );
        // The -D values are too big: named as the protected paths.
        let argv = vec!["sandbox-exec".to_owned(), "y".repeat(100)];
        let error = check_exec_size_with(argmax, &argv, &env, &big).unwrap_err();
        assert!(
            error.message.contains("protected paths"),
            "{}",
            error.message
        );
        assert!(
            !error.message.contains("own arguments"),
            "{}",
            error.message
        );
        // A full command line is the paths' fault once the payload was checked on its own.
        let full = vec!["sandbox-exec".to_owned(), "y".repeat(30_000)];
        let error = check_size(argmax, &full, &env, &[], Oversize::Paths).unwrap_err();
        assert!(
            error.message.contains("protected paths"),
            "{}",
            error.message
        );
    }

    // ------------------------------------------------------- real sandbox-exec tests

    /// Hard limit per sandbox-exec run.
    const RUN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
    const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
    /// A tiny C tool (the profile forbids fork, so no shell or coreutils): it runs the
    /// operations given as arguments, `;` separated, and stops with 1 at the first failure.
    const HELPER_C: &str = r#"#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/acl.h>
#include <sys/clonefile.h>
static int mkdirp(char *p) {
  for (char *s = p + 1; *s; s++) if (*s == '/') { *s = 0; mkdir(p, 0755); *s = '/'; }
  return mkdir(p, 0755) && errno != EEXIST;
}
static int slurp(const char *p) {
  char b[4096]; int f = open(p, O_RDONLY); if (f < 0) return 1;
  while (read(f, b, sizeof b) > 0) {} close(f); return 0;
}
static int put(const char *p, const char *t, int flags) {
  int f = open(p, O_WRONLY | O_CREAT | flags, 0644); if (f < 0) return 1;
  int r = write(f, t, strlen(t)) < 0; close(f); return r;
}
static int run(int n, char **a) {
  const char *op = a[0];
  if (!strcmp(op, "cat") && n == 2) return slurp(a[1]);
  if (!strcmp(op, "write") && n == 3) return put(a[1], a[2], O_TRUNC);
  if (!strcmp(op, "append") && n == 3) return put(a[1], a[2], O_APPEND);
  if (!strcmp(op, "mkdir") && n == 2) return mkdir(a[1], 0755);
  if (!strcmp(op, "mkdirp") && n == 2) return mkdirp(a[1]);
  if (!strcmp(op, "mv") && n == 3) return rename(a[1], a[2]);
  if (!strcmp(op, "ln") && n == 3) return link(a[1], a[2]);
  if (!strcmp(op, "lns") && n == 3) return symlink(a[1], a[2]);
  if (!strcmp(op, "rm") && n == 2) return unlink(a[1]);
  if (!strcmp(op, "rmdir") && n == 2) return rmdir(a[1]);
  if (!strcmp(op, "chmod") && n == 3) return chmod(a[2], (mode_t)strtol(a[1], 0, 8));
  if (!strcmp(op, "chflags") && n == 3) return chflags(a[2], strcmp(a[1], "uchg") ? 0 : UF_IMMUTABLE);
  if (!strcmp(op, "aclset") && n == 2) {
    acl_t acl = acl_from_text("!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:delete");
    if (!acl) return 1; int r = acl_set_file(a[1], ACL_TYPE_EXTENDED, acl); acl_free(acl); return r;
  }
  if (!strcmp(op, "aclclear") && n == 2) { acl_t e = acl_init(0); int r = acl_set_file(a[1], ACL_TYPE_EXTENDED, e); acl_free(e); return r; }
  if (!strcmp(op, "clone") && n == 3) return clonefile(a[1], a[2], 0);
  if (!strcmp(op, "swap") && n == 3) return renamex_np(a[1], a[2], RENAME_SWAP);
  if (!strcmp(op, "stat") && n == 2) { struct stat s; return lstat(a[1], &s); }
  if (!strcmp(op, "listdir") && n == 2) {
    DIR *d = opendir(a[1]); if (!d) return 1; while (readdir(d)) {} closedir(d); return 0;
  }
  if (!strcmp(op, "has") && n == 3) {
    DIR *d = opendir(a[1]); if (!d) return 1; struct dirent *e; int found = 1;
    while ((e = readdir(d))) if (!strcmp(e->d_name, a[2])) found = 0;
    closedir(d); return found;
  }
  fprintf(stderr, "unknown operation %s/%d\n", op, n); return 2;
}
int main(int c, char **v) {
  int start = 1;
  for (int i = 1; i <= c; i++) {
    if (i == c || !strcmp(v[i], ";")) {
      if (i > start) {
        errno = 0;
        if (run(i - start, v + start)) { fprintf(stderr, "%s: %s\n", v[start], strerror(errno)); return 1; }
      }
      start = i + 1;
    }
  }
  return 0;
}
"#;

    fn require() -> bool {
        std::env::var_os("REQUIRE_SANDBOX").is_some()
    }

    struct Lab {
        _dir: tempfile::TempDir,
        helper: PathBuf,
    }

    impl Lab {
        fn new() -> Option<Lab> {
            let usable = Command::new(SANDBOX_EXEC)
                .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !usable {
                assert!(!require(), "REQUIRE_SANDBOX: sandbox-exec is unusable");
                eprintln!("SKIP real sandbox: sandbox-exec unusable; set REQUIRE_SANDBOX=1 in CI");
                return None;
            }
            let dir = tempfile::tempdir().unwrap();
            let source = dir.path().join("helper.c");
            let helper = dir.path().join("helper");
            std::fs::write(&source, HELPER_C).unwrap();
            let compiled = Command::new("/usr/bin/cc")
                .arg(&source)
                .arg("-o")
                .arg(&helper)
                .output();
            match compiled {
                Ok(o) if o.status.success() => {}
                other => {
                    assert!(!require(), "REQUIRE_SANDBOX: cc failed: {other:?}");
                    eprintln!("SKIP real sandbox: /usr/bin/cc missing or failing: {other:?}");
                    return None;
                }
            }
            Some(Lab { _dir: dir, helper })
        }
    }

    type Setup = Box<dyn Fn(&Path, &Path)>;

    struct Case {
        name: String,
        setup: Setup,
        secrets: Vec<String>,
        protected: Vec<String>,
        ancestors: Vec<String>,
        action: Vec<String>,
        denied: bool,
        writable: bool,
    }

    fn case(name: &str, action: &str, denied: bool) -> Case {
        let tokens: Vec<&str> = action.split(' ').collect();
        case_v(name, &tokens, denied)
    }

    fn case_v(name: &str, action: &[&str], denied: bool) -> Case {
        Case {
            name: name.into(),
            setup: Box::new(|_, _| {}),
            secrets: vec![],
            protected: vec![],
            ancestors: vec![],
            action: action.iter().map(|s| (*s).to_owned()).collect(),
            denied,
            writable: true,
        }
    }

    impl Case {
        fn setup(mut self, f: impl Fn(&Path, &Path) + 'static) -> Self {
            self.setup = Box::new(f);
            self
        }
        fn secrets(mut self, s: &[&str]) -> Self {
            self.secrets = s.iter().map(|x| (*x).to_owned()).collect();
            self
        }
        fn protected(mut self, s: &[&str]) -> Self {
            self.protected = s.iter().map(|x| (*x).to_owned()).collect();
            self
        }
        fn ancestors(mut self, s: &[&str]) -> Self {
            self.ancestors = s.iter().map(|x| (*x).to_owned()).collect();
            self
        }
    }

    fn put(ws: &Path, rel: &str, text: &str) {
        let path = ws.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn mkdirs(ws: &Path, rel: &str) {
        std::fs::create_dir_all(ws.join(rel)).unwrap();
    }

    fn refs(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }

    fn profile(with_block: bool) -> String {
        assert!(super::super::PROFILE_TEMPLATE.contains(WERKWORKER_LINE));
        let replacement = if with_block { block() } else { String::new() };
        super::super::PROFILE_TEMPLATE.replacen(WERKWORKER_LINE, &replacement, 1)
    }

    fn run(
        lab: &Lab,
        profile_text: &str,
        params: &[(String, String)],
        ws: &Path,
        pt: &Path,
        writable: bool,
        tokens: &[String],
    ) -> std::process::Output {
        let mut command = Command::new(SANDBOX_EXEC);
        command.args(["-p", profile_text]);
        for (k, v) in [
            ("WORKSPACE", ws.to_str().unwrap()),
            ("PRIVATE_TMP", pt.to_str().unwrap()),
            ("WRITABLE", if writable { "true" } else { "false" }),
        ] {
            command.arg("-D").arg(format!("{k}={v}"));
        }
        for (k, v) in params {
            command.arg("-D").arg(format!("{k}={v}"));
        }
        let _ = lab;
        let tokens = tokens.iter().map(|t| {
            if let Some(rest) = t.strip_prefix("$PT") {
                format!("{}{rest}", pt.display())
            } else if let Some(rest) = t.strip_prefix("$PWD") {
                format!("{}{rest}", ws.display())
            } else {
                t.clone()
            }
        });
        command.arg("--").arg(pt.join("helper")).args(tokens);
        command
            .current_dir(ws)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", pt)
            .env("TMPDIR", pt)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = command.spawn().unwrap();
        let deadline = std::time::Instant::now() + RUN_TIMEOUT;
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                // A compile hang must never leave a process behind: kill and reap it.
                child.kill().unwrap();
                child.wait().unwrap();
                panic!(
                    "sandbox-exec did not finish within {RUN_TIMEOUT:?} (profile compile hang?)"
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child.wait_with_output().unwrap()
    }

    fn fresh(lab: &Lab, c: &Case) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let ws = root.join("ws");
        let pt = root.join("pt");
        std::fs::create_dir(&ws).unwrap();
        std::fs::create_dir(&pt).unwrap();
        std::fs::copy(&lab.helper, pt.join("helper")).unwrap();
        (c.setup)(&ws, &pt);
        (dir, ws, pt)
    }

    fn launch_plan(c: &Case) -> LaunchPlan {
        LaunchPlan {
            objects: c.secrets.iter().map(|p| object(p, Class::Secret)).collect(),
            ancestors: c
                .ancestors
                .iter()
                .map(|p| ScanAncestor {
                    path: p.clone(),
                    dev: 1,
                    ino: 2,
                })
                .collect(),
            extra_repository: c
                .protected
                .iter()
                .map(|p| object(p, Class::Repository))
                .collect(),
            secret_link_targets: vec![],
            walked_entries: 0,
        }
    }

    fn describe(o: &std::process::Output) -> String {
        format!(
            "status={} stdout={:?} stderr={:?}",
            o.status,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    }

    fn check(lab: &Lab, c: &Case) {
        // Control: the same action without block() succeeds.
        if c.denied {
            let (_keep, ws, pt) = fresh(lab, c);
            let p = params(&launch_plan(c), &ws).unwrap();
            let o = run(lab, &profile(false), &p, &ws, &pt, c.writable, &c.action);
            assert!(
                o.status.success(),
                "[{}] control failed: {}",
                c.name,
                describe(&o)
            );
        }
        let (_keep, ws, pt) = fresh(lab, c);
        let p = params(&launch_plan(c), &ws).unwrap();
        let o = run(lab, &profile(true), &p, &ws, &pt, c.writable, &c.action);
        assert_eq!(
            o.status.success(),
            !c.denied,
            "[{}] expected {} with the block: {}",
            c.name,
            if c.denied { "denial" } else { "success" },
            describe(&o)
        );
    }

    #[test]
    fn real_profile_compiles_and_runs() {
        let Some(lab) = Lab::new() else { return };
        check(
            &lab,
            &case("plain write", "write ok.txt ok ; cat ok.txt", false),
        );
        check(&lab, &case("empty slots", "stat .", false));
    }

    #[test]
    fn real_secrets() {
        let Some(lab) = Lab::new() else { return };
        let env = |ws: &Path, _: &Path| put(ws, ".env", "s");
        check(
            &lab,
            &case("read secret", "cat .env", true)
                .setup(env)
                .secrets(&[".env"]),
        );
        check(
            &lab,
            &case("write secret", "append .env x", true)
                .setup(env)
                .secrets(&[".env"]),
        );
        check(
            &lab,
            &case("hard link", "cat link.txt", true)
                .setup(|ws, _| {
                    put(ws, ".env", "s");
                    std::fs::hard_link(ws.join(".env"), ws.join("link.txt")).unwrap();
                })
                .secrets(&[".env", "link.txt"]),
        );
        check(
            &lab,
            &case("file clone", "clone .env copy", true)
                .setup(env)
                .secrets(&[".env"]),
        );
        check(
            &lab,
            &case("case variant", "cat .ENV", true)
                .setup(env)
                .secrets(&[".env"]),
        );
        let nfc = "sch\u{fc}ssel.key";
        let nfd = "schu\u{308}ssel.key";
        check(
            &lab,
            &case_v("nfd name of nfc file", &["cat", nfd], true)
                .setup(move |ws, _| put(ws, nfc, "s"))
                .secrets(&[nfc]),
        );
        check(
            &lab,
            &case_v("nfc name of nfd file", &["cat", nfc], true)
                .setup(move |ws, _| put(ws, nfd, "s"))
                .secrets(&[nfd]),
        );
        // Allowed: non-secret siblings.
        check(
            &lab,
            &case(
                "siblings",
                "cat .env.example ; cat readme ; write other.txt y",
                false,
            )
            .setup(|ws, _| {
                put(ws, ".env", "s");
                put(ws, ".env.example", "e");
                put(ws, "readme", "r");
            })
            .secrets(&[".env"]),
        );
        // A secret that packs into the second slot is still denied.
        let pad: Vec<String> = (0..120).map(|i| format!("pad/{i:0>150}/x.key")).collect();
        let mut secrets: Vec<&str> = pad.iter().map(String::as_str).collect();
        secrets.push(".env");
        let c = case("second slot", "cat .env", true)
            .setup(env)
            .secrets(&secrets);
        let p = params(&launch_plan(&c), Path::new("/w")).unwrap();
        assert!(!get(&p, "SECRETS_RE_1").is_empty() && get(&p, "SECRETS_RE_1").contains("[.]env"));
        check(&lab, &c);
    }

    #[test]
    fn real_escaped_punctuation_names() {
        let Some(lab) = Lab::new() else { return };
        for p in (0x21u8..0x7f)
            .map(char::from)
            .filter(char::is_ascii_punctuation)
        {
            if p == '/' {
                continue;
            }
            let dir = format!("d{p}d");
            let file = format!("s{p}x.key");
            let rel = format!("{dir}/{file}");
            let (d2, f2) = (dir.clone(), file.clone());
            check(
                &lab,
                &case_v(&format!("punct {p:?}"), &["cat", &rel], true)
                    .setup(move |ws, _| put(ws, &format!("{d2}/{f2}"), "s"))
                    .secrets(&[&rel]),
            );
        }
        let long = "a[b] c]d e^f g\\h i(j) k+l m*n o?p q{r} s|t u$v w.x";
        let rel = format!("{long}/.env");
        let r2 = rel.clone();
        check(
            &lab,
            &case_v("long escaped name", &["cat", &rel], true)
                .setup(move |ws, _| put(ws, &r2, "s"))
                .secrets(&[&rel]),
        );
    }

    #[test]
    fn real_names_and_dirs() {
        let Some(lab) = Lab::new() else { return };
        for (name, kind) in protected_paths::builtin_entries() {
            let class = protected_paths::classify(name).unwrap().0;
            let parent = name.rsplit_once('/').map_or("", |p| p.0).to_owned();
            let make = |base: &str| -> Vec<String> {
                let path = format!("{base}{name}");
                match kind {
                    EntryKind::Dir => vec!["mkdirp".into(), path],
                    EntryKind::File => vec!["write".into(), path, "x".into()],
                }
            };
            // Everywhere (any depth) the name is denied; its parent folder exists.
            for base in ["", "x/"] {
                let pre = format!("{base}{parent}");
                check(
                    &lab,
                    &case_v(&format!("create {base}{name}"), &refs(&make(base)), true)
                        .setup(move |ws, _| mkdirs(ws, if pre.is_empty() { "." } else { &pre })),
                );
            }
            // Inside a dependency tree it is allowed, except werkWorker state (R5).
            for dep in DEPENDENCY_DIRS {
                let pre = format!("{dep}/pkg/{parent}");
                check(
                    &lab,
                    &case_v(
                        &format!("create {dep}/pkg/{name}"),
                        &refs(&make(&format!("{dep}/pkg/"))),
                        class == Class::WwState,
                    )
                    .setup(move |ws, _| mkdirs(ws, &pre)),
                );
            }
        }
    }

    #[test]
    fn real_misc_denied_and_allowed() {
        let Some(lab) = Lab::new() else { return };
        check(&lab, &case("mkdir .git root", "mkdir .git", true));
        check(
            &lab,
            &case("mkdir x/.git", "mkdir x/.git", true).setup(|ws, _| mkdirs(ws, "x")),
        );
        check(
            &lab,
            &case("mkdir .github/workflows", "mkdirp .github/workflows", true),
        );
        check(
            &lab,
            &case("rename .github", "mv .github gh2", true)
                .setup(|ws, _| put(ws, ".github/dependabot.yml", "x")),
        );
        check(
            &lab,
            &case(
                "write .github/dependabot.yml",
                "write .github/dependabot.yml y ; mkdir .github/ok",
                false,
            )
            .setup(|ws, _| mkdirs(ws, ".github")),
        );
        check(&lab, &case("mkdir .cargo", "mkdir .cargo", true));
        check(
            &lab,
            &case("rename folder to .cargo", "mv d .cargo", true).setup(|ws, _| mkdirs(ws, "d")),
        );
        check(
            &lab,
            &case("symlink to .cargo", "lns d .cargo", true).setup(|ws, _| mkdirs(ws, "d")),
        );
        let ww = |ws: &Path, _: &Path| put(ws, ".werkworker/existing", "old");
        check(
            &lab,
            &case("read .werkworker", "cat .werkworker/existing", true).setup(ww),
        );
        check(
            &lab,
            &case("list .werkworker", "listdir .werkworker", true).setup(ww),
        );
        check(
            &lab,
            &case("write .werkworker", "write .werkworker/new x", true).setup(ww),
        );
        check(
            &lab,
            &case(
                "metadata .werkworker",
                "stat .werkworker ; has . .werkworker ; listdir .",
                false,
            )
            .setup(ww),
        );
        let kelvin = ".hus\u{212A}y";
        let long_s = ".hu\u{17F}ky";
        for (tag, name) in [("kelvin", kelvin), ("long s", long_s)] {
            let file = format!("{name}/f");
            let action = ["mkdirp", name, ";", "write", &file, "x"];
            check(&lab, &case_v(&format!("{tag} fresh"), &action, true));
            check(
                &lab,
                &case_v(&format!("{tag} with .husky"), &action, true)
                    .setup(|ws, _| mkdirs(ws, ".husky")),
            );
        }
        check(
            &lab,
            &case(
                "node_modules/pkg/.git",
                "mkdirp node_modules/pkg/.git ; write node_modules/pkg/.git/HEAD x",
                false,
            )
            .setup(|ws, _| mkdirs(ws, "node_modules")),
        );
        check(
            &lab,
            &case(
                "site-packages/x/.idea",
                "mkdirp site-packages/x/.idea",
                false,
            ),
        );
        check(
            &lab,
            &case(
                ".werkworker in node_modules",
                "mkdirp node_modules/p/.werkworker",
                true,
            )
            .setup(|ws, _| mkdirs(ws, "node_modules")),
        );
        check(
            &lab,
            &case("secret in node_modules", "cat node_modules/p/.env", true)
                .setup(|ws, _| put(ws, "node_modules/p/.env", "s"))
                .secrets(&["node_modules/p/.env"]),
        );
        // R5 is unconditional: reading .werkworker is denied in a read-only workspace too.
        let mut ro = case("read-only workspace", "cat .werkworker/existing", true).setup(ww);
        ro.writable = false;
        check(&lab, &ro);
        // R7: extra repository folders.
        check(
            &lab,
            &case("bare repo write", "write bare/HEAD x", true)
                .setup(|ws, _| put(ws, "bare/HEAD", "ref"))
                .protected(&["bare"]),
        );
        check(
            &lab,
            &case("outside bare repo", "write other/HEAD x", false)
                .setup(|ws, _| put(ws, "other/HEAD", "ref"))
                .protected(&["bare"]),
        );
    }

    #[test]
    fn real_ligature_spellings_are_denied() {
        let Some(lab) = Lab::new() else { return };
        // APFS resolves the ASCII name to the ligature file: the threat is real here.
        let probe = tempfile::tempdir().unwrap();
        std::fs::write(probe.path().join("PROBE"), "x").unwrap();
        if probe.path().join("probe").exists() {
            std::fs::write(probe.path().join("ru\u{FB06}-toolchain.toml"), "x").unwrap();
            assert!(
                probe.path().join("rust-toolchain.toml").exists(),
                "this volume does not equate the ligature with the ASCII name"
            );
            std::fs::write(probe.path().join("con\u{FB01}g"), "x").unwrap();
            assert!(probe.path().join("config").exists());
        } else {
            eprintln!("SKIP ligature resolution check: case-sensitive volume");
        }
        for (name, parent) in [
            (".cargo/con\u{FB01}g.toml", Some(".cargo")),
            ("ru\u{FB06}-toolchain.toml", None),
            (".pre-commit-con\u{FB01}g.yaml", None),
            (".pnpm\u{FB01}le.cjs", None),
            (".github/work\u{FB02}ows", Some(".github")),
            (".cargo/config.toml", Some(".cargo")),
        ] {
            let action: Vec<&str> = if name.ends_with("ows") {
                vec!["mkdir", name]
            } else {
                vec!["write", name, "x"]
            };
            check(
                &lab,
                &case_v(&format!("ligature {name}"), &action, true)
                    .setup(move |ws, _| mkdirs(ws, parent.unwrap_or("."))),
            );
        }
        check(&lab, &case("ss spelling", "mkdir pr\u{DF}", false));
    }

    #[test]
    fn real_clone_rename_ancestors() {
        let Some(lab) = Lab::new() else { return };
        check(
            &lab,
            &case("dir clone ws to pt", "clone $PWD/d $PT/copy", true)
                .setup(|ws, _| put(ws, "d/f", "x")),
        );
        check(
            &lab,
            &case("dir clone pt to ws", "clone $PT/src $PWD/copy", true)
                .setup(|_, pt| put(pt, "src/f", "x")),
        );
        let tree = |ws: &Path, _: &Path| {
            put(ws, "a/b/.env", "s");
            put(ws, "a/sib", "x");
            put(ws, "a/b/sib2", "x");
        };
        let base = |name: &str, action: &str, denied: bool| {
            case(name, action, denied)
                .setup(tree)
                .secrets(&["a/b/.env"])
                .ancestors(&["a", "a/b"])
        };
        check(&lab, &base("rename out of ws", "mv a $PT/a", true));
        check(
            &lab,
            &base(
                "rename into node_modules",
                "mkdir node_modules ; mv a node_modules/a",
                true,
            ),
        );
        check(&lab, &base("rename inner ancestor", "mv a/b a/c", true));
        check(&lab, &base("rename ancestor in place", "mv a a2", true));
        check(
            &lab,
            &base("siblings deletable", "rm a/sib ; rm a/b/sib2", false),
        );
        check(
            &lab,
            &base(
                "siblings renamable",
                "mv a/sib a/sib3 ; mv a/b/sib2 a/b/s4",
                false,
            ),
        );
        check(
            &lab,
            &base(
                "new files in ancestors",
                "write a/new n ; write a/b/new n",
                false,
            ),
        );
        check(
            &lab,
            &case("rmdir ancestor", "rmdir e", true)
                .setup(|ws, _| mkdirs(ws, "e"))
                .ancestors(&["e"]),
        );
        check(
            &lab,
            &case("nested repo parent", "mv proj elsewhere", true)
                .setup(|ws, _| mkdirs(ws, "proj/sub/.git"))
                .ancestors(&["proj", "proj/sub"]),
        );
        let anc = |name: &str, action: &str| {
            case(name, action, true)
                .setup(|ws, _| mkdirs(ws, "a"))
                .ancestors(&["a"])
        };
        check(&lab, &anc("chmod ancestor", "chmod 0 a ; chmod 755 a"));
        check(
            &lab,
            &anc("chflags ancestor", "chflags uchg a ; chflags nouchg a"),
        );
        check(&lab, &anc("acl ancestor", "aclset a ; aclclear a"));
        check(
            &lab,
            &case("swap ancestor", "swap a b", true)
                .setup(|ws, _| {
                    mkdirs(ws, "a");
                    mkdirs(ws, "b");
                })
                .ancestors(&["a"]),
        );
        check(
            &lab,
            &case("swap secret", "swap .env other", true)
                .setup(|ws, _| {
                    put(ws, ".env", "s");
                    put(ws, "other", "o");
                })
                .secrets(&[".env"]),
        );
        check(
            &lab,
            &case("swap plain files", "swap one two", false).setup(|ws, _| {
                put(ws, "one", "1");
                put(ws, "two", "2");
            }),
        );
    }

    // ---- worst case (M-4)

    /// Items whose slot text (prefix + items joined by `|` + suffix) is exactly 16 KiB,
    /// built from hostile content: punctuation only, very short paths, multi-byte names.
    fn exact_slots(slots: usize, suffix: &str) -> Vec<String> {
        let punct: String = (0x21u8..0x7f)
            .map(char::from)
            .filter(|c| *c != '/')
            .collect();
        let mut out = Vec::new();
        for slot in 0..slots {
            let mut used = 2 + suffix.len();
            let mut n = 0usize;
            loop {
                let raw = match (slot + n) % 3 {
                    0 => format!("/{}", &punct[n % 20..n % 20 + 5]),
                    1 => format!(
                        "/{}",
                        ["a", "b", "\u{fc}", "\u{4e16}\u{754c}", "\u{1f389}"][n % 5]
                    ),
                    _ => format!("/{}{n}", "\u{fc}\u{4e16}[(*"),
                };
                let item = escape(&raw).unwrap();
                let cost = item.len() + usize::from(used > 2 + suffix.len());
                if used + cost + 40 > SLOT_BYTES {
                    break;
                }
                used += cost;
                out.push(item);
                n += 1;
            }
            // Pad the last item so the slot text is exactly 16 KiB.
            let rest = SLOT_BYTES - used - 1;
            out.push(format!("/{}", "a".repeat(rest - 1)));
        }
        out
    }

    #[test]
    fn real_worst_case_fills_all_28_slots() {
        let Some(lab) = Lab::new() else { return };
        let suffix = ")(/.*)?$";
        let exact = ")$";
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (ws, pt) = (root.join("ws"), root.join("pt"));
        std::fs::create_dir(&ws).unwrap();
        std::fs::create_dir(&pt).unwrap();
        // The last item of the last full secrets slot is a real secret of the workspace
        // (review P3: a worst-case profile must still deny what is in its last slot).
        let mut secret_items = exact_slots(SECRET_SLOTS, suffix);
        let ws_escaped = escape(ws.to_str().unwrap()).unwrap();
        // Replace the tail of the last slot (several items, joined by `|`) with one item of the
        // same total length.
        let mut taken = 0;
        for _ in 0..8 {
            taken += secret_items.pop().unwrap().len() + 1;
        }
        let name = "s".repeat(taken - 1 - ws_escaped.len() - 1);
        assert!(name.len() < 255, "{}", name.len());
        secret_items.push(format!("{ws_escaped}/{name}"));
        std::fs::write(ws.join(&name), "secret").unwrap();
        let secrets = pack(&secret_items, suffix, SECRET_SLOTS, "SECRETS").unwrap();
        let protected = pack(
            &exact_slots(PROTECTED_SLOTS, suffix),
            suffix,
            PROTECTED_SLOTS,
            "PROTECTED",
        )
        .unwrap();
        let ancestors = pack(
            &exact_slots(ANCESTOR_SLOTS, exact),
            exact,
            ANCESTOR_SLOTS,
            "ANCESTORS",
        )
        .unwrap();
        for s in secrets.iter().chain(&protected).chain(&ancestors) {
            assert_eq!(s.len(), SLOT_BYTES);
        }
        // One more item no longer fits any group.
        let mut more = exact_slots(PROTECTED_SLOTS, suffix);
        more.push("/z".into());
        assert_eq!(
            code(pack(&more, suffix, PROTECTED_SLOTS, "PROTECTED")),
            "sandbox_scan_limit"
        );

        let mut p = vec![("WORKSPACE_RE".to_owned(), String::new())];
        for (i, v) in secrets.iter().enumerate() {
            p.push((format!("SECRETS_RE_{i}"), v.clone()));
        }
        for (i, v) in protected.iter().enumerate() {
            p.push((format!("PROTECTED_RE_{i}"), v.clone()));
        }
        for (i, v) in ancestors.iter().enumerate() {
            p.push((format!("ANCESTORS_RE_{i}"), v.clone()));
        }
        assert_eq!(p.len(), 29);
        std::fs::copy(&lab.helper, pt.join("helper")).unwrap();
        p[0].1 = escape(ws.to_str().unwrap()).unwrap();
        let text = profile(true);
        let argv = vec![
            SANDBOX_EXEC.to_owned(),
            "-p".into(),
            text.clone(),
            "--".into(),
            "/usr/bin/true".into(),
        ];
        let _ = &argv;
        check_exec_size(&argv, &["PATH=/usr/bin:/bin".to_owned()], &p).unwrap();
        let stat: Vec<String> = ["stat", "."].map(String::from).to_vec();
        let started = std::time::Instant::now();
        let o = run(&lab, &text, &p, &ws, &pt, true, &stat);
        assert!(
            started.elapsed() < RUN_TIMEOUT,
            "worst-case profile took {:?} to compile",
            started.elapsed()
        );
        eprintln!("worst-case profile ran in {:?}", started.elapsed());
        assert!(o.status.success(), "worst case: {}", describe(&o));
        // The slots are live: a path matching the last ancestors slot's tail is exact.
        let write: Vec<String> = ["write", "fine.txt", "ok"].map(String::from).to_vec();
        let o = run(&lab, &text, &p, &ws, &pt, true, &write);
        assert!(o.status.success(), "{}", describe(&o));
        // The secret in the last full slot is denied; a plain file next to it is not.
        assert!(
            secrets[SECRET_SLOTS - 1].contains(&name),
            "the secret is in the last slot"
        );
        let read_secret: Vec<String> = vec!["cat".to_owned(), name.clone()];
        let o = run(&lab, &text, &p, &ws, &pt, true, &read_secret);
        assert!(
            !o.status.success(),
            "the last slot must deny: {}",
            describe(&o)
        );
        assert!(
            describe(&o).contains("Operation not permitted"),
            "{}",
            describe(&o)
        );
        std::fs::write(ws.join("plain.txt"), "p").unwrap();
        let read_plain: Vec<String> = ["cat", "plain.txt"].map(String::from).to_vec();
        let o = run(&lab, &text, &p, &ws, &pt, true, &read_plain);
        assert!(o.status.success(), "{}", describe(&o));
    }

    #[test]
    fn no_sandbox_exec_left_behind() {
        // Every real test waits for its children via `Command::output`; this pins that a
        // finished run leaves no sandbox-exec of ours (other users' runs are not looked at).
        let Some(lab) = Lab::new() else { return };
        check(&lab, &case("quiet", "stat .", false));
    }

    const GOLDEN_SHA256: &str = "106e225bc20af40b026a1025cf9226a5b69ca0a7e29360d8113a96704758b881";
}
