//! Local-only notes of a run in an attached folder: which repository metadata the launch scan
//! protected ("protected new repository metadata: <path>").
//!
//! The folder names can come from the sandbox (it may create directories), so they are
//! untrusted text. They must never reach a model, a metric or a stored session: the tool result
//! carries only an opaque note id and the local console looks the lines up here. The store is in
//! memory, bounded and lost with the process.
use std::collections::VecDeque;
use std::sync::Mutex;

const KEEP: usize = 64;
const MAX_LINES: usize = 20;
const MAX_LEN: usize = 260;

static NOTES: Mutex<VecDeque<(String, Vec<String>)>> = Mutex::new(VecDeque::new());

/// Characters that reorder, hide or break text when printed (bidi controls, zero-width and
/// invisible operators, line/paragraph separators, the byte order mark, soft hyphen, filler
/// letters, interlinear annotation marks and tag characters).
fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{115f}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// Printable text only: control characters (escape sequences, line breaks) become `?`.
pub fn sanitize(line: &str) -> String {
    line.chars()
        .take(MAX_LEN)
        .map(|c| if c.is_control() || is_bidi(c) { '?' } else { c })
        .collect()
}

/// [`sanitize`] without the length limit: `ww sandbox review` shows the whole path so it can be
/// passed to `--accept`.
pub fn sanitize_full(line: &str) -> String {
    line.chars()
        .map(|c| if c.is_control() || is_bidi(c) { '?' } else { c })
        .collect()
}

/// The stable id of a Windows review finding (design 19.1): 12 hex characters of sha256 over the
/// attached folder, the finding's path (both as `ww sandbox review` lists them) and its kind,
/// each part followed by a NUL between them. It is computed from exactly what `list_findings`
/// returns, so the listing and `--accept-id` agree. The user passes the id, never the name.
pub fn finding_id(folder: &str, path: &str, kind: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for (i, part) in [folder, path, kind].iter().enumerate() {
        if i > 0 {
            hash.update([0u8]);
        }
        hash.update(part.as_bytes());
    }
    hash.finalize()
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Whether a shown path holds a character that a shell can run as code or expand (`$` `` ` ``
/// `'` `"` `%` `!` `;` `&` `|` `(` `)` `<` `>`, and the typographic quotes that PowerShell also
/// treats as quotes: U+2018, U+2019, U+201A and U+201B as single quotes, U+201C, U+201D and
/// U+201E as double quotes). The sandbox chooses names, so a listing warns about such a name
/// and never asks the user to paste it into a command line (design 19.1).
pub fn has_shell_active_chars(shown: &str) -> bool {
    shown.chars().any(|c| {
        matches!(
            c,
            '$' | '`'
                | '\''
                | '"'
                | '%'
                | '!'
                | ';'
                | '&'
                | '|'
                | '('
                | ')'
                | '<'
                | '>'
                | '\u{2018}'
                | '\u{2019}'
                | '\u{201a}'
                | '\u{201b}'
                | '\u{201c}'
                | '\u{201d}'
                | '\u{201e}'
        )
    })
}

/// The extra line under a listed finding whose name holds shell-active characters.
pub const SHELL_ACTIVE_WARNING: &str = "this name holds characters that a shell can run as code: accept it by its id and never paste it into a command line";

/// The most secret file lines (design 19.9) one receipt shows before it summarises.
pub const MAX_SECRET_LINES: usize = 10;

/// The secret file lines of a receipt (design 19.9), capped. Order: the files that were NOT
/// checked, then those NOT protected, then the protected ones. At most [`MAX_SECRET_LINES`]
/// lines are kept; the rest becomes ONE summary line, `... and <n> more secret file notes
/// (<p> protected, <q> NOT protected or NOT checked)`, counting what was left out. A tree full
/// of secret-looking files therefore stays short, and the receipt keeps room for the lines
/// before it.
pub fn cap_secret_lines(
    not_checked: Vec<String>,
    not_protected: Vec<String>,
    protected: Vec<String>,
) -> Vec<String> {
    let risky = not_checked.len() + not_protected.len();
    let mut lines: Vec<String> = not_checked
        .into_iter()
        .chain(not_protected)
        .chain(protected)
        .collect();
    if lines.len() <= MAX_SECRET_LINES {
        return lines;
    }
    let left_out = lines.len() - MAX_SECRET_LINES;
    let left_risky = risky.saturating_sub(MAX_SECRET_LINES);
    lines.truncate(MAX_SECRET_LINES);
    lines.push(format!(
        "... and {left_out} more secret file notes ({} protected, {left_risky} NOT protected or NOT checked)",
        left_out - left_risky
    ));
    lines
}

/// Stores the sanitised lines and returns an opaque id; `None` when there is nothing to keep.
pub fn stash(lines: &[String]) -> Option<String> {
    if lines.is_empty() {
        return None;
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    let mut kept: Vec<String> = lines.iter().take(MAX_LINES).map(|l| sanitize(l)).collect();
    if lines.len() > MAX_LINES {
        kept.push(format!("... and {} more", lines.len() - MAX_LINES));
    }
    let mut notes = NOTES.lock().unwrap_or_else(|e| e.into_inner());
    if notes.len() >= KEEP {
        notes.pop_front();
    }
    notes.push_back((id.clone(), kept));
    Some(id)
}

/// The lines stored under `id`, if this process still holds them.
pub fn lookup(id: &str) -> Option<Vec<String>> {
    NOTES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|(note, _)| note == id)
        .map(|(_, lines)| lines.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_stored_sanitised_bounded_and_found_by_id() {
        assert_eq!(stash(&[]), None);
        let lines = vec![
            "protected new repository metadata: C:/p/a\u{1b}[31m\n.git".to_owned(),
            "x".repeat(1000),
        ];
        let id = stash(&lines).unwrap();
        let found = lookup(&id).unwrap();
        assert_eq!(found.len(), 2);
        assert!(!found[0].contains('\u{1b}') && !found[0].contains('\n'));
        assert!(found[0].contains("C:/p/a"));
        assert_eq!(found[1].chars().count(), MAX_LEN);
        let many: Vec<String> = (0..30).map(|i| format!("l{i}")).collect();
        let found = lookup(&stash(&many).unwrap()).unwrap();
        assert_eq!(found.len(), MAX_LINES + 1);
        assert_eq!(found.last().unwrap(), "... and 10 more");
        assert_eq!(lookup("unknown"), None);
    }

    #[test]
    fn a_finding_id_is_twelve_hex_characters_of_the_nul_separated_parts() {
        use sha2::{Digest, Sha256};
        let id = finding_id(r"C:\p", r"C:\p\sub\.git", "gitfile");
        assert_eq!(id, "afb3dbb9eba3");
        let expected: String = Sha256::digest(b"C:\\p\0C:\\p\\sub\\.git\0gitfile")
            .iter()
            .take(6)
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(id, expected);
        // Every part counts, and the separator keeps the parts apart.
        assert_ne!(id, finding_id(r"C:\q", r"C:\p\sub\.git", "gitfile"));
        assert_ne!(id, finding_id(r"C:\p", r"C:\p\sub\.gitx", "gitfile"));
        assert_ne!(id, finding_id(r"C:\p", r"C:\p\sub\.git", "link"));
        assert_ne!(finding_id("ab", "c", "d"), finding_id("a", "bc", "d"));
    }

    #[test]
    fn shell_active_characters_are_found_one_by_one() {
        for c in "$`'\"%!;&|()<>".chars() {
            assert!(has_shell_active_chars(&format!("C:\\p\\a{c}b")), "{c}");
        }
        // PowerShell also treats the typographic quotes as quotes: U+2018 to U+201B as single
        // quotes and U+201C to U+201E as double quotes.
        for c in [
            '\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}', '\u{201c}', '\u{201d}', '\u{201e}',
        ] {
            assert!(
                has_shell_active_chars(&format!("C:\\p\\a{c}b")),
                "U+{:04X}",
                c as u32
            );
        }
        for plain in [
            r"C:\p\sub\.git",
            "a b-c_d.e,f=g+h@i[j]{k}#~^",
            "caf\u{e9}",
            // Their neighbours are not quotes.
            "a\u{2017}b",
            "a\u{201f}b",
            "a\u{2010}b",
        ] {
            assert!(!has_shell_active_chars(plain), "{plain}");
        }
    }

    #[test]
    fn invisible_and_tag_characters_are_replaced_when_printed() {
        let invisible = [
            '\u{2060}',
            '\u{2061}',
            '\u{2062}',
            '\u{2063}',
            '\u{2064}',
            '\u{00ad}',
            '\u{180e}',
            '\u{fff9}',
            '\u{fffa}',
            '\u{fffb}',
            '\u{3164}',
            '\u{115f}',
            '\u{e0000}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{e007f}',
        ];
        for c in invisible {
            let text = format!("a{c}b");
            assert_eq!(sanitize(&text), "a?b", "U+{:04X}", c as u32);
            assert_eq!(sanitize_full(&text), "a?b", "U+{:04X}", c as u32);
        }
        assert_eq!(
            sanitize("a\u{00e9}b"),
            "a\u{00e9}b",
            "ordinary letters stay"
        );
    }

    fn lines(prefix: &str, n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{prefix} {i}")).collect()
    }

    #[test]
    fn secret_lines_up_to_the_cap_are_kept_in_order() {
        let out = cap_secret_lines(lines("unchecked", 1), lines("open", 2), lines("done", 7));
        assert_eq!(out.len(), 10);
        assert_eq!(out[0], "unchecked 0");
        assert_eq!(out[1], "open 0");
        assert_eq!(out[3], "done 0");
        assert!(!out.iter().any(|l| l.starts_with("...")));
    }

    #[test]
    fn secret_lines_beyond_the_cap_become_one_summary_and_risky_lines_come_first() {
        let out = cap_secret_lines(lines("unchecked", 2), lines("open", 3), lines("done", 20));
        assert_eq!(out.len(), 11, "{out:?}");
        assert_eq!(&out[..2], &lines("unchecked", 2)[..]);
        assert_eq!(&out[2..5], &lines("open", 3)[..]);
        assert_eq!(out[5], "done 0");
        assert_eq!(out[9], "done 4");
        assert_eq!(
            out[10],
            "... and 15 more secret file notes (15 protected, 0 NOT protected or NOT checked)"
        );
    }

    #[test]
    fn the_summary_counts_the_risky_lines_that_were_left_out() {
        let out = cap_secret_lines(lines("unchecked", 4), lines("open", 12), lines("done", 3));
        assert_eq!(out.len(), 11);
        assert_eq!(
            out[10],
            "... and 9 more secret file notes (3 protected, 6 NOT protected or NOT checked)"
        );
        assert!(out[..10].iter().all(|l| !l.starts_with("done")));
    }

    #[test]
    fn no_secret_lines_give_no_lines() {
        assert!(cap_secret_lines(vec![], vec![], vec![]).is_empty());
    }
}
