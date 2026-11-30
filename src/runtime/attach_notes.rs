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
}
