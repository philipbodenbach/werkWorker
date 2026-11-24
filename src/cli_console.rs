//! Console output encoding. Text produced by `ww` is UTF-8; a Windows console whose output
//! code page is not UTF-8 shows it as mojibake. When stdout or stderr is a console we switch
//! its output code page to UTF-8 for the life of the process and restore it afterwards.
//! Redirected output (pipes, files) is never touched and stays UTF-8. If the console cannot
//! be switched, or plain output is requested (`--plain`, `NO_COLOR`), separators fall back to
//! ASCII.
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static ASCII: AtomicBool = AtomicBool::new(false);
static PREVIOUS_CODE_PAGE: AtomicU32 = AtomicU32::new(0);

/// Separator between the parts of one-line summaries.
pub fn sep() -> &'static str {
    sep_for(ASCII.load(Ordering::Relaxed))
}

fn sep_for(ascii: bool) -> &'static str {
    if ascii { " - " } else { " \u{b7} " }
}

/// Ellipsis for progress text.
pub fn ellipsis() -> &'static str {
    ellipsis_for(ASCII.load(Ordering::Relaxed))
}

fn ellipsis_for(ascii: bool) -> &'static str {
    if ascii { "..." } else { "\u{2026}" }
}

/// Pure decision: should output use ASCII-only separators?
/// `console_is_utf8` is meaningful only when `is_console`; redirected output stays UTF-8.
pub fn use_ascii(is_console: bool, console_is_utf8: bool, no_color: bool, plain: bool) -> bool {
    plain || no_color || (is_console && !console_is_utf8)
}

/// Switch the console to UTF-8 where needed and choose the separator style. Call once at
/// startup, before any output, and `restore()` before the process exits.
pub fn init(plain: bool) {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
    let (is_console, utf8) = platform::switch_to_utf8();
    ASCII.store(
        use_ascii(is_console, utf8, no_color, plain),
        Ordering::Relaxed,
    );
}

/// Put the console's original output code page back. Safe to call more than once.
pub fn restore() {
    let previous = PREVIOUS_CODE_PAGE.swap(0, Ordering::Relaxed);
    if previous != 0 {
        platform::set_code_page(previous);
    }
}

#[cfg(windows)]
mod platform {
    use super::PREVIOUS_CODE_PAGE;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetConsoleOutputCP, GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
        SetConsoleOutputCP,
    };

    const UTF8: u32 = 65001;

    fn is_console(handle_id: u32) -> bool {
        let mut mode = 0;
        // SAFETY: GetStdHandle and GetConsoleMode only read process state; an invalid or
        // redirected handle makes GetConsoleMode fail.
        unsafe {
            let handle = GetStdHandle(handle_id);
            !handle.is_null() && handle as isize != -1 && GetConsoleMode(handle, &mut mode) != 0
        }
    }

    /// Returns (a standard output stream is a console, the console now uses UTF-8).
    pub fn switch_to_utf8() -> (bool, bool) {
        if !(is_console(STD_OUTPUT_HANDLE) || is_console(STD_ERROR_HANDLE)) {
            return (false, true);
        }
        // SAFETY: plain console API calls without pointers.
        unsafe {
            let current = GetConsoleOutputCP();
            if current == UTF8 {
                return (true, true);
            }
            if SetConsoleOutputCP(UTF8) != 0 {
                PREVIOUS_CODE_PAGE.store(current, Ordering::Relaxed);
                return (true, true);
            }
        }
        (true, false)
    }

    pub fn set_code_page(page: u32) {
        // SAFETY: plain console API call.
        unsafe {
            SetConsoleOutputCP(page);
        }
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn switch_to_utf8() -> (bool, bool) {
        (false, true)
    }
    pub fn set_code_page(_page: u32) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_separators_only_when_needed() {
        // (is_console, console_is_utf8, no_color, plain) -> ascii
        assert!(!use_ascii(false, true, false, false), "pipe keeps UTF-8");
        assert!(!use_ascii(true, true, false, false), "switched console");
        assert!(
            use_ascii(true, false, false, false),
            "console cannot switch"
        );
        assert!(use_ascii(false, true, true, false), "NO_COLOR");
        assert!(use_ascii(true, true, false, true), "--plain");
    }

    #[test]
    fn separator_follows_the_selected_style() {
        assert_eq!((sep_for(true), ellipsis_for(true)), (" - ", "..."));
        assert_eq!(
            (sep_for(false), ellipsis_for(false)),
            (" \u{b7} ", "\u{2026}")
        );
    }
}
