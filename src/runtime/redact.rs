//! Streaming replacement of a secret byte string with `<redacted>`.
//!
//! Output arrives in arbitrary chunks, so an occurrence can straddle a chunk boundary. The
//! redactor keeps the last `len(secret) - 1` bytes pending until the next chunk (or `finish`)
//! shows whether they continue into the secret.
#![cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]

/// Replacement text for every occurrence of the secret.
pub(crate) const REDACTED: &[u8] = b"<redacted>";

/// A pending tail that is a prefix of a secret is withheld as `<redacted>` at `finish` once it
/// is at least this long (or the whole secret, if that is shorter).
const MIN_LEAK: usize = 8;

/// Callers must redact BEFORE any truncation and before any ring buffer: a secret cut by a
/// size limit or evicted halfway from a buffer is no longer recognisable here.
pub(crate) struct Redactor {
    /// Non-empty secrets, longest first.
    secrets: Vec<Vec<u8>>,
    pending: Vec<u8>,
}

impl Redactor {
    /// Empty secrets are ignored; no secret at all passes everything through unchanged.
    pub(crate) fn new(secrets: &[&[u8]]) -> Self {
        let mut secrets: Vec<Vec<u8>> = secrets
            .iter()
            .filter(|secret| !secret.is_empty())
            .map(|secret| secret.to_vec())
            .collect();
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        secrets.dedup();
        Self {
            secrets,
            pending: Vec::new(),
        }
    }

    /// Bytes that are safe to emit now; a possible secret prefix stays pending.
    pub(crate) fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.secrets.is_empty() {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(self.pending.len());
        let mut index = 0;
        let data = &self.pending;
        while index < data.len() {
            let rest = &data[index..];
            if let Some(secret) = self.secrets.iter().find(|s| rest.starts_with(s)) {
                out.extend_from_slice(REDACTED);
                index += secret.len();
            } else if self
                .secrets
                .iter()
                .any(|s| rest.len() < s.len() && s.starts_with(rest))
            {
                // Possible start of a secret that the next chunk may complete.
                break;
            } else {
                out.push(data[index]);
                index += 1;
            }
        }
        self.pending.drain(..index);
        out
    }

    /// Flushes the end of the stream. A pending tail that is a long prefix of a secret is
    /// replaced by `<redacted>` instead of being emitted, so no secret prefix of 8 bytes or
    /// more (or the whole of a shorter secret) can leak.
    pub(crate) fn finish(&mut self) -> Vec<u8> {
        let tail = std::mem::take(&mut self.pending);
        if tail.is_empty() {
            return tail;
        }
        let leaks = self.secrets.iter().any(|s| {
            tail.len() < s.len() && tail.len() >= MIN_LEAK.min(s.len()) && s.starts_with(&tail)
        });
        if leaks { REDACTED.to_vec() } else { tail }
    }
}

/// The redactor of a network run's proxy token: the token itself and the Basic credentials a
/// client builds from it (`base64("run:<token>")`). The same secrets as `run_redactor` of the
/// macOS and Linux paths, which lives in `runtime.rs` for those two systems only. A run with
/// no token passes everything through. Used by the Windows tree backend, one redactor per
/// stream.
#[cfg(any(windows, test))]
pub(crate) fn proxy_token_redactor(token: Option<&str>) -> Option<Redactor> {
    use base64::Engine as _;
    let token = token.filter(|token| !token.is_empty())?;
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("run:{token}"));
    Some(Redactor::new(&[token.as_bytes(), basic.as_bytes()]))
}

/// The bytes of one output stream, kept up to a size limit, with the secrets replaced BEFORE
/// the limit applies. One value per stream lives across every read of the stream (the
/// redactor withholds a possible secret prefix until the next read shows whether it
/// continues), and [`finish`](Self::finish) must run once the stream has ended, before the
/// bytes are used.
#[cfg(any(windows, test))]
pub(crate) struct RedactedCapture {
    pub(crate) bytes: Vec<u8>,
    limit: usize,
    pub(crate) truncated: bool,
    redactor: Option<Redactor>,
}

#[cfg(any(windows, test))]
impl RedactedCapture {
    /// No redaction.
    pub(crate) fn new(limit: usize) -> Self {
        Self::with_redactor(limit, None)
    }

    pub(crate) fn with_redactor(limit: usize, redactor: Option<Redactor>) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            truncated: false,
            redactor,
        }
    }

    /// Takes one read. Returns what is safe to show now, after the replacement and before the
    /// size limit (the live output keeps its own ring buffer).
    pub(crate) fn append(&mut self, chunk: &[u8]) -> Vec<u8> {
        let data = match &mut self.redactor {
            Some(redactor) => redactor.push(chunk),
            None => chunk.to_vec(),
        };
        self.keep(&data);
        data
    }

    /// Ends the stream: what the redactor still withheld is emitted (or replaced). Returns it
    /// for the live output. Safe to call again; later calls return nothing.
    pub(crate) fn finish(&mut self) -> Vec<u8> {
        let data = match &mut self.redactor {
            Some(redactor) => redactor.finish(),
            None => Vec::new(),
        };
        self.keep(&data);
        data
    }

    fn keep(&mut self, data: &[u8]) {
        let keep = data.len().min(self.limit.saturating_sub(self.bytes.len()));
        self.bytes.extend_from_slice(&data[..keep]);
        self.truncated |= keep < data.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(secret: &[u8], chunks: &[&[u8]]) -> Vec<u8> {
        let mut redactor = Redactor::new(&[secret]);
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend(redactor.push(chunk));
        }
        out.extend(redactor.finish());
        out
    }

    #[test]
    fn replaces_a_whole_occurrence() {
        assert_eq!(run(b"tok", &[b"a tok b"]), b"a <redacted> b");
    }

    #[test]
    fn replaces_when_split_at_every_position() {
        let text = b"xx tok123 yy";
        for cut in 0..=text.len() {
            let (a, b) = text.split_at(cut);
            assert_eq!(run(b"tok123", &[a, b]), b"xx <redacted> yy", "cut {cut}");
        }
    }

    #[test]
    fn replaces_when_fed_byte_by_byte() {
        let chunks: Vec<&[u8]> = b"a tok123 b tok123".chunks(1).collect();
        assert_eq!(run(b"tok123", &chunks), b"a <redacted> b <redacted>");
    }

    #[test]
    fn replaces_repeated_occurrences() {
        assert_eq!(run(b"ab", &[b"ababab"]), b"<redacted><redacted><redacted>");
    }

    #[test]
    fn overlapping_prefix_is_not_lost() {
        // "aab" contains the prefix "a" twice before the real match.
        assert_eq!(run(b"aab", &[b"aaab"]), b"a<redacted>");
        assert_eq!(run(b"aab", &[b"aa", b"aab"]), b"aa<redacted>");
    }

    #[test]
    fn finish_flushes_a_partial_prefix() {
        let mut redactor = Redactor::new(&[b"secret"]);
        assert_eq!(redactor.push(b"hi sec"), b"hi ");
        assert_eq!(redactor.finish(), b"sec");
        assert!(redactor.finish().is_empty());
    }

    #[test]
    fn finish_withholds_a_long_secret_prefix() {
        let mut redactor = Redactor::new(&[b"tok-0123456789"]);
        let mut out = redactor.push(b"x tok-0123");
        out.extend(redactor.finish());
        // Pending "tok-0123" is 8 bytes of the secret.
        assert_eq!(out, b"x <redacted>");
    }

    #[test]
    fn stream_ending_mid_token_leaks_no_run_of_eight_bytes() {
        let secret: &[u8] = b"abcdefghijklmnop";
        for cut in 1..secret.len() {
            let mut redactor = Redactor::new(&[secret]);
            let mut out = redactor.push(&secret[..cut]);
            out.extend(redactor.finish());
            let leaked = out.windows(8).any(|w| secret.windows(8).any(|s| s == w));
            assert!(!leaked, "cut {cut}: {out:?}");
        }
    }

    #[test]
    fn several_secrets_are_all_redacted() {
        let mut redactor = Redactor::new(&[b"token-aaaa", b"dG9rZW4tYmJiYg==", b""]);
        let mut out = redactor.push(b"1 token-aaaa 2 dG9rZW4t");
        out.extend(redactor.push(b"YmJiYg== 3 token-aa"));
        out.extend(redactor.finish());
        assert_eq!(out, b"1 <redacted> 2 <redacted> 3 <redacted>");
    }

    #[test]
    fn longest_secret_wins_when_one_contains_the_other_prefix() {
        let mut redactor = Redactor::new(&[b"abc", b"abcdef"]);
        let mut out = redactor.push(b"abcdef abc");
        out.extend(redactor.finish());
        assert_eq!(out, b"<redacted> <redacted>");
    }

    #[test]
    fn empty_or_missing_secret_passes_through() {
        let mut none = Redactor::new(&[]);
        assert_eq!(none.push(b"abc"), b"abc");
        let mut empty = Redactor::new(&[b""]);
        assert_eq!(empty.push(b"abc"), b"abc");
        assert!(empty.finish().is_empty());
    }

    #[test]
    fn single_byte_secret() {
        assert_eq!(run(b"x", &[b"axb", b"x"]), b"a<redacted>b<redacted>");
    }

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn capture_of(token: Option<&str>, limit: usize, reads: &[&[u8]]) -> RedactedCapture {
        let mut capture = RedactedCapture::with_redactor(limit, proxy_token_redactor(token));
        for read in reads {
            capture.append(read);
        }
        capture.finish();
        capture
    }

    #[test]
    fn a_token_split_across_reads_is_redacted_at_every_cut() {
        let text = format!("before {TOKEN} after");
        for cut in 0..=text.len() {
            let (a, b) = text.as_bytes().split_at(cut);
            let capture = capture_of(Some(TOKEN), 1 << 20, &[a, b]);
            assert_eq!(capture.bytes, b"before <redacted> after", "cut {cut}");
            assert!(!capture.truncated);
        }
    }

    #[test]
    fn a_token_split_over_three_reads_and_the_basic_form_are_redacted() {
        use base64::Engine as _;
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("run:{TOKEN}"));
        let text = format!("A {TOKEN} B Proxy-Authorization: Basic {basic} C");
        let bytes = text.as_bytes();
        let capture = capture_of(
            Some(TOKEN),
            1 << 20,
            &[&bytes[..10], &bytes[10..40], &bytes[40..]],
        );
        assert_eq!(
            capture.bytes,
            b"A <redacted> B Proxy-Authorization: Basic <redacted> C"
        );
    }

    #[test]
    fn the_end_of_the_stream_flushes_before_the_bytes_are_used() {
        // Without `finish` the withheld tail would be missing; with it a long token prefix is
        // replaced and a short, harmless tail is emitted.
        let mut capture =
            RedactedCapture::with_redactor(1 << 20, proxy_token_redactor(Some(TOKEN)));
        let half = &TOKEN.as_bytes()[..20];
        let mut shown = capture.append(b"x ");
        shown.extend(capture.append(half));
        assert_eq!(capture.bytes, b"x ", "the possible token start is withheld");
        shown.extend(capture.finish());
        assert_eq!(capture.bytes, b"x <redacted>");
        assert_eq!(shown, b"x <redacted>");
        assert!(capture.finish().is_empty());
        let short = capture_of(Some(TOKEN), 1 << 20, &[b"x ", &TOKEN.as_bytes()[..3]]);
        assert_eq!(short.bytes, b"x 012");
    }

    #[test]
    fn the_limit_applies_after_the_replacement() {
        // A token cut by the limit would no longer be recognisable: the replacement runs first.
        let text = format!("12345 {TOKEN} tail");
        let capture = capture_of(Some(TOKEN), 8, &[text.as_bytes()]);
        assert_eq!(capture.bytes, b"12345 <r");
        assert!(capture.truncated);
        assert!(!String::from_utf8_lossy(&capture.bytes).contains("0123"));
    }

    #[test]
    fn no_token_passes_everything_through_up_to_the_limit() {
        for token in [None, Some("")] {
            let capture = capture_of(token, 5, &[b"abc", b"def"]);
            assert_eq!(capture.bytes, b"abcde");
            assert!(capture.truncated);
            // No token, no Basic form either: `base64("run:")` is ordinary text then.
            let capture = capture_of(token, 100, &[b"a cnVu", b"Og== b"]);
            assert_eq!(capture.bytes, b"a cnVuOg== b");
        }
        let plain = RedactedCapture::new(100);
        assert!(plain.bytes.is_empty() && !plain.truncated);
    }
}
