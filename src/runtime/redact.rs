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
}
