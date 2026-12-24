//! Platform-neutral rules for "a folder git opens as a repository" (bare repository shape).
//!
//! The pure decisions shared by the Windows attach scan and the unix launch scan: what a HEAD
//! must look like for git to accept it, which member names count, and when the members make a
//! shape. All file system access stays with the callers.

/// Bit of HEAD, objects, refs, commondir (any kind of object: a link in their place is followed).
pub(crate) fn shape_member(name: &str) -> u8 {
    match name.to_ascii_lowercase().as_str() {
        "head" => 1,
        "objects" => 2,
        "refs" => 4,
        "commondir" => 8,
        _ => 0,
    }
}
pub(crate) const MEMBER_HEAD: u8 = 1;
pub(crate) const MEMBER_OBJECTS_REFS: u8 = 6;
pub(crate) const MEMBER_COMMONDIR: u8 = 8;

/// The member part of the shape: HEAD AND (objects and refs, or a `commondir`). Whether the HEAD
/// counts is a separate question (`head_bytes_count`, plus file system facts for the caller).
pub(crate) fn members_make_shape(members: u8) -> bool {
    members & MEMBER_HEAD != 0
        && (members & MEMBER_OBJECTS_REFS == MEMBER_OBJECTS_REFS || members & MEMBER_COMMONDIR != 0)
}

/// git's `validate_headref` on the raw bytes: `ref:`, any run of space, tab, CR and LF, then
/// `refs/`; or at least 40 bytes whose first 40 are hex digits (whatever follows, which covers
/// a 64-digit id too). Nothing is trimmed in front and no encoding is assumed.
pub(crate) fn head_bytes_count(head: &[u8]) -> bool {
    if let Some(rest) = head.strip_prefix(b"ref:") {
        let start = rest
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(rest.len());
        if rest[start..].starts_with(b"refs/") {
            return true;
        }
    }
    head.len() >= 40 && head[..40].iter().all(u8::is_ascii_hexdigit)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX40: &[u8] = b"0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn a_head_counts_by_its_raw_first_bytes_exactly_as_git_reads_it() {
        let hex64 = [HEX40, b"89abcdef0123456789abcdef"].concat();
        let with = |tail: &[u8]| [HEX40, tail].concat();
        let cases: Vec<(Vec<u8>, bool)> = vec![
            (with(b" "), true),
            (with(b"\t"), true),
            (with(b"garbage"), true),
            (with(b"\nanother line\n"), true),
            (with(b"0"), true),
            (with(b"g"), true),
            (with(b"\0junk"), true),
            (with(&[0xff, 0xfe]), true),
            (with(&[b'x'; 1000]), true),
            ([&hex64[..], b"zzz"].concat(), true),
            (HEX40.to_vec(), true),
            (hex64.clone(), true),
            (HEX40.to_ascii_uppercase(), true),
            (b"ref: refs/heads/main\r\n".to_vec(), true),
            (b"ref:refs/x".to_vec(), true),
            (b"ref:\trefs/x".to_vec(), true),
            (b"ref:\r\nrefs/x".to_vec(), true),
            (b"ref:   refs/heads/main\n".to_vec(), true),
            (b"ref: refs/\0junk".to_vec(), true),
            (b"ref: refs/heads/main\0junk".to_vec(), true),
            ([&b"ref: refs/"[..], &[b'x'; 1000]].concat(), true),
            // Not opened by git.
            (b"\xef\xbb\xbfref: refs/heads/main".to_vec(), false),
            (b" ref: refs/heads/main".to_vec(), false),
            (b"ref: heads/main".to_vec(), false),
            (b"ref:\x0brefs/x".to_vec(), false),
            (b"ref:\x0crefs/x".to_vec(), false),
            (HEX40[..39].to_vec(), false),
            ([&HEX40[..39], b"g"].concat(), false),
            ([&b"\n"[..], HEX40].concat(), false),
            (Vec::new(), false),
            (b"hello".to_vec(), false),
        ];
        for (i, (head, expected)) in cases.iter().enumerate() {
            assert_eq!(
                head_bytes_count(head),
                *expected,
                "case {i}: {:?}",
                String::from_utf8_lossy(head)
            );
        }
    }

    #[test]
    fn the_member_names_map_to_their_bits_in_any_ascii_case() {
        assert_eq!(shape_member("HEAD"), MEMBER_HEAD);
        assert_eq!(shape_member("head"), MEMBER_HEAD);
        assert_eq!(shape_member("Objects"), 2);
        assert_eq!(shape_member("REFS"), 4);
        assert_eq!(shape_member("commonDIR"), MEMBER_COMMONDIR);
        assert_eq!(shape_member("config"), 0);
        assert_eq!(shape_member(""), 0);
        assert_eq!(shape_member("heads"), 0);
    }

    #[test]
    fn the_members_make_a_shape_with_head_and_objects_with_refs_or_a_commondir() {
        let (head, objects, refs, commondir) = (shape_member("HEAD"), 2, 4, MEMBER_COMMONDIR);
        assert!(members_make_shape(head | objects | refs));
        assert!(members_make_shape(head | commondir));
        assert!(members_make_shape(head | objects | refs | commondir));
        assert!(!members_make_shape(head | objects));
        assert!(!members_make_shape(head | refs));
        assert!(!members_make_shape(head));
        assert!(!members_make_shape(objects | refs | commondir));
        assert!(!members_make_shape(0));
        assert_eq!(MEMBER_OBJECTS_REFS, objects | refs);
    }
}
