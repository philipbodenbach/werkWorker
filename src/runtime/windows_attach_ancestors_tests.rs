//! Parent-folder entries (LT6). Pure rules first, then native cells that change the DACLs of
//! temporary folders this test creates (never a real parent folder: the context's scope is
//! `Below` the test's own temporary tree).
use super::*;

const ACCOUNT: &str = "S-1-5-21-111-222-333-1001";
const PACKAGE: &str = "S-1-15-2-1-2-3-4-5-6-7";
const WRITER: &str = "S-1-5-21-111-222-333-1003";

fn sandbox() -> SandboxSids {
    SandboxSids {
        host: "S-1-5-21-111-222-333-1000".into(),
        account: ACCOUNT.into(),
        package: PACKAGE.into(),
        writer: WRITER.into(),
    }
}

fn allow(sid: &str, mask: u32) -> Ace {
    Ace::new(0, 0, mask, sid).unwrap()
}

fn paths(list: Vec<PathBuf>) -> Vec<String> {
    list.into_iter().map(|p| p.display().to_string()).collect()
}

#[test]
fn the_rights_are_exactly_attributes_traverse_and_synchronize() {
    assert_eq!(ANCESTOR_RIGHTS, 0x80 | 0x20 | 0x10_0000);
    // No list, no read of data or permissions, no write of any kind.
    for forbidden in [
        0x1, 0x2, 0x4, 0x8, 0x10, 0x40, 0x1_0000, 0x2_0000, 0x4_0000, 0x8_0000,
    ] {
        assert_eq!(ANCESTOR_RIGHTS & forbidden, 0, "{forbidden:#x}");
    }
}

#[test]
fn ancestors_exclude_the_volume_root_and_the_folder_itself() {
    assert_eq!(
        paths(ancestor_dirs(Path::new(r"C:\Temp\ww-live\proj"))),
        [r"C:\Temp", r"C:\Temp\ww-live"]
    );
    assert_eq!(
        paths(ancestor_dirs(Path::new(r"\\?\D:\a\b\c\d\"))),
        [r"D:\a", r"D:\a\b", r"D:\a\b\c"]
    );
    // Directly under the root, or the root itself: nothing.
    assert!(ancestor_dirs(Path::new(r"C:\proj")).is_empty());
    assert!(ancestor_dirs(Path::new(r"\\?\C:\proj")).is_empty());
    assert!(ancestor_dirs(Path::new(r"C:\")).is_empty());
    assert!(ancestor_dirs(Path::new("")).is_empty());
    // One level of parent.
    assert_eq!(paths(ancestor_dirs(Path::new(r"C:\a\proj"))), [r"C:\a"]);
}

#[test]
fn unc_device_relative_and_traversal_forms_have_no_ancestors() {
    for odd in [
        r"\\server\share\a\proj",
        r"\\?\UNC\server\share\a\proj",
        r"\\.\C:\a\b\proj",
        r"\\?\Volume{12345678-1234-1234-1234-123456789012}\a\b\proj",
        r"a\b\proj",
        r"C:a\b\proj",
        r"C:\a\..\b\proj",
        r"C:\a\.\b\proj",
        r"C:\a\b:stream\proj",
        "C:/a/b/proj",
    ] {
        assert!(ancestor_dirs(Path::new(odd)).is_empty(), "{odd}");
    }
}

#[test]
fn the_scope_never_leaves_its_folder() {
    let below = AncestorScope::Below(PathBuf::from(r"C:\Temp\sandbox-test"));
    assert!(in_scope(Path::new(r"C:\Temp\sandbox-test\a"), &below));
    assert!(!in_scope(Path::new(r"C:\Temp\sandbox-test"), &below));
    assert!(!in_scope(Path::new(r"C:\Temp"), &below));
    assert!(!in_scope(Path::new(r"C:\Temp\sandbox-test2\a"), &below));
    assert!(in_scope(Path::new(r"C:\Temp"), &AncestorScope::All));
    assert!(!in_scope(Path::new(r"C:\Temp"), &AncestorScope::Off));
    assert_eq!(AncestorScope::default(), AncestorScope::Off);
}

#[test]
fn only_a_missing_right_gets_an_entry() {
    let sids = sandbox();
    let c_temp = [
        allow("S-1-5-32-544", 0x1f_01ff),
        allow("S-1-5-18", 0x1f_01ff),
        allow(USERS, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
        allow(AUTHENTICATED_USERS, 0x1301bf),
    ];
    // C:\Temp: the account has it through Users, the package has nothing.
    assert_eq!(missing_principals(Some(&c_temp), &sids), [PACKAGE]);
    // C:\Users\<host>: only the host user, SYSTEM and Administrators: both lack it.
    let profile = [
        allow(&sids.host, 0x1f_01ff),
        allow("S-1-5-18", 0x1f_01ff),
        allow("S-1-5-32-544", 0x1f_01ff),
    ];
    assert_eq!(
        missing_principals(Some(&profile), &sids),
        [ACCOUNT, PACKAGE]
    );
    // ALL APPLICATION PACKAGES covers the package; the account's own entry covers the account.
    let covered = [
        allow(
            ALL_APPLICATION_PACKAGES,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        ),
        allow(ACCOUNT, ANCESTOR_RIGHTS),
    ];
    assert!(missing_principals(Some(&covered), &sids).is_empty());
    // Everyone does not count for the AppContainer half; it does for the account.
    let everyone = [allow(EVERYONE, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)];
    assert_eq!(missing_principals(Some(&everyone), &sids), [PACKAGE]);
    // A NULL DACL already gives everyone full access.
    assert!(missing_principals(None, &sids).is_empty());
    // A generic mask counts as its mapped rights; an inherit-only entry does not apply here.
    let generic = [
        Ace::new(0, 0, GENERIC_ALL_BIT, PACKAGE).unwrap(),
        allow(USERS, GENERIC_READ_BIT | GENERIC_EXECUTE_BIT),
    ];
    assert!(missing_principals(Some(&generic), &sids).is_empty());
    let inherit_only = [Ace::new(0, INHERIT_ONLY | OI | CI, ANCESTOR_RIGHTS, PACKAGE).unwrap()];
    assert_eq!(
        missing_principals(Some(&inherit_only), &sids),
        [ACCOUNT, PACKAGE]
    );
    // An earlier deny wins over a later allow; a later deny does not undo an earlier allow.
    let denied = [
        Ace::new(DENY_ACE, 0, FILE_READ_ATTRIBUTES, ACCOUNT).unwrap(),
        allow(USERS, ANCESTOR_RIGHTS),
    ];
    assert!(missing_principals(Some(&denied), &sids).contains(&ACCOUNT.to_owned()));
    let late_deny = [
        allow(USERS, ANCESTOR_RIGHTS),
        Ace::new(DENY_ACE, 0, FILE_READ_ATTRIBUTES, ACCOUNT).unwrap(),
    ];
    assert!(!missing_principals(Some(&late_deny), &sids).contains(&ACCOUNT.to_owned()));
}

#[test]
fn grants_round_trip_and_journals_without_them_still_parse() {
    let grant = AncestorGrant {
        path: PathBuf::from(r"C:\Temp"),
        volume_serial: 7,
        file_id: "00ff".into(),
        sids: vec![PACKAGE.into()],
    };
    let json = serde_json::to_string(&grant).unwrap();
    assert_eq!(serde_json::from_str::<AncestorGrant>(&json).unwrap(), grant);
    assert!(serde_json::from_str::<AncestorGrant>(&json.replace("}", ",\"x\":1}")).is_err());
}
