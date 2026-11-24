//! Measurable security: the pure part of `ww sandbox doctor --audit`.
//!
//! The audit lists host objects that the sandbox payload could write with its real token. The
//! native side (`runtime::windows_audit`) asks Windows (`AccessCheck` with the real payload
//! token) for the verdict and reads each object's DACL. This module never decides: it only
//! explains which DACL entries gave the access, turns the answers into findings, and owns limits,
//! grouping, JSON and text.
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};

/// Well-known Everyone SID.
pub const EVERYONE: &str = "S-1-1-0";
/// ALL APPLICATION PACKAGES: granted to every (non-LPAC) AppContainer.
pub const ALL_APP_PACKAGES: &str = "S-1-15-2-1";
/// ALL RESTRICTED APPLICATION PACKAGES: matches every AppContainer token, LPAC ones included.
pub const ALL_RESTRICTED_APP_PACKAGES: &str = "S-1-15-2-2";
/// Most unevaluated objects listed by path (the count is always complete).
pub const MAX_LISTED_UNEVALUATED: usize = 500;

/// What kind of host object a finding is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    VolumeRoot,
    Directory,
    Registry,
    Device,
}
impl Kind {
    pub fn title(self) -> &'static str {
        match self {
            Self::VolumeRoot => "Volume roots",
            Self::Directory => "Directories",
            Self::Registry => "Registry keys",
            Self::Device => "Devices",
        }
    }
}

/// One access control entry, reduced to what the audit reasons about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Ace {
    pub allow: bool,
    pub sid: String,
    pub mask: u32,
    /// Inherit-only entries do not apply to the object itself.
    #[serde(skip)]
    pub inherit_only: bool,
}

/// A discretionary ACL. A NULL DACL grants everyone everything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Acl {
    Null,
    Aces(Vec<Ace>),
}

/// Result of evaluating one access mask against an ACL for a set of SIDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub granted: bool,
    /// The allow entries that supplied the requested bits (empty when denied).
    pub by: Vec<Ace>,
}

/// The standard DACL walk: entries are read in order, the first entry that decides a requested
/// bit wins, and a matching deny entry on a still-missing bit ends the check.
pub fn evaluate(acl: &Acl, sids: &[&str], wanted: u32) -> Evaluation {
    let aces = match acl {
        Acl::Null => {
            return Evaluation {
                granted: true,
                by: vec![Ace {
                    allow: true,
                    sid: EVERYONE.into(),
                    mask: u32::MAX,
                    inherit_only: false,
                }],
            };
        }
        Acl::Aces(aces) => aces,
    };
    let mut remaining = wanted;
    let mut by = Vec::new();
    for ace in aces {
        if ace.inherit_only || !sids.contains(&ace.sid.as_str()) {
            continue;
        }
        if ace.allow {
            if ace.mask & remaining != 0 {
                by.push(ace.clone());
            }
            remaining &= !ace.mask;
            if remaining == 0 {
                return Evaluation { granted: true, by };
            }
        } else if ace.mask & remaining != 0 {
            break;
        }
    }
    Evaluation {
        granted: false,
        by: Vec::new(),
    }
}

/// Which of the three checks an entry satisfied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Check {
    Account,
    Restricting,
    AppContainer,
}
impl Check {
    fn label(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Restricting => "write restriction",
            Self::AppContainer => "AppContainer",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Grant {
    pub check: Check,
    pub ace: Ace,
}

/// One probed right (for example "write data") and what Windows said about the real token.
#[derive(Clone, Debug)]
pub struct Probe {
    pub right: &'static str,
    pub mask: u32,
    /// AccessCheck against the real payload token (restricted, lowbox, Low integrity): the
    /// account, write-restriction, AppContainer and mandatory integrity checks together.
    pub token_granted: bool,
}

/// The SID sets of the three checks.
pub struct Identity<'a> {
    pub account: &'a [&'a str],
    pub restricting: &'a [&'a str],
    pub app_container: &'a [&'a str],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub kind: Kind,
    pub path: String,
    pub rights: Vec<String>,
    pub grants: Vec<Grant>,
}

/// Windows' answer for the real token decides (`Probe::token_granted`); the DACL walks only
/// explain which entries gave the access and never veto it.
pub fn assess(
    kind: Kind,
    path: &str,
    acl: &Acl,
    probes: &[Probe],
    identity: &Identity,
) -> Option<Finding> {
    let mut rights = Vec::new();
    let mut grants: Vec<Grant> = Vec::new();
    for probe in probes.iter().filter(|probe| probe.token_granted) {
        let container = evaluate(acl, identity.app_container, probe.mask);
        rights.push(probe.right.to_string());
        for (check, sids) in [
            (Check::Account, identity.account),
            (Check::Restricting, identity.restricting),
        ] {
            let found = evaluate(acl, sids, probe.mask);
            push_grants(&mut grants, check, found.by);
        }
        push_grants(&mut grants, Check::AppContainer, container.by);
    }
    (!rights.is_empty()).then(|| Finding {
        kind,
        path: path.to_string(),
        rights,
        grants,
    })
}
fn push_grants(grants: &mut Vec<Grant>, check: Check, aces: Vec<Ace>) {
    for ace in aces {
        let grant = Grant { check, ace };
        if !grants.contains(&grant) {
            grants.push(grant);
        }
    }
}

/// Bounds of one audit run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Limits {
    /// Objects examined in total.
    pub max_objects: usize,
    /// First-level entries examined below one root.
    pub max_per_root: usize,
    pub max_seconds: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_objects: 4000,
            max_per_root: 1000,
            max_seconds: 60,
        }
    }
}

/// Why an audit stopped early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    ObjectLimit,
    Timeout,
}
impl Stop {
    pub fn text(self) -> &'static str {
        match self {
            Self::ObjectLimit => "object limit reached",
            Self::Timeout => "time limit reached",
        }
    }
}

pub struct Budget {
    limits: Limits,
    used: usize,
    started: std::time::Instant,
}
impl Budget {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            used: 0,
            started: std::time::Instant::now(),
        }
    }
    pub fn limits(&self) -> &Limits {
        &self.limits
    }
    /// Count one more object, or say why no more may be examined.
    pub fn admit(&mut self) -> Result<(), Stop> {
        self.admit_at(self.started.elapsed())
    }
    pub fn admit_at(&mut self, elapsed: Duration) -> Result<(), Stop> {
        if elapsed >= Duration::from_secs(self.limits.max_seconds) {
            return Err(Stop::Timeout);
        }
        if self.used >= self.limits.max_objects {
            return Err(Stop::ObjectLimit);
        }
        self.used += 1;
        Ok(())
    }
}

/// Keep at most `max` entries; the flag says that entries were dropped.
pub fn cap_entries<T>(mut items: Vec<T>, max: usize) -> (Vec<T>, bool) {
    let dropped = items.len() > max;
    items.truncate(max);
    (items, dropped)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Unevaluated {
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub schema: u32,
    pub ww_version: String,
    pub limits: Limits,
    pub checked: usize,
    /// Objects that could not be evaluated (not counted as writable and not as safe).
    pub unreadable: usize,
    /// The first unevaluated objects by path, with the reason.
    pub not_evaluated: Vec<Unevaluated>,
    /// Reparse points that were not followed.
    pub links_skipped: usize,
    /// Set when the run stopped early or a root had more entries than the per-root limit.
    pub truncated: Vec<String>,
    pub findings: Vec<Finding>,
}
impl Report {
    pub fn new(limits: Limits) -> Self {
        Self {
            schema: 1,
            ww_version: env!("CARGO_PKG_VERSION").to_string(),
            limits,
            checked: 0,
            unreadable: 0,
            not_evaluated: Vec::new(),
            links_skipped: 0,
            truncated: Vec::new(),
            findings: Vec::new(),
        }
    }
    /// Record an object that could not be judged; it is never silently "not writable".
    pub fn note_unevaluated(&mut self, path: &str, reason: &str) {
        self.unreadable += 1;
        if self.not_evaluated.len() < MAX_LISTED_UNEVALUATED {
            self.not_evaluated.push(Unevaluated {
                path: path.to_string(),
                reason: reason.to_string(),
            });
        }
    }
    pub fn writable(&self) -> usize {
        self.findings.len()
    }
    pub fn grouped(&self) -> BTreeMap<Kind, Vec<&Finding>> {
        let mut groups: BTreeMap<Kind, Vec<&Finding>> = BTreeMap::new();
        for finding in &self.findings {
            groups.entry(finding.kind).or_default().push(finding);
        }
        for list in groups.values_mut() {
            list.sort_by_key(|finding| finding.path.to_lowercase());
        }
        groups
    }
    pub fn to_json(&self) -> Value {
        let mut value = serde_json::to_value(self).unwrap_or(Value::Null);
        value["writable"] = json!(self.writable());
        value
    }
    pub fn render(&self) -> String {
        let mut out = format!(
            "Sandbox write surface: {} writable of {} host objects checked.\n",
            self.writable(),
            self.checked
        );
        out.push_str(
            "Computed by Windows (AccessCheck) with the real payload token: write-restricted, zero-capability AppContainer, Low integrity; nothing was written.\n",
        );
        if self.findings.is_empty() {
            out.push_str("\nNo checked object can be written by the sandbox.\n");
        }
        for (kind, list) in self.grouped() {
            out.push_str(&format!("\n{} ({})\n", kind.title(), list.len()));
            for finding in list {
                out.push_str(&format!(
                    "  {}  [{}]\n",
                    finding.path,
                    finding.rights.join(", ")
                ));
                for grant in &finding.grants {
                    out.push_str(&format!(
                        "    {} check: allow {} 0x{:08x}\n",
                        grant.check.label(),
                        describe_sid(&grant.ace.sid),
                        grant.ace.mask
                    ));
                }
            }
        }
        if self.unreadable > 0 {
            out.push_str(&format!(
                "\nNot evaluated ({}): neither writable nor proven safe\n",
                self.unreadable
            ));
            for item in &self.not_evaluated {
                out.push_str(&format!("  {}  ({})\n", item.path, item.reason));
            }
            if self.unreadable > self.not_evaluated.len() {
                out.push_str(&format!(
                    "  ... and {} more\n",
                    self.unreadable - self.not_evaluated.len()
                ));
            }
        }
        out.push_str(&format!("\nLinks not followed: {}.\n", self.links_skipped));
        for note in &self.truncated {
            out.push_str(&format!("Incomplete: {note}.\n"));
        }
        out
    }
}

/// Plain name for the SIDs that matter here, the SID itself otherwise.
pub fn describe_sid(sid: &str) -> String {
    let name = match sid {
        EVERYONE => "Everyone",
        ALL_APP_PACKAGES => "ALL APPLICATION PACKAGES",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-18" => "SYSTEM",
        "S-1-5-4" => "INTERACTIVE",
        _ => return sid.to_string(),
    };
    format!("{name} ({sid})")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ace(allow: bool, sid: &str, mask: u32) -> Ace {
        Ace {
            allow,
            sid: sid.into(),
            mask,
            inherit_only: false,
        }
    }
    const WRITE: u32 = 0x2;
    const APPEND: u32 = 0x4;
    const PACKAGE: &str = "S-1-15-2-1-2-3-4-5-6-7";
    const WRITER: &str = "S-1-5-21-1-2-3-1001";

    fn identity() -> (Vec<&'static str>, Vec<&'static str>, Vec<&'static str>) {
        (
            vec!["S-1-5-21-1-2-3-1000", EVERYONE],
            vec![WRITER, EVERYONE],
            vec![PACKAGE, ALL_APP_PACKAGES],
        )
    }

    #[test]
    fn allow_for_a_matching_sid_grants_and_names_the_entry() {
        let acl = Acl::Aces(vec![ace(true, EVERYONE, WRITE | APPEND)]);
        let result = evaluate(&acl, &[EVERYONE], WRITE);
        assert!(result.granted);
        assert_eq!(result.by, vec![ace(true, EVERYONE, WRITE | APPEND)]);
    }

    #[test]
    fn an_earlier_deny_beats_a_later_allow_but_a_later_deny_does_not() {
        let deny_first = Acl::Aces(vec![
            ace(false, EVERYONE, WRITE),
            ace(true, EVERYONE, WRITE),
        ]);
        assert!(!evaluate(&deny_first, &[EVERYONE], WRITE).granted);
        let allow_first = Acl::Aces(vec![
            ace(true, EVERYONE, WRITE),
            ace(false, EVERYONE, WRITE),
        ]);
        assert!(evaluate(&allow_first, &[EVERYONE], WRITE).granted);
    }

    #[test]
    fn a_deny_of_other_bits_or_other_sids_does_not_matter() {
        let acl = Acl::Aces(vec![
            ace(false, EVERYONE, APPEND),
            ace(false, "S-1-5-4", WRITE),
            ace(true, EVERYONE, WRITE),
        ]);
        assert!(evaluate(&acl, &[EVERYONE], WRITE).granted);
    }

    #[test]
    fn inherit_only_entries_do_not_apply_to_the_object() {
        let mut inherited = ace(true, EVERYONE, WRITE);
        inherited.inherit_only = true;
        assert!(!evaluate(&Acl::Aces(vec![inherited]), &[EVERYONE], WRITE).granted);
    }

    #[test]
    fn rights_may_come_from_several_entries() {
        let acl = Acl::Aces(vec![
            ace(true, EVERYONE, WRITE),
            ace(true, ALL_APP_PACKAGES, APPEND),
        ]);
        let result = evaluate(&acl, &[EVERYONE, ALL_APP_PACKAGES], WRITE | APPEND);
        assert!(result.granted);
        assert_eq!(result.by.len(), 2);
    }

    #[test]
    fn a_null_dacl_grants_everything_to_everyone() {
        let result = evaluate(&Acl::Null, &[PACKAGE], WRITE);
        assert!(result.granted);
        assert_eq!(result.by[0].sid, EVERYONE);
    }

    #[test]
    fn the_token_verdict_decides_and_the_dacl_only_explains() {
        let (account, restricting, container) = identity();
        let id = Identity {
            account: &account,
            restricting: &restricting,
            app_container: &container,
        };
        let acl = Acl::Aces(vec![
            ace(true, EVERYONE, WRITE),
            ace(true, ALL_APP_PACKAGES, WRITE),
        ]);
        let yes = [Probe {
            right: "write data",
            mask: WRITE,
            token_granted: true,
        }];
        let finding = assess(
            Kind::Device,
            r"\.\GLOBALROOT\Device\KsecDD",
            &acl,
            &yes,
            &id,
        )
        .expect("writable");
        assert_eq!(finding.rights, vec!["write data"]);
        let checks: Vec<_> = finding.grants.iter().map(|g| g.check).collect();
        assert_eq!(
            checks,
            vec![Check::Account, Check::Restricting, Check::AppContainer]
        );
        // Windows refused the real token: never writable, whatever the DACL says.
        let refused = [Probe {
            token_granted: false,
            ..yes[0].clone()
        }];
        assert!(assess(Kind::Device, "x", &acl, &refused, &id).is_none());
        // Windows granted although the AppContainer SIDs have no entry (a lowbox token follows
        // other rules, e.g. Medium or unlabelled objects): the verdict stands, nothing explains it.
        let everyone_only = Acl::Aces(vec![ace(true, EVERYONE, WRITE)]);
        let finding = assess(Kind::Device, "x", &everyone_only, &yes, &id).expect("writable");
        assert!(
            finding
                .grants
                .iter()
                .all(|g| g.check != Check::AppContainer)
        );
    }

    #[test]
    fn all_restricted_application_packages_explains_a_grant() {
        let app_container = [PACKAGE, ALL_APP_PACKAGES, ALL_RESTRICTED_APP_PACKAGES];
        let id = Identity {
            account: &[EVERYONE],
            restricting: &[EVERYONE],
            app_container: &app_container,
        };
        let acl = Acl::Aces(vec![
            ace(true, EVERYONE, WRITE),
            ace(true, ALL_RESTRICTED_APP_PACKAGES, WRITE),
        ]);
        let probes = [Probe {
            right: "write data",
            mask: WRITE,
            token_granted: true,
        }];
        let finding = assess(Kind::Directory, "x", &acl, &probes, &id).unwrap();
        assert!(
            finding
                .grants
                .iter()
                .any(|g| g.check == Check::AppContainer && g.ace.sid == ALL_RESTRICTED_APP_PACKAGES)
        );
    }

    #[test]
    fn unevaluated_objects_are_listed_by_path_in_json_and_text() {
        let mut report = Report::new(Limits::default());
        report.note_unevaluated(r"C:\Windows\Temp", "access denied");
        report.note_unevaluated(r"\Device\Afd", "AccessCheck failed");
        assert_eq!(report.unreadable, 2);
        let value = report.to_json();
        assert_eq!(value["unreadable"], 2);
        assert_eq!(value["not_evaluated"][0]["path"], r"C:\Windows\Temp");
        assert_eq!(value["not_evaluated"][0]["reason"], "access denied");
        let text = report.render();
        assert!(text.contains("Not evaluated (2)"), "{text}");
        assert!(text.contains(r"C:\Windows\Temp  (access denied)"), "{text}");
    }

    #[test]
    fn the_unevaluated_list_is_bounded_but_the_count_is_not() {
        let mut report = Report::new(Limits::default());
        for index in 0..(MAX_LISTED_UNEVALUATED + 5) {
            report.note_unevaluated(&format!("p{index}"), "x");
        }
        assert_eq!(report.unreadable, MAX_LISTED_UNEVALUATED + 5);
        assert_eq!(report.not_evaluated.len(), MAX_LISTED_UNEVALUATED);
    }
    #[test]
    fn each_right_is_reported_once_with_deduplicated_entries() {
        let (account, restricting, container) = identity();
        let id = Identity {
            account: &account,
            restricting: &restricting,
            app_container: &container,
        };
        let acl = Acl::Aces(vec![
            ace(true, EVERYONE, WRITE | APPEND),
            ace(true, ALL_APP_PACKAGES, WRITE | APPEND),
        ]);
        let probes = [
            Probe {
                right: "write data",
                mask: WRITE,
                token_granted: true,
            },
            Probe {
                right: "append data",
                mask: APPEND,
                token_granted: true,
            },
        ];
        let finding = assess(Kind::Directory, r"C:\x", &acl, &probes, &id).unwrap();
        assert_eq!(finding.rights, vec!["write data", "append data"]);
        assert_eq!(finding.grants.len(), 3);
    }

    #[test]
    fn budget_stops_at_the_object_limit_and_at_the_time_limit() {
        let mut budget = Budget::new(Limits {
            max_objects: 2,
            max_per_root: 10,
            max_seconds: 5,
        });
        assert_eq!(budget.admit_at(Duration::from_secs(1)), Ok(()));
        assert_eq!(budget.admit_at(Duration::from_secs(2)), Ok(()));
        assert_eq!(
            budget.admit_at(Duration::from_secs(3)),
            Err(Stop::ObjectLimit)
        );
        assert_eq!(budget.admit_at(Duration::from_secs(5)), Err(Stop::Timeout));
        assert_eq!(budget.limits().max_objects, 2);
    }

    #[test]
    fn first_level_entries_are_capped_and_the_cap_is_reported() {
        let (kept, dropped) = cap_entries((0..10).collect(), 4);
        assert_eq!(kept, vec![0, 1, 2, 3]);
        assert!(dropped);
        let (kept, dropped) = cap_entries(vec![1, 2], 4);
        assert_eq!(kept.len(), 2);
        assert!(!dropped);
    }

    fn sample() -> Report {
        let mut report = Report::new(Limits::default());
        report.checked = 12;
        report.note_unevaluated(r"C:x", "access denied");
        report.findings = vec![
            Finding {
                kind: Kind::Registry,
                path: r"HKLM\SOFTWARE\B".into(),
                rights: vec!["set value".into()],
                grants: vec![Grant {
                    check: Check::Restricting,
                    ace: ace(true, EVERYONE, 2),
                }],
            },
            Finding {
                kind: Kind::Directory,
                path: r"C:\b".into(),
                rights: vec!["write data".into()],
                grants: vec![],
            },
            Finding {
                kind: Kind::Directory,
                path: r"C:\A".into(),
                rights: vec!["write data".into()],
                grants: vec![],
            },
        ];
        report
    }

    #[test]
    fn findings_are_grouped_by_kind_and_sorted_by_path() {
        let report = sample();
        let groups = report.grouped();
        let kinds: Vec<_> = groups.keys().copied().collect();
        assert_eq!(kinds, vec![Kind::Directory, Kind::Registry]);
        let paths: Vec<_> = groups[&Kind::Directory].iter().map(|f| &f.path).collect();
        assert_eq!(paths, vec![r"C:\A", r"C:\b"]);
    }

    #[test]
    fn json_has_a_stable_shape_without_content() {
        let value = sample().to_json();
        assert_eq!(value["schema"], 1);
        assert_eq!(value["writable"], 3);
        assert_eq!(value["checked"], 12);
        assert_eq!(value["unreadable"], 1);
        assert_eq!(value["limits"]["max_objects"], 4000);
        let first = &value["findings"][0];
        assert_eq!(first["kind"], "registry");
        assert_eq!(first["grants"][0]["check"], "restricting");
        assert_eq!(first["grants"][0]["ace"]["sid"], EVERYONE);
        assert!(first["grants"][0]["ace"].get("inherit_only").is_none());
        assert!(value["ww_version"].is_string());
    }

    #[test]
    fn the_summary_counts_groups_and_names_the_granting_entry() {
        let text = sample().render();
        assert!(text.contains("3 writable of 12"), "{text}");
        assert!(text.contains("Directories (2)"), "{text}");
        assert!(text.contains("Registry keys (1)"), "{text}");
        assert!(
            text.contains("write restriction check: allow Everyone (S-1-1-0) 0x00000002"),
            "{text}"
        );
        assert!(text.contains("Not evaluated (1)"), "{text}");
        let mut cut = sample();
        cut.truncated.push(Stop::Timeout.text().into());
        assert!(cut.render().contains("Incomplete: time limit reached."));
        let empty = Report::new(Limits::default()).render();
        assert!(
            empty.contains("No checked object can be written"),
            "{empty}"
        );
    }
}
