//! Prometheus text exposition 0.0.4 for the exporter.
//!
//! Rules (shared with werk1112): every family has one HELP sentence and one TYPE
//! line before its samples; counters end in `_total`; units are in the name;
//! unknown or non-finite samples are omitted, never `NaN` and never a
//! fabricated zero; label values are escaped; there is no `# EOF`. Every label
//! value is checked against a bounded set, so no path, argument, output, id or
//! free text can become a label even if a snapshot were corrupted.
use super::{BACKENDS, EXIT_CLASSES, LIMIT_KINDS, Snapshot, TOOL_NAMES};
use std::fmt::Write;

pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const STATUSES: &[&str] = &[
    "queued",
    "running",
    "waiting_approval",
    "waiting_input",
    "cancelling",
    "completed",
    "failed",
    "cancelled",
    "interrupted",
];
const ROUTES: &[&str] = &["local", "remote", "unknown"];
const OUTCOMES: &[&str] = &[
    "succeeded",
    "failed",
    "denied",
    "validation_error",
    "cancelled_before_start",
    "outcome_unknown",
];
const DECISIONS: &[&str] = &[
    "allow_once",
    "deny",
    "allow_same_arguments",
    "allow_for_session",
];
const CATEGORIES: &[&str] = &[
    "sandbox_denied_write",
    "sandbox_denied_network",
    "limit_process",
    "limit_memory",
    "limit_time",
    "limit_output",
    "setup_required",
    "cleanup_required",
    "approval",
    "provider",
    "invalid_input",
    "workspace",
    "internal",
];

/// Everything one exposition needs besides the snapshot.
pub struct Exposition<'a> {
    pub snapshot: &'a Snapshot,
    pub uptime_seconds: f64,
    pub store_sessions: u64,
    pub store_read_errors: u64,
    pub scrape_errors: u64,
    /// Age of the cached store sample; absent before the first collection.
    pub sample_age_seconds: Option<f64>,
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

/// One label pair; the value is escaped at render time.
type Label<'a> = (&'static str, &'a str);

fn family(
    out: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    samples: Vec<(Vec<Label<'_>>, f64)>,
) {
    let samples: Vec<_> = samples.into_iter().filter(|(_, v)| v.is_finite()).collect();
    if samples.is_empty() {
        return;
    }
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
    for (labels, value) in samples {
        if labels.is_empty() {
            let _ = writeln!(out, "{name} {value}");
        } else {
            let rendered: Vec<String> = labels
                .iter()
                .map(|(key, val)| format!("{key}=\"{}\"", escape(val)))
                .collect();
            let _ = writeln!(out, "{name}{{{}}} {value}", rendered.join(","));
        }
    }
}

type Nested = std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>>;

/// backend -> value -> count as samples with `backend` and `inner_key` labels.
fn nested<'a>(
    map: &'a Nested,
    inner_key: &'static str,
    inner_set: &[&str],
) -> Vec<(Vec<Label<'a>>, f64)> {
    let mut samples = Vec::new();
    for (backend, inner) in map {
        if !allowed(backend, BACKENDS, &["other"]) {
            continue;
        }
        for (value, n) in inner {
            if allowed(value, inner_set, &[]) {
                samples.push((
                    vec![("backend", backend.as_str()), (inner_key, value.as_str())],
                    *n as f64,
                ));
            }
        }
    }
    samples
}

/// backend -> event time in ms, as unix seconds.
fn stamps(map: &std::collections::BTreeMap<String, u64>) -> Vec<(Vec<Label<'_>>, f64)> {
    map.iter()
        .filter(|(b, _)| allowed(b, BACKENDS, &["other"]))
        .map(|(b, ms)| (vec![("backend", b.as_str())], *ms as f64 / 1000.))
        .collect()
}

fn allowed(value: &str, set: &[&str], extra: &[&str]) -> bool {
    set.contains(&value) || extra.contains(&value)
}

pub fn render(e: &Exposition<'_>) -> String {
    let t = &e.snapshot.totals;
    let mut out = String::new();
    let f = |n: u64| n as f64;

    family(
        &mut out,
        "werkworker_runs_total",
        "counter",
        "Agent runs that reached a final status.",
        t.runs_by_status
            .iter()
            .filter(|(status, _)| allowed(status, STATUSES, &[]))
            .map(|(status, n)| (vec![("status", status.as_str())], f(*n)))
            .collect(),
    );
    family(
        &mut out,
        "werkworker_runs_active",
        "gauge",
        "Agent runs that have not reached a final status.",
        vec![(vec![], f(t.runs_active))],
    );
    let routes = || {
        t.model_requests_by_route
            .iter()
            .filter(|(route, _)| allowed(route, ROUTES, &[]))
    };
    family(
        &mut out,
        "werkworker_model_requests_total",
        "counter",
        "Completed model requests by route.",
        routes()
            .map(|(r, v)| (vec![("route", r.as_str())], f(v.requests)))
            .collect(),
    );
    family(
        &mut out,
        "werkworker_input_tokens_total",
        "counter",
        "Input tokens reported by completed model requests.",
        routes()
            .map(|(r, v)| (vec![("route", r.as_str())], f(v.input_tokens)))
            .collect(),
    );
    family(
        &mut out,
        "werkworker_output_tokens_total",
        "counter",
        "Output tokens reported by completed model requests.",
        routes()
            .map(|(r, v)| (vec![("route", r.as_str())], f(v.output_tokens)))
            .collect(),
    );
    let mut tools = Vec::new();
    for (tool, outcomes) in &t.tool_invocations {
        if !allowed(tool, TOOL_NAMES, &["other"]) {
            continue;
        }
        for (outcome, n) in outcomes {
            if allowed(outcome, OUTCOMES, &[]) {
                tools.push((
                    vec![("tool", tool.as_str()), ("outcome", outcome.as_str())],
                    f(*n),
                ));
            }
        }
    }
    family(
        &mut out,
        "werkworker_tool_invocations_total",
        "counter",
        "Completed tool invocations by tool and outcome.",
        tools,
    );
    family(
        &mut out,
        "werkworker_approvals_total",
        "counter",
        "Resolved approval requests by decision.",
        t.approvals_by_decision
            .iter()
            .filter(|(d, _)| allowed(d, DECISIONS, &[]))
            .map(|(d, n)| (vec![("decision", d.as_str())], f(*n)))
            .collect(),
    );
    family(
        &mut out,
        "werkworker_approval_wait_seconds_total",
        "counter",
        "Total time resolved approvals waited for a decision.",
        vec![(vec![], t.approval_wait_ms as f64 / 1000.)],
    );
    family(
        &mut out,
        "werkworker_process_runs_total",
        "counter",
        "Sandboxed process runs by backend and result.",
        nested(&t.process_runs, "result", EXIT_CLASSES),
    );
    family(
        &mut out,
        "werkworker_process_duration_seconds_total",
        "counter",
        "Total duration of sandboxed process runs by backend.",
        t.process_duration_ms
            .iter()
            .filter(|(b, _)| allowed(b, BACKENDS, &["other"]))
            .map(|(b, ms)| (vec![("backend", b.as_str())], *ms as f64 / 1000.))
            .collect(),
    );
    family(
        &mut out,
        "werkworker_sandbox_denials_total",
        "counter",
        "Sandbox limit hits by backend and kind.",
        nested(&t.limit_hits, "kind", LIMIT_KINDS),
    );
    family(
        &mut out,
        "werkworker_sandbox_errors_total",
        "counter",
        "Failed sandboxed process runs by backend and error category.",
        nested(&t.sandbox_errors, "category", CATEGORIES),
    );
    family(
        &mut out,
        "werkworker_process_last_success_timestamp_seconds",
        "gauge",
        "Unix time of the last process run that exited zero with confirmed cleanup.",
        stamps(&t.last_process_success_ms),
    );
    family(
        &mut out,
        "werkworker_process_last_run_timestamp_seconds",
        "gauge",
        "Unix time of the last process run, whatever its result.",
        stamps(&t.last_process_run_ms),
    );
    family(
        &mut out,
        "werkworker_cleanup_unconfirmed_total",
        "counter",
        "Process runs whose native cleanup could not be confirmed.",
        vec![(vec![], f(t.cleanup_unconfirmed))],
    );
    // Only a live process can observe this; it stays absent for stored sessions.
    family(
        &mut out,
        "werkworker_cleanup_pending",
        "gauge",
        "Native cleanups that are still unresolved.",
        t.cleanup_pending
            .map(|n| (vec![], f(n)))
            .into_iter()
            .collect(),
    );
    family(
        &mut out,
        "werkworker_subagents_active",
        "gauge",
        "Subagents that have not finished.",
        vec![(vec![], f(t.subagents_active))],
    );
    family(
        &mut out,
        "werkworker_subagents_total",
        "counter",
        "Subagents started.",
        vec![(vec![], f(t.subagents_total))],
    );
    family(
        &mut out,
        "werkworker_store_sessions",
        "gauge",
        "Readable sessions in the configured stores.",
        vec![(vec![], f(e.store_sessions))],
    );
    family(
        &mut out,
        "werkworker_store_read_errors_total",
        "counter",
        "Store reads that failed or skipped an unreadable row.",
        vec![(vec![], f(e.store_read_errors))],
    );
    family(
        &mut out,
        "werkworker_store_sample_age_seconds",
        "gauge",
        "Age of the cached store sample.",
        e.sample_age_seconds
            .map(|age| (vec![], age))
            .into_iter()
            .collect(),
    );
    family(
        &mut out,
        "werkworker_exporter_scrape_errors_total",
        "counter",
        "Store collections that failed or timed out.",
        vec![(vec![], f(e.scrape_errors))],
    );
    family(
        &mut out,
        "werkworker_uptime_seconds",
        "gauge",
        "Exporter uptime.",
        vec![(vec![], e.uptime_seconds)],
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::{RouteTotals, aggregate};

    fn exposition(snapshot: &Snapshot) -> Exposition<'_> {
        Exposition {
            snapshot,
            uptime_seconds: 12.5,
            store_sessions: 2,
            store_read_errors: 1,
            scrape_errors: 0,
            sample_age_seconds: Some(0.25),
        }
    }

    #[test]
    fn every_family_has_one_help_one_type_and_samples_follow() {
        let snapshot = aggregate(&[crate::observability::tests::session(
            "s1",
            crate::observability::tests::stream("s1"),
        )]);
        let text = render(&exposition(&snapshot));
        let lines: Vec<&str> = text.lines().collect();
        let mut seen = std::collections::BTreeSet::new();
        for (i, line) in lines.iter().enumerate() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let (name, help) = rest.split_once(' ').unwrap();
                assert!(seen.insert(name.to_owned()), "duplicate family {name}");
                assert!(help.ends_with('.'), "HELP is a sentence: {help}");
                let ty = lines[i + 1].strip_prefix("# TYPE ").unwrap();
                let (type_name, kind) = ty.split_once(' ').unwrap();
                assert_eq!(type_name, name);
                assert!(kind == "counter" || kind == "gauge");
                assert_eq!(kind == "counter", name.ends_with("_total"), "{name}");
                assert!(lines[i + 2].starts_with(name), "{name} has a sample");
            }
        }
        assert!(!text.contains("# EOF"));
        assert!(text.ends_with('\n'));
        for needle in [
            "werkworker_runs_total{status=\"completed\"} 1\n",
            "werkworker_runs_active 1\n",
            "werkworker_model_requests_total{route=\"local\"} 1\n",
            "werkworker_model_requests_total{route=\"remote\"} 1\n",
            "werkworker_input_tokens_total{route=\"local\"} 100\n",
            "werkworker_tool_invocations_total{tool=\"process.run\",outcome=\"succeeded\"} 1\n",
            "werkworker_tool_invocations_total{tool=\"other\",outcome=\"failed\"} 1\n",
            "werkworker_approvals_total{decision=\"allow_once\"} 1\n",
            "werkworker_approval_wait_seconds_total 2\n",
            "werkworker_process_runs_total{backend=\"windows-account-job-tree\",result=\"nonzero\"} 1\n",
            "werkworker_process_duration_seconds_total{backend=\"windows-account-job-tree\"} 1.5\n",
            "werkworker_sandbox_denials_total{backend=\"windows-account-job-tree\",kind=\"process\"} 1\n",
            "werkworker_subagents_total 1\n",
            "werkworker_store_sessions 2\n",
            "werkworker_store_read_errors_total 1\n",
            "werkworker_store_sample_age_seconds 0.25\n",
            "werkworker_exporter_scrape_errors_total 0\n",
            "werkworker_uptime_seconds 12.5\n",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in\n{text}");
        }
        // Unobserved gauges are absent, not zero.
        assert!(!text.contains("werkworker_cleanup_pending"));
    }

    #[test]
    fn unknown_and_non_finite_samples_are_omitted() {
        let mut snapshot = aggregate(&[]);
        let mut sample = exposition(&snapshot);
        sample.uptime_seconds = f64::NAN;
        sample.sample_age_seconds = None;
        let text = render(&sample);
        assert!(!text.contains("NaN") && !text.contains("inf"));
        assert!(!text.contains("werkworker_uptime_seconds"));
        assert!(!text.contains("werkworker_store_sample_age_seconds"));
        assert!(text.contains("werkworker_runs_active 0\n"));
        // Families without samples vanish entirely instead of showing zeros.
        assert!(!text.contains("werkworker_runs_total"));
        snapshot.totals.cleanup_pending = Some(3);
        assert!(render(&exposition(&snapshot)).contains("werkworker_cleanup_pending 3\n"));
    }

    #[test]
    fn escaping_covers_backslash_newline_and_quote() {
        assert_eq!(escape("a\\b\nc\"d"), "a\\\\b\\nc\\\"d");
        let mut out = String::new();
        family(
            &mut out,
            "x_total",
            "counter",
            "X.",
            vec![(vec![("l", "a\"\n\\")], 1.0)],
        );
        assert!(out.contains("x_total{l=\"a\\\"\\n\\\\\"} 1\n"), "{out}");
    }

    #[test]
    fn labels_come_only_from_bounded_sets() {
        let mut snapshot = aggregate(&[]);
        let t = &mut snapshot.totals;
        t.runs_by_status.insert("C:\\secret\\run".into(), 1);
        t.model_requests_by_route.insert(
            "https://example.test/secret".into(),
            RouteTotals {
                requests: 1,
                ..Default::default()
            },
        );
        t.tool_invocations
            .entry("mcp.SECRET".into())
            .or_default()
            .insert("succeeded".into(), 1);
        t.tool_invocations
            .entry("files.read".into())
            .or_default()
            .insert("SECRET-OUTCOME".into(), 1);
        t.approvals_by_decision.insert("SECRET".into(), 1);
        t.process_runs
            .entry("C:\\evil".into())
            .or_default()
            .insert("zero".into(), 1);
        t.sandbox_errors
            .entry("bubblewrap".into())
            .or_default()
            .insert("SECRET".into(), 1);
        t.limit_hits
            .entry("bubblewrap".into())
            .or_default()
            .insert("secret-kind".into(), 1);
        let text = render(&exposition(&snapshot));
        assert!(
            !text.contains("SECRET") && !text.contains("secret"),
            "{text}"
        );
        assert!(!text.contains("evil"));
        // Every label name is one of the documented bounded names.
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            if let Some((_, labels)) = line.split_once('{') {
                for pair in labels.split('}').next().unwrap().split(',') {
                    let name = pair.split('=').next().unwrap();
                    assert!(
                        [
                            "status", "route", "tool", "outcome", "decision", "backend", "result",
                            "kind", "category"
                        ]
                        .contains(&name),
                        "unexpected label {name}"
                    );
                }
            }
        }
    }

    #[test]
    fn last_success_timestamp_only_for_clean_zero_exits() {
        let snapshot = aggregate(&[crate::observability::tests::session(
            "s1",
            crate::observability::tests::stream("s1"),
        )]);
        // The fixture has a nonzero run and an unclean start failure: no success.
        assert!(
            !render(&exposition(&snapshot))
                .contains("werkworker_process_last_success_timestamp_seconds")
        );
        let mut snapshot = snapshot;
        snapshot
            .totals
            .last_process_success_ms
            .insert("bubblewrap".into(), 1_500);
        let text = render(&exposition(&snapshot));
        assert!(text.contains(
            "werkworker_process_last_success_timestamp_seconds{backend=\"bubblewrap\"} 1.5
"
        ));
    }
}
