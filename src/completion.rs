//! Completion evidence is produced by tools, never by assistant prose.
use crate::{core::*, runtime::Workspace};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Recognize obvious source inspection, not arbitrary program semantics. Unknown
/// commands still use the normal verification contract. In particular, loading
/// application code, VM evaluation and assertions are not classified as dumps.
fn inspection_only(arguments: &Value) -> bool {
    let Some(argv) = arguments["argv"].as_array() else {
        return false;
    };
    let Some(program) = argv.first().and_then(Value::as_str) else {
        return false;
    };
    let program = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let program = program.strip_suffix(".exe").unwrap_or(program);
    let reader = |name: &str| {
        matches!(
            name,
            "cat" | "head" | "tail" | "sed" | "rg" | "grep" | "wc" | "ls" | "stat" | "pwd"
        )
    };
    if reader(program) {
        return true;
    }
    let option = argv.get(1).and_then(Value::as_str);
    if matches!(program, "node" | "nodejs") {
        let script = match option {
            Some("-e" | "--eval" | "-p" | "--print") => argv.get(2).and_then(Value::as_str),
            None | Some("-") => arguments["stdin"].as_str(),
            _ => None,
        };
        if let Some(script) = script {
            return inline_source_inventory(script);
        }
    }
    if matches!(program, "sh" | "bash" | "dash" | "zsh")
        && let Some(script) = match option {
            Some("-c") => argv.get(2).and_then(Value::as_str),
            None | Some("-s") => arguments["stdin"].as_str(),
            _ => None,
        }
    {
        // Only a simple reader or pipeline. Do not guess about substitutions,
        // conditionals, assertions, redirections or compound shell programs.
        return !script.contains([';', '&', '$', '`', '>', '<', '\n', '\\', '\'', '"'])
            && script
                .split('|')
                .all(|part| part.split_whitespace().next().is_some_and(reader));
    }
    false
}

/// Recognize a narrow inline equivalent of cat/grep: fs reads, string queries
/// and console output only. This is not a JavaScript validator or a proof of
/// test semantics. Unknown calls/imports, indirect invocation and interpolation
/// retain the ordinary execution contract, including real VM/application tests.
fn inline_source_inventory(script: &str) -> bool {
    use regex::Regex;
    use std::sync::OnceLock;
    static PATTERNS: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (fs_import, calls, indirect) = PATTERNS.get_or_init(|| {
        (
            Regex::new(r#"\brequire\s*\(\s*(?:'(?:node:)?fs'|"(?:node:)?fs")\s*\)"#).unwrap(),
            Regex::new(r"[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*\s*\(")
                .unwrap(),
            Regex::new(r"[\]\)]\s*(?:\?\.)?\s*\(").unwrap(),
        )
    });
    if !fs_import.is_match(script) || script.contains('`') || indirect.is_match(script) {
        return false;
    }
    // Removing only the known builtin import leaves every application import
    // as an unknown call. Do not infer execution from criterion labels/stdout.
    let script = fs_import.replace_all(script, "__werk_fs");
    let mut read = false;
    for call in calls.find_iter(&script) {
        let name: String = call
            .as_str()
            .trim_end_matches('(')
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let member = name.contains('.') || script[..call.start()].trim_end().ends_with('.');
        let leaf = name.rsplit('.').next().unwrap();
        if member && leaf == "readFileSync" {
            read = true;
        } else if name != "console.log"
            && name != "console.error"
            && !(member
                && matches!(
                    leaf,
                    "test"
                        | "match"
                        | "includes"
                        | "indexOf"
                        | "slice"
                        | "substring"
                        | "split"
                        | "trim"
                        | "toString"
                ))
        {
            return false;
        }
    }
    read
}

pub(crate) fn verification_rejection(arguments: &Value, result: &Value) -> Option<&'static str> {
    if let Some(issue) = crate::process_input::invocation_issue(arguments) {
        return Some(issue);
    }
    if arguments.get("verification").is_some()
        && arguments["verification"]["kind"].as_str().is_none()
    {
        return Some(
            "Process execution alone is not behavioral evidence. This command has no verification.kind, so it is diagnostic only. For a real test, specify kind=behavior, execute the entry point and assert the criteria; use kind=syntax or kind=inspection for diagnostics. This result does not resolve a failed check.",
        );
    }
    if arguments["verification"]["kind"] == "inspection" {
        return Some(
            "Inspection is diagnostic evidence, not a behavioral verification. Execute the entry point and assert the required behavior before claiming completion.",
        );
    }
    if arguments["verification"]["kind"] == "syntax" && result["exit_code"] == 0 {
        return Some(
            "Syntax validation passed, but no application behavior was exercised. Run a behavioral check of the complete runnable version.",
        );
    }
    if inspection_only(arguments) {
        return Some(
            "This command only inspected source or file metadata. Its output is available, but it is not a behavioral check and does not clear a pending check phase. Exercise the implementation entry point and assert its behavior.",
        );
    }
    let argv = arguments["argv"].as_array()?;
    // Same program-name normalization as `inspection_only`: Windows paths and `.exe`.
    let program = argv.first()?.as_str()?.rsplit(['/', '\\']).next()?;
    let program = program.strip_suffix(".exe").unwrap_or(program);
    let option = argv.get(1).and_then(Value::as_str);
    let syntax_only = match program {
        "node" => matches!(option, Some("--check" | "-c")),
        "sh" | "bash" | "dash" | "zsh" => option == Some("-n"),
        "python" | "python3" => {
            option == Some("-m")
                && matches!(
                    argv.get(2).and_then(Value::as_str),
                    Some("py_compile" | "compileall")
                )
        }
        _ => false,
    };
    // A parser failure is concrete repair evidence. A successful parse does
    // not execute the entry point and must not unlock a behavioral checkpoint.
    (syntax_only && result["exit_code"] == 0).then_some("Syntax validation passed, but the implementation has not been exercised. This is not a behavioral check and does not clear the pending check phase. Execute the current entry point and assert the main interaction; record its failure if it is not runnable yet.")
}

pub(crate) fn coding(session: &SessionData) -> bool {
    session.profile.name == "coding-basic"
        || session.profile.skills.iter().any(|s| s == "coding-basic")
}
pub(crate) fn enabled(session: &SessionData, run: &Run) -> Result<bool> {
    Ok(coding(session) && crate::harness::config(session, run)?.coding_checks)
}

/// Suppress implementation coaching only when all observed work is browser
/// interaction or its setup. Calls rejected before execution are not evidence
/// of coding work. Failed/uncertain execution still restores ordinary coding
/// feedback, as do actual file/process/check/unknown activity. No gate changes.
pub(crate) fn browser_observations_only(session: &SessionData, run: &Run) -> bool {
    let mut observed = false;
    for invocation in std::iter::once(run)
        .chain(session.runs.iter().filter(|r| r.id != run.id))
        .flat_map(|r| &r.invocations)
    {
        if invocation.result.as_ref().is_some_and(|result| {
            matches!(
                result.status,
                Outcome::ValidationError | Outcome::Denied | Outcome::CancelledBeforeStart
            )
        }) {
            continue;
        }
        if crate::browser_policy::TOOLS.contains(&invocation.call.name.as_str()) {
            observed |= invocation
                .result
                .as_ref()
                .is_some_and(|r| r.data["observation_id"].is_string());
        } else if !matches!(
            invocation.call.name.as_str(),
            "skills.load" | "skills.list" | "task.plan" | "interaction.ask"
        ) {
            return false;
        }
    }
    observed
}

pub(crate) fn excerpt(text: &str, bytes: usize) -> &str {
    let mut end = bytes.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Whether the decision-point observation already retains this complete plan.
/// Do not suppress an older run's plan or a checkpoint/step list that was cut.
pub(crate) fn retains_plan(session: &SessionData, run: &Run, plan: &Value) -> bool {
    if !enabled(session, run).unwrap_or(false) || plan != &run.plan {
        return false;
    }
    let mut steps = plan.clone();
    if let Some(fields) = steps.as_object_mut() {
        fields.remove("checkpoint");
    }
    steps.to_string().len() <= 4096
        && plan.get("checkpoint").is_none_or(|value| {
            let retained = crate::work_cycle::checkpoint(run);
            // The bounded projection supplies optional defaults (for example
            // decisions: []). Those do not lose evidence. Compare every saved
            // field instead of requiring the two objects to have identical keys.
            // Unknown, malformed or shortened fields still require fallback.
            value.as_object().is_some_and(|fields| {
                retained.as_ref().is_some_and(|retained| {
                    fields
                        .iter()
                        .all(|(key, value)| retained.get(key) == Some(value))
                })
            })
        })
}

/// Keep the end of diagnostics as well as their beginning. Interpreters often
/// echo a long source line before the actionable exception and stack trace.
pub(crate) fn diagnostic_excerpt(text: &str, bytes: usize) -> String {
    const GAP: &str = "\n… [diagnostic shortened] …\n";
    if text.len() <= bytes {
        return text.into();
    }
    if bytes <= GAP.len() {
        return excerpt(text, bytes).into();
    }
    let available = bytes - GAP.len();
    let head = excerpt(text, available / 3);
    let mut tail = text.len() - (available - head.len());
    while !text.is_char_boundary(tail) {
        tail += 1;
    }
    format!("{head}{GAP}{}", &text[tail..])
}

/// Rebuild from durable task state, never by trusting an assistant's summary.
pub(crate) fn observation(session: &SessionData, run: &Run) -> Result<Option<Message>> {
    if !enabled(session, run)? {
        return Ok(None);
    }
    let state = crate::harness::state(session, &run.id)?;
    let check = run.invocations.iter().rev().find(|i| {
        matches!(i.call.name.as_str(), "process.run" | "browser.check")
            && i.call.arguments.get("verification").is_some()
    });
    let observed = check.map(|check| {
        let evidence = state.verifications.get(&check.invocation_id);
        json!({"criteria":check.call.arguments["verification"]["criteria"],"result":check.result.as_ref().map(|r| json!({"status":r.status,"exit_code":r.data["exit_code"],"verification":evidence.unwrap_or(&r.data["verification"])}))})
    });
    // Keep file receipts at the current decision point. An old empty listing
    // or compacted assistant claim must not look newer than successful writes.
    let editing = session
        .profile
        .tools
        .iter()
        .any(|t| matches!(t.as_str(), "files.write" | "files.edit" | "files.insert"));
    let files = if editing {
        file_observations(session, run)
    } else {
        Vec::new()
    };
    let mut repeated = BTreeMap::new();
    let mut considered = std::collections::BTreeSet::new();
    let mut counts = None;
    for invocation in run.invocations.iter().rev().take(128) {
        if !editing {
            break;
        }
        // Browser repetition has its own persistent, target-specific feedback.
        if crate::browser_progress::is_browser(&invocation.call) {
            continue;
        }
        let key = fingerprint(&(&invocation.call.name, &invocation.call.arguments));
        if !considered.insert(key.clone()) {
            continue;
        }
        let count = if matches!(
            invocation.call.name.as_str(),
            "process.status" | "agents.status"
        ) {
            // Active owned jobs have a special waiting exemption. Preserve the
            // exact argument/result check rather than generalizing that policy.
            crate::harness::repetitions(run, &invocation.call)
        } else {
            *counts
                .get_or_insert_with(|| crate::harness::repetition_counts(run))
                .get(&crate::working_state::call_key(&invocation.call))
                .unwrap_or(&0)
        };
        if count >= 2
            && count >= run.limits.max_repeated_calls.saturating_sub(1)
            && repeated.len() < 4
        {
            repeated.entry(key)
                .or_insert_with(|| json!({"tool":invocation.call.name,"path":invocation.call.arguments["path"],"count":count,"limit":run.limits.max_repeated_calls}));
        }
    }
    let repairs = crate::working_state::repairs(session, run);
    if run.plan.is_null()
        && check.is_none()
        && files.is_empty()
        && repeated.is_empty()
        && repairs.is_empty()
    {
        return Ok(None);
    }
    // Keep the checkpoint independently bounded, so a long step list cannot
    // crowd out the next action. Do not duplicate it in the plan excerpt.
    let mut plan = run.plan.clone();
    if let Some(plan) = plan.as_object_mut() {
        plan.remove("checkpoint");
    }
    let mut cycle = if browser_observations_only(session, run) {
        json!({
            "checkpoint":crate::work_cycle::checkpoint(run),
            "next_action":"Continue the current milestone using the latest browser observation within the user's interaction scope. Verify the result before completing the plan."
        })
    } else {
        crate::work_cycle::observation(run, &state.verifications)
    };
    // Canonical user messages are mandatory in every context projection. Do
    // not spend the small-context budget repeating their text in derived data.
    for (field, text) in [
        ("objective_excerpt", Some(run.input.as_str())),
        (
            "latest_user_update_excerpt",
            run.steering.last().map(String::as_str),
        ),
    ] {
        if text.is_some_and(|text| {
            session
                .messages
                .iter()
                .any(|m| m.role == Role::User && m.content == text)
        }) {
            cycle.as_object_mut().unwrap().remove(field);
        }
    }
    let mut detail = "Current run plan/checkpoint are session state, not a filesystem file. Reuse them directly and update with task.plan. Finish and verify remaining work.".to_owned();
    if !files.is_empty() {
        detail.push_str(" Latest observations per normalized path supersede older receipts, including not_found and missing directory entries. A missing file has no valid edit hash or anchor. Compaction does not change files.");
    }
    if !repairs.is_empty() {
        detail.push_str(" Repair a rejected edit with an exact observed anchor; never delete and rebuild to bypass it. Pending repairs keep shell workspace read-only until a corrected file change succeeds.");
    }
    Ok(Some(crate::harness::feedback(
        "coding_task_state",
        json!({
            "plan_excerpt": excerpt(&plan.to_string(), 4096),
            "work_cycle": cycle,
            "verification_excerpt": excerpt(&serde_json::to_string(&observed)?, 3072),
            "files": files,
            "pending_repairs": repairs,
            "repeated_calls": repeated.into_values().collect::<Vec<_>>(),
            "detail":detail
        }),
    )))
}

fn file_observations(session: &SessionData, run: &Run) -> Vec<Value> {
    crate::working_state::bounded_files(session, run)
}

fn normalized_path(path: &str) -> Result<String> {
    crate::working_state::path(path)
}

pub(crate) async fn verification_files(
    args: &Value,
    workspace: &Workspace,
) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    if let Some(paths) = args["verification"]["paths"].as_array() {
        for path in paths {
            let path = normalized_path(path.as_str().ok_or_else(|| {
                WorkerError::new("invalid_verification", "Verification paths must be strings")
            })?)?;
            files.insert(
                path.clone(),
                hash(crate::protected_paths::read_unprotected(workspace, &path, 1_048_576).await?),
            );
        }
    }
    Ok(files)
}

pub(crate) fn bound_tools(tools: &mut [ToolDefinition], bound_sizes: bool) {
    for tool in tools {
        let fields: &[(&str, u64)] = match tool.name.as_str() {
            "files.write" => {
                tool.input_schema["properties"]
                    .as_object_mut()
                    .unwrap()
                    .remove("expected_hash");
                tool.description = "Create a NEW workspace file with a complete, runnable first version of the core user flow. Keep it small by simplifying optional polish, not by leaving an unfinished script or disconnected entry point. Then verify behavior and make focused corrections. Existing files must use files.edit with an observed unique anchor. Do not rewrite an existing implementation or embed it in a shell command.".into();
                &[("content", 4096)]
            }
            "files.edit" => &[("old", 2048), ("new", 4096)],
            "files.insert" => &[("content", 4096)],
            _ => &[],
        };
        for (field, ceiling) in fields {
            if !bound_sizes {
                continue;
            }
            let property = &mut tool.input_schema["properties"][field];
            property["maxLength"] = json!(
                property["maxLength"]
                    .as_u64()
                    .unwrap_or(*ceiling)
                    .min(*ceiling)
            );
        }
    }
}

/// A receipt is useful only for the current bytes. Check every source and test
/// named by that receipt, including unmodified dependencies supplied by the model.
pub(crate) async fn findings(
    run: &Run,
    receipts: &BTreeMap<String, Value>,
    workspace: &Workspace,
    require_receipt: bool,
) -> Result<Option<String>> {
    let open: Vec<_> = run.plan["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["status"] != "completed")
        .map(|s| s["description"].as_str().unwrap_or("unnamed step"))
        .collect();
    if !open.is_empty() {
        return Ok(Some(format!(
            "Required plan steps are still open: {}. Continue implementing and testing; update the plan only after completing the work.",
            excerpt(&open.join("; "), 2048)
        )));
    }
    // An explicit host acceptance command runs through the ordinary completion
    // gate after this plan check; do not require a duplicate model-selected test.
    if !require_receipt {
        return Ok(None);
    }
    let touched: BTreeMap<_, _> = run
        .invocations
        .iter()
        .filter(|i| {
            matches!(
                i.call.name.as_str(),
                "files.write" | "files.edit" | "files.insert"
            )
        })
        .filter_map(|i| i.result.as_ref())
        .filter(|r| r.status == Outcome::Succeeded)
        .filter_map(|r| {
            Some((
                normalized_path(r.data["path"].as_str()?).ok()?,
                r.data["sha256"].as_str()?.to_owned(),
            ))
        })
        .collect();
    let work = !touched.is_empty()
        || run.invocations.iter().any(|i| {
            matches!(i.call.name.as_str(), "process.run" | "process.start")
                && i.result
                    .as_ref()
                    .is_some_and(|r| r.status == Outcome::Succeeded)
        });
    if !work {
        return Ok(None);
    }
    let Some((position, invocation, result)) = run
        .invocations
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, i)| {
            matches!(i.call.name.as_str(), "process.run" | "browser.check")
                && i.call.arguments.get("verification").is_some()
        })
        .find_map(|(n, i)| i.result.as_ref().map(|r| (n, i, r)))
    else {
        return Ok(Some("The implementation has no recorded behavioral verification. Use process.run or browser.check with verification:{kind:behavior,criteria:[planned acceptance criteria],paths:[all relevant source and test files, relative to workspace]}. Run assertions through real startup/input paths, inspect failures, fix them, and repeat. For an interactive app, syntax alone does not verify behavior. Do not claim completion if checks cannot run; report the blocker via interaction.ask.".into()));
    };
    let evidence = receipts
        .get(&invocation.invocation_id)
        .unwrap_or(&result.data["verification"]);
    if invocation.call.name == "process.run"
        && let Some(reason) = verification_rejection(&invocation.call.arguments, &result.data)
    {
        return Ok(Some(reason.into()));
    }
    if result.status != Outcome::Succeeded || evidence["passed"] != true {
        return Ok(Some("The latest verification failed or modified the files being verified. Inspect its result, repair the implementation/test, and rerun against unchanged source files.".into()));
    }
    if run.invocations[position + 1..].iter().any(|i| {
        matches!(i.call.name.as_str(), "process.run" | "process.start")
            && i.result
                .as_ref()
                .is_some_and(|r| r.status == Outcome::Succeeded)
    }) {
        return Ok(Some("A process ran after verification and may have changed the implementation. Verify the final file state again.".into()));
    }
    let files: BTreeMap<String, String> =
        serde_json::from_value(evidence["files"].clone()).unwrap_or_default();
    if files.is_empty() {
        return Ok(Some("Verification does not cover every changed file. Include the implementation and test paths and rerun the behavioral checks.".into()));
    }
    for path in touched.keys().filter(|path| !files.contains_key(*path)) {
        // Consolidation/renames can remove earlier outputs. Verify every
        // remaining changed file; never require executing a deleted source.
        // A read/permission/size error is not proof of intentional absence.
        if !workspace
            .read(path, 1_048_576)
            .await
            .is_err_and(|e| e.code == "not_found")
        {
            return Ok(Some("Verification does not cover every remaining changed file. Include the implementation and test paths and rerun the behavioral checks.".into()));
        }
    }
    for (path, expected) in files {
        if !workspace
            .read(&path, 1_048_576)
            .await
            .is_ok_and(|bytes| hash(bytes) == expected)
        {
            return Ok(Some(format!(
                "Verification is stale: {path} changed or disappeared. Run the relevant checks again on the current implementation."
            )));
        }
    }
    Ok(None)
}

pub(crate) fn progress(run: &Run) -> String {
    // Repeating the same write/check is not new progress. Invocation IDs and
    // growing stdout must not reset the stalled-final guard.
    let files: BTreeMap<_, _> = run
        .invocations
        .iter()
        .filter(|i| {
            matches!(
                i.call.name.as_str(),
                "files.write" | "files.edit" | "files.insert"
            )
        })
        .filter_map(|i| i.result.as_ref())
        .filter(|r| r.status == Outcome::Succeeded)
        .filter_map(|r| Some((r.data["path"].as_str()?, r.data["sha256"].as_str()?)))
        .collect();
    let check = run.invocations.iter().rev()
        .find(|i| matches!(i.call.name.as_str(), "process.run" | "browser.check") && i.call.arguments.get("verification").is_some()
            && !(i.call.name == "process.run" && i.result.as_ref().is_some_and(|r| verification_rejection(&i.call.arguments, &r.data).is_some())))
        .map(|i| json!({"arguments":i.call.arguments,"result":i.result.as_ref().map(|r| json!({"status":r.status,"verification":r.data["verification"],"exit_code":r.data["exit_code"]}))}));
    fingerprint(&(&run.plan, files, check))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_diagnostics_keep_actionable_tail_and_utf8() {
        let text = format!(
            "[eval]:1\n{}\nTypeError: missing test result\n    at check (test.js:1:1234)",
            "长いソース".repeat(1000)
        );
        let shortened = diagnostic_excerpt(&text, 1000);
        assert!(shortened.len() <= 1000);
        assert!(shortened.starts_with("[eval]:1"));
        assert!(shortened.contains("TypeError: missing test result"));
        for limit in 0..100 {
            assert!(diagnostic_excerpt(&text, limit).len() <= limit);
        }
        assert_eq!(diagnostic_excerpt("short", 1000), "short");
    }

    #[test]
    fn script_input_keeps_existing_inspection_rules_without_guessing_unknown_programs() {
        let inventory =
            "const s=require('fs').readFileSync('app.js','utf8');console.log(s.includes('render'))";
        for argv in [json!(["node"]), json!(["node", "-"])] {
            assert!(inspection_only(&json!({"argv":argv,"stdin":inventory})));
        }
        for argv in [json!(["sh"]), json!(["bash", "-s"])] {
            assert!(inspection_only(&json!({"argv":argv,"stdin":"cat app.js"})));
        }
        assert!(!inspection_only(
            &json!({"argv":["sh"],"stdin":". ./counter.sh; test \"$(increment 0)\" = 1"})
        ));
        assert!(!inspection_only(
            &json!({"argv":["custom-test"],"stdin":"cat app.js"})
        ));
        assert!(!inspection_only(
            &json!({"argv":["node", "app.test.js"],"stdin":inventory})
        ));
    }

    #[test]
    fn inline_source_inventory_does_not_certify_a_runnable_candidate() {
        // Reduced from the 2026-10-26 saved run: exit 0 printed that all
        // important subsystems were missing, yet admitted an automatic review.
        let script = "const s=require('fs').readFileSync('tetris.html','utf8');console.log('has render:',/function render/.test(s));console.log('has audio:',/AudioContext/.test(s));console.log('has loop:',/requestAnimationFrame/.test(s));const m=s.match(/spawnBurst\\(p\\){/);console.log('tail anchor:',!!m);console.log(s.slice(-400))";
        for program in [
            "node",
            "/usr/bin/node",
            "C:\\Program Files\\nodejs\\node.exe",
        ] {
            let args = json!({"argv":[program,"-e",script],"verification":{"kind":"behavior","criteria":["Exit code 0 and output printed"],"paths":["tetris.html"]}});
            assert!(verification_rejection(&args, &json!({"exit_code":0,"stdout":"has render: false\nhas audio: false\nhas loop: false"})).is_some(), "{program}");
        }
    }

    #[test]
    fn direct_inspection_is_not_execution_and_unknown_programs_are_not_guessed() {
        for argv in [
            json!(["/bin/cat", "counter.sh"]),
            json!(["sh", "-c", "cat counter.sh | head -n 5"]),
        ] {
            assert!(inspection_only(&json!({"argv":argv})), "{argv}");
        }
        for argv in [
            json!([
                "node",
                "-e",
                "const fs=require('fs'),vm=require('vm');let g={};vm.runInNewContext(fs.readFileSync('game.js','utf8'),g);require('assert').equal(g.increment(0),1)"
            ]),
            json!(["node", "-e", "require('./game.js');console.log('started')"]),
            json!([
                "node",
                "-e",
                "const fs=require('fs');const s=fs.readFileSync('game.js','utf8');new Function(s)()"
            ]),
            json!(["sh", "-c", ". ./counter.sh; test \"$(increment 0)\" = 1"]),
            json!(["sh", "-c", "test \"$(cat state.txt)\" = 1"]),
            json!(["cargo", "test"]),
            json!(["./custom-smoke-test"]),
            json!([
                "node",
                "-e",
                "const fs=require('fs');const s=fs.readFileSync('game.js','utf8');require('./app').test(s)"
            ]),
            json!([
                "node",
                "-e",
                "const fs=require('fs');eval(fs.readFileSync('game.js','utf8'))"
            ]),
            json!([
                "node",
                "-e",
                "const fs=require('fs');(0,eval)(fs.readFileSync('game.js','utf8'))"
            ]),
            json!([
                "node",
                "-e",
                "const fs=require('fs');console.log(`${require('./app').start()} ${fs.readFileSync('game.js','utf8')}`)"
            ]),
        ] {
            assert!(!inspection_only(&json!({"argv":argv})), "{argv}");
        }
    }

    #[test]
    fn untyped_process_success_is_diagnostic_for_every_program() {
        for argv in [
            json!(["python3", "-c", "s=open('index.html').read();print(s)"]),
            json!(["node", "-e", "console.log('source inventory')"]),
            json!(["ruby", "-e", "puts File.read('index.html')"]),
            json!(["custom-inspector"]),
            json!(["cargo", "test"]),
        ] {
            let args = json!({"argv":argv,"verification":{"criteria":["Claimed check"],"paths":["index.html"]}});
            assert!(
                verification_rejection(&args, &json!({"exit_code":0}))
                    .unwrap()
                    .contains("no verification.kind")
            );
        }
        for kind in ["behavior", "syntax", "inspection"] {
            let args = json!({"argv":["custom-test-runner"],"verification":{"kind":kind,"criteria":["Required behavior"],"paths":["app"]}});
            assert_eq!(
                verification_rejection(&args, &json!({"exit_code":0})).is_none(),
                kind == "behavior"
            );
            assert_eq!(
                verification_rejection(&args, &json!({"exit_code":1})).is_none(),
                kind != "inspection"
            );
        }
    }

    #[test]
    fn successful_syntax_is_not_behavior_but_parser_failures_allow_repair() {
        for argv in [
            json!(["node", "--check", "game.js"]),
            json!(["/bin/sh", "-n", "counter.sh"]),
            json!(["./sh.exe", "-n", "counter.sh"]),
            json!(["C:\\Windows\\System32\\node.exe", "--check", "game.js"]),
            json!(["python3", "-m", "py_compile", "main.py"]),
        ] {
            let args = json!({"argv":argv});
            assert!(verification_rejection(&args, &json!({"exit_code":0})).is_some());
            assert!(verification_rejection(&args, &json!({"exit_code":1})).is_none());
        }
        assert!(
            verification_rejection(&json!({"argv":["node","game.js"]}), &json!({"exit_code":0}))
                .is_none()
        );
    }
}

#[cfg(all(test, unix))]
mod protected_verification_tests {
    use super::*;
    use crate::protected_paths::read_fixture::*;

    #[tokio::test]
    async fn verification_files_refuse_protected_names_and_hash_free_ones() {
        let (_dir, workspace) = workspace().await;
        for path in PROTECTED {
            let error = verification_files(&json!({"verification":{"paths":[path]}}), &workspace)
                .await
                .unwrap_err();
            assert_refused(&error, path);
        }
        let files = verification_files(
            &json!({"verification":{"paths":["page.html", ".git/HEAD"]}}),
            &workspace,
        )
        .await
        .unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files["page.html"], hash(b"<p>hi</p>"));
    }
}
