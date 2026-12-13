mod support;

use serde_json::{Value, json};
use std::sync::Arc;
use support::{Request, Response, Server, control, job_record};
use tokio_util::sync::CancellationToken;
use werk_worker::{
    policy::{HostPolicy, ToolPermission},
    profiles::AgentProfile,
    providers::{
        CapabilityStatus, RuntimeCapability, ScriptedProvider, ScriptedTurn, WerkClient, WerkConfig,
    },
    runtime::{JobManager, Sandbox, Workspace},
    tools::{ToolContext, ToolRegistry, WerkNativeTool},
    *,
};

fn config(origin: &str) -> WerkConfig {
    WerkConfig {
        base_url: origin.into(),
        ..WerkConfig::local("installed-model")
    }
}

fn capabilities() -> Vec<RuntimeCapability> {
    vec![RuntimeCapability {
        id: "api.tools".into(),
        status: CapabilityStatus::Supported,
        operations: vec!["list".into(), "tasks".into(), "call".into()],
        detail: "Fixture media gateway".into(),
    }]
}

fn media(request: &Request) -> Response {
    assert!(
        request
            .raw
            .to_ascii_lowercase()
            .contains("x-werk-protocol-version: 1.0\r\n")
    );
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/werk/v1/tools") => control(json!({
            "object":"werk.tools",
            "tools":[
                {"type":"function","function":{"name":"image_generation","parameters":{"type":"object","properties":{"model":{"type":"string"}},"required":["model"]}}},
                {"type":"function","function":{"name":"get_job","parameters":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}}}
            ],
            "call_url":"/werk/v1/tools/call"
        })),
        ("GET", "/werk/v1/tasks") => control(json!({
            "object":"werk.capabilities","models":[{"id":"installed-model","available_tasks":["image_generation"]}]
        })),
        ("POST", "/werk/v1/tools/call") => {
            assert_eq!(request.body["type"], "function");
            let function = &request.body["function"];
            let args: Value =
                serde_json::from_str(function["arguments"].as_str().unwrap()).unwrap();
            let status = match function["name"].as_str().unwrap() {
                "image_generation" => {
                    assert_eq!(args, json!({"model":"installed-model"}));
                    "queued"
                }
                "get_job" => {
                    assert_eq!(args, json!({"id":"job_a"}));
                    "completed"
                }
                name => panic!("Unexpected media task {name}"),
            };
            // Real servers answer a submitted task with 202 and a job receipt; a
            // finished job carries its outputs.
            let outputs = if status == "completed" {
                json!([{"id":"out_a","url":"/werk/v1/outputs/out_a","mime_type":"image/png","size_bytes":3,"width":64,"height":64,"duration":null}])
            } else {
                json!([])
            };
            let mut response = control(json!({
                "object":"werk.tool_result","name":function["name"],"tool_call_id":request.body["id"],
                "message":{"role":"tool","tool_call_id":request.body["id"],"content":"{}"},
                "result":{"id":"job_a","url":"/werk/v1/jobs/job_a","status":status,"outputs":outputs}
            }));
            if status == "queued" {
                response.status = 202;
            }
            response
        }
        other => panic!("Unexpected request {other:?}"),
    }
}

fn tool(name: &str, args: Value) -> ScriptedTurn {
    ScriptedTurn::calls(
        "",
        vec![ToolCall {
            id: id("call"),
            name: name.into(),
            arguments: args,
        }],
    )
}

#[tokio::test]
async fn media_result_allows_a_followup_only_for_the_sessions_accepted_job() {
    let server = Server::start(media).await;
    let client = WerkClient::new(&config(&server.origin), None).unwrap();
    let names = vec!["image_generation".into(), "get_job".into()];
    let tools = WerkNativeTool::discover(client, &names, &capabilities(), false)
        .await
        .unwrap();
    let mut registry = ToolRegistry::builtins().unwrap();
    for t in tools {
        registry.register(t).unwrap();
    }
    let provider = ScriptedProvider::new(vec![
        tool("werk.image_generation", json!({"model":"unavailable"})),
        tool("werk.image_generation", json!({"model":"installed-model"})),
        tool("werk.get_job", json!({"id":"foreign_job"})),
        tool("werk.get_job", json!({"id":"job_a"})),
        ScriptedTurn::text("done"),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let engine = WorkerEngine::builder(Arc::new(provider))
        .tools(registry)
        .harness(werk_worker::harness::HarnessConfig {
            coding_checks: false,
            ..Default::default()
        })
        .build()
        .await
        .unwrap();
    let enabled: Vec<String> = names.iter().map(|n| format!("werk.{n}")).collect();
    let session = engine
        .create_session(
            AgentProfile {
                schema_version: 1,
                name: "media".into(),
                prompt: "media fixture".into(),
                tools: enabled.clone(),
                skills: vec![],
            },
            dir.path(),
            HostPolicy {
                tool_permissions: enabled
                    .into_iter()
                    .map(|n| (n, ToolPermission::Allow))
                    .collect(),
                ..Default::default()
            },
            Value::Null,
        )
        .await
        .unwrap();
    let run = session
        .submit(
            "Generate and poll",
            "media_command",
            Limits::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(run.wait().await.unwrap().status, RunStatus::Completed);
    let records = server.requests.lock().unwrap().clone();
    assert_eq!(
        records.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
        [
            "/werk/v1/tools",
            "/werk/v1/tasks",
            "/werk/v1/tools/call",
            "/werk/v1/tools/call"
        ]
    );
    assert_eq!(records[2].body["function"]["name"], "image_generation");
    assert_eq!(records[3].body["function"]["name"], "get_job");
    engine.close().await.unwrap();
}

#[tokio::test]
async fn native_discovery_requires_the_advertised_executable_gateway() {
    let server =
        Server::start(|_| panic!("An unavailable capability must not make a request")).await;
    let client = WerkClient::new(&config(&server.origin), None).unwrap();
    let names = vec!["image_generation".into()];
    for (status, missing_call, experimental) in [
        (CapabilityStatus::Supported, true, false),
        (CapabilityStatus::Unsupported, false, true),
        (CapabilityStatus::Experimental, false, false),
    ] {
        let mut caps = capabilities();
        caps[0].status = status;
        if missing_call {
            caps[0].operations.pop();
        }
        let error = WerkNativeTool::discover(client.clone(), &names, &caps, experimental)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "unsupported_capability");
    }
    assert!(
        WerkNativeTool::discover(client, &[], &[], false)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn media_jobs_and_bounded_binary_outputs_use_the_versioned_contract() {
    let server = Server::start(|r| {
        let headers = r.raw.to_ascii_lowercase();
        assert!(headers.lines().any(|v| v=="x-werk-protocol-version: 1.0"));
        if r.path == "/werk/v1/jobs/job_a" {
            let state=match r.method.as_str() {"GET"=>"queued","DELETE"=>"cancelled",other=>panic!("Unexpected job method {other}")};
            return control(job_record("job_a", state, &[]));
        }
        let artifact = r.path.strip_prefix("/werk/v1/outputs/").unwrap();
        assert_eq!(r.method,"GET");
        assert!(headers.lines().any(|v| v.starts_with("accept:") && v.contains("application/octet-stream") && v.contains("application/json")));
        if artifact == "unknown" {
            let mut result=control(json!({}));
            result.status=404;
            result.body=serde_json::to_vec(&json!({"protocol":{"major":1,"minor":0},"request_id":"req_test","error":{"code":"not_found","message":"fixture output absent","retryable":false}})).unwrap();
            return result;
        }
        let mut response=Response{status:200, headers:vec![
            ("content-type".into(),"application/octet-stream".into()),
            ("x-werk-protocol-version".into(),"1.0".into()),
            ("x-werk-request-id".into(),"output_1".into())
        ], body:vec![0, 255, 17]};
        match artifact {
            "bytes"=>{},
            "missing_id"=>{response.headers.pop();},
            "wrong_version"=>response.headers[1].1="2.0".into(),
            "wrong_type"=>response.headers[0].1="application/json".into(),
            "large"=>response.body=vec![42;513],
            other=>panic!("Unexpected output {other}"),
        }
        response
    }).await;
    let mut cfg = config(&server.origin);
    cfg.max_body_bytes = 16 * 1024; // a real job record is a few KiB
    let client = WerkClient::new(&cfg, None).unwrap();
    assert_eq!(
        client.job("job_a", false).await.unwrap()["status"],
        "queued"
    );
    assert_eq!(
        client.job("job_a", true).await.unwrap()["status"],
        "cancelled"
    );
    assert_eq!(client.output("bytes", 512).await.unwrap(), [0, 255, 17]);
    for (id, code) in [
        ("missing_id", "invalid_envelope"),
        ("wrong_version", "invalid_envelope"),
        ("wrong_type", "invalid_envelope"),
        ("large", "output_too_large"),
        ("unknown", "output_unavailable"),
    ] {
        assert_eq!(client.output(id, 512).await.unwrap_err().code, code, "{id}");
    }
    assert_eq!(
        client.job("bad/id", true).await.unwrap_err().code,
        "invalid_id"
    );
    assert_eq!(
        client.output("bad/id", 512).await.unwrap_err().code,
        "invalid_id"
    );
    assert_eq!(server.requests.lock().unwrap().len(), 8);
}

fn envelope_error(status: u16, code: &str) -> Response {
    let mut r = control(json!({}));
    r.status = status;
    r.body = serde_json::to_vec(
        &json!({"protocol":{"major":1,"minor":0},"request_id":"req_test",
        "error":{"code":code,"message":"fixture rejection","retryable":false}}),
    )
    .unwrap();
    r
}

async fn context(dir: &std::path::Path) -> ToolContext {
    ToolContext {
        workspace: Workspace::open(dir).await.unwrap(),
        workspace_lease: None,
        session_id: "session_test".into(),
        run_id: "run_test".into(),
        invocation_id: "call_1".into(),
        writable: true,
        cancel: CancellationToken::new(),
        sandbox: Sandbox::default(),
        jobs: Arc::new(JobManager::default()),
        artifacts: None,
        artifact_refs: vec![],
        skills: Default::default(),
        native_receipts: vec![],
    }
}

/// Run one `image_generation` call against a server whose `/tools/call` answers `reply`.
async fn call_once(
    reply: impl Fn(&Request) -> Response + Send + Sync + 'static,
    timeout_ms: Option<u64>,
) -> Result<ToolResult> {
    call_with_secret(reply, timeout_ms, None).await
}

async fn call_with_secret(
    reply: impl Fn(&Request) -> Response + Send + Sync + 'static,
    timeout_ms: Option<u64>,
    secret: Option<&str>,
) -> Result<ToolResult> {
    let server = Server::start(move |r| {
        if r.path == "/werk/v1/tools/call" {
            reply(r)
        } else {
            media(r)
        }
    })
    .await;
    let mut cfg = config(&server.origin);
    if let Some(ms) = timeout_ms {
        cfg.timeout_ms = ms;
    }
    let client = WerkClient::new(&cfg, secret.map(str::to_owned)).unwrap();
    let tools = WerkNativeTool::discover(
        client,
        &["image_generation".to_owned()],
        &capabilities(),
        false,
    )
    .await
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path()).await;
    let args = json!({"model":"installed-model"});
    let prepared = tools[0].prepare(args, &ctx).await.unwrap();
    tools[0].execute(prepared, &ctx).await
}

fn receipt(request: &Request, status: u16) -> Response {
    let mut r = control(json!({
        "object":"werk.tool_result","name":"image_generation","tool_call_id":request.body["id"],
        "result":{"id":"job_a","url":"/werk/v1/jobs/job_a","status":"queued","outputs":[]}
    }));
    r.status = status;
    r
}

#[tokio::test]
async fn accepted_202_receipt_is_success() {
    let result = call_once(|r| receipt(r, 202), None).await.unwrap();
    assert_eq!(result.data["result"]["id"], "job_a");
}

#[tokio::test]
async fn definite_client_rejections_are_not_outcome_unknown() {
    for (status, code) in [
        (400, "invalid_request"),
        (404, "not_found"),
        (409, "conflict"),
        (422, "unprocessable"),
    ] {
        let error = call_once(move |_| envelope_error(status, code), None)
            .await
            .unwrap_err();
        assert_eq!(error.code, format!("werk_protocol_{code}"), "{status}");
        assert!(error.message.contains("not accepted"), "{status}");
    }
    let error = call_once(
        |_| {
            let mut r = control(json!({}));
            r.status = 401;
            r
        },
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "auth_error");
    assert!(error.message.contains("not accepted"));
}

#[tokio::test]
async fn uncertain_failures_stay_outcome_unknown() {
    for status in [408, 500, 503] {
        let error = call_once(move |_| envelope_error(status, "invalid_request"), None)
            .await
            .unwrap_err();
        assert_eq!(error.code, "outcome_unknown", "{status}");
    }
    // A 4xx without a valid envelope cannot prove the task was refused.
    let error = call_once(
        |_| {
            let mut r = Response::json(json!({"oops":true}));
            r.status = 400;
            r
        },
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "outcome_unknown");
    // Success status with an invalid envelope, and a correlation mismatch.
    let error = call_once(|_| Response::json(json!({"data":{}})), None)
        .await
        .unwrap_err();
    assert_eq!(error.code, "outcome_unknown");
    let error = call_once(
        |_| {
            control(
                json!({"object":"werk.tool_result","name":"image_generation",
                "tool_call_id":"someone_else","result":{}}),
            )
        },
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "outcome_unknown");
    // The server answers too late.
    let error = call_once(
        |r| {
            std::thread::sleep(std::time::Duration::from_millis(1200));
            receipt(r, 202)
        },
        Some(400),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "outcome_unknown");
}

fn raw_error(status: u16, message_json: &str, retryable: bool) -> Response {
    let mut r = control(json!({}));
    r.status = status;
    r.body = format!(
        r#"{{"protocol":{{"major":1,"minor":0}},"request_id":"req_test","error":{{"code":"invalid_request","message":"{message_json}","retryable":{retryable}}}}}"#
    )
    .into_bytes();
    r
}

#[tokio::test]
async fn rejection_messages_are_decoded_redacted_sanitized_and_bounded() {
    // The token is spelled with JSON escapes, so only the decoded message contains it.
    let error = call_with_secret(
        |_| raw_error(400, r"echo \u0073k-live-123 \u0007bell\nline", false),
        None,
        Some("sk-live-123"),
    )
    .await
    .unwrap_err();
    assert!(!error.message.contains("sk-live-123"), "{}", error.message);
    assert!(error.message.contains("[redacted]"), "{}", error.message);
    assert!(
        !error.message.chars().any(char::is_control),
        "{:?}",
        error.message
    );
    let long = "x".repeat(5000);
    let error = call_with_secret(move |_| raw_error(400, &long, false), None, None)
        .await
        .unwrap_err();
    assert!(error.message.len() < 700, "{}", error.message.len());
    assert!(error.message.contains("not accepted"));
}

#[tokio::test]
async fn a_secret_split_by_a_control_character_is_redacted_after_sanitizing() {
    // Dropping the BEL (JSON escape \u0007) would otherwise join the halves into the secret.
    let error = call_with_secret(
        |_| raw_error(400, r"key sk-live\u0007-123", false),
        None,
        Some("sk-live-123"),
    )
    .await
    .unwrap_err();
    assert!(!error.message.contains("sk-live-123"), "{}", error.message);
    assert!(error.message.contains("[redacted]"), "{}", error.message);
}

#[tokio::test]
async fn rate_limit_rejection_keeps_retry_hints() {
    let error = call_once(
        |_| {
            let mut r = raw_error(429, "slow down", true);
            r.headers.push(("retry-after".into(), "7".into()));
            r
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(error.message.contains("not accepted"));
    assert!(error.retryable);
    assert_eq!(error.retry_after_ms, Some(7_000));
}

#[tokio::test]
async fn redaction_covers_object_keys_and_json_escaped_values() {
    // Raw and JSON-escaped (decoded only after parsing) keys and values of the secret.
    let server = Server::start(|_| {
        let mut r = control(json!({}));
        r.body = br#"{"protocol":{"major":1,"minor":0},"request_id":"req_test","data":{"sk-live-123":1,"\u0073k-live-123":2,"msg":"echo sk-live-123","esc":"echo \u0073k-live-123","nested":[{"\u0073k-live-123":"\u0073k-live-123"}]}}"#.to_vec();
        r
    })
    .await;
    let client = WerkClient::new(&config(&server.origin), Some("sk-live-123".into())).unwrap();
    let value = client.control("/werk/v1/probe").await.unwrap();
    let text = value.to_string();
    assert!(!text.contains("sk-live-123"), "{text}");
    assert!(!text.contains("k-live-123"), "{text}");
    assert!(text.contains("[redacted]"), "{text}");

    // The same spellings in an error envelope: none reaches the message.
    let server = Server::start(|_| {
        let mut r = control(json!({}));
        r.status = 400;
        r.body = br#"{"protocol":{"major":1,"minor":0},"request_id":"req_test","error":{"code":"invalid_request","message":"key sk-live-123 and \u0073k-live-123","retryable":false,"\u0073k-live-123":"x"}}"#.to_vec();
        r
    })
    .await;
    let client = WerkClient::new(&config(&server.origin), Some("sk-live-123".into())).unwrap();
    let error = client.control("/werk/v1/probe").await.unwrap_err();
    assert!(!error.message.contains("k-live-123"), "{}", error.message);
    assert!(error.message.contains("[redacted]"), "{}", error.message);
}
