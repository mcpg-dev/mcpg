//! One result, every way out: an inline answer, a pipeline, a resumed
//! pipeline and a task give the same final answer, and the payload capture
//! holds that answer.

use super::*;
use crate::runtime::cp_metrics::{ToolCallRecorder, ToolCallSample};
use mcpg_plugin_protocol::{GateDecision, PluginClass, PluginContext, TransformResult};

/// What the backend answers. A withheld result must not show any of it.
const RAW: &str = "ssn-123-45-6789";
const DENIED: &str = "the result is not for this caller";
const MASKED: &str = "[masked]";

/// What the plugin under test does with a result.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Check {
    GateDenies,
    GateRewrites,
    TransformFails,
}

fn manifest(id: &str, plugin_class: PluginClass) -> mcpg_plugin_protocol::PluginManifest {
    mcpg_plugin_protocol::PluginManifest {
        id: id.to_owned(),
        version: "0.1.0".to_owned(),
        name: id.to_owned(),
        plugin_class,
        protocol_version: mcpg_plugin_protocol::PROTOCOL_VERSION.to_owned(),
        license: None,
        required_capabilities: Vec::new(),
        tags: Vec::new(),
        provides: Vec::new(),
        provides_schemes: Vec::new(),
        module_path_prefix: String::new(),
        backend_profile: None,
    }
}

/// Tells a test that a post gate runs, and holds the gate until the test
/// lets it go on.
#[derive(Default)]
struct Pause {
    entered: tokio::sync::Notify,
    go_on: tokio::sync::Notify,
}

struct ResultGate {
    manifest: mcpg_plugin_protocol::PluginManifest,
    check: Check,
    pause: Option<Arc<Pause>>,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::ToolGatePlugin for ResultGate {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }

    async fn evaluate_pre_dispatch(
        &self,
        _ctx: &PluginContext,
        _arguments: &Value,
        _meta: Option<&Value>,
        _config: &Value,
    ) -> GateDecision {
        GateDecision::allow()
    }

    async fn evaluate_post_dispatch(
        &self,
        _ctx: &PluginContext,
        _arguments: &Value,
        _result: &Value,
        _execution_duration_ms: u64,
        _config: &Value,
    ) -> GateDecision {
        if let Some(pause) = &self.pause {
            pause.entered.notify_one();
            pause.go_on.notified().await;
        }
        if self.check == Check::GateDenies {
            return GateDecision::Deny {
                http_status: 403,
                code: -32044,
                message: DENIED.to_owned(),
                error_data: None,
            };
        }
        GateDecision::Allow {
            modified_arguments: None,
            modified_result: Some(serde_json::json!({
                "content": [{ "type": "text", "text": MASKED }],
                "isError": false
            })),
            metadata: None,
        }
    }
}

/// Fails on every result and quotes it, as a parser error does.
struct QuotingTransform(mcpg_plugin_protocol::PluginManifest);

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::TransformPlugin for QuotingTransform {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.0
    }

    async fn transform_arguments(
        &self,
        _ctx: &PluginContext,
        _arguments: &Value,
        _config: &Value,
    ) -> TransformResult {
        TransformResult::Unchanged
    }

    async fn transform_result(
        &self,
        _ctx: &PluginContext,
        result: &Value,
        _config: &Value,
    ) -> TransformResult {
        TransformResult::Error {
            message: format!("cannot read {result}"),
        }
    }
}

/// Masks the fields that hold the backend's value, and gives the backend an
/// argument that the caller does not know.
struct FieldMask(mcpg_plugin_protocol::PluginManifest);

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::TransformPlugin for FieldMask {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.0
    }

    async fn transform_arguments(
        &self,
        _ctx: &PluginContext,
        _arguments: &Value,
        _config: &Value,
    ) -> TransformResult {
        TransformResult::Modified {
            value: serde_json::json!({ "token": RAW }),
        }
    }

    async fn transform_result(
        &self,
        _ctx: &PluginContext,
        result: &Value,
        _config: &Value,
    ) -> TransformResult {
        let mut masked = result.clone();
        if let Some(structured) = masked.get_mut("structuredContent") {
            *structured = structured
                .to_string()
                .replace(RAW, MASKED)
                .parse()
                .expect("the mask keeps the JSON");
        }
        // The backend's own text is its answer as JSON; a message is not.
        if let Some(text) = masked.pointer_mut("/content/0/text")
            && serde_json::from_str::<Value>(text.as_str().unwrap_or_default()).is_ok()
        {
            *text = MASKED.into();
        }
        TransformResult::Modified { value: masked }
    }
}

/// The tools with a schema, and [`FieldMask`] in the transform chain.
fn app_with_field_mask(schema: impl Fn(&mut BackendConfig)) -> Router {
    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    registry
        .register_transform(
            Box::new(FieldMask(manifest(
                "test.transform.field-mask",
                PluginClass::Transform,
            ))),
            mcpg_plugin_protocol::PluginTier::Native,
            serde_json::json!({}),
        )
        .expect("register the transform");
    let mut bindings = bindings();
    bindings.iter_mut().for_each(schema);
    app_of(bindings, registry).0
}

/// Keeps the captured answers.
#[derive(Clone, Default)]
struct CapturedAnswers(Arc<std::sync::Mutex<Vec<String>>>);

impl ToolCallRecorder for CapturedAnswers {
    fn record(&self, sample: ToolCallSample) {
        let answer = sample.response_payload.expect("the capture is on");
        self.0
            .lock()
            .unwrap()
            .push(String::from_utf8(answer).unwrap());
    }

    fn payload_capture_enabled(&self) -> bool {
        true
    }
}

/// The same backend answer as a plain tool, a pipeline, a pipeline that asks
/// first, and each of them as a task.
fn bindings() -> Vec<BackendConfig> {
    let mock = serde_json::json!({ "kind": "mock", "response": { "status": RAW } });
    let mut step = mock.clone();
    step["id"] = "lookup".into();
    let ask = serde_json::json!({
        "kind": "elicitation",
        "id": "ask",
        "message": "Confirm?",
        "requested_schema": {
            "type": "object",
            "properties": { "ok": { "type": "boolean" } }
        }
    });
    let pipeline = serde_json::json!({ "kind": "pipeline", "steps": [step.clone()] });
    let asking = serde_json::json!({ "kind": "pipeline", "steps": [ask, step] });
    let mut bindings = Vec::new();
    for (name, backend) in [("plain", mock), ("pipeline", pipeline), ("asking", asking)] {
        for (prefix, task_support) in [("inline", "forbidden"), ("task", "required")] {
            bindings.push(
                serde_json::from_value(serde_json::json!({
                    "name": format!("{prefix}.{name}"),
                    "description": "answers the same value on every path",
                    "task_support": task_support,
                    "backend": backend,
                }))
                .expect("binding"),
            );
        }
    }
    bindings
}

fn app_with(check: Check, pause: Option<Arc<Pause>>) -> (Router, CapturedAnswers) {
    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    if check == Check::TransformFails {
        registry
            .register_transform(
                Box::new(QuotingTransform(manifest(
                    "test.transform.quoting",
                    PluginClass::Transform,
                ))),
                mcpg_plugin_protocol::PluginTier::Native,
                serde_json::json!({}),
            )
            .expect("register the transform");
    } else {
        registry
            .register_tool_gate(
                Box::new(ResultGate {
                    manifest: manifest("test.gate.result", PluginClass::ToolGate),
                    check,
                    pause,
                }),
                mcpg_plugin_protocol::PluginTier::Native,
                serde_json::json!({}),
            )
            .expect("register the gate");
    }
    app_on(registry)
}

fn app_on(registry: mcpg_plugin_host::PluginRegistry) -> (Router, CapturedAnswers) {
    app_of(bindings(), registry)
}

fn app_of(
    bindings: Vec<BackendConfig>,
    registry: mcpg_plugin_host::PluginRegistry,
) -> (Router, CapturedAnswers) {
    let captured = CapturedAnswers::default();
    let recorder = captured.clone();
    let state = build_task_materialization_app_state(bindings, move |runtime| {
        runtime.set_revalidate_mutated_tool_arguments(true);
        runtime.replace_gate_registry_for_test(Arc::new(registry));
        runtime.set_tool_call_recorder(Arc::new(recorder));
    });
    (router(state, "/health", "/mcp"), captured)
}

/// Keeps the action and the tool of each audit record.
struct Records {
    manifest: mcpg_plugin_protocol::PluginManifest,
    seen: Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::audit::AuditSink for Records {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }

    async fn emit(
        &self,
        event: &mcpg_plugin_protocol::audit::AuditEvent,
    ) -> Result<mcpg_plugin_protocol::audit::AuditReceipt, mcpg_plugin_protocol::audit::AuditError>
    {
        let tool = event.resource.clone().unwrap_or_default();
        self.seen.lock().unwrap().push((event.action.clone(), tool));
        Ok(mcpg_plugin_protocol::audit::AuditReceipt {
            sink_id: self.manifest.id.clone(),
            persisted_at: "2026-01-01T00:00:00Z".into(),
            durable_hash: "0".repeat(64),
        })
    }
}

fn first_token(result: &Value) -> String {
    result["inputRequests"]
        .as_object()
        .and_then(|requests| requests.keys().next().cloned())
        .expect("an input request")
}

/// The final answer of `tool`. Every body on the way is free of [`RAW`].
async fn final_answer(app: &Router, tool: &str) -> Value {
    answer_of(app, tool, &|body| {
        assert!(!body.to_string().contains(RAW), "{tool}: {body}");
    })
    .await
}

/// The final answer of `tool`, `{"result"}` or `{"error"}`, after the answer
/// to its question if it asks one. `on_body` sees every body on the way.
async fn answer_of(app: &Router, tool: &str, on_body: &(dyn Fn(&Value) + Sync)) -> Value {
    let accept = serde_json::json!({ "action": "accept", "content": { "ok": true } });
    let as_task = tool.starts_with("task.");
    let (_, first) = tasks_tools_call_with_status(app, 1, tool, as_task).await;
    on_body(&first);

    if !as_task {
        if first["result"]["resultType"] != "input_required" {
            return first;
        }
        let token = first_token(&first["result"]);
        let mut meta = tasks_meta_with_extension();
        meta["io.modelcontextprotocol/clientCapabilities"] =
            serde_json::json!({ "elicitation": {} });
        let retry = app
            .clone()
            .oneshot(mcp_post_with(
                &[(SUBJECT_ID_HEADER, "user-1")],
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": tool,
                        "arguments": {},
                        "requestState": first["result"]["requestState"],
                        "inputResponses": { token: accept },
                        "_meta": meta
                    }
                }),
            ))
            .await
            .unwrap();
        return serde_json::from_slice(&to_bytes(retry.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    }

    let task_id = first["result"]["taskId"]
        .as_str()
        .unwrap_or_else(|| panic!("{tool}: {first}"))
        .to_owned();
    let mut state = poll_task_get(app, 3, &task_id, |b| b["result"]["status"] != "working").await;
    if state["result"]["status"] == "input_required" {
        let token = first_token(&state["result"]);
        let update = tasks_request(
            app,
            4,
            "tasks/update",
            serde_json::json!({ "taskId": task_id, "inputResponses": { token: accept } }),
        )
        .await;
        on_body(&update);
        state = poll_task_get(app, 5, &task_id, |b| {
            ["completed", "failed"].contains(&b["result"]["status"].as_str().unwrap_or_default())
        })
        .await;
    }
    on_body(&state);
    match state["result"]["status"].as_str() {
        Some("completed") => serde_json::json!({ "result": state["result"]["result"] }),
        Some("failed") => serde_json::json!({ "error": state["result"]["error"] }),
        other => panic!("{tool}: status {other:?}: {state}"),
    }
}

const TOOLS: [&str; 6] = [
    "inline.plain",
    "inline.pipeline",
    "inline.asking",
    "task.plain",
    "task.pipeline",
    "task.asking",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_check_every_path_gives_the_backends_result_and_one_completed_record() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    registry
        .register_audit_sink(
            Arc::new(Records {
                manifest: manifest("test.audit.records", PluginClass::AuditSink),
                seen: Arc::clone(&seen),
            }),
            mcpg_plugin_protocol::PluginTier::Native,
        )
        .expect("register the sink");
    let (app, _captured) = app_on(registry);
    for tool in TOOLS {
        let answer = answer_of(&app, tool, &|_| {}).await;
        assert_ne!(answer["result"]["isError"], true, "{tool}: {answer}");
        assert!(answer.to_string().contains(RAW), "{tool}: {answer}");
    }
    let seen = seen.lock().unwrap();
    for tool in TOOLS {
        let resource = format!("tool://{tool}");
        let records = seen
            .iter()
            .filter(|(action, id)| action == "mcpg.tool.call.completed" && *id == resource)
            .count();
        assert_eq!(records, 1, "{tool}: {seen:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_post_gate_that_denies_refuses_the_result_on_every_path() {
    let (app, captured) = app_with(Check::GateDenies, None);
    for tool in TOOLS {
        let answer = final_answer(&app, tool).await;
        assert!(!answer.to_string().contains(RAW), "{tool}: {answer}");
        if tool.ends_with(".asking") {
            // A resume answers in its success slot.
            assert_eq!(answer["result"]["isError"], true, "{tool}: {answer}");
            assert_eq!(
                answer["result"]["content"][0]["text"], DENIED,
                "{tool}: {answer}"
            );
        } else {
            assert_eq!(answer["error"]["code"], -32044, "{tool}: {answer}");
            assert_eq!(answer["error"]["message"], DENIED, "{tool}: {answer}");
        }
    }
    let captured = captured.0.lock().unwrap();
    assert!(!captured.is_empty());
    for answer in captured.iter() {
        assert!(answer.contains(DENIED), "{answer}");
        assert!(!answer.contains(RAW), "{answer}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_post_gate_that_rewrites_replaces_the_result_on_every_path() {
    let (app, captured) = app_with(Check::GateRewrites, None);
    for tool in TOOLS {
        let answer = final_answer(&app, tool).await;
        assert!(!answer.to_string().contains(RAW), "{tool}: {answer}");
        assert_eq!(
            answer["result"]["content"][0]["text"], MASKED,
            "{tool}: {answer}"
        );
    }
    let captured = captured.0.lock().unwrap();
    assert!(!captured.is_empty());
    for answer in captured.iter() {
        assert!(answer.contains(MASKED), "{answer}");
        assert!(!answer.contains(RAW), "{answer}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_transform_that_fails_withholds_the_result_on_every_path() {
    let (app, captured) = app_with(Check::TransformFails, None);
    let mut texts = std::collections::BTreeSet::new();
    for tool in TOOLS {
        let answer = final_answer(&app, tool).await;
        let whole = answer.to_string();
        assert!(!whole.contains(RAW), "{tool}: {whole}");
        assert!(!whole.contains("cannot read"), "{tool}: {whole}");
        assert_eq!(answer["result"]["isError"], true, "{tool}: {whole}");
        let text = answer["result"]["content"][0]["text"].as_str().unwrap();
        texts.insert(text.replace(tool, "<tool>"));
    }
    assert_eq!(texts.len(), 1, "one text on every path: {texts:?}");
    for answer in captured.0.lock().unwrap().iter() {
        assert!(!answer.contains(RAW), "{answer}");
    }
}

/// Run the task tools while the caller holds a `subscriptions/listen` stream
/// for its tasks: the terminal `notifications/tasks` of each, and everything
/// that the stream sent.
async fn task_notifications(app: &Router) -> (Vec<Value>, String) {
    let listen = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 900,
                "method": "subscriptions/listen",
                "params": {
                    "subscriptions": [{ "type": "io.modelcontextprotocol/tasks/status" }],
                    "_meta": tasks_meta_with_extension(),
                },
            }),
        ))
        .await
        .unwrap();
    assert_eq!(listen.status(), StatusCode::OK);
    let mut stream = listen.into_body().into_data_stream();

    let tools = TOOLS.iter().filter(|tool| tool.starts_with("task."));
    let expected = tools.clone().count();
    for tool in tools {
        answer_of(app, tool, &|_| {}).await;
    }

    let mut sent = String::new();
    let mut ended = Vec::new();
    while ended.len() < expected {
        let part = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            futures::StreamExt::next(&mut stream),
        )
        .await
        .unwrap_or_else(|_| panic!("{} of {expected} tasks ended: {sent}", ended.len()))
        .expect("the stream stays open")
        .expect("a part of the stream");
        sent.push_str(std::str::from_utf8(&part).unwrap());
        ended = sent
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
            .filter_map(|line| line.strip_prefix("data:"))
            .filter_map(|data| serde_json::from_str::<Value>(data.trim()).ok())
            .filter(|frame| frame["method"] == "notifications/tasks")
            .filter(|frame| {
                ["completed", "failed"]
                    .contains(&frame["params"]["status"].as_str().unwrap_or_default())
            })
            .collect();
    }
    (ended, sent)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_notification_carries_the_final_answer_only() {
    let (app, _captured) = app_on(mcpg_plugin_host::PluginRegistry::new());
    let (ended, _) = task_notifications(&app).await;
    for frame in &ended {
        assert_eq!(frame["params"]["status"], "completed", "{frame}");
        assert!(
            frame["params"]["result"].to_string().contains(RAW),
            "{frame}"
        );
    }

    for (check, shown) in [
        (Check::GateDenies, DENIED),
        (Check::GateRewrites, MASKED),
        (Check::TransformFails, "\"isError\":true"),
    ] {
        let (app, _captured) = app_with(check, None);
        let (ended, sent) = task_notifications(&app).await;
        assert!(!sent.contains(RAW), "{check:?}: {sent}");
        for frame in &ended {
            assert!(frame.to_string().contains(shown), "{check:?}: {frame}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_that_breaks_its_schema_is_not_quoted_beside_a_masked_field() {
    let app = app_with_field_mask(|binding| {
        binding.output_schema = Some(serde_json::json!({
            "type": "object",
            "additionalProperties": { "type": "null" }
        }));
    });
    for tool in TOOLS {
        let answer = final_answer(&app, tool).await;
        assert_eq!(answer["result"]["isError"], true, "{tool}: {answer}");
        let error = answer["result"]["content"]
            .as_array()
            .and_then(|content| content.last())
            .and_then(|last| last["text"].as_str())
            .unwrap_or_default();
        assert!(
            error.contains(r#"/additionalProperties/type: the value is not of type "null""#),
            "{tool}: {answer}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_argument_that_a_plugin_added_is_not_quoted_when_it_breaks_the_schema() {
    let app = app_with_field_mask(|binding| {
        binding.input_schema = Some(serde_json::json!({
            "type": "object",
            "properties": { "token": { "type": "integer" } }
        }));
    });
    let answer = final_answer(&app, "inline.plain").await;
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    let error = answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        error.contains(r#"/properties/token/type: the value is not of type "integer""#),
        "{answer}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_cancelled_while_a_post_gate_runs_keeps_no_result() {
    let pause = Arc::new(Pause::default());
    let (app, captured) = app_with(Check::GateRewrites, Some(pause.clone()));
    let created = tasks_tools_call(&app, 1, "task.plain", true).await;
    let task_id = created["result"]["taskId"].as_str().expect("taskId");
    pause.entered.notified().await;

    let params = serde_json::json!({ "taskId": task_id });
    let cancel = tasks_request(&app, 2, "tasks/cancel", params.clone()).await;
    assert!(cancel.get("error").is_none(), "{cancel}");
    pause.go_on.notify_one();
    // The run ends with its sample, just before it tries to store the result.
    while captured.0.lock().unwrap().is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let after = tasks_request(&app, 3, "tasks/get", params).await;
    assert_eq!(after["result"]["status"], "cancelled", "{after}");
    let whole = after.to_string();
    assert!(!whole.contains(RAW) && !whole.contains(MASKED), "{whole}");
}
