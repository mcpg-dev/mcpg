use crate::config::BackendImpl;
use chrono::Utc;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use super::*;
use crate::{
    backends::{
        DEFAULT_COMMAND_PROFILE, DEFAULT_NETWORK_PROFILE, DebugToolBackends, DebugToolExposure,
    },
    config::{BackendGovernanceConfig, KafkaBackendConfig},
    runtime::{
        GatewayRequestId, LoggingSnapshot, ReadinessSnapshot, ReadinessStatus, RequestIdentity,
        TransportKind,
    },
};

fn command_profiles(
    profile: CommandToolRuntimeConfig,
) -> std::collections::BTreeMap<String, CommandToolRuntimeConfig> {
    std::collections::BTreeMap::from([(DEFAULT_COMMAND_PROFILE.to_owned(), profile)])
}

fn network_profiles(
    profile: NetworkToolRuntimeConfig,
) -> std::collections::BTreeMap<String, NetworkToolRuntimeConfig> {
    std::collections::BTreeMap::from([(DEFAULT_NETWORK_PROFILE.to_owned(), profile)])
}

/// An anonymous context bound to `session`.
fn anonymous_context_in(session: &str) -> RequestContext {
    let mut ctx = RequestContext::new(
        GatewayRequestId::new(),
        None,
        RequestIdentity::Anonymous {
            source: "test".to_owned(),
        },
        TransportKind::Http,
    );
    ctx.session_id = Some(session.to_owned());
    ctx
}

fn sample_request() -> BackendInvocationRequest {
    let ctx = anonymous_context_in("session-1");
    let expr_ctx = ctx.to_expr_context("mcpg.runtime.snapshot", Some(&serde_json::json!({})));
    BackendInvocationRequest {
        context: std::sync::Arc::new(ctx),
        tool_name: "mcpg.runtime.snapshot".to_owned(),
        arguments: Some(serde_json::json!({})),
        expr_ctx,
        progress_token: None,
        client_capabilities: crate::protocol::ClientCapabilities::default(),
        cancellation_token: None,
        idempotency_hint: None,
    }
}

fn sample_snapshot() -> RuntimeSnapshot {
    RuntimeSnapshot {
        service: "mcpg".to_owned(),
        version: "0.1.0".to_owned(),
        started_at: Utc::now(),
        uptime_secs: 0,
        bind_address: "127.0.0.1:8787".to_owned(),
        health_path: "/health".to_owned(),
        mcp_path: "/mcp".to_owned(),
        logging: LoggingSnapshot {
            level: "info".to_owned(),
            sinks: vec!["stdout".to_owned()],
            initialized: true,
        },
        readiness: ReadinessSnapshot {
            status: ReadinessStatus::Ready,
            checks: vec![],
        },
        plugins: crate::runtime::PluginSnapshot {
            total_count: 0,
            loaded: vec![],
        },
    }
}

#[test]
fn dispatcher_routes_runtime_snapshot_tool() {
    let dispatcher = ExecutionDispatcher::default();
    let mut request = sample_request();
    std::sync::Arc::make_mut(&mut request.context).identity =
        crate::runtime::RequestIdentity::HttpHeader {
            subject_id: "user-1".to_owned(),
            source: "x-mcpg-subject-id".to_owned(),
        };
    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::RuntimeSnapshot,
        &request,
        Some(sample_snapshot()),
    );

    assert_eq!(result.content.len(), 1);
    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert_eq!(
                text,
                "Returned current MCPG runtime snapshot for tool mcpg.runtime.snapshot."
            );
        }
        _ => panic!("unexpected content type"),
    }
    assert_eq!(
        result.structured_content.expect("structured content")["service"],
        "mcpg"
    );
}

#[test]
fn dispatcher_routes_adapter_backed_request_echo_tool() {
    let dispatcher = ExecutionDispatcher::default();
    let mut request = sample_request();
    request.tool_name = "mcpg.request.echo".to_owned();
    request.arguments = Some(serde_json::json!({
        "message": "hello"
    }));
    std::sync::Arc::make_mut(&mut request.context).identity =
        crate::runtime::RequestIdentity::HttpHeader {
            subject_id: "user-1".to_owned(),
            source: "x-mcpg-subject-id".to_owned(),
        };

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::RequestEcho,
        &request,
        Some(sample_snapshot()),
    );

    assert_eq!(result.content.len(), 1);
    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert!(text.contains("adapter-facing seam"));
        }
        _ => panic!("unexpected content type"),
    }
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["toolName"], "mcpg.request.echo");
    assert_eq!(structured["arguments"]["message"], "hello");
    assert_eq!(structured["request"]["principalId"], "user-1");
    assert_eq!(structured["runtime"]["service"], "mcpg");
}

#[test]
fn dispatcher_routes_command_probe_tool() {
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            enabled: true,
            command_profiles: command_profiles(CommandToolRuntimeConfig {
                command: "printf".to_owned(),
                args: vec!["command-ok".to_owned()],
                timeout_ms: 2_000,
                max_output_bytes: 4_096,
            }),
            network_profiles: network_profiles(NetworkToolRuntimeConfig::default()),
            bindings: DebugToolBackends::default(),
            exposure: DebugToolExposure::default(),
            default_allow_private_backends: true,
        },
        &[],
    );
    let mut request = sample_request();
    request.tool_name = "mcpg.debug.command_probe".to_owned();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::CommandProbe {
            profile: DEFAULT_COMMAND_PROFILE.to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(!result.is_error);
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["stdout"], "command-ok");
    assert_eq!(structured["success"], true);
}

#[test]
fn dispatcher_marks_command_probe_timeout_explicitly() {
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            enabled: true,
            command_profiles: command_profiles(CommandToolRuntimeConfig {
                command: "sleep".to_owned(),
                args: vec!["1".to_owned()],
                timeout_ms: 20,
                max_output_bytes: 4_096,
            }),
            network_profiles: network_profiles(NetworkToolRuntimeConfig::default()),
            bindings: DebugToolBackends::default(),
            exposure: DebugToolExposure::default(),
            default_allow_private_backends: true,
        },
        &[],
    );
    let mut request = sample_request();
    request.tool_name = "mcpg.debug.command_probe".to_owned();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::CommandProbe {
            profile: DEFAULT_COMMAND_PROFILE.to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(result.is_error);
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["timedOut"], true);
}

#[test]
fn dispatcher_marks_command_probe_truncation_explicitly() {
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            enabled: true,
            command_profiles: command_profiles(CommandToolRuntimeConfig {
                command: "printf".to_owned(),
                args: vec!["abcdef".to_owned()],
                timeout_ms: 2_000,
                max_output_bytes: 3,
            }),
            network_profiles: network_profiles(NetworkToolRuntimeConfig::default()),
            bindings: DebugToolBackends::default(),
            exposure: DebugToolExposure::default(),
            default_allow_private_backends: true,
        },
        &[],
    );
    let mut request = sample_request();
    request.tool_name = "mcpg.debug.command_probe".to_owned();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::CommandProbe {
            profile: DEFAULT_COMMAND_PROFILE.to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["stdout"], "abc");
    assert_eq!(structured["stdoutTruncated"], true);
}

#[test]
fn dispatcher_routes_network_probe_tool() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener bound");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connection");
        let mut buffer = [0_u8; 512];
        let _ = stream.read(&mut buffer);
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nnetwork-ok";
        stream.write_all(response).expect("write response");
    });

    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            enabled: true,
            command_profiles: command_profiles(CommandToolRuntimeConfig::default()),
            network_profiles: network_profiles(NetworkToolRuntimeConfig {
                url: format!("http://{}/probe", addr),
                timeout_ms: 2_000,
                max_response_bytes: 4_096,
                expected_status_codes: vec![200],
                require_json_response: false,
                headers: std::collections::BTreeMap::new(),
                allow_private_backends: true,
            }),
            bindings: DebugToolBackends::default(),
            exposure: DebugToolExposure::default(),
            default_allow_private_backends: true,
        },
        &[],
    );
    let mut request = sample_request();
    request.tool_name = "mcpg.debug.network_probe".to_owned();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::NetworkProbe {
            profile: DEFAULT_NETWORK_PROFILE.to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    server.join().expect("server joined");
    assert!(!result.is_error);
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["statusCode"], 200);
    assert_eq!(structured["responseContentType"], "text/plain");
    assert_eq!(structured["body"], "network-ok");
}

#[test]
fn dispatcher_marks_network_probe_truncation_explicitly() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener bound");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connection");
        let mut buffer = [0_u8; 512];
        let _ = stream.read(&mut buffer);
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabcdefghij";
        stream.write_all(response).expect("write response");
    });

    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            enabled: true,
            command_profiles: command_profiles(CommandToolRuntimeConfig::default()),
            network_profiles: network_profiles(NetworkToolRuntimeConfig {
                url: format!("http://{}/probe", addr),
                timeout_ms: 2_000,
                max_response_bytes: 5,
                expected_status_codes: vec![200],
                require_json_response: false,
                headers: std::collections::BTreeMap::new(),
                allow_private_backends: true,
            }),
            bindings: DebugToolBackends::default(),
            exposure: DebugToolExposure::default(),
            default_allow_private_backends: true,
        },
        &[],
    );
    let mut request = sample_request();
    request.tool_name = "mcpg.debug.network_probe".to_owned();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::NetworkProbe {
            profile: DEFAULT_NETWORK_PROFILE.to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    server.join().expect("server joined");
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["body"], "abcde");
    assert_eq!(structured["bodyTruncated"], true);
}

#[test]
fn dispatcher_reports_missing_command_profile() {
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            enabled: true,
            command_profiles: std::collections::BTreeMap::new(),
            network_profiles: network_profiles(NetworkToolRuntimeConfig::default()),
            bindings: DebugToolBackends::default(),
            exposure: DebugToolExposure::default(),
            default_allow_private_backends: true,
        },
        &[],
    );
    let mut request = sample_request();
    request.tool_name = "mcpg.debug.command_probe".to_owned();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::CommandProbe {
            profile: DEFAULT_COMMAND_PROFILE.to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(result.is_error);
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["error"], "missing_profile");
    assert_eq!(structured["profile"], DEFAULT_COMMAND_PROFILE);
}

#[derive(Debug)]
struct TestAdapterExecutor;

impl ToolExecutionAdapter for TestAdapterExecutor {
    fn execute(
        &self,
        route: AdapterToolRoute,
        request: &BackendInvocationRequest,
        _execution_context: &ToolExecutionContext,
    ) -> ToolCallResult {
        let route_name = match route {
            AdapterToolRoute::RequestEcho => "request_echo",
            AdapterToolRoute::CommandProbe { .. } => "command_probe",
            AdapterToolRoute::CommandJsonCall { .. } => "command_json_call",
            AdapterToolRoute::NetworkProbe { .. } => "network_probe",
            AdapterToolRoute::NetworkJsonCall { .. } => "network_json_call",
            AdapterToolRoute::NetworkQueryCall { .. } => "network_query_call",
            AdapterToolRoute::NatsRequest { .. } => "nats_request",
            AdapterToolRoute::GraphqlCall { .. } => "graphql_call",
            AdapterToolRoute::KafkaRequest { .. } => "kafka_request",
            AdapterToolRoute::MockResponse { .. } => "mock_response",
            AdapterToolRoute::Pipeline { .. } => "pipeline",
            AdapterToolRoute::SqlRequest { .. } => "sql_request",
            AdapterToolRoute::OpenapiCall { .. } => "openapi_call",
            AdapterToolRoute::LlmRequest { .. } => "llm_request",
            AdapterToolRoute::EnvelopePlugin { .. } => "envelope_plugin",
        };

        ToolCallResult {
            content: vec![ToolContent::text(format!(
                "custom adapter handled {}",
                request.tool_name
            ))],
            structured_content: Some(serde_json::json!({
                "route": route_name,
                "toolName": request.tool_name,
                "handledBy": "test_adapter"
            })),
            is_error: false,
            meta: None,
        }
    }
}

#[test]
fn dispatcher_can_inject_custom_adapter_executor() {
    let dispatcher = ExecutionDispatcher::with_adapter_executor(Arc::new(TestAdapterExecutor));
    let mut request = sample_request();
    request.tool_name = "mcpg.request.echo".to_owned();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::RequestEcho,
        &request,
        Some(sample_snapshot()),
    );

    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert!(text.contains("custom adapter handled mcpg.request.echo"));
        }
        _ => panic!("unexpected content type"),
    }
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["handledBy"], "test_adapter");
    assert_eq!(structured["route"], "request_echo");
}

// ---- Cross-family substrate tests ----

#[test]
fn promoted_tool_result_envelope_carries_shared_keys() {
    let envelope = BackendResultEnvelope {
        tool_name: "test.tool".to_owned(),
        profile: "test-profile".to_owned(),
        request_kind: "test_kind".to_owned(),
        request: serde_json::json!({"kind": "test_kind"}),
        response: Some(serde_json::json!({"status": 200})),
        primary_error_key: "primaryError".to_owned(),
        primary_error: None,
        errors_key: "errors".to_owned(),
        errors: serde_json::json!([]),
        error: None,
        family_fields: serde_json::json!({"familySpecific": true}),
    };
    let value = envelope.into_value();

    assert_eq!(value["toolName"], "test.tool");
    assert_eq!(value["profile"], "test-profile");
    assert_eq!(value["requestKind"], "test_kind");
    assert_eq!(value["request"]["kind"], "test_kind");
    assert_eq!(value["response"]["status"], 200);
    assert!(value["primaryError"].is_null());
    assert_eq!(value["errors"], serde_json::json!([]));
    assert!(value["error"].is_null());
    assert_eq!(value["familySpecific"], true);
}

#[test]
fn promoted_tool_result_envelope_merges_family_fields_at_top_level() {
    let envelope = BackendResultEnvelope {
        tool_name: "t".to_owned(),
        profile: "p".to_owned(),
        request_kind: "k".to_owned(),
        request: serde_json::json!({}),
        response: None,
        primary_error_key: "err".to_owned(),
        primary_error: Some(serde_json::json!({"kind": "timeout"})),
        errors_key: "errs".to_owned(),
        errors: serde_json::json!([{"kind": "timeout"}]),
        error: Some("fail".to_owned()),
        family_fields: serde_json::json!({
            "url": "http://example.com",
            "timeoutMs": 5000,
        }),
    };
    let value = envelope.into_value();

    assert_eq!(value["err"]["kind"], "timeout");
    assert_eq!(value["errs"][0]["kind"], "timeout");
    assert_eq!(value["error"], "fail");
    assert_eq!(value["url"], "http://example.com");
    assert_eq!(value["timeoutMs"], 5000);
}

#[test]
fn http_and_command_envelopes_share_cross_family_structure() {
    // Build an HTTP-family envelope
    let http_envelope = BackendResultEnvelope {
        tool_name: "mcpg.http.json_call".to_owned(),
        profile: "net-profile".to_owned(),
        request_kind: "json_body".to_owned(),
        request: serde_json::json!({"kind": "json_body", "body": {"x": 1}}),
        response: Some(serde_json::json!({"statusCode": 200})),
        primary_error_key: "downstreamError".to_owned(),
        primary_error: None,
        errors_key: "downstreamErrors".to_owned(),
        errors: serde_json::json!([]),
        error: None,
        family_fields: serde_json::json!({"url": "http://localhost"}),
    }
    .into_value();

    // Build a command-family envelope
    let cmd_envelope = BackendResultEnvelope {
        tool_name: "mcpg.command.json_call".to_owned(),
        profile: "cmd-profile".to_owned(),
        request_kind: "json_stdin".to_owned(),
        request: serde_json::json!({"kind": "json_stdin", "body": {"x": 1}}),
        response: Some(serde_json::json!({"exitCode": 0})),
        primary_error_key: "commandError".to_owned(),
        primary_error: None,
        errors_key: "commandErrors".to_owned(),
        errors: serde_json::json!([]),
        error: None,
        family_fields: serde_json::json!({"command": "cat"}),
    }
    .into_value();

    // Both share the same cross-family top-level keys
    let shared_keys = [
        "toolName",
        "profile",
        "requestKind",
        "request",
        "response",
        "error",
    ];
    for key in &shared_keys {
        assert!(
            http_envelope.get(key).is_some(),
            "HTTP envelope missing shared key: {key}"
        );
        assert!(
            cmd_envelope.get(key).is_some(),
            "command envelope missing shared key: {key}"
        );
    }

    // Family-specific keys differ
    assert!(http_envelope.get("downstreamError").is_some());
    assert!(http_envelope.get("url").is_some());
    assert!(cmd_envelope.get("commandError").is_some());
    assert!(cmd_envelope.get("command").is_some());

    // Families don't leak into each other
    assert!(http_envelope.get("commandError").is_none());
    assert!(cmd_envelope.get("downstreamError").is_none());
}

#[test]
fn binding_kind_returns_debug_tool_for_mcpg_prefixed_names() {
    assert_eq!(backend_kind("mcpg.runtime.snapshot"), "debug_tool");
    assert_eq!(backend_kind("mcpg.debug.command_probe"), "debug_tool");
    assert_eq!(backend_kind("mcpg.debug.network_probe"), "debug_tool");
    assert_eq!(backend_kind("mcpg.debug.network_json_call"), "debug_tool");
    assert_eq!(backend_kind("mcpg.request.echo"), "debug_tool");
}

#[test]
fn binding_kind_returns_operator_binding_for_non_mcpg_names() {
    assert_eq!(backend_kind("my.http.api"), "operator_binding");
    assert_eq!(backend_kind("search.tool"), "operator_binding");
    assert_eq!(backend_kind("org.tools.query"), "operator_binding");
}

#[test]
fn nats_request_without_manager_returns_error() {
    let request = sample_request();
    let result = execute_nats_request("nats-profile", &request, None);
    assert!(result.is_error);
    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert!(text.contains("NATS binding plugin not registered"));
        }
        _ => panic!("unexpected content type"),
    }
}

#[test]
fn nats_route_dispatched_via_adapter_without_manager_returns_error() {
    let dispatcher = ExecutionDispatcher::default();
    let request = sample_request();
    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::NatsRequest {
            profile: "nats-profile".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );
    assert!(result.is_error);
    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert!(text.contains("NATS binding plugin not registered"));
        }
        _ => panic!("unexpected content type"),
    }
}

// --- Kafka binding dispatch test (no broker available) ---

#[test]
fn dispatcher_kafka_call_without_manager_returns_error() {
    let kafka_binding = BackendConfig {
        name: "event.publish".to_owned(),
        title: None,
        description: "Publish event via Kafka".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "kafka",
            KafkaBackendConfig {
                bootstrap_servers: "localhost:9092".to_owned(),
                group_id: "mcpg".to_owned(),
                request_topic: "requests".to_owned(),
                response_topic: "responses".to_owned(),
                timeout_ms: 10000,
                max_response_bytes: 65536,
            },
        ),
        governance: BackendGovernanceConfig::default(),
        retry: None,
        content_storage: None,
        cache: None,
        quotas: None,
        prompt_arguments: None,
        uri: None,
        mime_type: None,
        watch: None,
        uri_template: None,
        variable_completions: None,
        annotations: None,
        output_schema: None,
        task_support: None,
        icons: None,
        descriptor_meta: None,
        resource_size: None,
        resource_annotations: None,
        mcp_app_url: None,
    };

    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[kafka_binding],
    );
    let mut request = sample_request();
    request.tool_name = "event.publish".to_owned();
    request.arguments = Some(serde_json::json!({"event": "order_placed"}));

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::KafkaRequest {
            profile: "event.publish".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(result.is_error);
    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert!(text.contains("Kafka binding plugin not registered"));
        }
        _ => panic!("unexpected content type"),
    }
}

// --- Pipeline execution tests ---

use crate::config::{
    BackendConfig, MockBackendConfig, PipelineBackendConfig, PipelineCelGateStepConfig,
    PipelineStepConfig, PipelineTransformStepConfig,
};

fn mock_step(id: &str, response: serde_json::Value) -> PipelineStepConfig {
    PipelineStepConfig::backend_from_typed(
        id.to_owned(),
        "mock",
        MockBackendConfig {
            response,
            delay_ms: 0,
            error: false,
            error_message: None,
            passthrough: false,
        },
        None,
    )
}

fn error_mock_step(id: &str, msg: &str) -> PipelineStepConfig {
    PipelineStepConfig::backend_from_typed(
        id.to_owned(),
        "mock",
        MockBackendConfig {
            response: serde_json::json!(null),
            delay_ms: 0,
            error: true,
            error_message: Some(msg.to_owned()),
            passthrough: false,
        },
        None,
    )
}

fn pipeline_binding(name: &str, steps: Vec<PipelineStepConfig>) -> BackendConfig {
    BackendConfig {
        name: name.to_owned(),
        title: None,
        description: "test pipeline".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 5000,
                task_creation: Default::default(),
                steps,
            },
        ),
        governance: BackendGovernanceConfig::default(),
        retry: None,
        content_storage: None,
        cache: None,
        quotas: None,
        prompt_arguments: None,
        uri: None,
        mime_type: None,
        watch: None,
        uri_template: None,
        variable_completions: None,
        annotations: None,
        output_schema: None,
        task_support: None,
        icons: None,
        descriptor_meta: None,
        resource_size: None,
        resource_annotations: None,
        mcp_app_url: None,
    }
}

#[test]
fn pipeline_two_mock_steps_returns_last_output() {
    let binding = pipeline_binding(
        "pipe",
        vec![
            mock_step("s1", serde_json::json!({"first": true})),
            mock_step("s2", serde_json::json!({"second": true})),
        ],
    );
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[binding],
    );
    let request = sample_request();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "pipe".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(!result.is_error, "pipeline should succeed");
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured, serde_json::json!({"second": true}));
    match &result.content[0] {
        ToolContent::Text { text, .. } => assert_eq!(text, r#"{"second":true}"#),
        _ => panic!("unexpected content type"),
    }
}

#[test]
fn pipeline_transform_step_produces_derived_value() {
    let binding = pipeline_binding(
        "pipe",
        vec![
            mock_step("fetch", serde_json::json!({"data": "hello"})),
            PipelineStepConfig::Transform(PipelineTransformStepConfig {
                id: "reshape".to_owned(),
                expression: "steps.fetch.output.data".to_owned(),
            }),
        ],
    );
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[binding],
    );
    let request = sample_request();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "pipe".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(!result.is_error, "pipeline should succeed");
    // A string output is text only: structuredContent is a JSON object.
    assert!(result.structured_content.is_none());
    match &result.content[0] {
        ToolContent::Text { text, .. } => assert_eq!(text, "hello"),
        _ => panic!("unexpected content type"),
    }
}

#[test]
fn pipeline_cel_gate_pass_allows_continuation() {
    let binding = pipeline_binding(
        "pipe",
        vec![
            mock_step("s1", serde_json::json!({"ok": true})),
            PipelineStepConfig::CelGate(PipelineCelGateStepConfig {
                id: "gate".to_owned(),
                expression: "true".to_owned(),
                error_message: None,
            }),
            mock_step("s2", serde_json::json!({"final": "done"})),
        ],
    );
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[binding],
    );
    let request = sample_request();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "pipe".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(!result.is_error, "pipeline should pass gate");
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["final"], "done");
}

#[test]
fn pipeline_cel_gate_abort_returns_error() {
    let binding = pipeline_binding(
        "pipe",
        vec![
            mock_step("s1", serde_json::json!({"ok": false})),
            PipelineStepConfig::CelGate(PipelineCelGateStepConfig {
                id: "gate".to_owned(),
                expression: "false".to_owned(),
                error_message: Some("access denied by gate".to_owned()),
            }),
            mock_step("s2", serde_json::json!({"should": "not reach"})),
        ],
    );
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[binding],
    );
    let request = sample_request();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "pipe".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(result.is_error, "gate should abort pipeline");
    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert!(text.contains("access denied by gate"));
        }
        _ => panic!("unexpected content type"),
    }
}

#[test]
fn pipeline_cel_gate_default_error_message() {
    let binding = pipeline_binding(
        "pipe",
        vec![
            mock_step("s1", serde_json::json!({})),
            PipelineStepConfig::CelGate(PipelineCelGateStepConfig {
                id: "gate1".to_owned(),
                expression: "false".to_owned(),
                error_message: None,
            }),
        ],
    );
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[binding],
    );
    let request = sample_request();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "pipe".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(result.is_error);
    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert!(text.contains("gate failed at step gate1"));
        }
        _ => panic!("unexpected content type"),
    }
}

#[test]
fn pipeline_step_error_aborts_pipeline() {
    let binding = pipeline_binding(
        "pipe",
        vec![
            error_mock_step("failing", "backend unavailable"),
            mock_step("unreachable", serde_json::json!({"should": "not reach"})),
        ],
    );
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[binding],
    );
    let request = sample_request();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "pipe".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(result.is_error);
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["failed_step"], "failing");
    assert_eq!(structured["completed_steps"], 0);
}

#[test]
fn pipeline_context_accumulates_across_steps() {
    let binding = pipeline_binding(
        "pipe",
        vec![
            mock_step("step1", serde_json::json!({"val": 42})),
            mock_step("step2", serde_json::json!({"val": 99})),
            PipelineStepConfig::Transform(PipelineTransformStepConfig {
                id: "combine".to_owned(),
                expression: r#"{"a": steps.step1.output.val, "b": steps.step2.output.val}"#
                    .to_owned(),
            }),
        ],
    );
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[binding],
    );
    let request = sample_request();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "pipe".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(!result.is_error, "pipeline should succeed");
    let structured = result.structured_content.expect("structured content");
    assert_eq!(structured["a"], 42);
    assert_eq!(structured["b"], 99);
}

#[test]
fn a_final_output_with_a_verbatim_result_is_that_result() {
    let verbatim = serde_json::json!({
        "__mcpg_verbatim_result": {
            "content": [{"type": "text", "text": "needs confirmation"}],
            "structuredContent": {"status": "needs_confirmation", "confirm_token": "t1"},
            "isError": true
        }
    });
    let binding = pipeline_binding("pipe", vec![mock_step("call", verbatim)]);
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[binding],
    );

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "pipe".to_owned(),
        },
        &sample_request(),
        Some(sample_snapshot()),
    );

    assert!(result.is_error);
    assert_eq!(
        result.structured_content,
        Some(serde_json::json!({"status": "needs_confirmation", "confirm_token": "t1"}))
    );
    match &result.content[0] {
        ToolContent::Text { text, .. } => assert_eq!(text, "needs confirmation"),
        _ => panic!("unexpected content type"),
    }
}

#[test]
fn an_error_result_that_a_step_writes_itself_is_the_pipeline_result() {
    let own = ToolCallResult {
        content: vec![ToolContent::text("version conflict")],
        structured_content: Some(serde_json::json!({"error": "version_conflict", "current": 7})),
        is_error: true,
        meta: None,
    };
    let outcome = super::StepOutcome::from_tool_result(own.clone());
    assert!(matches!(outcome, super::StepOutcome::Failed(_)));
    let result = super::stopped_result("pipe", "call", 0, 2, outcome);
    assert!(result.is_error);
    assert_eq!(result.structured_content, own.structured_content);
    assert_eq!(result.content.len(), 1);
    match &result.content[0] {
        ToolContent::Text { text, .. } => assert_eq!(text, "version conflict"),
        _ => panic!("unexpected content type"),
    }
}

/// The envelope of the http backend for the step `call` of `pipe`, with
/// `sent` at each place that shows the request.
fn http_step_envelope(status: Value, body: Value, error: Value) -> Value {
    serde_json::json!({
        "toolName": "sample.tool",
        "profile": "pipe._step_.call",
        "url": "http://inner/sent",
        "request": {"body": {"key": "sent"}},
        "requestKind": "http.post_json",
        "requestArguments": {"key": "sent"},
        "requestBody": {"key": "sent"},
        "requestQuery": {"key": "sent"},
        "requestHeaders": {"x-key": "sent"},
        "timeoutMs": 1500,
        "statusCode": status,
        "body": body,
        "responseJson": null,
        "response": {"statusCode": status, "body": body},
        "downstreamError": error,
        "downstreamErrors": [error],
        "error": "sent",
    })
}

fn failed_step(envelope: Value) -> ToolCallResult {
    let result = ToolCallResult {
        content: vec![ToolContent::text(envelope.to_string())],
        structured_content: Some(envelope),
        is_error: true,
        meta: Some(serde_json::json!({"audit": {"backend_kind": "http"}})),
    };
    super::stopped_result(
        "pipe",
        "call",
        1,
        3,
        super::StepOutcome::from_tool_result(result),
    )
}

#[test]
fn a_failed_backend_step_shows_what_was_answered_and_not_what_was_sent() {
    let error = serde_json::json!({
        "kind": "unexpected_status_code",
        "code": "mcpg.downstream_http.unexpected_status_code",
        "message": "sent",
        "details": {"expectedStatusCodes": "sent"},
        "retryable": false,
    });
    let result = failed_step(http_step_envelope(
        422.into(),
        "name is too long".into(),
        error,
    ));

    assert!(result.is_error);
    assert_eq!(
        result.structured_content,
        Some(serde_json::json!({
            "pipeline": "pipe",
            "failed_step": "call",
            "error": "Step 2 of 3 failed: unexpected_status_code.",
            "kind": "unexpected_status_code",
            "code": "mcpg.downstream_http.unexpected_status_code",
            "retryable": false,
            "completed_steps": 1,
            "total_steps": 3,
            "statusCode": 422,
            "body": "name is too long",
            "response": {"statusCode": 422, "body": "name is too long"},
        }))
    );
    assert_eq!(result.meta.unwrap()["audit"]["backend_kind"], "http");
    match &result.content[..] {
        [ToolContent::Text { text, .. }] => assert_eq!(
            text,
            "Step 2 of 3 failed: unexpected_status_code.\n\
             The service answered with status 422.\nname is too long"
        ),
        other => panic!("one text expected, got: {other:?}"),
    }
}

#[test]
fn a_failed_backend_step_without_an_answer_is_one_sentence() {
    let error = serde_json::json!({
        "kind": "transport_error",
        "message": "sent",
        "retryable": true,
    });
    let mut envelope = http_step_envelope(Value::Null, Value::Null, error);
    envelope["response"] = Value::Null;
    let result = failed_step(envelope);

    let sentence = "Step 2 of 3 failed: transport_error. The cause can be temporary.";
    assert_eq!(
        result.structured_content,
        Some(serde_json::json!({
            "pipeline": "pipe",
            "failed_step": "call",
            "error": sentence,
            "kind": "transport_error",
            "retryable": true,
            "completed_steps": 1,
            "total_steps": 3,
        }))
    );
    match &result.content[..] {
        [ToolContent::Text { text, .. }] => assert_eq!(text, sentence),
        other => panic!("one text expected, got: {other:?}"),
    }
}

#[test]
fn a_completed_pipeline_shows_no_request_of_a_step() {
    let mut envelope = http_step_envelope(200.into(), "ok".into(), Value::Null);
    envelope["error"] = Value::Null;
    let expected = serde_json::json!({
        "toolName": "sample.tool",
        "timeoutMs": 1500,
        "statusCode": 200,
        "body": "ok",
        "responseJson": null,
        "response": {"statusCode": 200, "body": "ok"},
        "downstreamError": null,
        "downstreamErrors": [null],
        "error": null,
    });

    let result = super::completed_result("pipe", envelope.clone());
    assert_eq!(result.structured_content, Some(expected.clone()));
    match &result.content[..] {
        [ToolContent::Text { text, .. }] => {
            assert_eq!(serde_json::from_str::<Value>(text).unwrap(), expected);
        }
        other => panic!("one text expected, got: {other:?}"),
    }

    // A last transform that hands the output of a step on.
    let handed_on = serde_json::json!({"steps": [{"first": envelope}]});
    assert_eq!(
        super::completed_result("pipe", handed_on).structured_content,
        Some(serde_json::json!({"steps": [{"first": expected}]}))
    );

    // Fields with the same names that are no step's envelope.
    let own = serde_json::json!({"url": "https://a", "request": 1, "profile": "gold"});
    assert_eq!(
        super::completed_result("pipe", own.clone()).structured_content,
        Some(own)
    );
}

#[test]
fn both_paths_complete_with_the_same_result() {
    // The synchronous executor and the suspending one end through the same
    // function, so a completed pipeline has one shape.
    let object = serde_json::json!({"items": [1, 2]});
    assert_eq!(
        super::completed_result("pipe", object.clone()).structured_content,
        Some(object)
    );
    assert_eq!(
        super::completed_result("pipe", serde_json::json!([1, 2])).structured_content,
        None
    );
}

#[test]
fn pipeline_not_found_returns_error() {
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[],
    );
    let request = sample_request();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "nonexistent".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(result.is_error);
    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert!(text.contains("nonexistent"));
        }
        _ => panic!("unexpected content type"),
    }
}

#[test]
fn pipeline_timeout_aborts_execution() {
    let binding = BackendConfig {
        name: "slow_pipe".to_owned(),
        title: None,
        description: "slow pipeline".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 1, // 1ms timeout — will be exceeded
                task_creation: Default::default(),
                steps: vec![
                    PipelineStepConfig::backend_from_typed(
                        "slow".to_owned(),
                        "mock",
                        MockBackendConfig {
                            response: serde_json::json!({}),
                            delay_ms: 50,
                            error: false,
                            error_message: None,
                            passthrough: false,
                        },
                        None,
                    ),
                    mock_step("after", serde_json::json!({})),
                ],
            },
        ),
        governance: BackendGovernanceConfig::default(),
        retry: None,
        content_storage: None,
        cache: None,
        quotas: None,
        prompt_arguments: None,
        uri: None,
        mime_type: None,
        watch: None,
        uri_template: None,
        variable_completions: None,
        annotations: None,
        output_schema: None,
        task_support: None,
        icons: None,
        descriptor_meta: None,
        resource_size: None,
        resource_annotations: None,
        mcp_app_url: None,
    };
    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        &[binding],
    );
    let request = sample_request();

    let result = dispatcher.dispatch_tool_call(
        BackendInvocationRoute::Pipeline {
            profile: "slow_pipe".to_owned(),
        },
        &request,
        Some(sample_snapshot()),
    );

    assert!(result.is_error, "pipeline should timeout");
    match &result.content[0] {
        ToolContent::Text { text, .. } => {
            assert!(text.contains("timed out"));
        }
        _ => panic!("unexpected content type"),
    }
}

#[test]
fn pipeline_cel_evaluator_resolves_json_path() {
    let expr_ctx = super::super::expr::ExprContext {
        arguments: serde_json::json!({"name": "test"}),
        tool_name: "t".to_owned(),
        steps: Some(serde_json::json!({"s1": {"output": {"data": "hello"}}})),
        ..Default::default()
    };
    let result = super::evaluate_pipeline_cel_transform("args.name", &expr_ctx).unwrap();
    assert_eq!(result, "test");

    let result2 =
        super::evaluate_pipeline_cel_transform("steps.s1.output.data", &expr_ctx).unwrap();
    assert_eq!(result2, "hello");
}

#[test]
fn a_failed_pipeline_expression_does_not_quote_its_source() {
    let expr_ctx = super::super::expr::ExprContext {
        arguments: serde_json::json!({"n": 1}),
        tool_name: "t".to_owned(),
        steps: Some(serde_json::json!({"first": {"output": 1}})),
        ..Default::default()
    };
    for (source, want) in [
        (
            "'in-the-source' + arguments.who",
            "the argument 'who' is missing",
        ),
        (
            "'in-the-source' + arguments.n",
            "it does not accept the type of an argument or another value",
        ),
        ("'in-the-source' + ", "it is not a valid expression"),
        (
            "steps['in-the-source'].output",
            "a value that it reads is missing",
        ),
    ] {
        let err = super::evaluate_pipeline_cel_transform(source, &expr_ctx).unwrap_err();
        assert_eq!(err, want, "{source}");
        let err = super::evaluate_pipeline_cel_bool(source, &expr_ctx).unwrap_err();
        assert_eq!(err, want, "{source}");
    }
    assert_eq!(
        super::evaluate_pipeline_cel_bool("'in-the-source'", &expr_ctx).unwrap_err(),
        "its result is not a boolean"
    );
}

#[test]
fn pipeline_cel_evaluator_equality() {
    let expr_ctx = super::super::expr::ExprContext {
        arguments: serde_json::json!({"x": 1}),
        tool_name: "t".to_owned(),
        ..Default::default()
    };
    let result = super::evaluate_pipeline_cel_transform("args.x == 1", &expr_ctx).unwrap();
    assert_eq!(result, serde_json::json!(true));

    let result2 = super::evaluate_pipeline_cel_transform("args.x != 1", &expr_ctx).unwrap();
    assert_eq!(result2, serde_json::json!(false));
}

#[test]
fn pipeline_cel_evaluator_string_concat() {
    let expr_ctx = super::super::expr::ExprContext {
        arguments: serde_json::json!({"first": "hello", "second": " world"}),
        tool_name: "t".to_owned(),
        ..Default::default()
    };
    let result =
        super::evaluate_pipeline_cel_transform(r#"args.first + args.second"#, &expr_ctx).unwrap();
    assert_eq!(result, serde_json::json!("hello world"));
}

#[test]
fn pipeline_cel_evaluator_map_construction() {
    let expr_ctx = super::super::expr::ExprContext {
        arguments: serde_json::json!({"val": 42}),
        tool_name: "t".to_owned(),
        ..Default::default()
    };
    let result =
        super::evaluate_pipeline_cel_transform(r#"{"result": args.val}"#, &expr_ctx).unwrap();
    assert_eq!(result, serde_json::json!({"result": 42}));
}

#[test]
fn pipeline_cel_evaluator_boolean_ops() {
    let expr_ctx = super::super::expr::ExprContext::default();
    assert_eq!(
        super::evaluate_pipeline_cel_transform("true && true", &expr_ctx).unwrap(),
        serde_json::json!(true)
    );
    assert_eq!(
        super::evaluate_pipeline_cel_transform("true && false", &expr_ctx).unwrap(),
        serde_json::json!(false)
    );
    assert_eq!(
        super::evaluate_pipeline_cel_transform("false || true", &expr_ctx).unwrap(),
        serde_json::json!(true)
    );
    assert_eq!(
        super::evaluate_pipeline_cel_transform("!false", &expr_ctx).unwrap(),
        serde_json::json!(true)
    );
}

#[test]
fn pipeline_cel_evaluator_compound_boolean_precedence() {
    let expr_ctx = super::super::expr::ExprContext {
        arguments: serde_json::json!({"x": 1, "y": 2}),
        tool_name: "t".to_owned(),
        ..Default::default()
    };
    assert_eq!(
        super::evaluate_pipeline_cel_transform("args.x == 1 && args.y == 2", &expr_ctx).unwrap(),
        serde_json::json!(true)
    );
    assert_eq!(
        super::evaluate_pipeline_cel_transform("args.x == 1 && args.y == 99", &expr_ctx).unwrap(),
        serde_json::json!(false)
    );
    assert_eq!(
        super::evaluate_pipeline_cel_transform("args.x == 99 || args.y == 2", &expr_ctx).unwrap(),
        serde_json::json!(true)
    );
    assert_eq!(
        super::evaluate_pipeline_cel_transform("args.x == 99 || args.y == 99", &expr_ctx).unwrap(),
        serde_json::json!(false)
    );
}

#[test]
fn pipeline_cel_evaluator_not_equals_not_confused_with_not() {
    let expr_ctx = super::super::expr::ExprContext {
        arguments: serde_json::json!({"x": 1}),
        tool_name: "t".to_owned(),
        ..Default::default()
    };
    assert_eq!(
        super::evaluate_pipeline_cel_transform("args.x != 2", &expr_ctx).unwrap(),
        serde_json::json!(true)
    );
    assert_eq!(
        super::evaluate_pipeline_cel_transform("args.x != 1", &expr_ctx).unwrap(),
        serde_json::json!(false)
    );
}

#[test]
fn format_request_headers_injects_traceparent() {
    let tc = crate::transports::TraceContext::parse(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        Some("vendor=value"),
    )
    .unwrap();
    let headers = std::collections::BTreeMap::new();
    let formatted = super::format_request_headers(&headers, true, 0, Some(&tc));

    assert!(
        formatted.contains("traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-"),
        "should contain traceparent with same trace_id, got: {formatted}"
    );
    assert!(
        formatted.contains("tracestate: vendor=value\r\n"),
        "should contain tracestate, got: {formatted}"
    );
    // Verify child span ID is different from parent
    assert!(
        !formatted.contains("00f067aa0ba902b7"),
        "child span ID should differ from parent span ID"
    );
}

#[test]
fn format_request_headers_without_trace_context() {
    let headers = std::collections::BTreeMap::new();
    let formatted = super::format_request_headers(&headers, true, 0, None);
    assert!(!formatted.contains("traceparent:"));
    assert!(!formatted.contains("tracestate:"));
}

/// injecting a trace context into an absent meta creates
/// a fresh object carrying traceparent.
#[test]
fn inject_trace_into_meta_creates_object_when_none() {
    let tc = crate::transports::TraceContext::parse(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        Some("vendor=abc"),
    )
    .unwrap();
    let out = super::inject_trace_into_meta(None, Some(&tc)).unwrap();
    assert!(out.get("traceparent").is_some());
    assert_eq!(out["tracestate"], "vendor=abc");
}

/// existing _meta fields are preserved; trace fields add alongside.
#[test]
fn inject_trace_into_meta_preserves_existing_fields() {
    let tc = crate::transports::TraceContext::parse(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        None,
    )
    .unwrap();
    let existing = serde_json::json!({"app.note": "hello"});
    let out = super::inject_trace_into_meta(Some(existing), Some(&tc)).unwrap();
    assert_eq!(out["app.note"], "hello");
    assert!(out.get("traceparent").is_some());
}

/// passing no trace context leaves meta untouched.
#[test]
fn inject_trace_into_meta_pass_through_when_no_context() {
    let existing = serde_json::json!({"a": 1});
    let out = super::inject_trace_into_meta(Some(existing.clone()), None);
    assert_eq!(out, Some(existing));
}

#[test]
fn format_request_headers_trace_context_without_tracestate() {
    let tc = crate::transports::TraceContext::parse(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
        None,
    )
    .unwrap();
    let headers = std::collections::BTreeMap::new();
    let formatted = super::format_request_headers(&headers, false, 0, Some(&tc));

    assert!(formatted.contains("traceparent:"));
    assert!(!formatted.contains("tracestate:"));
}

/// SEP-1330: primitive properties accepted.
#[test]
fn requested_schema_accepts_primitives() {
    let s = serde_json::json!({
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "age":  {"type": "integer"},
            "ok":   {"type": "boolean"},
            "kind": {"type": "string", "enum": ["a","b","c"]}
        }
    });
    super::validate_elicitation_requested_schema(Some(&s)).unwrap();
}

/// SEP-1330: a type union is not a primitive schema definition.
#[test]
fn requested_schema_rejects_type_union() {
    let s = serde_json::json!({
        "type": "object",
        "properties": {"opt": {"type": ["string","null"]}}
    });
    assert!(super::validate_elicitation_requested_schema(Some(&s)).is_err());
}

/// SEP-1330: nested objects rejected.
#[test]
fn requested_schema_rejects_nested_object() {
    let s = serde_json::json!({
        "type": "object",
        "properties": {"addr": {"type": "object"}}
    });
    let err = super::validate_elicitation_requested_schema(Some(&s)).unwrap_err();
    assert!(err.contains("not allowed"), "got: {err}");
}

/// SEP-1330: arrays rejected.
#[test]
fn requested_schema_rejects_array_property() {
    let s = serde_json::json!({
        "type": "object",
        "properties": {"tags": {"type": "array"}}
    });
    assert!(super::validate_elicitation_requested_schema(Some(&s)).is_err());
}

/// SEP-1330: top-level non-object rejected.
#[test]
fn requested_schema_rejects_non_object_top_level() {
    let s = serde_json::json!({"type": "array"});
    assert!(super::validate_elicitation_requested_schema(Some(&s)).is_err());
}

/// SEP-1330: absent schema is fine (URL mode).
#[test]
fn requested_schema_absent_is_ok() {
    super::validate_elicitation_requested_schema(None).unwrap();
}

// --- P4.1: sql_tx executor runtime ------------------------------------

async fn register_sqlite_profile(
    plugin: &SqlBackendPlugin,
    backend_name: &str,
    url: &str,
    sql: &str,
    params: &[&str],
    row_mode: &str,
) {
    let spec = serde_json::json!({
        "driver": "sqlite",
        "url": url,
        "query": {
            "sql": sql,
            "params": params.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            "row_mode": row_mode,
        },
    });
    <SqlBackendPlugin as mcpg_plugin_protocol::BackendPlugin>::register_profile(
        plugin,
        backend_name,
        &spec,
        mcpg_plugin_protocol::noop_backend_host(),
    )
    .await
    .unwrap_or_else(|e| panic!("register {backend_name}: {e}"));
}

async fn plugin_exec(
    plugin: &SqlBackendPlugin,
    backend_name: &str,
    args: serde_json::Value,
) -> serde_json::Value {
    let req = mcpg_plugin_protocol::BackendRequest {
        payload: serde_json::to_vec(&args).unwrap(),
        headers: vec![],
        request_id: format!("req-{backend_name}"),
        session_id: None,
        identity: None,
        idempotency: None,
        client: None,
    };
    let resp = <SqlBackendPlugin as mcpg_plugin_protocol::BackendPlugin>::execute(
        plugin,
        backend_name,
        req,
    )
    .await
    .unwrap_or_else(|e| panic!("execute {backend_name}: {e}"));
    serde_json::from_slice(&resp.payload).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sql_tx_commits_nested_statements() {
    let url = "sqlite:file:sqltx_commit?mode=memory&cache=shared";
    let plugin = Arc::new(SqlBackendPlugin::new());

    // Bootstrap schema via the plugin's own execute path — keeps
    // this test sqlx-free at the crate boundary.
    register_sqlite_profile(
        &plugin,
        "setup_inv",
        url,
        "CREATE TABLE inv (id INTEGER PRIMARY KEY, qty INTEGER)",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "setup_inv", serde_json::json!({})).await;

    register_sqlite_profile(
        &plugin,
        "setup_orders",
        url,
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, item_id INTEGER)",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "setup_orders", serde_json::json!({})).await;

    register_sqlite_profile(
        &plugin,
        "seed_inv",
        url,
        "INSERT INTO inv (id, qty) VALUES (1, 5)",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "seed_inv", serde_json::json!({})).await;

    // Register the sql_tx target binding (query body is a no-op —
    // the tx bypasses it).
    register_sqlite_profile(&plugin, "tx_target", url, "SELECT 1", &[], "scalar").await;

    // Register a verifier binding for post-commit assertions.
    register_sqlite_profile(
        &plugin,
        "verify_inv",
        url,
        "SELECT qty FROM inv WHERE id = 1",
        &[],
        "scalar",
    )
    .await;
    register_sqlite_profile(
        &plugin,
        "verify_orders_count",
        url,
        "SELECT COUNT(*) AS n FROM orders",
        &[],
        "scalar",
    )
    .await;

    let cfg = crate::config::PipelineSqlTxStepConfig {
        id: "charge_flow".into(),
        backend: "tx_target".into(),
        steps: vec![
            crate::config::PipelineSqlTxNestedStep {
                id: "deduct".into(),
                sql: "UPDATE inv SET qty = qty - 1 WHERE id = :id".into(),
                params: vec!["id".into()],
                row_mode: "affected_rows".into(),
                input_transform: None,
            },
            crate::config::PipelineSqlTxNestedStep {
                id: "order".into(),
                sql: "INSERT INTO orders (user_id, item_id) VALUES (:u, :i)".into(),
                params: vec!["u".into(), "i".into()],
                row_mode: "affected_rows".into(),
                input_transform: None,
            },
        ],
        input_transform: None,
    };

    let input = serde_json::json!({"id": 1, "u": 42, "i": 1});
    let outcome = super::execute_sql_tx_step(plugin.as_ref(), &cfg, &input).await;

    let value = match outcome {
        super::StepOutcome::Success(v) => v,
        super::StepOutcome::Error(e) => panic!("expected Success, got Error: {e}"),
        super::StepOutcome::Failed(r) => panic!("expected Success, got Failed: {r:?}"),
        super::StepOutcome::GateAbort(m) => panic!("expected Success, got GateAbort: {m}"),
    };
    assert_eq!(
        value["steps"]["deduct"]["rows_affected"],
        serde_json::json!(1)
    );
    assert_eq!(
        value["steps"]["order"]["rows_affected"],
        serde_json::json!(1)
    );

    // Post-commit assertions via the plugin itself.
    let qty = plugin_exec(&plugin, "verify_inv", serde_json::json!({})).await;
    assert_eq!(qty, serde_json::json!(4), "inventory decrement must commit");
    let n = plugin_exec(&plugin, "verify_orders_count", serde_json::json!({})).await;
    assert_eq!(n, serde_json::json!(1), "order row must commit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sql_tx_rolls_back_on_nested_failure() {
    let url = "sqlite:file:sqltx_rollback?mode=memory&cache=shared";
    let plugin = Arc::new(SqlBackendPlugin::new());

    register_sqlite_profile(
        &plugin,
        "setup_inv_rb",
        url,
        "CREATE TABLE inv (id INTEGER PRIMARY KEY, qty INTEGER)",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "setup_inv_rb", serde_json::json!({})).await;

    register_sqlite_profile(
        &plugin,
        "setup_orders_rb",
        url,
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER UNIQUE, item_id INTEGER)",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "setup_orders_rb", serde_json::json!({})).await;

    register_sqlite_profile(
        &plugin,
        "seed_inv_rb",
        url,
        "INSERT INTO inv (id, qty) VALUES (1, 5)",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "seed_inv_rb", serde_json::json!({})).await;

    register_sqlite_profile(
        &plugin,
        "seed_order_rb",
        url,
        "INSERT INTO orders (user_id, item_id) VALUES (42, 99)",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "seed_order_rb", serde_json::json!({})).await;

    register_sqlite_profile(&plugin, "tx_target_rb", url, "SELECT 1", &[], "scalar").await;
    register_sqlite_profile(
        &plugin,
        "verify_inv_rb",
        url,
        "SELECT qty FROM inv WHERE id = 1",
        &[],
        "scalar",
    )
    .await;

    let cfg = crate::config::PipelineSqlTxStepConfig {
        id: "charge_flow".into(),
        backend: "tx_target_rb".into(),
        steps: vec![
            crate::config::PipelineSqlTxNestedStep {
                id: "deduct".into(),
                sql: "UPDATE inv SET qty = qty - 1 WHERE id = :id".into(),
                params: vec!["id".into()],
                row_mode: "affected_rows".into(),
                input_transform: None,
            },
            // Conflict: user_id=42 already exists — this INSERT fails.
            crate::config::PipelineSqlTxNestedStep {
                id: "order".into(),
                sql: "INSERT INTO orders (user_id, item_id) VALUES (:u, :i)".into(),
                params: vec!["u".into(), "i".into()],
                row_mode: "affected_rows".into(),
                input_transform: None,
            },
        ],
        input_transform: None,
    };

    let input = serde_json::json!({"id": 1, "u": 42, "i": 1});
    let outcome = super::execute_sql_tx_step(plugin.as_ref(), &cfg, &input).await;

    match outcome {
        super::StepOutcome::Error(msg) => {
            assert!(
                msg.contains("sql_tx") && msg.contains("order"),
                "unexpected error message: {msg}"
            );
        }
        super::StepOutcome::Success(v) => panic!("expected Error, got Success: {v}"),
        super::StepOutcome::Failed(r) => panic!("expected Error, got Failed: {r:?}"),
        super::StepOutcome::GateAbort(m) => panic!("expected Error, got GateAbort: {m}"),
    }

    // Rollback verification: qty must still be 5 (no UPDATE persisted).
    let qty = plugin_exec(&plugin, "verify_inv_rb", serde_json::json!({})).await;
    assert_eq!(
        qty,
        serde_json::json!(5),
        "nested-step failure must roll back the earlier UPDATE"
    );
}

// --- P3.4: sql_await pipeline step ------------------------------------

/// Register a SQL profile with an `[bindings.sql.await]` block, then
/// dispatch through the gateway's `execute_sql_await_step` helper.
/// The check query matches on first poll, so the step succeeds with
/// the matched row as its output.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sql_await_pipeline_step_returns_matched_row() {
    let url = "sqlite:file:sqlawait_pipeline_match?mode=memory&cache=shared";
    let plugin = Arc::new(SqlBackendPlugin::new());

    register_sqlite_profile(
        &plugin,
        "setup_jobs_await",
        url,
        "CREATE TABLE jobs_await (id INTEGER PRIMARY KEY, status TEXT)",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "setup_jobs_await", serde_json::json!({})).await;

    // Seed a row that already satisfies the predicate so the first
    // check poll terminates the loop deterministically.
    register_sqlite_profile(
        &plugin,
        "seed_jobs_await",
        url,
        "INSERT INTO jobs_await (id, status) VALUES (1, 'done')",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "seed_jobs_await", serde_json::json!({})).await;

    // Profile with await — trigger noop, check selects status,
    // predicate matches when status == "done".
    let spec = serde_json::json!({
        "driver": "sqlite",
        "url": url,
        "query": {
            "sql": "SELECT 1",
            "row_mode": "scalar",
        },
        "await": {
            "trigger": {
                "sql": "SELECT 1",
            },
            "check": {
                "sql": "SELECT id, status FROM jobs_await WHERE id = :id",
                "params": ["id"],
            },
            "predicate": "row.status == 'done'",
            "poll_interval_ms": 100,
            "timeout_ms": 2_000,
        },
    });
    <SqlBackendPlugin as mcpg_plugin_protocol::BackendPlugin>::register_profile(
        plugin.as_ref(),
        "wait_for_done",
        &spec,
        mcpg_plugin_protocol::noop_backend_host(),
    )
    .await
    .expect("register wait_for_done");

    let cfg = crate::config::PipelineSqlAwaitStepConfig {
        id: "await_done".into(),
        backend: "wait_for_done".into(),
        input_transform: None,
    };
    let request = sample_request();
    let step_input = serde_json::json!({"id": 1});

    let outcome = super::execute_sql_await_step(plugin.as_ref(), &cfg, &step_input, &request).await;

    match outcome {
        super::StepOutcome::Success(v) => {
            assert_eq!(v["status"], serde_json::json!("done"));
            assert_eq!(v["id"], serde_json::json!(1));
        }
        super::StepOutcome::Error(e) => panic!("expected Success, got Error: {e}"),
        super::StepOutcome::Failed(r) => panic!("expected Success, got Failed: {r:?}"),
        super::StepOutcome::GateAbort(m) => panic!("expected Success, got GateAbort: {m}"),
    }
}

/// Predicate never matches: the await loop exhausts the deadline and
/// the pipeline step surfaces a binding-error string the dispatcher
/// turns into pipeline abort.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sql_await_pipeline_step_errors_on_timeout() {
    let url = "sqlite:file:sqlawait_pipeline_timeout?mode=memory&cache=shared";
    let plugin = Arc::new(SqlBackendPlugin::new());

    register_sqlite_profile(
        &plugin,
        "setup_jobs_await_to",
        url,
        "CREATE TABLE jobs_await_to (id INTEGER PRIMARY KEY, status TEXT)",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "setup_jobs_await_to", serde_json::json!({})).await;

    register_sqlite_profile(
        &plugin,
        "seed_jobs_await_to",
        url,
        "INSERT INTO jobs_await_to (id, status) VALUES (1, 'pending')",
        &[],
        "affected_rows",
    )
    .await;
    plugin_exec(&plugin, "seed_jobs_await_to", serde_json::json!({})).await;

    let spec = serde_json::json!({
        "driver": "sqlite",
        "url": url,
        "query": {
            "sql": "SELECT 1",
            "row_mode": "scalar",
        },
        "await": {
            "check": {
                "sql": "SELECT id, status FROM jobs_await_to WHERE id = :id",
                "params": ["id"],
            },
            "predicate": "row.status == 'done'",
            "poll_interval_ms": 100,
            "timeout_ms": 300,
        },
    });
    <SqlBackendPlugin as mcpg_plugin_protocol::BackendPlugin>::register_profile(
        plugin.as_ref(),
        "wait_for_done_timeout",
        &spec,
        mcpg_plugin_protocol::noop_backend_host(),
    )
    .await
    .expect("register wait_for_done_timeout");

    let cfg = crate::config::PipelineSqlAwaitStepConfig {
        id: "await_timeout".into(),
        backend: "wait_for_done_timeout".into(),
        input_transform: None,
    };
    let request = sample_request();
    let step_input = serde_json::json!({"id": 1});

    let outcome = super::execute_sql_await_step(plugin.as_ref(), &cfg, &step_input, &request).await;

    match outcome {
        super::StepOutcome::Error(msg) => {
            assert!(
                msg.contains("sql_await") && msg.contains("wait_for_done_timeout"),
                "expected sql_await timeout error, got: {msg}"
            );
        }
        super::StepOutcome::Success(v) => {
            panic!("expected Error on timeout, got Success: {v}")
        }
        super::StepOutcome::Failed(r) => panic!("expected Error, got Failed: {r:?}"),
        super::StepOutcome::GateAbort(m) => panic!("expected Error, got GateAbort: {m}"),
    }
}

/// Pipeline sub-steps inherit the same
/// idempotency hint as the parent tool-call. Asserts the
/// `build_step_request` plumbing in isolation; the e2e test
/// `pipeline_replay_returns_assembled_envelope` covers the
/// full dispatcher-to-backend path.
#[test]
fn build_step_request_propagates_idempotency_hint() {
    let mut parent = sample_request();
    parent.idempotency_hint = Some(super::IdempotencyHint {
        key: "pipeline-hint-test-key".to_owned(),
        scope_hash: [42u8; 32],
    });
    let step_input = serde_json::json!({"step": 1});
    let child = super::build_step_request(&parent, &step_input);
    let parent_hint = parent.idempotency_hint.as_ref().expect("parent hint");
    let child_hint = child
        .idempotency_hint
        .as_ref()
        .expect("sub-step inherits hint");
    assert_eq!(
        child_hint.key, parent_hint.key,
        "sub-step MUST inherit the key (no per-hop derivation)"
    );
    assert_eq!(
        child_hint.scope_hash, parent_hint.scope_hash,
        "sub-step MUST inherit the scope_hash"
    );
}

/// When the parent has no hint (no key
/// supplied by the caller), sub-steps see `None` too — no
/// hint synthesis happens at the per-step boundary.
#[test]
fn build_step_request_propagates_absent_hint_as_none() {
    let parent = sample_request();
    assert!(parent.idempotency_hint.is_none());
    let step_input = serde_json::json!({"step": 1});
    let child = super::build_step_request(&parent, &step_input);
    assert!(
        child.idempotency_hint.is_none(),
        "absent parent hint must propagate as None"
    );
}

/// The gateway-internal `IdempotencyHint`
/// (32-byte BLAKE3) maps to the plugin-protocol hint as a
/// hex-encoded 16-byte truncation (32 hex chars). Backends
/// receive a stable, opaque scope tag they can use to scope
/// per-call caches consistently with the gateway's dedupe
/// boundary, without re-deriving the scope themselves.
#[test]
fn idempotency_hint_to_plugin_hint_truncates_and_hex_encodes() {
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = i as u8;
    }
    let hint = super::IdempotencyHint {
        key: "01J9X8N3QKHA0V9C4D8TYR2ABC".to_owned(),
        scope_hash: bytes,
    };
    let plugin_hint = hint.to_plugin_hint();
    assert_eq!(plugin_hint.key, "01J9X8N3QKHA0V9C4D8TYR2ABC");
    assert_eq!(
        plugin_hint.scope_hash, "000102030405060708090a0b0c0d0e0f",
        "first 16 bytes lower-hex"
    );
    assert_eq!(
        plugin_hint.scope_hash.len(),
        32,
        "16-byte truncation = 32 hex chars"
    );
}

// Pipeline `plugin_transform` bridge: a JSONata transform plugin,
// registered in-process, reshapes the pipeline context into a step output.
#[test]
fn plugin_transform_step_reshapes_via_jsonata() {
    use mcpg_plugin_sdk::adapters::SyncTransformAdapter;

    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    registry
        .register_transform(
            Box::new(SyncTransformAdapter::new(
                mcpg_plugin_transform_jsonata::JsonataTransform::new("{}"),
            )),
            mcpg_plugin_protocol::PluginTier::Native,
            serde_json::json!({}),
        )
        .expect("register jsonata transform in-process");
    let registry = std::sync::Arc::new(registry);

    let request = sample_request();
    let expr_ctx = super::super::expr::ExprContext {
        arguments: serde_json::json!({}),
        tool_name: "t".to_owned(),
        steps: Some(serde_json::json!({
            "fetch": { "output": { "orders": [ {"id": 1}, {"id": 2}, {"id": 3} ] } }
        })),
        ..Default::default()
    };
    let step = crate::config::backend::PipelinePluginTransformStepConfig {
        id: "reshape".to_owned(),
        plugin: "dev.mcpg.transform.jsonata".to_owned(),
        config: serde_json::json!({ "expression": "{ \"ids\": steps.fetch.output.orders.id }" }),
    };

    match super::execute_plugin_transform_step(Some(&registry), &step, &expr_ctx, &request) {
        super::StepOutcome::Success(value) => {
            assert_eq!(value, serde_json::json!({ "ids": [1, 2, 3] }));
        }
        super::StepOutcome::Error(e) => panic!("expected Success, got Error: {e}"),
        _ => panic!("expected Success, got a non-success outcome"),
    }
}

#[test]
fn plugin_transform_step_unknown_plugin_is_error() {
    let registry = std::sync::Arc::new(mcpg_plugin_host::PluginRegistry::new());
    let request = sample_request();
    let expr_ctx = super::super::expr::ExprContext::default();
    let step = crate::config::backend::PipelinePluginTransformStepConfig {
        id: "x".to_owned(),
        plugin: "dev.mcpg.transform.nonexistent".to_owned(),
        config: serde_json::json!({ "expression": "$" }),
    };
    assert!(matches!(
        super::execute_plugin_transform_step(Some(&registry), &step, &expr_ctx, &request),
        super::StepOutcome::Error(_)
    ));
}

use crate::runtime::delivery_bus::DeliveryBus;
use crate::runtime::pipeline_store::DeliveryMessage;
use std::sync::Mutex as StdMutex;

/// Recording delivery bus that captures every published message so a
/// test can assert what (if anything) was emitted.
#[derive(Debug, Default)]
struct RecordingDeliveryBus {
    published: StdMutex<Vec<(String, DeliveryMessage)>>,
}

impl DeliveryBus for RecordingDeliveryBus {
    fn subscribe(
        &self,
        _session_id: &str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = tokio::sync::mpsc::Receiver<DeliveryMessage>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            let (_tx, rx) = tokio::sync::mpsc::channel(1);
            rx
        })
    }

    fn publish(
        &self,
        session_id: &str,
        message: DeliveryMessage,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + '_>> {
        self.published
            .lock()
            .unwrap()
            .push((session_id.to_owned(), message));
        Box::pin(async move { Ok(()) })
    }
}

#[test]
fn structured_retry_classification_is_authoritative_over_transport_words() {
    fn err_result(text: &str) -> ToolCallResult {
        ToolCallResult {
            content: vec![ToolContent::text(text.to_owned())],
            structured_content: None,
            is_error: true,
            meta: None,
        }
    }
    let rc = crate::config::RetryConfig {
        max_attempts: 3,
        initial_backoff_ms: 1,
        retry_on_status_codes: vec![503],
        retry_on_transport_error: true,
    };

    // An explicit structured `retryable:false` must win even though the
    // message text mentions "connection" — the heuristic must not override it.
    let classified_no = err_result(
        r#"{"retryable": false, "message": "connection refused permanently, do not retry"}"#,
    );
    assert!(!error_result_is_retryable(&classified_no, &rc));

    // A structured non-retryable status code (not in the retry set) with a
    // transport word likewise stays non-retryable.
    let status_no = err_result(r#"{"statusCode": 400, "message": "connection to db invalid"}"#);
    assert!(!error_result_is_retryable(&status_no, &rc));

    // Explicit structured signals still retry.
    assert!(error_result_is_retryable(
        &err_result(r#"{"retryable": true, "message": "try again"}"#),
        &rc
    ));
    assert!(error_result_is_retryable(
        &err_result(r#"{"statusCode": 503, "message": "unavailable"}"#),
        &rc
    ));
    assert!(error_result_is_retryable(
        &err_result(r#"{"kind": "transport_error", "message": "x"}"#),
        &rc
    ));

    // Unstructured error text still falls back to the transport-word heuristic.
    assert!(error_result_is_retryable(
        &err_result("upstream connection reset by peer"),
        &rc
    ));
    assert!(!error_result_is_retryable(
        &err_result("invalid argument: name too long"),
        &rc
    ));
}

/// A backend whose payload carries the call's usage.
struct UsageReportingBackend {
    manifest: mcpg_plugin_protocol::PluginManifest,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::BackendPlugin for UsageReportingBackend {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }
    fn kind(&self) -> &str {
        "usage.chat"
    }
    async fn register_profile(
        &self,
        _profile_name: &str,
        _spec: &serde_json::Value,
        _host: std::sync::Arc<dyn mcpg_plugin_protocol::BackendHost>,
    ) -> Result<(), mcpg_plugin_protocol::BackendError> {
        Ok(())
    }
    async fn execute(
        &self,
        _profile_name: &str,
        request: mcpg_plugin_protocol::BackendRequest,
    ) -> Result<mcpg_plugin_protocol::BackendResponse, mcpg_plugin_protocol::BackendError> {
        let usage = mcpg_plugin_protocol::BackendUsage {
            input_tokens: 12,
            output_tokens: 30,
            cost_usd: Some(0.004),
        };
        let result = serde_json::json!({"text": "hi"});
        // As a real backend does: the envelope only for a host that takes it.
        let value = if mcpg_plugin_protocol::BackendUsage::accepted_by(&request.headers) {
            usage.wrap(result)
        } else {
            result
        };
        Ok(mcpg_plugin_protocol::BackendResponse {
            payload: serde_json::to_vec(&value).unwrap(),
            truncated: false,
        })
    }
}

/// The usage a backend reports leaves the result the client sees and
/// waits in `_meta` for the budget charge, which takes it out.
#[tokio::test(flavor = "multi_thread")]
async fn reported_usage_leaves_the_result_for_the_charge() {
    let plugin = UsageReportingBackend {
        manifest: mcpg_plugin_protocol::PluginManifest {
            id: "test.usage".into(),
            version: "0.1.0".into(),
            name: "usage".into(),
            plugin_class: mcpg_plugin_protocol::PluginClass::Backend,
            protocol_version: "1.0".to_owned(),
            license: None,
            required_capabilities: vec![],
            tags: Vec::new(),
            provides: Vec::new(),
            provides_schemes: Vec::new(),
            module_path_prefix: String::new(),
            backend_profile: None,
        },
    };
    let mut result = PluginCall {
        kind: "usage.chat",
        profile: "p",
        request: &sample_request(),
        plugin: &plugin,
        plugin_registry: None,
        reply: PluginReply::Binding,
    }
    .run_blocking();
    assert_eq!(
        result.structured_content,
        Some(serde_json::json!({"text": "hi"}))
    );
    assert_eq!(
        serde_json::to_value(&result.content[0]).unwrap()["text"],
        "{\"text\":\"hi\"}",
        "the text content is the result alone"
    );

    let usage = take_reported_usage(&mut result).expect("usage in _meta");
    assert_eq!((usage.input_tokens, usage.output_tokens), (12, 30));
    assert_eq!(usage.cost_usd, Some(0.004));
    let meta = result.meta.expect("audit meta stays");
    assert!(meta.get(USAGE_META_KEY).is_none());
    assert!(meta.get("audit").is_some());
}

#[test]
fn a_payload_without_usage_is_served_as_sent() {
    let payload = br#"{"text":"plain"}"#;
    let (served, usage) = split_reported_usage(payload);
    assert_eq!(&*served, payload);
    assert!(usage.is_none());
    let (served, usage) = split_reported_usage(b"not json");
    assert_eq!(&*served, b"not json");
    assert!(usage.is_none());
}

/// Progress never goes back for one session and token, and a session that
/// ends takes its progress state along, leaving every other session's.
#[tokio::test(flavor = "multi_thread")]
async fn progress_never_goes_back_and_ends_with_its_session() {
    let bus = Arc::new(RecordingDeliveryBus::default());
    let mut dispatcher = ExecutionDispatcher::default();
    dispatcher.set_delivery_bus(Arc::clone(&bus) as Arc<dyn DeliveryBus>);
    let context = anonymous_context_in;
    let token = serde_json::json!("t");
    dispatcher.emit_pipeline_progress(&context("a"), &token, 2.0, 3.0);
    dispatcher.emit_pipeline_progress(&context("a"), &token, 1.0, 3.0);
    dispatcher.emit_pipeline_progress(&context("b"), &token, 2.0, 3.0);
    dispatcher.clear_progress_state_for_session("a");
    dispatcher.emit_pipeline_progress(&context("a"), &token, 1.0, 3.0);
    dispatcher.emit_pipeline_progress(&context("b"), &token, 1.0, 3.0);

    let mut emitted = Vec::new();
    for _ in 0..100 {
        emitted = bus
            .published
            .lock()
            .unwrap()
            .iter()
            .map(|(session, message)| {
                (
                    session.clone(),
                    message.jsonrpc_message["params"]["progress"]
                        .as_f64()
                        .unwrap_or_default(),
                )
            })
            .collect();
        if emitted.len() >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    emitted.sort_by(|x, y| x.partial_cmp(y).unwrap());
    assert_eq!(
        emitted,
        vec![
            ("a".to_owned(), 1.0),
            ("a".to_owned(), 2.0),
            ("b".to_owned(), 2.0),
        ],
        "a back step is dropped; the end of `a` resets `a` alone"
    );
}

/// A session keeps a bounded number of progress tokens: a new token
/// replaces the one used longest ago, and a token in use stays checked.
#[test]
fn a_session_keeps_a_bounded_number_of_progress_tokens() {
    let mut marks = ProgressMarks::default();
    marks.advance(0, 1.0).unwrap();
    for token in 1..=(MAX_PROGRESS_TOKENS_PER_SESSION as u64 * 4) {
        marks.advance(token, 0.0).unwrap();
        marks.advance(0, 1.0).unwrap();
    }
    assert_eq!(marks.0.len(), MAX_PROGRESS_TOKENS_PER_SESSION);
    assert_eq!(marks.advance(0, 0.5), Err(1.0), "token 0 is still checked");
    assert_eq!(marks.advance(1, 0.0), Ok(()), "token 1 gave way long ago");
}

/// The http plugin owns the spec's field set: a field the gateway's read of
/// the spec does not name keeps the binding's network profile, which every
/// call of the binding needs.
#[test]
fn an_http_binding_keeps_its_profile_beside_a_field_the_plugin_reads() {
    let fetch = serde_json::json!({
        "url": "http://127.0.0.1:1/r",
        "method": "get",
        "allow_private_backends": true,
    });
    let mut backend = fetch.clone();
    backend["kind"] = "http".into();
    let tool: BackendConfig = serde_json::from_value(serde_json::json!({
        "name": "fetch",
        "description": "Fetch.",
        "backend": backend,
    }))
    .unwrap();
    let mut step = fetch;
    step["kind"] = "http".into();
    step["id"] = "fetch".into();
    let pipeline: BackendConfig = serde_json::from_value(serde_json::json!({
        "name": "flow",
        "description": "Flow.",
        "backend": {"kind": "pipeline", "steps": [step]},
    }))
    .unwrap();

    let dispatcher = ExecutionDispatcher::from_runtime_debug_config(
        RuntimeDebugConfig::default(),
        &[tool, pipeline],
    );
    assert!(dispatcher.network_profiles.contains_key("fetch"));
    assert!(
        dispatcher
            .network_profiles
            .contains_key("flow._step_.fetch")
    );
}

/// A backend that answers from a blocking thread, as a ferried native plugin
/// does, with the arguments and the header names it received. The thread
/// takes `delay`; the first `failures` calls fail with a transport error.
struct FerriedEchoBackend {
    manifest: mcpg_plugin_protocol::PluginManifest,
    calls: std::sync::atomic::AtomicU32,
    failures: u32,
    delay: std::time::Duration,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::BackendPlugin for FerriedEchoBackend {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }
    fn kind(&self) -> &str {
        "echo.test"
    }
    async fn register_profile(
        &self,
        _profile_name: &str,
        _spec: &serde_json::Value,
        _host: std::sync::Arc<dyn mcpg_plugin_protocol::BackendHost>,
    ) -> Result<(), mcpg_plugin_protocol::BackendError> {
        Ok(())
    }
    async fn execute(
        &self,
        _profile_name: &str,
        request: mcpg_plugin_protocol::BackendRequest,
    ) -> Result<mcpg_plugin_protocol::BackendResponse, mcpg_plugin_protocol::BackendError> {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let headers: Vec<String> = request.headers.iter().map(|(k, _)| k.clone()).collect();
        let payload = request.payload;
        let delay = self.delay;
        let value = tokio::task::spawn_blocking(move || {
            std::thread::sleep(delay);
            serde_json::json!({
                "arguments": serde_json::from_slice::<serde_json::Value>(&payload).unwrap(),
                "headers": headers,
                "downstreamError": null,
            })
        })
        .await
        .unwrap();
        if call < self.failures {
            return Err(mcpg_plugin_protocol::BackendError::Transport {
                message: "connection reset".to_owned(),
            });
        }
        Ok(mcpg_plugin_protocol::BackendResponse {
            payload: serde_json::to_vec(&value).unwrap(),
            truncated: false,
        })
    }
}

fn test_manifest(
    id: &str,
    plugin_class: mcpg_plugin_protocol::PluginClass,
) -> mcpg_plugin_protocol::PluginManifest {
    mcpg_plugin_protocol::PluginManifest {
        id: id.into(),
        version: "0.1.0".into(),
        name: id.into(),
        plugin_class,
        protocol_version: "1.0".to_owned(),
        license: None,
        required_capabilities: vec![],
        tags: Vec::new(),
        provides: Vec::new(),
        provides_schemes: Vec::new(),
        module_path_prefix: String::new(),
        backend_profile: None,
    }
}

fn echo_backend(failures: u32, delay: std::time::Duration) -> Arc<FerriedEchoBackend> {
    Arc::new(FerriedEchoBackend {
        manifest: test_manifest("test.echo", mcpg_plugin_protocol::PluginClass::Backend),
        calls: std::sync::atomic::AtomicU32::new(0),
        failures,
        delay,
    })
}

fn dispatcher_with_echo_backend(failures: u32) -> (ExecutionDispatcher, Arc<FerriedEchoBackend>) {
    let backend = echo_backend(failures, std::time::Duration::ZERO);
    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    registry
        .register_backend(backend.clone(), mcpg_plugin_protocol::PluginTier::Native)
        .expect("register the echo backend");
    let mut dispatcher = ExecutionDispatcher::default();
    dispatcher.set_plugin_registry(Arc::new(registry));
    (dispatcher, backend)
}

type RecordedAudit = Arc<tokio::sync::Mutex<Vec<mcpg_plugin_protocol::audit::AuditEvent>>>;

/// An audit sink that keeps every event.
struct RecordingAuditSink {
    manifest: mcpg_plugin_protocol::PluginManifest,
    events: RecordedAudit,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::audit::AuditSink for RecordingAuditSink {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }
    async fn emit(
        &self,
        event: &mcpg_plugin_protocol::audit::AuditEvent,
    ) -> Result<mcpg_plugin_protocol::audit::AuditReceipt, mcpg_plugin_protocol::audit::AuditError>
    {
        self.events.lock().await.push(event.clone());
        Ok(mcpg_plugin_protocol::audit::AuditReceipt {
            sink_id: self.manifest.id.clone(),
            persisted_at: "2026-11-19T00:00:00Z".to_owned(),
            durable_hash: "0".repeat(64),
        })
    }
}

/// A dispatch dropped while its ferried plugin call runs, as a request whose
/// client goes away drops it, finishes on a task of its own: the plugin stays
/// referenced until its call returns, and the call lands on the audit lane.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_dispatch_finishes_its_plugin_call_and_audits_it() {
    let backend = echo_backend(0, std::time::Duration::from_millis(200));
    let events = RecordedAudit::default();
    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    registry
        .register_backend(backend.clone(), mcpg_plugin_protocol::PluginTier::Native)
        .expect("register the echo backend");
    registry
        .register_audit_sink(
            Arc::new(RecordingAuditSink {
                manifest: test_manifest("test.audit", mcpg_plugin_protocol::PluginClass::AuditSink),
                events: Arc::clone(&events),
            }),
            mcpg_plugin_protocol::PluginTier::Native,
        )
        .expect("register the audit sink");
    let mut dispatcher = ExecutionDispatcher::default();
    dispatcher.set_plugin_registry(Arc::new(registry));
    let dispatcher = Arc::new(dispatcher);

    let request = sample_request();
    let in_time = crate::transports::request_deadline::tests::drop_request_after(
        std::time::Duration::from_millis(50),
        {
            let dispatcher = Arc::clone(&dispatcher);
            async move {
                dispatcher
                    .dispatch_tool_call_async(echo_route(), &request, None)
                    .await
            }
        },
    )
    .await;
    assert!(!in_time, "the plugin call outlasts the request");
    drop(dispatcher);
    assert!(
        Arc::strong_count(&backend) > 1,
        "the detached dispatch still holds the plugin"
    );

    for _ in 0..300 {
        if !events.lock().await.is_empty() && Arc::strong_count(&backend) == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let events = events.lock().await;
    assert_eq!(events.len(), 1, "one audit event for the one call");
    assert_eq!(events[0].action, "mcpg.backend.executed");
    assert_eq!(backend.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        Arc::strong_count(&backend),
        1,
        "the finished dispatch lets the plugin go"
    );
}

fn echo_route() -> BackendInvocationRoute {
    BackendInvocationRoute::EnvelopePlugin {
        kind: "echo.test".to_owned(),
        profile: "echo".to_owned(),
    }
}

/// The awaited dispatch of a plugin route sends the plugin the request of
/// the blocking dispatch and gives the same result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_awaited_plugin_call_answers_as_the_blocking_one() {
    let (dispatcher, backend) = dispatcher_with_echo_backend(0);
    let mut request = sample_request();
    request.arguments = Some(serde_json::json!({"pad": "x"}));

    let blocking = dispatcher.dispatch_tool_call(echo_route(), &request, None);
    let awaited = dispatcher
        .dispatch_tool_call_async(echo_route(), &request, None)
        .await;

    assert_eq!(
        serde_json::to_value(&awaited).unwrap(),
        serde_json::to_value(&blocking).unwrap()
    );
    assert!(!awaited.is_error);
    let structured = awaited.structured_content.expect("structured content");
    assert_eq!(structured["arguments"], serde_json::json!({"pad": "x"}));
    assert_eq!(
        structured["headers"],
        serde_json::json!(["mcpg-tool-name", mcpg_plugin_protocol::ACCEPT_USAGE_HEADER])
    );
    assert_eq!(backend.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// The awaited dispatch retries a retryable plugin error, and a client's
/// progress token sees one 0/1 and one 1/1 around all the attempts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_awaited_plugin_call_retries_a_retryable_error() {
    let (mut dispatcher, backend) = dispatcher_with_echo_backend(1);
    let bus = Arc::new(RecordingDeliveryBus::default());
    dispatcher.set_delivery_bus(Arc::clone(&bus) as Arc<dyn DeliveryBus>);
    let mut request = sample_request();
    request.progress_token = Some(serde_json::json!("tok"));
    dispatcher.retry_configs.insert(
        request.tool_name.clone(),
        crate::config::RetryConfig {
            max_attempts: 2,
            initial_backoff_ms: 1,
            retry_on_status_codes: vec![],
            retry_on_transport_error: true,
        },
    );

    let result = dispatcher
        .dispatch_tool_call_async(echo_route(), &request, None)
        .await;

    assert!(!result.is_error, "the second attempt succeeds");
    assert_eq!(backend.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    let mut progress = Vec::new();
    for _ in 0..200 {
        progress = bus
            .published
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(_, m)| m.jsonrpc_message["params"]["progress"].as_f64())
            .collect::<Vec<_>>();
        if progress.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    progress.sort_by(f64::total_cmp);
    assert_eq!(progress, vec![0.0, 1.0]);
}

/// Every plugin-backed route answers the awaited dispatch as it answers the
/// blocking one (here with no plugin registered), and every other route
/// keeps the blocking dispatch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_plugin_route_answers_alike_awaited_and_blocking() {
    let dispatcher = ExecutionDispatcher::default();
    let request = sample_request();
    let p = || "p".to_owned();
    let plugin_routes = [
        BackendInvocationRoute::NatsRequest { profile: p() },
        BackendInvocationRoute::KafkaRequest { profile: p() },
        BackendInvocationRoute::SqlRequest { profile: p() },
        BackendInvocationRoute::LlmRequest {
            profile: p(),
            kind: crate::backends::LlmKind::OpenaiChat,
        },
        BackendInvocationRoute::NetworkJsonCall { profile: p() },
        BackendInvocationRoute::NetworkQueryCall { profile: p() },
        BackendInvocationRoute::GraphqlCall { profile: p() },
        BackendInvocationRoute::OpenapiCall { profile: p() },
        BackendInvocationRoute::CommandJsonCall {
            profile: p(),
            require_json_stdout: false,
        },
        BackendInvocationRoute::MockResponse { profile: p() },
        BackendInvocationRoute::EnvelopePlugin {
            kind: "soap".to_owned(),
            profile: p(),
        },
    ];
    for route in plugin_routes {
        assert!(
            PluginRoute::of(&route, &dispatcher.network_profiles).is_some(),
            "{route:?}"
        );
        let blocking = dispatcher.dispatch_tool_call(route.clone(), &request, None);
        let awaited = dispatcher
            .dispatch_tool_call_async(route.clone(), &request, None)
            .await;
        assert!(blocking.is_error, "{route:?}");
        assert_eq!(
            serde_json::to_value(&awaited).unwrap(),
            serde_json::to_value(&blocking).unwrap(),
            "{route:?}"
        );
    }
    let gateway_routes = [
        BackendInvocationRoute::RuntimeSnapshot,
        BackendInvocationRoute::RequestEcho,
        BackendInvocationRoute::CommandProbe { profile: p() },
        BackendInvocationRoute::NetworkProbe { profile: p() },
        BackendInvocationRoute::Pipeline { profile: p() },
        BackendInvocationRoute::Federated {
            source: p(),
            upstream_name: p(),
        },
    ];
    for route in gateway_routes {
        assert!(
            PluginRoute::of(&route, &dispatcher.network_profiles).is_none(),
            "{route:?}"
        );
    }
}
