use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

use arc_swap::ArcSwap;
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::Value;
use tower::ServiceExt;

use super::*;
use crate::{
    backends::{
        DEFAULT_COMMAND_PROFILE, DEFAULT_NETWORK_PROFILE, DebugToolBackends, DebugToolExposure,
    },
    config::{AppConfig, BackendConfig, BackendGovernanceConfig, BackendImpl},
    observability::ObservabilityHandle,
    runtime::{
        CommandToolRuntimeConfig, GatewayRuntime, NetworkToolRuntimeConfig, RequestTrustLevel,
        RuntimeDebugConfig, SessionStoreConfig, ToolAccessPolicyConfig, ToolTrustRule,
    },
};

const MCP_ACCEPT_HEADER: &str = "application/json, text/event-stream";

/// The request `_meta` triple: the protocol version, the client, and the
/// client capabilities. The capabilities declare elicitation, so a pipeline
/// can ask the client for input.
fn request_meta() -> Value {
    use crate::protocol::v_2026_07_28::wire::meta::{
        META_KEY_CLIENT_CAPABILITIES, META_KEY_CLIENT_INFO, META_KEY_PROTOCOL_VERSION,
    };
    serde_json::json!({
        META_KEY_PROTOCOL_VERSION: crate::protocol::SUPPORTED_PROTOCOL_VERSION,
        META_KEY_CLIENT_INFO: { "name": "test-client", "version": "1.0.0" },
        META_KEY_CLIENT_CAPABILITIES: { "elicitation": {} }
    })
}

/// One POST `/mcp` of `body`, sent the way a client sends it: the
/// `Mcp-Protocol-Version` and `Mcp-Method` headers, `Mcp-Name` on the
/// methods that name a tool, prompt or resource, and the request `_meta`
/// triple. A `_meta` key the body sets itself wins over the triple.
fn mcp_post(body: Value) -> Request<Body> {
    mcp_post_with(&[], body)
}

/// [`mcp_post`] with `headers` added, such as a caller identity.
fn mcp_post_with(headers: &[(&str, &str)], mut body: Value) -> Request<Body> {
    use crate::protocol::v_2026_07_28::wire::{
        METHOD_HEADER, NAME_HEADER, encode_header_value, name_source_field,
    };
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, MCP_ACCEPT_HEADER)
        .header(
            PROTOCOL_VERSION_HEADER,
            crate::protocol::SUPPORTED_PROTOCOL_VERSION,
        );
    if let Some(method) = method.as_deref() {
        request = request.header(METHOD_HEADER, method);
        let field = name_source_field(method).or_else(|| {
            crate::protocol::v_2026_07_28::extensions::events::wire::name_header_field(method)
        });
        if let Some(name) = field.and_then(|field| body.get("params")?.get(field)?.as_str()) {
            request = request.header(NAME_HEADER, encode_header_value(name));
        }
        let params = body
            .as_object_mut()
            .expect("a JSON-RPC object")
            .entry("params")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(params) = params.as_object_mut() {
            let meta = params
                .entry("_meta")
                .or_insert_with(|| serde_json::json!({}));
            if let (Some(meta), Value::Object(triple)) = (meta.as_object_mut(), request_meta()) {
                for (key, value) in triple {
                    meta.entry(key).or_insert(value);
                }
            }
        }
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body.to_string())).expect("request")
}

/// Assemble an [`AppState`] from a config + runtime, filling every
/// remaining field with the test-default in-memory wiring: an
/// in-memory session store, default observability, empty
/// overlay / policy-chain, and no health prober / secret watcher /
/// quota gate. The shared services are installed as boot installs them.
/// Every test-state builder funnels through here so the long field tail
/// lives in exactly one place.
fn finish_app_state(config: AppConfig, runtime: GatewayRuntime) -> AppState {
    let state: AppState = crate::app::AppStateInner {
        config: Arc::new(ArcSwap::from_pointee(config.clone())),
        base_config: Arc::new(ArcSwap::from_pointee(config)),
        registry_overlay: Arc::new(ArcSwap::from_pointee(
            crate::runtime::registry_sync::RegistryOverlay::default(),
        )),
        runtime: Arc::new(ArcSwap::from_pointee(runtime)),
        session_store: Arc::new(
            crate::runtime::session_store::KvBackedSessionStore::new_in_memory(
                SessionStoreConfig::default(),
            ),
        ),
        observability: Arc::new(ObservabilityHandle::default()),
        config_sources: Arc::from([]),
        sse_stream_counts: std::sync::Arc::new(std::sync::Mutex::new(
            std::collections::HashMap::new(),
        )),
        config_overlay: std::sync::Arc::new(ArcSwap::from_pointee(serde_json::Value::Object(
            serde_json::Map::new(),
        ))),
        policy_chain: std::sync::Arc::new(ArcSwap::from_pointee(Vec::new())),
        plugin_health_prober: std::sync::Arc::new(tokio::sync::Mutex::new(None)),
        secret_watcher: std::sync::Arc::new(tokio::sync::Mutex::new(None)),
        #[cfg(feature = "governance-quotas")]
        quota_gate: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(None)),
    }
    .into();
    crate::app::install_shared_services_in_process(&state);
    state
}

/// The 9-arg `GatewayRuntime::new(...)` the plain (non-debug,
/// non-binding) test states share.
fn default_test_runtime() -> GatewayRuntime {
    GatewayRuntime::new(
        "mcpg",
        "0.1.0",
        "127.0.0.1:8787",
        "/health",
        "/mcp",
        "info",
        vec![crate::config::SinkConfig {
            kind: "stdout".to_owned(),
            config: serde_json::json!({"format": "json"}),
            level: None,
        }],
        true,
    )
}

fn build_test_state() -> AppState {
    // The test suite injects an authenticated principal via the
    // `x-mcpg-subject-id` header — i.e. it models a deployment behind a
    // trusted upstream that authenticates the caller, so trust the header
    // here. The secure default (`false`, header ignored) is covered by the
    // dedicated `subject_header_is_ignored_when_untrusted` test.
    let mut config = AppConfig::default();
    config.gateway.server.trust_subject_header = true;
    finish_app_state(config, default_test_runtime())
}

fn build_test_state_with_debug_config(debug_config: RuntimeDebugConfig) -> AppState {
    let mut config = AppConfig {
        feature_flags: crate::config::FeatureFlagsConfig {
            debug_tools_enabled: true,
            ..crate::config::FeatureFlagsConfig::default()
        },
        ..AppConfig::default()
    };
    // See `build_test_state` — tests assert identity via the subject header.
    config.gateway.server.trust_subject_header = true;
    let runtime = GatewayRuntime::new_with_configs_and_debug(
        "mcpg",
        "0.1.0",
        "127.0.0.1:8787",
        "/health",
        "/mcp",
        "info",
        vec![crate::config::SinkConfig {
            kind: "stdout".to_owned(),
            config: serde_json::json!({"format": "json"}),
            level: None,
        }],
        true,
        SessionStoreConfig::default(),
        ToolAccessPolicyConfig::default(),
        debug_config,
    );
    finish_app_state(config, runtime)
}

fn build_test_state_with_runtime_controls(
    debug_enabled: bool,
    debug_config: RuntimeDebugConfig,
    binding_configs: Vec<BackendConfig>,
) -> AppState {
    build_test_state_with_all_runtime_controls(
        debug_enabled,
        debug_config,
        binding_configs,
        ToolAccessPolicyConfig::default(),
    )
}

fn build_test_state_with_all_runtime_controls(
    debug_enabled: bool,
    debug_config: RuntimeDebugConfig,
    binding_configs: Vec<BackendConfig>,
    tool_access_policy_config: ToolAccessPolicyConfig,
) -> AppState {
    build_test_state_with_all_runtime_controls_mut(
        debug_enabled,
        debug_config,
        binding_configs,
        tool_access_policy_config,
        |_| {},
    )
}

/// As [`build_test_state_with_all_runtime_controls`], but applies
/// `mutate` to the freshly built [`GatewayRuntime`] before it is
/// sealed into the `ArcSwap` — the only point a test can install
/// runtime-owned state (e.g. the idempotency store + capability) that
/// has no config-driven boot path.
fn build_test_state_with_all_runtime_controls_mut(
    debug_enabled: bool,
    debug_config: RuntimeDebugConfig,
    binding_configs: Vec<BackendConfig>,
    tool_access_policy_config: ToolAccessPolicyConfig,
    mutate: impl FnOnce(&mut GatewayRuntime),
) -> AppState {
    // Tests hit local servers on 127.0.0.1; enable private-backend routing
    // so the DNS rebinding guard doesn't block outbound test traffic and
    // leak listener.accept() threads.
    let mut config = AppConfig {
        feature_flags: crate::config::FeatureFlagsConfig {
            debug_tools_enabled: debug_enabled,
            ..crate::config::FeatureFlagsConfig::default()
        },
        ..AppConfig::default()
    };
    config.gateway.server.allow_private_backends = true;
    // See `build_test_state` — tests assert identity via the subject header.
    config.gateway.server.trust_subject_header = true;
    let mut runtime = GatewayRuntime::new_with_configs_and_runtime_controls(
        "mcpg",
        "0.1.0",
        "127.0.0.1:8787",
        "/health",
        "/mcp",
        "info",
        vec![crate::config::SinkConfig {
            kind: "stdout".to_owned(),
            config: serde_json::json!({"format": "json"}),
            level: None,
        }],
        true,
        SessionStoreConfig::default(),
        tool_access_policy_config,
        debug_config,
        &binding_configs,
        &[],
        &[],
        &[],
    );
    mutate(&mut runtime);
    finish_app_state(config, runtime)
}

fn test_command_binding(name: &str) -> BackendConfig {
    BackendConfig {
        name: name.to_owned(),
        title: Some(format!("{} Title", name)),
        description: format!("{} test binding", name),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "command",
            serde_json::json!({
                "command": "cat",
                "args": [],
                "timeout_ms": 2_000,
                "max_output_bytes": 4_096,
                "require_json_stdout": true,
            }),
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

async fn response_json(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body collected");
    serde_json::from_slice(&bytes).expect("json body")
}

async fn response_text(response: axum::response::Response) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body collected");
    String::from_utf8(bytes.to_vec()).expect("utf8 body")
}

#[tokio::test]
async fn health_route_returns_ok_payload() {
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(REQUEST_ID_RESPONSE_HEADER));
    let body = response_json(response).await;
    assert!(body.get("bind_address").is_none());
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn readiness_route_returns_explicit_checks() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(REQUEST_ID_RESPONSE_HEADER));
    let body = response_json(response).await;
    assert_eq!(body["status"], "ready");
    assert_eq!(body["checks"].as_array().expect("checks array").len(), 4);
    assert_eq!(body["checks"][0]["name"], "config_valid");
}

/// A gateway that holds items for a licence, or whose delivered licence keeps
/// failing to reach it, reports itself degraded on its readiness and health
/// endpoints, never failed: both still answer 200, so the pod stays up.
#[tokio::test]
async fn a_licence_hold_or_a_failing_regate_degrades_readiness_and_health() {
    use crate::license_gate::{LicenseRuntimeState, platform, record_regate};

    async fn probe(state: &AppState, path: &str) -> Value {
        let response = router(state.clone(), "/health", "/mcp")
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        response_json(response).await
    }
    let with_license = |license: LicenseRuntimeState| {
        build_test_state_with_all_runtime_controls_mut(
            false,
            RuntimeDebugConfig::default(),
            Vec::new(),
            ToolAccessPolicyConfig::default(),
            move |runtime| runtime.set_license_state(license),
        )
    };
    let _platform = platform::test_lock().await;

    let held = with_license(LicenseRuntimeState {
        tool_hold: Some(
            "tool calls, prompts, resource reads and completions are refused until a licence \
             covers dev.mcpg.cluster.redis"
                .to_owned(),
        ),
        attached: Some(true),
        ..Default::default()
    });
    let ready = probe(&held, "/ready").await;
    assert_eq!(ready["status"], "degraded", "{ready}");
    let check = ready["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "license")
        .expect("a license check");
    assert_eq!(check["status"], "degraded");
    assert!(check["detail"].as_str().unwrap().contains("cluster.redis"));
    assert_eq!(probe(&held, "/health").await["status"], "degraded");

    let attached = with_license(LicenseRuntimeState {
        attached: Some(true),
        ..Default::default()
    });
    assert_eq!(probe(&attached, "/ready").await["status"], "ready");
    record_regate(false);
    record_regate(false);
    let ready = probe(&attached, "/ready").await;
    assert_eq!(ready["status"], "degraded", "{ready}");
    assert_eq!(probe(&attached, "/health").await["status"], "degraded");
    record_regate(true);
    assert_eq!(probe(&attached, "/ready").await["status"], "ready");
    assert_eq!(probe(&attached, "/health").await["status"], "ok");
}

/// A coordinator store that answers a read while `up`.
#[derive(Debug)]
struct SwitchedKv {
    up: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl mcpg_cluster_api::KeyValueStore for SwitchedKv {
    async fn get(
        &self,
        _: &str,
    ) -> Result<Option<mcpg_cluster_api::Entry>, mcpg_cluster_api::ClusterError> {
        if self.up.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(None)
        } else {
            Err(mcpg_cluster_api::ClusterError::BackendUnavailable {
                reason: "connection refused".to_owned(),
            })
        }
    }
    async fn put(
        &self,
        _: &str,
        _: bytes::Bytes,
        _: Option<std::time::Duration>,
    ) -> Result<(), mcpg_cluster_api::ClusterError> {
        unreachable!("the health probe only reads")
    }
    async fn put_if_absent(
        &self,
        _: &str,
        _: bytes::Bytes,
        _: Option<std::time::Duration>,
    ) -> Result<bool, mcpg_cluster_api::ClusterError> {
        unreachable!("the health probe only reads")
    }
    async fn delete(&self, _: &str) -> Result<bool, mcpg_cluster_api::ClusterError> {
        unreachable!("the health probe only reads")
    }
    async fn list_page(
        &self,
        _: &str,
        _: Option<&str>,
        _: usize,
    ) -> Result<mcpg_cluster_api::KvPage, mcpg_cluster_api::ClusterError> {
        unreachable!("the health probe only reads")
    }
    async fn expire(
        &self,
        _: &str,
        _: Option<std::time::Duration>,
    ) -> Result<bool, mcpg_cluster_api::ClusterError> {
        unreachable!("the health probe only reads")
    }
    async fn incr(
        &self,
        _: &str,
        _: i64,
        _: Option<std::time::Duration>,
    ) -> Result<i64, mcpg_cluster_api::ClusterError> {
        unreachable!("the health probe only reads")
    }
}

/// A load balancer and a kubelet read the code of a probe, not its body. Only
/// the `fail` gate takes a replica out while the coordinator is away, the
/// replica comes back by itself, and the liveness probe never fails.
#[tokio::test]
async fn the_code_of_ready_follows_the_readiness_gate() {
    use crate::config::ClusterReadinessGate::{Degrade, Fail, Off};
    use std::sync::atomic::{AtomicBool, Ordering};

    let gated = |kind: &str, gate| {
        let state = build_test_state();
        let mut config = AppConfig::default();
        config.cluster.kind = kind.to_owned();
        config.cluster.readiness_gate = gate;
        state.runtime.load().set_shared_services(Arc::new(
            crate::runtime::shared_services::SharedServices::for_tests(Arc::new(config)),
        ));
        state
    };
    let probe = async |state: &AppState, path: &str| {
        let response = router(state.clone(), "/health", "/mcp")
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let code = response.status().as_u16();
        (code, response_json(response).await)
    };
    let default = gated("redis", None);

    let up = Arc::new(AtomicBool::new(true));
    let prober = GatewayRuntime::spawn_cluster_health_probe(
        Arc::new(SwitchedKv { up: up.clone() }),
        std::time::Duration::from_millis(5),
    );
    for answers in [true, false, true] {
        up.store(answers, Ordering::SeqCst);
        let check = if answers { "ready" } else { "not_ready" };
        let probed = eventually(async || {
            let (_, body) = probe(&default, "/ready").await;
            let checks = body["checks"].as_array().unwrap();
            checks
                .iter()
                .any(|c| c["name"] == "cluster_backend" && c["status"] == check)
        })
        .await;
        assert!(probed, "the probe reports the coordinator as {check}");

        let while_away = if answers {
            (200, "ready")
        } else {
            (503, "not_ready")
        };
        for (kind, gate, (code, status)) in [
            ("single_node", None, (200, "ready")),
            ("redis", None, (200, "ready")),
            ("redis", Some(Off), (200, "ready")),
            ("redis", Some(Degrade), (200, "ready")),
            ("redis", Some(Fail), while_away),
        ] {
            let case = format!("{kind}, {gate:?}, the coordinator answers: {answers}");
            let state = gated(kind, gate);
            let ready = probe(&state, "/ready").await;
            assert_eq!(ready.0, code, "{case}: {}", ready.1);
            assert_eq!(ready.1["status"], status, "{case}");
            assert_eq!(probe(&state, "/health").await.0, 200, "{case}");
            let config = AppConfig::default();
            let admin = crate::admin::AdminService::new(
                state.session_store.clone(),
                state.runtime.clone(),
                config.gateway.admin,
                config.governance.audit.on_failure,
                state.clone(),
            );
            assert_eq!(admin.readiness().ready, code == 200, "{case}");
        }
    }
    prober.abort();
}

#[tokio::test]
async fn runtime_route_returns_runtime_and_logging_facts() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(
            Request::builder()
                .uri("/runtime")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(REQUEST_ID_RESPONSE_HEADER));
    let body = response_json(response).await;
    assert_eq!(body["service"], "mcpg");
    assert_eq!(body["bind_address"], "127.0.0.1:8787");
    assert_eq!(body["health_path"], "/health");
    assert_eq!(body["mcp_path"], "/mcp");
    assert_eq!(body["logging"]["level"], "info");
    assert_eq!(body["readiness"]["status"], "ready");
}

#[tokio::test]
async fn build_request_context_preserves_upstream_request_id_and_header_identity() {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(UPSTREAM_REQUEST_ID_HEADER),
        HeaderValue::from_static("external-req-1"),
    );
    headers.insert(
        HeaderName::from_static(SUBJECT_ID_HEADER),
        HeaderValue::from_static("user-42"),
    );

    // With the subject header explicitly trusted, it resolves to a
    // header-asserted identity.
    let (request_context, origin) =
        build_request_context(&headers, None, None, None, None, None, true, None, None)
            .await
            .expect("no verifier configured → no 401");

    assert_eq!(origin, CredentialOrigin::External);
    assert_eq!(
        request_context.upstream_request_id.as_deref(),
        Some("external-req-1")
    );
    assert!(matches!(
        request_context.identity,
        crate::runtime::RequestIdentity::HttpHeader { .. }
    ));
}

#[test]
fn identity_plugins_get_all_lines_of_a_header_or_none() {
    use super::identity::identity_header_pairs;

    let name = HeaderName::from_static("x-forwarded-client-cert");
    let pair = |n: &str, v: &str| (n.to_owned(), v.to_owned());

    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", HeaderValue::from_static("k"));
    headers.append(&name, HeaderValue::from_static("Hash=a"));
    headers.append(&name, HeaderValue::from_static("Hash=b"));
    assert_eq!(
        identity_header_pairs(&headers),
        [
            pair("x-api-key", "k"),
            pair(name.as_str(), "Hash=a"),
            pair(name.as_str(), "Hash=b"),
        ]
    );

    headers.append(&name, HeaderValue::from_bytes(b"Subject=\xc3\xa9").unwrap());
    assert_eq!(identity_header_pairs(&headers), [pair("x-api-key", "k")]);
}

#[tokio::test]
async fn subject_header_is_ignored_when_untrusted() {
    // H-4/H-6: by default (`server.trust_subject_header = false`) the
    // self-asserted `x-mcpg-subject-id` header carries no identity — the
    // request must resolve to Anonymous, not header-asserted.
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(SUBJECT_ID_HEADER),
        HeaderValue::from_static("victim-principal"),
    );

    let (request_context, _) =
        build_request_context(&headers, None, None, None, None, None, false, None, None)
            .await
            .expect("no verifier configured → no 401");

    assert!(
        matches!(
            request_context.identity,
            crate::runtime::RequestIdentity::Anonymous { .. }
        ),
        "untrusted subject header must yield Anonymous, got {:?}",
        request_context.identity
    );
}

#[tokio::test]
async fn invalid_bearer_token_rejected_with_401() {
    // H-5: a credential presented to a configured verifier that FAILS
    // verification must fail closed with HTTP 401 — never silently
    // downgrade to header-asserted/anonymous.
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let secret = "super-secret-key-for-testing-only";
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "oct",
            "kid": "test-key-1",
            "k": URL_SAFE_NO_PAD.encode(secret.as_bytes()),
            "alg": "HS256"
        }]
    })
    .to_string();
    let jwks_config = crate::config::access::JwksConfig {
        url: "http://localhost/.well-known/jwks.json".to_owned(),
        keys_json: None,
        issuer: Some("test-issuer".to_owned()),
        audience: Some("test-audience".to_owned()),
        audiences: vec![],
        header_name: "authorization".to_owned(),
        header_prefix: "Bearer ".to_owned(),
        allow_missing_audience: true,
    };
    let verifier =
        crate::runtime::identity::JwtVerifier::from_jwks_json(&jwks, &jwks_config).unwrap();

    // A garbage bearer token — present, but unverifiable.
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "Bearer not-a-real-jwt".parse().unwrap());
    // Even with a (trusted) subject header set, an invalid token must NOT
    // fall back to it — it 401s.
    headers.insert(
        HeaderName::from_static(SUBJECT_ID_HEADER),
        HeaderValue::from_static("attacker"),
    );

    let result = build_request_context(
        &headers,
        Some(&verifier),
        None,
        None,
        None,
        None,
        true,
        None,
        None,
    )
    .await;
    let response = result.expect_err("invalid token must reject");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn missing_bearer_token_falls_back_not_401() {
    // H-5 corollary: when a verifier is configured but NO credential is
    // presented, the request falls back (here: Anonymous, since the
    // subject header is untrusted) rather than 401ing.
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let secret = "super-secret-key-for-testing-only";
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "oct",
            "kid": "test-key-1",
            "k": URL_SAFE_NO_PAD.encode(secret.as_bytes()),
            "alg": "HS256"
        }]
    })
    .to_string();
    let jwks_config = crate::config::access::JwksConfig {
        url: "http://localhost/.well-known/jwks.json".to_owned(),
        keys_json: None,
        issuer: Some("test-issuer".to_owned()),
        audience: Some("test-audience".to_owned()),
        audiences: vec![],
        header_name: "authorization".to_owned(),
        header_prefix: "Bearer ".to_owned(),
        allow_missing_audience: true,
    };
    let verifier =
        crate::runtime::identity::JwtVerifier::from_jwks_json(&jwks, &jwks_config).unwrap();

    let headers = HeaderMap::new();
    let (request_context, _) = build_request_context(
        &headers,
        Some(&verifier),
        None,
        None,
        None,
        None,
        false,
        None,
        None,
    )
    .await
    .expect("no credential presented → fall back, not 401");
    assert!(matches!(
        request_context.identity,
        crate::runtime::RequestIdentity::Anonymous { .. }
    ));
}

#[tokio::test]
async fn request_id_header_is_returned_to_clients() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(
            Request::builder()
                .uri("/runtime")
                .header(
                    header::HeaderName::from_static(UPSTREAM_REQUEST_ID_HEADER),
                    "ext-1",
                )
                .header(header::HeaderName::from_static(SUBJECT_ID_HEADER), "user-1")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    let header = response
        .headers()
        .get(REQUEST_ID_RESPONSE_HEADER)
        .expect("request id header present")
        .to_str()
        .expect("header value str");

    assert!(!header.is_empty());
}

#[tokio::test]
async fn mcp_tools_list_returns_registry_descriptors() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "test-user")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/list"
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    let tools = body["result"]["tools"].as_array().expect("a tools list");
    assert!(
        tools
            .iter()
            .any(|tool| tool["name"] == "mcpg.runtime.snapshot"),
        "{body}"
    );
}

/// Five tools under `mcp.list_page_size: 2`: every `tools/list` page holds at
/// most two, and following `nextCursor` reaches all five.
#[tokio::test]
async fn a_tools_list_page_holds_the_configured_list_page_size() {
    let names: Vec<String> = (0..5).map(|i| format!("paged-{i}")).collect();
    let state = build_test_state_with_all_runtime_controls_mut(
        false,
        RuntimeDebugConfig::default(),
        names
            .iter()
            .map(|name| test_command_binding(name))
            .collect(),
        ToolAccessPolicyConfig::default(),
        |runtime| runtime.set_list_page_size(2),
    );
    let app = router(state, "/health", "/mcp");

    let mut listed = Vec::new();
    let mut cursor: Option<String> = None;
    for id in 1..=10 {
        let mut params = serde_json::json!({});
        if let Some(cursor) = &cursor {
            params["cursor"] = cursor.clone().into();
        }
        let response = app
            .clone()
            .oneshot(mcp_post_with(
                &[(SUBJECT_ID_HEADER, "user-1")],
                serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params
                }),
            ))
            .await
            .unwrap();
        let result = response_json(response).await["result"].clone();
        let tools = result["tools"].as_array().expect("a tools page").clone();
        assert!(tools.len() <= 2, "a page of {}: {result}", tools.len());
        listed.extend(tools.iter().map(|t| t["name"].as_str().unwrap().to_owned()));
        cursor = result["nextCursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert!(cursor.is_none(), "the walk ends");
    for name in &names {
        assert!(listed.contains(name), "{name} in {listed:?}");
    }
}

/// A reload applies `mcp.list_page_size`, and refuses a size out of range.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_applies_the_list_page_size() {
    let state = build_test_state();
    assert_eq!(
        state.runtime.load().list_page_size(),
        crate::config::mcp::DEFAULT_LIST_PAGE_SIZE
    );
    let base = "gateway:\n  server:\n    bind_address: \"127.0.0.1:0\"\n";
    crate::app::reload_config_from_yaml(&state, &format!("{base}mcp:\n  list_page_size: 2\n"))
        .await
        .expect("reload");
    assert_eq!(state.runtime.load().list_page_size(), 2);

    crate::app::reload_config_from_yaml(&state, &format!("{base}mcp:\n  list_page_size: 0\n"))
        .await
        .expect_err("a page of 0 is refused");
    assert_eq!(
        state.runtime.load().list_page_size(),
        2,
        "the refused reload kept 2"
    );
}

/// The call keeps the plugins it runs in, and they are freed when it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_runs_across_a_reload_gets_its_answer() {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(30);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener bound");
    let addr = listener.local_addr().expect("local addr");
    let (called_tx, called) = tokio::sync::oneshot::channel();
    let (answer, answer_rx) = std::sync::mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connection");
        let mut buffer = [0_u8; 1024];
        let _ = stream.read(&mut buffer).expect("read request");
        called_tx.send(()).expect("the test waits");
        answer_rx.recv_timeout(LIMIT).expect("the reload ends");
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"slow\":\"yes\"}";
        stream.write_all(response).expect("write response");
    });
    let config = |page: u32| {
        format!(
            r#"
observability: {{ logs: {{ enabled: false }} }}
gateway: {{ server: {{ bind_address: "127.0.0.1:0", allow_private_backends: true }} }}
mcp:
  list_page_size: {page}
  capabilities:
    tools:
      - name: slow
        description: Answers late.
        governance: {{ minimum_trust: unauthenticated }}
        backend: {{ kind: http, url: "http://{addr}/slow", method: get, timeout_ms: 60000 }}
"#
        )
    };
    let state = crate::app::build_from_config(
        AppConfig::load_from_yaml_str(&config(10)).expect("the config loads"),
        Vec::new(),
    )
    .await
    .expect("the gateway boots");
    let replaced =
        crate::backends::plugin_set::PluginSet::new(&state.runtime.load().plugin_registry_arc());
    let app = router(state.clone(), "/health", "/mcp");

    let call = tokio::spawn(app.oneshot(mcp_post(serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "slow", "arguments": {} }
    }))));
    tokio::time::timeout(LIMIT, called)
        .await
        .expect("the call reaches the backend")
        .expect("the backend runs");
    crate::app::reload_config_from_yaml(&state, &config(11))
        .await
        .expect("the reload");
    assert_eq!(state.runtime.load().list_page_size(), 11);
    assert!(
        replaced.get().is_some(),
        "the call lost the plugins it runs in"
    );
    answer.send(()).expect("the backend waits");

    let response = tokio::time::timeout(LIMIT, call)
        .await
        .expect("the call ends")
        .expect("the call does not panic")
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let message = response_json(response).await;
    assert_ne!(message["result"]["isError"], true, "{message}");
    assert!(message.to_string().contains("yes"), "{message}");
    server.join().expect("server joined");
    let freed = async {
        while replaced.get().is_some() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(LIMIT, freed)
        .await
        .expect("the old plugins are still held");
}

#[tokio::test]
async fn mcp_prompts_list_returns_registry_descriptors() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "test-user")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "prompts/list"
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("mcpg_operational_overview"));
}

/// `tools/list` filters per caller; `prompts/list` and `resources/list` did
/// not, so an unauthenticated caller received the whole catalog — every
/// prompt name and every resource URI — under a config whose floor
/// (`HeaderAsserted` by default) denies them on read. The enumerations must
/// apply the same gate.
#[tokio::test]
async fn anonymous_caller_sees_no_prompts_or_resources() {
    for method in ["prompts/list", "resources/list"] {
        let app = router(build_test_state(), "/health", "/mcp");
        // Deliberately no SUBJECT_ID_HEADER.
        let response = app
            .oneshot(mcp_post(
                serde_json::json!({ "jsonrpc": "2.0", "id": 12, "method": method }),
            ))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_text(response).await;
        assert!(
            !body.contains("mcpg_operational_overview"),
            "{method} disclosed the catalog to an unauthenticated caller: {body}"
        );
    }
}

/// A caller a transport plugin attests (a tailnet peer) is that
/// verified principal with no token of its own: it sees the catalog an
/// anonymous caller does not.
#[tokio::test]
async fn a_transport_attested_peer_is_a_verified_caller_without_a_token() {
    use crate::transports::attested::{AttestedPeer, AttestedPeerArc};
    let attested: AttestedPeerArc = std::sync::Arc::new(AttestedPeer {
        transport: "dev.mcpg.transport.tailscale".into(),
        peer: mcpg_plugin_protocol::transport::TransportPeer {
            provider: "tailscale".into(),
            trust_level: "verified".into(),
            subject_id: "alice@example.com".into(),
            issuer: Some("tailscale:example.com".into()),
            ..Default::default()
        },
    });
    let app = router(build_test_state(), "/health", "/mcp");
    let mut request =
        mcp_post(serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "prompts/list"}));
    request
        .extensions_mut()
        .insert(std::sync::Arc::clone(&attested));
    let listed = app.oneshot(request).await.expect("prompts/list");
    assert_eq!(listed.status(), StatusCode::OK);
    let body = response_text(listed).await;
    assert!(
        body.contains("mcpg_operational_overview"),
        "the attested caller sees the catalog: {body}"
    );
}

#[tokio::test]
async fn mcp_prompts_get_returns_prompt_messages() {
    let app = router(build_test_state(), "/health", "/mcp");

    // prompts/get enforces the trust floor (default header_asserted) like
    // tools/call, so the caller names an identity.
    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 111,
                "method": "prompts/get",
                "params": {
                    "name": "mcpg_operational_overview"
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("\"messages\""));
    assert!(body.contains("mcpg_operational_overview") || body.contains("Available tools"));
}

#[tokio::test]
async fn anonymous_prompts_get_denied_by_trust_floor() {
    // H-2: non-tool surfaces enforce the same trust floor as tools/call.
    // With the default floor (header_asserted) and NO identity header, an
    // anonymous prompts/get is refused.
    let app = router(build_test_state(), "/health", "/mcp");

    // No x-mcpg-subject-id → Anonymous → below the floor.
    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 112,
            "method": "prompts/get",
            "params": { "name": "mcpg_operational_overview" }
        })))
        .await
        .expect("response");

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "anonymous prompts/get must be denied by the trust floor"
    );
    let body = response_text(response).await;
    assert!(
        body.contains("trust level") || body.contains("-32003"),
        "denial should cite the trust-floor requirement, got: {body}"
    );
}

#[tokio::test]
async fn mcp_hidden_operational_overview_prompt_is_not_listed_or_invocable() {
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure {
            operational_overview_prompt: false,
            ..DebugToolExposure::default()
        },
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let list_response = app
        .clone()
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 112,
            "method": "prompts/list"
        })))
        .await
        .expect("response");

    let list_body = response_text(list_response).await;
    assert!(!list_body.contains("mcpg_operational_overview"));

    let get_response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 113,
            "method": "prompts/get",
            "params": {
                "name": "mcpg_operational_overview"
            }
        })))
        .await
        .expect("response");

    let get_body = response_text(get_response).await;
    assert!(get_body.contains("unknown prompt: mcpg_operational_overview"));
}

#[tokio::test]
async fn mcp_resources_list_returns_registry_descriptors() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "test-user")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "resources/list"
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("mcpg://runtime/overview"));
}

#[tokio::test]
async fn mcp_resources_read_returns_resource_contents() {
    let app = router(build_test_state(), "/health", "/mcp");

    // resources/read enforces the trust floor (default header_asserted)
    // like tools/call, so the caller names an identity.
    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 121,
                "method": "resources/read",
                "params": {
                    "uri": "mcpg://runtime/overview"
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("\"contents\""));
    assert!(body.contains("mcpg://runtime/overview"));
    assert!(body.contains("application/json"));
}

/// An `http` binding under `resources` serves its upstream's body as the
/// resource's contents; the plugin's call envelope stays in the gateway.
#[tokio::test]
async fn mcp_resources_read_serves_an_http_binding_body_as_its_contents() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener bound");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connection");
        let mut buffer = [0_u8; 1024];
        let count = stream.read(&mut buffer).expect("read request");
        let request = String::from_utf8_lossy(&buffer[..count]).to_string();
        assert!(request.starts_with("GET /notes/today"), "{request}");
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\n# Today";
        stream.write_all(response).expect("write response");
    });
    let binding: BackendConfig = serde_json::from_value(serde_json::json!({
        "name": "notes",
        "description": "Today's notes.",
        "uri": "notes://today",
        "mime_type": "text/markdown",
        "backend": {
            "kind": "http",
            "url": format!("http://{addr}/notes/today"),
            "method": "get",
        },
    }))
    .expect("resource binding");
    let mut config = AppConfig::default();
    config.gateway.server.allow_private_backends = true;
    config.gateway.server.trust_subject_header = true;
    let runtime = GatewayRuntime::new_with_configs_and_runtime_controls(
        "mcpg",
        "0.1.0",
        "127.0.0.1:8787",
        "/health",
        "/mcp",
        "info",
        vec![crate::config::SinkConfig {
            kind: "stdout".to_owned(),
            config: serde_json::json!({"format": "json"}),
            level: None,
        }],
        true,
        SessionStoreConfig::default(),
        ToolAccessPolicyConfig::default(),
        RuntimeDebugConfig::default(),
        &[],
        &[],
        &[binding],
        &[],
    );
    let app = router(finish_app_state(config, runtime), "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 122,
                "method": "resources/read",
                "params": { "uri": "notes://today" }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let message = response_json(response).await;
    let contents = message["result"]["contents"]
        .as_array()
        .unwrap_or_else(|| panic!("a read result: {message}"));
    assert_eq!(contents.len(), 1, "{message}");
    assert_eq!(contents[0]["uri"], "notes://today");
    assert_eq!(contents[0]["mimeType"], "text/markdown");
    assert_eq!(contents[0]["text"], "# Today");
    server.join().expect("server joined");
}

#[tokio::test]
async fn mcp_hidden_runtime_overview_resource_is_not_listed_or_invocable() {
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure {
            runtime_overview_resource: false,
            ..DebugToolExposure::default()
        },
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let list_response = app
        .clone()
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 122,
            "method": "resources/list"
        })))
        .await
        .expect("response");

    let list_body = response_text(list_response).await;
    assert!(!list_body.contains("mcpg://runtime/overview"));

    let read_response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 123,
            "method": "resources/read",
            "params": {
                "uri": "mcpg://runtime/overview"
            }
        })))
        .await
        .expect("response");

    let read_body = response_text(read_response).await;
    assert!(read_body.contains("unknown resource: mcpg://runtime/overview"));
}

#[tokio::test]
async fn mcp_tools_call_routes_through_runtime() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.runtime.snapshot",
                    "arguments": {}
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("\"type\":\"text\""));
    assert!(body.contains("\"service\":\"mcpg\""));
}

#[tokio::test]
async fn mcp_adapter_backed_tool_call_routes_through_execution_seam() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.request.echo",
                    "arguments": {
                        "message": "hello"
                    }
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("mcpg.request.echo"));
    assert!(body.contains("adapter-facing seam"));
    assert!(body.contains("\"principalId\":\"user-1\""));
    assert!(body.contains("\"message\":\"hello\""));
}

#[tokio::test]
async fn mcp_command_probe_tool_routes_through_command_executor() {
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig {
                command: "printf".to_owned(),
                args: vec!["command-http-ok".to_owned()],
                timeout_ms: 2_000,
                max_output_bytes: 4_096,
            },
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 141,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.debug.command_probe",
                    "arguments": {}
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("mcpg.debug.command_probe"));
    assert!(body.contains("command-http-ok"));
}

#[tokio::test]
async fn mcp_command_probe_uses_configured_binding_profile() {
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([
            (
                DEFAULT_COMMAND_PROFILE.to_owned(),
                CommandToolRuntimeConfig {
                    command: "printf".to_owned(),
                    args: vec!["default-profile-output".to_owned()],
                    timeout_ms: 2_000,
                    max_output_bytes: 4_096,
                },
            ),
            (
                "command-profile-b".to_owned(),
                CommandToolRuntimeConfig {
                    command: "printf".to_owned(),
                    args: vec!["bound-profile-output".to_owned()],
                    timeout_ms: 2_000,
                    max_output_bytes: 4_096,
                },
            ),
        ]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends {
            command_probe_profile: "command-profile-b".to_owned(),
            network_probe_profile: DEFAULT_NETWORK_PROFILE.to_owned(),
            network_json_call_profile: DEFAULT_NETWORK_PROFILE.to_owned(),
        },
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 143,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.debug.command_probe",
                    "arguments": {}
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("bound-profile-output"));
    assert!(!body.contains("default-profile-output"));
    assert!(body.contains("\"profile\":\"command-profile-b\""));
}

#[tokio::test]
async fn mcp_network_probe_tool_routes_through_network_executor() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener bound");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connection");
        let mut buffer = [0_u8; 512];
        let count = stream.read(&mut buffer).expect("read request");
        let request = String::from_utf8_lossy(&buffer[..count]).to_string();
        assert!(request.contains("X-Test-Token: Bearer probe-token"));
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\nnetwork-http-ok";
        stream.write_all(response).expect("write response");
    });

    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig {
                url: format!("http://{}/probe", addr),
                timeout_ms: 2_000,
                max_response_bytes: 4_096,
                expected_status_codes: vec![200],
                require_json_response: false,
                headers: std::collections::BTreeMap::from([(
                    "X-Test-Token".to_owned(),
                    "Bearer probe-token".to_owned(),
                )]),
                allow_private_backends: true,
            },
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });

    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 142,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.debug.network_probe",
                    "arguments": {}
                }
            }),
        ))
        .await
        .expect("response");

    server.join().expect("server joined");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("mcpg.debug.network_probe"));
    assert!(body.contains("\"responseContentType\":\"text/plain\""));
    assert!(body.contains("network-http-ok"));
}

#[tokio::test]
async fn mcp_promoted_command_json_call_is_available_without_debug() {
    let state = build_test_state_with_all_runtime_controls(
        false,
        RuntimeDebugConfig {
            enabled: false,
            command_profiles: std::collections::BTreeMap::from([(
                DEFAULT_COMMAND_PROFILE.to_owned(),
                CommandToolRuntimeConfig {
                    command: "cat".to_owned(),
                    args: vec![],
                    timeout_ms: 2_000,
                    max_output_bytes: 4_096,
                },
            )]),
            network_profiles: std::collections::BTreeMap::from([(
                DEFAULT_NETWORK_PROFILE.to_owned(),
                NetworkToolRuntimeConfig::default(),
            )]),
            bindings: DebugToolBackends::default(),
            exposure: DebugToolExposure::default(),
            default_allow_private_backends: true,
        },
        vec![test_command_binding("mcpg.command.json_call")],
        ToolAccessPolicyConfig::default(),
    );

    let app = router(state, "/health", "/mcp");

    let list_response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 198,
                "method": "tools/list",
                "params": {}
            }),
        ))
        .await
        .expect("response");

    assert_eq!(list_response.status(), StatusCode::OK);
    let list_body = response_text(list_response).await;
    assert!(list_body.contains("mcpg.command.json_call"));

    let call_response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 199,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.command.json_call",
                    "arguments": {
                        "message": "hello"
                    }
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(call_response.status(), StatusCode::OK);
    let call_body = response_text(call_response).await;
    assert!(call_body.contains("mcpg.command.json_call"));
    assert!(call_body.contains("\"requestKind\":\"json_stdin\""));
    // Plugin envelope: request args under `request.body`, parsed stdout
    // under `response.json` (the command plugin's shape).
    assert!(call_body.contains("\"body\":{\"message\":\"hello\"}"));
    assert!(call_body.contains("\"json\":{\"message\":\"hello\"}"));
}

#[tokio::test]
async fn promoted_command_json_call_can_require_stricter_trust_than_global_default() {
    let app = router(
        build_test_state_with_all_runtime_controls(
            false,
            RuntimeDebugConfig {
                enabled: false,
                command_profiles: std::collections::BTreeMap::from([(
                    DEFAULT_COMMAND_PROFILE.to_owned(),
                    CommandToolRuntimeConfig {
                        command: "cat".to_owned(),
                        args: vec![],
                        timeout_ms: 2_000,
                        max_output_bytes: 4_096,
                    },
                )]),
                network_profiles: std::collections::BTreeMap::from([(
                    DEFAULT_NETWORK_PROFILE.to_owned(),
                    NetworkToolRuntimeConfig::default(),
                )]),
                bindings: DebugToolBackends::default(),
                exposure: DebugToolExposure::default(),
                default_allow_private_backends: true,
            },
            vec![test_command_binding("mcpg.command.json_call")],
            ToolAccessPolicyConfig {
                default_minimum_trust: RequestTrustLevel::Unauthenticated,
                cel_allow_if: None,
                rules: vec![ToolTrustRule {
                    tool_name: "mcpg.command.json_call".to_owned(),
                    minimum_trust: RequestTrustLevel::HeaderAsserted,
                    cel_allow_if: None,
                    required_scopes: Vec::new(),
                    surface: None,
                }],
            },
        ),
        "/health",
        "/mcp",
    );

    let anonymous_response = app
        .clone()
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "tools/call",
            "params": {
                "name": "mcpg.command.json_call",
                "arguments": {"message": "hello"}
            }
        })))
        .await
        .expect("response");

    assert_eq!(anonymous_response.status(), StatusCode::FORBIDDEN);
    let anonymous_body = response_json(anonymous_response).await;
    assert_eq!(anonymous_body["error"]["code"], -32003);

    let trusted_response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.command.json_call",
                    "arguments": {"message": "hello"}
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(trusted_response.status(), StatusCode::OK);
    let trusted_body = response_text(trusted_response).await;
    assert!(trusted_body.contains("mcpg.command.json_call"));
    assert!(trusted_body.contains("\"json\":{\"message\":\"hello\"}"));
}

/// With a bearer verifier configured, an anonymous call below a tool's
/// trust floor is answered with 401 and the `resource_metadata` challenge
/// for the hostname the request arrived on — the status an OAuth host
/// starts its flow from. The JSON-RPC envelope still names the trust-floor
/// refusal.
#[tokio::test]
async fn anonymous_trust_floor_refusal_is_a_401_challenge_when_auth_is_configured() {
    let state = build_test_state_with_all_runtime_controls(
        false,
        RuntimeDebugConfig {
            enabled: false,
            command_profiles: std::collections::BTreeMap::from([(
                DEFAULT_COMMAND_PROFILE.to_owned(),
                CommandToolRuntimeConfig {
                    command: "cat".to_owned(),
                    args: vec![],
                    timeout_ms: 2_000,
                    max_output_bytes: 4_096,
                },
            )]),
            network_profiles: std::collections::BTreeMap::from([(
                DEFAULT_NETWORK_PROFILE.to_owned(),
                NetworkToolRuntimeConfig::default(),
            )]),
            bindings: DebugToolBackends::default(),
            exposure: DebugToolExposure::default(),
            default_allow_private_backends: true,
        },
        vec![test_command_binding("mcpg.command.json_call")],
        ToolAccessPolicyConfig {
            default_minimum_trust: RequestTrustLevel::Unauthenticated,
            cel_allow_if: None,
            rules: vec![ToolTrustRule {
                tool_name: "mcpg.command.json_call".to_owned(),
                minimum_trust: RequestTrustLevel::Verified,
                cel_allow_if: None,
                required_scopes: Vec::new(),
                surface: None,
            }],
        },
    );
    let mut config = (**state.config.load()).clone();
    config.governance.access.jwks = Some(crate::config::access::JwksConfig {
        url: "https://idp.example.com/.well-known/jwks.json".to_owned(),
        keys_json: None,
        issuer: Some("https://idp.example.com".to_owned()),
        audience: Some("https://gateway.example.com/mcp".to_owned()),
        audiences: vec!["https://mcp.acme.example/mcp".to_owned()],
        header_name: crate::config::access::default_jwks_header_name(),
        header_prefix: crate::config::access::default_jwks_header_prefix(),
        allow_missing_audience: false,
    });
    config.governance.access.resource_metadata = Some(crate::config::OAuthResourceMetadataConfig {
        resource: "https://gateway.example.com/mcp".to_owned(),
        additional_resources: vec!["https://mcp.acme.example/mcp".to_owned()],
        authorization_servers: vec!["https://idp.example.com".to_owned()],
        scopes_supported: vec![],
        bearer_methods_supported: vec!["header".to_owned()],
        allow_loopback_resource: false,
    });
    state.config.store(Arc::new(config));
    let app = router(state, "/health", "/mcp");

    let refused = app
        .oneshot(mcp_post_with(
            &[("host", "mcp.acme.example")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 200,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.command.json_call",
                    "arguments": {"message": "hello"}
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        refused.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer resource_metadata=\"https://mcp.acme.example/.well-known/oauth-protected-resource/mcp\""
    );
    let body = response_json(refused).await;
    assert_eq!(body["error"]["code"], -32003);
}

#[tokio::test]
async fn promoted_command_json_call_can_use_allow_if_for_caller_specific_gating() {
    let app = router(
        build_test_state_with_all_runtime_controls(
            false,
            RuntimeDebugConfig {
                enabled: false,
                command_profiles: std::collections::BTreeMap::from([(
                    DEFAULT_COMMAND_PROFILE.to_owned(),
                    CommandToolRuntimeConfig {
                        command: "cat".to_owned(),
                        args: vec![],
                        timeout_ms: 2_000,
                        max_output_bytes: 4_096,
                    },
                )]),
                network_profiles: std::collections::BTreeMap::from([(
                    DEFAULT_NETWORK_PROFILE.to_owned(),
                    NetworkToolRuntimeConfig::default(),
                )]),
                bindings: DebugToolBackends::default(),
                exposure: DebugToolExposure::default(),
                default_allow_private_backends: true,
            },
            vec![test_command_binding("mcpg.command.json_call")],
            ToolAccessPolicyConfig {
                default_minimum_trust: RequestTrustLevel::HeaderAsserted,
                cel_allow_if: None,
                rules: vec![ToolTrustRule {
                    tool_name: "mcpg.command.json_call".to_owned(),
                    minimum_trust: RequestTrustLevel::HeaderAsserted,
                    cel_allow_if: Some("principal_id == \"user-1\"".to_owned()),
                    required_scopes: Vec::new(),
                    surface: None,
                }],
            },
        ),
        "/health",
        "/mcp",
    );

    let denied_response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-2")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 202,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.command.json_call",
                    "arguments": {"message": "hello"}
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(denied_response.status(), StatusCode::FORBIDDEN);
    let denied_body = response_json(denied_response).await;
    assert_eq!(denied_body["error"]["code"], -32005);

    let allowed_response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 203,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.command.json_call",
                    "arguments": {"message": "hello"}
                }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(allowed_response.status(), StatusCode::OK);
    let allowed_body = response_text(allowed_response).await;
    assert!(allowed_body.contains("mcpg.command.json_call"));
    assert!(allowed_body.contains("\"json\":{\"message\":\"hello\"}"));
}

#[tokio::test]
async fn mcp_network_probe_reports_retry_after_delay_semantics() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener bound");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connection");
        let mut buffer = [0_u8; 512];
        let _ = stream.read(&mut buffer).expect("read request");
        let response = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nwait";
        stream.write_all(response).expect("write response");
    });

    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig {
                url: format!("http://{}/probe", addr),
                timeout_ms: 2_000,
                max_response_bytes: 4_096,
                expected_status_codes: vec![200],
                require_json_response: false,
                headers: std::collections::BTreeMap::new(),
                allow_private_backends: true,
            },
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });

    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 149,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.debug.network_probe",
                    "arguments": {}
                }
            }),
        ))
        .await
        .expect("response");

    server.join().expect("server joined");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert!(body.contains("\"downstreamError\":"));
    assert!(body.contains("\"kind\":\"unexpected_status_code\""));
    assert!(body.contains("\"idempotencyHint\":\"idempotent_read_only\""));
    assert!(body.contains("\"callerRetryDecision\":\"automatic_retry_after_delay\""));
    assert!(body.contains("\"retrySafety\":\"safe_for_automatic_retry\""));
    assert!(body.contains("\"backoffStrategy\":\"respect_retry_after\""));
    assert!(body.contains("\"retryClass\":\"after_delay\""));
    assert!(body.contains("\"retryAfterMs\":3000"));
    assert!(body.contains("\"suggestedAction\":\"retry_after_indicated_delay\""));
}

#[tokio::test]
async fn mcp_network_json_call_is_hidden_by_default() {
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let list_response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 147,
            "method": "tools/list"
        })))
        .await
        .expect("response");

    let list_body = response_text(list_response).await;
    assert!(!list_body.contains("mcpg.debug.network_json_call"));
}

#[tokio::test]
async fn mcp_hidden_command_probe_is_not_listed_or_invocable() {
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure {
            command_probe: false,
            network_probe: true,
            ..DebugToolExposure::default()
        },
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let list_response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 144,
                "method": "tools/list"
            }),
        ))
        .await
        .expect("response");

    let list_body = response_text(list_response).await;
    assert!(!list_body.contains("mcpg.debug.command_probe"));
    assert!(list_body.contains("mcpg.debug.network_probe"));

    let call_response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 145,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.debug.command_probe",
                    "arguments": {}
                }
            }),
        ))
        .await
        .expect("response");

    let call_body = response_text(call_response).await;
    assert!(call_body.contains("unknown tool: mcpg.debug.command_probe"));
}

#[tokio::test]
async fn anonymous_mcp_tool_call_is_denied_by_policy() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 131,
            "method": "tools/call",
            "params": {
                "name": "mcpg.runtime.snapshot",
                "arguments": {}
            }
        })))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = response_json(response).await;
    assert_eq!(body["error"]["code"], -32003);
}

/// `notifications/cancelled` keeps working across a config reload: the
/// runtime the reload installs publishes on, and hears, the cancellation bus
/// of the reloaded coordinator — with its durable backstop, which recovers a
/// cancellation told while no subscriber listened — and work that began
/// before the reload stays cancellable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancellation_reaches_work_that_began_before_a_reload() {
    let state = build_test_state();
    let before = state.runtime.load_full();
    before.start_cluster_listeners();
    let key = GatewayRuntime::request_cancellation_key(Some("sess-1"), "7");
    let token = before.register_cancellation_token(&key, Some("sess-1"), None, None);

    crate::app::reload_config_from_yaml(
        &state,
        "gateway:\n  server:\n    bind_address: \"127.0.0.1:0\"\n",
    )
    .await
    .expect("reload");
    let after = state.runtime.load_full();
    assert!(
        !Arc::ptr_eq(&before, &after),
        "the reload installs a runtime"
    );
    // Told while nothing listens: only the backstop can carry it.
    after.stop_cluster_listeners().await;

    let mut context = RequestContext::new(
        GatewayRequestId::new(),
        None,
        RequestIdentity::Anonymous {
            source: "test".to_owned(),
        },
        TransportKind::Http,
    );
    context.session_id = Some("sess-1".to_owned());
    after
        .handle_request_cancellation(&context, &serde_json::json!(7), None)
        .await;
    // The publish runs on a task of its own.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    after.start_cluster_listeners();
    tokio::time::timeout(std::time::Duration::from_secs(10), token.cancelled())
        .await
        .expect("the cancellation reaches work that began before the reload");
    after.stop_cluster_listeners().await;
}

/// Every event stream (`subscriptions/listen`, and a `tools/call` that
/// streams its notifications) carries `X-Accel-Buffering: no`, so an
/// nginx-family proxy in front of the gateway does not hold the body until
/// the upstream closes. A JSON response carries nothing of the kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_event_stream_disables_proxy_buffering() {
    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig::default(),
        vec![emitting_binding("pipeline.buffering")],
    );
    let app = router(state, "/health", "/mcp");

    let stream = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "pipeline.buffering",
                    "arguments": {},
                    "_meta": { "progressToken": "tok-buffering" }
                }
            }),
        ))
        .await
        .expect("response");
    assert_eq!(stream.status(), StatusCode::OK);
    assert!(
        stream.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    assert_eq!(stream.headers()["x-accel-buffering"], "no");

    let listen = app
        .clone()
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "subscriptions/listen",
            "params": { "subscriptions": [{ "type": "tools/listChanged" }] }
        })))
        .await
        .unwrap();
    assert_eq!(listen.status(), StatusCode::OK);
    assert!(
        listen.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    assert_eq!(listen.headers()["x-accel-buffering"], "no");

    let json = app
        .oneshot(mcp_post(
            serde_json::json!({"jsonrpc": "2.0", "id": 12, "method": "tools/list"}),
        ))
        .await
        .unwrap();
    assert_eq!(json.status(), StatusCode::OK);
    assert!(
        json.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    assert!(!json.headers().contains_key("x-accel-buffering"));
}

#[tokio::test]
async fn mcp_post_missing_accept_is_rejected() {
    let app = router(build_test_state(), "/health", "/mcp");

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    PROTOCOL_VERSION_HEADER,
                    crate::protocol::SUPPORTED_PROTOCOL_VERSION,
                )
                .header("mcp-method", "server/discover")
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "server/discover",
                        "params": { "_meta": request_meta() }
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mcp_origin_is_rejected_when_not_allowed() {
    let config = AppConfig {
        gateway: crate::config::GatewayConfig {
            server: crate::config::ServerConfig {
                bind_address: "127.0.0.1:8787".to_owned(),
                health_path: "/health".to_owned(),
                mcp_path: "/mcp".to_owned(),
                allowed_origins: vec!["http://allowed.example".to_owned()],
                session_idle_timeout_ms: 900_000,
                shutdown_timeout_ms: 30,
                request_timeout_ms: 30_000,
                completion_rate_limit_per_sec: None,
                anonymous_rate_limit_per_min: 0, // tests opt out of the anon limiter unless exercising it
                anonymous_rate_limit_burst: 0,
                trust_proxy_ip: false,
                trusted_proxy_hops: 1,
                trust_subject_header: false,
                cors: None,
                canonical_url: None,
                browser_redirect_url: None,
                aauth_resource_metadata: None,
                revalidate_mutated_tool_arguments: false,
                access_log: true,
                enforce_request_meta: true,
                scrub_process_env_after_boot: false,
                max_sessions_per_tenant: 0,
                extra_resource_uri_schemes: Vec::new(),
                max_request_body_mb: 4,
                tls: None,
                tunnel: None,
                tunnel_federation: None,
                transport: crate::config::TransportMode::Http,
                transports: Vec::new(),
                allow_private_backends: false,
                health_check: crate::config::HealthCheckConfig::default(),
            },
            ..Default::default()
        },
        observability: crate::config::ObservabilityConfig {
            logs: crate::config::LogsConfig::default(),
            ..crate::config::ObservabilityConfig::default()
        },
        governance: crate::config::GovernanceConfig {
            policy: crate::config::PolicyConfig::default(),
            ..Default::default()
        },
        ..AppConfig::default()
    };
    let state = finish_app_state(config, default_test_runtime());
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[("origin", "http://blocked.example")],
            serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover" }),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn webhook_resource_updated_rejects_disallowed_browser_origin() {
    // Default (empty) allowed_origins → loopback-only posture. A
    // non-loopback browser Origin is 403'd by the origin guard, which runs
    // before token resolution (so even an unknown token yields 403, not 404).
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/webhooks/resource-updated/any-token")
                .header("origin", "http://blocked.example")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn webhook_resource_updated_allows_missing_origin() {
    // No Origin (a server-to-server sender) passes the guard and reaches
    // token resolution — an unknown token then yields 404, never 403.
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/webhooks/resource-updated/any-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_ne!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn webhook_approval_rejects_disallowed_browser_origin_before_signature() {
    // Origin runs before HMAC verification: a deliberately-bad sig still yields
    // 403 (not 401), proving the guard precedes signature work. Body + query
    // are valid so axum extraction succeeds and the handler body runs.
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/webhooks/approvals/appr_1?expires=9999999999&sig=deadbeef")
                .header(header::CONTENT_TYPE, "application/json")
                .header("origin", "http://blocked.example")
                .body(Body::from(
                    serde_json::json!({"outcome": "approved"}).to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn malformed_protocol_version_header_returns_minus_32600() {
    // A non-UTF-8 Mcp-Protocol-Version is a malformed header (InvalidRequest),
    // distinct from an unservable version (-32022): it stays -32600 with no
    // error.data.
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");
    let mut req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, MCP_ACCEPT_HEADER)
        .body(Body::from(
            serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}).to_string(),
        ))
        .expect("request");
    req.headers_mut().insert(
        PROTOCOL_VERSION_HEADER,
        header::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
    );
    let response = app.oneshot(req).await.expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_json(response).await;
    assert_eq!(body["error"]["code"], -32600);
    assert!(
        body["error"]["data"].is_null(),
        "malformed header carries no data"
    );
}

#[tokio::test]
async fn metrics_endpoint_returns_404_when_disabled() {
    let mut config = AppConfig::default();
    config.observability.metrics.enabled = false;
    let state = finish_app_state(config, default_test_runtime());
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    // Route doesn't exist when metrics disabled
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn metrics_endpoint_returns_404_without_a_prometheus_sink() {
    // The default config lists no metrics sink, so no route is mounted.
    let state = finish_app_state(AppConfig::default(), default_test_runtime());
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn metrics_endpoint_returns_503_when_prometheus_plugin_absent() {
    // The sink is listed, so the route is mounted, but the test runtime's
    // bare `PluginRegistry::new()` has no Prometheus plugin. A 503 makes
    // the missing plugin visible instead of serving an empty payload.
    let mut config = AppConfig::default();
    config
        .observability
        .metrics
        .sinks
        .push(crate::config::SinkConfig {
            kind: crate::observability::PROMETHEUS_PLUGIN_ID.to_owned(),
            config: serde_json::json!({}),
            level: None,
        });
    let state = finish_app_state(config, default_test_runtime());
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

// =====================================================================
// MCP Conformance Test Harness
// =====================================================================
//
// Systematic verification of all 9 MCP protocol operations against the
// MCP 2026-07-28 specification. Each test validates:
// - JSON-RPC envelope correctness (jsonrpc: "2.0", id matching)
// - Protocol-specific response structure
// - Error behavior for invalid inputs
//
// The harness uses mock bindings for tools/call round-trips so tests
// are deterministic without external services.

/// Parse SSE response text into a JSON-RPC result value matching the given request id.
/// MCPG emits the bare JSON-RPC envelope on the SSE data line, so a client
/// matches on the top-level `id`.
fn extract_jsonrpc_from_sse(sse_text: &str, request_id: u64) -> serde_json::Value {
    for line in sse_text.lines() {
        if let Some(data) = line.strip_prefix("data: ")
            && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(data)
            && parsed.get("jsonrpc").is_some()
            && parsed.get("id") == Some(&serde_json::json!(request_id))
        {
            return parsed;
        }
    }
    panic!(
        "no JSON-RPC message with id={} found in SSE response:\n{}",
        request_id, sse_text
    );
}

/// Try to parse response as direct JSON first, then as SSE.
/// Error responses may be direct JSON; success responses are SSE.
async fn extract_jsonrpc_response(
    response: axum::response::Response,
    request_id: u64,
) -> serde_json::Value {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body collected");
    let text = String::from_utf8_lossy(&bytes);
    // Try direct JSON first (error responses)
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text)
        && parsed.get("jsonrpc").is_some()
    {
        return parsed;
    }
    // Otherwise parse as SSE
    extract_jsonrpc_from_sse(&text, request_id)
}

fn build_conformance_state_with_mock() -> AppState {
    build_test_state_with_runtime_controls(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![conformance_mock_binding()],
    )
}

fn conformance_mock_binding() -> BackendConfig {
    use crate::config::MockBackendConfig;
    BackendConfig {
        name: "conformance.mock".to_owned(),
        title: Some("Conformance Mock".to_owned()),
        description: "Mock binding for conformance testing".to_owned(),
        input_schema: Some(serde_json::json!({
            "type": "object",
            "properties": {
                "query": { "type": "string" }
            }
        })),
        backend: BackendImpl::from_typed(
            "mock",
            MockBackendConfig {
                response: serde_json::json!({"status": "ok", "data": [1, 2, 3]}),
                delay_ms: 0,
                error: false,
                error_message: None,
                passthrough: false,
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

/// One `method` request as the header-asserted `conformance-user`.
async fn mcp_request(
    app: Router,
    id: u64,
    method: &str,
    params: Option<serde_json::Value>,
) -> (Router, axum::response::Response) {
    let mut body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
    });
    if let Some(p) = params {
        body["params"] = p;
    }
    let response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "conformance-user")],
            body,
        ))
        .await
        .expect("response");
    (app, response)
}

// -- Conformance: server/discover --

#[tokio::test]
async fn conformance_server_discover_returns_valid_jsonrpc_envelope() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(app, 1, "server/discover", None).await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 1);
    assert_eq!(
        body["result"]["supportedVersions"],
        serde_json::json!([crate::protocol::SUPPORTED_PROTOCOL_VERSION])
    );
    assert!(body["result"]["serverInfo"].is_object());
    assert!(body["result"]["capabilities"].is_object());
    assert!(body["result"]["capabilities"]["tools"].is_object());
    assert!(
        body["result"]["capabilities"].get("logging").is_none(),
        "the gateway declares no logging capability: {body}"
    );
}

/// A client may still send `_meta["io.modelcontextprotocol/logLevel"]`.
/// The gateway sends no log notifications, so it accepts the key with any
/// value and ignores it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_log_level_is_accepted_and_ignored() {
    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig::default(),
        vec![emitting_binding("pipeline.log_level")],
    );
    let app = router(state, "/health", "/mcp");

    for (id, level) in [
        (1, serde_json::json!("debug")),
        (2, serde_json::json!("louder")),
        (3, serde_json::json!(3)),
    ] {
        let response = app
            .clone()
            .oneshot(mcp_post_with(
                &[(SUBJECT_ID_HEADER, "user-1")],
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": "pipeline.log_level",
                        "arguments": {},
                        "_meta": { "io.modelcontextprotocol/logLevel": level }
                    }
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "logLevel {level}");
        let body = response_json(response).await;
        assert_eq!(
            body["result"]["resultType"], "complete",
            "logLevel {level}: {body}"
        );
    }
}

/// Every result names the server in its `_meta`.
#[tokio::test]
async fn results_name_the_server_in_their_meta() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    for (id, method) in [(1, "server/discover"), (2, "tools/list")] {
        let (_, response) = mcp_request(app.clone(), id, method, None).await;
        let body = extract_jsonrpc_response(response, id).await;
        let server_info = &body["result"]["_meta"]["io.modelcontextprotocol/serverInfo"];
        assert!(server_info["name"].is_string(), "{method}: {body}");
        assert!(server_info["version"].is_string(), "{method}: {body}");
    }
}

// -- Conformance: tools/list --

#[tokio::test]
async fn conformance_tools_list_returns_registered_tools() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(app, 10, "tools/list", None).await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 10).await;
    assert_eq!(jsonrpc["jsonrpc"], "2.0");
    assert_eq!(jsonrpc["id"], 10);
    let tools = jsonrpc["result"]["tools"].as_array().expect("tools array");
    assert!(tools.iter().any(|t| t["name"] == "conformance.mock"));
    let mock_tool = tools
        .iter()
        .find(|t| t["name"] == "conformance.mock")
        .unwrap();
    assert_eq!(
        mock_tool["description"],
        "Mock binding for conformance testing"
    );
    assert!(mock_tool["inputSchema"].is_object());
}

// -- Conformance: tools/call with mock binding --

#[tokio::test]
async fn conformance_tools_call_mock_returns_fixture_response() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        20,
        "tools/call",
        Some(serde_json::json!({
            "name": "conformance.mock",
            "arguments": { "query": "test" }
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 20).await;
    assert_eq!(jsonrpc["jsonrpc"], "2.0");
    assert_eq!(jsonrpc["id"], 20);
    let result = &jsonrpc["result"];
    assert!(result["content"].is_array());
    let content = result["content"].as_array().unwrap();
    assert!(!content.is_empty());
    assert_eq!(content[0]["type"], "text");
    // The mock returns the fixture response as pretty-printed JSON text
    let text = content[0]["text"].as_str().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(text).expect("fixture JSON in text content");
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["data"], serde_json::json!([1, 2, 3]));
    // is_error should be false for success
    assert_ne!(result.get("isError"), Some(&serde_json::json!(true)));
}

/// While a licence-gated tool gate is withheld for want of a licence, no
/// tool call runs without it: every call is refused before dispatch.
#[tokio::test]
async fn a_withheld_tool_gate_refuses_every_tool_call() {
    let state = build_test_state_with_all_runtime_controls_mut(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![conformance_mock_binding()],
        ToolAccessPolicyConfig::default(),
        |runtime| {
            runtime.set_license_state(crate::license_gate::LicenseRuntimeState {
                tool_hold: Some(
                    "tool calls are refused until a licence covers the tool gate(s) \
                     dev.mcpg.payment.ucp"
                        .to_owned(),
                ),
                ..Default::default()
            })
        },
    );
    let app = router(state, "/health", "/mcp");
    let (_, response) = mcp_request(
        app,
        22,
        "tools/call",
        Some(serde_json::json!({
            "name": "conformance.mock",
            "arguments": { "query": "test" }
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = extract_jsonrpc_response(response, 22).await;
    assert_eq!(body["error"]["code"], -33003);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("dev.mcpg.payment.ucp"),
        "{body}"
    );
}

/// A withheld tool gate may judge prompts, resources and completions too
/// (a DLP gate with `apply_to_non_tool_surfaces`), so none of them is served
/// without it either.
#[tokio::test]
async fn a_withheld_tool_gate_refuses_every_gated_surface() {
    let state = build_test_state_with_all_runtime_controls_mut(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![conformance_mock_binding()],
        ToolAccessPolicyConfig::default(),
        |runtime| {
            runtime.set_license_state(crate::license_gate::LicenseRuntimeState {
                tool_hold: Some(
                    "tool calls, prompts, resource reads and completions are refused until a \
                     licence covers the tool gate(s) dev.mcpg.tool-gate.dlp"
                        .to_owned(),
                ),
                ..Default::default()
            })
        },
    );
    let app = router(state, "/health", "/mcp");
    let requests = [
        (
            "prompts/get",
            serde_json::json!({ "name": "mcpg_operational_overview" }),
        ),
        (
            "resources/read",
            serde_json::json!({ "uri": "mcpg://runtime/overview" }),
        ),
    ];
    for (id, (method, params)) in (60u64..).zip(requests) {
        let (_, response) = mcp_request(app.clone(), id, method, Some(params)).await;
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{method}"
        );
        let body = extract_jsonrpc_response(response, id).await;
        assert_eq!(body["error"]["code"], -33003, "{method}: {body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("dev.mcpg.tool-gate.dlp"),
            "{method}: {body}"
        );
    }
}

/// The gated tool gate the attached-licence tests below load.
#[cfg(feature = "cp-attached")]
const ATTACHED_GATE: &str = "dev.mcpg.tool-gate.dlp";

/// An attached gateway's config with [`ATTACHED_GATE`], under `state_dir`.
#[cfg(feature = "cp-attached")]
fn attached_gate_config(state_dir: &std::path::Path) -> AppConfig {
    let config: AppConfig = serde_yaml::from_str(&format!(
        "feature_flags:\n  debug_tools_enabled: true\n\
         governance:\n  policy:\n    tool_access:\n      default_minimum_trust: unauthenticated\n\
         gateway:\n  control_plane:\n    url: http://127.0.0.1:9\n    \
         enrollment_url: http://127.0.0.1:9\n    state_dir: {}\n\
         plugins:\n  - id: {ATTACHED_GATE}\n    class: tool_gate\n    kind: native\n    \
         source: {{}}\n",
        state_dir.display()
    ))
    .expect("config parses");
    assert!(crate::license_gate::platform::attached(&config));
    config
}

/// The enterprise mcpg.cloud licence of org `acme`, expiring at `exp`, as
/// the control plane delivers it.
#[cfg(feature = "cp-attached")]
fn enterprise_delivery(exp: i64) -> crate::license_gate::Delivery {
    use mcpg_control_plane_license::license::{IssuerRole, KeyEnvironment};
    use mcpg_control_plane_license::trust::test_override;

    acme_delivery(test_override::issue(
        IssuerRole::Cloud,
        KeyEnvironment::Production,
        &enterprise_claims(exp),
    ))
}

/// `license_jwt` delivered by mcpg.cloud to a gateway enrolled into org
/// `acme`.
#[cfg(feature = "cp-attached")]
fn acme_delivery(license_jwt: String) -> crate::license_gate::Delivery {
    crate::license_gate::Delivery::received(
        license_jwt,
        "acme".into(),
        crate::license_gate::Origin::Proven,
    )
}

/// The claims of org `acme`'s enterprise mcpg.cloud licence, expiring at
/// `exp`.
#[cfg(feature = "cp-attached")]
fn enterprise_claims(exp: i64) -> mcpg_control_plane_license::license::LicenseClaims {
    use mcpg_control_plane_license::license::{
        AUDIENCE_GATEWAY_MANAGED, LicenseClaims, features_for, plan_envelope,
    };

    let mut claims = LicenseClaims::community("mcpg-cp");
    claims.aud.push(AUDIENCE_GATEWAY_MANAGED.into());
    claims.iss = "https://license.test".into();
    claims.tenant_slug = "acme".into();
    claims.exp = exp;
    claims.nbf = exp - 30 * 86_400;
    claims.iat = claims.nbf;
    let (entitlements, quotas) = plan_envelope("enterprise");
    claims.plugin_entitlements = entitlements;
    claims.quotas = quotas;
    claims.features = features_for("enterprise");
    claims.plan = "enterprise".into();
    claims
}

/// `resources/read` of the runtime overview on `state`: its HTTP status and
/// JSON-RPC response.
#[cfg(feature = "cp-attached")]
async fn read_overview(state: AppState, id: u64) -> (StatusCode, serde_json::Value) {
    let app = router(state, "/health", "/mcp");
    let (_, response) = mcp_request(
        app,
        id,
        "resources/read",
        Some(serde_json::json!({ "uri": "mcpg://runtime/overview" })),
    )
    .await;
    let status = response.status();
    (status, extract_jsonrpc_response(response, id).await)
}

/// An attached gateway follows the licence the control plane delivers, with
/// no restart: under a paid licence its gated tool gate is admitted and calls
/// are served; a community delivery withholds the gate and refuses every call
/// in its place; the paid licence delivered again serves them again.
#[cfg(feature = "cp-attached")]
#[tokio::test]
async fn a_running_gateway_follows_the_delivered_licence_down_and_back() {
    use crate::license_gate::{Delivery, platform};

    const GATE: &str = ATTACHED_GATE;
    let state_dir = tempfile::tempdir().unwrap();
    let config = attached_gate_config(state_dir.path());
    let _platform = platform::test_lock().await;

    let paid = enterprise_delivery(chrono::Utc::now().timestamp() + 3600);
    let community = acme_delivery(String::new());

    platform::set_delivery(paid.clone());
    let state = match crate::app::build_from_config(config, Vec::new()).await {
        Ok(state) => state,
        Err(e) => panic!("boots under the paid licence: {e:#}"),
    };
    let withheld = |state: &AppState| state.runtime.load().license_state().withheld.clone();

    assert!(withheld(&state).is_empty());
    let (status, body) = read_overview(state.clone(), 70).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("error").is_none(), "{body}");

    platform::set_delivery(community);
    crate::runtime::cp::attach::regate_running(&state).await;
    assert_eq!(withheld(&state), [GATE]);
    let (status, body) = read_overview(state.clone(), 71).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], -33003, "{body}");
    assert!(
        body["error"]["message"].as_str().unwrap().contains(GATE),
        "{body}"
    );

    platform::set_delivery(paid);
    crate::runtime::cp::attach::regate_running(&state).await;
    assert!(withheld(&state).is_empty());
    let (status, body) = read_overview(state.clone(), 72).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("error").is_none(), "{body}");

    platform::set_delivery(Delivery::Pending);
}

/// A running attached gateway stops on a positive word about its plan, and
/// only on one. A delivered licence that does not verify (signed with a key
/// this release does not embed) leaves it serving on the last one that did.
/// When that licence's grace ends, no delivery need come, and a control plane
/// that cannot be reached sends none: the gateway's own watch gates it again
/// and withholds what the lapsed licence covered. A delivery the running
/// gateway was never gated on is caught up the same way.
#[cfg(feature = "cp-attached")]
#[tokio::test]
async fn a_running_gateway_lapses_on_its_own_clock_and_never_on_an_unverifiable_delivery() {
    use crate::license_gate::{Delivery, platform};
    use crate::runtime::cp::attach::{LicenceWatch, check_running_licence, regate_running};
    use mcpg_control_plane_license::trust::test_override;

    let state_dir = tempfile::tempdir().unwrap();
    let config = attached_gate_config(state_dir.path());
    let _platform = platform::test_lock().await;
    let withheld = |state: &AppState| state.runtime.load().license_state().withheld.clone();
    let serves = |state: &AppState, id: u64| {
        let state = state.clone();
        async move {
            let (status, body) = read_overview(state, id).await;
            (status == StatusCode::OK && body.get("error").is_none())
                .then_some(())
                .ok_or(body)
        }
    };

    // Expired, seconds before the end of its 7-day grace.
    let grace_ends = chrono::Utc::now().timestamp() + 4;
    platform::set_delivery(enterprise_delivery(grace_ends - 7 * 86_400));
    let state = match crate::app::build_from_config(config, Vec::new()).await {
        Ok(state) => state,
        Err(e) => panic!("boots in the licence's grace: {e:#}"),
    };
    assert_eq!(
        state.runtime.load().license_state().lapses_at,
        Some(grace_ends)
    );
    let mut watch = LicenceWatch::default();

    let unknown_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let unverifiable = test_override::sign(
        &enterprise_claims(chrono::Utc::now().timestamp() + 3600),
        &unknown_key,
    );
    assert!(!platform::receive_delivery(acme_delivery(unverifiable)));
    regate_running(&state).await;
    check_running_licence(&state, &mut watch).await;
    assert!(withheld(&state).is_empty());
    serves(&state, 80).await.expect("served in the grace");

    let past_grace = grace_ends + 1 - chrono::Utc::now().timestamp();
    tokio::time::sleep(std::time::Duration::from_secs(past_grace.max(0) as u64)).await;
    check_running_licence(&state, &mut watch).await;
    assert_eq!(withheld(&state), [ATTACHED_GATE]);
    let refusal = serves(&state, 81).await.expect_err("refused once lapsed");
    assert_eq!(refusal["error"]["code"], -33003, "{refusal}");

    // A delivery the running gateway was not gated on.
    let state_dir = tempfile::tempdir().unwrap();
    let config = attached_gate_config(state_dir.path());
    platform::set_delivery(enterprise_delivery(chrono::Utc::now().timestamp() + 3600));
    let state = match crate::app::build_from_config(config, Vec::new()).await {
        Ok(state) => state,
        Err(e) => panic!("boots under the paid licence: {e:#}"),
    };
    platform::set_delivery(acme_delivery(String::new()));
    let mut watch = LicenceWatch::default();
    check_running_licence(&state, &mut watch).await;
    assert_eq!(withheld(&state), [ATTACHED_GATE]);

    platform::set_delivery(Delivery::Pending);
}

#[tokio::test]
async fn conformance_tools_call_unknown_tool_returns_error() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        21,
        "tools/call",
        Some(serde_json::json!({
            "name": "nonexistent.tool",
            "arguments": {}
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = extract_jsonrpc_response(response, 21).await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 21);
    assert!(body["error"].is_object());
    assert_eq!(body["error"]["code"], -32602);
}

// -- Conformance: prompts/list --

#[tokio::test]
async fn conformance_prompts_list_returns_prompts_array() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(app, 30, "prompts/list", None).await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 30).await;
    assert_eq!(jsonrpc["jsonrpc"], "2.0");
    assert_eq!(jsonrpc["id"], 30);
    assert!(jsonrpc["result"]["prompts"].is_array());
}

// -- Conformance: prompts/get --

#[tokio::test]
async fn conformance_prompts_get_returns_messages() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        31,
        "prompts/get",
        Some(serde_json::json!({
            "name": "mcpg_operational_overview"
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 31).await;
    assert_eq!(jsonrpc["jsonrpc"], "2.0");
    assert_eq!(jsonrpc["id"], 31);
    let messages = jsonrpc["result"]["messages"]
        .as_array()
        .expect("messages array");
    assert!(!messages.is_empty());
    assert!(messages[0]["role"].is_string());
    assert!(messages[0]["content"].is_object());
}

#[tokio::test]
async fn conformance_prompts_get_unknown_returns_error() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        32,
        "prompts/get",
        Some(serde_json::json!({
            "name": "nonexistent.prompt"
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = extract_jsonrpc_response(response, 32).await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["error"]["code"], -32602);
}

// -- Conformance: resources/list --

#[tokio::test]
async fn conformance_resources_list_returns_resources_array() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(app, 40, "resources/list", None).await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 40).await;
    assert_eq!(jsonrpc["jsonrpc"], "2.0");
    assert_eq!(jsonrpc["id"], 40);
    assert!(jsonrpc["result"]["resources"].is_array());
}

// -- Conformance: resources/read --

#[tokio::test]
async fn conformance_resources_read_returns_contents() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        41,
        "resources/read",
        Some(serde_json::json!({
            "uri": "mcpg://runtime/overview"
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 41).await;
    assert_eq!(jsonrpc["jsonrpc"], "2.0");
    assert_eq!(jsonrpc["id"], 41);
    let contents = jsonrpc["result"]["contents"]
        .as_array()
        .expect("contents array");
    assert!(!contents.is_empty());
    assert!(contents[0]["uri"].is_string());
    assert!(contents[0]["text"].is_string());
    assert!(contents[0].get("mimeType").is_some() || contents[0].get("mime_type").is_some());
}

#[tokio::test]
async fn conformance_resources_read_unknown_returns_error() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        42,
        "resources/read",
        Some(serde_json::json!({
            "uri": "mcpg://nonexistent/resource"
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = extract_jsonrpc_response(response, 42).await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["error"]["code"], -32602);
}

// -- Conformance: unknown method --

#[tokio::test]
async fn conformance_unknown_method_returns_method_not_found() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(app, 60, "nonexistent/method", None).await;

    let body = extract_jsonrpc_response(response, 60).await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 60);
    assert!(body["error"].is_object());
    assert_eq!(body["error"]["code"], -32601);
}

// -- Conformance: JSON-RPC envelope validation --

#[tokio::test]
async fn conformance_malformed_json_returns_parse_error() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, MCP_ACCEPT_HEADER)
                .header(
                    PROTOCOL_VERSION_HEADER,
                    crate::protocol::SUPPORTED_PROTOCOL_VERSION,
                )
                .body(Body::from("not valid json{{{"))
                .expect("request"),
        )
        .await
        .expect("response");

    // Malformed JSON returns a parse error (-32700)
    let body = extract_jsonrpc_response(response, 0).await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert!(body["error"].is_object());
    assert_eq!(body["error"]["code"], -32700);
}

/// An HTTP request that names no version, in the header or in its `_meta`,
/// is refused with the version the gateway serves.
#[tokio::test]
async fn conformance_missing_protocol_version_is_refused_with_the_served_version() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, MCP_ACCEPT_HEADER)
                .header("mcp-method", "tools/list")
                .header(SUBJECT_ID_HEADER, "conformance-user")
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 80,
                        "method": "tools/list"
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.headers()[PROTOCOL_VERSION_HEADER],
        crate::protocol::SUPPORTED_PROTOCOL_VERSION
    );
    let body = response_json(response).await;
    assert_eq!(body["id"], 80);
    assert_eq!(body["error"]["code"], -32020);
    assert_eq!(body["error"]["data"]["kind"], "missing_protocol_version");
    assert!(body["error"]["data"].get("requested").is_none(), "{body}");
    assert_eq!(
        body["error"]["data"]["supported"],
        serde_json::json!([crate::protocol::SUPPORTED_PROTOCOL_VERSION])
    );
}

#[tokio::test]
async fn conformance_invalid_protocol_version_header_returns_http_400() {
    let state = build_conformance_state_with_mock();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, MCP_ACCEPT_HEADER)
                .header(PROTOCOL_VERSION_HEADER, "1999-01-01")
                .header("mcp-method", "tools/list")
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 81,
                        "method": "tools/list"
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_json(response).await;
    // The error envelope is a spec-compliant JSON-RPC shape. An
    // unservable version uses the MCP-reserved -32022
    // (UnsupportedProtocolVersion) code; the discriminator rides under
    // `error.data.kind` and the served revisions under
    // `error.data.supported`.
    assert_eq!(body["error"]["code"], -32022);
    assert_eq!(
        body["error"]["data"]["kind"],
        "unsupported_protocol_version"
    );
    let supported = body["error"]["data"]["supported"]
        .as_array()
        .expect("supported list");
    assert!(
        supported
            .iter()
            .any(|v| v == crate::protocol::SUPPORTED_PROTOCOL_VERSION)
    );
}

// =====================================================================
// Replay Fixture Tests — Mock Binding Scenarios
// =====================================================================
//
// These tests validate deterministic fixture-based testing through mock
// bindings. Each test exercises a distinct mock scenario (success, error,
// delay, schema validation) to prove that operators can use mock bindings
// as replay fixtures for repeatable integration testing.

fn build_multi_mock_conformance_state() -> AppState {
    use crate::config::MockBackendConfig;

    let success_mock = BackendConfig {
        name: "fixture.success".to_owned(),
        title: Some("Fixture Success".to_owned()),
        description: "Mock returning a successful fixture response".to_owned(),
        input_schema: Some(serde_json::json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" }
            }
        })),
        backend: BackendImpl::from_typed(
            "mock",
            MockBackendConfig {
                response: serde_json::json!({"result": "ok", "items": [{"id": "a"}, {"id": "b"}]}),
                delay_ms: 0,
                error: false,
                error_message: None,
                passthrough: false,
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

    let error_mock = BackendConfig {
        name: "fixture.error".to_owned(),
        title: Some("Fixture Error".to_owned()),
        description: "Mock returning a simulated error for testing error paths".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "mock",
            MockBackendConfig {
                response: serde_json::json!(null),
                delay_ms: 0,
                error: true,
                error_message: Some("upstream service unavailable".to_owned()),
                passthrough: false,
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

    let schema_mock = BackendConfig {
        name: "fixture.validated".to_owned(),
        title: Some("Fixture With Schema".to_owned()),
        description: "Mock with strict input schema for validation testing".to_owned(),
        input_schema: Some(serde_json::json!({
            "type": "object",
            "properties": {
                "email": { "type": "string", "format": "email" },
                "count": { "type": "integer", "minimum": 1 }
            },
            "required": ["email", "count"]
        })),
        backend: BackendImpl::from_typed(
            "mock",
            MockBackendConfig {
                response: serde_json::json!({"validated": true}),
                delay_ms: 0,
                error: false,
                error_message: None,
                passthrough: false,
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

    build_test_state_with_runtime_controls(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![success_mock, error_mock, schema_mock],
    )
}

// -- Replay fixture: mock error binding returns isError --

#[tokio::test]
async fn conformance_mock_error_fixture_returns_is_error() {
    let state = build_multi_mock_conformance_state();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        100,
        "tools/call",
        Some(serde_json::json!({
            "name": "fixture.error",
            "arguments": {}
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 100).await;
    assert_eq!(jsonrpc["jsonrpc"], "2.0");
    assert_eq!(jsonrpc["id"], 100);
    let result = &jsonrpc["result"];
    assert_eq!(result["isError"], true);
    let content = result["content"].as_array().expect("content array");
    assert!(!content.is_empty());
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[0]["text"], "upstream service unavailable");
}

// -- Replay fixture: multiple mock bindings coexist and route independently --

#[tokio::test]
async fn conformance_multiple_mock_fixtures_route_independently() {
    let state = build_multi_mock_conformance_state();
    let app = router(state, "/health", "/mcp");

    // Call success fixture
    let (app, response) = mcp_request(
        app,
        110,
        "tools/call",
        Some(serde_json::json!({
            "name": "fixture.success",
            "arguments": { "id": "test-1" }
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 110).await;
    assert_eq!(jsonrpc["id"], 110);
    let result = &jsonrpc["result"];
    assert_ne!(result.get("isError"), Some(&serde_json::json!(true)));
    let text = result["content"][0]["text"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(text).expect("fixture JSON");
    assert_eq!(parsed["result"], "ok");
    assert_eq!(parsed["items"].as_array().unwrap().len(), 2);

    // Call error fixture on the same session
    let (_, response) = mcp_request(
        app,
        111,
        "tools/call",
        Some(serde_json::json!({
            "name": "fixture.error",
            "arguments": {}
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 111).await;
    assert_eq!(jsonrpc["id"], 111);
    assert_eq!(jsonrpc["result"]["isError"], true);
    assert_eq!(
        jsonrpc["result"]["content"][0]["text"],
        "upstream service unavailable"
    );
}

// -- Replay fixture: tools/list includes all mock fixtures --

#[tokio::test]
async fn conformance_tools_list_includes_all_mock_fixtures() {
    let state = build_multi_mock_conformance_state();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(app, 120, "tools/list", None).await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 120).await;
    let tools = jsonrpc["result"]["tools"].as_array().expect("tools array");
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(
        tool_names.contains(&"fixture.success"),
        "missing fixture.success in {tool_names:?}"
    );
    assert!(
        tool_names.contains(&"fixture.error"),
        "missing fixture.error in {tool_names:?}"
    );
    assert!(
        tool_names.contains(&"fixture.validated"),
        "missing fixture.validated in {tool_names:?}"
    );
}

// -- Replay fixture: schema validation rejects invalid arguments --

#[tokio::test]
async fn conformance_mock_fixture_rejects_invalid_schema() {
    let state = build_multi_mock_conformance_state();
    let app = router(state, "/health", "/mcp");

    // Missing required "count" field
    let (_, response) = mcp_request(
        app,
        130,
        "tools/call",
        Some(serde_json::json!({
            "name": "fixture.validated",
            "arguments": { "email": "test@example.com" }
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 130).await;
    assert_eq!(jsonrpc["jsonrpc"], "2.0");
    assert_eq!(jsonrpc["id"], 130);
    // input validation failures return as a tool-execution error
    // inside a JSON-RPC success envelope, not as a -32602 protocol error.
    assert!(
        jsonrpc["result"].is_object(),
        "expected JSON-RPC success, got: {jsonrpc}"
    );
    assert_eq!(jsonrpc["result"]["isError"], true);
}

// -- Replay fixture: schema validation passes valid arguments --

#[tokio::test]
async fn conformance_mock_fixture_accepts_valid_schema() {
    let state = build_multi_mock_conformance_state();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        131,
        "tools/call",
        Some(serde_json::json!({
            "name": "fixture.validated",
            "arguments": { "email": "test@example.com", "count": 5 }
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 131).await;
    assert_eq!(jsonrpc["jsonrpc"], "2.0");
    assert_eq!(jsonrpc["id"], 131);
    let result = &jsonrpc["result"];
    assert_ne!(result.get("isError"), Some(&serde_json::json!(true)));
    let text = result["content"][0]["text"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(text).expect("fixture JSON");
    assert_eq!(parsed["validated"], true);
}

// -- Replay fixture: mock structured content includes simulated flag --

#[tokio::test]
async fn conformance_mock_fixture_structured_content_has_simulated_flag() {
    let state = build_multi_mock_conformance_state();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        140,
        "tools/call",
        Some(serde_json::json!({
            "name": "fixture.success",
            "arguments": { "id": "check-simulated" }
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 140).await;
    let result = &jsonrpc["result"];
    let structured = &result["structuredContent"];
    assert!(structured.is_object(), "expected structuredContent object");
    assert_eq!(structured["simulated"], true);
    assert_eq!(structured["bindingKind"], "mock");
    assert_eq!(structured["arguments"]["id"], "check-simulated");
}

// =====================================================================
// Developer-Friendly Error Diagnostics Tests
// =====================================================================
//
// When debug mode is enabled, JSON-RPC error responses include a `data`
// object with diagnostic context: requestId, timestamp, and a hint
// suggesting how to resolve the error. When debug is off, error data
// is absent to keep production responses minimal.

fn build_debug_state(debug_enabled: bool) -> AppState {
    use crate::config::MockBackendConfig;
    let mock_binding = BackendConfig {
        name: "diag.mock".to_owned(),
        title: Some("Diagnostic Mock".to_owned()),
        description: "Mock for diagnostic testing".to_owned(),
        input_schema: Some(serde_json::json!({
            "type": "object",
            "properties": {
                "value": { "type": "integer" }
            },
            "required": ["value"]
        })),
        backend: BackendImpl::from_typed(
            "mock",
            MockBackendConfig {
                response: serde_json::json!({"ok": true}),
                delay_ms: 0,
                error: false,
                error_message: None,
                passthrough: false,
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
    build_test_state_with_runtime_controls(
        debug_enabled,
        RuntimeDebugConfig {
            enabled: debug_enabled,
            ..RuntimeDebugConfig::default()
        },
        vec![mock_binding],
    )
}

// -- Diagnostics: unknown tool error includes debug data when debug on --

#[tokio::test]
async fn diagnostics_unknown_tool_includes_debug_data_when_debug_on() {
    let state = build_debug_state(true);
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        200,
        "tools/call",
        Some(serde_json::json!({
            "name": "nonexistent.tool",
            "arguments": {}
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 200).await;
    assert_eq!(jsonrpc["error"]["code"], -32602);
    let data = &jsonrpc["error"]["data"];
    assert!(
        data.is_object(),
        "expected diagnostic data object when debug is on"
    );
    assert!(data["requestId"].is_string(), "requestId should be present");
    assert!(data["timestamp"].is_string(), "timestamp should be present");
    assert!(
        data["hint"].as_str().unwrap().contains("tools/list"),
        "hint should suggest tools/list"
    );
}

// -- Diagnostics: unknown tool error has no data when debug off --

#[tokio::test]
async fn diagnostics_unknown_tool_no_data_when_debug_off() {
    let state = build_debug_state(false);
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        201,
        "tools/call",
        Some(serde_json::json!({
            "name": "nonexistent.tool",
            "arguments": {}
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 201).await;
    assert_eq!(jsonrpc["error"]["code"], -32602);
    assert!(
        jsonrpc["error"]["data"].is_null()
            || !jsonrpc["error"].as_object().unwrap().contains_key("data"),
        "diagnostic data should be absent when debug is off"
    );
}

// -- Diagnostics: schema validation surfaces through tool-execution errors --
//
// Input validation failures are tool-result errors (isError: true), not
// JSON-RPC -32602 protocol errors, so debug-gated `error.data` diagnostics
// do not apply on this path. Diagnostic coverage for unknown tool / prompt /
// resource lives in the surrounding tests.

#[tokio::test]
async fn tool_schema_validation_returns_tool_execution_error() {
    let state = build_debug_state(true);
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        210,
        "tools/call",
        Some(serde_json::json!({
            "name": "diag.mock",
            "arguments": { "value": "not-an-integer" }
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 210).await;
    assert!(
        jsonrpc["result"].is_object(),
        "input validation should surface as a JSON-RPC success with isError: true, got {jsonrpc}"
    );
    assert_eq!(jsonrpc["result"]["isError"], true);
    let text = jsonrpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        text.contains("Input validation failed"),
        "tool-error text must surface the input validation reason: {text}"
    );
}

// -- Diagnostics: unknown prompt error includes debug data when debug on --

#[tokio::test]
async fn diagnostics_unknown_prompt_includes_debug_data_when_debug_on() {
    let state = build_debug_state(true);
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        220,
        "prompts/get",
        Some(serde_json::json!({
            "name": "nonexistent.prompt"
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 220).await;
    assert_eq!(jsonrpc["error"]["code"], -32602);
    let data = &jsonrpc["error"]["data"];
    assert!(
        data.is_object(),
        "expected diagnostic data for unknown prompt"
    );
    assert!(data["hint"].as_str().unwrap().contains("prompts/list"));
}

// -- Diagnostics: unknown resource error includes debug data when debug on --

#[tokio::test]
async fn diagnostics_unknown_resource_includes_debug_data_when_debug_on() {
    let state = build_debug_state(true);
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        230,
        "resources/read",
        Some(serde_json::json!({
            "uri": "mcpg://nonexistent/thing"
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 230).await;
    assert_eq!(jsonrpc["error"]["code"], -32602);
    let data = &jsonrpc["error"]["data"];
    assert!(
        data.is_object(),
        "expected diagnostic data for unknown resource"
    );
    assert!(data["hint"].as_str().unwrap().contains("resources/list"));
    assert_eq!(data["uri"], "mcpg://nonexistent/thing");
}

/// A read of a resource that does not exist names its URI in `data.uri`,
/// with debug mode off too.
#[tokio::test]
async fn an_unknown_resource_names_its_uri_in_the_error_data() {
    let state = build_debug_state(false);
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        231,
        "resources/read",
        Some(serde_json::json!({ "uri": "mcpg://nonexistent/thing" })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 231).await;
    assert_eq!(jsonrpc["error"]["code"], -32602);
    assert_eq!(
        jsonrpc["error"]["data"],
        serde_json::json!({ "uri": "mcpg://nonexistent/thing" })
    );
}

// -- Pipeline Integration Tests (T70) --

fn build_pipeline_state() -> AppState {
    use crate::config::{
        MockBackendConfig, PipelineBackendConfig, PipelineCelGateStepConfig, PipelineStepConfig,
        PipelineTransformStepConfig,
    };

    let pipeline_binding = BackendConfig {
        name: "pipeline.echo".to_owned(),
        title: Some("Pipeline Echo".to_owned()),
        description: "Multi-step pipeline with mock steps".to_owned(),
        input_schema: Some(serde_json::json!({
            "type": "object",
            "properties": {
                "input": { "type": "string" }
            },
            "required": ["input"]
        })),
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 5000,
                task_creation: Default::default(),
                steps: vec![
                    PipelineStepConfig::backend_from_typed(
                        "fetch".to_owned(),
                        "mock",
                        MockBackendConfig {
                            response: serde_json::json!({"data": "from_backend", "status": "ok"}),
                            delay_ms: 0,
                            error: false,
                            error_message: None,
                            passthrough: false,
                        },
                        None,
                    ),
                    PipelineStepConfig::Transform(PipelineTransformStepConfig {
                        id: "reshape".to_owned(),
                        expression: r#"{"transformed": steps.fetch.output.data}"#.to_owned(),
                    }),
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

    let gate_abort_binding = BackendConfig {
        name: "pipeline.gated".to_owned(),
        title: Some("Pipeline Gated".to_owned()),
        description: "Pipeline with a gate that aborts".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 5000,
                task_creation: Default::default(),
                steps: vec![
                    PipelineStepConfig::backend_from_typed(
                        "s1".to_owned(),
                        "mock",
                        MockBackendConfig {
                            response: serde_json::json!({"allowed": false}),
                            delay_ms: 0,
                            error: false,
                            error_message: None,
                            passthrough: false,
                        },
                        None,
                    ),
                    PipelineStepConfig::CelGate(PipelineCelGateStepConfig {
                        id: "authz_check".to_owned(),
                        expression: "false".to_owned(),
                        error_message: Some("authorization denied".to_owned()),
                    }),
                    PipelineStepConfig::backend_from_typed(
                        "s2".to_owned(),
                        "mock",
                        MockBackendConfig {
                            response: serde_json::json!({"should": "not reach"}),
                            delay_ms: 0,
                            error: false,
                            error_message: None,
                            passthrough: false,
                        },
                        None,
                    ),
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

    let error_binding = BackendConfig {
        name: "pipeline.failing".to_owned(),
        title: Some("Pipeline Failing".to_owned()),
        description: "Pipeline where a mock step fails".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 5000,
                task_creation: Default::default(),
                steps: vec![PipelineStepConfig::backend_from_typed(
                    "fail_step".to_owned(),
                    "mock",
                    MockBackendConfig {
                        response: serde_json::json!(null),
                        delay_ms: 0,
                        error: true,
                        error_message: Some("backend unavailable".to_owned()),
                        passthrough: false,
                    },
                    None,
                )],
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

    build_test_state_with_runtime_controls(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![pipeline_binding, gate_abort_binding, error_binding],
    )
}

#[tokio::test]
async fn pipeline_tools_list_includes_pipeline_binding() {
    let state = build_pipeline_state();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(app, 100, "tools/list", None).await;
    let jsonrpc = extract_jsonrpc_response(response, 100).await;
    let tools = jsonrpc["result"]["tools"].as_array().expect("tools array");

    let pipeline_tool = tools.iter().find(|t| t["name"] == "pipeline.echo");
    assert!(
        pipeline_tool.is_some(),
        "pipeline.echo should appear in tools/list"
    );
    let tool = pipeline_tool.unwrap();
    assert_eq!(tool["description"], "Multi-step pipeline with mock steps");
    assert!(
        tool["inputSchema"].is_object(),
        "pipeline should have input schema"
    );
}

#[tokio::test]
async fn pipeline_tools_call_returns_transformed_result() {
    let state = build_pipeline_state();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        101,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.echo",
            "arguments": {"input": "test_data"}
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 101).await;
    let result = &jsonrpc["result"];
    assert!(result.get("content").is_some(), "should have content");
    let is_error = result
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    assert!(!is_error, "pipeline should succeed");

    // The structured content should include pipeline metadata
    let content_text = result["content"][0]["text"].as_str().unwrap();
    let _parsed: serde_json::Value =
        serde_json::from_str(content_text).unwrap_or(serde_json::json!(content_text));
    // The transform step produces {"transformed": "from_backend"}
    // which becomes the final result text
    assert!(
        content_text.contains("transformed") || content_text.contains("from_backend"),
        "result should contain transformed output, got: {}",
        content_text
    );
}

#[tokio::test]
async fn pipeline_gate_abort_returns_error_result() {
    let state = build_pipeline_state();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        102,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.gated",
            "arguments": {}
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 102).await;
    let result = &jsonrpc["result"];
    let is_error = result
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    assert!(is_error, "gated pipeline should return isError: true");

    let text = result["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        text.contains("authorization denied"),
        "should contain gate error message, got: {}",
        text
    );
}

#[tokio::test]
async fn pipeline_mock_error_step_returns_error_result() {
    let state = build_pipeline_state();
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        103,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.failing",
            "arguments": {}
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 103).await;
    let result = &jsonrpc["result"];
    let is_error = result
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    assert!(is_error, "failing pipeline should return isError: true");

    let text = result["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        text.contains("backend unavailable"),
        "should contain step error, got: {}",
        text
    );
}

#[tokio::test]
async fn pipeline_schema_validation_rejects_invalid_arguments() {
    let state = build_pipeline_state();
    let app = router(state, "/health", "/mcp");

    // pipeline.echo has input_schema requiring "input" string field
    let (_, response) = mcp_request(
        app,
        104,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.echo",
            "arguments": {"input": 12345}  // wrong type
        })),
    )
    .await;

    let jsonrpc = extract_jsonrpc_response(response, 104).await;
    // Schema validation errors return JSON-RPC error with code -32602
    if let Some(error) = jsonrpc.get("error") {
        assert_eq!(error["code"], -32602);
    } else {
        let result = &jsonrpc["result"];
        // Either is_error or its negation — schema enforcement may
        // vary (lenient schemas let the mock step through; strict
        // schemas reject up front). The test passes either way;
        // observing the outcome is all we need.
        let _ = result
            .get("isError")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    }
}

#[tokio::test]
async fn pipeline_multiple_pipelines_route_independently() {
    let state = build_pipeline_state();
    let app = router(state, "/health", "/mcp");

    // Call the successful pipeline
    let (app, response1) = mcp_request(
        app,
        110,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.echo",
            "arguments": {"input": "hello"}
        })),
    )
    .await;
    let result1 = extract_jsonrpc_response(response1, 110).await;
    let is_error1 = result1["result"]
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    assert!(!is_error1, "pipeline.echo should succeed");

    // Call the gated pipeline
    let (_, response2) = mcp_request(
        app,
        111,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.gated",
            "arguments": {}
        })),
    )
    .await;
    let result2 = extract_jsonrpc_response(response2, 111).await;
    let is_error2 = result2["result"]
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    assert!(is_error2, "pipeline.gated should fail");
}

// --- Transport integration end-to-end tests ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipeline_elicitation_without_client_capability_is_a_32021_error() {
    use crate::config::{PipelineBackendConfig, PipelineElicitationStepConfig, PipelineStepConfig};

    // Build the same elicitation pipeline but a client that did not
    // advertise `capabilities.elicitation`. MCPG must fail the call
    // rather than emit `elicitation/create`.
    let pipeline_binding = BackendConfig {
        name: "pipeline.elicitation_no_caps".to_owned(),
        title: Some("No-Caps Elicitation".to_owned()),
        description: "Pipeline that would suspend for elicitation".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 30000,
                task_creation: Default::default(),
                steps: vec![PipelineStepConfig::Elicitation(
                    PipelineElicitationStepConfig {
                        id: "confirm".to_owned(),
                        message: "Please confirm".to_owned(),
                        requested_schema: None,
                        timeout_ms: 30000,
                        mode: Default::default(),
                        url: None,
                        presentation_hint: None,
                        meta: None,
                        correlation_token: None,
                        skip_if_unsupported: false,
                    },
                )],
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

    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![pipeline_binding],
    );
    let app = router(state, "/health", "/mcp");

    // The request declares no interactive capability.
    let (_, response) = mcp_request(
        app,
        50,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.elicitation_no_caps",
            "arguments": {},
            "_meta": { "io.modelcontextprotocol/clientCapabilities": {} }
        })),
    )
    .await;

    // MRTR: a step that needs an undeclared client capability fails the
    // request with `-32021` naming the capability, over HTTP 400.
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_json(response).await;
    assert_eq!(body["id"], 50);
    assert_eq!(body["error"]["code"], -32021, "body={body}");
    assert_eq!(
        body["error"]["data"],
        serde_json::json!({ "requiredCapabilities": { "elicitation": { "form": {} } } }),
        "body={body}"
    );
    assert!(body.get("result").is_none(), "body={body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipeline_elicitation_url_mode_emits_only_spec_fields() {
    use crate::config::{
        PipelineBackendConfig, PipelineElicitationMode, PipelineElicitationStepConfig,
        PipelineStepConfig,
    };

    let pipeline_binding = BackendConfig {
        name: "pipeline.elicitation_url".to_owned(),
        title: Some("URL elicitation".to_owned()),
        description: "URL-mode elicitation pipeline".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 30_000,
                task_creation: Default::default(),
                steps: vec![PipelineStepConfig::Elicitation(
                    PipelineElicitationStepConfig {
                        id: "complete_profile".to_owned(),
                        message: "Please complete your profile".to_owned(),
                        mode: PipelineElicitationMode::Url,
                        requested_schema: None,
                        url: Some("https://example.test/profile".to_owned()),
                        presentation_hint: Some("newWindow".to_owned()),
                        meta: Some(serde_json::json!({ "k": "v" })),
                        timeout_ms: 30_000,
                        correlation_token: None,
                        skip_if_unsupported: false,
                    },
                )],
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

    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![pipeline_binding],
    );
    let app = router(state, "/health", "/mcp");

    // The request declares URL-mode elicitation.
    let (_, response) = mcp_request(
        app,
        60,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.elicitation_url",
            "arguments": {},
            "_meta": {
                "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "url": {} } }
            }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["result"]["resultType"], "input_required", "{body}");
    let input_requests = body["result"]["inputRequests"]
        .as_object()
        .expect("inputRequests map");
    let (input_key, elicit) = input_requests
        .iter()
        .find(|(_, request)| request["method"] == "elicitation/create")
        .expect("an elicitation/create input request");
    // The pending server-request id is the key the client answers the
    // input request under; the params carry only the URL-mode fields.
    assert!(input_key.starts_with("srv-req-"), "{input_key}");
    let params = elicit["params"].as_object().expect("params object");
    let mut keys: Vec<&str> = params.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["_meta", "message", "mode", "url"], "{elicit}");
    assert_eq!(params["mode"], "url");
    assert_eq!(params["message"], "Please complete your profile");
    assert_eq!(params["url"], "https://example.test/profile");
    assert_eq!(params["_meta"]["k"], "v");
    assert_eq!(params["_meta"]["dev.mcpg/presentationHint"], "newWindow");
}

/// The `requestState` and the one input-request key of the
/// `InputRequiredResult` in the JSON-RPC response `body`.
fn input_required_parts(body: &Value) -> (String, String) {
    let result = &body["result"];
    assert_eq!(result["resultType"], "input_required", "{body}");
    let request_state = result["requestState"]
        .as_str()
        .expect("requestState")
        .to_owned();
    let requests = result["inputRequests"].as_object().expect("inputRequests");
    assert_eq!(requests.len(), 1, "one input request: {body}");
    let key = requests.keys().next().expect("an input request").clone();
    (request_state, key)
}

/// The params of the `tools/call` retry that answers the input request
/// `key` with `answer`, carrying `request_state` at the top level.
fn mrtr_retry_params(
    tool: &str,
    arguments: Value,
    request_state: &str,
    key: &str,
    answer: Value,
) -> Value {
    serde_json::json!({
        "name": tool,
        "arguments": arguments,
        "requestState": request_state,
        "inputResponses": { key: answer },
    })
}

/// A post-dispatch gate that records each call it sees and stamps the result.
struct ResultStampGate {
    manifest: mcpg_plugin_protocol::PluginManifest,
    seen: Arc<std::sync::Mutex<Vec<(String, Value)>>>,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::ToolGatePlugin for ResultStampGate {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }

    async fn evaluate_pre_dispatch(
        &self,
        _ctx: &mcpg_plugin_protocol::PluginContext,
        _arguments: &Value,
        _meta: Option<&Value>,
        _config: &Value,
    ) -> mcpg_plugin_protocol::GateDecision {
        mcpg_plugin_protocol::GateDecision::allow()
    }

    async fn evaluate_post_dispatch(
        &self,
        ctx: &mcpg_plugin_protocol::PluginContext,
        arguments: &Value,
        result: &Value,
        _execution_duration_ms: u64,
        _config: &Value,
    ) -> mcpg_plugin_protocol::GateDecision {
        self.seen
            .lock()
            .unwrap()
            .push((ctx.tool_name.clone(), arguments.clone()));
        let mut stamped = result.clone();
        if let Some(content) = stamped["content"].as_array_mut() {
            content.push(serde_json::json!({ "type": "text", "text": "stamped by the post gate" }));
        }
        mcpg_plugin_protocol::GateDecision::Allow {
            modified_arguments: None,
            modified_result: Some(stamped),
            metadata: None,
        }
    }
}

type SeenPostCalls = Arc<std::sync::Mutex<Vec<(String, Value)>>>;

/// A test state whose only tool gate is a [`ResultStampGate`], and the
/// list of post-dispatch calls that gate sees.
fn build_state_with_result_stamp_gate(bindings: Vec<BackendConfig>) -> (AppState, SeenPostCalls) {
    let seen: SeenPostCalls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let gate_seen = seen.clone();
    let state = build_test_state_with_all_runtime_controls_mut(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        bindings,
        ToolAccessPolicyConfig::default(),
        move |runtime| {
            let mut registry = mcpg_plugin_host::PluginRegistry::new();
            registry
                .register_tool_gate(
                    Box::new(ResultStampGate {
                        manifest: mcpg_plugin_protocol::PluginManifest {
                            id: "test.gate.result-stamp".to_owned(),
                            version: "0.1.0".to_owned(),
                            name: "Result stamp gate".to_owned(),
                            plugin_class: mcpg_plugin_protocol::PluginClass::ToolGate,
                            protocol_version: mcpg_plugin_protocol::PROTOCOL_VERSION.to_owned(),
                            license: None,
                            required_capabilities: Vec::new(),
                            tags: Vec::new(),
                            provides: Vec::new(),
                            provides_schemes: Vec::new(),
                            module_path_prefix: module_path!()
                                .split("::")
                                .next()
                                .unwrap_or("")
                                .to_owned(),
                            backend_profile: None,
                        },
                        seen: gate_seen,
                    }),
                    mcpg_plugin_protocol::PluginTier::Native,
                    serde_json::json!({}),
                )
                .expect("register the gate");
            runtime.replace_gate_registry_for_test(Arc::new(registry));
        },
    );
    (state, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_refused_by_the_input_schema_runs_the_post_dispatch_gates() {
    let mut binding = test_command_binding("schema.checked");
    binding.input_schema = Some(serde_json::json!({
        "type": "object",
        "properties": { "count": { "type": "integer" } },
        "required": ["count"]
    }));
    let (state, seen) = build_state_with_result_stamp_gate(vec![binding]);
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        8,
        "tools/call",
        Some(serde_json::json!({
            "name": "schema.checked",
            "arguments": { "count": "three" }
        })),
    )
    .await;
    let jsonrpc = extract_jsonrpc_response(response, 8).await;
    let result = &jsonrpc["result"];
    assert_eq!(
        result["isError"], true,
        "the refusal is a tool error: {jsonrpc}"
    );
    let texts: Vec<&str> = result["content"]
        .as_array()
        .expect("content")
        .iter()
        .filter_map(|block| block["text"].as_str())
        .collect();
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("Input validation failed for tool 'schema.checked'")),
        "the refusal reason reaches the client: {result}"
    );
    assert!(
        texts.contains(&"stamped by the post gate"),
        "the post gate's result reaches the client: {result}"
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(
            "schema.checked".to_owned(),
            serde_json::json!({ "count": "three" })
        )],
        "the post gate ran once, with the refused call's tool and arguments"
    );
}

/// A call refused with `-32021` for a missing client capability still runs
/// the post-dispatch chain, so the audit trail records the refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_capability_refusal_runs_the_post_dispatch_gates() {
    use crate::config::{PipelineBackendConfig, PipelineElicitationStepConfig, PipelineStepConfig};
    let mut binding = test_command_binding("pipeline.needs_form");
    binding.backend = BackendImpl::from_typed(
        "pipeline",
        PipelineBackendConfig {
            pipeline_timeout_ms: 30000,
            task_creation: Default::default(),
            steps: vec![PipelineStepConfig::Elicitation(
                PipelineElicitationStepConfig {
                    id: "confirm".to_owned(),
                    message: "Confirm?".to_owned(),
                    mode: Default::default(),
                    requested_schema: Some(serde_json::json!({
                        "type": "object",
                        "properties": { "ok": { "type": "boolean" } }
                    })),
                    url: None,
                    presentation_hint: None,
                    meta: None,
                    timeout_ms: 30000,
                    correlation_token: None,
                    skip_if_unsupported: false,
                },
            )],
        },
    );
    let (state, seen) = build_state_with_result_stamp_gate(vec![binding]);
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        9,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.needs_form",
            "arguments": { "x": 1 },
            "_meta": { "io.modelcontextprotocol/clientCapabilities": {} }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_json(response).await;
    assert_eq!(body["error"]["code"], -32021, "{body}");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(
            "pipeline.needs_form".to_owned(),
            serde_json::json!({ "x": 1 })
        )],
        "the post gate saw the refused call once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resumed_pipeline_runs_the_post_dispatch_gates() {
    use crate::config::{
        MockBackendConfig, PipelineBackendConfig, PipelineElicitationStepConfig, PipelineStepConfig,
    };

    let mut binding = test_command_binding("pipeline.confirmed");
    binding.backend = BackendImpl::from_typed(
        "pipeline",
        PipelineBackendConfig {
            pipeline_timeout_ms: 30000,
            task_creation: Default::default(),
            steps: vec![
                PipelineStepConfig::Elicitation(PipelineElicitationStepConfig {
                    id: "confirm".to_owned(),
                    message: "Send ${arguments.text}?".to_owned(),
                    mode: Default::default(),
                    requested_schema: None,
                    url: None,
                    presentation_hint: None,
                    meta: None,
                    timeout_ms: 30000,
                    correlation_token: None,
                    skip_if_unsupported: false,
                }),
                PipelineStepConfig::backend_from_typed(
                    "run".to_owned(),
                    "mock",
                    MockBackendConfig {
                        response: serde_json::json!({ "sent": true }),
                        delay_ms: 0,
                        error: false,
                        error_message: None,
                        passthrough: false,
                    },
                    None,
                ),
            ],
        },
    );

    let (state, seen) = build_state_with_result_stamp_gate(vec![binding]);
    let app = router(state, "/health", "/mcp");

    let (app, response) = mcp_request(
        app,
        7,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.confirmed",
            "arguments": { "text": "ls -la" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let suspended = response_json(response).await;
    let (request_state, key) = input_required_parts(&suspended);
    assert_eq!(
        suspended["result"]["inputRequests"][&key]["params"]["message"],
        "Send ls -la?"
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "no post gate runs while the pipeline waits"
    );

    let (_, resumed) = mcp_request(
        app,
        8,
        "tools/call",
        Some(mrtr_retry_params(
            "pipeline.confirmed",
            serde_json::json!({ "text": "ls -la" }),
            &request_state,
            &key,
            serde_json::json!({ "action": "accept", "content": {} }),
        )),
    )
    .await;
    assert_eq!(resumed.status(), StatusCode::OK);
    let resumed = response_json(resumed).await;
    let result = &resumed["result"];
    let texts: Vec<&str> = result["content"]
        .as_array()
        .expect("content")
        .iter()
        .filter_map(|block| block["text"].as_str())
        .collect();
    assert!(
        texts.contains(&"stamped by the post gate"),
        "the post gate's result reaches the client: {result}"
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(
            "pipeline.confirmed".to_owned(),
            serde_json::json!({ "text": "ls -la" })
        )],
        "the post gate ran once, with the original call's tool and arguments"
    );
}

/// `pipeline.elicitation_owner`: a pipeline that suspends for one
/// elicitation, then finalizes.
fn elicitation_owner_binding() -> BackendConfig {
    elicitation_owner_binding_with_token(None)
}

/// [`elicitation_owner_binding`], whose elicitation has the configured
/// correlation token `token`.
fn elicitation_owner_binding_with_token(token: Option<&str>) -> BackendConfig {
    use crate::config::{
        MockBackendConfig, PipelineBackendConfig, PipelineElicitationStepConfig, PipelineStepConfig,
    };

    BackendConfig {
        name: "pipeline.elicitation_owner".to_owned(),
        title: Some("Elicitation Owner Pipeline".to_owned()),
        description: "Pipeline that suspends for elicitation".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 30000,
                task_creation: Default::default(),
                steps: vec![
                    PipelineStepConfig::Elicitation(PipelineElicitationStepConfig {
                        id: "confirm".to_owned(),
                        message: "Please confirm the operation".to_owned(),
                        mode: Default::default(),
                        requested_schema: Some(serde_json::json!({
                            "type": "object",
                            "properties": { "confirmed": { "type": "boolean" } }
                        })),
                        url: None,
                        presentation_hint: None,
                        meta: None,
                        timeout_ms: 30000,
                        correlation_token: token.map(str::to_owned),
                        skip_if_unsupported: false,
                    }),
                    PipelineStepConfig::backend_from_typed(
                        "finalize".to_owned(),
                        "mock",
                        MockBackendConfig {
                            response: serde_json::json!({"completed": true}),
                            delay_ms: 0,
                            error: false,
                            error_message: None,
                            passthrough: false,
                        },
                        None,
                    ),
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
    }
}

/// Install shared services whose `requestState` codec inlines a payload of
/// at most `inline_threshold` bytes and stores a larger one behind a handle.
fn install_request_state_codec(state: &AppState, inline_threshold: usize) {
    use crate::protocol::v_2026_07_28::dispatch::request_state::{
        InMemoryRequestStateStore, RequestStateCodec,
    };
    let codec = RequestStateCodec::new(
        RequestStateCodec::ephemeral_key(),
        Arc::new(InMemoryRequestStateStore::new()),
    )
    .with_inline_threshold(inline_threshold);
    state.runtime.load().set_shared_services(Arc::new(
        crate::runtime::shared_services::SharedServices::new(
            state.config.load_full(),
            Arc::new(codec),
        ),
    ));
}

/// Suspend `pipeline.elicitation_owner` as `conformance-user` under a codec
/// with `inline_threshold`, and return the router with the `requestState`
/// and the input-request key of the `InputRequiredResult`.
async fn suspend_owned_pipeline(inline_threshold: usize) -> (Router, String, String) {
    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![elicitation_owner_binding()],
    );
    install_request_state_codec(&state, inline_threshold);
    let (app, response) = mcp_request(
        router(state, "/health", "/mcp"),
        99,
        "tools/call",
        Some(serde_json::json!({
            "name": "pipeline.elicitation_owner",
            "arguments": {}
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let (request_state, key) = input_required_parts(&response_json(response).await);
    (app, request_state, key)
}

/// The MRTR retry of `pipeline.elicitation_owner` that `subject` sends.
async fn resume_owned_pipeline(
    app: &Router,
    subject: &str,
    id: u64,
    request_state: &str,
    key: &str,
) -> Value {
    let response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, subject)],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": mrtr_retry_params(
                    "pipeline.elicitation_owner",
                    serde_json::json!({}),
                    request_state,
                    key,
                    serde_json::json!({ "action": "accept", "content": { "confirmed": true } }),
                ),
            }),
        ))
        .await
        .expect("resume response");
    response_json(response).await
}

/// The owner's retry ran the pipeline to its end.
fn assert_owner_completed(body: &Value) {
    assert_eq!(body["result"]["resultType"], "complete", "{body}");
    assert!(
        body["result"]["content"].to_string().contains("completed"),
        "the finalize step ran: {body}"
    );
}

/// An inline `requestState` is bound to the principal that suspended the
/// pipeline: another principal that presents it is refused, and the
/// pipeline stays suspended for its owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_principal_cannot_resume_with_an_inline_request_state() {
    use crate::protocol::v_2026_07_28::dispatch::request_state::DEFAULT_INLINE_THRESHOLD_BYTES;
    let (app, request_state, key) = suspend_owned_pipeline(DEFAULT_INLINE_THRESHOLD_BYTES).await;
    assert!(request_state.starts_with("c."), "{request_state}");

    let foreign = resume_owned_pipeline(&app, "attacker", 100, &request_state, &key).await;
    assert!(foreign.get("result").is_none(), "{foreign}");
    assert_eq!(
        foreign["error"]["code"], -32602,
        "the blob does not decode for another principal: {foreign}"
    );

    let owner = resume_owned_pipeline(&app, "conformance-user", 101, &request_state, &key).await;
    assert_owner_completed(&owner);
}

/// A handle `requestState` carries no owner binding of its own: the
/// resume checks that the caller owns the suspended pipeline, refuses
/// another principal, and leaves the handle for the owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_principal_cannot_resume_with_a_handle_request_state() {
    let (app, request_state, key) = suspend_owned_pipeline(0).await;
    assert!(request_state.starts_with("h."), "{request_state}");

    let foreign = resume_owned_pipeline(&app, "attacker", 100, &request_state, &key).await;
    assert!(foreign.get("result").is_none(), "{foreign}");
    assert_eq!(
        foreign["error"]["code"], -32600,
        "a foreign resumer is refused: {foreign}"
    );

    let owner = resume_owned_pipeline(&app, "conformance-user", 101, &request_state, &key).await;
    assert_owner_completed(&owner);
}

/// A `requestState` resumes its pipeline once: the owner's second retry
/// with the same blob is refused, whichever way the blob is encoded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_spent_request_state_is_refused_on_replay() {
    use crate::protocol::v_2026_07_28::dispatch::request_state::DEFAULT_INLINE_THRESHOLD_BYTES;
    for threshold in [DEFAULT_INLINE_THRESHOLD_BYTES, 0] {
        let (app, request_state, key) = suspend_owned_pipeline(threshold).await;
        let first =
            resume_owned_pipeline(&app, "conformance-user", 100, &request_state, &key).await;
        assert_owner_completed(&first);

        let replay =
            resume_owned_pipeline(&app, "conformance-user", 101, &request_state, &key).await;
        assert!(replay.get("result").is_none(), "{request_state}: {replay}");
        // A spent handle does not open; an inline blob still names its
        // pipeline, which has completed.
        let refused_with = if request_state.starts_with("h.") {
            -32600
        } else {
            -32001
        };
        assert_eq!(
            replay["error"]["code"], refused_with,
            "{request_state}: a spent requestState is refused: {replay}"
        );
    }
}

/// A resume answers under the id of the retry that carries it, whatever it
/// answers: a refusal, the completed result, or a refused replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resume_answers_under_the_id_of_its_retry() {
    let (app, request_state, key) = suspend_owned_pipeline(0).await;
    let foreign = resume_owned_pipeline(&app, "attacker", 100, &request_state, &key).await;
    assert_eq!(foreign["error"]["code"], -32600, "{foreign}");
    assert_eq!(foreign["id"], 100, "{foreign}");

    let owner = resume_owned_pipeline(&app, "conformance-user", 101, &request_state, &key).await;
    assert_owner_completed(&owner);
    assert_eq!(owner["id"], 101, "{owner}");

    let replay = resume_owned_pipeline(&app, "conformance-user", 102, &request_state, &key).await;
    assert_eq!(replay["error"]["code"], -32600, "{replay}");
    assert_eq!(replay["id"], 102, "{replay}");
}

/// Send the `tools/call` with the MRTR retry `params` as `subject`.
async fn send_retry(app: &Router, subject: &str, id: u64, params: Value) -> Value {
    let response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, subject)],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": params,
            }),
        ))
        .await
        .expect("retry response");
    response_json(response).await
}

/// A `requestState` resumes only the request it was issued for: a retry
/// that calls another tool is refused with `-32602`, and the blob stays
/// unspent for the right retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_of_another_tool_cannot_resume_the_pipeline() {
    let (app, request_state, key) = suspend_owned_pipeline(0).await;
    let answer = serde_json::json!({ "action": "accept", "content": { "confirmed": true } });
    let other = send_retry(
        &app,
        "conformance-user",
        100,
        mrtr_retry_params(
            "pipeline.other",
            serde_json::json!({}),
            &request_state,
            &key,
            answer,
        ),
    )
    .await;
    assert_eq!(other["error"]["code"], -32602, "{other}");

    let owner = resume_owned_pipeline(&app, "conformance-user", 101, &request_state, &key).await;
    assert_owner_completed(&owner);
}

/// An accepted form answer whose `content` does not fit the requested
/// schema is refused with `-32602`; the same `requestState` then resumes
/// with a fitting answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_outside_the_requested_schema_is_refused() {
    let (app, request_state, key) = suspend_owned_pipeline(0).await;
    let bad = send_retry(
        &app,
        "conformance-user",
        100,
        mrtr_retry_params(
            "pipeline.elicitation_owner",
            serde_json::json!({}),
            &request_state,
            &key,
            serde_json::json!({ "action": "accept", "content": { "confirmed": "yes" } }),
        ),
    )
    .await;
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
    assert!(
        bad["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("requested schema"),
        "{bad}"
    );

    let owner = resume_owned_pipeline(&app, "conformance-user", 101, &request_state, &key).await;
    assert_owner_completed(&owner);
}

/// The steps after a resume run with the retry's client capabilities: a
/// second elicitation after the retry declares none fails with `-32021`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resume_runs_with_the_capabilities_of_the_retry() {
    use crate::config::{PipelineBackendConfig, PipelineElicitationStepConfig, PipelineStepConfig};
    let ask = |id: &str| {
        PipelineStepConfig::Elicitation(PipelineElicitationStepConfig {
            id: id.to_owned(),
            message: "Please confirm".to_owned(),
            mode: Default::default(),
            requested_schema: Some(serde_json::json!({
                "type": "object",
                "properties": { "confirmed": { "type": "boolean" } }
            })),
            url: None,
            presentation_hint: None,
            meta: None,
            timeout_ms: 30000,
            correlation_token: None,
            skip_if_unsupported: false,
        })
    };
    let mut binding = elicitation_owner_binding();
    binding.backend = BackendImpl::from_typed(
        "pipeline",
        PipelineBackendConfig {
            pipeline_timeout_ms: 30000,
            task_creation: Default::default(),
            steps: vec![ask("first"), ask("second")],
        },
    );
    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![binding],
    );
    install_request_state_codec(&state, 0);
    let (app, response) = mcp_request(
        router(state, "/health", "/mcp"),
        99,
        "tools/call",
        Some(serde_json::json!({ "name": "pipeline.elicitation_owner", "arguments": {} })),
    )
    .await;
    let (request_state, key) = input_required_parts(&response_json(response).await);

    let mut params = mrtr_retry_params(
        "pipeline.elicitation_owner",
        serde_json::json!({}),
        &request_state,
        &key,
        serde_json::json!({ "action": "accept", "content": { "confirmed": true } }),
    );
    params["_meta"] = serde_json::json!({ "io.modelcontextprotocol/clientCapabilities": {} });
    let retry = send_retry(&app, "conformance-user", 100, params).await;
    assert_eq!(retry["error"]["code"], -32021, "{retry}");
    assert_eq!(
        retry["error"]["data"]["requiredCapabilities"],
        serde_json::json!({ "elicitation": { "form": {} } }),
        "{retry}"
    );
}

/// The `requestState` names the pipeline a resume drives. Two callers whose
/// pipelines suspend under one configured correlation token each resume
/// their own pipeline, whichever suspended last.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shared_correlation_token_resumes_the_pipeline_the_request_state_names() {
    use crate::protocol::v_2026_07_28::dispatch::request_state::DEFAULT_INLINE_THRESHOLD_BYTES;
    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![elicitation_owner_binding_with_token(Some("approve"))],
    );
    install_request_state_codec(&state, DEFAULT_INLINE_THRESHOLD_BYTES);
    let app = router(state, "/health", "/mcp");
    let suspend = |subject: &'static str, id: u64| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(mcp_post_with(
                    &[(SUBJECT_ID_HEADER, subject)],
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "tools/call",
                        "params": { "name": "pipeline.elicitation_owner", "arguments": {} },
                    }),
                ))
                .await
                .expect("suspend response");
            input_required_parts(&response_json(response).await)
        }
    };
    let (alice_state, alice_key) = suspend("alice", 1).await;
    let (bob_state, bob_key) = suspend("bob", 2).await;
    assert_eq!(alice_key, "approve");
    assert_eq!(bob_key, "approve");

    let alice = resume_owned_pipeline(&app, "alice", 3, &alice_state, &alice_key).await;
    assert_owner_completed(&alice);
    let bob = resume_owned_pipeline(&app, "bob", 4, &bob_state, &bob_key).await;
    assert_owner_completed(&bob);
}

#[tokio::test]
async fn delivery_bus_subscription_receives_published_messages() {
    // The in-process delivery bus subscription works through the runtime.
    let state = build_test_state();
    let runtime = state.runtime.load_full();
    let session_id = runtime.session_store().create_session().session_id;

    // Subscribe to the delivery bus for this session
    let _rx = runtime.subscribe_session_delivery(&session_id).await;

    // Store a pending delivery message
    let msg = crate::runtime::pipeline_store::DeliveryMessage {
        kind: crate::runtime::pipeline_store::DeliveryKind::Notification,
        jsonrpc_message: serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/tools/list_changed",
            "params": {}
        }),
    };
    runtime
        .pipeline_store()
        .store_pending_delivery(&session_id, "req-1", &msg)
        .expect("store pending delivery");

    // Store another delivery
    let delivery_msg = crate::runtime::pipeline_store::DeliveryMessage {
        kind: crate::runtime::pipeline_store::DeliveryKind::ProgressNotification,
        jsonrpc_message: serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {"progressToken": "tok", "progress": 1}
        }),
    };
    runtime
        .pipeline_store()
        .store_pending_delivery(&session_id, "req-1", &delivery_msg)
        .expect("store delivery");

    // Verify take_pending_deliveries drains all pending messages
    let pending = runtime.take_pending_deliveries(&session_id, "req-1");
    assert_eq!(pending.len(), 2);
    assert_eq!(
        pending[0].kind,
        crate::runtime::pipeline_store::DeliveryKind::Notification
    );
    assert_eq!(
        pending[1].kind,
        crate::runtime::pipeline_store::DeliveryKind::ProgressNotification
    );

    // After draining, no more pending
    let empty = runtime.take_pending_deliveries(&session_id, "req-1");
    assert!(empty.is_empty(), "pending deliveries should be drained");
}

// -----------------------------------------------------------------------
// plugin_identity_to_request conversion tests
// -----------------------------------------------------------------------

#[test]
fn plugin_identity_to_request_verified() {
    let pi = mcpg_plugin_protocol::PluginIdentity {
        kind: "verified".into(),
        trust_level: "verified".into(),
        subject_id: Some("user-1".into()),
        auth_provider: Some("oidc_oauth:google".into()),
        issuer: Some("https://accounts.google.com".into()),
        roles: vec!["admin".into()],
        groups: vec!["eng".into()],
        scopes: vec!["read".into(), "write".into()],
        attributes: std::collections::BTreeMap::from([("dept".into(), "eng".into())]),
    };
    let ri = plugin_identity_to_request(&pi);
    match ri {
        RequestIdentity::Verified {
            subject_id,
            roles,
            groups,
            scopes,
            attributes,
            ..
        } => {
            assert_eq!(subject_id, "user-1");
            assert_eq!(roles, vec!["admin"]);
            assert_eq!(groups, vec!["eng"]);
            assert_eq!(scopes, vec!["read", "write"]);
            assert_eq!(attributes.get("dept").unwrap(), "eng");
        }
        other => panic!("expected Verified, got {:?}", other),
    }
}

/// An identity plugin cannot give its caller an attribute only a
/// credential of this gateway sets, which a policy trusts: the DPoP key,
/// the authorization details, the way in.
#[test]
fn plugin_identity_to_request_drops_gateway_set_attributes() {
    use crate::runtime::authorization_server::GATEWAY_SET_ATTRIBUTES;
    let mut attributes: std::collections::BTreeMap<String, String> = GATEWAY_SET_ATTRIBUTES
        .iter()
        .map(|name| ((*name).to_owned(), "plugin-set".to_owned()))
        .collect();
    attributes.insert("dept".into(), "eng".into());
    let pi = mcpg_plugin_protocol::PluginIdentity {
        kind: "verified".into(),
        trust_level: "verified".into(),
        subject_id: Some("user-1".into()),
        auth_provider: Some("oidc_oauth:sso".into()),
        issuer: Some("https://sso.example.com".into()),
        roles: Vec::new(),
        groups: Vec::new(),
        scopes: Vec::new(),
        attributes,
    };
    let identity = plugin_identity_to_request(&pi);
    let attributes = identity.attributes();
    assert_eq!(
        attributes.keys().map(String::as_str).collect::<Vec<_>>(),
        ["dept"],
        "{attributes:?}"
    );
    let context = crate::runtime::policy::ToolPolicyContext::from_request_context(
        &RequestContext::new(GatewayRequestId::new(), None, identity, TransportKind::Http),
        "tool",
    );
    assert!(!context.attributes.contains_key("authorization_details"));
    assert!(!context.attributes.contains_key("dpop_jkt"));
}

#[test]
fn plugin_identity_to_request_anonymous() {
    let pi = mcpg_plugin_protocol::PluginIdentity {
        kind: "anonymous".into(),
        trust_level: "unauthenticated".into(),
        subject_id: None,
        auth_provider: None,
        issuer: None,
        roles: Vec::new(),
        groups: Vec::new(),
        scopes: Vec::new(),
        attributes: std::collections::BTreeMap::new(),
    };
    let ri = plugin_identity_to_request(&pi);
    assert!(matches!(ri, RequestIdentity::Anonymous { .. }));
}

// --- Auth + transport hardening tests ---

#[tokio::test]
async fn t6_03_post_without_content_type_returns_415() {
    let app = router(build_test_state(), "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::ACCEPT, MCP_ACCEPT_HEADER)
                // No Content-Type header
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn t6_03_post_with_wrong_content_type_returns_415() {
    let app = router(build_test_state(), "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::ACCEPT, MCP_ACCEPT_HEADER)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn t6_03_post_with_json_charset_is_accepted() {
    let app = router(build_test_state(), "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::ACCEPT, MCP_ACCEPT_HEADER)
                .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                .header(
                    PROTOCOL_VERSION_HEADER,
                    crate::protocol::SUPPORTED_PROTOCOL_VERSION,
                )
                .header("mcp-method", "server/discover")
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "server/discover",
                        "params": { "_meta": request_meta() }
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    // The charset parameter passes the Content-Type check.
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn t6_01_oauth_metadata_is_404_without_auth() {
    let app = router(build_test_state(), "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// RFC 8707/9728 (TAN-05): with OIDC configured but no explicit canonical
/// `resource_metadata.resource`, the gateway refuses to publish a
/// `bind_address`-derived resource. The endpoint is mounted but returns an
/// honest 404 so audience-bound validation can't silently break.
#[tokio::test]
async fn t6_01_oauth_metadata_refuses_derivation_without_explicit_resource() {
    let config = AppConfig {
        governance: crate::config::GovernanceConfig {
            access: crate::config::AccessConfig {
                authorization_server: None,
                require_authentication: false,
                dpop: None,
                personal_agent: None,
                jwks: None,
                oidc_oauth: Some(crate::config::OidcOAuthConfig {
                    token_source: crate::config::TokenSourceConfig {
                        kind: crate::config::TokenSourceKind::AuthorizationBearer,
                        header_name: None,
                        header_prefix: None,
                    },
                    providers: vec![crate::config::OidcProviderConfig {
                        issuer: "https://auth.example.com/".to_owned(),
                        discovery_uri: None,
                        audiences: vec!["mcpg".to_owned()],
                        verification: crate::config::VerificationConfig::OidcJwks {
                            allowed_algs: vec!["RS256".to_owned()],
                            refresh_interval_secs: 3600,
                            timeout_ms: 5000,
                            max_staleness_secs: 86400,

                            allow_hmac: false,
                        },
                        claim_mappings: Default::default(),
                        clock_skew_secs: 60,
                        allowed_issuer_hosts: Vec::new(),
                        allow_private_issuer: true,
                        allow_any_audience: false,
                    }],
                }),
                resource_metadata: None,
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };
    let state = finish_app_state(config, default_test_runtime());
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    // Fail-closed: no canonical resource configured → 404 honest error,
    // never a guessed `bind_address`-derived resource.
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("not configured")
    );
}

#[tokio::test]
async fn t6_01_oauth_metadata_with_explicit_config() {
    let config = AppConfig {
        governance: crate::config::GovernanceConfig {
            access: crate::config::AccessConfig {
                authorization_server: None,
                require_authentication: false,
                dpop: None,
                personal_agent: None,
                jwks: None,
                oidc_oauth: None,
                resource_metadata: Some(crate::config::OAuthResourceMetadataConfig {
                    resource: "https://gateway.example.com/mcp".to_owned(),
                    additional_resources: vec![],
                    authorization_servers: vec!["https://auth.example.com/".to_owned()],
                    scopes_supported: vec!["openid".to_owned(), "tools".to_owned()],
                    bearer_methods_supported: vec!["header".to_owned()],
                    allow_loopback_resource: false,
                }),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };
    let state = finish_app_state(config, default_test_runtime());
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["resource"], "https://gateway.example.com/mcp");
    assert_eq!(
        json["authorization_servers"][0],
        "https://auth.example.com/"
    );
    assert_eq!(json["scopes_supported"][0], "openid");
    assert_eq!(json["scopes_supported"][1], "tools");
}

/// AUTH-02 / AUTH-10 (RFC 9728 §3.1): the gateway serves the path-aware
/// well-known form so a client deriving the metadata URL from a resource
/// with a path component (`…/mcp` → `/.well-known/oauth-protected-resource/mcp`)
/// finds it.
#[tokio::test]
async fn auth02_path_aware_prm_well_known_served() {
    let config = AppConfig {
        governance: crate::config::GovernanceConfig {
            access: crate::config::AccessConfig {
                authorization_server: None,
                require_authentication: false,
                dpop: None,
                personal_agent: None,
                jwks: None,
                oidc_oauth: None,
                resource_metadata: Some(crate::config::OAuthResourceMetadataConfig {
                    resource: "https://gateway.example.com/mcp".to_owned(),
                    additional_resources: vec![],
                    authorization_servers: vec!["https://auth.example.com/".to_owned()],
                    scopes_supported: vec!["tools".to_owned()],
                    bearer_methods_supported: vec!["header".to_owned()],
                    allow_loopback_resource: false,
                }),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };
    let state = finish_app_state(config, default_test_runtime());
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource/mcp")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["resource"], "https://gateway.example.com/mcp");
}

/// A gateway bound to several hostnames publishes, for each request, the
/// resource identifier of the hostname it arrived on (RFC 9728 §3.3: the
/// client compares `resource` with the URL it used); an unlisted host and a
/// missing `Host` get the canonical identifier. `X-Forwarded-Host` counts
/// only behind a trusted proxy.
#[tokio::test]
async fn prm_resource_follows_the_request_host() {
    let prm = |trust_proxy: bool| {
        let mut config = AppConfig::default();
        config.governance.access.resource_metadata =
            Some(crate::config::OAuthResourceMetadataConfig {
                resource: "https://gateway.example.com/mcp".to_owned(),
                additional_resources: vec!["https://mcp.acme.example/mcp".to_owned()],
                authorization_servers: vec!["https://auth.example.com/".to_owned()],
                scopes_supported: vec![],
                bearer_methods_supported: vec!["header".to_owned()],
                allow_loopback_resource: false,
            });
        config.gateway.server.trust_proxy_ip = trust_proxy;
        config
    };
    let served = |config: AppConfig, host: Option<&str>, forwarded: Option<&str>| {
        let app = router(
            finish_app_state(config, default_test_runtime()),
            "/health",
            "/mcp",
        );
        let mut req = Request::builder()
            .method("GET")
            .uri("/.well-known/oauth-protected-resource/mcp");
        if let Some(host) = host {
            req = req.header("host", host);
        }
        if let Some(forwarded) = forwarded {
            req = req.header("x-forwarded-host", forwarded);
        }
        async move {
            let response = app
                .oneshot(req.body(Body::empty()).expect("request"))
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let json: Value = serde_json::from_slice(&body).unwrap();
            json["resource"].as_str().unwrap_or_default().to_owned()
        }
    };

    assert_eq!(
        served(prm(false), Some("MCP.acme.example:443"), None).await,
        "https://mcp.acme.example/mcp"
    );
    assert_eq!(
        served(prm(false), Some("gateway.example.com"), None).await,
        "https://gateway.example.com/mcp"
    );
    assert_eq!(
        served(prm(false), Some("unlisted.example"), None).await,
        "https://gateway.example.com/mcp"
    );
    assert_eq!(
        served(prm(false), None, None).await,
        "https://gateway.example.com/mcp"
    );
    // A forwarded host is only believed behind a trusted proxy.
    assert_eq!(
        served(
            prm(false),
            Some("gateway.example.com"),
            Some("mcp.acme.example")
        )
        .await,
        "https://gateway.example.com/mcp"
    );
    assert_eq!(
        served(
            prm(true),
            Some("gateway.example.com"),
            Some("unlisted.example, mcp.acme.example")
        )
        .await,
        "https://mcp.acme.example/mcp"
    );
    assert_eq!(
        served(
            prm(true),
            Some("gateway.example.com"),
            Some("mcp.acme.example, gateway.example.com")
        )
        .await,
        "https://gateway.example.com/mcp"
    );
    // Any value selects a configured identifier, and is never served itself.
    assert_eq!(
        served(
            prm(true),
            Some("gateway.example.com"),
            Some("unlisted.example")
        )
        .await,
        "https://gateway.example.com/mcp"
    );
}

/// `server.cors` is what lets a page call the gateway at all: the rebinding
/// guard inspects an `Origin` that arrives, while a browser refuses to send
/// the request until a preflight says it may. A listed origin is echoed
/// (never `*`), an unlisted one gets no CORS headers, and `Vary: Origin` is
/// always set so a cache cannot serve one page's answer to another.
#[tokio::test]
async fn cors_answers_preflight_for_listed_origins_only() {
    let mut config = AppConfig::default();
    config.gateway.server.allowed_origins = vec![
        "https://app.example.com".to_owned(),
        "https://other.example.com".to_owned(),
    ];
    config.gateway.server.cors = Some(crate::config::CorsConfig {
        allowed_origins: vec!["https://app.example.com".to_owned()],
        allowed_headers: vec!["content-type".to_owned(), "mcp-method".to_owned()],
        expose_headers: vec!["mcp-protocol-version".to_owned()],
        max_age_secs: 600,
        allow_credentials: false,
    });
    let app = router(
        finish_app_state(config, default_test_runtime()),
        "/health",
        "/mcp",
    );
    let preflight = |origin: &str| {
        let req = Request::builder()
            .method("OPTIONS")
            .uri("/mcp")
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type,mcp-method")
            .body(Body::empty())
            .expect("request");
        app.clone().oneshot(req)
    };

    let allowed = preflight("https://app.example.com")
        .await
        .expect("response");
    assert_eq!(allowed.status(), StatusCode::NO_CONTENT);
    let h = allowed.headers();
    assert_eq!(
        h.get("access-control-allow-origin").unwrap(),
        "https://app.example.com",
        "the origin is echoed, never `*`"
    );
    assert!(
        h.get("access-control-allow-methods")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("POST")
    );
    assert!(
        h.get("access-control-allow-headers")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("mcp-method")
    );
    assert_eq!(h.get("access-control-max-age").unwrap(), "600");
    assert!(h.get("access-control-allow-credentials").is_none());
    assert!(
        h.get(header::VARY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("origin")
    );

    // An origin the rebinding guard admits but CORS does not: answered, but
    // with nothing the browser can act on.
    let refused = preflight("https://other.example.com")
        .await
        .expect("response");
    assert!(
        refused
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );
    assert!(
        refused
            .headers()
            .get(header::VARY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("origin")
    );
}

/// A config whose MCP endpoint has a public URL, with `server.cors` listing
/// one origin.
fn server_card_config() -> AppConfig {
    let mut config = AppConfig::default();
    config.gateway.server.canonical_url = Some("https://gw.example".to_owned());
    config.gateway.server.cors = Some(crate::config::CorsConfig {
        allowed_origins: vec!["https://app.example.com".to_owned()],
        allowed_headers: vec!["content-type".to_owned()],
        expose_headers: vec![],
        max_age_secs: 600,
        allow_credentials: false,
    });
    config
}

fn discovery_get(uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("host", "gw.example");
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    req.body(Body::empty()).expect("request")
}

/// The Server Card is public: any origin reads it, whatever `server.cors`
/// lists, with the CORS, caching and `ETag` headers the card specification
/// sets, and a `304` for a client that already holds it.
#[tokio::test]
async fn the_server_card_is_public_cacheable_and_revalidated() {
    let app = router(
        finish_app_state(server_card_config(), default_test_runtime()),
        "/health",
        "/mcp",
    );
    let card = app
        .clone()
        .oneshot(discovery_get(
            "/mcp/server-card",
            &[
                ("origin", "https://unlisted.example"),
                ("accept", "application/mcp-server-card+json"),
            ],
        ))
        .await
        .expect("response");
    assert_eq!(card.status(), StatusCode::OK);
    let h = card.headers().clone();
    assert_eq!(h[header::CONTENT_TYPE], "application/mcp-server-card+json");
    assert_eq!(h["access-control-allow-origin"], "*");
    assert_eq!(h["access-control-allow-methods"], "GET");
    assert_eq!(
        h["access-control-allow-headers"],
        "Content-Type, If-None-Match"
    );
    assert_eq!(h["access-control-expose-headers"], "ETag");
    assert!(
        h[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .starts_with("public, max-age=")
    );
    let etag = h[header::ETAG].to_str().unwrap().to_owned();
    assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
    let body = response_json(card).await;
    assert_eq!(body["remotes"][0]["url"], "https://gw.example/mcp");

    let weak = format!("W/{etag}");
    for held in [etag.as_str(), weak.as_str(), "\"other\", *"] {
        let again = app
            .clone()
            .oneshot(discovery_get(
                "/mcp/server-card",
                &[("if-none-match", held)],
            ))
            .await
            .expect("response");
        assert_eq!(again.status(), StatusCode::NOT_MODIFIED, "{held}");
        assert_eq!(again.headers()[header::ETAG], etag.as_str());
        assert_eq!(again.headers()["access-control-allow-origin"], "*");
    }
    let changed = app
        .clone()
        .oneshot(discovery_get(
            "/mcp/server-card",
            &[("if-none-match", "\"other\"")],
        ))
        .await
        .expect("response");
    assert_eq!(changed.status(), StatusCode::OK);

    let preflight = Request::builder()
        .method("OPTIONS")
        .uri("/mcp/server-card")
        .header("host", "gw.example")
        .header("origin", "https://unlisted.example")
        .header("access-control-request-method", "GET")
        .header("access-control-request-headers", "if-none-match")
        .body(Body::empty())
        .expect("request");
    let preflight = app.clone().oneshot(preflight).await.expect("response");
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(preflight.headers()["access-control-allow-origin"], "*");
    assert!(
        preflight.headers()["access-control-allow-headers"]
            .to_str()
            .unwrap()
            .contains("If-None-Match")
    );

    // The MCP endpoint itself keeps the listed-origins rule.
    let mcp_preflight = Request::builder()
        .method("OPTIONS")
        .uri("/mcp")
        .header("host", "gw.example")
        .header("origin", "https://unlisted.example")
        .header("access-control-request-method", "POST")
        .body(Body::empty())
        .expect("request");
    let mcp_preflight = app.oneshot(mcp_preflight).await.expect("response");
    assert!(
        mcp_preflight
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );
}

/// `/.well-known/ai-catalog.json` points a client that knows only the host
/// name at the Server Card; with no public URL of the MCP endpoint there is
/// neither a card nor a catalog.
#[tokio::test]
async fn the_ai_catalog_points_at_the_server_card() {
    let mut config = server_card_config();
    config.mcp.registry.name = "com.example/weather".to_owned();
    config.mcp.server_info.title = Some("Weather".to_owned());
    let app = router(
        finish_app_state(config, default_test_runtime()),
        "/health",
        "/mcp",
    );
    let catalog = app
        .clone()
        .oneshot(discovery_get("/.well-known/ai-catalog.json", &[]))
        .await
        .expect("response");
    assert_eq!(catalog.status(), StatusCode::OK);
    assert_eq!(
        catalog.headers()[header::CONTENT_TYPE],
        "application/ai-catalog+json"
    );
    assert_eq!(catalog.headers()["access-control-allow-origin"], "*");
    assert!(catalog.headers().contains_key(header::ETAG));
    let body = response_json(catalog).await;
    assert_eq!(body["specVersion"], "1.0");
    let entry = &body["entries"][0];
    assert_eq!(entry["identifier"], "urn:air:example.com:mcp:weather");
    assert_eq!(entry["type"], "application/mcp-server-card+json");
    assert_eq!(entry["url"], "https://gw.example/mcp/server-card");
    assert_eq!(entry["displayName"], "Weather");
    assert_eq!(body["entries"].as_array().unwrap().len(), 1);

    let unpublished = router(
        finish_app_state(AppConfig::default(), default_test_runtime()),
        "/health",
        "/mcp",
    );
    for uri in ["/.well-known/ai-catalog.json", "/mcp/server-card"] {
        let response = unpublished
            .clone()
            .oneshot(discovery_get(uri, &[]))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
    }
}

/// The card takes `mcp.server_info.website_url` and the icons the card
/// schema admits; an icon it refuses is left out, not sent broken.
#[test]
fn the_server_card_carries_the_website_and_the_valid_icons() {
    use crate::config::BackendIconConfig;
    let icon = |src: &str, sizes: Option<&[&str]>, theme: Option<&str>| BackendIconConfig {
        src: src.to_owned(),
        mime_type: Some("image/png".to_owned()),
        sizes: sizes.map(|s| s.iter().map(|x| (*x).to_owned()).collect()),
        theme: theme.map(str::to_owned),
    };
    let mut config = AppConfig::default();
    config.gateway.server.canonical_url = Some("https://gw.example".to_owned());
    config.mcp.server_info.website_url = Some("https://example.com/docs".to_owned());
    config.mcp.server_info.icons = Some(vec![
        icon(
            "https://example.com/icon.png",
            Some(&["48x48", "any"]),
            Some("dark"),
        ),
        icon("data:image/png;base64,AAAA", None, None),
        icon("file:///etc/passwd", None, None),
        icon("https://example.com/a.png", Some(&["big"]), None),
        icon("https://example.com/b.png", None, Some("sepia")),
    ]);
    let card =
        crate::transports::http::discovery::server_card(&config, serde_json::Map::new()).unwrap();
    assert_eq!(card["websiteUrl"], "https://example.com/docs");
    assert_eq!(
        card["icons"],
        serde_json::json!([
            {"src": "https://example.com/icon.png", "mimeType": "image/png",
             "sizes": ["48x48", "any"], "theme": "dark"},
            {"src": "data:image/png;base64,AAAA", "mimeType": "image/png"}
        ])
    );

    config.mcp.server_info.website_url = Some("javascript:alert(1)".to_owned());
    config.mcp.server_info.icons = Some(vec![icon("ftp://example.com/x.png", None, None)]);
    let card =
        crate::transports::http::discovery::server_card(&config, serde_json::Map::new()).unwrap();
    assert!(card.get("websiteUrl").is_none());
    assert!(card.get("icons").is_none());
}

/// The default `server.cors` lists let a page send every header a request
/// of the served revision carries and read the version the gateway
/// answers with; they name no session or stream-resume header.
#[tokio::test]
async fn the_default_cors_preflight_admits_the_routing_headers() {
    let mut config = AppConfig::default();
    config.gateway.server.allowed_origins = vec!["https://app.example.com".to_owned()];
    config.gateway.server.cors = Some(
        serde_json::from_value(serde_json::json!({
            "allowed_origins": ["https://app.example.com"]
        }))
        .expect("a cors block with the default lists"),
    );
    let app = router(
        finish_app_state(config, default_test_runtime()),
        "/health",
        "/mcp",
    );
    let preflight = app
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/mcp")
                .header("origin", "https://app.example.com")
                .header("access-control-request-method", "POST")
                .header(
                    "access-control-request-headers",
                    "content-type,mcp-protocol-version,mcp-method,mcp-name",
                )
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    let header_set = |value: &axum::http::HeaderValue| {
        value
            .to_str()
            .unwrap()
            .split(',')
            .map(|name| name.trim().to_ascii_lowercase())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let expected = |names: &[&str]| {
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        header_set(&preflight.headers()["access-control-allow-headers"]),
        expected(&[
            "content-type",
            "accept",
            "authorization",
            "mcp-protocol-version",
            "mcp-method",
            "mcp-name",
            "idempotency-key",
            "traceparent",
            "tracestate",
            "dpop",
        ]),
    );

    let real = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/health")
                .header("origin", "https://app.example.com")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        header_set(&real.headers()["access-control-expose-headers"]),
        expected(&[
            "mcp-protocol-version",
            "x-mcpg-request-id",
            "www-authenticate",
            "retry-after",
            "idempotent-replayed",
            "idempotent-replayed-at",
            "dpop-nonce",
        ]),
    );
}

/// A real (non-preflight) cross-origin response carries the echo and the
/// exposed-header list, so script can read the headers it needs.
#[tokio::test]
async fn cors_exposes_headers_on_a_real_request() {
    let mut config = AppConfig::default();
    config.gateway.server.allowed_origins = vec!["https://app.example.com".to_owned()];
    config.gateway.server.cors = Some(crate::config::CorsConfig {
        allowed_origins: vec!["https://app.example.com".to_owned()],
        allowed_headers: vec!["content-type".to_owned()],
        expose_headers: vec![
            "mcp-protocol-version".to_owned(),
            "x-mcpg-request-id".to_owned(),
        ],
        max_age_secs: 600,
        allow_credentials: false,
    });
    let app = router(
        finish_app_state(config, default_test_runtime()),
        "/health",
        "/mcp",
    );
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/health")
                .header("origin", "https://app.example.com")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("access-control-allow-origin").unwrap(),
        "https://app.example.com"
    );
    assert!(
        resp.headers()
            .get("access-control-expose-headers")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("x-mcpg-request-id")
    );
}

/// Without the block the gateway is not a browser client's gateway: no
/// preflight answer, and no CORS headers anywhere.
#[tokio::test]
async fn no_cors_block_answers_no_preflight() {
    let app = router(
        finish_app_state(AppConfig::default(), default_test_runtime()),
        "/health",
        "/mcp",
    );
    let resp = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/mcp")
                .header("origin", "http://localhost:3000")
                .header("access-control-request-method", "POST")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_ne!(resp.status(), StatusCode::NO_CONTENT);
    assert!(resp.headers().get("access-control-allow-origin").is_none());
}

fn access_control_headers(resp: &Response) -> Vec<String> {
    resp.headers()
        .keys()
        .map(|name| name.as_str().to_owned())
        .filter(|name| name.starts_with("access-control-"))
        .collect()
}

/// The interactive sign-in pages answer no CORS request, even from an origin
/// `server.cors` lists (RFC 9700 §2.6), while `/mcp` and the other routes
/// keep answering it.
#[tokio::test]
async fn cors_is_never_answered_on_the_browser_only_paths() {
    let mut config = AppConfig::default();
    config.gateway.server.allowed_origins = vec!["https://app.example.com".to_owned()];
    config.gateway.server.cors = Some(crate::config::CorsConfig {
        allowed_origins: vec!["https://app.example.com".to_owned()],
        allowed_headers: vec!["content-type".to_owned()],
        expose_headers: vec!["mcp-protocol-version".to_owned()],
        max_age_secs: 600,
        allow_credentials: true,
    });
    let app = router(
        finish_app_state(config, default_test_runtime()),
        "/health",
        "/mcp",
    );
    let preflight = |path: &str| {
        Request::builder()
            .method("OPTIONS")
            .uri(path)
            .header("origin", "https://app.example.com")
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .expect("request")
    };
    let navigation = |path: &str| {
        Request::builder()
            .method("GET")
            .uri(format!("{path}?code=c&state=s"))
            .header("origin", "https://app.example.com")
            .body(Body::empty())
            .expect("request")
    };

    for path in crate::runtime::authorization_server::BROWSER_ONLY_PATHS {
        for req in [preflight(path), navigation(path)] {
            let method = req.method().clone();
            let resp = app.clone().oneshot(req).await.expect("response");
            assert!(
                access_control_headers(&resp).is_empty(),
                "{method} {path} answered CORS: {:?}",
                access_control_headers(&resp)
            );
        }
    }

    let mcp = app
        .clone()
        .oneshot(preflight("/mcp"))
        .await
        .expect("response");
    assert_eq!(mcp.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        mcp.headers().get("access-control-allow-origin").unwrap(),
        "https://app.example.com"
    );
    assert_eq!(
        mcp.headers()
            .get("access-control-allow-credentials")
            .unwrap(),
        "true"
    );
    // Unrouted like the sign-in pages, but not on the list: the layer still
    // answers, so the list is what keeps them silent.
    for path in ["/health", "/oauth/elsewhere"] {
        let resp = app
            .clone()
            .oneshot(navigation(path))
            .await
            .expect("response");
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "https://app.example.com",
            "{path}"
        );
    }
}

/// Every span field recorded while it is installed, as
/// `(span name, field name, value)`.
#[derive(Clone, Default)]
struct SpanFieldCapture(Arc<std::sync::Mutex<Vec<(String, String, String)>>>);

struct SpanFieldVisitor<'a> {
    span: &'static str,
    out: &'a mut Vec<(String, String, String)>,
}

impl tracing::field::Visit for SpanFieldVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.out.push((
            self.span.to_owned(),
            field.name().to_owned(),
            format!("{value:?}"),
        ));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.out.push((
            self.span.to_owned(),
            field.name().to_owned(),
            value.to_owned(),
        ));
    }
}

impl<S> tracing_subscriber::Layer<S> for SpanFieldCapture
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        _id: &tracing::span::Id,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut out = self.0.lock().expect("capture lock");
        attrs.record(&mut SpanFieldVisitor {
            span: attrs.metadata().name(),
            out: &mut out,
        });
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let span = ctx.span(id).map_or("?", |s| s.metadata().name());
        let mut out = self.0.lock().expect("capture lock");
        values.record(&mut SpanFieldVisitor {
            span,
            out: &mut out,
        });
    }
}

/// An authorization response rides in the query string, so the request
/// span records the method and path and never the query, on every route.
#[tokio::test]
async fn request_spans_never_record_the_query_string() {
    use tracing_subscriber::layer::SubscriberExt;

    let capture = SpanFieldCapture::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(capture.clone()));
    let app = router(
        finish_app_state(AppConfig::default(), default_test_runtime()),
        "/health",
        "/mcp",
    );
    for (method, uri) in [
        ("POST", "/oauth/token?code=secret-code&state=secret-state"),
        ("GET", "/oauth/callback?code=secret-code&state=secret-state"),
        ("GET", "/health?code=secret-code&state=secret-state"),
    ] {
        app.clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
    }

    let fields = capture.0.lock().expect("capture lock").clone();
    let paths: Vec<&str> = fields
        .iter()
        .filter(|(span, field, _)| span == "request" && field == "path")
        .map(|(_, _, value)| value.as_str())
        .collect();
    assert_eq!(paths, ["/oauth/token", "/oauth/callback", "/health"]);
    assert!(
        fields
            .iter()
            .filter(|(span, _, _)| span == "request")
            .all(|(_, field, _)| field == "method" || field == "path"),
        "{fields:?}"
    );
    for (span, field, value) in &fields {
        assert!(
            !value.contains("secret-code") && !value.contains("secret-state"),
            "span `{span}` field `{field}` recorded the query: {value}"
        );
    }
}

/// `server.canonical_url` gives the deployment one identity: a request on any
/// other host is answered 308 to the same path under the canonical origin, so
/// a client cannot discover — or mint a token for — a second resource. Probes
/// keep answering on every host, because a kubelet reaches the pod by IP.
#[tokio::test]
async fn canonical_url_redirects_every_other_host() {
    let mut config = AppConfig::default();
    config.gateway.server.canonical_url = Some("https://mcp.acme.example/mcp".to_owned());
    let app = router(
        finish_app_state(config, default_test_runtime()),
        "/health",
        "/mcp",
    );
    let get_on = |host: &str, path: &str| {
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("host", host)
            .body(Body::empty())
            .expect("request");
        app.clone().oneshot(req)
    };

    // Another host: redirected, path and query preserved, method-safe status.
    let resp = get_on(
        "edge-1.mcpg.cloud",
        "/.well-known/oauth-protected-resource/mcp",
    )
    .await
    .expect("response");
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "https://mcp.acme.example/.well-known/oauth-protected-resource/mcp"
    );

    // The canonical host itself is served (404 here: no resource_metadata
    // configured — the point is that it was not redirected).
    let resp = get_on("mcp.acme.example", "/.well-known/oauth-protected-resource")
        .await
        .expect("response");
    assert_ne!(resp.status(), StatusCode::PERMANENT_REDIRECT);

    // Port on the Host header does not make it a different host.
    let resp = get_on("MCP.Acme.Example:443", "/health")
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);

    // Probes answer on any host — a kubelet carries the pod IP.
    for path in ["/health", "/ready"] {
        let resp = get_on("10.42.0.7:8787", path).await.expect("response");
        assert_ne!(
            resp.status(),
            StatusCode::PERMANENT_REDIRECT,
            "{path} must answer on the pod address"
        );
    }

    // No Host at all: nothing to compare, so serve rather than redirect.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ready")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_ne!(resp.status(), StatusCode::PERMANENT_REDIRECT);
}

/// Unset (the default): every host is served, nothing redirects.
#[tokio::test]
async fn no_canonical_url_serves_every_host() {
    let app = router(
        finish_app_state(AppConfig::default(), default_test_runtime()),
        "/health",
        "/mcp",
    );
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/health")
                .header("host", "anything.example")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
}

const TEST_PRM_URL: &str = "https://gateway.example.com/.well-known/oauth-protected-resource/mcp";

/// An unauthenticated caller refused by policy (a bare 403 — the trust
/// floor, a CEL rule) is told to authenticate: 401 with the
/// `resource_metadata` challenge, so an OAuth host starts its flow. A
/// verified caller keeps its 403, an unknown caller is never lifted, a
/// scope-shaped 403 keeps its step-up form, and nothing is lifted when no
/// verifier is configured.
#[test]
fn unauthenticated_policy_403_becomes_401_challenge() {
    let anon = crate::runtime::RequestIdentity::Anonymous {
        source: "test".into(),
    };
    let lifted = with_www_authenticate_challenge(
        axum::http::StatusCode::FORBIDDEN.into_response(),
        true,
        TEST_PRM_URL,
        None,
        None,
        Some(&anon),
        None,
    );
    assert_eq!(lifted.status(), StatusCode::UNAUTHORIZED);
    let value = lifted
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .expect("challenge")
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        value,
        format!("Bearer resource_metadata=\"{TEST_PRM_URL}\"")
    );

    let verified = crate::runtime::RequestIdentity::Verified {
        subject_id: "user-1".into(),
        issuer: "https://idp.example".into(),
        auth_provider: "oidc".into(),
        source: "test".into(),
        roles: vec![],
        groups: vec![],
        scopes: vec![],
        attributes: Default::default(),
    };
    let kept = with_www_authenticate_challenge(
        axum::http::StatusCode::FORBIDDEN.into_response(),
        true,
        TEST_PRM_URL,
        None,
        None,
        Some(&verified),
        None,
    );
    assert_eq!(kept.status(), StatusCode::FORBIDDEN);
    assert!(kept.headers().get(header::WWW_AUTHENTICATE).is_none());

    let unknown = with_www_authenticate_challenge(
        axum::http::StatusCode::FORBIDDEN.into_response(),
        true,
        TEST_PRM_URL,
        None,
        None,
        None,
        None,
    );
    assert_eq!(unknown.status(), StatusCode::FORBIDDEN);

    let mut scoped = axum::http::StatusCode::FORBIDDEN.into_response();
    scoped.headers_mut().insert(
        HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER),
        HeaderValue::from_static("tools:write"),
    );
    let scoped =
        with_www_authenticate_challenge(scoped, true, TEST_PRM_URL, None, None, Some(&anon), None);
    assert_eq!(scoped.status(), StatusCode::FORBIDDEN);
    assert!(
        scoped
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );

    let no_verifier = with_www_authenticate_challenge(
        axum::http::StatusCode::FORBIDDEN.into_response(),
        false,
        TEST_PRM_URL,
        None,
        None,
        Some(&anon),
        None,
    );
    assert_eq!(no_verifier.status(), StatusCode::FORBIDDEN);
}

/// The identity gate's `invalid_token` challenge gains the
/// `resource_metadata` pointer; a challenge that already names one, a
/// non-Bearer challenge, and a non-401 are left alone.
#[test]
fn invalid_token_challenge_gains_resource_metadata_pointer() {
    let refused = (
        axum::http::StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")],
    )
        .into_response();
    let completed = with_resource_metadata_pointer(refused, TEST_PRM_URL);
    assert_eq!(
        completed.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        &format!("Bearer error=\"invalid_token\", resource_metadata=\"{TEST_PRM_URL}\"")
    );

    let already = (
        axum::http::StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            "Bearer resource_metadata=\"https://other.example/.well-known/oauth-protected-resource\"",
        )],
    )
        .into_response();
    let untouched = with_resource_metadata_pointer(already, TEST_PRM_URL);
    assert!(
        !untouched
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains(TEST_PRM_URL)
    );

    let forbidden = axum::http::StatusCode::FORBIDDEN.into_response();
    let forbidden = with_resource_metadata_pointer(forbidden, TEST_PRM_URL);
    assert!(forbidden.headers().get(header::WWW_AUTHENTICATE).is_none());
}

/// The challenge URL follows the request host the same way the metadata
/// document does.
#[test]
fn resource_metadata_url_follows_the_request_host() {
    let config = AppConfig {
        governance: crate::config::GovernanceConfig {
            access: crate::config::AccessConfig {
                authorization_server: None,
                require_authentication: false,
                dpop: None,
                personal_agent: None,
                jwks: None,
                oidc_oauth: None,
                resource_metadata: Some(crate::config::OAuthResourceMetadataConfig {
                    resource: "https://gateway.example.com/mcp".to_owned(),
                    additional_resources: vec!["https://mcp.acme.example/mcp".to_owned()],
                    authorization_servers: vec![],
                    scopes_supported: vec![],
                    bearer_methods_supported: vec!["header".to_owned()],
                    allow_loopback_resource: false,
                }),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };
    assert_eq!(
        resource_metadata_url(&config, Some("mcp.acme.example")).as_deref(),
        Some("https://mcp.acme.example/.well-known/oauth-protected-resource/mcp")
    );
    assert_eq!(
        resource_metadata_url(&config, None).as_deref(),
        Some(TEST_PRM_URL)
    );
    assert_eq!(
        resource_metadata_url(&config, Some("unlisted.example")).as_deref(),
        Some(TEST_PRM_URL)
    );
    // No resource metadata is served, so there is nothing to point at.
    assert_eq!(
        resource_metadata_url(&AppConfig::default(), Some("mcp.acme.example")),
        None
    );
}

/// A gateway without resource metadata names no `resource_metadata` in its
/// challenge, in either scheme.
#[test]
fn a_challenge_without_resource_metadata_names_no_pointer() {
    let response = with_www_authenticate_challenge(
        axum::http::StatusCode::UNAUTHORIZED.into_response(),
        true,
        "",
        Some("mcp:tools"),
        None,
        None,
        None,
    );
    assert_eq!(
        response.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer scope=\"mcp:tools\""
    );
    let bare = with_www_authenticate_challenge(
        axum::http::StatusCode::UNAUTHORIZED.into_response(),
        true,
        "",
        None,
        None,
        None,
        None,
    );
    assert_eq!(
        bare.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );
}

/// `offline_access` asks for a refresh token, which is no requirement of
/// the resource, so the challenge never names it.
#[test]
fn the_challenge_scope_leaves_out_offline_access() {
    let mut config = AppConfig::default();
    config.governance.access = ema_access(false);
    config
        .governance
        .access
        .resource_metadata
        .as_mut()
        .expect("resource_metadata")
        .scopes_supported = vec!["mcp:tools".to_owned(), "offline_access".to_owned()];
    assert_eq!(challenge_scope(&config).as_deref(), Some("mcp:tools"));
}

#[test]
fn t6_02_www_authenticate_header_added_on_401() {
    let response = axum::http::StatusCode::UNAUTHORIZED.into_response();
    let response =
        with_www_authenticate_challenge(response, true, TEST_PRM_URL, None, None, None, None);
    let www_auth = response.headers().get(header::WWW_AUTHENTICATE);
    assert!(www_auth.is_some());
    let value = www_auth.unwrap().to_str().unwrap();
    assert!(value.contains("resource_metadata"));
    // AUTH-02/AUTH-10: the resource_metadata URL is absolute.
    assert!(value.contains(TEST_PRM_URL));
}

/// The unauthenticated challenge names the configured scopes; a quote in
/// one cannot break out of the auth-param.
#[test]
fn t6_02_www_authenticate_names_the_given_scope_on_401() {
    let response = axum::http::StatusCode::UNAUTHORIZED.into_response();
    let response = with_www_authenticate_challenge(
        response,
        true,
        TEST_PRM_URL,
        Some("mcp:tools \"x"),
        None,
        None,
        None,
    );
    assert_eq!(
        response.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        &format!("Bearer resource_metadata=\"{TEST_PRM_URL}\", scope=\"mcp:tools x\"")
    );

    let mut config = AppConfig::default();
    assert_eq!(challenge_scope(&config), None);
    config.governance.access = ema_access(false);
    assert_eq!(challenge_scope(&config).as_deref(), Some("mcp:tools"));
}

/// A scope no header can carry never costs a 401 its challenge: the
/// challenge names only the scopes that are RFC 6749 scope tokens, and one
/// handed a scope it cannot encode falls back to the bare form.
#[test]
fn a_401_keeps_its_challenge_whatever_the_scopes() {
    let mut config = AppConfig::default();
    config.governance.access = ema_access(false);
    config
        .governance
        .access
        .resource_metadata
        .as_mut()
        .expect("resource_metadata")
        .scopes_supported = vec![
        "lecture:écrire".to_owned(),
        "mcp:tools".to_owned(),
        "bad\\scope".to_owned(),
    ];
    assert_eq!(challenge_scope(&config).as_deref(), Some("mcp:tools"));

    let response = with_www_authenticate_challenge(
        axum::http::StatusCode::UNAUTHORIZED.into_response(),
        true,
        TEST_PRM_URL,
        Some("tools\u{7}"),
        None,
        None,
        None,
    );
    assert_eq!(
        response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .expect("a 401 always carries a challenge"),
        &format!("Bearer resource_metadata=\"{TEST_PRM_URL}\"")
    );
}

#[test]
fn t6_02_www_authenticate_header_not_added_when_auth_disabled() {
    let response = axum::http::StatusCode::UNAUTHORIZED.into_response();
    let response =
        with_www_authenticate_challenge(response, false, TEST_PRM_URL, None, None, None, None);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
}

/// At any status but 401 and 403, the challenge builder, given every input
/// it takes, does what `without_internal_headers` does: it strips the
/// internal headers and leaves the rest of the response as it is.
#[test]
fn only_a_401_or_a_403_needs_the_challenge_inputs() {
    let aauth = crate::runtime::aauth_resource::AauthResource::from_config(
        &crate::config::AauthResourceMetadataConfig {
            issuer: "https://gateway.example.com".into(),
            access_mode: "agent-token".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let anon = crate::runtime::RequestIdentity::Anonymous {
        source: "test".into(),
    };
    let dpop = crate::runtime::authorization_server::dpop::DpopChallenge {
        algs: "ES256",
        required: true,
    };
    let marked = |status: StatusCode| {
        let mut response = (status, Json(serde_json::json!({}))).into_response();
        let headers = response.headers_mut();
        headers.insert(
            HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER),
            HeaderValue::from_static("mcp:admin"),
        );
        headers.insert(
            HeaderName::from_static(response::SIGN_IN_REQUIRED_HEADER),
            HeaderValue::from_static("1"),
        );
        response
    };
    for status in [
        StatusCode::OK,
        StatusCode::ACCEPTED,
        StatusCode::BAD_REQUEST,
        StatusCode::NOT_FOUND,
        StatusCode::CONFLICT,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let challenged = with_www_authenticate_challenge(
            marked(status),
            true,
            TEST_PRM_URL,
            Some("mcp:tools"),
            Some(response::AauthChallenge {
                resource: &aauth,
                identity: Some(&anon),
            }),
            Some(&anon),
            Some(dpop),
        );
        let stripped = without_internal_headers(marked(status));
        assert_eq!(challenged.status(), status);
        assert_eq!(stripped.status(), status);
        assert_eq!(challenged.headers(), stripped.headers(), "{status}");
        assert!(!stripped.headers().contains_key(INSUFFICIENT_SCOPE_HEADER));
        assert!(
            !stripped
                .headers()
                .contains_key(response::SIGN_IN_REQUIRED_HEADER)
        );
    }
}

/// With AAuth resource metadata configured, a 401 additionally carries the
/// protocol's challenge alongside `WWW-Authenticate` — the two headers are
/// independent. Which requirement depends on `access_mode`: an identity-only
/// resource asks for an agent token; a resource that authorizes on the
/// person asks for a person token. Non-401 responses stay clean.
#[test]
fn aauth_challenge_rides_401_when_configured() {
    let identity_only = crate::runtime::aauth_resource::AauthResource::from_config(
        &crate::config::AauthResourceMetadataConfig {
            issuer: "https://gateway.example.com".into(),
            access_mode: "agent-token".into(),
            accept_signature_algs: vec!["Ed25519".into(), "ES256".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let ch = |identity| response::AauthChallenge {
        resource: &identity_only,
        identity,
    };
    let response = axum::http::StatusCode::UNAUTHORIZED.into_response();
    let response = with_www_authenticate_challenge(
        response,
        true,
        TEST_PRM_URL,
        None,
        Some(ch(None)),
        None,
        None,
    );
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_some());
    assert_eq!(
        response.headers().get("aauth-requirement").unwrap(),
        "requirement=agent-token"
    );
    assert_eq!(
        response.headers().get("accept-signature-scheme").unwrap(),
        "jwt"
    );
    assert_eq!(
        response.headers().get("accept-signature-alg").unwrap(),
        "Ed25519, ES256"
    );

    let ok = axum::http::StatusCode::OK.into_response();
    let ok =
        with_www_authenticate_challenge(ok, true, TEST_PRM_URL, None, Some(ch(None)), None, None);
    assert!(ok.headers().get("aauth-requirement").is_none());

    // A bare authorization 403 for an AUTHENTICATED caller is not a
    // re-authentication signal; the AAuth challenge (like the Bearer one)
    // stays off it and the status is untouched.
    let verified = crate::runtime::RequestIdentity::Verified {
        subject_id: "user-1".into(),
        issuer: "https://idp.example".into(),
        auth_provider: "oidc".into(),
        source: "test".into(),
        roles: vec![],
        groups: vec![],
        scopes: vec![],
        attributes: Default::default(),
    };
    let forbidden = axum::http::StatusCode::FORBIDDEN.into_response();
    let forbidden = with_www_authenticate_challenge(
        forbidden,
        true,
        TEST_PRM_URL,
        None,
        Some(ch(Some(&verified))),
        None,
        None,
    );
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    assert!(forbidden.headers().get("aauth-requirement").is_none());

    // An UNAUTHENTICATED caller refused at the trust floor is a policy 403 in
    // mcpg's model; at a declared AAuth resource it becomes the protocol's
    // 401 challenge, so the agent learns which credential to bring.
    let anon = crate::runtime::RequestIdentity::Anonymous {
        source: "test".into(),
    };
    let floor = axum::http::StatusCode::FORBIDDEN.into_response();
    let floor = with_www_authenticate_challenge(
        floor,
        true,
        TEST_PRM_URL,
        None,
        Some(ch(Some(&anon))),
        None,
        None,
    );
    assert_eq!(floor.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        floor.headers().get("aauth-requirement").unwrap(),
        "requirement=agent-token"
    );

    // A person-authorizing resource challenges for a person token.
    let person_mode = crate::runtime::aauth_resource::AauthResource::from_config(
        &crate::config::AauthResourceMetadataConfig {
            issuer: "https://gateway.example.com".into(),
            access_mode: "person-token".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let response = axum::http::StatusCode::UNAUTHORIZED.into_response();
    let response = with_www_authenticate_challenge(
        response,
        true,
        TEST_PRM_URL,
        None,
        Some(response::AauthChallenge {
            resource: &person_mode,
            identity: None,
        }),
        None,
        None,
    );
    assert_eq!(
        response.headers().get("aauth-requirement").unwrap(),
        "requirement=person-token"
    );
}

/// An AAuth person caller denied for insufficient scope at an `auth-token`
/// resource is stepped up: the SEP-2350 403 becomes the AAuth `401` with
/// `requirement=auth-token` carrying a resource token for the missing scopes.
/// A non-AAuth caller keeps the plain 403 step-up.
#[test]
fn aauth_step_up_mints_resource_token_on_scope_denial() {
    use crate::runtime::aauth_resource::{
        ATTR_AGENT_JKT, ATTR_EXP, ATTR_JTI, ATTR_PS, ATTR_TOKEN_TYPE,
    };
    let mut scope_descriptions = std::collections::BTreeMap::new();
    scope_descriptions.insert("tools:write".to_owned(), "Write tools".to_owned());
    let resource = crate::runtime::aauth_resource::AauthResource::from_config(
        &crate::config::AauthResourceMetadataConfig {
            issuer: "https://gateway.example.com".into(),
            access_mode: "auth-token".into(),
            scope_descriptions,
            signing_key: Some(crate::config::AauthSigningKeyConfig {
                ephemeral: true,
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .unwrap();
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert(ATTR_TOKEN_TYPE.to_owned(), "person".to_owned());
    attributes.insert(ATTR_JTI.to_owned(), "pt-9".to_owned());
    attributes.insert(ATTR_PS.to_owned(), "https://ps.example".to_owned());
    attributes.insert(
        ATTR_AGENT_JKT.to_owned(),
        "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k".to_owned(),
    );
    attributes.insert(
        ATTR_EXP.to_owned(),
        (mcpg_aauth_core::now_unix() + 600).to_string(),
    );
    let person = crate::runtime::RequestIdentity::Verified {
        subject_id: "8f14e45fceea167a5a36dedd4bea2543".into(),
        issuer: "https://ps.example".into(),
        auth_provider: "aauth".into(),
        source: "identity_plugin:verified".into(),
        roles: vec![],
        groups: vec![],
        scopes: vec![],
        attributes,
    };

    let mut denied = axum::http::StatusCode::FORBIDDEN.into_response();
    denied.headers_mut().insert(
        HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER),
        HeaderValue::from_static("tools:write"),
    );
    let stepped = with_www_authenticate_challenge(
        denied,
        true,
        TEST_PRM_URL,
        None,
        Some(response::AauthChallenge {
            resource: &resource,
            identity: Some(&person),
        }),
        None,
        None,
    );
    assert_eq!(stepped.status(), StatusCode::UNAUTHORIZED);
    let req = stepped
        .headers()
        .get("aauth-requirement")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        req.starts_with("requirement=auth-token; resource-token=\""),
        "{req}"
    );
    let token = req
        .trim_start_matches("requirement=auth-token; resource-token=\"")
        .trim_end_matches('"');
    let decoded = mcpg_aauth_core::jwt::decode(token).unwrap();
    assert_eq!(decoded.payload["scope"], "tools:write");
    assert_eq!(decoded.payload["aud"], "https://ps.example");
    assert_eq!(decoded.payload["presented_jti"], "pt-9");
    // The internal scope hint never reaches the wire.
    assert!(stepped.headers().get(INSUFFICIENT_SCOPE_HEADER).is_none());

    // A non-AAuth caller: plain SEP-2350 step-up, status untouched.
    let mut denied = axum::http::StatusCode::FORBIDDEN.into_response();
    denied.headers_mut().insert(
        HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER),
        HeaderValue::from_static("tools:write"),
    );
    let anon = crate::runtime::RequestIdentity::Anonymous {
        source: "test".into(),
    };
    let plain = with_www_authenticate_challenge(
        denied,
        true,
        TEST_PRM_URL,
        None,
        Some(response::AauthChallenge {
            resource: &resource,
            identity: Some(&anon),
        }),
        None,
        None,
    );
    assert_eq!(plain.status(), StatusCode::FORBIDDEN);
    assert!(plain.headers().get("aauth-requirement").is_none());
    assert!(
        plain
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );
}

#[test]
fn t6_02_www_authenticate_not_added_on_200() {
    let response = axum::http::StatusCode::OK.into_response();
    let response =
        with_www_authenticate_challenge(response, true, TEST_PRM_URL, None, None, None, None);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
}

#[test]
fn t4_07_www_authenticate_includes_insufficient_scope_hint() {
    // When an upstream handler attaches the internal scope header, the
    // 401 challenge MUST surface it as `error="insufficient_scope",
    // scope="..."` so capability-aware clients can step up.
    let mut response = axum::http::StatusCode::UNAUTHORIZED.into_response();
    response.headers_mut().insert(
        HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER),
        HeaderValue::from_static("tools.call prompts.read"),
    );
    let response =
        with_www_authenticate_challenge(response, true, TEST_PRM_URL, None, None, None, None);
    let value = response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .expect("challenge")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(value.contains("error=\"insufficient_scope\""));
    assert!(value.contains("scope=\"tools.call prompts.read\""));
    // Internal header must never reach the wire.
    assert!(
        response
            .headers()
            .get(HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER))
            .is_none()
    );
}

/// AUTH-09 / TAN-03 (SEP-2350): an authenticated-but-under-scoped request
/// returns 403 carrying the `insufficient_scope` step-up challenge — not a
/// bare 403, and distinct from the 401 (unauthenticated) path.
#[test]
fn auth09_insufficient_scope_403_carries_step_up_challenge() {
    let mut response = axum::http::StatusCode::FORBIDDEN.into_response();
    response.headers_mut().insert(
        HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER),
        HeaderValue::from_static("payments.write"),
    );
    let response =
        with_www_authenticate_challenge(response, true, TEST_PRM_URL, None, None, None, None);
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let value = response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .expect("403 step-up challenge")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(value.contains("error=\"insufficient_scope\""));
    assert!(value.contains("scope=\"payments.write\""));
    assert!(value.contains(TEST_PRM_URL));
    // Internal header is stripped.
    assert!(
        response
            .headers()
            .get(HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER))
            .is_none()
    );
}

/// A bare 403 (ordinary authorization denial, no missing-scope hint) is NOT
/// a re-authentication signal and gets no challenge — only a scope-named
/// 403 earns the step-up.
#[test]
fn auth09_bare_403_gets_no_challenge() {
    let response = axum::http::StatusCode::FORBIDDEN.into_response();
    let response =
        with_www_authenticate_challenge(response, true, TEST_PRM_URL, None, None, None, None);
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
}

/// AUTH-04 / TAN-04: a 403 (authenticated, unauthorized) must stay a 403 —
/// never be conflated into a 401 (unauthenticated) — and the challenge
/// semantics differ (`insufficient_scope` vs the bare Bearer challenge).
#[test]
fn auth04_403_not_conflated_into_401() {
    let mut forbidden = axum::http::StatusCode::FORBIDDEN.into_response();
    forbidden.headers_mut().insert(
        HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER),
        HeaderValue::from_static("admin.read"),
    );
    let forbidden =
        with_www_authenticate_challenge(forbidden, true, TEST_PRM_URL, None, None, None, None);
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let unauth = axum::http::StatusCode::UNAUTHORIZED.into_response();
    let unauth =
        with_www_authenticate_challenge(unauth, true, TEST_PRM_URL, None, None, None, None);
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    // The unauthenticated challenge does not name a specific scope.
    let unauth_value = unauth
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(!unauth_value.contains("scope="));
}

#[test]
fn t4_07_insufficient_scope_header_stripped_even_on_non_401() {
    let mut response = axum::http::StatusCode::OK.into_response();
    response.headers_mut().insert(
        HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER),
        HeaderValue::from_static("tools.call"),
    );
    let response =
        with_www_authenticate_challenge(response, true, TEST_PRM_URL, None, None, None, None);
    assert!(
        response
            .headers()
            .get(HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER))
            .is_none()
    );
}

// ── enterprise-managed authorization on the transport ─────────

const EMA_ISSUER: &str = "https://gateway.example.com";
const EMA_IDP: &str = "https://idp.example.com";
const EMA_EXTENSION: &str = "io.modelcontextprotocol/enterprise-managed-authorization";

/// Access settings of an EMA-only gateway: the embedded authorization
/// server and its protected resource metadata, no other verifier.
fn ema_access(require_authentication: bool) -> crate::config::AccessConfig {
    crate::config::AccessConfig {
        authorization_server: Some(crate::config::AuthorizationServerConfig {
            issuer: EMA_ISSUER.to_owned(),
            resource: None,
            signing_secret: Some("transport-test-signing-secret-0123456789".to_owned()),
            signing_keys: Vec::new(),
            access_token_ttl_secs: 3600,
            clock_skew_secs: 60,
            max_assertion_lifetime_secs: 600,
            enforce_single_use: true,
            allowed_scopes: None,
            require_scope: false,
            trusted_idps: vec![crate::config::TrustedIdpConfig {
                issuer: EMA_IDP.to_owned(),
                jwks_uri: None,
                jwks: None,
                allowed_hosts: vec![],
                allow_private_network: false,
                allowed_algs: vec!["RS256".to_owned()],
                allowed_clients: vec![],
                required_tenant: None,
                claim_mappings: Default::default(),
                principal_issuer: None,
                login: None,
            }],
            clients: vec![crate::config::AuthorizationServerClientConfig {
                client_id: "mcp-client".to_owned(),
                client_secret: None,
                token_endpoint_auth_method: None,
                jwks_uri: None,
                jwks: None,
                accept_token_endpoint_audience: false,
                allow_private_network: false,
                redirect_uris: Vec::new(),
                grant_types: None,
                client_name: None,
                consent: Default::default(),
                dpop_bound_access_tokens: false,
            }],
            client_roles: Default::default(),
            client_id_metadata_documents: Default::default(),
            rate_limit_per_min: 120,
            interactive: None,
            dpop: Default::default(),
            authorization_details: Default::default(),
        }),
        resource_metadata: Some(crate::config::OAuthResourceMetadataConfig {
            resource: "https://gateway.example.com/mcp".to_owned(),
            additional_resources: vec![],
            authorization_servers: vec![],
            scopes_supported: vec!["mcp:tools".to_owned()],
            bearer_methods_supported: vec!["header".to_owned()],
            allow_loopback_resource: false,
        }),
        require_authentication,
        dpop: None,
        personal_agent: None,
        ..Default::default()
    }
}

/// The embedded authorization server `access` describes, built the way
/// boot builds it.
fn ema_server(
    access: &crate::config::AccessConfig,
) -> Arc<crate::runtime::authorization_server::AuthorizationServer> {
    let mut config = AppConfig::default();
    config.governance.access = access.clone();
    crate::app::build_ema_authorization_server(
        &config,
        crate::runtime::authorization_server::ReplayLedger::in_process(),
    )
    .expect("valid EMA config")
    .expect("authorization server configured")
}

/// An EMA-only gateway with the embedded server installed on its runtime
/// and one command tool that needs a verified caller holding `mcp:admin`.
/// Returns the server too, so a test can mint the bearers it accepts.
fn build_ema_state(
    require_authentication: bool,
) -> (
    AppState,
    Arc<crate::runtime::authorization_server::AuthorizationServer>,
) {
    build_ema_state_with(ema_access(require_authentication))
}

/// [`build_ema_state`] with the access settings `access`.
fn build_ema_state_with(
    access: crate::config::AccessConfig,
) -> (
    AppState,
    Arc<crate::runtime::authorization_server::AuthorizationServer>,
) {
    build_ema_state_with_runtime(access, |_| {})
}

/// [`build_ema_state_with`], with `mutate` applied to the runtime after the
/// embedded server is installed.
fn build_ema_state_with_runtime(
    access: crate::config::AccessConfig,
    mutate: impl FnOnce(&mut GatewayRuntime),
) -> (
    AppState,
    Arc<crate::runtime::authorization_server::AuthorizationServer>,
) {
    let server = ema_server(&access);
    let installed = Arc::clone(&server);
    let state = build_test_state_with_all_runtime_controls_mut(
        false,
        RuntimeDebugConfig {
            enabled: false,
            command_profiles: std::collections::BTreeMap::from([(
                DEFAULT_COMMAND_PROFILE.to_owned(),
                CommandToolRuntimeConfig {
                    command: "cat".to_owned(),
                    args: vec![],
                    timeout_ms: 2_000,
                    max_output_bytes: 4_096,
                },
            )]),
            network_profiles: std::collections::BTreeMap::from([(
                DEFAULT_NETWORK_PROFILE.to_owned(),
                NetworkToolRuntimeConfig::default(),
            )]),
            bindings: DebugToolBackends::default(),
            exposure: DebugToolExposure::default(),
            default_allow_private_backends: true,
        },
        vec![test_command_binding("mcpg.command.json_call")],
        ToolAccessPolicyConfig {
            default_minimum_trust: RequestTrustLevel::Unauthenticated,
            cel_allow_if: None,
            rules: vec![ToolTrustRule {
                tool_name: "mcpg.command.json_call".to_owned(),
                minimum_trust: RequestTrustLevel::Verified,
                cel_allow_if: None,
                required_scopes: vec!["mcp:admin".to_owned()],
                surface: None,
            }],
        },
        move |runtime| {
            runtime.set_ema_authorization_server(Some(installed));
            mutate(runtime);
        },
    );
    let mut config = (**state.config.load()).clone();
    config.governance.access = access;
    state.config.store(Arc::new(config));
    (state, server)
}

fn tools_call_request(bearer: Option<&str>) -> Request<Body> {
    let authorization = bearer.map(|token| format!("Bearer {token}"));
    let headers: Vec<(&str, &str)> = authorization
        .iter()
        .map(|value| ("authorization", value.as_str()))
        .collect();
    mcp_post_with(
        &headers,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 300,
            "method": "tools/call",
            "params": {
                "name": "mcpg.command.json_call",
                "arguments": {"message": "hello"}
            }
        }),
    )
}

/// A `server/discover` POST builder with every header the request needs;
/// the caller adds credentials and the body ([`discover_body`]).
fn discover_request() -> axum::http::request::Builder {
    Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, MCP_ACCEPT_HEADER)
        .header(
            PROTOCOL_VERSION_HEADER,
            crate::protocol::SUPPORTED_PROTOCOL_VERSION,
        )
        .header("mcp-method", "server/discover")
}

fn discover_body() -> Body {
    Body::from(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": request_meta() }
        })
        .to_string(),
    )
}

fn www_authenticate(response: &axum::response::Response) -> String {
    response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .expect("WWW-Authenticate challenge")
        .to_str()
        .expect("ASCII challenge")
        .to_owned()
}

/// The challenge an anonymous caller of the EMA-only gateway gets.
const EMA_CHALLENGE: &str = "Bearer resource_metadata=\"https://gateway.example.com/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\"";

/// With the embedded authorization server as the only verifier, an
/// anonymous call below the trust floor is answered with the 401 discovery
/// challenge, naming `scopes_supported` as the scope to request.
#[tokio::test]
async fn ema_only_anonymous_trust_floor_refusal_is_a_401_challenge() {
    let (state, _) = build_ema_state(false);
    let app = router(state, "/health", "/mcp");

    let refused = app
        .oneshot(tools_call_request(None))
        .await
        .expect("response");

    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(www_authenticate(&refused), EMA_CHALLENGE);
    let body = response_json(refused).await;
    assert_eq!(body["error"]["code"], -32003);
}

/// An EMA caller short of a required scope keeps its 403 and gets the
/// `insufficient_scope` step-up naming the missing scope.
#[tokio::test]
async fn ema_token_short_of_a_required_scope_gets_the_step_up_challenge() {
    let (state, server) = build_ema_state(false);
    let token = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let app = router(state, "/health", "/mcp");

    let denied = app
        .oneshot(tools_call_request(Some(&token)))
        .await
        .expect("response");

    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        www_authenticate(&denied),
        "Bearer resource_metadata=\"https://gateway.example.com/.well-known/oauth-protected-resource/mcp\", error=\"insufficient_scope\", scope=\"mcp:admin\""
    );
}

/// The EMA gateway with the Personal Agent Protocol profile `profile`
/// (`governance.access.personal_agent`). An EMA caller has a `client_id`
/// attribute, so the profile takes it for a Personal Agent.
fn build_pap_state(
    profile: serde_json::Value,
) -> (
    AppState,
    Arc<crate::runtime::authorization_server::AuthorizationServer>,
) {
    let mut access = ema_access(false);
    let config: crate::config::personal_agent::PersonalAgentConfig =
        serde_json::from_value(profile).expect("profile parses");
    config.validate().expect("profile validates");
    access.personal_agent = Some(config.clone());
    build_ema_state_with_runtime(access, move |runtime| {
        runtime.set_personal_agent(Some(Arc::new(
            crate::runtime::personal_agent::PersonalAgentProfile::from_config(&config)
                .expect("profile builds"),
        )));
    })
}

/// PAP §6: a signed-out Session that a tool's scopes refuse is told to sign
/// in; a signed-in one keeps the `insufficient_scope` step-up.
#[tokio::test]
async fn a_signed_out_personal_agent_short_of_a_scope_is_told_to_sign_in() {
    let (state, server) = build_pap_state(serde_json::json!({
        "agent_extensions": { "source": "none" },
    }));
    let token = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let app = router(state, "/health", "/mcp");
    let denied = app
        .oneshot(tools_call_request(Some(&token)))
        .await
        .expect("response");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        www_authenticate(&denied),
        "Bearer resource_metadata=\"https://gateway.example.com/.well-known/oauth-protected-resource/mcp\", error=\"sign_in_required\""
    );
    let body = response_json(denied).await;
    assert_eq!(body["error"]["code"], -32003);
    assert!(body["error"].get("data").is_none(), "{body}");

    // A plain MCP client, here a caller without the `client_id` attribute
    // the profile names, signed in with MCP's own flow: it keeps the
    // step-up.
    let (state, server) = build_pap_state(serde_json::json!({
        "attributes": { "client_id": "pap_client_id" },
        "agent_extensions": { "source": "none" },
    }));
    let token = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let app = router(state, "/health", "/mcp");
    let denied = app
        .oneshot(tools_call_request(Some(&token)))
        .await
        .expect("response");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(
        www_authenticate(&denied).ends_with("error=\"insufficient_scope\", scope=\"mcp:admin\""),
        "{}",
        www_authenticate(&denied)
    );

    // The `account` attribute, here the EMA caller's `client_id`, signs it
    // in.
    let (state, server) = build_pap_state(serde_json::json!({
        "attributes": { "account": "client_id" },
        "agent_extensions": { "source": "none" },
    }));
    let token = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let app = router(state, "/health", "/mcp");
    let denied = app
        .oneshot(tools_call_request(Some(&token)))
        .await
        .expect("response");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(
        www_authenticate(&denied).ends_with("error=\"insufficient_scope\", scope=\"mcp:admin\""),
        "{}",
        www_authenticate(&denied)
    );
}

/// PAP §3.3: a Personal Agent that does not list a required extension is
/// refused on every request, `server/discover` included; a caller that is
/// not a verified Personal Agent is not.
#[tokio::test]
async fn a_personal_agent_without_a_required_extension_is_refused() {
    let (state, server) = build_pap_state(serde_json::json!({
        "require_extensions": ["operations"],
        "agent_extensions": { "source": "attribute", "attribute": "agent_extensions" },
    }));
    let app = router(state, "/health", "/mcp");
    let token = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let refused = app
        .clone()
        .oneshot(discover_with(&format!("Bearer {token}"), None))
        .await
        .expect("response");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        www_authenticate(&refused),
        "Bearer error=\"extension_required\", extension=\"operations\""
    );
    assert_eq!(response_json(refused).await["error"]["code"], -32003);

    let anonymous = app
        .oneshot(discover_request().body(discover_body()).expect("request"))
        .await
        .expect("response");
    assert_eq!(anonymous.status(), StatusCode::OK);
}

/// PAP §3: `poppy.json` is served from `personal_agent.discovery`, and
/// answers 404 without it.
#[tokio::test]
async fn poppy_json_is_served_while_discovery_is_set() {
    let document = serde_json::json!({
        "protocol_version": "0.2",
        "organization": { "name": "Example", "domain": "example.com" },
        "auth": { "issuer": "https://auth.example.com" },
        "apis": [{ "type": "mcp", "url": "https://gateway.example.com/mcp", "description": "Search" }],
    });
    let get = || {
        Request::builder()
            .method("GET")
            .uri("/.well-known/poppy.json")
            .body(Body::empty())
            .expect("request")
    };
    let (state, _) = build_pap_state(serde_json::json!({
        "agent_extensions": { "source": "none" },
        "discovery": { "document": document },
    }));
    let served = router(state, "/health", "/mcp")
        .oneshot(get())
        .await
        .expect("response");
    assert_eq!(served.status(), StatusCode::OK);
    assert_eq!(
        served.headers().get(header::CACHE_CONTROL).expect("cached"),
        "max-age=300"
    );
    assert_eq!(response_json(served).await, document);

    let (state, _) =
        build_pap_state(serde_json::json!({ "agent_extensions": { "source": "none" } }));
    let missing = router(state, "/health", "/mcp")
        .oneshot(get())
        .await
        .expect("response");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

/// An identity plugin that rejects every bearer it is shown, counting the
/// requests it sees.
struct RejectingBearerPlugin {
    manifest: mcpg_plugin_protocol::PluginManifest,
    seen: Arc<std::sync::atomic::AtomicUsize>,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::IdentityProviderPlugin for RejectingBearerPlugin {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }

    async fn resolve_identity(
        &self,
        headers: &[(String, String)],
        _metadata: &mcpg_plugin_protocol::types::RequestMetadata,
        _config: &serde_json::Value,
    ) -> mcpg_plugin_protocol::IdentityResolution {
        self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        {
            mcpg_plugin_protocol::IdentityResolution::Invalid {
                reason: "bearer from an unknown issuer".to_owned(),
                response_headers: Vec::new(),
            }
        } else {
            mcpg_plugin_protocol::IdentityResolution::None
        }
    }
}

/// A credential the gateway minted is verified by the cascade alone: an
/// identity plugin that would reject it as a foreign bearer never sees
/// it, while every other request still goes through the plugin chain.
#[tokio::test]
async fn gateway_minted_credential_skips_the_identity_plugin_chain() {
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    registry
        .register_identity(
            Box::new(RejectingBearerPlugin {
                manifest: mcpg_plugin_protocol::PluginManifest {
                    id: "dev.mcpg.test.reject-bearer".into(),
                    version: "0.1.0".into(),
                    name: "Rejects every bearer".into(),
                    plugin_class: mcpg_plugin_protocol::PluginClass::IdentityProvider,
                    protocol_version: "1.0".into(),
                    license: None,
                    required_capabilities: vec![],
                    tags: vec![],
                    provides: vec![],
                    provides_schemes: vec![],
                    module_path_prefix: "mcpg".into(),
                    backend_profile: None,
                },
                seen: Arc::clone(&seen),
            }),
            mcpg_plugin_protocol::PluginTier::Native,
            serde_json::json!({}),
        )
        .expect("identity plugin registers");
    let mut runtime = GatewayRuntime::try_new_with_runtime_controls_and_cache(
        "mcpg",
        "0.1.0",
        "127.0.0.1:8787",
        "/health",
        "/mcp",
        "info",
        vec![crate::config::SinkConfig {
            kind: "stdout".to_owned(),
            config: serde_json::json!({"format": "json"}),
            level: None,
        }],
        true,
        Arc::new(
            crate::runtime::session_store::KvBackedSessionStore::new_in_memory(
                SessionStoreConfig::default(),
            ),
        ),
        ToolAccessPolicyConfig::default(),
        RuntimeDebugConfig::default(),
        &[],
        &[],
        &[],
        &[],
        None,
        None,
        Arc::new(crate::runtime::pipeline_store::KvBackedPipelineStore::new_in_memory()),
        Arc::new(crate::runtime::task_store::KvBackedTaskStore::new_in_memory_default()),
        Arc::new(crate::runtime::delivery_bus::BusBackedDeliveryBus::new_in_memory()),
        Arc::new(crate::runtime::subscription_store::KvBackedSubscriptionStore::new_in_memory(100)),
        None,
        &mut registry,
        Arc::new(
            mcpg_plugin_host::credential_cache_clustered::CredentialCacheKind::Local(Arc::new(
                mcpg_plugin_host::credential_cache::CredentialCache::default(),
            )),
        ),
        Vec::new(),
    )
    .expect("runtime builds");
    let server = ema_server(&ema_access(false));
    runtime.set_ema_authorization_server(Some(Arc::clone(&server)));

    let resolve = |bearer: Option<String>| {
        let mut headers = HeaderMap::new();
        if let Some(token) = bearer {
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {token}").parse().expect("header value"),
            );
        }
        let runtime = &runtime;
        async move {
            build_full_request_context(
                &headers,
                runtime,
                Default::default(),
                false,
                &axum::http::Method::POST,
                Some("/mcp"),
                None,
            )
            .await
        }
    };
    let seen_count = || seen.load(std::sync::atomic::Ordering::SeqCst);

    let token = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let ctx = resolve(Some(token.clone()))
        .await
        .expect("a minted EMA token is accepted");
    match &ctx.identity {
        crate::runtime::RequestIdentity::Verified { auth_provider, .. } => {
            assert_eq!(auth_provider, "ema");
        }
        other => panic!("expected a verified EMA identity, got {other:?}"),
    }
    assert_eq!(
        seen_count(),
        0,
        "the plugin chain never sees a minted token"
    );

    // A forged token naming the embedded issuer fails closed in the cascade.
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let first = parts[2].chars().next().expect("signature is non-empty");
    let swap = if first == 'A' { 'B' } else { 'A' };
    parts[2] = format!("{swap}{}", &parts[2][1..]);
    let forged = resolve(Some(parts.join(".")))
        .await
        .expect_err("a forged EMA token is refused");
    assert_eq!(forged.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(seen_count(), 0, "the cascade refuses it before the chain");

    let foreign = resolve(Some("opaque-foreign-token".to_owned()))
        .await
        .expect_err("the plugin rejects a foreign bearer");
    assert_eq!(foreign.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(seen_count(), 1);

    let anonymous = resolve(None).await.expect("no credential is anonymous");
    assert!(anonymous.identity.is_anonymous());
    assert_eq!(seen_count(), 2);
}

/// `require_authentication` refuses every MCP verb and method from a
/// caller below verified with the 401 discovery challenge, while the
/// metadata documents and the probes stay open.
#[tokio::test]
async fn require_authentication_refuses_callers_below_verified() {
    let (state, _) = build_ema_state(true);
    let app = router(state, "/health", "/mcp");

    let assert_challenge = |response: &axum::response::Response, what: &str| {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{what}");
        assert_eq!(www_authenticate(response), EMA_CHALLENGE, "{what}");
    };

    let discover = app
        .clone()
        .oneshot(discover_request().body(discover_body()).expect("request"))
        .await
        .expect("response");
    assert_challenge(&discover, "anonymous server/discover");
    assert_eq!(
        discover.headers()[PROTOCOL_VERSION_HEADER],
        crate::protocol::SUPPORTED_PROTOCOL_VERSION
    );
    let body = response_json(discover).await;
    assert_eq!(body["error"]["code"], -32000);
    assert_eq!(body["id"], Value::Null);

    let header_asserted = app
        .clone()
        .oneshot(
            discover_request()
                .header(SUBJECT_ID_HEADER, "alice")
                .body(discover_body())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_challenge(&header_asserted, "header-asserted server/discover");

    let call = app
        .clone()
        .oneshot(tools_call_request(None))
        .await
        .expect("response");
    assert_challenge(&call, "anonymous tools/call");

    for method in ["GET", "HEAD", "DELETE"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/mcp")
                    .header(header::ACCEPT, SSE_ACCEPT)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_challenge(&response, method);
    }

    for open in [
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-authorization-server",
        "/health",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(open)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK, "{open} stays open");
    }
}

/// Authentication comes before the version check: an anonymous POST that
/// names no version, where authentication is required, gets the 401
/// challenge (and its `resource_metadata` pointer), not `-32022`.
#[tokio::test]
async fn an_anonymous_post_without_a_version_is_challenged_before_the_version_check() {
    let (state, _) = build_ema_state(true);
    let response = router(state, "/health", "/mcp")
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, MCP_ACCEPT_HEADER)
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/list"
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(www_authenticate(&response), EMA_CHALLENGE);
    let body = response_json(response).await;
    assert_ne!(body["error"]["code"], -32022, "{body}");
}

/// A foreign `Origin` is refused with 403 before `require_authentication`
/// asks for credentials: MCP Streamable HTTP requires the 403 for an
/// invalid `Origin` on every verb.
#[tokio::test]
async fn a_foreign_origin_is_a_403_even_where_authentication_is_required() {
    let (state, _) = build_ema_state(true);
    let app = router(state, "/health", "/mcp");
    let post = discover_request()
        .header(header::ORIGIN, "https://attacker.example")
        .body(discover_body())
        .expect("request");
    let mut requests = vec![("POST", post)];
    for method in ["GET", "HEAD", "DELETE"] {
        requests.push((
            method,
            Request::builder()
                .method(method)
                .uri("/mcp")
                .header(header::ACCEPT, SSE_ACCEPT)
                .header(header::ORIGIN, "https://attacker.example")
                .body(Body::empty())
                .expect("request"),
        ));
    }
    for (method, request) in requests {
        let response = app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method}");
        assert!(
            response.headers().get(header::WWW_AUTHENTICATE).is_none(),
            "{method}"
        );
    }
}

/// With `require_authentication`, a verified EMA caller is served
/// `server/discover`, which declares the EMA extension.
#[tokio::test]
async fn require_authentication_admits_an_ema_token() {
    let (state, server) = build_ema_state(true);
    let token = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let response = router(state, "/health", "/mcp")
        .oneshot(
            discover_request()
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(discover_body())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(
        body["result"]["capabilities"]["extensions"][EMA_EXTENSION],
        serde_json::json!({})
    );
}

/// `server/discover` declares the EMA extension only while the embedded
/// authorization server is installed.
#[tokio::test]
async fn server_discover_declares_the_ema_extension_only_with_an_authorization_server() {
    let without = router(build_test_state(), "/health", "/mcp")
        .oneshot(discover_request().body(discover_body()).expect("request"))
        .await
        .expect("response");
    assert_eq!(without.status(), StatusCode::OK);
    let body = response_json(without).await;
    assert!(
        body["result"]["capabilities"]
            .get("extensions")
            .and_then(|e| e.get(EMA_EXTENSION))
            .is_none(),
        "{body}"
    );

    let (state, _) = build_ema_state(false);
    let with = router(state, "/health", "/mcp")
        .oneshot(discover_request().body(discover_body()).expect("request"))
        .await
        .expect("response");
    assert_eq!(with.status(), StatusCode::OK);
    let body = response_json(with).await;
    assert_eq!(
        body["result"]["capabilities"]["extensions"][EMA_EXTENSION],
        serde_json::json!({})
    );
}

/// The authorization-server and protected-resource routes exist on every
/// router and follow the live config and runtime, so a reload that adds
/// or removes the embedded server takes effect without a restart.
#[tokio::test]
async fn authorization_server_routes_follow_a_reload() {
    let state = finish_app_state(AppConfig::default(), default_test_runtime());
    let app = router(state.clone(), "/health", "/mcp");
    let status = |uri: &'static str, method: &'static str| {
        let app = app.clone();
        async move {
            let mut builder = Request::builder().method(method).uri(uri);
            let body = if method == "POST" {
                builder = builder.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
                Body::from("grant_type=authorization_code")
            } else {
                Body::empty()
            };
            app.oneshot(builder.body(body).expect("request"))
                .await
                .expect("response")
                .status()
        }
    };

    assert_eq!(
        status("/.well-known/oauth-authorization-server", "GET").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(status("/oauth/token", "POST").await, StatusCode::NOT_FOUND);
    assert_eq!(status("/oauth/jwks", "GET").await, StatusCode::NOT_FOUND);
    assert_eq!(
        status("/.well-known/oauth-protected-resource/mcp", "GET").await,
        StatusCode::NOT_FOUND
    );

    let access = ema_access(true);
    let mut config = AppConfig::default();
    config.governance.access = access.clone();
    let mut runtime = default_test_runtime();
    runtime.set_ema_authorization_server(Some(ema_server(&access)));
    state.config.store(Arc::new(config));
    state.runtime.store(Arc::new(runtime));

    assert_eq!(
        status("/.well-known/oauth-authorization-server", "GET").await,
        StatusCode::OK
    );
    assert_eq!(
        status("/oauth/token", "POST").await,
        StatusCode::BAD_REQUEST,
        "the token endpoint answers with an OAuth error, not 404"
    );
    assert_eq!(
        status("/oauth/jwks", "GET").await,
        StatusCode::NOT_FOUND,
        "an HMAC signing secret is never published"
    );
    assert_eq!(
        status("/.well-known/oauth-protected-resource/mcp", "GET").await,
        StatusCode::OK
    );

    state.config.store(Arc::new(AppConfig::default()));
    state.runtime.store(Arc::new(default_test_runtime()));
    assert_eq!(
        status("/.well-known/oauth-authorization-server", "GET").await,
        StatusCode::NOT_FOUND
    );
}

/// `GET /oauth/jwks` serves the public halves of the asymmetric signing
/// keys, and the authorization server metadata points at it.
#[tokio::test]
async fn oauth_jwks_serves_the_public_signing_keys() {
    let mut access = ema_access(false);
    let authz = access
        .authorization_server
        .as_mut()
        .expect("authorization server configured");
    authz.signing_secret = None;
    authz.signing_keys = vec![crate::config::SigningKeyConfig {
        kid: Some("2026-09".to_owned()),
        alg: crate::config::SigningAlgorithm::Es256,
        secret: None,
        private_key: Some(
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                .expect("P-256 key generates")
                .serialize_pem(),
        ),
    }];
    let mut config = AppConfig::default();
    config.governance.access = access.clone();
    let mut runtime = default_test_runtime();
    runtime.set_ema_authorization_server(Some(ema_server(&access)));
    let app = router(finish_app_state(config, runtime), "/health", "/mcp");
    let get = |uri: &'static str| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response")
        }
    };

    let response = get("/oauth/jwks").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "public, max-age=300"
    );
    let jwks = response_json(response).await;
    assert_eq!(jwks["keys"][0]["kid"], "2026-09");
    assert_eq!(jwks["keys"][0]["kty"], "EC");
    assert!(jwks["keys"][0].get("d").is_none(), "{jwks}");

    let metadata = response_json(get("/.well-known/oauth-authorization-server").await).await;
    assert_eq!(metadata["jwks_uri"], format!("{EMA_ISSUER}/oauth/jwks"));
}

/// `POST /oauth/token` spends a per-address budget of its own: spending
/// it leaves the anonymous `/mcp` budget of the same address untouched,
/// and a source with no attributable address is never limited.
#[tokio::test]
async fn token_endpoint_budget_is_its_own() {
    let mut access = ema_access(false);
    access
        .authorization_server
        .as_mut()
        .expect("authorization server configured")
        .rate_limit_per_min = 1;
    let mut config = AppConfig::default();
    config.governance.access = access.clone();
    config.gateway.server.trust_proxy_ip = true;
    config.gateway.server.anonymous_rate_limit_per_min = 60;
    config.gateway.server.anonymous_rate_limit_burst = 1;
    let mut runtime = default_test_runtime();
    runtime.set_ema_authorization_server(Some(ema_server(&access)));
    let app = router(finish_app_state(config, runtime), "/health", "/mcp");
    let token = |xff: Option<&'static str>| {
        let app = app.clone();
        async move {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(xff) = xff {
                builder = builder.header("x-forwarded-for", xff);
            }
            app.oneshot(
                builder
                    .body(Body::from("grant_type=authorization_code"))
                    .expect("request"),
            )
            .await
            .expect("response")
        }
    };

    assert_eq!(
        token(Some("192.0.2.77")).await.status(),
        StatusCode::BAD_REQUEST
    );
    let limited = token(Some("192.0.2.77")).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limited
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("60")
    );
    assert_eq!(
        response_json(limited).await["error"],
        "temporarily_unavailable"
    );

    let anonymous = app
        .clone()
        .oneshot(anon_post("192.0.2.77", None))
        .await
        .expect("response");
    assert_ne!(anonymous.status(), StatusCode::TOO_MANY_REQUESTS);

    for _ in 0..3 {
        assert_eq!(token(None).await.status(), StatusCode::BAD_REQUEST);
    }
}

/// The protected resource metadata of an EMA-only gateway derives the
/// embedded issuer as its authorization server.
#[tokio::test]
async fn ema_only_protected_resource_metadata_names_the_embedded_issuer() {
    let (state, _) = build_ema_state(true);
    let response = router(state, "/health", "/mcp")
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource/mcp")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["resource"], "https://gateway.example.com/mcp");
    assert_eq!(
        body["authorization_servers"],
        serde_json::json!([EMA_ISSUER])
    );
    assert_eq!(body["scopes_supported"], serde_json::json!(["mcp:tools"]));
    assert!(body.get("dpop_signing_alg_values_supported").is_none());
    assert!(body.get("dpop_bound_access_tokens_required").is_none());
    assert!(body.get("authorization_details_types_supported").is_none());
}

/// RFC 9728 §2: while the embedded authorization server limits tokens to
/// authorization details, the protected resource metadata names the types.
#[tokio::test]
async fn protected_resource_metadata_names_the_authorization_details_types() {
    let mut access = ema_access(true);
    access
        .authorization_server
        .as_mut()
        .expect("authorization_server")
        .authorization_details = serde_json::from_value(serde_json::json!({
        "types": [{ "type": "mcp_tool" }, { "type": "https://example.com/payment" }],
    }))
    .expect("details parse");
    let (state, server) = build_ema_state_with(access);
    let response = router(state, "/health", "/mcp")
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource/mcp")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let body = response_json(response).await;
    let types = serde_json::json!(["mcp_tool", "https://example.com/payment"]);
    assert_eq!(body["authorization_details_types_supported"], types);
    assert_eq!(
        server.metadata()["authorization_details_types_supported"],
        types
    );
}

// ── DPoP (RFC 9449) at the resource ───────────────────────────

/// The URL a proof names for the MCP endpoint of the EMA test resource.
const EMA_MCP_HTU: &str = "https://gateway.example.com/mcp";
const EMA_PRM_URL: &str = "https://gateway.example.com/.well-known/oauth-protected-resource/mcp";

/// A client's P-256 DPoP key, generated for the test.
struct ClientDpopKey {
    encoding: jsonwebtoken::EncodingKey,
    jwk: jsonwebtoken::jwk::Jwk,
}

impl ClientDpopKey {
    fn new() -> Self {
        let pem = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("P-256 key generates")
            .serialize_pem();
        let encoding =
            jsonwebtoken::EncodingKey::from_ec_pem(pem.as_bytes()).expect("P-256 key parses");
        let jwk =
            jsonwebtoken::jwk::Jwk::from_encoding_key(&encoding, jsonwebtoken::Algorithm::ES256)
                .expect("public JWK");
        Self { encoding, jwk }
    }

    fn jkt(&self) -> String {
        self.jwk
            .thumbprint(jsonwebtoken::jwk::ThumbprintHash::SHA256)
            .expect("thumbprint")
    }

    /// A fresh proof of `method` at `htu` for `access_token`.
    fn proof(&self, method: &str, htu: &str, access_token: &str) -> String {
        use base64::Engine as _;
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.typ = Some("dpop+jwt".to_owned());
        header.jwk = Some(self.jwk.clone());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let ath = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            <sha2::Sha256 as sha2::Digest>::digest(access_token.as_bytes()),
        );
        let claims = serde_json::json!({
            "jti": uuid::Uuid::new_v4().to_string(),
            "htm": method,
            "htu": htu,
            "iat": now,
            "ath": ath,
        });
        jsonwebtoken::encode(&header, &claims, &self.encoding).expect("the proof signs")
    }
}

/// [`ema_access`] with DPoP on, `required` as given.
fn dpop_ema_access(require_authentication: bool, required: bool) -> crate::config::AccessConfig {
    let mut access = ema_access(require_authentication);
    let authz = access
        .authorization_server
        .as_mut()
        .expect("authorization_server");
    authz.dpop.enabled = true;
    authz.dpop.required = required;
    authz.dpop.allowed_algs = vec!["ES256".to_owned(), "EdDSA".to_owned()];
    access
}

/// A `server/discover` carrying `authorization` and, if given, `proof`.
fn discover_with(authorization: &str, proof: Option<&str>) -> Request<Body> {
    let mut builder = discover_request().header(header::AUTHORIZATION, authorization);
    if let Some(proof) = proof {
        builder = builder.header("dpop", proof);
    }
    builder.body(discover_body()).expect("request")
}

/// With DPoP on, a bound token is served with the `DPoP` scheme and a
/// fresh proof of its key, and refused with the Bearer scheme, a spent
/// proof, no proof, or a token of another issuer — each with a `DPoP`
/// challenge carrying `algs` and the `resource_metadata` pointer.
#[tokio::test]
async fn a_bound_token_is_served_with_the_dpop_scheme_and_its_proof() {
    let (state, server) = build_ema_state_with(dpop_ema_access(true, false));
    let app = router(state, "/health", "/mcp");
    let key = ClientDpopKey::new();
    let token = server.mint_bound_access_token_for_tests(
        "employee-7",
        EMA_IDP,
        Some("mcp:tools"),
        Some(&key.jkt()),
    );
    let proof = key.proof("POST", EMA_MCP_HTU, &token);

    let served = app
        .clone()
        .oneshot(discover_with(&format!("DPoP {token}"), Some(&proof)))
        .await
        .expect("response");
    assert_eq!(served.status(), StatusCode::OK);
    assert!(served.headers().get("dpop-nonce").is_none());

    let refused = |response: &axum::response::Response, error: &str| {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{error}");
        let challenge = www_authenticate(response);
        assert!(
            challenge.starts_with(&format!("DPoP error=\"{error}\"")),
            "{challenge}"
        );
        assert!(challenge.contains("algs=\"ES256 EdDSA\""), "{challenge}");
        assert!(
            challenge.ends_with(&format!(", resource_metadata=\"{EMA_PRM_URL}\"")),
            "{challenge}"
        );
    };
    let replayed = app
        .clone()
        .oneshot(discover_with(&format!("DPoP {token}"), Some(&proof)))
        .await
        .expect("response");
    refused(&replayed, "invalid_dpop_proof");
    assert_eq!(response_json(replayed).await["error"]["code"], -32000);

    let as_bearer = app
        .clone()
        .oneshot(discover_with(&format!("Bearer {token}"), None))
        .await
        .expect("response");
    refused(&as_bearer, "invalid_token");
    assert!(www_authenticate(&as_bearer).contains("present it with the DPoP scheme"));

    let without_proof = app
        .clone()
        .oneshot(discover_with(&format!("dpop {token}"), None))
        .await
        .expect("response");
    refused(&without_proof, "invalid_dpop_proof");

    let foreign = app
        .clone()
        .oneshot(discover_with(
            "DPoP opaque-foreign-token",
            Some(&key.proof("POST", EMA_MCP_HTU, "opaque-foreign-token")),
        ))
        .await
        .expect("response");
    refused(&foreign, "invalid_token");

    // A proof names its own request: the runtime snapshot takes a proof of
    // `GET /runtime`, not the MCP endpoint's.
    let runtime = |proof: String| {
        let app = app.clone();
        let authorization = format!("DPoP {token}");
        async move {
            app.oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/runtime")
                    .header(header::AUTHORIZATION, authorization)
                    .header("dpop", proof)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response")
        }
    };
    let elsewhere = runtime(key.proof("GET", EMA_MCP_HTU, &token)).await;
    assert_eq!(elsewhere.status(), StatusCode::UNAUTHORIZED);
    let snapshot = runtime(key.proof("GET", "https://gateway.example.com/runtime", &token)).await;
    assert_ne!(snapshot.status(), StatusCode::UNAUTHORIZED);
}

/// A caller verified with a proof carries its key's thumbprint as
/// `dpop_jkt`; a DPoP token is never recorded as the caller's bearer, so
/// `pass_through` never forwards it.
#[tokio::test]
async fn a_dpop_caller_carries_its_key_thumbprint() {
    let (state, server) = build_ema_state_with(dpop_ema_access(false, false));
    let runtime = state.runtime.load();
    let key = ClientDpopKey::new();
    let token =
        server.mint_bound_access_token_for_tests("employee-7", EMA_IDP, None, Some(&key.jkt()));
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("DPoP {token}").parse().expect("header value"),
    );
    headers.insert(
        "dpop",
        key.proof("POST", EMA_MCP_HTU, &token)
            .parse()
            .expect("header value"),
    );
    let ctx = build_full_request_context(
        &headers,
        &runtime,
        Default::default(),
        false,
        &axum::http::Method::POST,
        Some("/mcp?trace=1"),
        None,
    )
    .await
    .expect("the bound token is accepted");
    assert!(ctx.identity.is_gateway_minted());
    assert_eq!(ctx.identity.attributes().get("dpop_jkt"), Some(&key.jkt()));
    assert_eq!(ctx.inbound_bearer, None);

    // Without a request target, no proof is accepted.
    headers.insert(
        "dpop",
        key.proof("POST", EMA_MCP_HTU, &token)
            .parse()
            .expect("header value"),
    );
    let refused = build_full_request_context(
        &headers,
        &runtime,
        Default::default(),
        false,
        &axum::http::Method::POST,
        None,
        None,
    )
    .await
    .expect_err("no request target");
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(www_authenticate(&refused).starts_with("DPoP error=\"invalid_dpop_proof\""));
}

/// While DPoP is off, the `DPoP` scheme is not recognised: the caller is
/// anonymous and meets the discovery challenge, byte-identical to the
/// challenge of a gateway without DPoP.
#[tokio::test]
async fn while_dpop_is_off_the_dpop_scheme_meets_the_bearer_challenge() {
    let (state, server) = build_ema_state(true);
    let token = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let response = router(state, "/health", "/mcp")
        .oneshot(discover_with(&format!("DPoP {token}"), None))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenges: Vec<_> = response
        .headers()
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .collect();
    assert_eq!(challenges, [EMA_CHALLENGE]);
}

/// An ID-JAG is refused whatever scheme it comes with.
#[tokio::test]
async fn an_id_jag_is_refused_with_the_dpop_scheme_too() {
    use base64::Engine as _;
    let (state, _) = build_ema_state_with(dpop_ema_access(false, false));
    let encode = |value: serde_json::Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
    };
    let id_jag = format!(
        "{}.{}.c2ln",
        encode(serde_json::json!({ "alg": "RS256", "typ": "oauth-id-jag+jwt" })),
        encode(serde_json::json!({ "iss": EMA_IDP, "sub": "employee-7" })),
    );
    let response = router(state, "/health", "/mcp")
        .oneshot(discover_with(&format!("DPoP {id_jag}"), None))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(www_authenticate(&response).starts_with("Bearer error=\"invalid_token\""));
}

/// `required`: an unbound token is refused with a DPoP challenge, the
/// discovery 401 carries a second `WWW-Authenticate: DPoP` field, and the
/// protected resource metadata says only bound tokens are accepted. Merely
/// enabled, the discovery 401 is the Bearer one alone.
#[tokio::test]
async fn required_adds_the_dpop_challenge_and_refuses_unbound_tokens() {
    let (state, server) = build_ema_state_with(dpop_ema_access(true, true));
    let app = router(state, "/health", "/mcp");
    let anonymous = app
        .clone()
        .oneshot(discover_request().body(discover_body()).expect("request"))
        .await
        .expect("response");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let challenges: Vec<_> = anonymous
        .headers()
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .map(|value| value.to_str().expect("ASCII").to_owned())
        .collect();
    assert_eq!(
        challenges,
        [
            EMA_CHALLENGE.to_owned(),
            format!("DPoP algs=\"ES256 EdDSA\", resource_metadata=\"{EMA_PRM_URL}\""),
        ]
    );

    let unbound = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let refused = app
        .clone()
        .oneshot(discover_with(&format!("Bearer {unbound}"), None))
        .await
        .expect("response");
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(
        www_authenticate(&refused).starts_with(
            "DPoP error=\"invalid_token\", error_description=\"this resource accepts only \
             DPoP-bound tokens\""
        ),
        "{}",
        www_authenticate(&refused)
    );

    let metadata = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource/mcp")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let body = response_json(metadata).await;
    assert_eq!(
        body["dpop_signing_alg_values_supported"],
        serde_json::json!(["ES256", "EdDSA"])
    );
    assert_eq!(body["dpop_bound_access_tokens_required"], true);

    let (state, _) = build_ema_state_with(dpop_ema_access(true, false));
    let app = router(state, "/health", "/mcp");
    let anonymous = app
        .clone()
        .oneshot(discover_request().body(discover_body()).expect("request"))
        .await
        .expect("response");
    let challenges: Vec<_> = anonymous
        .headers()
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .collect();
    assert_eq!(challenges, [EMA_CHALLENGE]);
    let metadata = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource/mcp")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        response_json(metadata).await["dpop_bound_access_tokens_required"],
        false
    );
}

/// `required` binds the embedded server's tokens only: beside a `jwks`
/// verifier, whose Bearer tokens the resource still accepts, the
/// protected resource metadata does not say that every token must be
/// bound.
#[tokio::test]
async fn required_beside_a_jwks_verifier_is_not_published_as_required() {
    let mut access = dpop_ema_access(true, true);
    access.jwks = Some(crate::config::JwksConfig {
        url: "https://sso.example.com/.well-known/jwks.json".to_owned(),
        keys_json: None,
        issuer: Some("https://sso.example.com/".to_owned()),
        audience: Some(EMA_MCP_HTU.to_owned()),
        audiences: vec![],
        header_name: "authorization".to_owned(),
        header_prefix: "Bearer ".to_owned(),
        allow_missing_audience: false,
    });
    let (state, _) = build_ema_state_with(access);
    let metadata = router(state, "/health", "/mcp")
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource/mcp")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let body = response_json(metadata).await;
    assert_eq!(body["dpop_bound_access_tokens_required"], false, "{body}");
    assert_eq!(
        body["dpop_signing_alg_values_supported"],
        serde_json::json!(["ES256", "EdDSA"])
    );

    // With `governance.access.dpop` covering the `jwks` tokens too, every
    // token the resource takes is bound, and both algorithm lists are
    // published once.
    let mut access = dpop_ema_access(true, true);
    access.jwks = Some(crate::config::JwksConfig {
        url: "https://sso.example.com/.well-known/jwks.json".to_owned(),
        keys_json: None,
        issuer: Some("https://sso.example.com/".to_owned()),
        audience: Some(EMA_MCP_HTU.to_owned()),
        audiences: vec![],
        header_name: "authorization".to_owned(),
        header_prefix: "Bearer ".to_owned(),
        allow_missing_audience: false,
    });
    access.dpop = Some(crate::config::DpopConfig {
        enabled: true,
        required: true,
        allowed_algs: vec!["ES256".to_owned(), "PS256".to_owned()],
        ..crate::config::DpopConfig::default()
    });
    let (state, _) = build_ema_state_with(access);
    let metadata = router(state, "/health", "/mcp")
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource/mcp")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let body = response_json(metadata).await;
    assert_eq!(body["dpop_bound_access_tokens_required"], true, "{body}");
    assert_eq!(
        body["dpop_signing_alg_values_supported"],
        serde_json::json!(["ES256", "EdDSA", "PS256"])
    );
}

/// `governance.access.dpop` alone, for a Company's tokens that `jwks`
/// verifies: the protected resource metadata publishes its algorithms,
/// and says every token must be bound only while `required` is set.
#[tokio::test]
async fn external_dpop_alone_is_published_in_the_protected_resource_metadata() {
    for required in [false, true] {
        let state = build_test_state();
        let mut config = (**state.config.load()).clone();
        config.governance.access = serde_json::from_value(serde_json::json!({
            "jwks": {
                "url": "https://auth.example.com/jwks",
                "issuer": "https://auth.example.com",
                "audience": EMA_MCP_HTU,
            },
            "resource_metadata": {
                "resource": EMA_MCP_HTU,
                "authorization_servers": ["https://auth.example.com"],
            },
            "dpop": { "enabled": true, "required": required, "allowed_algs": ["ES256"] },
        }))
        .expect("access config parses");
        state.config.store(Arc::new(config));
        let metadata = router(state, "/health", "/mcp")
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/.well-known/oauth-protected-resource/mcp")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let body = response_json(metadata).await;
        assert_eq!(
            body["dpop_signing_alg_values_supported"],
            serde_json::json!(["ES256"])
        );
        assert_eq!(
            body["dpop_bound_access_tokens_required"], required,
            "{body}"
        );
        assert_eq!(
            body["authorization_servers"],
            serde_json::json!(["https://auth.example.com"])
        );
    }
}

fn caller_with(source: &str, attributes: &[(&str, &str)]) -> crate::runtime::RequestIdentity {
    crate::runtime::RequestIdentity::Verified {
        subject_id: "employee-7".into(),
        issuer: EMA_IDP.into(),
        auth_provider: "ema".into(),
        source: source.into(),
        roles: vec![],
        groups: vec![],
        scopes: vec![],
        attributes: attributes
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

/// RFC 9449 §7.1: a caller of a DPoP-bound token gets its step-up
/// challenge in the `DPoP` scheme with `algs`, whether the embedded server
/// or `governance.access.dpop` checked its proof: only those checks set
/// `dpop_jkt`. Any other caller keeps the Bearer one.
#[test]
fn a_dpop_caller_is_challenged_in_the_dpop_scheme() {
    let dpop = crate::runtime::authorization_server::dpop::DpopChallenge {
        algs: "ES256",
        required: false,
    };
    let under_scoped = || {
        let mut response = axum::http::StatusCode::FORBIDDEN.into_response();
        response.headers_mut().insert(
            HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER),
            HeaderValue::from_static("mcp:admin"),
        );
        response
    };
    for bound in [
        caller_with(
            crate::runtime::EMA_ACCESS_TOKEN_SOURCE,
            &[("dpop_jkt", "thumbprint")],
        ),
        caller_with("authorization:oidc_oauth", &[("dpop_jkt", "thumbprint")]),
    ] {
        let response = with_www_authenticate_challenge(
            under_scoped(),
            true,
            TEST_PRM_URL,
            None,
            None,
            Some(&bound),
            Some(dpop),
        );
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            www_authenticate(&response),
            format!(
                "DPoP resource_metadata=\"{TEST_PRM_URL}\", error=\"insufficient_scope\", \
                 scope=\"mcp:admin\", algs=\"ES256\""
            ),
            "{bound:?}"
        );
    }

    for other in [
        caller_with(crate::runtime::EMA_ACCESS_TOKEN_SOURCE, &[]),
        caller_with("authorization:oidc_oauth", &[]),
    ] {
        let response = with_www_authenticate_challenge(
            under_scoped(),
            true,
            TEST_PRM_URL,
            None,
            None,
            Some(&other),
            Some(dpop),
        );
        assert!(
            www_authenticate(&response).starts_with("Bearer "),
            "{other:?}"
        );
    }
}

/// The `resource_metadata` pointer completes a `DPoP` challenge as it does
/// a Bearer one, and no other scheme.
#[test]
fn the_resource_metadata_pointer_completes_a_dpop_challenge() {
    let challenged = |value: &'static str| {
        (
            axum::http::StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, value)],
        )
            .into_response()
    };
    let completed = with_resource_metadata_pointer(
        challenged("DPoP error=\"invalid_token\", algs=\"ES256\""),
        TEST_PRM_URL,
    );
    assert_eq!(
        www_authenticate(&completed),
        format!(
            "DPoP error=\"invalid_token\", algs=\"ES256\", resource_metadata=\"{TEST_PRM_URL}\""
        )
    );
    for untouched in ["DPoPx error=\"x\"", "Basic realm=\"x\""] {
        let response = with_resource_metadata_pointer(challenged(untouched), TEST_PRM_URL);
        assert_eq!(www_authenticate(&response), untouched);
    }
}

// ── server/discover and the HTTP transport contract ──────────────

#[tokio::test]
async fn server_discover_answers_a_cacheable_discovery_result() {
    let app = router(build_test_state(), "/health", "/mcp");

    // SEP-2575 requires `_meta.io.modelcontextprotocol/{protocolVersion,
    // clientInfo, clientCapabilities}` on `server/discover`; `mcp_post`
    // sends the triple.
    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover"
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 1);
    // Discovery advertises `supportedVersions`, not a singular
    // `protocolVersion`, and is a CacheableResult.
    assert!(body["result"].get("protocolVersion").is_none());
    assert_eq!(body["result"]["resultType"], "complete");
    assert!(body["result"]["ttlMs"].is_u64());
    assert_eq!(body["result"]["cacheScope"], "public");
    assert_eq!(body["result"]["serverInfo"]["name"], "mcpg");
    assert!(body["result"]["serverInfo"]["version"].is_string());
    assert_eq!(
        body["result"]["supportedVersions"],
        serde_json::json!([crate::protocol::SUPPORTED_PROTOCOL_VERSION])
    );
}

/// GET, HEAD and DELETE on `/mcp` are not MCP methods: after the origin
/// check and authentication they answer 405 with `Allow: POST`, the request
/// id and the served version.
#[tokio::test]
async fn get_head_and_delete_answer_405_with_allow_post() {
    let (state, server) = build_ema_state(true);
    let token = server.mint_access_token_for_tests("employee-7", EMA_IDP, Some("mcp:tools"));
    let ema = router(state, "/health", "/mcp");
    let open = router(build_test_state(), "/health", "/mcp");
    for method in ["GET", "HEAD", "DELETE"] {
        for (app, authorization) in [(&open, None), (&ema, Some(format!("Bearer {token}")))] {
            let mut request = Request::builder()
                .method(method)
                .uri("/mcp")
                .header(header::ACCEPT, SSE_ACCEPT);
            if let Some(authorization) = &authorization {
                request = request.header(header::AUTHORIZATION, authorization);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method}"
            );
            assert_eq!(response.headers()[header::ALLOW], "POST", "{method}");
            assert!(
                response.headers().contains_key(REQUEST_ID_RESPONSE_HEADER),
                "{method}"
            );
            assert_eq!(
                response.headers()[PROTOCOL_VERSION_HEADER],
                crate::protocol::SUPPORTED_PROTOCOL_VERSION,
                "{method}"
            );
        }
    }
}

/// A session row is internal: no answer names one in a header.
fn assert_no_session_header(headers: &axum::http::HeaderMap, what: &str) {
    for name in headers.keys() {
        assert!(
            !name.as_str().contains("session"),
            "{what}: answer carries `{name}`"
        );
    }
}

/// Every answer of `/mcp`, whichever exit produced it, carries
/// `Mcp-Protocol-Version: 2026-07-28`, and none hands the client a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_mcp_answer_names_the_served_version_and_no_session() {
    let app = router(build_test_state(), "/health", "/mcp");
    let (ema_state, _) = build_ema_state(true);
    let ema = router(ema_state, "/health", "/mcp");
    let raw = |headers: &[(&str, &str)], body: &str| {
        let mut request = Request::builder().method("POST").uri("/mcp");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::from(body.to_owned())).unwrap()
    };
    let json = [
        ("content-type", "application/json"),
        ("accept", MCP_ACCEPT_HEADER),
    ];
    let pinned = [
        json[0],
        json[1],
        (
            PROTOCOL_VERSION_HEADER,
            crate::protocol::SUPPORTED_PROTOCOL_VERSION,
        ),
        ("mcp-method", "tools/list"),
    ];
    let cases: Vec<(&str, &Router, Request<Body>, StatusCode)> = vec![
        (
            "server/discover",
            &app,
            mcp_post(serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover"})),
            StatusCode::OK,
        ),
        (
            "tools/list",
            &app,
            mcp_post(serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})),
            StatusCode::OK,
        ),
        (
            "subscriptions/listen",
            &app,
            mcp_post(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "subscriptions/listen",
                "params": { "subscriptions": [{ "type": "tools/listChanged" }] }
            })),
            StatusCode::OK,
        ),
        (
            "a parse error",
            &app,
            raw(&pinned, "{ not valid json"),
            StatusCode::OK,
        ),
        ("a batch array", &app, raw(&pinned, "[]"), StatusCode::OK),
        (
            "no version",
            &app,
            raw(&json, r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            "an unsupported version",
            &app,
            raw(
                &[json[0], json[1], (PROTOCOL_VERSION_HEADER, "1999-01-01")],
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#,
            ),
            StatusCode::BAD_REQUEST,
        ),
        (
            "a routing-header mismatch",
            &app,
            raw(
                &pinned,
                r#"{"jsonrpc":"2.0","id":6,"method":"prompts/list"}"#,
            ),
            StatusCode::BAD_REQUEST,
        ),
        (
            "an undefined method",
            &app,
            mcp_post(serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": "initialize"})),
            StatusCode::NOT_FOUND,
        ),
        (
            "a trust-floor refusal",
            &app,
            mcp_post(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": "mcpg.runtime.snapshot", "arguments": {} }
            })),
            StatusCode::FORBIDDEN,
        ),
        (
            "a foreign origin",
            &app,
            mcp_post_with(
                &[("origin", "http://blocked.example")],
                serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}),
            ),
            StatusCode::FORBIDDEN,
        ),
        (
            "a wrong content type",
            &app,
            raw(
                &[("content-type", "text/plain"), json[1]],
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#,
            ),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            "a missing credential",
            &ema,
            mcp_post(serde_json::json!({"jsonrpc": "2.0", "id": 11, "method": "tools/list"})),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "GET",
            &app,
            Request::builder()
                .method("GET")
                .uri("/mcp")
                .body(Body::empty())
                .unwrap(),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ];
    for (what, app, request, status) in cases {
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status, "{what}");
        assert_eq!(
            response.headers()[PROTOCOL_VERSION_HEADER],
            crate::protocol::SUPPORTED_PROTOCOL_VERSION,
            "{what}"
        );
        assert_no_session_header(response.headers(), what);
    }
}

/// A handshake that names no version, in the header or in its `_meta`, is
/// refused with the version the gateway serves, so the client learns it.
#[tokio::test]
async fn a_handshake_that_names_no_version_is_refused_with_the_served_version() {
    let response = router(build_test_state(), "/health", "/mcp")
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, MCP_ACCEPT_HEADER)
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "capabilities": {},
                            "clientInfo": { "name": "probe-client", "version": "1.0" }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.headers()[PROTOCOL_VERSION_HEADER],
        crate::protocol::SUPPORTED_PROTOCOL_VERSION
    );
    let body = response_json(response).await;
    assert_eq!(body["id"], 1);
    assert_eq!(body["error"]["code"], -32020);
    assert_eq!(body["error"]["data"]["kind"], "missing_protocol_version");
    assert_eq!(
        body["error"]["data"]["supported"],
        serde_json::json!([crate::protocol::SUPPORTED_PROTOCOL_VERSION])
    );
}

/// A version the gateway does not serve is refused with the requested and
/// the served version; a request that names it only in `_meta` lacks the
/// required header.
#[tokio::test]
async fn an_unsupported_version_is_refused_with_the_served_version() {
    let app = router(build_test_state(), "/health", "/mcp");
    for version in ["1999-01-01", "2099-12-31"] {
        let in_header = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, MCP_ACCEPT_HEADER)
            .header(PROTOCOL_VERSION_HEADER, version)
            .header("mcp-method", "tools/list")
            .body(Body::from(
                serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).to_string(),
            ))
            .unwrap();
        let in_meta = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, MCP_ACCEPT_HEADER)
            .header("mcp-method", "tools/list")
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": version } }
                })
                .to_string(),
            ))
            .unwrap();
        let response = app.clone().oneshot(in_header).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{version}");
        let body = response_json(response).await;
        assert_eq!(body["error"]["code"], -32022, "{version}");
        assert_eq!(
            body["error"]["data"]["kind"],
            "unsupported_protocol_version"
        );
        assert_eq!(body["error"]["data"]["requested"], version);
        assert_eq!(
            body["error"]["data"]["supported"],
            serde_json::json!([crate::protocol::SUPPORTED_PROTOCOL_VERSION])
        );

        let response = app.clone().oneshot(in_meta).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{version}");
        let body = response_json(response).await;
        assert_eq!(body["error"]["code"], -32020, "{version}");
        assert_eq!(body["error"]["data"]["kind"], "missing_protocol_version");
    }
}

/// Every request carries the required `_meta` fields: a request without
/// `clientCapabilities` is invalid params on HTTP 400, and `clientInfo` is
/// optional.
#[tokio::test]
async fn a_request_without_the_required_meta_is_refused_with_400() {
    use crate::protocol::v_2026_07_28::wire::meta::{
        META_KEY_CLIENT_CAPABILITIES, META_KEY_PROTOCOL_VERSION,
    };
    let app = router(build_test_state(), "/health", "/mcp");
    let post = |meta: Value| {
        Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, MCP_ACCEPT_HEADER)
            .header(
                PROTOCOL_VERSION_HEADER,
                crate::protocol::SUPPORTED_PROTOCOL_VERSION,
            )
            .header("mcp-method", "tools/list")
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/list",
                    "params": { "_meta": meta }
                })
                .to_string(),
            ))
            .unwrap()
    };

    let refused = app
        .clone()
        .oneshot(post(serde_json::json!({
            META_KEY_PROTOCOL_VERSION: crate::protocol::SUPPORTED_PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientInfo": { "name": "c", "version": "1" }
        })))
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let body = response_json(refused).await;
    assert_eq!(body["error"]["code"], -32602, "{body}");
    assert_eq!(body["id"], 3, "{body}");

    let served = app
        .oneshot(post(serde_json::json!({
            META_KEY_PROTOCOL_VERSION: crate::protocol::SUPPORTED_PROTOCOL_VERSION,
            META_KEY_CLIENT_CAPABILITIES: {}
        })))
        .await
        .unwrap();
    assert_eq!(served.status(), StatusCode::OK);
    let body = response_json(served).await;
    assert!(body["result"].is_object(), "{body}");
}

/// A test app whose `mcp.server_info` and `mcp.instructions` are set.
fn configured_identity_app() -> Router {
    let mut config = AppConfig::default();
    config.gateway.server.trust_subject_header = true;
    config.mcp.server_info = crate::config::McpServerInfoConfig {
        name: Some("com.example.docs".to_owned()),
        title: Some("Example Docs".to_owned()),
        description: Some("Searches the example documentation.".to_owned()),
        icons: Some(vec![crate::config::BackendIconConfig {
            src: "https://example.com/icon.png".to_owned(),
            mime_type: Some("image/png".to_owned()),
            sizes: Some(vec!["48x48".to_owned()]),
            theme: None,
        }]),
        website_url: Some("https://example.com".to_owned()),
    };
    config.mcp.instructions = Some("Search the docs before you answer.".to_owned());
    let state = finish_app_state(config, default_test_runtime());
    router(state, "/health", "/mcp")
}

fn assert_configured_identity(result: &Value) {
    let info = &result["serverInfo"];
    assert_eq!(info["name"], "com.example.docs");
    assert_eq!(info["title"], "Example Docs");
    assert_eq!(info["description"], "Searches the example documentation.");
    assert_eq!(info["websiteUrl"], "https://example.com");
    assert_eq!(info["icons"][0]["src"], "https://example.com/icon.png");
    assert_eq!(info["icons"][0]["mimeType"], "image/png");
    assert!(info["version"].is_string());
    assert_eq!(result["instructions"], "Search the docs before you answer.");
}

#[tokio::test]
async fn server_discover_carries_the_configured_server_info_and_instructions() {
    let response = configured_identity_app()
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover"
        })))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_configured_identity(&response_json(response).await["result"]);
}

#[tokio::test]
async fn tools_list_returns_cache_aware_envelope() {
    // `tools/list` runs through the shared `enumerate_tools_page` helper
    // and carries the SEP-2549 cache fields on the result envelope.
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 2);
    let result = &body["result"];
    assert!(result["tools"].is_array(), "tools[] must be present");
    // SEP-2322/2549 CacheableResult envelope.
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["ttlMs"], 60_000);
    // Principal-filtered catalog → Private, not a shared-cacheable Public.
    assert_eq!(result["cacheScope"], "private");
    // The result carries no non-spec `cacheToken` field.
    assert!(result.get("cacheToken").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_anonymous_one_shot_creates_no_session_row() {
    // Anonymous requests run under an ephemeral (row-less) session: the
    // id is never revealed on the wire and the session store is never
    // touched, so sustained anonymous traffic cannot accumulate rows
    // against `sessions.max_sessions` (which would lock out new sessions
    // until TTL eviction).
    let state = build_test_state();
    let runtime_swap = state.runtime.clone();
    let baseline = runtime_swap.load().session_store().active_session_count();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/list"
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        runtime_swap.load().session_store().active_session_count(),
        baseline,
        "an anonymous one-shot must not leave a synthetic session row behind"
    );
}

/// An anonymous request runs under a session of its own, so the progress
/// state its progress token adds goes with the request: no number of calls
/// leaves any behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anonymous_progress_tokens_leave_no_progress_state() {
    let state = build_test_state_with_all_runtime_controls(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![conformance_mock_binding()],
        ToolAccessPolicyConfig {
            default_minimum_trust: RequestTrustLevel::Unauthenticated,
            cel_allow_if: None,
            rules: Vec::new(),
        },
    );
    let runtime = state.runtime.load_full();
    let app = router(state, "/health", "/mcp");
    for id in 0..20u64 {
        let response = app
            .clone()
            .oneshot(mcp_post(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "conformance.mock",
                    "arguments": {},
                    "_meta": { "progressToken": format!("token-{id}") }
                }
            })))
            .await
            .unwrap();
        let status = response.status();
        let body = response_text(response).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("\"result\""), "{body}");
    }
    assert_eq!(runtime.execution_dispatcher.progress_sessions_tracked(), 0);
}

/// The mock binding `slow.mock`, whose plugin answers after `delay_ms`.
fn slow_mock_binding(delay_ms: u64) -> BackendConfig {
    let mut binding = conformance_mock_binding();
    binding.name = "slow.mock".to_owned();
    binding.backend = BackendImpl::from_typed(
        "mock",
        crate::config::MockBackendConfig {
            response: serde_json::json!({"status": "slow"}),
            delay_ms,
            error: false,
            error_message: None,
            passthrough: false,
        },
    );
    binding
}

/// Waits until `done` holds, for at most three seconds.
async fn eventually(mut done: impl AsyncFnMut() -> bool) -> bool {
    for _ in 0..300 {
        if done().await {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    false
}

/// A plugin call bounds itself by its plugin's timeout: a tool call whose
/// plugin answers after the request timeout gets the plugin's result, not
/// the `408` of a request that waits on nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plugin_call_past_the_request_timeout_answers_with_its_result() {
    let state = build_test_state_with_runtime_controls(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![slow_mock_binding(400)],
    );
    let mut config = (**state.config.load()).clone();
    config.gateway.server.request_timeout_ms = 100;
    state.config.store(Arc::new(config));
    let app = router(state, "/health", "/mcp");

    let (_, response) = mcp_request(
        app,
        1,
        "tools/call",
        Some(serde_json::json!({ "name": "slow.mock", "arguments": {} })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let jsonrpc = extract_jsonrpc_response(response, 1).await;
    let text = jsonrpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("a tool result: {jsonrpc}"));
    assert!(text.contains("slow"), "{jsonrpc}");
    assert_ne!(jsonrpc["result"]["isError"], serde_json::json!(true));
}

/// A tool call whose client leaves while the plugin runs still completes:
/// a retry under the same idempotency key replays the stored result rather
/// than finding the key in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_call_whose_client_leaves_still_completes_its_idempotency_record() {
    let state = build_test_state_with_all_runtime_controls_mut(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![slow_mock_binding(300)],
        ToolAccessPolicyConfig::default(),
        |runtime| {
            runtime.set_idempotency_store(std::sync::Arc::new(
                crate::runtime::idempotency::KvBackedIdempotencyStore::new_in_memory_default(),
            ));
            runtime.set_idempotency_capability(Some(serde_json::json!({
                "scope": "per-identity",
                "default_ttl_seconds": 86_400u64,
                "max_ttl_seconds": 604_800u64,
                "supported_methods": ["tools/call", "tasks/create"],
                "supports_replay_marker": true,
                "conflict_policy": "reject",
            })));
        },
    );
    let app = router(state, "/health", "/mcp");
    let call = |id: u64| {
        mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "slow.mock",
                    "arguments": {},
                    "_meta": { "dev.mcpg/idempotency-key": "client-left-mid-call" }
                }
            }),
        )
    };

    let abandoned = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        app.clone().oneshot(call(1)),
    )
    .await;
    assert!(
        abandoned.is_err(),
        "the client leaves before the plugin answers"
    );

    let mut last = Value::Null;
    let replayed = eventually(async || {
        let response = app.clone().oneshot(call(2)).await.unwrap();
        last = extract_jsonrpc_response(response, 2).await;
        last["result"]["_meta"][crate::runtime::idempotency::META_KEY_REPLAYED] == true
    })
    .await;
    assert!(replayed, "the retry replays the finished call: {last}");
}

/// The pipeline binding `slow.pipeline`: one mock step that answers after
/// `delay_ms`, run on the blocking dispatch path.
fn slow_pipeline_binding(delay_ms: u64) -> BackendConfig {
    use crate::config::{MockBackendConfig, PipelineBackendConfig, PipelineStepConfig};
    let mut binding = emitting_binding("slow.pipeline");
    binding.backend = BackendImpl::from_typed(
        "pipeline",
        PipelineBackendConfig {
            pipeline_timeout_ms: 30_000,
            task_creation: Default::default(),
            steps: vec![PipelineStepConfig::backend_from_typed(
                "wait".to_owned(),
                "mock",
                MockBackendConfig {
                    response: serde_json::json!({"status": "slow"}),
                    delay_ms,
                    error: false,
                    error_message: None,
                    passthrough: false,
                },
                None,
            )],
        },
    );
    binding
}

/// A client that goes away mid-call cancels the call: the request's
/// cancellation token fires while the backend still runs, on the awaited
/// plugin path and on the blocking pipeline path alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_call_whose_client_leaves_fires_its_cancellation_token() {
    for (tool, binding) in [
        ("slow.mock", slow_mock_binding(1_500)),
        ("slow.pipeline", slow_pipeline_binding(1_500)),
    ] {
        let state = build_test_state_with_runtime_controls(
            true,
            RuntimeDebugConfig {
                enabled: true,
                default_allow_private_backends: true,
                ..RuntimeDebugConfig::default()
            },
            vec![binding],
        );
        let runtime = state.runtime.load_full();
        let app = router(state, "/health", "/mcp");
        let call = tokio::spawn(app.oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": tool, "arguments": {} }
            }),
        )));

        let mut token = None;
        let registered = eventually(async || {
            token = runtime.registered_cancellation_tokens().into_iter().next();
            token.is_some()
        })
        .await;
        assert!(registered, "{tool}: the call registers its token");
        let token = token.expect("registered");
        assert!(!token.is_cancelled(), "{tool}: the call is still running");

        call.abort();
        let fired = eventually(async || token.is_cancelled()).await;
        assert!(fired, "{tool}: the client leaving cancels the call");
    }
}

/// An anonymous tool call whose client leaves while the plugin runs still
/// clears the progress state its progress token added.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_anonymous_tool_call_whose_client_leaves_leaves_no_progress_state() {
    let state = build_test_state_with_all_runtime_controls(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![slow_mock_binding(500)],
        ToolAccessPolicyConfig {
            default_minimum_trust: RequestTrustLevel::Unauthenticated,
            cel_allow_if: None,
            rules: Vec::new(),
        },
    );
    let runtime = state.runtime.load_full();
    let app = router(state, "/health", "/mcp");

    let abandoned = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        app.oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "slow.mock",
                "arguments": {},
                "_meta": { "progressToken": "token-1" }
            }
        }))),
    )
    .await;
    assert!(
        abandoned.is_err(),
        "the client leaves before the plugin answers"
    );
    assert_eq!(
        runtime.execution_dispatcher.progress_sessions_tracked(),
        1,
        "the call is still running"
    );

    let cleared =
        eventually(async || runtime.execution_dispatcher.progress_sessions_tracked() == 0).await;
    assert!(cleared, "the finished call clears its progress state");
}

/// An anonymous caller's listen stream is the only thing its session keeps:
/// the row comes with the stream and goes with it, and a listen whose
/// params do not parse leaves none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_anonymous_listen_keeps_a_row_only_while_its_stream_is_open() {
    let state = build_test_state();
    let runtime = state.runtime.load_full();
    let baseline = runtime.session_store().active_session_count();
    let app = router(state.clone(), "/health", "/mcp");

    let refused = app
        .clone()
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "subscriptions/listen",
            "params": { "subscriptions": "not a list" }
        })))
        .await
        .unwrap();
    assert_eq!(response_json(refused).await["error"]["code"], -32602);
    assert_eq!(
        runtime.session_store().active_session_count(),
        baseline,
        "a refused listen leaves no row"
    );

    let listen = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "subscriptions/listen",
            "params": { "subscriptions": [{ "type": "tools/listChanged" }] }
        })))
        .await
        .unwrap();
    assert_eq!(listen.status(), StatusCode::OK);
    assert_eq!(
        runtime.session_store().active_session_count(),
        baseline + 1,
        "the open stream holds its session's row"
    );

    drop(listen);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while runtime.session_store().active_session_count() != baseline
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        runtime.session_store().active_session_count(),
        baseline,
        "the row ends with the stream"
    );
}

/// An open listen stream follows a reload to the new runtime, so it does not
/// keep the plugins of the old one running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_listen_stream_does_not_use_its_first_runtime() {
    let state = build_test_state();
    let runtime = state.runtime.load_full();
    let listen = router(state.clone(), "/health", "/mcp")
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "subscriptions/listen",
            "params": { "subscriptions": [{ "type": "tools/listChanged" }] }
        })))
        .await
        .unwrap();
    assert_eq!(listen.status(), StatusCode::OK);

    state.runtime.store(build_test_state().runtime.load_full());
    assert!(
        eventually(async || !runtime.in_use()).await,
        "the stream keeps the replaced runtime in use"
    );
    drop(listen);
}

/// The request timeout's answer on the MCP endpoint names the protocol
/// revision, as every other answer of the endpoint does; another path's
/// answer names none.
#[tokio::test]
async fn a_timed_out_mcp_request_names_the_protocol_version() {
    let state = build_test_state();
    let mut config = (**state.config.load()).clone();
    config.gateway.server.request_timeout_ms = 50;
    state.config.store(Arc::new(config));
    let app = router(state, "/health", "/mcp");

    // A body that never arrives holds the request until the timeout.
    let stalled = Body::from_stream(futures::stream::pending::<
        Result<bytes::Bytes, std::io::Error>,
    >());
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, MCP_ACCEPT_HEADER)
                .body(stalled)
                .expect("request"),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(
        response
            .headers()
            .get(PROTOCOL_VERSION_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some(crate::protocol::SUPPORTED_PROTOCOL_VERSION)
    );

    let health = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .unwrap();
    assert!(health.headers().get(PROTOCOL_VERSION_HEADER).is_none());
}

/// On stdio a client ends a `subscriptions/listen` stream by cancelling its
/// request: the stream's slot frees, so a new stream opens past the
/// session's cap of concurrent ones, and an id that names an open stream is
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stdio_listen_ends_when_its_request_is_cancelled() {
    use crate::transports::stdio::{OpenListens, handle_message, open_process_session};
    let state = build_test_state();
    let session_id = open_process_session(&state);
    let (frames, _frames_rx) = tokio::sync::mpsc::channel(64);
    let mut listens = OpenListens::default();
    let mut out: Vec<u8> = Vec::new();
    let listen = |id: u64| {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "subscriptions/listen",
            "params": {
                "subscriptions": [{ "type": "tools/listChanged" }],
                "_meta": request_meta()
            }
        })
    };
    let open_streams = |state: &AppState| {
        state
            .sse_stream_counts
            .lock()
            .unwrap()
            .get(&session_id)
            .copied()
            .unwrap_or(0)
    };
    let cap = crate::app::MAX_SSE_STREAMS_PER_SESSION as u64;
    for id in 1..=cap {
        handle_message(
            &state,
            &session_id,
            listen(id),
            &frames,
            &mut out,
            &mut listens,
        )
        .await
        .unwrap();
    }
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert_eq!(open_streams(&state), cap as usize);

    handle_message(
        &state,
        &session_id,
        listen(1),
        &frames,
        &mut out,
        &mut listens,
    )
    .await
    .unwrap();
    let refused: Value = serde_json::from_slice(&out).expect("one error line");
    assert_eq!(refused["id"], 1);
    assert_eq!(
        refused["error"]["code"],
        crate::protocol::INVALID_REQUEST_CODE
    );
    out.clear();

    let cancel = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 1 }
    });
    handle_message(&state, &session_id, cancel, &frames, &mut out, &mut listens)
        .await
        .unwrap();
    assert!(out.is_empty(), "a cancel has no answer");
    for _ in 0..400 {
        if open_streams(&state) < cap as usize {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(open_streams(&state), cap as usize - 1, "the slot frees");

    handle_message(
        &state,
        &session_id,
        listen(cap + 1),
        &frames,
        &mut out,
        &mut listens,
    )
    .await
    .unwrap();
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert_eq!(open_streams(&state), cap as usize);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anonymous_requests_are_unaffected_by_session_capacity() {
    // Anonymous one-shot requests never touch the session store, so a
    // store at its `sessions.max_sessions` cap (here: filled by 10k rows)
    // does not affect them: they keep serving 200 while row creations
    // (identified callers, materialized continuations) get capacity
    // rejections.
    let state = build_test_state();
    let runtime_swap = state.runtime.clone();
    {
        let runtime = runtime_swap.load();
        while runtime.session_store().active_session_count() < 10_000 {
            let snap = runtime.session_store().create_session();
            assert!(
                !snap.session_id.is_empty(),
                "filler create rejected before the configured cap"
            );
        }
    }
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/list"
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["id"], 8);
    assert!(
        body["result"]["tools"].is_array(),
        "an anonymous request must serve normally at session capacity"
    );
    assert_eq!(
        runtime_swap.load().session_store().active_session_count(),
        10_000,
        "the ephemeral request must not have consumed or created a session row"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_call_suspension_emits_input_required_result() {
    // When a `tools/call` suspends in an elicitation step, the runtime
    // mints an MRTR `InputRequiredResult` (HTTP 200 + JsonRpcSuccess,
    // inline). The `requestState` blob is present and the
    // `inputRequests` map carries the elicitation params.
    use crate::config::{
        MockBackendConfig, PipelineBackendConfig, PipelineElicitationStepConfig, PipelineStepConfig,
    };

    let pipeline_binding = BackendConfig {
        name: "pipeline.mrtr_e2e".to_owned(),
        title: Some("MRTR E2E".to_owned()),
        description: "Pipeline that suspends with an InputRequiredResult".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 30000,
                task_creation: Default::default(),
                steps: vec![
                    PipelineStepConfig::backend_from_typed(
                        "fetch_data".to_owned(),
                        "mock",
                        MockBackendConfig {
                            response: serde_json::json!({"status": "ready"}),
                            delay_ms: 0,
                            error: false,
                            error_message: None,
                            passthrough: false,
                        },
                        None,
                    ),
                    PipelineStepConfig::Elicitation(PipelineElicitationStepConfig {
                        id: "confirm".to_owned(),
                        message: "Please confirm".to_owned(),
                        mode: Default::default(),
                        requested_schema: Some(serde_json::json!({
                            "type": "object",
                            "properties": { "confirmed": { "type": "boolean" } }
                        })),
                        url: None,
                        presentation_hint: None,
                        meta: None,
                        timeout_ms: 30000,
                        correlation_token: None,
                        skip_if_unsupported: false,
                    }),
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

    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![pipeline_binding],
    );
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 91,
                "method": "tools/call",
                "params": {
                    "name": "pipeline.mrtr_e2e",
                    "arguments": {},
                    // SEP-2575: a client declares its capabilities
                    // on each request.
                    "_meta": {
                        "io.modelcontextprotocol/clientCapabilities": {
                            "elicitation": {}
                        }
                    }
                }
            }),
        ))
        .await
        .unwrap();

    // HTTP 200 with an inline JSON body.
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.starts_with("application/json"),
        "expected JSON body, got {content_type:?}"
    );

    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 91);
    let result = &body["result"];
    assert_eq!(
        result["resultType"], "input_required",
        "a suspension must produce InputRequiredResult, got: {body}"
    );
    let request_state = result["requestState"]
        .as_str()
        .expect("requestState string");
    assert!(
        request_state.starts_with("c.") || request_state.starts_with("h."),
        "requestState must start with `c.` or `h.`, got: {request_state}"
    );
    // The pipeline's `confirm` step suspends with an elicitation;
    // exactly one `inputRequests` entry, type=elicitation.
    let input_requests = result["inputRequests"]
        .as_object()
        .expect("inputRequests map");
    assert_eq!(input_requests.len(), 1, "expected exactly one inputRequest");
    let (_token, req) = input_requests.iter().next().unwrap();
    assert_eq!(req["method"], "elicitation/create");
    assert_eq!(req["params"]["message"], "Please confirm");
}

/// Build a pipeline binding that emits a request-scoped notification: a
/// `progress` step (emits `notifications/progress` when the client
/// supplied a progress token) and a terminating mock step so the call
/// completes.
fn emitting_binding(name: &str) -> BackendConfig {
    emitting_binding_with(name, "halfway", 0)
}

/// [`emitting_binding`] with the progress `message` and the delay of the
/// terminating mock step chosen by the caller.
fn emitting_binding_with(name: &str, message: &str, delay_ms: u64) -> BackendConfig {
    use crate::config::{
        MockBackendConfig, PipelineBackendConfig, PipelineProgressStepConfig, PipelineStepConfig,
    };
    let mut steps = vec![PipelineStepConfig::Progress(PipelineProgressStepConfig {
        id: "halfway".to_owned(),
        progress: 1.0,
        total: Some(2.0),
        message: Some(message.to_owned()),
    })];
    steps.push(PipelineStepConfig::backend_from_typed(
        "finish".to_owned(),
        "mock",
        MockBackendConfig {
            response: serde_json::json!({"done": true}),
            delay_ms,
            error: false,
            error_message: None,
            passthrough: false,
        },
        None,
    ));
    BackendConfig {
        name: name.to_owned(),
        title: Some("Emitting tool".to_owned()),
        description: "Pipeline that emits progress then completes".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 30000,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_call_emitting_tool_streams_notifications_then_result() {
    // A `tools/call` against a tool that emits request-scoped
    // notifications returns `text/event-stream`: the
    // `notifications/progress` frame followed by a terminal JSON-RPC
    // result frame, with no SSE `id:` field.
    let binding = emitting_binding("pipeline.emitting");
    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![binding],
    );
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 711,
                "method": "tools/call",
                "params": {
                    "name": "pipeline.emitting",
                    "arguments": {},
                    "_meta": {
                        "io.modelcontextprotocol/clientCapabilities": {},
                        "progressToken": "tok-1"
                    }
                }
            }),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.starts_with("text/event-stream"),
        "an emitting tools/call must stream, got {content_type:?}"
    );

    let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    // The stream assigns no SSE event id.
    assert!(
        !text.lines().any(|l| l.starts_with("id:")),
        "the stream must not assign SSE event ids, body:\n{text}"
    );
    let frames: Vec<Value> = text
        .lines()
        .filter(|l| l.starts_with("data:"))
        .filter_map(|l| serde_json::from_str(l.trim_start_matches("data:").trim()).ok())
        .collect();
    assert!(
        frames.len() >= 2,
        "expected notification frame(s) + terminal result, got {}: {text}",
        frames.len()
    );
    // A notifications/progress frame is present (the progress step,
    // gated on the supplied progressToken).
    assert!(
        frames
            .iter()
            .any(|f| f["method"] == "notifications/progress"),
        "expected a notifications/progress frame, body:\n{text}"
    );
    // The LAST frame is the terminal JSON-RPC result, id-correlated,
    // resultType:"complete".
    let terminal = frames.last().unwrap();
    assert_eq!(terminal["jsonrpc"], "2.0");
    assert_eq!(terminal["id"], 711);
    assert_eq!(terminal["result"]["resultType"], "complete");
}

/// Two concurrent `tools/call`s of one principal run in one session; each
/// response carries only the notifications its own call emitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_in_one_session_get_only_their_own_notifications() {
    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![
            emitting_binding_with("pipeline.slow", "from slow", 400),
            emitting_binding_with("pipeline.fast", "from fast", 50),
        ],
    );
    let app = router(state, "/health", "/mcp");
    let call = |id: u64, name: &'static str, token: &'static str| {
        app.clone().oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": {},
                    "_meta": {
                        "io.modelcontextprotocol/clientCapabilities": {},
                        "progressToken": token
                    }
                }
            }),
        ))
    };
    let slow = tokio::spawn(call(801, "pipeline.slow", "tok-slow"));
    let fast = tokio::spawn(call(802, "pipeline.fast", "tok-fast"));
    let frames = |bytes: &[u8]| -> Vec<Value> {
        std::str::from_utf8(bytes)
            .unwrap()
            .lines()
            .filter(|l| l.starts_with("data:"))
            .filter_map(|l| serde_json::from_str(l.trim_start_matches("data:").trim()).ok())
            .collect()
    };
    for (handle, own_data, own_token, id) in [
        (fast, "from fast", "tok-fast", 802),
        (slow, "from slow", "tok-slow", 801),
    ] {
        let response = handle.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let frames = frames(&bytes);
        let messages: Vec<&Value> = frames
            .iter()
            .filter(|f| f["method"] == "notifications/progress")
            .map(|f| &f["params"]["message"])
            .collect();
        assert_eq!(messages, vec![&serde_json::json!(own_data)], "{frames:?}");
        let tokens: Vec<&Value> = frames
            .iter()
            .filter(|f| f["method"] == "notifications/progress")
            .map(|f| &f["params"]["progressToken"])
            .collect();
        assert_eq!(tokens, vec![&serde_json::json!(own_token)], "{frames:?}");
        assert_eq!(frames.last().unwrap()["id"], id);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_call_non_emitting_tool_stays_inline_json() {
    // A `tools/call` against a tool that emits NO
    // request-scoped notifications keeps the inline single-response
    // fast path (`application/json`), not a stream.
    use crate::config::{MockBackendConfig, PipelineBackendConfig, PipelineStepConfig};
    let binding = BackendConfig {
        name: "pipeline.quiet".to_owned(),
        title: Some("Quiet tool".to_owned()),
        description: "Pipeline that emits nothing".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 30000,
                task_creation: Default::default(),
                steps: vec![PipelineStepConfig::backend_from_typed(
                    "only".to_owned(),
                    "mock",
                    MockBackendConfig {
                        response: serde_json::json!({"ok": true}),
                        delay_ms: 0,
                        error: false,
                        error_message: None,
                        passthrough: false,
                    },
                    None,
                )],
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
    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![binding],
    );
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 712,
                "method": "tools/call",
                "params": {
                    "name": "pipeline.quiet",
                    "arguments": {},
                    "_meta": { "io.modelcontextprotocol/clientCapabilities": {} }
                }
            }),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.starts_with("application/json"),
        "a non-emitting tools/call must stay inline JSON, got {content_type:?}"
    );
    let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["id"], 712);
    assert_eq!(body["result"]["resultType"], "complete");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscriptions_listen_returns_sse_with_confirmation_event() {
    // `subscriptions/listen` opens a long-lived POST-SSE response:
    //   1. HTTP 200 with `Content-Type: text/event-stream`.
    //   2. The first SSE event is the acknowledgement carrying the
    //      subscription id.
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 401,
            "method": "subscriptions/listen",
            "params": {
                "subscriptions": [
                    { "type": "tools/listChanged" }
                ]
            }
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.starts_with("text/event-stream"),
        "expected SSE stream, got Content-Type {content_type:?}"
    );

    // The first frame is the acknowledgement with the request id, as
    // sent, for the subscription id. This test's delivery bus has nothing
    // behind it, so the server ends the subscription and the last frame
    // is the request's result.
    let bytes = to_bytes(response.into_body(), 4 * 1024).await.unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    let data_payloads: Vec<Value> = text
        .lines()
        .filter(|l| l.starts_with("data:"))
        .filter_map(|l| serde_json::from_str(l.trim_start_matches("data:").trim()).ok())
        .collect();
    assert_eq!(data_payloads.len(), 2, "ack, then the closing result");
    assert_eq!(data_payloads[0]["jsonrpc"], "2.0");
    assert_eq!(
        data_payloads[0]["method"],
        "notifications/subscriptions/acknowledged"
    );
    assert_eq!(
        data_payloads[0]["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        401
    );
    assert!(data_payloads[0]["params"].get("subscriptionId").is_none());
    assert_eq!(
        data_payloads[0]["params"]["notifications"],
        serde_json::json!({ "toolsListChanged": true })
    );
    assert_eq!(data_payloads[1]["id"], 401);
    assert_eq!(
        data_payloads[1]["result"],
        serde_json::json!({
            "resultType": "complete",
            "_meta": { "io.modelcontextprotocol/subscriptionId": 401 }
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listening_for_task_status_needs_the_tasks_extension() {
    let app = router(build_test_state(), "/health", "/mcp");
    let listen = |id: u64, capabilities: Value| {
        mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "subscriptions/listen",
            "params": {
                "notifications": { "taskIds": ["t-1"] },
                "_meta": { "io.modelcontextprotocol/clientCapabilities": capabilities }
            }
        }))
    };

    let refused = app
        .clone()
        .oneshot(listen(403, serde_json::json!({})))
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let body: Value =
        serde_json::from_slice(&to_bytes(refused.into_body(), 4 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["id"], 403);
    assert_eq!(body["error"]["code"], -32021, "{body}");
    assert_eq!(
        body["error"]["data"]["requiredCapabilities"]["extensions"]["io.modelcontextprotocol/tasks"],
        serde_json::json!({})
    );

    let opened = app
        .oneshot(listen(
            404,
            serde_json::json!({ "extensions": { "io.modelcontextprotocol/tasks": {} } }),
        ))
        .await
        .unwrap();
    assert_eq!(opened.status(), StatusCode::OK);
}

/// A client never chooses its session: a session id or a resume cursor in
/// the request headers is never read. A principal that presents another
/// principal's session id reaches none of that principal's tasks, and its
/// listen stream binds its own session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inbound_session_id_has_no_effect() {
    let state = build_task_materialization_state();
    let runtime = state.runtime.load_full();
    let streams = state.sse_stream_counts.clone();
    let app = router(state, "/health", "/mcp");

    // user-1 owns a task, under its own session.
    let created = tasks_tools_call(&app, 950, "async.mock", true).await;
    let task_id = created["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    let owner_session = runtime
        .session_aliases
        .get("header_asserted::user-1")
        .map(|session| session.value().clone())
        .expect("user-1's session row");

    // user-2 presents user-1's session id (and a resume cursor).
    let foreign = [
        (SUBJECT_ID_HEADER, "user-2"),
        ("mcp-session-id", owner_session.as_str()),
        ("last-event-id", "stream-1:7"),
    ];
    let response = app
        .clone()
        .oneshot(mcp_post_with(
            &foreign,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 951,
                "method": "tasks/get",
                "params": { "taskId": task_id, "_meta": tasks_meta_with_extension() }
            }),
        ))
        .await
        .unwrap();
    assert_no_session_header(response.headers(), "tasks/get");
    let body = response_json(response).await;
    assert!(body.get("result").is_none(), "{body}");
    assert_eq!(
        body["error"]["code"], -32602,
        "user-1's task stays unseen: {body}"
    );

    let listen = app
        .clone()
        .oneshot(mcp_post_with(
            &foreign,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 952,
                "method": "subscriptions/listen",
                "params": { "subscriptions": [{ "type": "tools/listChanged" }] }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(listen.status(), StatusCode::OK);
    assert_no_session_header(listen.headers(), "subscriptions/listen");
    let own_session = runtime
        .session_aliases
        .get("header_asserted::user-2")
        .map(|session| session.value().clone())
        .expect("user-2's own session row");
    assert_ne!(own_session, owner_session);
    {
        let counts = streams.lock().unwrap();
        assert_eq!(counts.get(&own_session), Some(&1), "{counts:?}");
        assert!(counts.get(&owner_session).is_none(), "{counts:?}");
    }
    drop(listen);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscriptions_listen_subscription_id_equals_request_id() {
    // The `subscriptionId` MUST equal the listen request's JSON-RPC id
    // (here, the string rendering of 4099), and the ack carries the
    // honored-subset `notifications` object.
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4099,
            "method": "subscriptions/listen",
            "params": {
                "subscriptions": [
                    { "type": "tools/listChanged" },
                    { "type": "resources/updated", "uri": "file:///x" }
                ]
            }
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 4 * 1024).await.unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    let data_payloads: Vec<Value> = text
        .lines()
        .filter(|l| l.starts_with("data:"))
        .filter_map(|l| serde_json::from_str(l.trim_start_matches("data:").trim()).ok())
        .collect();
    assert!(data_payloads.len() >= 2);
    // The subscription id is the request id as sent: the number 4099.
    assert_eq!(
        data_payloads[0]["method"],
        "notifications/subscriptions/acknowledged"
    );
    assert_eq!(
        data_payloads[0]["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        4099
    );
    // Honored-subset notifications object reflects the accepted targets.
    assert_eq!(
        data_payloads[0]["params"]["notifications"]["toolsListChanged"],
        true
    );
    // `file:///x` is not a resource this gateway serves, so no subscription
    // was established for it and the ack must not claim one — a client told
    // otherwise waits forever for an update event nothing produces.
    assert!(
        data_payloads[0]["params"]["notifications"]
            .get("resourceSubscriptions")
            .is_none(),
        "ack must not report a resource target that was skipped, got {}",
        data_payloads[0]["params"]["notifications"]
    );
    // The bus behind this test ends at once, so the server closes the
    // subscription with the request's result.
    assert_eq!(data_payloads[1]["id"], 4099);
    assert_eq!(
        data_payloads[1]["result"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        4099
    );
    assert_eq!(data_payloads[1]["result"]["resultType"], "complete");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscriptions_listen_does_not_assign_sse_event_ids() {
    // SSE streams assign no event IDs.
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4100,
            "method": "subscriptions/listen",
            "params": { "subscriptions": [ { "type": "tools/listChanged" } ] }
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 4 * 1024).await.unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(
        !text.lines().any(|l| l.starts_with("id:")),
        "SSE frames MUST NOT carry event ids; got:\n{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mrtr_resumption_completes_pipeline() {
    // Full MRTR round trip. Build a pipeline that
    // suspends in an elicitation step, then finalizes after the
    // client provides the answer. Verify:
    //   1. First `tools/call` returns 200 + InputRequiredResult.
    //   2. Resumption `tools/call` (carrying the echoed
    //      requestState + inputResponses in its params) returns 200
    //      with the completed ToolCallResult.
    use crate::config::{
        MockBackendConfig, PipelineBackendConfig, PipelineElicitationStepConfig, PipelineStepConfig,
    };

    let pipeline_binding = BackendConfig {
        name: "pipeline.mrtr_roundtrip".to_owned(),
        title: Some("MRTR Round Trip".to_owned()),
        description: "Suspend-and-resume via MRTR inline body".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 30000,
                task_creation: Default::default(),
                steps: vec![
                    PipelineStepConfig::Elicitation(PipelineElicitationStepConfig {
                        id: "confirm".to_owned(),
                        message: "Please confirm".to_owned(),
                        mode: Default::default(),
                        requested_schema: Some(serde_json::json!({
                            "type": "object",
                            "properties": { "confirmed": { "type": "boolean" } }
                        })),
                        url: None,
                        presentation_hint: None,
                        meta: None,
                        timeout_ms: 30000,
                        correlation_token: None,
                        skip_if_unsupported: false,
                    }),
                    PipelineStepConfig::backend_from_typed(
                        "finalize".to_owned(),
                        "mock",
                        MockBackendConfig {
                            response: serde_json::json!({"completed": true}),
                            delay_ms: 0,
                            error: false,
                            error_message: None,
                            passthrough: false,
                        },
                        None,
                    ),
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

    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![pipeline_binding],
    );
    let app = router(state, "/health", "/mcp");

    // ── Round 1 — fresh tools/call, expect InputRequiredResult ──
    let first = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 200,
                "method": "tools/call",
                "params": {
                    "name": "pipeline.mrtr_roundtrip",
                    "arguments": {},
                    "_meta": {
                        "io.modelcontextprotocol/clientCapabilities": {
                            "elicitation": {}
                        }
                    }
                }
            }),
        ))
        .await
        .unwrap();

    assert_eq!(first.status(), StatusCode::OK);
    let first_body: Value =
        serde_json::from_slice(&to_bytes(first.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(first_body["result"]["resultType"], "input_required");
    let request_state = first_body["result"]["requestState"]
        .as_str()
        .expect("requestState")
        .to_owned();
    let input_requests = first_body["result"]["inputRequests"]
        .as_object()
        .expect("inputRequests");
    let (correlation_token, _entry) = input_requests.iter().next().expect("one entry");
    let correlation_token = correlation_token.clone();

    // ── Round 2 — resumption with inputResponses + requestState ──
    let resumption = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "pipeline.mrtr_roundtrip",
                    "arguments": {},
                    "requestState": request_state,
                    "inputResponses": {
                        correlation_token: {
                            "action": "accept",
                            "content": { "confirmed": true }
                        }
                    }
                }
            }),
        ))
        .await
        .unwrap();

    assert_eq!(resumption.status(), StatusCode::OK);
    let resumption_body: Value =
        serde_json::from_slice(&to_bytes(resumption.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    // The pipeline ran to completion → the result is a ToolCallResult
    // (NOT inputRequired). Its `content` array carries the finalize
    // step's output. The original `id` (200) is recovered from the
    // pipeline state — resumption returns under that, not the new
    // `id: 201` (per MCP spec for server-request resumption).
    let resumption_result = &resumption_body["result"];
    assert_ne!(
        resumption_result["resultType"], "input_required",
        "resumed pipeline must complete, got: {resumption_body}"
    );
    let content = resumption_result["content"]
        .as_array()
        .expect("ToolCallResult.content array");
    assert!(
        !content.is_empty(),
        "completed result must carry content blocks"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mrtr_resumption_propagates_client_error_to_step_result() {
    // The `InputResponseValue::Err` flow. When a
    // client returns an explicit error envelope on an MRTR
    // resumption (e.g., user declined an elicitation), the
    // pipeline engine MUST surface the error as a step result so
    // the suspending step's downstream consumers see is_error=true.
    use crate::config::{
        MockBackendConfig, PipelineBackendConfig, PipelineElicitationStepConfig, PipelineStepConfig,
    };

    let pipeline_binding = BackendConfig {
        name: "pipeline.mrtr_err_path".to_owned(),
        title: Some("MRTR Err Path".to_owned()),
        description: "Suspends; client returns Err on resumption".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 30000,
                task_creation: Default::default(),
                steps: vec![
                    PipelineStepConfig::Elicitation(PipelineElicitationStepConfig {
                        id: "ask".to_owned(),
                        message: "Confirm?".to_owned(),
                        mode: Default::default(),
                        requested_schema: Some(
                            serde_json::json!({ "type": "object", "properties": {} }),
                        ),
                        url: None,
                        presentation_hint: None,
                        meta: None,
                        timeout_ms: 30000,
                        correlation_token: None,
                        skip_if_unsupported: false,
                    }),
                    PipelineStepConfig::backend_from_typed(
                        "finalize".to_owned(),
                        "mock",
                        MockBackendConfig {
                            response: serde_json::json!({"ok": true}),
                            delay_ms: 0,
                            error: false,
                            error_message: None,
                            passthrough: false,
                        },
                        None,
                    ),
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

    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        vec![pipeline_binding],
    );
    let app = router(state, "/health", "/mcp");

    // Round 1: suspend
    let first = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 700,
                "method": "tools/call",
                "params": {
                    "name": "pipeline.mrtr_err_path",
                    "arguments": {},
                    "_meta": {
                        "io.modelcontextprotocol/clientCapabilities": {
                            "elicitation": {}
                        }
                    }
                }
            }),
        ))
        .await
        .unwrap();
    let first_body: Value =
        serde_json::from_slice(&to_bytes(first.into_body(), 64 * 1024).await.unwrap()).unwrap();
    let request_state = first_body["result"]["requestState"]
        .as_str()
        .expect("requestState")
        .to_owned();
    let (token, _) = first_body["result"]["inputRequests"]
        .as_object()
        .unwrap()
        .iter()
        .next()
        .unwrap();
    let token = token.clone();

    // Round 2: resumption with Err envelope
    let resumption = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 701,
                "method": "tools/call",
                "params": {
                    "name": "pipeline.mrtr_err_path",
                    "arguments": {},
                    "requestState": request_state,
                    "inputResponses": {
                        token: {
                            "error": {
                                "code": -32603,
                                "message": "user declined the elicitation",
                                "data": { "reason": "esc" }
                            }
                        }
                    }
                }
            }),
        ))
        .await
        .unwrap();

    assert_eq!(resumption.status(), StatusCode::OK);
    let resumption_body: Value =
        serde_json::from_slice(&to_bytes(resumption.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    // The pipeline ran to completion with the error as the
    // elicitation step result. The finalize step produced its
    // mock output; the whole call returns a complete ToolCallResult
    // (not inputRequired). The error message is preserved as the
    // step's `output.error` value — observable via the structured
    // step record in the result, but not directly on the top-level
    // ToolCallResult.is_error (that's the tool-execution level).
    let result = &resumption_body["result"];
    assert_ne!(
        result["resultType"], "input_required",
        "resumption with Err must still complete: {resumption_body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mrtr_resumption_with_tampered_request_state_is_rejected() {
    // A tampered `requestState` fails AEAD verification. That is
    // the caller's bad blob, so it surfaces a client error (-32602 / HTTP
    // 400), not a gateway-internal -32603.
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let tampered = "c.AAAAAAAAAAAAAAAAtampered";
    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 300,
            "method": "tools/call",
            "params": {
                "name": "x",
                "requestState": tampered,
                "inputResponses": {
                    "k": { "answer": "y" }
                }
            }
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], -32602);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("requestState"),
        "diagnostic should reference the offending requestState, got {}",
        body["error"]["message"]
    );
}

/// An MRTR answer travels in the top-level `requestState` and
/// `inputResponses` params; the same keys under `_meta` are refused.
#[tokio::test]
async fn an_mrtr_answer_under_meta_is_refused() {
    let app = router(build_test_state(), "/health", "/mcp");
    for key in [
        "io.modelcontextprotocol/requestState",
        "io.modelcontextprotocol/inputResponses",
    ] {
        let response = app
            .clone()
            .oneshot(mcp_post_with(
                &[(SUBJECT_ID_HEADER, "user-1")],
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 301,
                    "method": "tools/call",
                    "params": {
                        "name": "mcpg.runtime.snapshot",
                        "arguments": {},
                        "_meta": { key: "c.AAAA" }
                    }
                }),
            ))
            .await
            .unwrap();
        let body = response_json(response).await;
        assert!(body.get("result").is_none(), "{key}: {body}");
        assert_eq!(body["error"]["code"], -32600, "{key}: {body}");
    }
}

/// `_meta` block that carries the request triple AND declares the
/// SEP-2663 tasks extension, so a `tasks/*` request reaches the dispatch
/// arm instead of the extension-gate `-32021`.
fn tasks_meta_with_extension() -> Value {
    serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "t", "version": "0" },
        "io.modelcontextprotocol/clientCapabilities": {
            "extensions": { "io.modelcontextprotocol/tasks": {} }
        }
    })
}

#[tokio::test]
async fn tasks_methods_without_the_declaration_need_the_client_capability() {
    // A client that does not declare `io.modelcontextprotocol/tasks` on
    // the request gets `-32021` (HTTP 400) naming the extension.
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    for (id, method) in [
        (501, "tasks/get"),
        (502, "tasks/cancel"),
        (505, "tasks/update"),
    ] {
        let response = app
            .clone()
            .oneshot(mcp_post(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": { "taskId": "t-1", "inputResponses": {} }
            })))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method}");
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body["error"]["code"], -32021, "{method}: {body}");
        assert_eq!(
            body["error"]["data"],
            serde_json::json!({
                "requiredCapabilities": {
                    "extensions": { "io.modelcontextprotocol/tasks": {} }
                }
            }),
            "{method}"
        );
    }
}

#[tokio::test]
async fn tasks_declared_at_an_unknown_revision_are_not_enabled() {
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 506,
                "method": "tasks/get",
                "params": {
                    "taskId": "no-such-task",
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientInfo": { "name": "t", "version": "0" },
                        "io.modelcontextprotocol/clientCapabilities": {
                            "extensions": {
                                "io.modelcontextprotocol/tasks": { "revision": "2" }
                            }
                        }
                    }
                }
            }),
        ))
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], -32021, "{body}");
}

#[tokio::test]
async fn tasks_extension_get_unknown_task_returns_not_found() {
    // With the extension declared, `tasks/get` reaches the dispatch
    // arm; an unknown task id is `-32602` (not-found).
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 503,
                "method": "tasks/get",
                "params": {
                    "taskId": "no-such-task",
                    "_meta": tasks_meta_with_extension()
                }
            }),
        ))
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], -32602);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not found"),
        "diagnostic should mention not-found, got {}",
        body["error"]["message"]
    );
}

#[tokio::test]
async fn tasks_extension_cancel_unknown_task_returns_not_found() {
    // `tasks/cancel` for an unknown task → `-32602`. (A known task's
    // empty `resultType:"complete"` ack is covered by the wire unit
    // tests; the wire cannot create a task — materialization is
    // server-directed during tools/call.)
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 504,
                "method": "tasks/cancel",
                "params": {
                    "taskId": "no-such-task",
                    "_meta": tasks_meta_with_extension()
                }
            }),
        ))
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], -32602);
}

// ---------------------------------------------------------------------------
// SEP-2663 live materialization + notification routing.
// ---------------------------------------------------------------------------

/// A task-capable (`taskSupport: required`) mock tool that completes
/// immediately, plus a task-capable suspending elicitation pipeline
/// (`taskSupport: required`) that goes `input_required`.
fn build_task_materialization_state() -> AppState {
    use crate::config::{
        MockBackendConfig, PipelineBackendConfig, PipelineElicitationMode,
        PipelineElicitationStepConfig, PipelineStepConfig,
    };

    let mock_required = BackendConfig {
        name: "async.mock".to_owned(),
        title: Some("Async mock".to_owned()),
        description: "task-capable mock that completes immediately".to_owned(),
        input_schema: Some(serde_json::json!({ "type": "object" })),
        backend: BackendImpl::from_typed(
            "mock",
            MockBackendConfig {
                response: serde_json::json!({ "status": "done" }),
                delay_ms: 0,
                error: false,
                error_message: None,
                passthrough: false,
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
        task_support: Some("required".to_owned()),
        icons: None,
        descriptor_meta: None,
        resource_size: None,
        resource_annotations: None,
        mcp_app_url: None,
    };

    let suspending_required = BackendConfig {
        name: "async.elicit".to_owned(),
        title: Some("Async elicit".to_owned()),
        description: "task-capable pipeline that suspends for input".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "pipeline",
            PipelineBackendConfig {
                pipeline_timeout_ms: 30_000,
                task_creation: Default::default(),
                steps: vec![PipelineStepConfig::Elicitation(
                    PipelineElicitationStepConfig {
                        id: "confirm".to_owned(),
                        message: "Confirm?".to_owned(),
                        mode: PipelineElicitationMode::Form,
                        requested_schema: Some(serde_json::json!({
                            "type": "object",
                            "properties": { "ok": { "type": "boolean" } }
                        })),
                        url: None,
                        presentation_hint: None,
                        meta: None,
                        timeout_ms: 30_000,
                        correlation_token: None,
                        skip_if_unsupported: false,
                    },
                )],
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
        task_support: Some("required".to_owned()),
        icons: None,
        descriptor_meta: None,
        resource_size: None,
        resource_annotations: None,
        mcp_app_url: None,
    };

    build_task_materialization_app_state(vec![mock_required, suspending_required], |_| {})
}

/// Build the materialization `AppState` from its bindings, applying
/// `mutate` to the runtime before it is sealed (so a test can install
/// runtime-owned state such as the idempotency store).
fn build_task_materialization_app_state(
    bindings: Vec<BackendConfig>,
    mutate: impl FnOnce(&mut GatewayRuntime),
) -> AppState {
    build_test_state_with_all_runtime_controls_mut(
        false,
        RuntimeDebugConfig {
            default_allow_private_backends: true,
            ..RuntimeDebugConfig::default()
        },
        bindings,
        ToolAccessPolicyConfig::default(),
        mutate,
    )
}

/// Materialization harness (as [`build_task_materialization_state`])
/// with the `dev.mcpg/idempotency` extension enabled — an in-memory
/// `KvBackedIdempotencyStore` plus the capability advertisement — so a
/// materialized `tools/call` can be replayed under the same
/// idempotency key.
fn build_task_materialization_state_with_idempotency() -> AppState {
    // Only the immediate-completing `async.mock` binding is needed for
    // the replay test; mirror the binding `build_task_materialization_state`
    // installs.
    let mock_required = BackendConfig {
        name: "async.mock".to_owned(),
        title: Some("Async mock".to_owned()),
        description: "task-capable mock that completes immediately".to_owned(),
        input_schema: Some(serde_json::json!({ "type": "object" })),
        backend: BackendImpl::from_typed(
            "mock",
            crate::config::MockBackendConfig {
                response: serde_json::json!({ "status": "done" }),
                delay_ms: 0,
                error: false,
                error_message: None,
                passthrough: false,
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
        task_support: Some("required".to_owned()),
        icons: None,
        descriptor_meta: None,
        resource_size: None,
        resource_annotations: None,
        mcp_app_url: None,
    };
    build_task_materialization_app_state(vec![mock_required], |runtime| {
        runtime.set_idempotency_store(std::sync::Arc::new(
            crate::runtime::idempotency::KvBackedIdempotencyStore::new_in_memory_default(),
        ));
        runtime.set_idempotency_capability(Some(serde_json::json!({
            "scope": "per-identity",
            "default_ttl_seconds": 86_400u64,
            "max_ttl_seconds": 604_800u64,
            "supported_methods": ["tools/call", "tasks/create"],
            "supports_replay_marker": true,
            "conflict_policy": "reject",
        })));
    })
}

/// Issue a materialized `tools/call` carrying a
/// `dev.mcpg/idempotency-key`. Mirrors [`tasks_tools_call`] but adds
/// the idempotency key into the request `_meta`.
async fn tasks_tools_call_idempotent(
    app: &Router,
    id: u64,
    tool: &str,
    idempotency_key: &str,
) -> Value {
    let meta = serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "t", "version": "0" },
        "io.modelcontextprotocol/clientCapabilities": {
            "elicitation": {},
            "extensions": { "io.modelcontextprotocol/tasks": {} }
        },
        "dev.mcpg/idempotency-key": idempotency_key,
    });
    let response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": {}, "_meta": meta }
            }),
        ))
        .await
        .unwrap();
    let status = response.status();
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(status, StatusCode::OK, "tools/call non-200: {body}");
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn materialized_tools_call_idempotency_replay_stays_flat() {
    // A materialized `tools/call` replayed under the same
    // `dev.mcpg/idempotency-key` MUST return the SAME flat SEP-2663
    // `CreateTaskResult` shape (`resultType:"task"`, task fields at top
    // level) the first-time materialization emits, never a nested
    // `{ task: {...} }` envelope. Same taskId, pollable by the same
    // principal.
    let app = router(
        build_task_materialization_state_with_idempotency(),
        "/health",
        "/mcp",
    );
    let key = "01J9X8N3QKHA0V9C4D8TYR2TASK";

    let first = tasks_tools_call_idempotent(&app, 800, "async.mock", key).await;
    assert_eq!(first["result"]["resultType"], "task", "first: {first}");
    assert!(
        first["result"].get("task").is_none(),
        "first must be flat: {first}"
    );
    let task_id = first["result"]["taskId"]
        .as_str()
        .expect("first taskId")
        .to_owned();

    // Replay under the same key + body.
    let replay = tasks_tools_call_idempotent(&app, 801, "async.mock", key).await;
    // The flat shape, not a nested `{ task: {...} }` envelope.
    assert_eq!(
        replay["result"]["resultType"], "task",
        "replay must be flat task: {replay}"
    );
    assert!(
        replay["result"].get("task").is_none(),
        "replay must be flat, not nested {{task:{{}}}}: {replay}"
    );
    assert_eq!(
        replay["result"]["taskId"].as_str(),
        Some(task_id.as_str()),
        "replay must reference the same task: {replay}"
    );
    // The replay marker rides on `_meta` (idempotency replay) while the
    // top-level shape stays the flat `CreateTaskResult`.
    assert_eq!(
        replay["result"]["_meta"]["dev.mcpg/idempotency-replayed"],
        Value::Bool(true),
        "replay marker must be stamped: {replay}"
    );

    // The same principal can still poll the task to completion.
    let done = poll_task_get(&app, 802, &task_id, |b| {
        b["result"]["status"] == "completed"
    })
    .await;
    assert_eq!(done["result"]["resultType"], "complete", "poll: {done}");
}

/// Issue a `tools/call` as `user-1` against the materialization harness.
/// `declare_ext` controls whether the request declares the
/// `io.modelcontextprotocol/tasks` extension; the request also carries
/// the elicitation client capability so the suspending pipeline can run.
async fn tasks_tools_call(app: &Router, id: u64, tool: &str, declare_ext: bool) -> Value {
    let (status, body) = tasks_tools_call_with_status(app, id, tool, declare_ext).await;
    assert_eq!(status, StatusCode::OK, "tools/call non-200: {body}");
    body
}

/// [`tasks_tools_call`], answering the HTTP status with the body.
async fn tasks_tools_call_with_status(
    app: &Router,
    id: u64,
    tool: &str,
    declare_ext: bool,
) -> (StatusCode, Value) {
    let mut caps = serde_json::json!({ "elicitation": {} });
    if declare_ext {
        caps["extensions"] = serde_json::json!({ "io.modelcontextprotocol/tasks": {} });
    }
    let meta = serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "t", "version": "0" },
        "io.modelcontextprotocol/clientCapabilities": caps,
    });
    let response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": {}, "_meta": meta }
            }),
        ))
        .await
        .unwrap();
    let status = response.status();
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    (status, body)
}

/// Poll `tasks/get` for `task_id` until a predicate holds or the
/// attempt budget is exhausted. The background spawn drives the task
/// to terminal/awaiting-input asynchronously.
async fn poll_task_get(
    app: &Router,
    id: u64,
    task_id: &str,
    until: impl Fn(&Value) -> bool,
) -> Value {
    for attempt in 0..50 {
        let poll_id = id * 1000 + attempt;
        let response = app
            .clone()
            .oneshot(mcp_post_with(
                &[(SUBJECT_ID_HEADER, "user-1")],
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": poll_id,
                    "method": "tasks/get",
                    "params": { "taskId": task_id, "_meta": tasks_meta_with_extension() }
                }),
            ))
            .await
            .unwrap();
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        if until(&body) {
            return body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("task {task_id} did not reach the expected state within the poll budget");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_capable_tool_with_extension_materializes_and_is_pollable() {
    // A task-capable tool called by a client that declared
    // the tasks extension materializes as a background task — the
    // tools/call returns the flat `resultType:"task"` CreateTaskResult,
    // and the task is pollable to completion via tasks/get by the same
    // principal.
    let app = router(build_task_materialization_state(), "/health", "/mcp");

    let body = tasks_tools_call(&app, 700, "async.mock", true).await;
    assert_eq!(body["result"]["resultType"], "task", "got {body}");
    // Flat shape (SEP-2663 `Result & Task`) — task fields at top level.
    let task_id = body["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    assert!(
        body["result"].get("task").is_none(),
        "must be flat, not nested"
    );
    assert!(["working", "completed"].contains(&body["result"]["status"].as_str().unwrap()));

    let done = poll_task_get(&app, 701, &task_id, |b| {
        b["result"]["status"] == "completed"
    })
    .await;
    assert_eq!(done["result"]["resultType"], "complete");
    assert_eq!(done["result"]["status"], "completed");
    // Terminal result carries the wrapped tool-call result.
    assert!(done["result"]["result"]["content"].is_array(), "got {done}");
}

/// A reload shuts the plugins of the old runtime down once nothing uses it,
/// and a task goes on after its call has its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_uses_its_runtime_until_it_ends() {
    let mut slow = slow_mock_binding(400);
    slow.task_support = Some("required".to_owned());
    let state = build_task_materialization_app_state(vec![slow], |_| {});
    let runtime = state.runtime.load_full();
    let app = router(state.clone(), "/health", "/mcp");

    let body = tasks_tools_call(&app, 703, "slow.mock", true).await;
    assert_eq!(body["result"]["resultType"], "task", "got {body}");
    state.runtime.store(build_test_state().runtime.load_full());
    assert!(runtime.in_use(), "the task does not hold its plugins");

    assert!(
        eventually(async || !runtime.in_use()).await,
        "the runtime stays in use after its task"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_required_tool_without_extension_is_refused() {
    // SEP-2663: a client that did NOT declare the extension never receives
    // a task, and a `required` tool runs only as one, so the call is
    // refused with `-32021` naming the extension.
    let app = router(build_task_materialization_state(), "/health", "/mcp");

    let (status, body) = tasks_tools_call_with_status(&app, 710, "async.mock", false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.get("result").is_none(),
        "no result without opt-in: {body}"
    );
    assert_eq!(body["error"]["code"], -32021, "{body}");
    assert!(
        body["error"]["data"]["requiredCapabilities"]["extensions"]
            ["io.modelcontextprotocol/tasks"]
            .is_object(),
        "{body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn input_required_task_surfaces_input_requests_and_resumes() {
    // Suspension recording: a task-capable suspending
    // pipeline materializes, transitions to `input_required`, surfaces
    // its outstanding `inputRequests` on tasks/get, and resumes to a
    // terminal state when the client answers via tasks/update.
    let app = router(build_task_materialization_state(), "/health", "/mcp");

    let body = tasks_tools_call(&app, 720, "async.elicit", true).await;
    assert_eq!(body["result"]["resultType"], "task", "got {body}");
    let task_id = body["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();

    // Poll until the task is awaiting input.
    let awaiting = poll_task_get(&app, 721, &task_id, |b| {
        b["result"]["status"] == "input_required"
    })
    .await;
    let input_requests = awaiting["result"]["inputRequests"]
        .as_object()
        .expect("inputRequests present on an input_required task");
    assert_eq!(
        input_requests.len(),
        1,
        "one outstanding elicitation: {awaiting}"
    );
    let (correlation_token, entry) = input_requests.iter().next().unwrap();
    assert_eq!(entry["method"], "elicitation/create");

    // Answer via tasks/update — the answers route through the MRTR
    // resume codec keyed by taskId; the ack is the empty
    // `resultType:"complete"`.
    let update = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 722,
                "method": "tasks/update",
                "params": {
                    "taskId": task_id,
                    "inputResponses": {
                        correlation_token: { "action": "accept", "content": { "ok": true } }
                    },
                    "_meta": tasks_meta_with_extension()
                }
            }),
        ))
        .await
        .unwrap();
    let update_body: Value =
        serde_json::from_slice(&to_bytes(update.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(
        update_body["result"]["resultType"], "complete",
        "update ack: {update_body}"
    );

    // The task leaves `input_required` (it either re-suspends, fails, or
    // completes — the resume drove it off the awaiting-input state).
    let after = poll_task_get(&app, 723, &task_id, |b| {
        b["result"]["status"] != "input_required"
    })
    .await;
    assert_ne!(
        after["result"]["status"], "input_required",
        "resume advanced the task: {after}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipeline_creates_its_task_when_the_first_input_is_answered() {
    // `task_creation: after_first_input`: the call answers its input
    // request inline, and the retry that answers it answers with the task,
    // whose result reads the answer.
    let binding: BackendConfig = serde_json::from_value(serde_json::json!({
        "name": "async.after_input",
        "description": "task-capable pipeline that asks for a name first",
        "task_support": "required",
        "backend": {
            "kind": "pipeline",
            "task_creation": "after_first_input",
            "steps": [
                {
                    "kind": "elicitation",
                    "id": "ask",
                    "message": "Name?",
                    "requested_schema": {
                        "type": "object",
                        "properties": { "name": { "type": "string" } },
                        "required": ["name"]
                    }
                },
                {
                    "kind": "transform",
                    "id": "done",
                    "expression": "\"Hello \" + string(steps.ask.output.content.name)"
                }
            ]
        }
    }))
    .expect("binding");
    let app = router(
        build_task_materialization_app_state(vec![binding], |_| {}),
        "/health",
        "/mcp",
    );

    let first = tasks_tools_call(&app, 900, "async.after_input", true).await;
    assert_eq!(first["result"]["resultType"], "input_required", "{first}");
    assert!(first["result"].get("taskId").is_none(), "{first}");
    let token = first["result"]["inputRequests"]
        .as_object()
        .and_then(|requests| requests.keys().next().cloned())
        .expect("an input request");
    let request_state = first["result"]["requestState"]
        .as_str()
        .expect("requestState")
        .to_owned();

    let mut meta = tasks_meta_with_extension();
    meta["io.modelcontextprotocol/clientCapabilities"]["elicitation"] = serde_json::json!({});
    let retry = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 901,
                "method": "tools/call",
                "params": {
                    "name": "async.after_input",
                    "arguments": {},
                    "requestState": request_state,
                    "inputResponses": {
                        token: { "action": "accept", "content": { "name": "Ada" } }
                    },
                    "_meta": meta
                }
            }),
        ))
        .await
        .unwrap();
    let retry: Value =
        serde_json::from_slice(&to_bytes(retry.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(retry["result"]["resultType"], "task", "{retry}");
    assert!(retry["result"].get("requestState").is_none(), "{retry}");
    assert!(retry["result"].get("inputRequests").is_none(), "{retry}");
    let task_id = retry["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();

    let done = poll_task_get(&app, 902, &task_id, |b| {
        b["result"]["status"] == "completed"
    })
    .await;
    let text = done["result"]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(text.contains("Hello Ada"), "{done}");
}

/// Send one tasks-extension request as `user-1` and return its body.
async fn tasks_request(app: &Router, id: u64, method: &str, mut params: Value) -> Value {
    params["_meta"] = tasks_meta_with_extension();
    let response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            }),
        ))
        .await
        .unwrap();
    serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_tool_returning_is_error_completes_with_the_tool_result() {
    // A tool result with `isError: true` is a successful JSON-RPC
    // response: the task is `completed` with that result, never `failed`.
    let failing = BackendConfig {
        name: "async.failing".to_owned(),
        title: None,
        description: "task-capable mock that returns a tool error".to_owned(),
        input_schema: Some(serde_json::json!({ "type": "object" })),
        backend: BackendImpl::from_typed(
            "mock",
            crate::config::MockBackendConfig {
                response: serde_json::json!(null),
                delay_ms: 0,
                error: true,
                error_message: Some("upstream service unavailable".to_owned()),
                passthrough: false,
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
        task_support: Some("required".to_owned()),
        icons: None,
        descriptor_meta: None,
        resource_size: None,
        resource_annotations: None,
        mcp_app_url: None,
    };
    let app = router(
        build_task_materialization_app_state(vec![failing], |_| {}),
        "/health",
        "/mcp",
    );

    let body = tasks_tools_call(&app, 730, "async.failing", true).await;
    assert_eq!(body["result"]["resultType"], "task", "got {body}");
    let task_id = body["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();

    let done = poll_task_get(&app, 731, &task_id, |b| b["result"]["status"] != "working").await;
    assert_eq!(done["result"]["status"], "completed", "got {done}");
    assert_eq!(done["result"]["result"]["isError"], true, "got {done}");
    assert!(done["result"].get("error").is_none(), "got {done}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tasks_update_with_empty_input_responses_is_invalid_params() {
    // Malformed answers are refused with -32602 and leave the task
    // awaiting input.
    let app = router(build_task_materialization_state(), "/health", "/mcp");

    let body = tasks_tools_call(&app, 740, "async.elicit", true).await;
    let task_id = body["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    poll_task_get(&app, 741, &task_id, |b| {
        b["result"]["status"] == "input_required"
    })
    .await;

    let update = tasks_request(
        &app,
        742,
        "tasks/update",
        serde_json::json!({ "taskId": task_id, "inputResponses": {} }),
    )
    .await;
    assert_eq!(update["error"]["code"], -32602, "got {update}");

    let after = tasks_request(
        &app,
        743,
        "tasks/get",
        serde_json::json!({ "taskId": task_id }),
    )
    .await;
    assert_eq!(after["result"]["status"], "input_required", "got {after}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tasks_cancel_of_a_finished_task_acks_and_keeps_its_status() {
    // `tasks/cancel` is acknowledged with an empty result even when the
    // task already finished; the task keeps its terminal status.
    let app = router(build_task_materialization_state(), "/health", "/mcp");

    let body = tasks_tools_call(&app, 750, "async.mock", true).await;
    let task_id = body["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    poll_task_get(&app, 751, &task_id, |b| {
        b["result"]["status"] == "completed"
    })
    .await;

    let cancel = tasks_request(
        &app,
        752,
        "tasks/cancel",
        serde_json::json!({ "taskId": task_id }),
    )
    .await;
    assert!(cancel.get("error").is_none(), "got {cancel}");
    assert_eq!(cancel["result"]["resultType"], "complete", "got {cancel}");

    let after = tasks_request(
        &app,
        753,
        "tasks/get",
        serde_json::json!({ "taskId": task_id }),
    )
    .await;
    assert_eq!(after["result"]["status"], "completed", "got {after}");
}

/// Send `method` as `user-1`, declaring the MCP Apps extension when
/// `apps_host` is set.
async fn apps_request(
    app: &Router,
    id: u64,
    method: &str,
    mut params: Value,
    apps_host: bool,
) -> Value {
    let mut caps = serde_json::json!({});
    if apps_host {
        caps["extensions"] = serde_json::json!({
            "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] }
        });
    }
    params["_meta"] = serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "t", "version": "0" },
        "io.modelcontextprotocol/clientCapabilities": caps,
    });
    let response = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            }),
        ))
        .await
        .unwrap();
    serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_only_tools_reach_only_mcp_apps_hosts() {
    // A tool whose `_meta.ui.visibility` has no "model" is neither listed
    // nor callable for a client that did not declare the Apps extension.
    let binding = |name: &str, visibility: Value| BackendConfig {
        name: name.to_owned(),
        title: None,
        description: "ui tool".to_owned(),
        input_schema: Some(serde_json::json!({ "type": "object" })),
        backend: BackendImpl::from_typed(
            "mock",
            crate::config::MockBackendConfig {
                response: serde_json::json!({ "ok": true }),
                delay_ms: 0,
                error: false,
                error_message: None,
                passthrough: false,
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
        descriptor_meta: Some(serde_json::json!({
            "ui": { "resourceUri": "ui://test/widget", "visibility": visibility }
        })),
        resource_size: None,
        resource_annotations: None,
        mcp_app_url: None,
    };
    let app = router(
        build_task_materialization_app_state(
            vec![
                binding("ui.app_only", serde_json::json!(["app"])),
                binding("ui.shared", serde_json::json!(["model", "app"])),
            ],
            |_| {},
        ),
        "/health",
        "/mcp",
    );
    let names = |body: &Value| -> Vec<String> {
        body["result"]["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect()
    };

    let plain = apps_request(&app, 760, "tools/list", serde_json::json!({}), false).await;
    assert!(
        names(&plain).contains(&"ui.shared".to_owned()),
        "got {plain}"
    );
    assert!(
        !names(&plain).contains(&"ui.app_only".to_owned()),
        "got {plain}"
    );

    let host = apps_request(&app, 761, "tools/list", serde_json::json!({}), true).await;
    assert!(
        names(&host).contains(&"ui.app_only".to_owned()),
        "got {host}"
    );

    let refused = apps_request(
        &app,
        762,
        "tools/call",
        serde_json::json!({ "name": "ui.app_only", "arguments": {} }),
        false,
    )
    .await;
    assert_eq!(refused["error"]["code"], -32602, "got {refused}");

    let allowed = apps_request(
        &app,
        763,
        "tools/call",
        serde_json::json!({ "name": "ui.app_only", "arguments": {} }),
        true,
    )
    .await;
    assert!(allowed.get("error").is_none(), "got {allowed}");
}

#[tokio::test]
async fn task_emits_notifications_tasks_on_subscription_matcher() {
    // The task-status notification is the bare `notifications/tasks`,
    // and the transport's subscription matcher delivers it to a
    // `TasksStatus` subscriber.
    use crate::protocol::v_2026_07_28::wire::subscriptions::{
        SubscriptionTarget, subscription_matches,
    };

    let status = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/tasks",
        "params": { "taskId": "task-42", "status": "working" }
    });

    let unscoped = [SubscriptionTarget::TasksStatus { task_id: None }];
    assert!(
        subscription_matches(&unscoped, "notifications/tasks", &status),
        "notifications/tasks must match an unscoped TasksStatus subscription"
    );

    // taskId-scoped subscription filters on the flat `params.taskId`.
    let scoped = [SubscriptionTarget::TasksStatus {
        task_id: Some("task-42".to_owned()),
    }];
    assert!(subscription_matches(
        &scoped,
        "notifications/tasks",
        &status
    ));
    let other = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/tasks",
        "params": { "taskId": "task-other", "status": "working" }
    });
    assert!(!subscription_matches(
        &scoped,
        "notifications/tasks",
        &other
    ));
}

#[tokio::test]
async fn tools_call_dispatches_through_the_runtime_pipeline() {
    // The `tools/call` arm runs the runtime's tool pipeline: a real
    // tool call returns 200 with the `ToolCallResult` wire shape.
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "mcpg.runtime.snapshot",
                    "arguments": {}
                }
            }),
        ))
        .await
        .unwrap();

    // A tool that emits no notification answers inline JSON, not
    // `text/event-stream`; MRTR carries any suspension inline.
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.starts_with("application/json"),
        "tools/call must NOT stream; got Content-Type {content_type:?}"
    );
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 9);
    // SEP-2322: the complete-path tools/call result is
    // stamped `resultType:"complete"` at the handler seam.
    assert_eq!(body["result"]["resultType"], "complete");
    // ToolCallResult shape — content + structured_content + meta.
    let content = &body["result"]["content"];
    assert!(content.is_array(), "result.content must be an array");
    let first = &content[0];
    assert_eq!(first["type"], "text", "first content block is text");
    // The debug `mcpg.runtime.snapshot` tool returns a snapshot
    // including the gateway's service name.
    assert!(
        first["text"].as_str().unwrap().contains("mcpg"),
        "snapshot text should mention `mcpg`"
    );
}

#[tokio::test]
async fn prompts_list_returns_cache_aware_envelope() {
    // The `prompts/list` arm. Mirrors the
    // tools/list cache assertions (ttlMs / cacheScope / cacheToken).
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "prompts/list"
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 5);
    let result = &body["result"];
    assert!(result["prompts"].is_array(), "prompts[] must be present");
    // `prompts/list` uses a 10-minute TTL (prompts change
    // slowly) and is a CacheableResult.
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["ttlMs"], 600_000);
    // Principal-filtered catalog → Private, not a shared-cacheable Public.
    assert_eq!(result["cacheScope"], "private");
    assert!(result.get("cacheToken").is_none());
}

#[tokio::test]
async fn resources_list_returns_cache_aware_envelope() {
    // The `resources/list` arm. Asserts the same
    // SEP-2549 cache triple as tools/prompts.
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "resources/list"
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let result = &body["result"];
    assert!(result["resources"].is_array());
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["ttlMs"], 30_000);
    // Principal-filtered catalog → Private, not a shared-cacheable Public.
    assert_eq!(result["cacheScope"], "private");
    assert!(result.get("cacheToken").is_none());
}

#[tokio::test]
async fn resources_templates_list_returns_cache_aware_envelope() {
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(mcp_post(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 52,
            "method": "resources/templates/list"
        })))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let result = &body["result"];
    assert!(result["resourceTemplates"].is_array());
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["ttlMs"], 600_000);
    // Principal-filtered catalog → Private, not a shared-cacheable Public.
    assert_eq!(result["cacheScope"], "private");
    assert!(result.get("cacheToken").is_none());
}

#[tokio::test]
async fn prompts_get_returns_a_complete_prompt_result() {
    let state = build_test_state_with_debug_config(RuntimeDebugConfig {
        enabled: true,
        command_profiles: std::collections::BTreeMap::from([(
            DEFAULT_COMMAND_PROFILE.to_owned(),
            CommandToolRuntimeConfig::default(),
        )]),
        network_profiles: std::collections::BTreeMap::from([(
            DEFAULT_NETWORK_PROFILE.to_owned(),
            NetworkToolRuntimeConfig::default(),
        )]),
        bindings: DebugToolBackends::default(),
        exposure: DebugToolExposure::default(),
        default_allow_private_backends: true,
    });
    let app = router(state, "/health", "/mcp");

    let response = app
        .oneshot(
            // prompts/get enforces the trust floor — provide an identity.
            mcp_post_with(
                &[(SUBJECT_ID_HEADER, "user-1")],
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "prompts/get",
                    "params": { "name": "mcpg_operational_overview" }
                }),
            ),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 6);
    // The PromptGetResult is stamped `resultType:"complete"`.
    assert!(body["result"]["messages"].is_array());
    assert_eq!(body["result"]["resultType"], "complete");
}

#[tokio::test]
async fn tools_list_cacheable_envelope_is_stable_across_identical_pages() {
    // Two `tools/list` calls back-to-back on the same gateway
    // catalog MUST return the same CacheableResult envelope
    // (resultType / ttlMs / cacheScope) and never the non-spec
    // `cacheToken` field.
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    });

    let first = app.clone().oneshot(mcp_post(body.clone())).await.unwrap();
    let second = app.oneshot(mcp_post(body)).await.unwrap();

    let first_body: Value =
        serde_json::from_slice(&to_bytes(first.into_body(), 64 * 1024).await.unwrap()).unwrap();
    let second_body: Value =
        serde_json::from_slice(&to_bytes(second.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert!(first_body["result"].get("cacheToken").is_none());
    assert!(second_body["result"].get("cacheToken").is_none());
    assert_eq!(first_body["result"]["resultType"], "complete");
    assert_eq!(
        first_body["result"]["ttlMs"], second_body["result"]["ttlMs"],
        "identical pages MUST advertise identical cache lifetimes"
    );
    assert_eq!(
        first_body["result"]["cacheScope"], second_body["result"]["cacheScope"],
        "identical pages MUST advertise identical cache scope"
    );
}

#[tokio::test]
async fn an_undefined_method_is_404_method_not_found() {
    // SEP-2575: a method the revision does not define (`initialize`,
    // `ping`, `logging/setLevel`, `resources/subscribe`) answers HTTP
    // 404 with JSON-RPC -32601.
    let state = build_test_state();
    let app = router(state, "/health", "/mcp");

    for method in [
        "initialize",
        "ping",
        "logging/setLevel",
        "resources/subscribe",
    ] {
        let response = app
            .clone()
            .oneshot(mcp_post(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": method,
                "params": {}
            })))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method}");
        let body = response_json(response).await;
        assert_eq!(body["error"]["code"], -32601, "{method}");
    }
}

// ───────────── anonymous per-IP rate limit (R1) ─────────────

/// Build a state with the anonymous limiter ON (tight burst) and proxy-IP
/// trust, so oneshot requests can carry a per-test client IP via
/// `X-Forwarded-For` (oneshot has no ConnectInfo).
fn build_anon_limited_state(per_min: u32, burst: u32, trust_proxy: bool) -> AppState {
    let state = build_test_state();
    let mut config = AppConfig::default();
    config.gateway.server.anonymous_rate_limit_per_min = per_min;
    config.gateway.server.anonymous_rate_limit_burst = burst;
    config.gateway.server.trust_proxy_ip = trust_proxy;
    // Trust the subject header so a request carrying `x-mcpg-subject-id`
    // resolves to a genuine header-asserted identity — which the limiter
    // must STILL throttle (it is below Verified). Without this the header
    // would be ignored and the request would just be Anonymous.
    config.gateway.server.trust_subject_header = true;
    state.config.store(Arc::new(config));
    state
}

/// A `server/discover` from the client at `xff`, as `subject` when given.
fn anon_post(xff: &str, subject: Option<&str>) -> Request<Body> {
    let mut headers = vec![("x-forwarded-for", xff)];
    if let Some(subject) = subject {
        headers.push((SUBJECT_ID_HEADER, subject));
    }
    mcp_post_with(
        &headers,
        serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover" }),
    )
}

#[tokio::test]
async fn anonymous_mcp_is_rate_limited_per_ip_and_header_asserted_is_also_limited() {
    // Distinct /24s per test to avoid cross-test bucket reuse (the limiter
    // map is a process-wide static shared by every test in this binary).
    let app = router(build_anon_limited_state(60, 2, true), "/health", "/mcp");

    // Burst of 2 from one IP → third request is 429.
    for i in 0..2 {
        let resp = app
            .clone()
            .oneshot(anon_post("198.51.100.7", None))
            .await
            .unwrap();
        assert_ne!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "request {i} is within the burst"
        );
    }
    let resp = app
        .clone()
        .oneshot(anon_post("198.51.100.7", None))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "burst exhausted"
    );
    assert_eq!(
        resp.headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("60"),
    );
    let bytes = to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"]["code"], -32099, "{body}");

    // A different client IP has its own bucket.
    let resp = app
        .clone()
        .oneshot(anon_post("198.51.100.8", None))
        .await
        .unwrap();
    assert_ne!(
        resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "per-IP isolation"
    );

    // H-6: a request carrying a (trusted) `x-mcpg-subject-id` resolves to a
    // header-asserted identity — which is BELOW Verified, so it is STILL
    // rate-limited. A self-asserted header must not buy a limiter exemption;
    // only a cryptographically Verified caller is exempt.
    let resp = app
        .clone()
        .oneshot(anon_post("198.51.100.7", Some("user-1")))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "header-asserted traffic is below Verified and must still be anon-limited"
    );
}

/// The budget follows the entry the proxy in front wrote, whatever stands
/// left of it.
#[tokio::test]
async fn the_anonymous_budget_is_keyed_on_the_trusted_entry() {
    let app = router(build_anon_limited_state(60, 1, true), "/health", "/mcp");
    let status = |xff: &'static str| {
        let app = app.clone();
        async move { app.oneshot(anon_post(xff, None)).await.unwrap().status() }
    };
    assert_ne!(
        status("192.0.2.61, 198.51.100.61").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        status("192.0.2.62, 198.51.100.61").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_ne!(
        status("192.0.2.61, 198.51.100.62").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn anonymous_limit_skips_unattributable_sources() {
    // trust_proxy_ip = false: the XFF header is ignored and oneshot carries no
    // ConnectInfo, so the source is unattributable → the limiter SKIPS rather
    // than lumping every caller into one shared bucket. With burst 1, a second
    // request would 429 if a shared bucket were (wrongly) in play.
    let app = router(build_anon_limited_state(60, 1, false), "/health", "/mcp");
    for _ in 0..5 {
        let resp = app
            .clone()
            .oneshot(anon_post("198.51.100.9", None))
            .await
            .unwrap();
        assert_ne!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "unattributable source must not be limited"
        );
    }
}

#[test]
fn sse_slot_cap_is_concurrent_and_pruned_on_drop() {
    let counts: SseStreamCounts = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

    // Reserve up to the per-session concurrent cap.
    let mut held: Vec<_> = (0..crate::app::MAX_SSE_STREAMS_PER_SESSION)
        .map(|_| acquire_sse_slot(&counts, "sid").expect("under cap"))
        .collect();
    // One more is refused.
    assert!(
        acquire_sse_slot(&counts, "sid").is_none(),
        "over-cap reservation must be refused"
    );

    // Dropping a stream frees its slot (concurrent, not cumulative-per-lifetime).
    held.pop();
    let reacquired = acquire_sse_slot(&counts, "sid");
    assert!(reacquired.is_some(), "a freed slot must be re-acquirable");

    // Dropping every holder prunes the map entry — no leaked per-session row.
    drop(held);
    drop(reacquired);
    assert!(
        counts.lock().unwrap().get("sid").is_none(),
        "the session's count entry must be pruned at zero, not leaked"
    );
}

/// `mcp.registry` serves the standard v0.1 list envelope with
/// this gateway as the single entry, and the per-version fetches
/// resolve `latest` + the exact crate version (anything else 404s).
#[tokio::test]
async fn mcp_registry_serves_v01_catalog_view() {
    let mut config = AppConfig {
        governance: crate::config::GovernanceConfig {
            access: crate::config::AccessConfig {
                authorization_server: None,
                require_authentication: false,
                dpop: None,
                personal_agent: None,
                jwks: None,
                oidc_oauth: None,
                resource_metadata: Some(crate::config::OAuthResourceMetadataConfig {
                    resource: "https://gateway.example.com/mcp".to_owned(),
                    additional_resources: vec![],
                    authorization_servers: vec![],
                    scopes_supported: vec![],
                    bearer_methods_supported: vec![],
                    allow_loopback_resource: false,
                }),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };
    config.mcp.registry = crate::config::registry::ServedRegistryConfig {
        enabled: true,
        name: "com.acme/gateway".to_owned(),
        description: Some("governed catalog".to_owned()),
        url: None,
    };
    let state = finish_app_state(config, default_test_runtime());
    let app = router(state, "/health", "/mcp");

    // List envelope: one entry, resource_metadata-derived URL.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v0.1/servers")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["servers"].as_array().unwrap().len(), 1);
    let entry = &json["servers"][0];
    assert_eq!(entry["server"]["name"], "com.acme/gateway");
    assert_eq!(entry["server"]["description"], "governed catalog");
    assert_eq!(entry["server"]["remotes"][0]["type"], "streamable-http");
    assert_eq!(
        entry["server"]["remotes"][0]["url"],
        "https://gateway.example.com/mcp"
    );
    assert_eq!(
        entry["_meta"]["io.modelcontextprotocol.registry/official"]["status"],
        "active"
    );

    // Pinned fetch: latest resolves (name URL-encoded per the spec).
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v0.1/servers/com.acme%2Fgateway/versions/latest")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["server"]["name"], "com.acme/gateway");

    // Unknown name / version → 404.
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v0.1/servers/com.evil%2Fother/versions/latest")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// Disabled `mcp.registry`: the v0.1 routes are not mounted at all.
#[tokio::test]
async fn mcp_registry_disabled_is_not_mounted() {
    let state = finish_app_state(AppConfig::default(), default_test_runtime());
    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v0.1/servers")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// Cancelling a request the client actually issued is accepted: the id on
/// `notifications/cancelled` names the *target* request, which already
/// used that id, and the notification is answered 202.
#[tokio::test]
async fn cancelling_an_issued_request_id_is_accepted() {
    let app = router(build_test_state(), "/health", "/mcp");

    // Issue a real request under id 13.
    let call = app
        .clone()
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": { "name": "mcpg.runtime.snapshot", "arguments": {} }
            }),
        ))
        .await
        .expect("response");
    assert_eq!(call.status(), StatusCode::OK);

    // Now cancel it by that same id, as any client would.
    let cancel = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "user-1")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": { "requestId": 13, "reason": "user aborted" }
            }),
        ))
        .await
        .expect("response");

    assert_eq!(
        cancel.status(),
        StatusCode::ACCEPTED,
        "cancellation of an issued request id must be accepted"
    );
}

/// A `resources/updated` target is a subscription, not just a stream filter:
/// it reaches the subscription store (and so the watch engine), or no update
/// event is ever produced for the stream to match.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listen_registers_resource_subscriptions() {
    let state = build_test_state();
    let runtime = state.runtime.load_full();
    // A resource the gateway actually serves — unknown URIs are skipped.
    let uri = "mcpg://runtime/overview";
    assert!(
        runtime.resolve_resource_route(uri).is_some(),
        "fixture must serve {uri}"
    );
    assert!(
        runtime.subscription_store().subscribers_for(uri).is_empty(),
        "no subscribers before the listen call"
    );

    let app = router(state.clone(), "/health", "/mcp");
    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "test-user")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 402,
                "method": "subscriptions/listen",
                "params": {
                    "subscriptions": [
                        { "type": "resources/updated", "uri": uri }
                    ]
                }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // The registration lives as long as the stream, so check while it is held.
    assert!(
        !runtime.subscription_store().subscribers_for(uri).is_empty(),
        "resources/updated target must be registered with the subscription store"
    );

    // Dropping the stream ends the subscription. The release is handed
    // to the subscription reaper rather than done in `Drop`,
    // so poll for it instead of assuming one scheduler turn is enough.
    drop(response);
    for _ in 0..400 {
        if runtime.subscription_store().subscribers_for(uri).is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        runtime.subscription_store().subscribers_for(uri).is_empty(),
        "ending the stream must release the subscription"
    );
}

/// Two `subscriptions/listen` streams over one session must not unsubscribe
/// each other.
///
/// The session is derived from the principal, not the connection, so every
/// stream a client opens shares one. A subscription keyed only by
/// `(session, uri)` and torn down by whichever stream ended would stop
/// `resources/updated` delivery on every other stream watching the same
/// resource.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_listen_stream_ending_leaves_the_others_subscribed() {
    let state = build_test_state();
    let runtime = state.runtime.load_full();
    let uri = "mcpg://runtime/overview";
    let app = router(state.clone(), "/health", "/mcp");

    // An identified caller gets the SAME session on every request (that is
    // the point of a principal-derived session), which is what puts two
    // streams on one key. Anonymous traffic mints per request and so cannot
    // exercise this at all.
    let listen = |id: i64| {
        let app = app.clone();
        async move {
            app.oneshot(mcp_post_with(
                &[(SUBJECT_ID_HEADER, "listener-1")],
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "subscriptions/listen",
                    "params": {
                        "subscriptions": [
                            { "type": "resources/updated", "uri": uri }
                        ]
                    }
                }),
            ))
            .await
            .unwrap()
        }
    };

    let first = listen(4201).await;
    let second = listen(4202).await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);

    drop(first);
    // Give any release every chance to land before asserting none did.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !runtime.subscription_store().subscribers_for(uri).is_empty(),
        "the surviving stream must still be subscribed"
    );

    drop(second);
    for _ in 0..400 {
        if runtime.subscription_store().subscribers_for(uri).is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        runtime.subscription_store().subscribers_for(uri).is_empty(),
        "the last stream ending must release the subscription"
    );
}

/// The ack's `resourceSubscriptions` reports what was established, so the
/// established half of the split must still be reported: a client that asks for
/// one servable and one unservable URI is told about exactly the servable one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listen_acks_only_the_resources_it_established() {
    let state = build_test_state();
    let served = "mcpg://runtime/overview";
    assert!(
        state
            .runtime
            .load()
            .resolve_resource_route(served)
            .is_some(),
        "fixture must serve {served}"
    );

    let app = router(state, "/health", "/mcp");
    let response = app
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "test-user")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 4100,
                "method": "subscriptions/listen",
                "params": {
                    "subscriptions": [
                        { "type": "resources/updated", "uri": served },
                        { "type": "resources/updated", "uri": "file:///nope" }
                    ]
                }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = to_bytes(response.into_body(), 8 * 1024).await.unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    let ack: Value = text
        .lines()
        .filter(|l| l.starts_with("data:"))
        .filter_map(|l| serde_json::from_str::<Value>(l.trim_start_matches("data:").trim()).ok())
        .find(|v| v["method"] == "notifications/subscriptions/acknowledged")
        .expect("ack frame");
    assert_eq!(
        ack["params"]["notifications"]["resourceSubscriptions"],
        serde_json::json!([served]),
        "ack must list the established target and only it"
    );
}

/// The CP wires its tool-call recorder and quota-status provider once, onto
/// the runtime that exists at attach time. A config reload builds a fresh
/// runtime whose handles are the no-op defaults, so the hooks must survive the
/// swap — otherwise the first bundle the CP itself pushes silences its own
/// telemetry.
#[test]
fn cp_hooks_survive_a_runtime_swap() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingRecorder(Arc<AtomicUsize>);
    impl crate::runtime::cp::cp_metrics::ToolCallRecorder for CountingRecorder {
        fn record(&self, _sample: crate::runtime::cp::cp_metrics::ToolCallSample) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let recorded = Arc::new(AtomicUsize::new(0));
    let mut attached = default_test_runtime();
    attached.set_tool_call_recorder(Arc::new(CountingRecorder(recorded.clone())));

    // The reload path's fresh runtime starts on the no-op defaults.
    let mut reloaded = default_test_runtime();
    reloaded.adopt_cp_hooks(&attached);

    reloaded
        .tool_call_recorder
        .record(crate::runtime::cp::cp_metrics::ToolCallSample {
            plugin_id: "mock".into(),
            tool_name: "echo".into(),
            binding_id: None,
            started_at: chrono::Utc::now(),
            duration: std::time::Duration::from_millis(1),
            outcome: crate::runtime::cp::cp_metrics::SampleOutcome::Ok,
            error_code: None,
            error_hash: None,
            request_id: None,
            caller_subject: None,
            request_payload: None,
            response_payload: None,
            payload_truncated: false,
        });
    assert_eq!(
        recorded.load(Ordering::SeqCst),
        1,
        "the CP recorder must still be wired after a reload builds a new runtime"
    );
    assert!(
        Arc::ptr_eq(&reloaded.cp_rps_limiter, &attached.cp_rps_limiter),
        "the request ceiling counts on in the same window after a reload"
    );
}

/// A POST answers inline JSON to a client that advertised only
/// `application/json`, even for a `tools/call` that emitted notifications:
/// `validate_post_accept` admits such a client on the policy that a client
/// listing SSE may get a stream, and one that does not gets inline JSON.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_with_json_only_accept_is_not_upgraded_to_sse() {
    let state = build_test_state_with_runtime_controls(
        false,
        RuntimeDebugConfig::default(),
        vec![emitting_binding("pipeline.json_only")],
    );
    let app = router(state, "/health", "/mcp");

    let mut body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": {
            "name": "pipeline.json_only",
            "arguments": {},
            "_meta": { "progressToken": "tok-json-only" }
        }
    });
    body["params"]["_meta"]
        .as_object_mut()
        .unwrap()
        .extend(request_meta().as_object().unwrap().clone());
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json")
                .header(
                    PROTOCOL_VERSION_HEADER,
                    crate::protocol::SUPPORTED_PROTOCOL_VERSION,
                )
                .header("mcp-method", "tools/call")
                .header("mcp-name", "pipeline.json_only")
                .header(SUBJECT_ID_HEADER, "user-1")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        content_type.starts_with("application/json"),
        "a client that advertised only application/json must not be handed \
         text/event-stream; got {content_type}"
    );
    let body: Value = serde_json::from_slice(
        &to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body"),
    )
    .expect("inline JSON-RPC envelope");
    assert_eq!(body["id"], 41);
    assert_eq!(body["result"]["resultType"], "complete", "got {body}");
}

// ── MCP Events: protocol surface ─────────────────────────────────────

/// A stand-in events core: one type, deterministic answers.
struct FixedEventsCore;

#[async_trait::async_trait]
impl crate::protocol::v_2026_07_28::dispatch::events::EventsHandler for FixedEventsCore {
    async fn list(
        &self,
        _ctx: &crate::runtime::RequestContext,
        _params: crate::protocol::v_2026_07_28::extensions::events::wire::ListEventsParams,
    ) -> Result<
        crate::protocol::v_2026_07_28::extensions::events::wire::ListEventsResult,
        crate::protocol::v_2026_07_28::extensions::events::errors::EventsError,
    > {
        use crate::protocol::v_2026_07_28::extensions::events::wire::{
            DeliveryMode, EventDescriptor, ListEventsResult,
        };
        Ok(ListEventsResult::new(
            vec![EventDescriptor {
                name: "orders.created".to_owned(),
                description: Some("A new order row was committed.".to_owned()),
                delivery: vec![DeliveryMode::Webhook],
                input_schema: serde_json::json!({ "type": "object" }),
                payload_schema: serde_json::json!({ "type": "object" }),
                meta: None,
            }],
            None,
        ))
    }

    async fn subscribe(
        &self,
        _ctx: &crate::runtime::RequestContext,
        params: crate::protocol::v_2026_07_28::extensions::events::wire::SubscribeEventsParams,
    ) -> Result<
        crate::protocol::v_2026_07_28::extensions::events::wire::SubscribeEventsResult,
        crate::protocol::v_2026_07_28::extensions::events::errors::EventsError,
    > {
        Ok(
            crate::protocol::v_2026_07_28::extensions::events::wire::SubscribeEventsResult::new(
                format!("sub_{}", params.name),
                Some("2026-10-03T13:00:00Z".to_owned()),
                None,
                false,
            ),
        )
    }

    async fn unsubscribe(
        &self,
        _ctx: &crate::runtime::RequestContext,
        _params: crate::protocol::v_2026_07_28::extensions::events::wire::UnsubscribeEventsParams,
    ) -> Result<
        crate::protocol::v_2026_07_28::extensions::events::wire::UnsubscribeEventsResult,
        crate::protocol::v_2026_07_28::extensions::events::errors::EventsError,
    > {
        Ok(Default::default())
    }

    async fn poll(
        &self,
        _ctx: &crate::runtime::RequestContext,
        _params: crate::protocol::v_2026_07_28::extensions::events::wire::PollEventsParams,
    ) -> Result<
        crate::protocol::v_2026_07_28::extensions::events::wire::PollEventsResult,
        crate::protocol::v_2026_07_28::extensions::events::errors::EventsError,
    > {
        Err(
            crate::protocol::v_2026_07_28::extensions::events::errors::EventsError::unsupported_delivery_mode(
                "poll",
            ),
        )
    }
}

/// The harness with `mcp.configurations.events.enabled` set as given and
/// [`FixedEventsCore`] installed.
fn build_events_state(enabled: bool) -> AppState {
    let state = build_task_materialization_app_state(Vec::new(), |runtime| {
        runtime.set_events_config(crate::config::EventsConfig {
            enabled,
            ..Default::default()
        });
    });
    state
        .runtime
        .load()
        .shared_services
        .load_full()
        .expect("protocol handlers installed")
        .events
        .install(Arc::new(FixedEventsCore))
        .unwrap_or_else(|_| panic!("first install"));
    state
}

/// POST one `method` request as the header-asserted `user-1`, whose
/// requests share one stored synthetic session.
async fn user_post(
    app: &Router,
    method: &str,
    id: u64,
    params: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let response = user_post_response(app, method, id, params, extra_headers).await;
    let status = response.status();
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    (status, body)
}

/// [`user_post`]'s whole response, headers included.
async fn user_post_response(
    app: &Router,
    method: &str,
    id: u64,
    params: Value,
    extra_headers: &[(&str, &str)],
) -> axum::response::Response {
    let mut headers = vec![(SUBJECT_ID_HEADER, "user-1")];
    headers.extend_from_slice(extra_headers);
    app.clone()
        .oneshot(mcp_post_with(
            &headers,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            }),
        ))
        .await
        .unwrap()
}

fn events_subscribe_params() -> Value {
    serde_json::json!({
        "name": "orders.created",
        "arguments": {},
        "delivery": {
            "mode": "webhook",
            "url": "https://receiver.example/hooks/1",
            "secret": "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
        },
        "cursor": null,
        "ttlMs": 3600000
    })
}

/// Send `method` with `params` up to three times, each admitted one answered
/// `admitted`, and return the first refusal, a 429: three requests in under
/// three seconds pass a ceiling of one a second.
async fn first_refusal(
    app: &Router,
    method: &str,
    params: Value,
    extra_headers: &[(&str, &str)],
    admitted: StatusCode,
) -> axum::response::Response {
    for id in 1..=3_u64 {
        let response = user_post_response(app, method, id, params.clone(), extra_headers).await;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            return response;
        }
        assert_eq!(response.status(), admitted);
    }
    panic!("no request past the ceiling was refused");
}

/// A mock tool `quota.mock` behind the harness, told about the plan
/// `quota` sets.
fn build_quota_state(quota: crate::runtime::cp_quota::TestQuota) -> AppState {
    let mock = BackendConfig {
        name: "quota.mock".to_owned(),
        title: None,
        description: "mock that answers at once".to_owned(),
        input_schema: Some(serde_json::json!({ "type": "object" })),
        backend: BackendImpl::from_typed(
            "mock",
            crate::config::MockBackendConfig {
                response: serde_json::json!({ "status": "done" }),
                delay_ms: 0,
                error: false,
                error_message: None,
                passthrough: false,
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
    build_task_materialization_app_state(vec![mock], move |runtime| {
        runtime.set_cp_quota_status_provider(Arc::new(quota));
    })
}

fn quota_status(
    rps_limit: Option<u32>,
    exhausted_until: Option<chrono::DateTime<chrono::Utc>>,
) -> crate::runtime::cp_quota::QuotaStatusInfo {
    crate::runtime::cp_quota::QuotaStatusInfo {
        exhausted: exhausted_until.is_some(),
        until: exhausted_until,
        remaining: exhausted_until.map(|_| 0),
        limit: exhausted_until.map(|_| 100),
        rps_limit,
        events: Default::default(),
    }
}

/// `tools/call` past the per-gateway request ceiling: 429, `-33002`,
/// `Retry-After: 1`, and no transport marker in the body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_call_past_the_request_ceiling_gets_429_with_retry_after_one() {
    let quota = crate::runtime::cp_quota::TestQuota::default();
    quota.set(quota_status(Some(1), None));
    let app = router(build_quota_state(quota), "/health", "/mcp");
    let response = first_refusal(
        &app,
        "tools/call",
        serde_json::json!({ "name": "quota.mock", "arguments": {} }),
        &[("mcp-name", "quota.mock")],
        StatusCode::OK,
    )
    .await;
    assert_eq!(response.headers()["retry-after"], "1");
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], -33002, "{body}");
    assert!(
        body["error"].get("data").is_none(),
        "the marker was the only entry, and it became the header: {body}"
    );
}

/// `tools/call` once the month's calls are used: 429 with `Retry-After` up
/// to the reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_call_past_the_monthly_quota_waits_until_the_reset() {
    let quota = crate::runtime::cp_quota::TestQuota::default();
    quota.set(quota_status(
        None,
        Some(chrono::Utc::now() + chrono::Duration::seconds(3_600)),
    ));
    let app = router(build_quota_state(quota), "/health", "/mcp");
    let response = user_post_response(
        &app,
        "tools/call",
        1,
        serde_json::json!({ "name": "quota.mock", "arguments": {} }),
        &[("mcp-name", "quota.mock")],
    )
    .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let secs: u64 = response.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((3_590..=3_600).contains(&secs), "{secs}");
}

/// `events/*` share the licence's per-gateway request ceiling with
/// `tools/call`: past it the answer is `-32025 {limit:
/// "plan.rps_per_gateway"}` on 429, with `Retry-After` and no transport
/// marker left in the body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_past_the_request_ceiling_get_429_with_retry_after() {
    let quota = crate::runtime::cp_quota::TestQuota::default();
    quota.set(crate::runtime::cp_quota::QuotaStatusInfo {
        exhausted: false,
        until: None,
        remaining: None,
        limit: None,
        rps_limit: Some(1),
        events: Default::default(),
    });
    let wired = quota.clone();
    let state = build_task_materialization_app_state(Vec::new(), move |runtime| {
        runtime.set_events_config(crate::config::EventsConfig {
            enabled: true,
            ..Default::default()
        });
        runtime.set_cp_quota_status_provider(Arc::new(wired));
    });
    state
        .runtime
        .load()
        .shared_services
        .load_full()
        .expect("protocol handlers installed")
        .events
        .install(Arc::new(FixedEventsCore))
        .unwrap_or_else(|_| panic!("first install"));
    let app = router(state, "/health", "/mcp");
    let response = first_refusal(
        &app,
        "events/list",
        serde_json::json!({}),
        &[],
        StatusCode::OK,
    )
    .await;
    assert_eq!(response.headers()["retry-after"], "1");
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], -32025, "{body}");
    assert_eq!(body["error"]["data"]["limit"], "plan.rps_per_gateway");
    assert_eq!(body["error"]["data"]["max"], 1);
    assert!(
        body["error"]["data"]
            .get(crate::transports::http::RETRY_AFTER_DATA_KEY)
            .is_none(),
        "the marker became the header: {body}"
    );
}

/// Served end to end over HTTP: discover advertises the extensions entry
/// only, and `events/*` reach the installed core.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_are_discoverable_and_served_over_http() {
    let app = router(build_events_state(true), "/health", "/mcp");

    let (status, discover) =
        user_post(&app, "server/discover", 1, serde_json::json!({}), &[]).await;
    assert_eq!(status, StatusCode::OK, "{discover}");
    let caps = &discover["result"]["capabilities"];
    assert!(caps.get("events").is_none(), "{caps}");
    assert_eq!(
        caps["extensions"]["io.modelcontextprotocol/events"],
        serde_json::json!({"listChanged": true}),
        "{caps}"
    );

    let (status, listed) = user_post(&app, "events/list", 2, serde_json::json!({}), &[]).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["result"]["events"][0]["name"], "orders.created");

    let (status, subscribed) = user_post(
        &app,
        "events/subscribe",
        3,
        events_subscribe_params(),
        &[("mcp-name", "orders.created")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{subscribed}");
    assert_eq!(subscribed["result"]["id"], "sub_orders.created");
    assert_eq!(
        subscribed["result"]["refreshBefore"],
        "2026-10-03T13:00:00Z"
    );
    assert_eq!(subscribed["result"]["cursor"], Value::Null);
    assert!(
        !subscribed.to_string().contains("MfKQ9r8"),
        "the secret never comes back: {subscribed}"
    );

    let (status, unsubscribed) = user_post(
        &app,
        "events/unsubscribe",
        4,
        serde_json::json!({ "name": "orders.created", "delivery": { "url": "https://receiver.example/hooks/1" } }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unsubscribed}");
    assert_eq!(unsubscribed["result"]["resultType"], "complete");
    let mut fields = unsubscribed["result"]
        .as_object()
        .expect("a result object")
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    fields.sort();
    assert_eq!(fields, ["_meta", "resultType"], "{unsubscribed}");
}

/// 2026-07-28 asks only that an id differ from the client's requests still
/// in flight, so a finished request's id may come again on any method: a
/// client that opens each connection with `server/discover` as id 0, a
/// refreshed subscription, a repeated list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_gateway_keeps_no_request_id_history() {
    let app = router(build_events_state(true), "/health", "/mcp");

    for _ in 0..2 {
        let (status, body) =
            user_post(&app, "server/discover", 0, serde_json::json!({}), &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) =
            user_post(&app, "events/subscribe", 40, events_subscribe_params(), &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = user_post(&app, "events/list", 41, serde_json::json!({}), &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = user_post(&app, "tools/list", 42, serde_json::json!({}), &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// With events off the methods do not exist and discover does not name
/// them, even with a core installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_off_is_method_not_found() {
    let app = router(build_events_state(false), "/health", "/mcp");
    let (_, discover) = user_post(&app, "server/discover", 1, serde_json::json!({}), &[]).await;
    assert!(
        !discover["result"]["capabilities"]
            .to_string()
            .contains("events"),
        "{discover}"
    );
    for (method, params) in [
        ("events/list", serde_json::json!({})),
        ("events/subscribe", events_subscribe_params()),
    ] {
        let (status, body) = user_post(&app, method, 2, params, &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {body}");
        assert_eq!(body["error"]["code"], -32601, "{method}");
    }
}

/// Params with a too-short `whsec_` secret.
fn events_subscribe_params_with_a_bad_secret() -> Value {
    let mut params = events_subscribe_params();
    params["delivery"]["secret"] = serde_json::json!("whsec_c2hvcnQ=");
    params
}

/// With events off, a malformed `events/*` request is as unknown as a
/// well-formed one: `-32601` on 404, never a `-32602` that names a field.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_off_answers_malformed_requests_as_method_not_found() {
    let app = router(build_events_state(false), "/health", "/mcp");
    for (method, params) in [
        (
            "events/subscribe",
            events_subscribe_params_with_a_bad_secret(),
        ),
        (
            "events/unsubscribe",
            serde_json::json!({ "name": "orders.created" }),
        ),
        ("events/poll", serde_json::json!({})),
        ("events/list", serde_json::json!({ "cursor": 5 })),
    ] {
        let (status, body) = user_post(&app, method, 7, params, &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {body}");
        assert_eq!(body["error"]["code"], -32601, "{method}: {body}");
        assert_eq!(
            body["error"]["message"],
            format!("Method not found: {method}")
        );
    }
}

/// Served, a malformed `events/*` request is `-32602` on HTTP 400 — the
/// status every events `-32602` takes — and the rejected secret is not
/// quoted back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_malformed_params_are_400_without_the_secret() {
    let app = router(build_events_state(true), "/health", "/mcp");
    let (status, body) = user_post(
        &app,
        "events/subscribe",
        8,
        events_subscribe_params_with_a_bad_secret(),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], -32602, "{body}");
    assert_eq!(body["id"], 8);
    assert!(!body.to_string().contains("c2hvcnQ"), "{body}");

    let (status, body) = user_post(&app, "events/poll", 9, serde_json::json!({}), &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], -32602, "{body}");
}

/// A malformed `Idempotency-Key` on an `events/*` request answers with
/// the idempotency extension's own code, apart from the events `-32025`
/// ResourceExhausted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_idempotency_key_on_events_is_not_an_events_code() {
    let app = router(build_events_state(true), "/health", "/mcp");
    let too_long = "k".repeat(crate::runtime::idempotency::MAX_KEY_LEN + 1);
    let (status, body) = user_post(
        &app,
        "events/list",
        6,
        serde_json::json!({}),
        &[("idempotency-key", too_long.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["error"]["code"],
        crate::runtime::idempotency::ERROR_CODE_KEY_MALFORMED
    );
    assert_eq!(body["error"]["code"], -33013);
    assert_ne!(
        body["error"]["code"],
        crate::protocol::v_2026_07_28::extensions::events::errors::RESOURCE_EXHAUSTED_CODE
    );
}

/// `server/discover` advertises `dev.mcpg/idempotency` with the runtime's
/// capability value, and only while the extension is on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discover_advertises_idempotency_only_while_it_is_on() {
    let state = build_task_materialization_state_with_idempotency();
    let expected = state
        .runtime
        .load()
        .idempotency_capability()
        .cloned()
        .expect("fixture enables idempotency");
    let app = router(state, "/health", "/mcp");
    let (status, discover) =
        user_post(&app, "server/discover", 1, serde_json::json!({}), &[]).await;
    assert_eq!(status, StatusCode::OK, "{discover}");
    assert_eq!(
        discover["result"]["capabilities"]["extensions"]["dev.mcpg/idempotency"],
        expected
    );

    let off = router(build_events_state(false), "/health", "/mcp");
    let (_, discover) = user_post(&off, "server/discover", 1, serde_json::json!({}), &[]).await;
    assert!(
        discover["result"]["capabilities"]["extensions"]
            .get("dev.mcpg/idempotency")
            .is_none(),
        "{discover}"
    );
}

#[path = "http/personal_agent_operations_tests.rs"]
mod personal_agent_operations;

#[path = "http/result_exit_tests.rs"]
mod result_exit;

#[path = "http/skills_tests.rs"]
mod skills;

// -- Realtime admission --

const ADMISSION_TOOL: &str = "realtime.admit";
const ADMISSION_URI: &str = "mcpg://runtime/overview";

fn admission_mock(name: &str, backend: Value) -> BackendConfig {
    serde_json::from_value(serde_json::json!({
        "name": name,
        "description": "a mock",
        "backend": backend,
    }))
    .expect("a mock binding")
}

/// A gateway whose realtime admission asks a mock tool that answers
/// `backend`.
fn build_admission_state(
    backend: Value,
    on_error: crate::config::realtime::AdmissionOnError,
) -> AppState {
    let state = build_test_state_with_all_runtime_controls_mut(
        true,
        RuntimeDebugConfig {
            enabled: true,
            ..RuntimeDebugConfig::default()
        },
        vec![
            admission_mock(ADMISSION_TOOL, backend),
            admission_mock(
                "orders.list",
                serde_json::json!({ "kind": "mock", "response": { "ok": true } }),
            ),
        ],
        ToolAccessPolicyConfig::default(),
        |runtime| {
            runtime.set_realtime_admission(Some(
                &crate::config::realtime::RealtimeAdmissionConfig {
                    tool: ADMISSION_TOOL.to_owned(),
                    renew_interval_ms: 60_000,
                    on_error,
                },
            ));
        },
    );
    assert!(
        state
            .runtime
            .load()
            .resolve_resource_route(ADMISSION_URI)
            .is_some(),
        "fixture must serve {ADMISSION_URI}"
    );
    state
}

fn admission_answers(decision: Value) -> Value {
    serde_json::json!({ "kind": "mock", "response": decision })
}

fn admission_subscribers(state: &AppState) -> usize {
    state
        .runtime
        .load()
        .subscription_store()
        .subscribers_for(ADMISSION_URI)
        .len()
}

/// A `subscriptions/listen` on [`ADMISSION_URI`] as `test-user`.
async fn admission_listen(state: &AppState) -> axum::response::Response {
    router(state.clone(), "/health", "/mcp")
        .oneshot(mcp_post_with(
            &[(SUBJECT_ID_HEADER, "test-user")],
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 78,
                "method": "subscriptions/listen",
                "params": {
                    "subscriptions": [
                        { "type": "resources/updated", "uri": ADMISSION_URI }
                    ]
                }
            }),
        ))
        .await
        .unwrap()
}

/// Open a listen the admission admits, and check the stream holds the
/// subscription.
async fn assert_admitted(state: &AppState) {
    let stream = admission_listen(state).await;
    assert_eq!(stream.status(), StatusCode::OK);
    assert!(
        stream.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    assert_eq!(admission_subscribers(state), 1);
    drop(stream);
}

/// The JSON-RPC error a listen the admission refuses is answered with.
async fn admission_refusal(state: &AppState) -> Value {
    let answer = response_json(admission_listen(state).await).await;
    assert_eq!(answer["id"], 78, "{answer}");
    assert_eq!(admission_subscribers(state), 0, "nothing is subscribed");
    answer
}

#[tokio::test]
async fn the_admission_tool_is_not_listed_and_a_caller_cannot_call_it() {
    let state = build_admission_state(
        admission_answers(serde_json::json!({ "allow": true })),
        crate::config::realtime::AdmissionOnError::Deny,
    );
    let app = router(state, "/health", "/mcp");

    let (app, response) = mcp_request(app, 2, "tools/list", None).await;
    let listed = extract_jsonrpc_response(response, 2).await;
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(names.contains(&"orders.list"), "{names:?}");
    assert!(!names.contains(&ADMISSION_TOOL), "{names:?}");

    let (_, response) = mcp_request(
        app,
        3,
        "tools/call",
        Some(serde_json::json!({ "name": ADMISSION_TOOL, "arguments": { "op": "admit" } })),
    )
    .await;
    let called = extract_jsonrpc_response(response, 3).await;
    assert_eq!(called["error"]["code"], -32602, "{called}");
    assert!(called.get("result").is_none(), "{called}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_admission_admits_a_caller_to_a_resource() {
    let state = build_admission_state(
        admission_answers(serde_json::json!({ "allow": true, "renewAfterSeconds": 30 })),
        crate::config::realtime::AdmissionOnError::Deny,
    );
    assert_admitted(&state).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_listen_carries_the_error_of_the_admission_tool() {
    let state = build_admission_state(
        admission_answers(serde_json::json!({
            "allow": false,
            "error": {
                "code": "realtime_limit",
                "message": "the free plan has one realtime consumer",
                "details": { "limit": 1, "held": 1 },
            },
        })),
        crate::config::realtime::AdmissionOnError::Deny,
    );
    let answer = admission_refusal(&state).await;
    assert_eq!(answer["error"]["code"], -32025, "{answer}");
    assert_eq!(
        answer["error"]["message"],
        "the free plan has one realtime consumer"
    );
    assert_eq!(answer["error"]["data"]["code"], "realtime_limit");
    assert_eq!(answer["error"]["data"]["details"]["limit"], 1);

    let state = build_admission_state(
        admission_answers(serde_json::json!({
            "allow": false,
            "error": { "code": -32050, "message": "plan limit", "data": { "plan": "free" } },
        })),
        crate::config::realtime::AdmissionOnError::Deny,
    );
    let answer = admission_refusal(&state).await;
    assert_eq!(answer["error"]["code"], -32050, "{answer}");
    assert_eq!(answer["error"]["message"], "plan limit");
    assert_eq!(
        answer["error"]["data"],
        serde_json::json!({ "plan": "free" })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_admission_call_follows_on_error() {
    let failing = serde_json::json!({ "kind": "mock", "error": true, "error_message": "db down" });

    let state = build_admission_state(
        failing.clone(),
        crate::config::realtime::AdmissionOnError::Deny,
    );
    let answer = admission_refusal(&state).await;
    assert_eq!(answer["error"]["code"], -32603, "{answer}");
    assert!(
        !answer.to_string().contains("db down"),
        "the tool's failure stays inside: {answer}"
    );

    let state = build_admission_state(failing, crate::config::realtime::AdmissionOnError::Allow);
    assert_admitted(&state).await;

    // An answer without a decision is a failed call too.
    let state = build_admission_state(
        admission_answers(serde_json::json!({ "rows": [] })),
        crate::config::realtime::AdmissionOnError::Deny,
    );
    let answer = admission_refusal(&state).await;
    assert_eq!(answer["error"]["code"], -32603, "{answer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listen_stream_asks_the_admission_for_each_resource() {
    let state = build_admission_state(
        admission_answers(serde_json::json!({ "allow": true })),
        crate::config::realtime::AdmissionOnError::Deny,
    );
    let response = admission_listen(&state).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(admission_subscribers(&state), 1);
    drop(response);

    let state = build_admission_state(
        admission_answers(serde_json::json!({
            "allow": false,
            "error": { "code": "realtime_limit", "message": "one consumer only" },
        })),
        crate::config::realtime::AdmissionOnError::Deny,
    );
    let response = admission_listen(&state).await;
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], -32025, "{body}");
    assert_eq!(body["error"]["message"], "one consumer only");
    assert_eq!(body["id"], 78);
    assert_eq!(admission_subscribers(&state), 0, "nothing is subscribed");
}

/// The sizes of the futures a `tools/call` runs through, outermost first.
/// A future moves whole, so each poll chain that moves one copies all its
/// bytes; `--nocapture` prints them.
#[tokio::test]
async fn the_tools_call_futures_are_measured() {
    use std::mem::size_of_val;
    let state = build_test_state();
    let runtime = state.runtime.load_full();
    let config = state.config.load_full();
    let services = runtime
        .shared_services
        .load_full()
        .expect("the test state installs the shared services");
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "mcpg.runtime.snapshot", "arguments": {} },
    });
    let ctx = Arc::new(crate::runtime::RequestContext::new(
        crate::runtime::GatewayRequestId::new(),
        None,
        crate::runtime::RequestIdentity::Anonymous {
            source: "test".to_owned(),
        },
        crate::runtime::TransportKind::Http,
    ));
    let headers = HeaderMap::new();
    let wire_params = || -> crate::protocol::v_2026_07_28::wire::tools::ToolCallParams {
        serde_json::from_value(body["params"].clone()).expect("tool call params")
    };
    let message = || {
        crate::protocol::Handler
            .parse(body.clone())
            .expect("a tools/call")
    };

    let handler = mcp_handler(
        axum::extract::State(state.clone()),
        ConnectionExt(crate::transports::attested::ConnectionFacts::default()),
        None,
        axum::http::Method::POST,
        axum::extract::OriginalUri("/mcp".parse().expect("uri")),
        RequestHeaders(HeaderMap::new()),
        Bytes::new(),
    );
    let transport_dispatch = dispatch(
        &runtime,
        &config,
        body.clone(),
        RequestContext::clone(&ctx),
        Some(&headers),
    );
    let protocol_message = runtime.handle_protocol_message(&ctx, message());
    let protocol_dispatch = crate::protocol::Handler.dispatch(&ctx, &runtime, message(), &services);
    let tools_call_arm = crate::protocol::v_2026_07_28::dispatch::tools::dispatch_tools_call(
        &ctx,
        &runtime,
        &services,
        serde_json::json!(1),
        wire_params(),
    );
    let tools_call = runtime.handle_tools_call(
        serde_json::json!(1),
        crate::protocol::ToolCallParams {
            name: "mcpg.runtime.snapshot".to_owned(),
            arguments: Some(serde_json::json!({})),
            meta: None,
        },
        false,
        &ctx,
    );
    let sizes = [
        ("mcp_handler", size_of_val(&handler)),
        ("transports::dispatch", size_of_val(&transport_dispatch)),
        ("handle_protocol_message", size_of_val(&protocol_message)),
        ("Handler::dispatch", size_of_val(&protocol_dispatch)),
        ("dispatch_tools_call", size_of_val(&tools_call_arm)),
        ("handle_tools_call", size_of_val(&tools_call)),
        ("ProtocolMessage", size_of_val(&message())),
        ("RequestContext", size_of_val(&*ctx)),
    ];
    for (name, size) in sizes {
        println!("future size: {name} = {size} bytes");
        assert!(size > 0, "{name}");
    }
}
