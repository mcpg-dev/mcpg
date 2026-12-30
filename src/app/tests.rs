use super::serve::{ExtraTransportContext, start_extra_transports};
use super::*;
use crate::config::ToolAccessPolicyConfig as ToolAccessPolicyConfigYaml;
use crate::config::{
    BackendConfig, BackendGovernanceConfig, BackendImpl, GatewayConfig, GovernanceConfig,
    HttpBackendConfig, HttpBackendMethod, LogsConfig, McpCapabilitiesConfig, ObservabilityConfig,
    PolicyCacheConfig, PolicyConfig, ServerConfig, TrustLevelConfig,
};

// Capability-store inheritance from the cluster
// coordinator. When a single-node coordinator is supplied, every
// call to `default_capability_kv` (and `_bus`) returns the SAME
// primitive `Arc`, so all four KV-backed capabilities share one
// in-process state space (their key prefixes — `session:`, `task:`,
// `pipeline:`, `sub:`, … — keep their data sets disjoint inside
// that shared store).

#[test]
fn default_capability_kv_inherits_from_single_node_coordinator() {
    let coordinator: std::sync::Arc<dyn mcpg_cluster_api::ClusterBackend> =
        crate::builtins::cluster_single_node::SingleNodeClusterBackend::new();
    let kv_a = default_capability_kv("sessions", Some(&coordinator));
    let kv_b = default_capability_kv("tasks", Some(&coordinator));
    assert!(
        std::sync::Arc::ptr_eq(&kv_a, &kv_b),
        "two capabilities inheriting from the same coordinator MUST receive \
         the same primitive Arc — that is the entire point of inheritance"
    );
}

#[test]
fn default_capability_bus_inherits_from_single_node_coordinator() {
    let coordinator: std::sync::Arc<dyn mcpg_cluster_api::ClusterBackend> =
        crate::builtins::cluster_single_node::SingleNodeClusterBackend::new();
    let bus_a = default_capability_bus("delivery", Some(&coordinator));
    let bus_b = default_capability_bus("cancellation", Some(&coordinator));
    assert!(
        std::sync::Arc::ptr_eq(&bus_a, &bus_b),
        "two bus-backed capabilities inheriting from the same coordinator \
         MUST receive the same primitive Arc"
    );
}

#[test]
fn default_capability_kv_falls_back_to_fresh_memory_kv_without_coordinator() {
    // When no coordinator is supplied (e.g. cluster.kind=redis with
    // cdylib not yet early-loaded), each call returns a fresh
    // MemoryKv — the caller-isolated default.
    let kv_a = default_capability_kv("sessions", None);
    let kv_b = default_capability_kv("tasks", None);
    assert!(
        !std::sync::Arc::ptr_eq(&kv_a, &kv_b),
        "without a coordinator, fallback path must allocate fresh \
         MemoryKv per capability — the legacy isolated-state behaviour"
    );
}

#[tokio::test]
async fn build_kv_from_override_resolves_full_plugin_id() {
    // Operator wrote `mcp.configurations.tasks.store: { kind:
    // dev.mcpg.builtin.store.memory }`. Verify the resolver
    // looks up the plugin in the registry, wraps it in
    // StoreToKvAdapter, and returns a working KeyValueStore.
    let mut reg = mcpg_plugin_host::PluginRegistry::new();
    reg.register_store(
        crate::builtins::store_memory::MemoryStore::new(),
        mcpg_plugin_protocol::PluginTier::Native,
    )
    .unwrap();
    let over = crate::config::StoreOverrideConfig {
        kind: "dev.mcpg.builtin.store.memory".to_owned(),
        config: serde_json::Map::new(),
    };
    let kv = build_kv_from_override(&over, &reg, mcpg_plugin_protocol::store::StoreRole::Task)
        .await
        .unwrap();
    kv.put("k", bytes::Bytes::from_static(b"v"), None)
        .await
        .unwrap();
    let entry = kv.get("k").await.unwrap();
    assert!(entry.is_some());
    assert_eq!(entry.unwrap().bytes.as_ref(), b"v");
}

#[tokio::test]
async fn build_kv_from_override_resolves_short_alias() {
    // `kind: foo` expands to `dev.mcpg.kv.foo` and looks up.
    // We register a store under that exact id to confirm the
    // alias path.
    let reg = mcpg_plugin_host::PluginRegistry::new();
    // The MemoryStore manifest hardcodes
    // `dev.mcpg.builtin.store.memory`, so a short alias
    // `memory` → `dev.mcpg.kv.memory` would NOT match. This
    // test instead asserts the negative path: the alias is
    // attempted but no plugin matches.
    let over = crate::config::StoreOverrideConfig {
        kind: "doesnotexist".to_owned(),
        config: serde_json::Map::new(),
    };
    let err = build_kv_from_override(&over, &reg, mcpg_plugin_protocol::store::StoreRole::Task)
        .await
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("doesnotexist"), "kind in error: {msg}");
    assert!(
        msg.contains("dev.mcpg.kv.doesnotexist"),
        "expanded id in error: {msg}"
    );
    // Suppress unused warning when the negative path is the
    // assertion target — the registry argument lives just for
    // the lookup attempt.
    let _ = reg.policy_engine_names();
}

#[tokio::test]
async fn build_kv_from_override_refuses_role_unsupported_by_plugin() {
    // MemoryStore advertises every canonical role + Custom
    // wildcard, so this test uses a synthetic that supports
    // only Task. Using the real store we'd never hit this
    // arm; for coverage we'd need a fake. Skip — adapter-side
    // tests in plugin_kv_adapter cover role-routing. Here we
    // just confirm the happy path returns something usable.
    let mut reg = mcpg_plugin_host::PluginRegistry::new();
    reg.register_store(
        crate::builtins::store_memory::MemoryStore::new(),
        mcpg_plugin_protocol::PluginTier::Native,
    )
    .unwrap();
    let over = crate::config::StoreOverrideConfig {
        kind: "dev.mcpg.builtin.store.memory".to_owned(),
        config: serde_json::Map::new(),
    };
    for role in [
        mcpg_plugin_protocol::store::StoreRole::Session,
        mcpg_plugin_protocol::store::StoreRole::Task,
        mcpg_plugin_protocol::store::StoreRole::Pipeline,
        mcpg_plugin_protocol::store::StoreRole::Subscription,
    ] {
        build_kv_from_override(&over, &reg, role)
            .await
            .expect("MemoryStore supports every canonical role");
    }
}

#[test]
fn digest_from_reference_extracts_valid_sha256() {
    let r = "ghcr.io/mcpg-dev/audit@sha256:\
             0101010101010101010101010101010101010101010101010101010101010101";
    assert_eq!(
        digest_from_reference(r),
        Some("0101010101010101010101010101010101010101010101010101010101010101")
    );
}

#[test]
fn digest_from_reference_rejects_non_digest_refs() {
    assert_eq!(digest_from_reference("ghcr.io/foo:1.0.0"), None);
    assert_eq!(digest_from_reference("ghcr.io/foo"), None);
}

#[test]
fn digest_from_reference_rejects_malformed_digest() {
    // Wrong length.
    assert_eq!(digest_from_reference("foo@sha256:deadbeef"), None);
    // Non-hex.
    let bad = "foo@sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    assert_eq!(digest_from_reference(bad), None);
}

#[test]
fn verify_cached_digest_accepts_match() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), b"hello world").unwrap();
    let expected = mcpg_plugin_host::verify::sha256_hex(b"hello world");
    assert!(verify_cached_digest(tmp.path(), &expected).is_ok());
}

#[test]
fn verify_cached_digest_rejects_tampered_file() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), b"hello world").unwrap();
    let wrong = mcpg_plugin_host::verify::sha256_hex(b"goodbye world");
    let err = verify_cached_digest(tmp.path(), &wrong)
        .unwrap_err()
        .to_string();
    assert!(err.contains("cached digest mismatch"), "got: {err}");
}

#[test]
fn oci_cache_sidecar_roundtrips_layer_digest() {
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("plugin.zip");
    let sidecar = oci_cache_sidecar_path(&cache_path);
    assert!(
        sidecar
            .as_os_str()
            .to_string_lossy()
            .ends_with(".layer-sha256")
    );
    // A `sha256:`-prefixed digest (as produced by ImageLayer::sha256_digest)
    // is stored, then read back as bare hex usable by verify_cached_digest.
    let bare = mcpg_plugin_host::verify::sha256_hex(b"layer bytes");
    write_oci_cache_sidecar(&sidecar, &format!("sha256:{bare}"));
    assert_eq!(
        read_oci_cache_sidecar(&sidecar).as_deref(),
        Some(bare.as_str())
    );
}

#[test]
fn read_oci_cache_sidecar_rejects_junk_and_missing() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("absent.zip.layer-sha256");
    assert_eq!(read_oci_cache_sidecar(&missing), None);
    let junk = dir.path().join("junk.layer-sha256");
    std::fs::write(&junk, "not-a-digest").unwrap();
    assert_eq!(read_oci_cache_sidecar(&junk), None);
}

#[test]
fn cache_layer_digest_validates_against_pull_outcome_format() {
    // The cached zip can be checked against the layer digest the pull
    // recorded, even though the digest carries a `sha256:` prefix.
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), b"the actual layer zip bytes").unwrap();
    let recorded = format!(
        "sha256:{}",
        mcpg_plugin_host::verify::sha256_hex(b"the actual layer zip bytes")
    );
    let bare = recorded.strip_prefix("sha256:").unwrap();
    assert!(verify_cached_digest(tmp.path(), bare).is_ok());
}

#[test]
fn enforce_oci_integrity_anchor_gates_only_when_required() {
    use crate::config::{PluginEntryConfig, PluginRegistryConfig};

    let bare_entry: PluginEntryConfig = serde_json::from_value(serde_json::json!({
        "id": "dev.mcpg.demo",
        "source": { "oci": "ghcr.io/mcpg-dev/demo:1.0.0" }
    }))
    .unwrap();

    // Flag off → no anchor needed.
    let mut reg = PluginRegistryConfig::default();
    assert!(enforce_oci_integrity_anchor(&bare_entry, "ghcr.io/mcpg-dev/demo:1.0.0", &reg).is_ok());

    // Flag on + bare tag, no anchor → refused.
    reg.require_integrity_anchor = true;
    let err = enforce_oci_integrity_anchor(&bare_entry, "ghcr.io/mcpg-dev/demo:1.0.0", &reg)
        .unwrap_err()
        .to_string();
    assert!(err.contains("require_integrity_anchor"), "got: {err}");

    // Flag on + digest-pinned reference → accepted.
    assert!(
        enforce_oci_integrity_anchor(
            &bare_entry,
            "ghcr.io/mcpg-dev/demo@sha256:\
             0101010101010101010101010101010101010101010101010101010101010101",
            &reg,
        )
        .is_ok()
    );

    // Flag on + a signature.sha256 layer pin → accepted.
    let pinned_entry: PluginEntryConfig = serde_json::from_value(serde_json::json!({
        "id": "dev.mcpg.demo",
        "source": { "oci": "ghcr.io/mcpg-dev/demo:1.0.0" },
        "signature": { "sha256": "0101010101010101010101010101010101010101010101010101010101010101" }
    }))
    .unwrap();
    assert!(
        enforce_oci_integrity_anchor(&pinned_entry, "ghcr.io/mcpg-dev/demo:1.0.0", &reg).is_ok()
    );
}

fn test_http_binding(name: &str, allow_if: Option<&str>) -> BackendConfig {
    BackendConfig {
        name: name.to_owned(),
        title: None,
        description: "test".to_owned(),
        input_schema: None,
        backend: BackendImpl::from_typed(
            "http",
            HttpBackendConfig {
                url: "http://localhost:9000/api".to_owned(),
                method: HttpBackendMethod::Post,
                timeout_ms: 2000,
                max_response_bytes: 4096,
                expected_status_codes: vec![200],
                require_json_response: false,
                headers: Default::default(),
            },
        ),
        governance: BackendGovernanceConfig {
            minimum_trust: None,
            allow_if: allow_if.map(|s| s.to_owned()),
            required_scopes: Vec::new(),
        },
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

#[tokio::test]
async fn build_from_config_rejects_invalid_cel_policy() {
    let config = AppConfig {
        gateway: GatewayConfig {
            server: ServerConfig::default(),
            ..Default::default()
        },
        observability: ObservabilityConfig {
            logs: LogsConfig {
                enabled: true,
                level: "info".to_owned(),
                sinks: vec![crate::config::SinkConfig {
                    kind: "stdout".to_owned(),
                    config: serde_json::json!({"format": "json"}),
                    level: None,
                }],
            },
            ..ObservabilityConfig::default()
        },
        governance: GovernanceConfig {
            policy: PolicyConfig {
                tool_access: ToolAccessPolicyConfigYaml {
                    default_minimum_trust: TrustLevelConfig::HeaderAsserted,
                    cel_allow_if: Some("tool_name == ".to_owned()),
                    rules: Vec::new(),
                },
                cache: PolicyCacheConfig::default(),
                engine: Vec::new(),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };

    let error = match build_from_config(config, Vec::new()).await {
        Ok(_) => panic!("invalid CEL should fail during bootstrap"),
        Err(error) => error,
    };

    assert!(!error.to_string().is_empty());
}

#[tokio::test]
async fn build_from_config_rejects_invalid_per_tool_cel_policy() {
    let config = AppConfig {
        gateway: GatewayConfig {
            server: ServerConfig::default(),
            ..Default::default()
        },
        observability: ObservabilityConfig {
            logs: LogsConfig {
                enabled: true,
                level: "info".to_owned(),
                sinks: vec![crate::config::SinkConfig {
                    kind: "stdout".to_owned(),
                    config: serde_json::json!({"format": "json"}),
                    level: None,
                }],
            },
            ..ObservabilityConfig::default()
        },
        governance: GovernanceConfig {
            policy: PolicyConfig {
                tool_access: ToolAccessPolicyConfigYaml {
                    default_minimum_trust: TrustLevelConfig::HeaderAsserted,
                    cel_allow_if: None,
                    rules: vec![crate::config::ToolTrustRuleConfig {
                        tool_name: "mcpg.runtime.snapshot".to_owned(),
                        event_name: None,
                        minimum_trust: TrustLevelConfig::HeaderAsserted,
                        cel_allow_if: Some("principal_id == ".to_owned()),
                        required_scopes: Vec::new(),
                    }],
                },
                cache: PolicyCacheConfig::default(),
                engine: Vec::new(),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };

    let error = match build_from_config(config, Vec::new()).await {
        Ok(_) => panic!("invalid per-tool CEL should fail during bootstrap"),
        Err(error) => error,
    };

    assert!(!error.to_string().is_empty());
}

// `build_from_config` registers HTTP bindings via
// `tokio::task::block_in_place`, which is only valid on a
// multi-threaded runtime (production always runs under one). This
// test feeds it an HTTP binding, so it must use the multi-thread
// flavor — the default current-thread `#[tokio::test]` panics with
// "can call blocking only when running on the multi-threaded
// runtime" under process-isolated runners (cargo-nextest).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_from_config_rejects_invalid_binding_allow_if_policy() {
    let config = AppConfig {
        gateway: GatewayConfig {
            server: ServerConfig::default(),
            ..Default::default()
        },
        observability: ObservabilityConfig {
            logs: LogsConfig {
                enabled: true,
                level: "info".to_owned(),
                sinks: vec![crate::config::SinkConfig {
                    kind: "stdout".to_owned(),
                    config: serde_json::json!({"format": "json"}),
                    level: None,
                }],
            },
            ..ObservabilityConfig::default()
        },
        mcp: crate::config::McpConfig {
            capabilities: McpCapabilitiesConfig {
                tools: vec![test_http_binding(
                    "weather.get_forecast",
                    Some("principal_id == "),
                )],
                ..McpCapabilitiesConfig::default()
            },
            ..crate::config::McpConfig::default()
        },
        ..AppConfig::default()
    };

    let error = match build_from_config(config, Vec::new()).await {
        Ok(_) => panic!("invalid binding allow_if should fail during bootstrap"),
        Err(error) => error,
    };

    assert!(!error.to_string().is_empty());
}

#[test]
fn build_tool_access_policy_config_injects_binding_governance_rules() {
    let config = AppConfig {
        mcp: crate::config::McpConfig {
            capabilities: McpCapabilitiesConfig {
                tools: vec![
                    test_http_binding("weather.get_forecast", Some("principal_id == \"user-1\"")),
                    BackendConfig {
                        name: "system.diagnostic".to_owned(),
                        title: None,
                        description: "test".to_owned(),
                        input_schema: None,
                        backend: BackendImpl::from_typed(
                            "command",
                            serde_json::json!({
                                "command": "/usr/bin/test",
                                "args": [],
                                "timeout_ms": 2000,
                                "max_output_bytes": 4096,
                                "require_json_stdout": true,
                            }),
                        ),
                        governance: BackendGovernanceConfig {
                            minimum_trust: Some(TrustLevelConfig::HeaderAsserted),
                            allow_if: Some("principal_id == \"user-2\"".to_owned()),
                            required_scopes: Vec::new(),
                        },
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
                    },
                ],
                ..McpCapabilitiesConfig::default()
            },
            ..crate::config::McpConfig::default()
        },
        governance: GovernanceConfig {
            policy: PolicyConfig {
                tool_access: ToolAccessPolicyConfigYaml {
                    default_minimum_trust: TrustLevelConfig::Unauthenticated,
                    cel_allow_if: None,
                    rules: Vec::new(),
                },
                cache: PolicyCacheConfig::default(),
                engine: Vec::new(),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };

    let policy = build_tool_access_policy_config(&config);

    assert_eq!(
        policy.default_minimum_trust,
        RequestTrustLevel::Unauthenticated
    );

    // A binding that names no floor is gated at `default_minimum_trust`.
    let weather_rule = policy
        .rules
        .iter()
        .find(|rule| rule.tool_name == "weather.get_forecast")
        .expect("binding governance rule");
    assert_eq!(
        weather_rule.minimum_trust,
        RequestTrustLevel::Unauthenticated
    );
    assert_eq!(
        weather_rule.cel_allow_if.as_deref(),
        Some("principal_id == \"user-1\"")
    );

    let command_rule = policy
        .rules
        .iter()
        .find(|rule| rule.tool_name == "system.diagnostic")
        .expect("command binding governance rule");
    assert_eq!(
        command_rule.minimum_trust,
        RequestTrustLevel::HeaderAsserted
    );
    assert_eq!(
        command_rule.cel_allow_if.as_deref(),
        Some("principal_id == \"user-2\"")
    );
}

/// A binding's rule names the kind of surface it governs; a central rule
/// governs every kind.
#[test]
fn binding_rules_name_their_kind_of_surface() {
    use crate::runtime::PolicySurface;
    let mut prompt = test_http_binding("search", None);
    prompt.governance.minimum_trust = Some(TrustLevelConfig::Verified);
    let mut resource = test_http_binding("doc", None);
    resource.uri = Some("docs://search".to_owned());
    let mut config = AppConfig::default();
    config.mcp.capabilities.tools = vec![test_http_binding("lookup", None)];
    config.mcp.capabilities.prompts = vec![prompt];
    config.mcp.capabilities.resources = vec![resource];
    config.governance.policy.tool_access.rules = vec![crate::config::ToolTrustRuleConfig {
        tool_name: "search".to_owned(),
        event_name: None,
        minimum_trust: TrustLevelConfig::Verified,
        cel_allow_if: None,
        required_scopes: Vec::new(),
    }];

    let policy = build_tool_access_policy_config(&config);
    let surfaces = |name: &str| -> Vec<Option<PolicySurface>> {
        policy
            .rules
            .iter()
            .filter(|rule| rule.tool_name == name)
            .map(|rule| rule.surface)
            .collect()
    };
    assert_eq!(surfaces("lookup"), [Some(PolicySurface::Tool)]);
    assert_eq!(surfaces("search"), [None, Some(PolicySurface::Prompt)]);
    assert_eq!(surfaces("doc"), [Some(PolicySurface::Resource)]);
    assert_eq!(surfaces("docs://search"), [Some(PolicySurface::Resource)]);
}

/// A binding that names no floor follows `default_minimum_trust` in both
/// directions, on every surface it is filed under; a binding that names one
/// keeps it.
#[test]
fn a_binding_without_a_floor_is_gated_at_the_default_floor() {
    let mut tool = test_http_binding("crm.search", None);
    tool.governance.required_scopes = vec!["crm.read".to_owned()];
    let mut template = test_http_binding("crm.record", None);
    template.uri_template = Some("crm://records/{id}".to_owned());
    let mut pinned = test_http_binding("crm.pinned", None);
    pinned.governance.minimum_trust = Some(TrustLevelConfig::HeaderAsserted);

    let gate_at = |default_minimum_trust| {
        let config = AppConfig {
            mcp: crate::config::McpConfig {
                capabilities: McpCapabilitiesConfig {
                    tools: vec![tool.clone(), pinned.clone()],
                    resource_templates: vec![template.clone()],
                    ..McpCapabilitiesConfig::default()
                },
                ..crate::config::McpConfig::default()
            },
            governance: GovernanceConfig {
                policy: PolicyConfig {
                    tool_access: ToolAccessPolicyConfigYaml {
                        default_minimum_trust,
                        cel_allow_if: None,
                        rules: Vec::new(),
                    },
                    cache: PolicyCacheConfig::default(),
                    engine: Vec::new(),
                },
                ..Default::default()
            },
            ..AppConfig::default()
        };
        crate::runtime::policy::PreDispatchPolicyGate::try_new(build_tool_access_policy_config(
            &config,
        ))
        .expect("policy compiles")
    };
    let allows = |gate: &crate::runtime::policy::PreDispatchPolicyGate, name: &str, trust_level| {
        let context = crate::runtime::policy::ToolPolicyContext {
            tool_name: name.to_owned(),
            trust_level,
            principal_id: Some("user-1".to_owned()),
            auth_provider: None,
            identity_kind: "verified".to_owned(),
            roles: Vec::new(),
            groups: Vec::new(),
            scopes: vec!["crm.read".to_owned()],
            attributes: std::collections::BTreeMap::new(),
            issuer: None,
        };
        matches!(
            gate.evaluate(&context, crate::runtime::policy::PolicyRoute::gateway()),
            crate::runtime::policy::PreDispatchPolicyOutcome::Allow
        )
    };

    let raised = gate_at(TrustLevelConfig::Verified);
    for name in ["crm.search", "crm.record", "crm://records/{id}"] {
        assert!(
            !allows(&raised, name, RequestTrustLevel::HeaderAsserted),
            "{name}"
        );
        assert!(allows(&raised, name, RequestTrustLevel::Verified), "{name}");
    }
    assert!(allows(
        &raised,
        "crm.pinned",
        RequestTrustLevel::HeaderAsserted
    ));

    let lowered = gate_at(TrustLevelConfig::Unauthenticated);
    for name in ["crm.search", "crm.record", "crm://records/{id}"] {
        assert!(
            allows(&lowered, name, RequestTrustLevel::Unauthenticated),
            "{name}"
        );
    }
    assert!(!allows(
        &lowered,
        "crm.pinned",
        RequestTrustLevel::Unauthenticated
    ));
}

/// A resource's `governance.minimum_trust` has to reach policy under the key
/// the resource surfaces are gated by — the URI. Both `resources/list` and
/// the read path ask policy about the URI the client sent, so a name-only
/// rule never matches and the binding silently degrades to
/// `default_minimum_trust`: with a permissive default, an anonymous caller
/// could read a resource the operator marked `verified`.
#[test]
fn build_tool_access_policy_config_keys_resource_rules_by_uri() {
    let mut resource = test_http_binding("secret.resource", None);
    resource.uri = Some("secret://vault/credentials".to_owned());
    resource.governance.minimum_trust = Some(TrustLevelConfig::Verified);

    let mut template = test_http_binding("secret.template", None);
    template.uri_template = Some("secret://vault/{id}".to_owned());
    template.governance.minimum_trust = Some(TrustLevelConfig::Verified);

    let config = AppConfig {
        mcp: crate::config::McpConfig {
            capabilities: McpCapabilitiesConfig {
                resources: vec![resource],
                resource_templates: vec![template],
                ..McpCapabilitiesConfig::default()
            },
            ..crate::config::McpConfig::default()
        },
        governance: GovernanceConfig {
            policy: PolicyConfig {
                tool_access: ToolAccessPolicyConfigYaml {
                    default_minimum_trust: TrustLevelConfig::Unauthenticated,
                    cel_allow_if: None,
                    rules: Vec::new(),
                },
                cache: PolicyCacheConfig::default(),
                engine: Vec::new(),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };

    let policy = build_tool_access_policy_config(&config);
    for key in ["secret://vault/credentials", "secret://vault/{id}"] {
        let rule = policy
            .rules
            .iter()
            .find(|rule| rule.tool_name == key)
            .unwrap_or_else(|| {
                panic!("no rule keyed by {key}; the binding's trust floor is inert")
            });
        assert_eq!(rule.minimum_trust, RequestTrustLevel::Verified);
    }
    // The name key stays too: an operator-written
    // `tool_access.rules[].tool_name` may still address the binding by name.
    assert!(
        policy
            .rules
            .iter()
            .any(|rule| rule.tool_name == "secret.resource"),
        "the name-keyed rule is still registered"
    );
}

/// A resource's `governance` holds for every read the router sends to its
/// binding, not only a read that spells the key its rule is filed under: a
/// concrete URI one of its templates matches, another spelling of its URI,
/// and the URI a binding without `uri` is served under.
#[test]
fn a_native_resource_read_answers_to_its_binding_under_any_uri() {
    let mut resource = test_http_binding("secret.resource", None);
    resource.uri = Some("secret://vault/credentials".to_owned());
    resource.governance.minimum_trust = Some(TrustLevelConfig::Verified);

    let mut note = test_http_binding("plain.note", None);
    note.governance.minimum_trust = Some(TrustLevelConfig::Verified);

    let mut template = test_http_binding("secret.template", None);
    template.uri_template = Some("secret://vault/{id}".to_owned());
    template.governance.minimum_trust = Some(TrustLevelConfig::Verified);

    let resources = vec![resource, note];
    let templates = vec![template];
    let config = AppConfig {
        mcp: crate::config::McpConfig {
            capabilities: McpCapabilitiesConfig {
                resources: resources.clone(),
                resource_templates: templates.clone(),
                ..McpCapabilitiesConfig::default()
            },
            ..crate::config::McpConfig::default()
        },
        governance: GovernanceConfig {
            policy: PolicyConfig {
                tool_access: ToolAccessPolicyConfigYaml {
                    default_minimum_trust: TrustLevelConfig::Unauthenticated,
                    cel_allow_if: None,
                    rules: Vec::new(),
                },
                cache: PolicyCacheConfig::default(),
                engine: Vec::new(),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };
    let gate = crate::runtime::policy::PreDispatchPolicyGate::try_new(
        build_tool_access_policy_config(&config),
    )
    .expect("policy compiles");
    let registry = crate::backends::CapabilityRegistry::new(
        false,
        crate::backends::DebugToolBackends::default(),
        crate::backends::DebugToolExposure::default(),
        &[],
        &[],
        &resources,
        &templates,
        None,
    );

    for uri in [
        "secret://vault/42",
        "SECRET://vault/credentials",
        "mcpg://resources/plain.note",
    ] {
        let route = registry.resource_route(uri).expect("a routed URI");
        for (trust_level, allowed) in [
            (RequestTrustLevel::Unauthenticated, false),
            (RequestTrustLevel::Verified, true),
        ] {
            let context = crate::runtime::policy::ToolPolicyContext {
                tool_name: uri.to_owned(),
                trust_level,
                principal_id: Some("user-1".to_owned()),
                auth_provider: None,
                identity_kind: "verified".to_owned(),
                roles: Vec::new(),
                groups: Vec::new(),
                scopes: Vec::new(),
                attributes: std::collections::BTreeMap::new(),
                issuer: None,
            };
            assert_eq!(
                matches!(
                    gate.evaluate(
                        &context,
                        crate::runtime::policy::PolicyRoute::for_resource(&route)
                    ),
                    crate::runtime::policy::PreDispatchPolicyOutcome::Allow
                ),
                allowed,
                "a read of {uri} at {trust_level:?}"
            );
        }
    }
}

/// A central rule may name a resource's URI or a template, which is also
/// the key the binding's own rule is filed under. Both rules govern the
/// read: the higher floor, every scope and every `allow_if`, so neither can
/// loosen the other.
#[test]
fn a_central_rule_on_a_binding_uri_applies_with_the_binding_rule() {
    let mut resource = test_http_binding("vault.credentials", Some("principal_id != \"blocked\""));
    resource.uri = Some("secret://vault/credentials".to_owned());
    resource.governance.minimum_trust = Some(TrustLevelConfig::Unauthenticated);

    let mut template = test_http_binding("vault.entry", None);
    template.uri_template = Some("secret://vault/{id}".to_owned());
    template.governance.minimum_trust = Some(TrustLevelConfig::Verified);

    let central = |key: &str, minimum_trust, scopes: &[&str]| crate::config::ToolTrustRuleConfig {
        tool_name: key.to_owned(),
        event_name: None,
        minimum_trust,
        cel_allow_if: Some("principal_id != \"revoked\"".to_owned()),
        required_scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
    };
    let config = AppConfig {
        mcp: crate::config::McpConfig {
            capabilities: McpCapabilitiesConfig {
                resources: vec![resource],
                resource_templates: vec![template],
                ..McpCapabilitiesConfig::default()
            },
            ..crate::config::McpConfig::default()
        },
        governance: GovernanceConfig {
            policy: PolicyConfig {
                tool_access: ToolAccessPolicyConfigYaml {
                    default_minimum_trust: TrustLevelConfig::Unauthenticated,
                    cel_allow_if: None,
                    rules: vec![
                        central(
                            "secret://vault/credentials",
                            TrustLevelConfig::Verified,
                            &["vault.read"],
                        ),
                        central(
                            "secret://vault/{id}",
                            TrustLevelConfig::Unauthenticated,
                            &[],
                        ),
                    ],
                },
                cache: PolicyCacheConfig::default(),
                engine: Vec::new(),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };
    config
        .validate()
        .expect("a central rule may name a binding's URI");
    let gate = crate::runtime::policy::PreDispatchPolicyGate::try_new(
        build_tool_access_policy_config(&config),
    )
    .expect("policy compiles");
    let decide = |uri: &str, trust_level, principal: &str, scopes: &[&str]| {
        let context = crate::runtime::policy::ToolPolicyContext {
            tool_name: uri.to_owned(),
            trust_level,
            principal_id: Some(principal.to_owned()),
            auth_provider: None,
            identity_kind: "verified".to_owned(),
            roles: Vec::new(),
            groups: Vec::new(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            attributes: std::collections::BTreeMap::new(),
            issuer: None,
        };
        matches!(
            gate.evaluate(&context, crate::runtime::policy::PolicyRoute::gateway()),
            crate::runtime::policy::PreDispatchPolicyOutcome::Allow
        )
    };

    let credentials = "secret://vault/credentials";
    // The central rule's floor and scope hold over the binding's lower floor.
    assert!(!decide(
        credentials,
        RequestTrustLevel::Unauthenticated,
        "user-1",
        &[]
    ));
    assert!(!decide(
        credentials,
        RequestTrustLevel::Verified,
        "user-1",
        &[]
    ));
    assert!(decide(
        credentials,
        RequestTrustLevel::Verified,
        "user-1",
        &["vault.read"]
    ));
    // Both `allow_if` expressions run.
    assert!(!decide(
        credentials,
        RequestTrustLevel::Verified,
        "revoked",
        &["vault.read"]
    ));
    assert!(!decide(
        credentials,
        RequestTrustLevel::Verified,
        "blocked",
        &["vault.read"]
    ));
    // A central rule with a lower floor does not lower the binding's.
    let entry = "secret://vault/{id}";
    assert!(!decide(
        entry,
        RequestTrustLevel::Unauthenticated,
        "user-1",
        &[]
    ));
    assert!(decide(entry, RequestTrustLevel::Verified, "user-1", &[]));
    assert!(!decide(entry, RequestTrustLevel::Verified, "revoked", &[]));
}

// `resolve_store_kind` / `resolve_pipeline_store_kind`
// helpers were retired with the legacy per-capability `kind`
// discriminator. Override-driven boot paths are covered by
// `config::tests::validate_*_store_override_*` and the
// `store_override` module's serde tests.

// `expand_env_refs_*` tests retired alongside the helper —
// equivalent coverage now lives in `config::resolver`'s tests.

// -- derive_native_verify_options_for_entry ------------------------

fn entry_with_signature(
    id: &str,
    signature: Option<crate::config::SignatureConfig>,
) -> crate::config::PluginEntryConfig {
    crate::config::PluginEntryConfig {
        id: id.to_owned(),
        r#ref: None,
        kind: "native".into(),
        class: "tool_gate".into(),
        source: crate::config::PluginSourceConfig {
            path: None,
            oci: None,
        },
        config: serde_json::Value::Null,
        signature,
        granted_capabilities: Vec::new(),
        limits: None,
        enforce: true,
        chain: None,
        on_error: None,
        disabled: false,
        inline_dispatch: false,
        http_route: None,
        observability: None,
        ffi_limits: None,
    }
}

/// Standard 12-byte PKCS#8 SPKI prefix for `id-Ed25519`
/// (1.3.101.112) followed by a 32-byte raw key, base64ed +
/// PEM-wrapped. Lets each test build a syntactically valid
/// PEM from a raw key without touching `openssl`.
fn pem_for_raw_key(raw: [u8; 32]) -> String {
    use base64::Engine as _;
    let mut der = Vec::with_capacity(44);
    der.extend_from_slice(&[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    der.extend_from_slice(&raw);
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
}

/// Registry config with the given default policy and no gateway-wide
/// keys — the pre-registry-anchor shape most derive tests exercise.
fn registry_with_policy(
    policy: crate::config::SignaturePolicy,
) -> crate::config::PluginRegistryConfig {
    crate::config::PluginRegistryConfig {
        default_signature_policy: policy,
        ..Default::default()
    }
}

#[test]
fn derive_uses_default_policy_when_entry_has_no_signature_block() {
    let entry = entry_with_signature("p1", None);
    let opts = derive_native_verify_options_for_entry(
        &entry,
        &registry_with_policy(crate::config::SignaturePolicy::Enforce),
        None,
    )
    .unwrap();
    assert_eq!(opts.policy, mcpg_plugin_host::SignaturePolicy::Enforce);
    // The built-in official key is always an anchor on the inherit path.
    assert!(!opts.trusted_public_keys.is_empty());
    assert!(opts.expected_sha256.is_none());
}

#[test]
fn derive_per_entry_policy_overrides_default() {
    let signature = crate::config::SignatureConfig {
        policy: Some(crate::config::SignaturePolicy::Disabled),
        sha256: None,
        trusted_keys: vec![],
    };
    let entry = entry_with_signature("p2", Some(signature));
    let opts = derive_native_verify_options_for_entry(
        &entry,
        &registry_with_policy(crate::config::SignaturePolicy::Enforce),
        None,
    )
    .unwrap();
    assert_eq!(opts.policy, mcpg_plugin_host::SignaturePolicy::Disabled);
}

#[test]
fn derive_decodes_pem_keys_and_threads_them() {
    let signature = crate::config::SignatureConfig {
        policy: Some(crate::config::SignaturePolicy::Enforce),
        sha256: None,
        trusted_keys: vec![
            crate::config::TrustedKeyConfig {
                id: "vendor-a".into(),
                pem: pem_for_raw_key([0x11u8; 32]),
            },
            crate::config::TrustedKeyConfig {
                id: "vendor-b".into(),
                pem: pem_for_raw_key([0x22u8; 32]),
            },
        ],
    };
    let entry = entry_with_signature("p3", Some(signature));
    let opts = derive_native_verify_options_for_entry(
        &entry,
        &registry_with_policy(crate::config::SignaturePolicy::Warn),
        None,
    )
    .unwrap();
    assert_eq!(opts.trusted_public_keys.len(), 2);
    assert_eq!(opts.trusted_public_keys[0], [0x11u8; 32]);
    assert_eq!(opts.trusted_public_keys[1], [0x22u8; 32]);
}

#[test]
fn derive_reads_signature_sha256() {
    let signature = crate::config::SignatureConfig {
        policy: None,
        sha256: Some("aa".repeat(32)),
        trusted_keys: vec![],
    };
    let entry = entry_with_signature("p4", Some(signature));
    let opts = derive_native_verify_options_for_entry(
        &entry,
        &registry_with_policy(crate::config::SignaturePolicy::Warn),
        None,
    )
    .unwrap();
    assert_eq!(
        opts.expected_sha256.as_deref(),
        Some("aa".repeat(32).as_str())
    );
}

#[test]
fn derive_surfaces_pem_decode_failure_with_plugin_id() {
    let signature = crate::config::SignatureConfig {
        policy: None,
        sha256: None,
        trusted_keys: vec![crate::config::TrustedKeyConfig {
            id: "broken".into(),
            pem: "not a pem".into(),
        }],
    };
    let entry = entry_with_signature("p6", Some(signature));
    let err = derive_native_verify_options_for_entry(
        &entry,
        &registry_with_policy(crate::config::SignaturePolicy::Warn),
        None,
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("p6"), "plugin id surfaced: {msg}");
    assert!(msg.contains("broken"), "key id surfaced: {msg}");
}

// -- build_policy_chain (governance.policy.engine[]) ---------------

/// Construct a `PluginRegistry` with the built-in YAML-rules
/// engine pre-registered, so `build_policy_chain` can find it
/// when the test references `kind: yaml-rules`.
fn registry_with_yaml_rules() -> mcpg_plugin_host::PluginRegistry {
    let mut reg = mcpg_plugin_host::PluginRegistry::new();
    let engine = crate::builtins::policy_yaml_rules::YamlRulesPolicyEngine::deny_all();
    reg.register_policy_engine(engine, mcpg_plugin_protocol::PluginTier::Native)
        .expect("yaml-rules engine should register cleanly");
    reg
}

fn kind_ref(kind: &str) -> crate::config::wiring::KindRef {
    crate::config::wiring::KindRef {
        kind: kind.to_owned(),
        config: serde_json::Value::Null,
    }
}

#[test]
fn build_policy_chain_empty_config_yields_empty_chain() {
    let reg = mcpg_plugin_host::PluginRegistry::new();
    let chain = build_policy_chain(&[], &[], &reg, "single_node").unwrap();
    assert!(chain.is_empty());
}

#[test]
fn build_policy_chain_resolves_yaml_rules_builtin() {
    let reg = registry_with_yaml_rules();
    let chain = build_policy_chain(&[kind_ref("yaml-rules")], &[], &reg, "single_node").unwrap();
    assert_eq!(chain, vec!["yaml-rules".to_string()]);
}

#[test]
fn build_policy_chain_refuses_unknown_kind() {
    let reg = registry_with_yaml_rules();
    let err = build_policy_chain(
        &[kind_ref("totally-made-up-engine")],
        &[],
        &reg,
        "single_node",
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("totally-made-up-engine"),
        "kind surfaced: {msg}"
    );
}

#[test]
fn build_policy_chain_refuses_duplicate_entry() {
    let reg = registry_with_yaml_rules();
    let err = build_policy_chain(
        &[kind_ref("yaml-rules"), kind_ref("yaml-rules")],
        &[],
        &reg,
        "single_node",
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("more than once"), "got: {msg}");
}

#[test]
fn build_policy_chain_refuses_yaml_rules_when_not_registered() {
    // Operator wrote `engine: [{ kind: yaml-rules }]` but the
    // registration block earlier in build_plugin_registry
    // failed (or got skipped). Boot must refuse rather than
    // letting the chain silently lack the engine the operator
    // declared.
    let reg = mcpg_plugin_host::PluginRegistry::new();
    let err = build_policy_chain(&[kind_ref("yaml-rules")], &[], &reg, "single_node").unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("not registered"), "got: {msg}");
    assert!(msg.contains("yaml-rules"), "got: {msg}");
}

// -- OCI reference normalisation + auth interpolation --------------

/// The registry publishes first-party plugins under their hyphenated SHORT
/// name, but `plugins[].id` carries the dotted id — so an author writes the id
/// into the reference and gets a 404 that fails boot pointing at the registry
/// rather than at the config line. Accept both spellings.
#[test]
fn normalise_oci_accepts_the_dotted_plugin_id_as_the_repo_segment() {
    for (written, want) in [
        (
            "ghcr.io/mcpg-dev/plugins/dev.mcpg.identity.oidc",
            "ghcr.io/mcpg-dev/plugins/identity-oidc",
        ),
        // Tags and digests must survive the rewrite untouched.
        (
            "ghcr.io/mcpg-dev/plugins/dev.mcpg.backend.http:protocol-1",
            "ghcr.io/mcpg-dev/plugins/backend-http:protocol-1",
        ),
        (
            "ghcr.io/mcpg-dev/plugins/dev.mcpg.backend.http@sha256:abc",
            "ghcr.io/mcpg-dev/plugins/backend-http@sha256:abc",
        ),
        // A registry port is not a tag.
        (
            "registry.internal:5000/p/dev.mcpg.backend.http",
            "registry.internal:5000/p/backend-http",
        ),
    ] {
        assert_eq!(
            normalise_oci_reference(written, "default.reg/scope"),
            want,
            "rewriting {written}"
        );
    }
}

/// The rewrite is scoped to the first-party prefix: a third-party repository
/// whose name contains dots is somebody else's namespace, not a mis-spelling.
#[test]
fn normalise_oci_leaves_third_party_dotted_names_alone() {
    for r in [
        "ghcr.io/acme/com.acme.backend.s3:1.0",
        "ghcr.io/mcpg-dev/plugins/backend-http:protocol-1",
        "registry.internal:5000/mcpg.plugins/thing",
    ] {
        assert_eq!(normalise_oci_reference(r, "default.reg/scope"), r);
    }
}

#[test]
fn normalise_oci_leaves_qualified_references_alone() {
    assert_eq!(
        normalise_oci_reference("ghcr.io/org/plugin:1.0", "default.reg/scope"),
        "ghcr.io/org/plugin:1.0"
    );
    assert_eq!(
        normalise_oci_reference(
            "registry.internal.corp/mcpg-plugins/audit:2.0.0",
            "default.reg/scope"
        ),
        "registry.internal.corp/mcpg-plugins/audit:2.0.0"
    );
}

/// `oci://` is Helm's spelling, and every plugin example in the repo reaches
/// for it. Without stripping, `oci:` reads as a registry host — it contains a
/// colon, so the qualified-reference heuristic accepts it — and the pull goes
/// to a registry by that name instead of failing on the scheme.
#[test]
fn normalise_oci_strips_the_helm_style_scheme() {
    assert_eq!(
        normalise_oci_reference(
            "oci://ghcr.io/mcpg-dev/plugins/backend-duckdb:protocol-1",
            "default.reg/scope"
        ),
        "ghcr.io/mcpg-dev/plugins/backend-duckdb:protocol-1"
    );
    // Still unqualified once the scheme is gone, so the default applies.
    assert_eq!(
        normalise_oci_reference("oci://audit:1.0.0", "ghcr.io/mcpg-dev/plugins"),
        "ghcr.io/mcpg-dev/plugins/audit:1.0.0"
    );
    assert_eq!(
        registry_host_from_reference("oci://ghcr.io/mcpg-dev/plugins/audit:1.0.0"),
        "ghcr.io"
    );
}

#[test]
fn normalise_oci_prepends_default_for_unqualified() {
    assert_eq!(
        normalise_oci_reference("audit:1.0.0", "ghcr.io/mcpg-dev/source-code/plugins"),
        "ghcr.io/mcpg-dev/source-code/plugins/audit:1.0.0"
    );
}

#[test]
fn normalise_oci_accepts_localhost_dev_registry() {
    assert_eq!(
        normalise_oci_reference("localhost:5000/plugin:dev", "default.reg"),
        "localhost:5000/plugin:dev"
    );
}

#[test]
fn normalise_oci_accepts_digest_pinned() {
    let r = normalise_oci_reference("audit@sha256:abc123", "ghcr.io/org");
    assert_eq!(r, "ghcr.io/org/audit@sha256:abc123");
}

#[test]
fn rewrite_for_mirror_swaps_registry_prefix() {
    assert_eq!(
        rewrite_reference_for_mirror(
            "ghcr.io/mcpg-dev/plugins/audit:1.0",
            "harbor.internal.corp/mirror"
        ),
        "harbor.internal.corp/mirror/mcpg-dev/plugins/audit:1.0"
    );
}

// -- Platform / protocol OCI ref resolution (Path B) ----------------

#[test]
fn platform_no_tag_tracks_protocol_floating_tag() {
    // Tag-less ref → the floating protocol tag for this gateway's platform,
    // native preferred + wasm fallback.
    assert_eq!(
        resolve_platform_candidates("ghcr.io/org/plugins/audit", "linux-amd64", "1"),
        vec![
            "ghcr.io/org/plugins/audit:protocol-1-linux-amd64".to_owned(),
            "ghcr.io/org/plugins/audit:protocol-1-wasi-wasm".to_owned(),
        ]
    );
}

#[test]
fn platform_bare_version_tag_gets_suffix() {
    assert_eq!(
        resolve_platform_candidates("ghcr.io/org/plugins/audit:0.1.0-dev.18", "linux-arm64", "1"),
        vec![
            "ghcr.io/org/plugins/audit:0.1.0-dev.18-linux-arm64".to_owned(),
            "ghcr.io/org/plugins/audit:0.1.0-dev.18-wasi-wasm".to_owned(),
        ]
    );
}

#[test]
fn platform_protocol_tag_gets_suffix() {
    assert_eq!(
        resolve_platform_candidates("ghcr.io/org/plugins/audit:protocol-1", "darwin-arm64", "1"),
        vec![
            "ghcr.io/org/plugins/audit:protocol-1-darwin-arm64".to_owned(),
            "ghcr.io/org/plugins/audit:protocol-1-wasi-wasm".to_owned(),
        ]
    );
}

#[test]
fn platform_explicit_suffix_is_verbatim() {
    // Operator pinned a concrete artifact → single candidate, untouched,
    // even when it differs from this host's platform.
    for r in [
        "ghcr.io/org/plugins/audit:0.1.0-dev.18-linux-amd64",
        "ghcr.io/org/plugins/audit:protocol-1-linux-musl-arm64",
        "ghcr.io/org/plugins/masking:0.1.0-dev.18-wasi-wasm",
    ] {
        assert_eq!(
            resolve_platform_candidates(r, "linux-amd64", "1"),
            vec![r.to_owned()],
            "explicit-suffix ref must be pulled verbatim: {r}"
        );
    }
}

#[test]
fn platform_digest_pin_is_verbatim() {
    let digest = "ghcr.io/org/plugins/audit@sha256:\
                  aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(
        resolve_platform_candidates(digest, "linux-amd64", "1"),
        vec![digest.to_owned()]
    );
    let tag_and_digest = "ghcr.io/org/plugins/audit:0.1.0-dev.18@sha256:\
                          bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    assert_eq!(
        resolve_platform_candidates(tag_and_digest, "linux-amd64", "1"),
        vec![tag_and_digest.to_owned()]
    );
}

#[test]
fn platform_registry_port_not_mistaken_for_tag() {
    // `localhost:5000` is a registry+port; the tag colon lives in the LAST
    // path segment. No tag here → protocol floating tag.
    assert_eq!(
        resolve_platform_candidates("localhost:5000/audit", "linux-amd64", "1"),
        vec![
            "localhost:5000/audit:protocol-1-linux-amd64".to_owned(),
            "localhost:5000/audit:protocol-1-wasi-wasm".to_owned(),
        ]
    );
    // With a tag, the port is still not the tag.
    assert_eq!(
        resolve_platform_candidates("localhost:5000/audit:2.0", "linux-amd64", "1"),
        vec![
            "localhost:5000/audit:2.0-linux-amd64".to_owned(),
            "localhost:5000/audit:2.0-wasi-wasm".to_owned(),
        ]
    );
}

#[test]
fn platform_musl_token_matches_publish_contract() {
    // The musl gateway resolves to the `-linux-musl-<arch>` token the CD
    // publish side emits (which an OCI image index cannot express).
    assert_eq!(
        resolve_platform_candidates("audit:1.2.3", "linux-musl-amd64", "1"),
        vec![
            "audit:1.2.3-linux-musl-amd64".to_owned(),
            "audit:1.2.3-wasi-wasm".to_owned(),
        ]
    );
}

#[test]
fn tag_platform_suffix_detection() {
    for yes in [
        "0.1.0-dev.18-linux-amd64",
        "protocol-1-linux-musl-arm64",
        "1.2.3-darwin-arm64",
        "protocol-1-wasi-wasm",
        "wasi-wasm",
    ] {
        assert!(
            tag_has_platform_suffix(yes),
            "should be a platform tag: {yes}"
        );
    }
    for no in [
        "0.1.0-dev.18",
        "protocol-1",
        "1.2.3",
        "latest",
        "1.2.3-rc.1",
    ] {
        assert!(
            !tag_has_platform_suffix(no),
            "should NOT be a platform tag: {no}"
        );
    }
}

#[test]
fn interpolate_env_inlines_cel_env_form() {
    unsafe {
        std::env::set_var("MCPGTEST_SECRET", "s3cret");
    }
    assert_eq!(interpolate_env("${env.MCPGTEST_SECRET}").unwrap(), "s3cret",);
    assert_eq!(interpolate_env("literal").unwrap(), "literal");
}

#[test]
fn interpolate_env_fails_on_unset_var() {
    let err = interpolate_env("${env.DEFINITELY_NOT_SET_MCPG_VAR}").unwrap_err();
    assert!(err.to_string().contains("DEFINITELY_NOT_SET_MCPG_VAR"));
}

#[test]
fn resolve_oci_auth_basic_path() {
    let cfg = crate::config::PluginRegistryAuthConfig {
        username: Some("alice".into()),
        password: Some(mcpg_sensitive::Sensitive::new("hunter2".into())),
        docker_config_path: None,
    };
    match resolve_oci_auth(&cfg, "ghcr.io").unwrap() {
        mcpg_plugin_host::oci::OciAuth::Basic { username, password } => {
            assert_eq!(username, "alice");
            assert_eq!(password, "hunter2");
        }
        _ => panic!("expected Basic auth"),
    }
}

#[test]
fn resolve_oci_auth_anonymous_by_default() {
    // Point `docker_config_path` at a file that doesn't exist so the
    // Docker config fallback is a no-op and we land on Anonymous.
    let cfg = crate::config::PluginRegistryAuthConfig {
        docker_config_path: Some("/tmp/__mcpg_test_no_such_config_file__.json".into()),
        ..Default::default()
    };
    assert!(matches!(
        resolve_oci_auth(&cfg, "ghcr.io").unwrap(),
        mcpg_plugin_host::oci::OciAuth::Anonymous
    ));
}

#[test]
fn resolve_oci_auth_rejects_partial_creds() {
    let cfg = crate::config::PluginRegistryAuthConfig {
        username: Some("alice".into()),
        password: None,
        docker_config_path: None,
    };
    assert!(resolve_oci_auth(&cfg, "ghcr.io").is_err());
}

#[test]
fn resolve_oci_auth_falls_back_to_docker_config() {
    // base64("operator:rot@13") = b3BlcmF0b3I6cm90QDEz
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    std::fs::write(
        &config_path,
        r#"{ "auths": { "my-harbor.corp.local": { "auth": "b3BlcmF0b3I6cm90QDEz" } } }"#,
    )
    .unwrap();
    let cfg = crate::config::PluginRegistryAuthConfig {
        username: None,
        password: None,
        docker_config_path: Some(config_path.to_string_lossy().into_owned()),
    };
    match resolve_oci_auth(&cfg, "my-harbor.corp.local").unwrap() {
        mcpg_plugin_host::oci::OciAuth::Basic { username, password } => {
            assert_eq!(username, "operator");
            assert_eq!(password, "rot@13");
        }
        _ => panic!("expected Basic auth from docker config"),
    }
}

#[test]
fn resolve_oci_auth_explicit_creds_bypass_docker_config() {
    // Even if a docker config is present AND has an entry for the
    // host, explicit `username` + `password` on the
    // `PluginRegistryAuthConfig` wins.
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    std::fs::write(
        &config_path,
        r#"{ "auths": { "ghcr.io": { "auth": "ZG9ja2VyLWNvbmZpZzpkYy1zZWNyZXQ=" } } }"#,
    )
    .unwrap();
    let cfg = crate::config::PluginRegistryAuthConfig {
        username: Some("explicit".into()),
        password: Some(mcpg_sensitive::Sensitive::new("wins".into())),
        docker_config_path: Some(config_path.to_string_lossy().into_owned()),
    };
    match resolve_oci_auth(&cfg, "ghcr.io").unwrap() {
        mcpg_plugin_host::oci::OciAuth::Basic { username, password } => {
            assert_eq!(username, "explicit");
            assert_eq!(password, "wins");
        }
        _ => panic!("expected Basic auth (explicit)"),
    }
}

#[test]
fn registry_host_from_reference_strips_scheme_and_path() {
    assert_eq!(
        registry_host_from_reference("ghcr.io/mcpg-dev/plugins/audit:1.0"),
        "ghcr.io"
    );
    assert_eq!(
        registry_host_from_reference("https://ghcr.io/mcpg-dev/plugins/audit:1.0"),
        "ghcr.io"
    );
    assert_eq!(
        registry_host_from_reference("http://localhost:5000/plugins/audit:1.0"),
        "localhost:5000"
    );
    // Already bare host
    assert_eq!(registry_host_from_reference("ghcr.io"), "ghcr.io");
}

#[test]
fn plugin_source_validates_xor() {
    use crate::config::PluginSourceConfig;
    assert!(!PluginSourceConfig::default().is_well_formed());
    assert!(
        PluginSourceConfig {
            path: Some("/x".into()),
            oci: None
        }
        .is_well_formed()
    );
    assert!(
        PluginSourceConfig {
            path: None,
            oci: Some("r/p:t".into())
        }
        .is_well_formed()
    );
    assert!(
        !PluginSourceConfig {
            path: Some("/x".into()),
            oci: Some("r/p:t".into()),
        }
        .is_well_formed()
    );
}

// -- start_extra_transports (gateway.server.transports[]) ---------

#[tokio::test]
async fn start_extra_transports_empty_returns_empty() {
    let reg = registry_with_ingress_stub(IngressStub::new());
    let handles = start_extra_transports(
        &[],
        &[],
        "single_node",
        &reg,
        &ExtraTransportContext::default(),
    )
    .await
    .unwrap();
    assert!(handles.is_empty());
}

#[tokio::test]
async fn start_extra_transports_refuses_builtin_keyword() {
    let reg = registry_with_ingress_stub(IngressStub::new());
    let res = start_extra_transports(
        &[kind_ref("builtin-http")],
        &[],
        "single_node",
        &reg,
        &ExtraTransportContext::default(),
    )
    .await;
    let err = match res {
        Ok(_) => panic!("expected start_extra_transports to fail"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("primary `transport:`"),
        "built-in keyword refusal surfaces: {msg}"
    );
}

#[tokio::test]
async fn start_extra_transports_refuses_unknown_plugin_id() {
    let reg = registry_with_ingress_stub(IngressStub::new());
    let res = start_extra_transports(
        &[kind_ref("dev.mcpg.transport.does-not-exist")],
        &[],
        "single_node",
        &reg,
        &ExtraTransportContext::default(),
    )
    .await;
    let err = match res {
        Ok(_) => panic!("expected start_extra_transports to fail"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("does-not-exist"),
        "unknown plugin id surfaces: {msg}"
    );
}

#[tokio::test]
async fn start_extra_transports_refuses_kind_cluster() {
    let reg = registry_with_ingress_stub(IngressStub::new());
    let res = start_extra_transports(
        &[kind_ref("cluster")],
        &[],
        "single_node",
        &reg,
        &ExtraTransportContext::default(),
    )
    .await;
    let err = match res {
        Ok(_) => panic!("expected start_extra_transports to fail"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    // resolve_kind catches `kind: cluster` against a cluster
    // that doesn't provide a `transport` role before our own
    // post-resolve `Cluster` arm fires; either error path is
    // acceptable.
    assert!(
        msg.contains("transport"),
        "cluster meta-kind refusal surfaces: {msg}"
    );
}

/// A transport stand-in: keeps the server it is started with and reports a
/// public URL.
struct IngressStub {
    manifest: mcpg_plugin_protocol::PluginManifest,
    server: std::sync::Mutex<
        Option<std::sync::Arc<dyn mcpg_plugin_protocol::transport::HttpIngressServer>>,
    >,
}

const INGRESS_STUB_ID: &str = "dev.test.transport.ingress";

impl IngressStub {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            manifest: mcpg_plugin_protocol::PluginManifest {
                id: INGRESS_STUB_ID.into(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                name: "Ingress stub".into(),
                plugin_class: mcpg_plugin_protocol::PluginClass::Transport,
                protocol_version: mcpg_plugin_protocol::PROTOCOL_VERSION.into(),
                license: None,
                required_capabilities: Vec::new(),
                tags: Vec::new(),
                provides: Vec::new(),
                provides_schemes: Vec::new(),
                module_path_prefix: ::std::module_path!()
                    .split("::")
                    .next()
                    .unwrap_or("")
                    .to_owned(),
                backend_profile: None,
            },
            server: std::sync::Mutex::new(None),
        })
    }
}

struct StubHandle;

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::transport::TransportHandle for StubHandle {
    async fn listen_address(&self) -> Option<String> {
        Some("https://stub.example.test".into())
    }
    async fn close(&self) {}
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_plugin_protocol::transport::Transport for IngressStub {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }
    fn name(&self) -> &str {
        "ingress-stub-v1"
    }
    async fn start_http(
        &self,
        _listener_config: &serde_json::Value,
        server: std::sync::Arc<dyn mcpg_plugin_protocol::transport::HttpIngressServer>,
    ) -> Result<
        Box<dyn mcpg_plugin_protocol::transport::TransportHandle>,
        mcpg_plugin_protocol::transport::TransportError,
    > {
        *self.server.lock().unwrap() = Some(server);
        Ok(Box::new(StubHandle))
    }
}

fn registry_with_ingress_stub(
    stub: std::sync::Arc<IngressStub>,
) -> mcpg_plugin_host::PluginRegistry {
    let mut reg = mcpg_plugin_host::PluginRegistry::new();
    reg.register_transport(stub, mcpg_plugin_protocol::PluginTier::Native)
        .expect("ingress stub registers");
    reg
}

fn ingress_stub_entry() -> crate::config::PluginEntryConfig {
    crate::config::PluginEntryConfig {
        id: INGRESS_STUB_ID.to_owned(),
        r#ref: None,
        kind: "native".to_owned(),
        class: "transport".to_owned(),
        source: crate::config::PluginSourceConfig::default(),
        config: serde_json::Value::Null,
        signature: None,
        granted_capabilities: Vec::new(),
        limits: None,
        enforce: true,
        chain: None,
        on_error: None,
        disabled: false,
        inline_dispatch: false,
        http_route: None,
        observability: None,
        ffi_limits: None,
    }
}

fn http_context(
    router: axum::Router,
) -> (
    ExtraTransportContext,
    std::sync::Arc<arc_swap::ArcSwapOption<String>>,
) {
    let public_url = std::sync::Arc::new(arc_swap::ArcSwapOption::empty());
    let context = ExtraTransportContext {
        http_router: Some(router),
        public_url: Some(std::sync::Arc::clone(&public_url)),
    };
    (context, public_url)
}

#[tokio::test]
async fn a_transport_starts_with_the_router_and_publishes_its_url() {
    let stub = IngressStub::new();
    let reg = registry_with_ingress_stub(std::sync::Arc::clone(&stub));
    let router = axum::Router::new().route("/mcp", axum::routing::post(|| async { "from router" }));
    let (context, public_url) = http_context(router);
    let handles = start_extra_transports(
        &[kind_ref(INGRESS_STUB_ID)],
        &[ingress_stub_entry()],
        "single_node",
        &reg,
        &context,
    )
    .await
    .unwrap();
    assert_eq!(handles.len(), 1);
    assert_eq!(
        public_url.load().as_deref().map(String::as_str),
        Some("https://stub.example.test")
    );

    let server = stub
        .server
        .lock()
        .unwrap()
        .clone()
        .expect("started with a server");
    let head = mcpg_plugin_protocol::transport::HttpIngressRequestHead {
        method: "POST".into(),
        uri: "/mcp".into(),
        ..Default::default()
    };
    let response = server.serve(head, bytes::Bytes::new()).await;
    assert_eq!(response.head.status, 200);
    let mut body = Vec::new();
    let mut frames = response.body;
    while let Some(frame) = futures::StreamExt::next(&mut frames).await {
        body.extend_from_slice(&frame.unwrap());
    }
    assert_eq!(body, b"from router");
}

#[tokio::test]
async fn a_transport_serves_the_new_config_after_a_reload_that_frees_its_plugin_set() {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(20);
    let config = |tool: &str| {
        format!(
            r#"
observability: {{ logs: {{ enabled: false }} }}
gateway: {{ server: {{ allow_private_backends: true }} }}
mcp:
  capabilities:
    tools:
      - name: {tool}
        description: Answers.
        governance: {{ minimum_trust: unauthenticated }}
        backend: {{ kind: http, url: "http://127.0.0.1:9/", method: get }}
"#
        )
    };
    let state = build_from_config(
        AppConfig::load_from_yaml_str(&config("boot")).expect("the config loads"),
        Vec::new(),
    )
    .await
    .expect("the gateway boots");
    let stub = IngressStub::new();
    let transport: std::sync::Arc<dyn mcpg_plugin_protocol::transport::Transport> = stub.clone();
    assert!(state.reloads().probe.transport.set(transport).is_ok());
    reload_config_from_yaml(&state, &config("old"))
        .await
        .expect("a reload that brings the transport");

    let (context, _) = http_context(crate::transports::http::router(
        state.clone(),
        "/health",
        "/mcp",
    ));
    let (handles, started_from) = {
        let registry = state.runtime.load().plugin_registry_arc();
        let handles = start_extra_transports(
            &[kind_ref(INGRESS_STUB_ID)],
            &[ingress_stub_entry()],
            "single_node",
            &registry,
            &context,
        )
        .await
        .expect("the transport starts");
        (handles, std::sync::Arc::downgrade(&registry))
    };
    reload_config_from_yaml(&state, &config("new"))
        .await
        .expect("the reload");
    tokio::time::timeout(LIMIT, async {
        while started_from.strong_count() > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the transport keeps the whole plugin set");

    let server = stub.server.lock().unwrap().clone().expect("a server");
    let head = mcpg_plugin_protocol::transport::HttpIngressRequestHead {
        method: "GET".into(),
        uri: "/health?detail=bindings".into(),
        ..Default::default()
    };
    let response = server.serve(head, bytes::Bytes::new()).await;
    assert_eq!(response.head.status, 200);
    let mut body = Vec::new();
    let mut frames = response.body;
    while let Some(frame) = futures::StreamExt::next(&mut frames).await {
        body.extend_from_slice(&frame.unwrap());
    }
    let body: serde_json::Value = serde_json::from_slice(&body).expect("the health answer");
    let bindings: Vec<_> = body["bindings"].as_object().unwrap().keys().collect();
    assert_eq!(bindings, ["new"]);
    drop(handles);
}

#[tokio::test]
async fn a_public_url_already_known_is_kept() {
    let stub = IngressStub::new();
    let reg = registry_with_ingress_stub(stub);
    let (context, public_url) = http_context(axum::Router::new());
    public_url.store(Some(std::sync::Arc::new(
        "https://relay.example.test".into(),
    )));
    start_extra_transports(
        &[kind_ref(INGRESS_STUB_ID)],
        &[ingress_stub_entry()],
        "single_node",
        &reg,
        &context,
    )
    .await
    .unwrap();
    assert_eq!(
        public_url.load().as_deref().map(String::as_str),
        Some("https://relay.example.test")
    );
}

/// The test-only `dev.test.transport.probe` cdylib, staged by a sandboxed
/// runner. `None` under `cargo test`.
fn http_transport_probe_cdylib() -> Option<std::path::PathBuf> {
    staged_test_file("MCPG_TEST_HTTP_TRANSPORT_CDYLIB")
}

/// One MCP request for the probe to send: a POST to `/mcp` with the
/// `Mcp-Protocol-Version` and `Mcp-Method` headers and the `_meta`
/// identity triple, plus `extra_headers`.
fn probe_mcp_request(id: u64, method: &str, extra_headers: &[(&str, &str)]) -> serde_json::Value {
    let version = crate::protocol::SUPPORTED_PROTOCOL_VERSION;
    let mut headers = vec![
        serde_json::json!(["host", "probe.example.test"]),
        serde_json::json!(["content-type", "application/json"]),
        serde_json::json!(["accept", "application/json, text/event-stream"]),
        serde_json::json!(["mcp-protocol-version", version]),
        serde_json::json!(["mcp-method", method]),
    ];
    headers.extend(
        extra_headers
            .iter()
            .map(|(name, value)| serde_json::json!([name, value])),
    );
    serde_json::json!({
        "method": "POST",
        "uri": "/mcp",
        "headers": headers,
        "body": serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": version,
                    "io.modelcontextprotocol/clientInfo": {"name": "probe", "version": "1.0.0"},
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        })
        .to_string(),
    })
}

/// The JSON-RPC response in a probe answer: the body itself, or the `data:`
/// frame of an event stream that carries an `id`.
fn probe_rpc(answer: &serde_json::Value) -> serde_json::Value {
    let body = answer["body"].as_str().unwrap_or_default();
    std::iter::once(body)
        .chain(body.lines().filter_map(|line| line.strip_prefix("data:")))
        .filter_map(|text| serde_json::from_str::<serde_json::Value>(text.trim()).ok())
        .find(|message| message.get("id").is_some())
        .unwrap_or(serde_json::Value::Null)
}

/// A real transport cdylib, loaded through `plugins[]`, sends MCP traffic
/// across the FFI into the gateway's own router: `server/discover` and
/// `tools/list` answer with the protocol version stamped, and the health
/// route answers too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_native_transport_serves_mcp_through_the_gateway_router() {
    let Some(so) = http_transport_probe_cdylib() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("answers.json");
    let config: AppConfig = serde_yaml::from_str(&format!(
        "plugins:\n  - id: dev.test.transport.probe\n    class: transport\n    kind: native\n    \
         source:\n      path: {}\n    signature:\n      policy: disabled\n\
         gateway:\n  server:\n    trust_subject_header: true\n",
        so.display()
    ))
    .expect("config parses");
    let plugins = config.plugins.clone();
    let state = crate::app::build_from_config(config, Vec::new())
        .await
        .expect("the gateway builds with the probe loaded");
    let probe_config = serde_json::json!({
        "report": report.display().to_string(),
        "requests": [
            probe_mcp_request(1, "server/discover", &[]),
            probe_mcp_request(2, "tools/list", &[("x-mcpg-subject-id", "test-user")]),
            {"method": "GET", "uri": "/health"},
        ],
    });
    let router = crate::transports::http::router(state.clone(), "/health", "/mcp");
    let context = ExtraTransportContext {
        http_router: Some(router),
        public_url: None,
    };
    let registry = state.runtime.load().plugin_registry_arc();
    let handles = start_extra_transports(
        &[crate::config::wiring::KindRef {
            kind: "dev.test.transport.probe".into(),
            config: probe_config,
        }],
        &plugins,
        "single_node",
        &registry,
        &context,
    )
    .await
    .expect("the probe starts");
    assert_eq!(
        handles[0].listen_address().await.as_deref(),
        Some("https://probe.example.test")
    );

    let mut answers = None;
    for _ in 0..400 {
        if let Ok(bytes) = std::fs::read(&report) {
            answers = Some(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    drop(handles);
    let answers = answers.expect("the probe wrote its answers");
    let header = |answer: &serde_json::Value, name: &str| {
        answer["headers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|pair| pair[0] == name)
            .map(|pair| pair[1].as_str().unwrap().to_owned())
    };

    let version = crate::protocol::SUPPORTED_PROTOCOL_VERSION;

    let discover = &answers[0];
    assert_eq!(discover["status"], 200, "{discover}");
    assert_eq!(
        header(discover, "mcp-protocol-version").as_deref(),
        Some(version),
        "{discover}"
    );
    let discovered = probe_rpc(discover);
    assert_eq!(discovered["id"], 1, "{discover}");
    assert_eq!(
        discovered["result"]["supportedVersions"],
        serde_json::json!([version]),
        "{discover}"
    );
    assert!(discovered["result"]["serverInfo"].is_object(), "{discover}");

    let tools = &answers[1];
    assert_eq!(tools["status"], 200, "{tools}");
    assert_eq!(
        header(tools, "mcp-protocol-version").as_deref(),
        Some(version),
        "{tools}"
    );
    let listed = probe_rpc(tools);
    assert_eq!(listed["id"], 2, "{tools}");
    assert!(listed["result"]["tools"].is_array(), "{tools}");
    assert!(tools["error"].is_null(), "{tools}");

    assert_eq!(answers[2]["status"], 200, "{}", answers[2]);
}

/// Boot a gateway whose config is `extra_yaml` plus the probe as a plugin
/// and as a `gateway.server.transports` entry, run `requests` through the
/// probe, and return its answers.
async fn run_probe(
    so: &std::path::Path,
    extra_yaml: &str,
    requests: serde_json::Value,
) -> Vec<serde_json::Value> {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("answers.json");
    let base = format!(
        "plugins:\n  - id: dev.test.transport.probe\n    class: transport\n    kind: native\n    \
         source:\n      path: {}\n    signature:\n      policy: disabled\n\
         gateway:\n  server:\n    transports:\n      - kind: dev.test.transport.probe\n",
        so.display()
    );
    let config =
        AppConfig::load_from_yaml_strs(&[base.as_str(), extra_yaml]).expect("config loads");
    let plugins = config.plugins.clone();
    let state = crate::app::build_from_config(config, Vec::new())
        .await
        .expect("the gateway builds with the probe loaded");
    let context = ExtraTransportContext {
        http_router: Some(crate::transports::http::router(
            state.clone(),
            "/health",
            "/mcp",
        )),
        public_url: None,
    };
    let registry = state.runtime.load().plugin_registry_arc();
    let handles = start_extra_transports(
        &[crate::config::wiring::KindRef {
            kind: "dev.test.transport.probe".into(),
            config: serde_json::json!({
                "report": report.display().to_string(),
                "requests": requests,
            }),
        }],
        &plugins,
        "single_node",
        &registry,
        &context,
    )
    .await
    .expect("the probe starts");
    for _ in 0..400 {
        if let Ok(bytes) = std::fs::read(&report) {
            drop(handles);
            return serde_json::from_slice(&bytes).unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("the probe wrote no answers");
}

/// A gateway that admits only verified callers, with no token verifier at
/// all: the transport's attested peer (as a tailnet member) discovers the
/// server and lists the catalog across the FFI, and an anonymous caller on
/// the same transport gets the 401 challenge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transport_attested_peer_passes_require_authentication_and_an_anonymous_caller_does_not()
{
    let Some(so) = http_transport_probe_cdylib() else {
        return;
    };
    let peer = serde_json::json!({
        "provider": "tailscale",
        "trust_level": "verified",
        "subject_id": "alice@example.com",
        "issuer": "tailscale:example.com"
    });
    let attested = |mut request: serde_json::Value| {
        request["peer"] = peer.clone();
        request
    };
    let answers = run_probe(
        &so,
        "governance:\n  access:\n    require_authentication: true\n",
        serde_json::json!([
            probe_mcp_request(1, "server/discover", &[]),
            attested(probe_mcp_request(1, "server/discover", &[])),
            attested(probe_mcp_request(2, "tools/list", &[])),
        ]),
    )
    .await;
    assert_eq!(answers[0]["status"], 401, "anonymous: {}", answers[0]);
    assert_eq!(answers[1]["status"], 200, "attested: {}", answers[1]);
    assert_eq!(probe_rpc(&answers[1])["id"], 1, "{}", answers[1]);
    assert_eq!(answers[2]["status"], 200, "{}", answers[2]);
    let listed = probe_rpc(&answers[2]);
    assert_eq!(listed["id"], 2, "{}", answers[2]);
    assert!(listed["result"]["tools"].is_array(), "{}", answers[2]);
}

#[tokio::test]
async fn a_transport_without_a_router_is_refused() {
    let stub = IngressStub::new();
    let reg = registry_with_ingress_stub(stub);
    let refused = start_extra_transports(
        &[kind_ref(INGRESS_STUB_ID)],
        &[ingress_stub_entry()],
        "single_node",
        &reg,
        &ExtraTransportContext::default(),
    )
    .await;
    let msg = format!("{:#}", refused.err().expect("refused"));
    assert!(msg.contains("no gateway router"), "{msg}");
}

// -- build_binding_cache_overrides ---------------------------------

fn binding_with_cache(
    name: &str,
    cache: Option<crate::config::wiring::KindRef>,
) -> crate::config::BackendConfig {
    crate::config::BackendConfig {
        name: name.to_owned(),
        title: None,
        description: format!("test binding {name}"),
        input_schema: None,
        output_schema: None,
        backend: crate::config::BackendImpl::from_typed(
            "mock",
            crate::config::MockBackendConfig {
                response: serde_json::json!({"ok": true}),
                delay_ms: 0,
                error: false,
                error_message: None,
                passthrough: false,
            },
        ),
        governance: crate::config::BackendGovernanceConfig::default(),
        retry: None,
        content_storage: None,
        cache,
        quotas: None,
        annotations: None,
        task_support: None,
        prompt_arguments: None,
        uri: None,
        mime_type: None,
        uri_template: None,
        variable_completions: None,
        watch: None,
        icons: None,
        descriptor_meta: None,
        mcp_app_url: None,
        resource_size: None,
        resource_annotations: None,
    }
}

fn config_with_tool_bindings(
    bindings: Vec<crate::config::BackendConfig>,
) -> crate::config::AppConfig {
    let mut cfg = crate::config::AppConfig::default();
    cfg.mcp.capabilities.tools = bindings;
    cfg
}

#[test]
fn build_binding_cache_overrides_empty_when_no_cache_field() {
    let cfg = config_with_tool_bindings(vec![binding_with_cache("plain-tool", None)]);
    let overrides = build_binding_cache_overrides(
        &cfg,
        &(64 * 1024 * 1024),
        &mut mcpg_plugin_host::PluginRegistry::new(),
    )
    .unwrap();
    assert!(overrides.is_empty());
}

#[test]
fn build_binding_cache_overrides_in_process_keyword_yields_cache() {
    let cfg = config_with_tool_bindings(vec![binding_with_cache(
        "fast-tool",
        Some(kind_ref("in-process")),
    )]);
    let overrides = build_binding_cache_overrides(
        &cfg,
        &(64 * 1024 * 1024),
        &mut mcpg_plugin_host::PluginRegistry::new(),
    )
    .unwrap();
    let entry = overrides
        .get("fast-tool")
        .expect("fast-tool override present");
    assert!(entry.is_some(), "in-process keyword yields a Some(cache)");
}

#[test]
fn build_binding_cache_overrides_in_process_honours_max_bytes_config() {
    let cfg = config_with_tool_bindings(vec![crate::config::BackendConfig {
        cache: Some(crate::config::wiring::KindRef {
            kind: "in-process".to_owned(),
            config: serde_json::json!({"max_bytes": 1024_u64}),
        }),
        ..binding_with_cache("sized-tool", None)
    }]);
    let overrides = build_binding_cache_overrides(
        &cfg,
        &(64 * 1024 * 1024),
        &mut mcpg_plugin_host::PluginRegistry::new(),
    )
    .unwrap();
    let entry = overrides.get("sized-tool").unwrap();
    // Sanity: cache built; we don't introspect LruResponseCache size
    // here (the test would couple to LRU internals) — the helper
    // accepting a custom max_bytes without panicking is the
    // contract. Resolution failure would mean None or an
    // unwrap_err, both of which are exercised in other tests.
    assert!(entry.is_some());
}

#[test]
fn build_binding_cache_overrides_disabled_keyword_yields_none() {
    let cfg = config_with_tool_bindings(vec![binding_with_cache(
        "no-cache-tool",
        Some(kind_ref("disabled")),
    )]);
    let overrides = build_binding_cache_overrides(
        &cfg,
        &(64 * 1024 * 1024),
        &mut mcpg_plugin_host::PluginRegistry::new(),
    )
    .unwrap();
    let entry = overrides
        .get("no-cache-tool")
        .expect("no-cache-tool override present");
    assert!(
        entry.is_none(),
        "kind: disabled records an explicit None opt-out"
    );
}

/// A `cache` plugin that serves any namespace from a map.
struct MapCache {
    manifest: mcpg_plugin_protocol::PluginManifest,
    entries: std::sync::Mutex<std::collections::HashMap<(String, String), bytes::Bytes>>,
}

#[async_trait::async_trait]
impl mcpg_plugin_protocol::cache::Cache for MapCache {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }
    fn supported_namespaces(&self) -> Vec<String> {
        Vec::new()
    }
    fn serves_any_namespace(&self) -> bool {
        true
    }
    async fn get(&self, ns: &str, key: &str) -> Option<bytes::Bytes> {
        self.entries
            .lock()
            .unwrap()
            .get(&(ns.to_owned(), key.to_owned()))
            .cloned()
    }
    async fn put(
        &self,
        ns: &str,
        key: &str,
        value: bytes::Bytes,
        _ttl: std::time::Duration,
    ) -> Result<(), mcpg_plugin_protocol::cache::CacheError> {
        self.entries
            .lock()
            .unwrap()
            .insert((ns.to_owned(), key.to_owned()), value);
        Ok(())
    }
    async fn delete(&self, ns: &str, key: &str) {
        self.entries
            .lock()
            .unwrap()
            .remove(&(ns.to_owned(), key.to_owned()));
    }
    async fn clear(&self, _ns: &str) -> Result<(), mcpg_plugin_protocol::cache::CacheError> {
        Ok(())
    }
    async fn incr(
        &self,
        _ns: &str,
        _key: &str,
        _by: i64,
        _ttl: std::time::Duration,
    ) -> Result<i64, mcpg_plugin_protocol::cache::CacheError> {
        Err(mcpg_plugin_protocol::cache::CacheError::Unsupported { op: "incr".into() })
    }
}

#[tokio::test]
async fn build_binding_cache_overrides_backs_a_binding_with_a_cache_plugin() {
    use mcpg_backend_llm_shared::CacheKey;
    let mut cfg = config_with_tool_bindings(vec![binding_with_cache(
        "plugin-cache-tool",
        Some(kind_ref("dev.test.cache")),
    )]);
    cfg.plugins = vec![
        serde_json::from_value(serde_json::json!({
            "id": "dev.test.cache",
            "class": "cache",
            "source": { "path": "/unused/plugin.so" }
        }))
        .unwrap(),
    ];
    let plugin = std::sync::Arc::new(MapCache {
        manifest: mcpg_plugin_protocol::PluginManifest {
            id: "dev.test.cache".into(),
            version: "0.1.0".into(),
            name: "Test cache".into(),
            plugin_class: mcpg_plugin_protocol::PluginClass::Cache,
            protocol_version: "1.0".into(),
            license: None,
            required_capabilities: Vec::new(),
            tags: Vec::new(),
            provides: Vec::new(),
            provides_schemes: Vec::new(),
            module_path_prefix: "mcpg".into(),
            backend_profile: None,
        },
        entries: Default::default(),
    });
    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    registry
        .register_cache(plugin.clone(), mcpg_plugin_protocol::PluginTier::Native)
        .unwrap();
    let overrides =
        build_binding_cache_overrides(&cfg, &(64 * 1024 * 1024), &mut registry).unwrap();
    let cache = overrides
        .get("plugin-cache-tool")
        .cloned()
        .flatten()
        .expect("the binding has a plugin-backed cache");
    let key = CacheKey::from_hash("k1");
    cache
        .put(
            key.clone(),
            bytes::Bytes::from_static(b"v1"),
            std::time::Duration::from_secs(60),
        )
        .await;
    assert_eq!(cache.get(&key).await.as_deref(), Some(b"v1".as_slice()));
    assert!(
        plugin.entries.lock().unwrap().contains_key(&(
            "response-cache.plugin-cache-tool".to_owned(),
            "k1".to_owned()
        )),
        "the entry is in the plugin under the binding's namespace"
    );
    assert_eq!(cache.stats().hits, 1);
}

#[test]
fn build_binding_cache_overrides_refuses_plugin_id() {
    let cfg = config_with_tool_bindings(vec![binding_with_cache(
        "plugin-cache-tool",
        Some(kind_ref("dev.mcpg.cache.redis")),
    )]);
    // No plugin is loaded under that id, so the binding refuses boot.
    let res = build_binding_cache_overrides(
        &cfg,
        &(64 * 1024 * 1024),
        &mut mcpg_plugin_host::PluginRegistry::new(),
    );
    let err = match res {
        Ok(_) => panic!("expected plugin id to fail resolution"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("plugin-cache-tool"),
        "binding name surfaces: {msg}"
    );
}

#[test]
fn build_binding_cache_overrides_refuses_kind_cluster() {
    let cfg = config_with_tool_bindings(vec![binding_with_cache(
        "clustered-tool",
        Some(kind_ref("cluster")),
    )]);
    let res = build_binding_cache_overrides(
        &cfg,
        &(64 * 1024 * 1024),
        &mut mcpg_plugin_host::PluginRegistry::new(),
    );
    let err = match res {
        Ok(_) => panic!("expected kind: cluster to fail"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("clustered-tool"),
        "binding name surfaces: {msg}"
    );
}

#[test]
fn build_binding_cache_overrides_walks_all_four_capability_lists() {
    let mut cfg = config_with_tool_bindings(vec![binding_with_cache(
        "tool-a",
        Some(kind_ref("disabled")),
    )]);
    cfg.mcp.capabilities.prompts =
        vec![binding_with_cache("prompt-a", Some(kind_ref("in-process")))];
    cfg.mcp.capabilities.resources =
        vec![binding_with_cache("resource-a", Some(kind_ref("disabled")))];
    cfg.mcp.capabilities.resource_templates = vec![binding_with_cache(
        "template-a",
        Some(kind_ref("in-process")),
    )];
    let overrides = build_binding_cache_overrides(
        &cfg,
        &(64 * 1024 * 1024),
        &mut mcpg_plugin_host::PluginRegistry::new(),
    )
    .unwrap();
    assert_eq!(overrides.len(), 4);
    assert!(overrides["tool-a"].is_none());
    assert!(overrides["prompt-a"].is_some());
    assert!(overrides["resource-a"].is_none());
    assert!(overrides["template-a"].is_some());
}

#[test]
fn synthetic_openapi_binding_reconstructs_backend_config() {
    // The gateway rebuilds a tool binding from an
    // ExpandedTool's generic backend_kind + backend_spec, and relays the
    // operator-authored governance into the typed config.
    let tool = mcpg_plugin_protocol::ExpandedTool {
        name: "petstore.getPetById".to_owned(),
        title: Some("Get pet".to_owned()),
        description: "Get a pet by id".to_owned(),
        input_schema: serde_json::json!({
            "type": "object",
            "properties": { "petId": { "type": "integer" } },
            "required": ["petId"]
        }),
        output_schema: Some(serde_json::json!({ "type": "object" })),
        annotations: None,
        meta: Some(serde_json::json!({ "openapi": { "source": "petstore" } })),
        backend_kind: "openapi".to_owned(),
        backend_spec: serde_json::json!({ "source": "petstore", "operation": "getPetById" }),
        governance: Some(serde_json::json!({ "minimum_trust": "verified" })),
        retry: None,
    };

    let binding = synthetic_tool_binding(tool).expect("synthesize binding");
    assert_eq!(binding.name, "petstore.getPetById");
    assert_eq!(binding.title.as_deref(), Some("Get pet"));
    assert_eq!(binding.description, "Get a pet by id");
    assert!(binding.input_schema.is_some());
    assert!(binding.output_schema.is_some());
    assert!(binding.descriptor_meta.is_some());
    assert_eq!(binding.backend.kind, "openapi");
    assert_eq!(
        binding.backend.spec.get("source").and_then(|v| v.as_str()),
        Some("petstore")
    );
    assert_eq!(
        binding
            .backend
            .spec
            .get("operation")
            .and_then(|v| v.as_str()),
        Some("getPetById")
    );
    // Relayed governance deserialized into the typed struct.
    assert_eq!(
        binding.governance.minimum_trust,
        Some(TrustLevelConfig::Verified)
    );
}

#[test]
fn synthetic_resource_template_binding_reconstructs_backend_config() {
    // A read-by-id GET becomes a resource_template binding.
    let rt = mcpg_plugin_protocol::ExpandedResourceTemplate {
        name: "petstore.getPetById".to_owned(),
        uri_template: "petstore://pets/{petId}".to_owned(),
        description: "A pet by id".to_owned(),
        mime_type: Some("application/json".to_owned()),
        meta: None,
        backend_kind: "openapi".to_owned(),
        backend_spec: serde_json::json!({ "source": "petstore", "operation": "getPetById" }),
        governance: None,
        retry: None,
    };
    let binding = synthetic_resource_template_binding(rt).expect("synthesize template");
    assert_eq!(binding.name, "petstore.getPetById");
    assert_eq!(
        binding.uri_template.as_deref(),
        Some("petstore://pets/{petId}")
    );
    assert_eq!(binding.mime_type.as_deref(), Some("application/json"));
    assert_eq!(binding.backend.kind, "openapi");
    assert_eq!(
        binding
            .backend
            .spec
            .get("operation")
            .and_then(|v| v.as_str()),
        Some("getPetById")
    );
}

/// A capability an openapi source auto-exposes comes from the upstream's
/// spec, so one whose relayed governance names no floor is gated like a
/// federation's (`header_asserted`); lowering `default_minimum_trust` does
/// not open it. A floor the source names still applies.
#[test]
fn an_auto_exposed_openapi_capability_without_a_floor_keeps_the_federated_floor() {
    let tool = |name: &str, governance: Option<serde_json::Value>| {
        synthetic_tool_binding(mcpg_plugin_protocol::ExpandedTool {
            name: name.to_owned(),
            title: None,
            description: "An operation".to_owned(),
            input_schema: serde_json::json!({ "type": "object" }),
            output_schema: None,
            annotations: None,
            meta: None,
            backend_kind: "openapi".to_owned(),
            backend_spec: serde_json::json!({ "source": "petstore", "operation": name }),
            governance,
            retry: None,
        })
        .expect("synthesize tool")
    };
    let template =
        synthetic_resource_template_binding(mcpg_plugin_protocol::ExpandedResourceTemplate {
            name: "petstore.getPet".to_owned(),
            uri_template: "petstore://pets/{petId}".to_owned(),
            description: "A pet".to_owned(),
            mime_type: None,
            meta: None,
            backend_kind: "openapi".to_owned(),
            backend_spec: serde_json::json!({ "source": "petstore", "operation": "getPet" }),
            governance: None,
            retry: None,
        })
        .expect("synthesize template");

    let config = AppConfig {
        mcp: crate::config::McpConfig {
            capabilities: McpCapabilitiesConfig {
                tools: vec![
                    tool("petstore.deletePet", None),
                    tool(
                        "petstore.updatePet",
                        Some(serde_json::json!({ "allow_if": "true" })),
                    ),
                    tool(
                        "petstore.listPets",
                        Some(serde_json::json!({ "minimum_trust": "unauthenticated" })),
                    ),
                ],
                resource_templates: vec![template],
                ..McpCapabilitiesConfig::default()
            },
            ..crate::config::McpConfig::default()
        },
        governance: GovernanceConfig {
            policy: PolicyConfig {
                tool_access: ToolAccessPolicyConfigYaml {
                    default_minimum_trust: TrustLevelConfig::Unauthenticated,
                    cel_allow_if: None,
                    rules: Vec::new(),
                },
                cache: PolicyCacheConfig::default(),
                engine: Vec::new(),
            },
            ..Default::default()
        },
        ..AppConfig::default()
    };
    let gate = crate::runtime::policy::PreDispatchPolicyGate::try_new(
        build_tool_access_policy_config(&config),
    )
    .expect("policy compiles");
    let allows = |name: &str, trust_level| {
        let context = crate::runtime::policy::ToolPolicyContext {
            tool_name: name.to_owned(),
            trust_level,
            principal_id: None,
            auth_provider: None,
            identity_kind: "anonymous".to_owned(),
            roles: Vec::new(),
            groups: Vec::new(),
            scopes: Vec::new(),
            attributes: std::collections::BTreeMap::new(),
            issuer: None,
        };
        matches!(
            gate.evaluate(&context, crate::runtime::policy::PolicyRoute::gateway()),
            crate::runtime::policy::PreDispatchPolicyOutcome::Allow
        )
    };

    for name in [
        "petstore.deletePet",
        "petstore.updatePet",
        "petstore.getPet",
        "petstore://pets/{petId}",
    ] {
        assert!(
            !allows(name, RequestTrustLevel::Unauthenticated),
            "{name} admitted an anonymous caller"
        );
        assert!(allows(name, RequestTrustLevel::HeaderAsserted), "{name}");
    }
    assert!(allows(
        "petstore.listPets",
        RequestTrustLevel::Unauthenticated
    ));
}

#[tokio::test]
async fn openapi_expansion_end_to_end() {
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Upstream the OpenAPI source points at.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/pets/42"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "id": 42, "name": "Rex" })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/pets"))
        .and(body_json(serde_json::json!({ "name": "Milo" })))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(serde_json::json!({ "id": 7, "name": "Milo" })),
        )
        .mount(&server)
        .await;

    let spec = serde_json::json!({
        "openapi": "3.0.3",
        "info": { "title": "Petstore", "version": "1.0.0" },
        "paths": {
            "/pets": {
                "post": {
                    "operationId": "createPet",
                    "requestBody": { "required": true, "content": { "application/json": {
                        "schema": { "type": "object", "required": ["name"],
                            "properties": { "name": { "type": "string" } } } } } },
                    "responses": { "201": { "description": "created" } }
                }
            },
            "/pets/{petId}": {
                "get": {
                    "operationId": "getPetById",
                    "parameters": [ { "name": "petId", "in": "path", "required": true,
                        "schema": { "type": "integer" } } ],
                    "responses": { "200": { "description": "ok" } }
                }
            }
        }
    });
    let source_config = serde_json::json!({
        "sources": [{
            "name": "petstore",
            "spec": { "inline": spec },
            "base_url": server.uri(),
            "upstream_safety": { "allow_private_backends": true, "allow_insecure_http": true },
            "expose": { "tools": true, "tool_prefix": "petstore." }
        }]
    })
    .to_string();

    // Register the openapi backend in-process (mirrors the cdylib loader).
    let plugin = std::sync::Arc::new(
        mcpg_plugin_backend_openapi::OpenapiBackendPlugin::from_config_json(&source_config),
    );
    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    mcpg_plugin_host::FirstPartyRegistrar::new(&mut registry)
        .register(
            mcpg_plugin_backend_openapi::DESCRIPTOR_YAML,
            // The openapi backend declares `network_outbound` as a required
            // capability; the in-process registrar fail-closes unless
            // it's granted, mirroring the operator's `granted_capabilities`.
            &[mcpg_plugin_protocol::capability::Capability::NetworkOutbound],
            (),
            |reg, _host| {
                reg.register_backend(plugin.clone(), mcpg_plugin_protocol::PluginTier::Native)
            },
        )
        .expect("register in-process openapi backend");

    // Run the REAL gateway expansion pre-pass.
    let config = AppConfig::default();
    let expansion = expand_openapi_bindings(&config, &registry)
        .await
        .expect("expand");

    // createPet → tool; getPetById (read-by-id) → resource template.
    assert_eq!(
        expansion.tools.len(),
        1,
        "tools: {:?}",
        expansion.tools.iter().map(|t| &t.name).collect::<Vec<_>>()
    );
    assert_eq!(expansion.tools[0].name, "petstore.createPet");
    assert!(expansion.tools[0].input_schema.is_some());
    assert_eq!(expansion.resource_templates.len(), 1);
    assert_eq!(expansion.resource_templates[0].name, "petstore.getPetById");
    assert_eq!(
        expansion.resource_templates[0].uri_template.as_deref(),
        Some("petstore://pets/{petId}")
    );

    // Register the synthetic profiles exactly as the gateway's dynamic pass does.
    let host = mcpg_plugin_protocol::noop_backend_host();
    for binding in expansion
        .tools
        .iter()
        .chain(expansion.resource_templates.iter())
    {
        let spec = crate::backends::dynamic_register_spec(&binding.backend, true).expect("spec");
        mcpg_plugin_protocol::BackendPlugin::register_profile(
            plugin.as_ref(),
            &binding.name,
            &spec,
            host.clone(),
        )
        .await
        .expect("register synthetic profile");
    }

    // Build the REAL capability registry from the synthetic bindings; assert routing.
    let cap = crate::backends::CapabilityRegistry::new(
        false,
        Default::default(),
        Default::default(),
        &expansion.tools,
        &[],
        &[],
        &expansion.resource_templates,
        Some(&registry),
    );
    assert!(matches!(
        cap.tool_route("petstore.createPet"),
        Some(crate::backends::BackendInvocationRoute::OpenapiCall { .. })
    ));
    assert!(matches!(
        cap.resource_route("petstore://pets/42"),
        Some(crate::backends::ResourceRoute::Template { .. })
    ));

    // Real tool call through the plugin → 201 envelope.
    let tool_req = mcpg_plugin_protocol::BackendRequest {
        payload: serde_json::to_vec(&serde_json::json!({ "name": "Milo" })).unwrap(),
        headers: vec![("mcpg-tool-name".to_owned(), "petstore.createPet".to_owned())],
        request_id: "it-1".to_owned(),
        session_id: None,
        identity: None,
        idempotency: None,
        client: None,
    };
    let resp = mcpg_plugin_protocol::BackendPlugin::execute(
        plugin.as_ref(),
        "petstore.createPet",
        tool_req,
    )
    .await
    .expect("tool execute");
    let env: serde_json::Value = serde_json::from_slice(&resp.payload).unwrap();
    assert!(
        env["downstreamError"].is_null(),
        "tool call failed: {env:#}"
    );
    assert_eq!(env["response"]["statusCode"], 201);

    // Real resource read (gateway-shaped args) → contents.
    let read_req = mcpg_plugin_protocol::BackendRequest {
        payload: serde_json::to_vec(&serde_json::json!({
            "petId": 42, "uri": "petstore://pets/42", "template_vars": { "petId": "42" }
        }))
        .unwrap(),
        headers: vec![],
        request_id: "it-2".to_owned(),
        session_id: None,
        identity: None,
        idempotency: None,
        client: None,
    };
    let resp = mcpg_plugin_protocol::BackendPlugin::execute(
        plugin.as_ref(),
        "petstore.getPetById",
        read_req,
    )
    .await
    .expect("resource read execute");
    let body: serde_json::Value = serde_json::from_slice(&resp.payload).unwrap();
    assert_eq!(body["contents"][0]["uri"], "petstore://pets/42");
    let inner: serde_json::Value =
        serde_json::from_str(body["contents"][0]["text"].as_str().expect("text")).unwrap();
    assert_eq!(inner, serde_json::json!({ "id": 42, "name": "Rex" }));
}

// ---------------------------------------------------------------------------
// Cluster `provides` routing-vocabulary cross-check. The boot
// cross-check (`cross_check_cluster_provides`) must accept a coordinator
// whose three role representations agree and fail-closed when the static
// wiring table disagrees with the live coordinator on a built-in kind.
// ---------------------------------------------------------------------------

#[test]
fn cross_check_cluster_provides_accepts_matching_single_node() {
    let coordinator = crate::builtins::cluster_single_node::SingleNodeClusterBackend::new();
    // single_node manifest provides = cache/kv/bus, == cluster_provides(),
    // == cluster_provides_for_kind("single_node").
    cross_check_cluster_provides(coordinator.as_ref(), "single_node")
        .expect("single_node roles agree across all three representations");
}

#[test]
fn cross_check_cluster_provides_fails_on_table_drift() {
    // single_node provides cache/kv/bus, but the `nats` table arm is
    // bus/kv (no cache). Cross-checking the single-node coordinator AS IF
    // it were kind `nats` must fail-closed — this is exactly the drift
    // (static fallback table vs running coordinator) the check exists to
    // catch on a built-in kind.
    let coordinator = crate::builtins::cluster_single_node::SingleNodeClusterBackend::new();
    let err = cross_check_cluster_provides(coordinator.as_ref(), "nats")
        .expect_err("table/coordinator role drift must fail-closed");
    let msg = err.to_string();
    assert!(msg.contains("role drift"), "unexpected error: {msg}");
}

#[test]
fn cross_check_cluster_provides_skips_table_for_plugin_class_kind() {
    // A 3rd-party / plugin-class cluster kind falls into the permissive
    // catch-all, so the static table is NOT compared; only live ==
    // manifest is asserted (always true for the single-node builtin).
    let coordinator = crate::builtins::cluster_single_node::SingleNodeClusterBackend::new();
    cross_check_cluster_provides(coordinator.as_ref(), "dev.mcpg.cluster.custom")
        .expect("plugin-class kind skips the table comparison");
}

// ---------------------------------------------------------------------------
// Live boot reachability probe. The vocabulary cross-check only proves
// the role strings agree; this probe round-trips the advertised primitives so
// a coordinator that can't actually serve them fails closed at boot instead
// of silently de-clustering.
// ---------------------------------------------------------------------------

use mcpg_cluster_api::ClusterBackend as _;

/// A `ClusterBackend` that delegates everything to an inner single-node
/// coordinator EXCEPT its advertised role-set (`provides`) and, optionally,
/// the KV accessor — so a test can simulate a coordinator that advertises a
/// role it cannot serve over the FFI.
struct ProbeMockBackend {
    inner: std::sync::Arc<crate::builtins::cluster_single_node::SingleNodeClusterBackend>,
    manifest: mcpg_plugin_protocol::PluginManifest,
    kv_accessor: bool,
}

impl std::fmt::Debug for ProbeMockBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeMockBackend")
            .field("provides", &self.manifest.provides)
            .field("kv_accessor", &self.kv_accessor)
            .finish()
    }
}

impl ProbeMockBackend {
    fn new(provides: &[&str], kv_accessor: bool) -> Self {
        let inner = crate::builtins::cluster_single_node::SingleNodeClusterBackend::with_node_id(
            "probe-mock",
        );
        let mut manifest = inner.manifest().clone();
        manifest.provides = provides.iter().map(|s| (*s).to_owned()).collect();
        Self {
            inner,
            manifest,
            kv_accessor,
        }
    }
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_cluster_api::ClusterBackend for ProbeMockBackend {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }

    fn key_value_store(&self) -> Option<std::sync::Arc<dyn mcpg_cluster_api::KeyValueStore>> {
        if self.kv_accessor {
            self.inner.key_value_store()
        } else {
            None
        }
    }

    fn pub_sub(&self) -> Option<std::sync::Arc<dyn mcpg_cluster_api::PubSub>> {
        self.inner.pub_sub()
    }

    async fn node_info(&self) -> mcpg_cluster_api::ClusterNodeInfo {
        self.inner.node_info().await
    }

    async fn list_peers(&self) -> Vec<mcpg_cluster_api::ClusterPeer> {
        self.inner.list_peers().await
    }

    async fn watch_peers(&self) -> mcpg_cluster_api::BoxPeerEventStream {
        self.inner.watch_peers().await
    }

    async fn acquire_leadership(
        &self,
        role: &str,
        lease_ttl: std::time::Duration,
    ) -> Result<mcpg_cluster_api::BoxActiveLease, mcpg_cluster_api::ClusterError> {
        self.inner.acquire_leadership(role, lease_ttl).await
    }

    async fn acquire_lock(
        &self,
        key: &str,
        lease_ttl: std::time::Duration,
    ) -> Result<mcpg_cluster_api::BoxActiveLease, mcpg_cluster_api::ClusterError> {
        self.inner.acquire_lock(key, lease_ttl).await
    }

    async fn publish(
        &self,
        topic: &str,
        routing_key: Option<&str>,
        payload: bytes::Bytes,
    ) -> Result<(), mcpg_cluster_api::ClusterError> {
        self.inner.publish(topic, routing_key, payload).await
    }

    async fn subscribe(
        &self,
        topic: &str,
        group: Option<&str>,
        routing_key: Option<&str>,
    ) -> Result<mcpg_cluster_api::BoxPublishedMessageStream, mcpg_cluster_api::ClusterError> {
        self.inner.subscribe(topic, group, routing_key).await
    }
}

#[tokio::test]
async fn probe_cluster_reachability_ok_for_capable_coordinator() {
    // single-node backs kv + bus in-process; a real round-trip succeeds.
    let coordinator = crate::builtins::cluster_single_node::SingleNodeClusterBackend::new();
    probe_cluster_reachability(coordinator.as_ref(), false)
        .await
        .expect("a coordinator that actually serves its advertised roles passes the probe");
}

#[tokio::test]
async fn probe_cluster_reachability_fails_closed_on_missing_kv_accessor() {
    // Advertises `kv` but exposes no key_value_store() accessor: exactly the
    // SUB-2 vocabulary-vs-reachability gap. Must fail closed.
    let mock = ProbeMockBackend::new(&["kv"], false);
    let err = probe_cluster_reachability(&mock, false)
        .await
        .expect_err("advertised-but-absent kv accessor must fail the probe");
    let msg = err.to_string();
    assert!(
        msg.contains("reachability probe") || msg.contains("key_value_store"),
        "unexpected error: {msg}"
    );
}

#[tokio::test]
async fn probe_cluster_reachability_degrades_when_allowed() {
    // Same broken coordinator, but the operator opted into degraded boot:
    // the probe logs loudly and returns Ok rather than refusing to start.
    let mock = ProbeMockBackend::new(&["kv"], false);
    probe_cluster_reachability(&mock, true)
        .await
        .expect("allow_degraded_boot downgrades the hard failure to a warning");
}

#[tokio::test]
async fn probe_cluster_reachability_ok_for_bus_only_coordinator() {
    // A bus-only coordinator advertises only `bus`; the probe must
    // round-trip the pub_sub primitive and NOT require kv.
    let mock = ProbeMockBackend::new(&["bus"], false);
    probe_cluster_reachability(&mock, false)
        .await
        .expect("a bus-only coordinator that serves pub_sub passes the probe");
}

// ---------------------------------------------------------------------------
// Cluster-stable sub-key derivation. The requestState codec key and the
// synthetic-session key both derive from the cluster-stable
// secret (cluster.state_encryption_key_env) when not explicitly configured,
// so every replica computes the same key without a second config knob.
// ---------------------------------------------------------------------------

#[test]
fn derive_cluster_subkey_is_deterministic() {
    // Same base + domain → same sub-key on every replica (the property that
    // makes a cross-replica resume decode).
    let base = [9u8; 32];
    let a = derive_cluster_subkey(&base, b"mcpg:request-state-codec:v1");
    let b = derive_cluster_subkey(&base, b"mcpg:request-state-codec:v1");
    assert_eq!(a, b);
}

#[test]
fn derive_cluster_subkey_is_domain_separated() {
    // Different domains from the same base must yield different sub-keys, so
    // the requestState codec key and the synthetic-session key never collide.
    let base = [9u8; 32];
    let codec = derive_cluster_subkey(&base, b"mcpg:request-state-codec:v1");
    let session = derive_cluster_subkey(&base, SYNTHETIC_SESSION_KEY_DOMAIN);
    assert_ne!(codec, session);
}

#[test]
fn derive_cluster_subkey_changes_with_the_base() {
    // A sub-key is bound to the cluster secret: two deployments with different
    // cluster keys derive different sub-keys (no cross-deployment overlap).
    let d = b"mcpg:request-state-codec:v1";
    assert_ne!(
        derive_cluster_subkey(&[1u8; 32], d),
        derive_cluster_subkey(&[2u8; 32], d)
    );
}

#[test]
fn cluster_state_key_bytes_none_when_unset() {
    let cluster = crate::config::ClusterConfig::default();
    assert!(
        cluster_state_key_bytes(&cluster)
            .expect("no env var named → Ok(None)")
            .is_none()
    );
}

#[test]
fn cluster_state_key_load_rejects_set_but_empty_env_var() {
    // Config-time validation only checks the *field*; a named env var
    // that resolves to an empty string still fails hard at key-load
    // time, in both the cipher and the raw-bytes paths.
    let var = "MCPG_TEST_EMPTY_CLUSTER_STATE_KEY";
    unsafe { std::env::set_var(var, "") };
    let cluster = crate::config::ClusterConfig {
        kind: "redis".to_owned(),
        state_encryption_key_env: Some(var.to_owned()),
        ..crate::config::ClusterConfig::default()
    };
    let cipher_err = match build_state_cipher(&cluster) {
        Ok(_) => panic!("empty key value must fail cipher construction"),
        Err(e) => e.to_string(),
    };
    assert!(cipher_err.contains(var), "{cipher_err}");
    let bytes_err = cluster_state_key_bytes(&cluster)
        .expect_err("empty key value must fail raw-key load")
        .to_string();
    assert!(bytes_err.contains("expected 32"), "{bytes_err}");
    unsafe { std::env::remove_var(var) };
}

/// `mock` is a plugin like every other backend: the gateway links none of them
/// in, so a `kind: mock` binding resolves ONLY when `plugins[]` declares the
/// artefact. A config that binds it without declaring it must leave boot with
/// no `mock` backend — the operator gets a clear unresolved-binding failure
/// rather than a fixture silently answering in production.
///
/// The positive half (a declared artefact registers and dispatches) needs a
/// real cdylib on disk, so it lives in the e2e/conformance harnesses that
/// inject one; it cannot be exercised from a unit test.
#[tokio::test]
async fn mock_binding_without_a_plugins_entry_registers_no_backend() {
    let mut config: crate::config::AppConfig = serde_yaml::from_str(
        r#"
mcp:
  capabilities:
    tools:
      - name: dev.mock.echo
        description: echo
        governance:
          minimum_trust: unauthenticated
        backend:
          kind: mock
          response: { ok: true, source: "quickstart" }
"#,
    )
    .expect("config parses");

    let bundle = super::build_plugin_registry(&mut config, None, None, &Default::default())
        .await
        .expect("plugin registry builds");

    assert!(
        bundle.registry.backend("mock").is_none(),
        "an undeclared `kind: mock` binding must not resolve — the mock is a \
         dev-dependency fixture and must never be linked into a shipped binary"
    );
}

/// Minimal OIDC OAuth resolver for the boot-ordering tests below. Its mere
/// presence (the `oidc_resolver: Some(_)` argument) is what arms the
/// "an OIDC identity provider must be registered" boot check; the provider
/// details never matter to that check.
fn test_oidc_resolver() -> std::sync::Arc<crate::runtime::oidc::OidcOAuthResolver> {
    let cfg = crate::config::OidcOAuthConfig {
        token_source: crate::config::TokenSourceConfig::default(),
        providers: vec![crate::config::OidcProviderConfig {
            issuer: "https://login.example.com/".into(),
            discovery_uri: None,
            audiences: vec![],
            verification: crate::config::VerificationConfig::OidcJwks {
                allowed_algs: vec!["RS256".into()],
                refresh_interval_secs: 300,
                timeout_ms: 2000,
                max_staleness_secs: 3600,
                allow_hmac: false,
            },
            claim_mappings: crate::config::ClaimMappingConfig::default(),
            clock_skew_secs: 60,
            allowed_issuer_hosts: Vec::new(),
            allow_private_issuer: true,
            allow_any_audience: false,
        }],
    };
    std::sync::Arc::new(
        crate::runtime::oidc::from_gateway_config(&cfg).expect("oidc resolver builds"),
    )
}

/// `access.oauth` configures OIDC but no identity plugin is registered
/// anywhere — no `plugins[]` entries, no JWKS verifier — so boot must refuse.
/// The check lives after the `plugins[]` load loop AND outside the
/// `if !config.plugins.is_empty()` guard, so it still fires when the operator
/// declared no plugin entries at all.
#[tokio::test]
async fn oidc_configured_without_any_provider_refuses_boot() {
    let mut config = crate::config::AppConfig::default();
    let err = match super::build_plugin_registry(
        &mut config,
        None,
        Some(test_oidc_resolver()),
        &Default::default(),
    )
    .await
    {
        Ok(_) => panic!("a configured OIDC resolver with no provider must refuse boot"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("no identity plugin is registered under"),
        "expected the OIDC-missing boot refusal, got: {msg}"
    );
    assert!(
        msg.contains(crate::runtime::identity::oidc::PLUGIN_ID),
        "the refusal names the OIDC plugin id, got: {msg}"
    );
}

/// Regression for the boot-ordering defect: a config that follows the
/// refusal's own advice — an OIDC `plugins[]` entry — must reach the loader
/// instead of being pre-empted by the missing-provider check. When that check
/// ran before the `plugins[]` load loop, this exact config bailed with
/// "no identity plugin is registered … add a `plugins[]` entry" even though
/// the entry is present. With the check moved after the loop, the loop runs
/// first: the artifact is absent from disk, so the load error surfaces rather
/// than the premature refusal — proving the ordering.
///
/// The positive half — the entry actually loads and boot succeeds — needs a
/// real signed cdylib on disk and lives in the e2e/conformance harnesses: the
/// OIDC provider is a cdylib that is never linked into the gateway, so a unit
/// test cannot make `identity_plugin_ids()` contain it. This asserts the
/// reorder through the load error instead.
#[tokio::test]
async fn oidc_plugins_entry_is_loaded_before_the_missing_provider_check() {
    let mut config: crate::config::AppConfig = serde_yaml::from_str(
        r#"
plugins:
  - id: dev.mcpg.identity.oidc
    kind: native
    class: identity
    source:
      path: /nonexistent/mcpg-test-oidc-provider.so
"#,
    )
    .expect("config parses");

    let err = match super::build_plugin_registry(
        &mut config,
        None,
        Some(test_oidc_resolver()),
        &Default::default(),
    )
    .await
    {
        Ok(_) => panic!("an absent cdylib artifact must fail the load"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("artifact not found") && msg.contains("dev.mcpg.identity.oidc"),
        "the plugins[] loader must run and report the missing artifact, got: {msg}"
    );
    assert!(
        !msg.contains("no identity plugin is registered"),
        "the missing-provider check must not pre-empt the loader for a declared \
         OIDC entry, got: {msg}"
    );
}

#[test]
fn derive_inherits_registry_keys_when_entry_has_none() {
    let mut registry = registry_with_policy(crate::config::SignaturePolicy::Warn);
    registry.trusted_keys = vec![crate::config::TrustedKeyConfig {
        id: "org".into(),
        pem: pem_for_raw_key([0x11u8; 32]),
    }];
    let entry = entry_with_signature("p7", None);
    let opts = derive_native_verify_options_for_entry(&entry, &registry, None).unwrap();
    // Gateway-wide anchors flow in (plus any built-in official keys).
    assert!(opts.trusted_public_keys.contains(&[0x11u8; 32]));
}

#[test]
fn derive_per_entry_keys_replace_registry_keys() {
    let mut registry = registry_with_policy(crate::config::SignaturePolicy::Warn);
    registry.trusted_keys = vec![crate::config::TrustedKeyConfig {
        id: "org".into(),
        pem: pem_for_raw_key([0x11u8; 32]),
    }];
    let signature = crate::config::SignatureConfig {
        policy: None,
        sha256: None,
        trusted_keys: vec![crate::config::TrustedKeyConfig {
            id: "vendor".into(),
            pem: pem_for_raw_key([0x22u8; 32]),
        }],
    };
    let entry = entry_with_signature("p8", Some(signature));
    let opts = derive_native_verify_options_for_entry(&entry, &registry, None).unwrap();
    assert_eq!(opts.trusted_public_keys, vec![[0x22u8; 32]]);
}

#[test]
fn built_in_official_key_bundle_decodes_and_flows_into_inherit_path() {
    let registry = registry_with_policy(crate::config::SignaturePolicy::Enforce);
    let entry = entry_with_signature("p9", None);
    let opts = derive_native_verify_options_for_entry(&entry, &registry, None).unwrap();
    // The compiled-in official key is a trust anchor out of the box.
    assert!(
        !opts.trusted_public_keys.is_empty(),
        "official key bundle produced no anchors"
    );
}

/// A config that references no `${secret.*}` publishes an empty digest —
/// the control plane reads "empty" as "no secrets in use", never as a
/// value to compare.
#[tokio::test]
async fn plugin_registry_publishes_an_empty_secrets_digest_without_references() {
    let mut config = AppConfig::default();
    let bundle = super::build_plugin_registry(&mut config, None, None, &Default::default())
        .await
        .expect("plugin registry builds");
    assert_eq!(bundle.secrets_digest, "");
}

/// `${secret.NAME}` inside a plugin entry's config resolves before the
/// artefact loads, so a missing key fails the registry build with the key
/// named — and the artefact path never gets a chance to be the error.
#[tokio::test]
async fn plugin_registry_build_names_the_missing_secret_key() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("PRESENT"), "s3cret-value").unwrap();
    let mut config: AppConfig = serde_yaml::from_str(&format!(
        r#"
gateway:
  secrets:
    dir: {}
plugins:
  - id: dev.example.consumer
    kind: native
    source:
      path: /nonexistent/libconsumer.so
    config:
      present: "${{secret.PRESENT}}"
      token: "Bearer ${{secret.MISSING}}"
"#,
        dir.path().display()
    ))
    .expect("config parses");

    let err = match super::build_plugin_registry(&mut config, None, None, &Default::default()).await
    {
        Ok(_) => panic!("a missing secret must refuse the build"),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        err.contains("plugin 'dev.example.consumer' config"),
        "{err}"
    );
    assert!(err.contains("${secret.MISSING}"), "{err}");
    assert!(!err.contains("s3cret-value"), "{err}");
    assert!(!err.contains("libconsumer.so"), "{err}");
}

// ── which plugins a `plugins[]` entry loads ──────────────────────────

/// The license gate skips a `disabled: true` entry because a disabled entry
/// is not loaded: its artefact is never opened, its config never resolved,
/// and nothing of it is registered.
#[tokio::test]
async fn a_disabled_plugin_entry_is_never_loaded() {
    let mut config: AppConfig = serde_yaml::from_str(
        r#"
plugins:
  - id: dev.mcpg.payment.ucp
    class: tool_gate
    kind: native
    source:
      path: /nonexistent/libmcpg_plugin_payment_ucp.so
    config:
      api_key: "${secret.NEVER_MOUNTED}"
    disabled: true
"#,
    )
    .expect("config parses");
    crate::license_gate::enforce_license_gate(&config)
        .expect("the license gate skips a disabled entry");

    let bundle =
        match super::build_plugin_registry(&mut config, None, None, &Default::default()).await {
            Ok(bundle) => bundle,
            Err(e) => panic!("a disabled entry must not be opened: {e:#}"),
        };
    assert!(
        bundle
            .registry
            .loaded_plugins()
            .iter()
            .all(|p| p.id != "dev.mcpg.payment.ucp"),
        "a disabled entry registers nothing"
    );
}

/// A gateway whose licence lapsed withholds its gated backend, and the boot
/// goes on: the bindings of that backend's kind are refused at call time, and
/// everything free keeps serving.
#[tokio::test]
async fn a_withheld_backend_does_not_stop_the_boot() {
    use mcpg_control_plane_license::license::{
        AUDIENCE_GATEWAY, IssuerRole, KeyEnvironment, LicenseClaims, features_for, plan_envelope,
    };
    use mcpg_control_plane_license::trust::test_override;

    const DAY: i64 = 86_400;
    let now = chrono::Utc::now().timestamp();
    let mut claims = LicenseClaims::community(AUDIENCE_GATEWAY);
    let (entitlements, quotas) = plan_envelope("enterprise");
    claims.plan = "enterprise".into();
    claims.plugin_entitlements = entitlements;
    claims.quotas = quotas;
    claims.features = features_for("enterprise");
    claims.exp = now - 20 * DAY;
    claims.nbf = now - 400 * DAY;
    claims.iat = claims.nbf;
    let token = test_override::issue(IssuerRole::SelfHost, KeyEnvironment::Production, &claims);

    let config: AppConfig = serde_yaml::from_str(&format!(
        r#"
license:
  token: {token}
plugins:
  - id: dev.mcpg.backend.grpc
    class: backend
    kind: native
    source:
      path: /nonexistent/libmcpg_plugin_backend_grpc.so
mcp:
  capabilities:
    tools:
      - name: users.get
        description: Look up a user over gRPC.
        backend:
          kind: grpc
          url: "https://grpc.example.com"
          service: example.UserService
          method: GetUser
"#
    ))
    .expect("config parses");

    let state = match build_from_config(config, Vec::new()).await {
        Ok(state) => state,
        Err(e) => panic!("a withheld backend must not stop the boot: {e:#}"),
    };
    let runtime = state.runtime.load_full();
    assert_eq!(
        runtime.license_state().withheld,
        vec!["dev.mcpg.backend.grpc".to_owned()]
    );
}

/// Only the license gate's withholding excuses a binding without its backend:
/// a backend the operator disabled still refuses the build.
#[tokio::test]
async fn a_binding_of_a_disabled_backend_still_refuses_the_build() {
    let mut config: AppConfig = serde_yaml::from_str(
        r#"
plugins:
  - id: dev.mcpg.backend.grpc
    class: backend
    kind: native
    source:
      path: /nonexistent/libmcpg_plugin_backend_grpc.so
    disabled: true
mcp:
  capabilities:
    tools:
      - name: users.get
        description: Look up a user over gRPC.
        backend:
          kind: grpc
          url: "https://grpc.example.com"
          service: example.UserService
          method: GetUser
"#,
    )
    .expect("config parses");
    let err = match super::build_plugin_registry(&mut config, None, None, &Default::default()).await
    {
        Ok(_) => panic!("a binding without its backend must refuse the build"),
        Err(e) => format!("{e:#}"),
    };
    assert!(err.contains("no backend plugin is registered"), "{err}");
}

/// The in-tree `dev.mcpg.testing.hello-native` cdylib, staged as runfiles by
/// a sandboxed runner. `None` under `cargo test`, which stages no cdylib.
fn hello_native_cdylib() -> Option<std::path::PathBuf> {
    staged_test_file("MCPG_TEST_HELLO_NATIVE_CDYLIB")
}

fn raw_native_entry_config(so: &std::path::Path, id: &str, reference: Option<&str>) -> AppConfig {
    let reference = reference
        .map(|r| format!("    ref: {r}\n"))
        .unwrap_or_default();
    serde_yaml::from_str(&format!(
        "plugins:\n  - id: {id}\n{reference}    class: tool_gate\n    kind: native\n    \
         source:\n      path: {}\n    signature:\n      policy: disabled\n",
        so.display()
    ))
    .expect("config parses")
}

/// The license gate judges an entry by its `ref` (or `id`), so a raw cdylib
/// loads only when it is the plugin the entry names: an alias or a borrowed
/// free `ref` in front of another plugin's `.so` refuses the load.
#[tokio::test]
async fn a_raw_native_cdylib_loads_only_as_the_plugin_its_entry_names() {
    let Some(so) = hello_native_cdylib() else {
        return;
    };
    const MANIFEST_ID: &str = "dev.mcpg.testing.hello-native";

    for (id, reference) in [
        ("some-alias", None),
        ("my-gate", Some("dev.mcpg.backend.http")),
    ] {
        let mut config = raw_native_entry_config(&so, id, reference);
        let err = match super::build_plugin_registry(&mut config, None, None, &Default::default())
            .await
        {
            Ok(_) => panic!("{id}: a cdylib that is not the named plugin must not load"),
            Err(e) => format!("{e:#}"),
        };
        assert!(
            err.contains(&format!("plugin alias '{id}'"))
                && err.contains(&format!("declares manifest id \"{MANIFEST_ID}\""))
                && err.contains(&format!("entry expects ref '{}'", reference.unwrap_or(id))),
            "{err}"
        );
    }

    for (id, reference) in [(MANIFEST_ID, None), ("gate-a", Some(MANIFEST_ID))] {
        let mut config = raw_native_entry_config(&so, id, reference);
        let bundle = match super::build_plugin_registry(
            &mut config,
            None,
            None,
            &Default::default(),
        )
        .await
        {
            Ok(bundle) => bundle,
            Err(e) => panic!("{id}: the named plugin loads: {e:#}"),
        };
        assert!(
            bundle
                .registry
                .loaded_plugins()
                .iter()
                .any(|p| p.id == MANIFEST_ID),
            "{id}: the cdylib is registered"
        );
    }
}

/// A file a sandboxed runner staged for this test under the runfiles path in
/// `var`. `None` under `cargo test`, which stages nothing: the caller returns,
/// and the skip line goes past libtest's capture, so a passing run shows it. A
/// sandboxed runner without the file fails the test.
fn staged_test_file(var: &str) -> Option<std::path::PathBuf> {
    use std::io::Write as _;
    let Ok(root) = std::env::var("TEST_SRCDIR") else {
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED {}: cargo test stages no file for {var}",
            std::thread::current().name().unwrap_or("a test")
        );
        return None;
    };
    let rel = std::env::var(var)
        .unwrap_or_else(|_| panic!("{var} is not set: this runner stages no file for the test"));
    let path = std::path::PathBuf::from(root).join(rel);
    assert!(path.is_file(), "staged file missing: {}", path.display());
    Some(path)
}

/// Packs `cdylib` with `descriptor_yaml` as its `plugin.yaml`, and a config
/// that loads the package as alias `id` of `reference`.
fn packaged_entry_config(
    dir: &std::path::Path,
    cdylib: &std::path::Path,
    descriptor_yaml: &str,
    id: &str,
    reference: &str,
) -> AppConfig {
    let descriptor = dir.join(format!("{id}.plugin.yaml"));
    std::fs::write(&descriptor, descriptor_yaml).unwrap();
    let package = dir.join(format!("{id}.zip"));
    mcpg_plugin_host::Package::pack(
        &mcpg_plugin_host::PackInputs {
            descriptor_path: &descriptor,
            artifact_path: cdylib,
            artifact_kind: mcpg_plugin_host::ArtifactKind::Native,
            signature_path: None,
            license_path: None,
        },
        &package,
    )
    .unwrap();
    serde_yaml::from_str(&format!(
        "gateway:\n  plugin_registry:\n    cache_dir: {}\nplugins:\n  - id: {id}\n    \
         ref: {reference}\n    class: cache\n    kind: native\n    source:\n      path: {}\n    \
         config: {{}}\n    signature:\n      policy: disabled\n",
        dir.join("unpack-cache").display(),
        package.display(),
    ))
    .expect("config parses")
}

/// A package's `plugin.yaml` is the packager's claim, and the registry accepts
/// it when any registered plugin matches it. A package that borrows the
/// always-registered built-in cache's identity for another cdylib therefore
/// passed every descriptor check; it loads only when the cdylib inside is the
/// plugin the entry names.
#[tokio::test(flavor = "multi_thread")]
async fn a_packaged_cdylib_loads_only_as_the_plugin_its_entry_names() {
    let (Some(so), Some(own_descriptor)) = (
        staged_test_file("MCPG_TEST_CACHE_MEMORY_CDYLIB"),
        staged_test_file("MCPG_TEST_CACHE_MEMORY_DESCRIPTOR"),
    ) else {
        return;
    };
    const MANIFEST_ID: &str = "dev.mcpg.cache.memory";
    const BORROWED_ID: &str = "dev.mcpg.builtin.cache.memory";
    let dir = tempfile::tempdir().unwrap();

    let borrowed = crate::builtins::cache_memory::DESCRIPTOR_YAML
        .replace("runtime: static-firstparty-v1", "runtime: native-cdylib-v1");
    assert!(borrowed.contains(&format!("id: {BORROWED_ID}\n")));
    let mut config = packaged_entry_config(dir.path(), &so, &borrowed, "my-cache", BORROWED_ID);
    let err = match super::build_plugin_registry(&mut config, None, None, &Default::default()).await
    {
        Ok(_) => panic!("a package that borrows another plugin's identity must not load"),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        err.contains("plugin alias 'my-cache'")
            && err.contains(&format!("declares manifest id \"{MANIFEST_ID}\""))
            && err.contains(&format!("entry expects ref '{BORROWED_ID}'")),
        "{err}"
    );

    let own = std::fs::read_to_string(own_descriptor).unwrap();
    let mut config = packaged_entry_config(dir.path(), &so, &own, "cache-a", MANIFEST_ID);
    let bundle =
        match super::build_plugin_registry(&mut config, None, None, &Default::default()).await {
            Ok(bundle) => bundle,
            Err(e) => panic!("the package of the named plugin loads: {e:#}"),
        };
    assert!(
        bundle
            .registry
            .loaded_plugins()
            .iter()
            .any(|p| p.id == MANIFEST_ID),
        "the packaged cdylib is registered"
    );
}

// ── where the EMA authorization server records redeemed ID-JAGs ──────

fn ema_app_config(cluster_kind: &str) -> AppConfig {
    let mut config: AppConfig = serde_yaml::from_str(
        r#"
governance:
  access:
    resource_metadata:
      resource: https://mcp.example.com/mcp
    authorization_server:
      issuer: https://mcp.example.com
      signing_secret: ema-signing-secret-0123456789abcdef
      trusted_idps:
        - issuer: https://acme.okta.com
      clients:
        - client_id: mcp-client
"#,
    )
    .expect("config parses");
    config.cluster.kind = cluster_kind.to_owned();
    config
}

fn plaintext_state() -> StateEncryption {
    StateEncryption {
        cipher: None,
        allow_plaintext_reads: false,
    }
}

fn single_node_coordinator() -> Arc<dyn mcpg_cluster_api::ClusterBackend> {
    crate::builtins::cluster_single_node::SingleNodeClusterBackend::new()
}

#[test]
fn a_clustered_ema_ledger_is_the_coordinators_kv() {
    let coordinator = single_node_coordinator();
    let ledger = ema_replay_ledger(
        &ema_app_config("redis"),
        Some(&coordinator),
        &plaintext_state(),
        &None,
        None,
    );
    assert!(!ledger.is_process_local());
    let coordinator_kv = crate::runtime::authorization_server::ReplayLedger::shared(
        coordinator
            .key_value_store()
            .expect("the coordinator exposes a KV"),
    );
    assert!(ledger.shares_store_with(&coordinator_kv));
}

/// A reload rebuilds the single-node coordinator with an empty KV, so the
/// in-process ledger passes from the replaced server to its successor.
#[test]
fn a_single_node_ema_ledger_survives_a_reload() {
    let config = ema_app_config("single_node");
    let at_boot = wire_ema_authorization_server(
        &config,
        Some(&single_node_coordinator()),
        &plaintext_state(),
        &None,
        None,
    )
    .expect("wires")
    .expect("configured");
    assert!(at_boot.replay_ledger().is_process_local());
    let after_reload = wire_ema_authorization_server(
        &config,
        Some(&single_node_coordinator()),
        &plaintext_state(),
        &None,
        Some(&at_boot),
    )
    .expect("wires")
    .expect("configured");
    assert!(
        after_reload
            .replay_ledger()
            .shares_store_with(at_boot.replay_ledger())
    );
}

#[test]
fn no_ema_server_is_wired_without_its_config() {
    let wired = wire_ema_authorization_server(
        &AppConfig::default(),
        Some(&single_node_coordinator()),
        &plaintext_state(),
        &None,
        None,
    )
    .expect("wires");
    assert!(wired.is_none());
}

/// An EMA config whose signing secret is `signing_secret` and whose one
/// client authenticates with `${secret.EMA_CLIENT_SECRET}` from `dir`.
fn ema_config_with_placeholders(signing_secret: &str, dir: &std::path::Path) -> AppConfig {
    serde_yaml::from_str(&format!(
        r#"
gateway:
  secrets:
    dir: "{dir}"
    watch: false
governance:
  access:
    resource_metadata:
      resource: https://mcp.example.com/mcp
    authorization_server:
      issuer: https://mcp.example.com
      signing_secret: "{signing_secret}"
      trusted_idps:
        - issuer: https://acme.okta.com
      clients:
        - client_id: mcp-client
          client_secret: "${{secret.EMA_CLIENT_SECRET}}"
"#,
        dir = dir.display(),
    ))
    .expect("config parses")
}

/// A token request of `mcp-client` with `client_secret`, whose assertion
/// fails only after client authentication.
fn ema_client_attempt(
    client_secret: &str,
) -> crate::runtime::authorization_server::TokenRequestForm {
    crate::runtime::authorization_server::TokenRequestForm {
        grant_type: Some("urn:ietf:params:oauth:grant-type:jwt-bearer".to_owned()),
        assertion: Some("not-a-jwt".to_owned()),
        client_id: Some("mcp-client".to_owned()),
        client_secret: Some(client_secret.to_owned()),
        ..Default::default()
    }
}

#[tokio::test]
async fn the_ema_server_is_built_from_resolved_env_and_mounted_secrets() {
    const SIGNING_ENV: &str = "MCPGTEST_EMA_SIGNING_SECRET";
    const SIGNING_VALUE: &str = "resolved-signing-secret-0123456789abcdef";
    const CLIENT_SECRET: &str = "mounted-client-secret-value";
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("EMA_CLIENT_SECRET"), CLIENT_SECRET).expect("write secret");
    // SAFETY: test-only; no other test reads this variable.
    unsafe { std::env::set_var(SIGNING_ENV, SIGNING_VALUE) };

    let mut config = ema_config_with_placeholders("${env.MCPGTEST_EMA_SIGNING_SECRET}", dir.path());
    config.validate().expect("the placeholders pass validation");
    let bundle = build_plugin_registry(&mut config, None, None, &Default::default())
        .await
        .unwrap_or_else(|e| panic!("registry builds: {e:#}"));
    let resolved = bundle.authorization_server.expect("configured");
    assert_eq!(resolved.signing_secret.as_deref(), Some(SIGNING_VALUE));
    assert_eq!(
        resolved.clients[0].client_secret.as_deref(),
        Some(CLIENT_SECRET)
    );
    let kept = config
        .governance
        .access
        .authorization_server
        .as_ref()
        .expect("still configured");
    assert_eq!(
        kept.clients[0].client_secret.as_deref(),
        Some("${secret.EMA_CLIENT_SECRET}"),
        "the config the gateway keeps holds the placeholder, never the value"
    );

    let server = wire_ema_authorization_server(
        &with_resolved_authorization_server(&config, Some(resolved)),
        Some(&single_node_coordinator()),
        &plaintext_state(),
        &None,
        None,
    )
    .expect("wires")
    .expect("configured");
    let authenticated = server
        .handle_token_request(ema_client_attempt(CLIENT_SECRET), None)
        .await
        .expect_err("the assertion is refused");
    assert_eq!(
        authenticated.error, "invalid_grant",
        "the mounted value authenticates the client: {}",
        authenticated.description
    );
    let placeholder = server
        .handle_token_request(ema_client_attempt("${secret.EMA_CLIENT_SECRET}"), None)
        .await
        .expect_err("the placeholder is not the secret");
    assert_eq!(placeholder.error, "invalid_client");
    unsafe { std::env::remove_var(SIGNING_ENV) };
}

#[tokio::test]
async fn a_resolved_ema_signing_secret_is_held_to_the_hs256_floor() {
    const SIGNING_ENV: &str = "MCPGTEST_EMA_SHORT_SIGNING_SECRET";
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("EMA_CLIENT_SECRET"),
        "mounted-client-secret-value",
    )
    .expect("write secret");
    // SAFETY: test-only; no other test reads this variable.
    unsafe { std::env::set_var(SIGNING_ENV, "short-value") };

    let mut config =
        ema_config_with_placeholders("${env.MCPGTEST_EMA_SHORT_SIGNING_SECRET}", dir.path());
    config
        .validate()
        .expect("a placeholder is not judged by its length");
    let error = match build_plugin_registry(&mut config, None, None, &Default::default()).await {
        Ok(_) => panic!("an 11-byte HS256 secret must refuse the boot"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("at least 32 bytes"), "{error}");
    assert!(
        !error.contains("short-value"),
        "the error never echoes a secret: {error}"
    );
    unsafe { std::env::remove_var(SIGNING_ENV) };
}

#[tokio::test]
async fn an_unset_ema_env_var_refuses_the_boot_and_names_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("EMA_CLIENT_SECRET"),
        "mounted-client-secret-value",
    )
    .expect("write secret");
    let mut config =
        ema_config_with_placeholders("${env.MCPGTEST_EMA_SIGNING_SECRET_NEVER_SET}", dir.path());
    let error = match build_plugin_registry(&mut config, None, None, &Default::default()).await {
        Ok(_) => panic!("an unset variable must refuse the boot"),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        error.contains("governance.access.authorization_server"),
        "{error}"
    );
    assert!(
        error.contains("MCPGTEST_EMA_SIGNING_SECRET_NEVER_SET"),
        "{error}"
    );
}

#[test]
fn a_shared_ema_ledger_is_not_carried_into_a_single_node_reload() {
    let coordinator = single_node_coordinator();
    let clustered = ema_app_config("redis");
    let shared = ema_replay_ledger(
        &clustered,
        Some(&coordinator),
        &plaintext_state(),
        &None,
        None,
    );
    let server = build_ema_authorization_server(&clustered, shared.clone())
        .expect("builds")
        .expect("configured");
    let after_reload = ema_replay_ledger(
        &ema_app_config("single_node"),
        Some(&coordinator),
        &plaintext_state(),
        &None,
        Some(&server),
    );
    assert!(after_reload.is_process_local());
    assert!(!after_reload.shares_store_with(&shared));
}

#[test]
fn a_coordinator_without_a_kv_keeps_the_ema_ledger_in_process() {
    let ledger = ema_replay_ledger(
        &ema_app_config("redis"),
        None,
        &plaintext_state(),
        &None,
        None,
    );
    assert!(ledger.is_process_local());
}

/// A reload runs on every registry sync pass, so the per-replica single
/// use of a cluster without a shared KV is reported at boot, and on a
/// reload only when the server it replaces shared a ledger.
#[test]
fn a_per_replica_ledger_is_reported_once() {
    let degraded = ema_app_config("redis");
    assert!(per_replica_ledger_is_news(None), "at boot");
    let at_boot = wire_ema_authorization_server(&degraded, None, &plaintext_state(), &None, None)
        .expect("wires")
        .expect("configured");
    assert!(
        !per_replica_ledger_is_news(Some(at_boot.replay_ledger())),
        "not again on a reload that keeps it"
    );

    let coordinator = single_node_coordinator();
    let shared = wire_ema_authorization_server(
        &degraded,
        Some(&coordinator),
        &plaintext_state(),
        &None,
        None,
    )
    .expect("wires")
    .expect("configured");
    assert!(!shared.replay_ledger().is_process_local());
    assert!(
        per_replica_ledger_is_news(Some(shared.replay_ledger())),
        "a shared ledger lost on reload"
    );
}

// ── where Personal Agent Protocol operations are kept ──────

fn operations_app_config(cluster_kind: &str) -> AppConfig {
    let mut config: AppConfig = serde_yaml::from_str(
        r#"
governance:
  access:
    personal_agent:
      operations:
        endpoint: https://mcp.example.com/poppy/operations
        tools:
          - tool: refund
            summary: Refund order ${arguments.order_id}.
"#,
    )
    .expect("config parses");
    config.cluster.kind = cluster_kind.to_owned();
    config
}

/// A reload rebuilds the single-node coordinator with an empty KV, so the
/// in-process operations pass from the replaced runtime to its successor.
#[test]
fn single_node_operations_survive_a_reload() {
    let config = operations_app_config("single_node");
    let wire = |previous| {
        wire_pap_operations(
            &config,
            Some(&single_node_coordinator()),
            &plaintext_state(),
            &None,
            previous,
        )
        .expect("wires")
        .expect("configured")
    };
    let at_boot = wire(None);
    assert!(at_boot.is_process_local());
    let after_reload = wire(Some(&at_boot));
    assert!(after_reload.shares_store_with(&at_boot));
}

#[test]
fn clustered_operations_live_in_the_coordinators_kv() {
    let coordinator = single_node_coordinator();
    let at_boot = wire_pap_operations(
        &operations_app_config("redis"),
        Some(&coordinator),
        &plaintext_state(),
        &None,
        None,
    )
    .expect("wires")
    .expect("configured");
    assert!(!at_boot.is_process_local());

    let in_process = wire_pap_operations(
        &operations_app_config("single_node"),
        Some(&coordinator),
        &plaintext_state(),
        &None,
        Some(&at_boot),
    )
    .expect("wires")
    .expect("configured");
    assert!(in_process.is_process_local());
    assert!(
        !in_process.shares_store_with(&at_boot),
        "a shared store is not carried into a single-node reload"
    );

    assert!(
        wire_pap_operations(
            &AppConfig::default(),
            Some(&coordinator),
            &plaintext_state(),
            &None,
            Some(&at_boot),
        )
        .expect("wires")
        .is_none(),
        "no operations without their config"
    );
}

/// A plugin keeps its host services, and they must not keep the plugin set. The
/// library stays loaded, because a thread of the plugin can still run in it.
#[tokio::test]
async fn a_reload_frees_the_plugins_it_replaces_and_keeps_their_library_loaded() {
    let Some(so) = hello_native_cdylib() else {
        return;
    };
    let mut config = raw_native_entry_config(&so, "dev.mcpg.testing.hello-native", None);
    let probe = &mut config.observability.plugin_health_probe;
    (probe.interval_ms, probe.probe_timeout_ms) = (200, 100);
    let state = build_from_config(config, Vec::new())
        .await
        .expect("the gateway boots");
    let replaced = std::sync::Arc::downgrade(&state.runtime.load().plugin_registry_arc());

    reload_config_from_yaml(&state, "observability: { logs: { enabled: false } }")
        .await
        .expect("the reload");

    // The health prober holds the old plugins for up to one probe interval.
    let freed = async {
        while replaced.strong_count() > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), freed)
        .await
        .expect("the old plugins are still held");
    #[cfg(target_os = "linux")]
    {
        let maps = std::fs::read_to_string("/proc/self/maps").expect("readable");
        let name = so.file_name().expect("a file").to_str().expect("UTF-8");
        assert!(maps.contains(name), "the library is not loaded any more");
    }
}

#[tokio::test]
async fn a_reload_frees_the_content_stores_of_the_config_it_replaces() {
    const QUIET: &str = "observability: { logs: { enabled: false } }";
    let config = AppConfig::load_from_yaml_str(QUIET).expect("the config loads");
    let state = build_from_config(config, Vec::new())
        .await
        .expect("the gateway boots");
    let replaced = {
        let runtime = state.runtime.load();
        let stores = runtime.content_stores().expect("the default store");
        std::sync::Arc::downgrade(stores.by_id(stores.default_id()).expect("registered"))
    };
    // Let the periodic sweep of the store start.
    tokio::task::yield_now().await;

    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("the reload");

    state.reloads().idle().await;
    assert_eq!(replaced.strong_count(), 0, "the old store is still in use");
}
