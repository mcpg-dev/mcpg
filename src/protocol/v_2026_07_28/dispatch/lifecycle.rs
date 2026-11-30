//! `server/discover`: the server's identity, supported versions and
//! capabilities.

use serde_json::{Value, json};

use crate::protocol::shared::deprecation::{
    DEPRECATIONS_META_KEY, FEATURE_DYNAMIC_CLIENT_REGISTRATION, FEATURE_LOGGING, FEATURE_ROOTS,
    FEATURE_SAMPLING,
};
use crate::protocol::v_2026_07_28::extensions::events::wire::EXTENSION_ID as EVENTS_EXTENSION_ID;
use crate::protocol::v_2026_07_28::wire::lifecycle::{
    CacheCapability, CompletionCapability, DiscoverResult, EventsCapability, ImplementationInfo,
    LoggingCapability, PromptsCapability, ResourcesCapability, ServerCapabilities, ToolsCapability,
};
use crate::protocol::v_2026_07_28::wire::tools::CacheScope;
use crate::runtime::shared_services::SharedServices;
use crate::runtime::{GatewayRuntime, TransportKind};

/// `server/discover`'s `instructions` when `mcp.instructions` is unset.
const DEFAULT_INSTRUCTIONS: &str = "MCPG is speaking 2026-07-28. Capabilities reflect the \
     operator's configured bindings; absence of a capability means no backend is wired for it.";

/// Whether a configured tool is a pipeline with a `log` step: the only
/// source of `notifications/message`.
fn emits_log_messages(tools: &[crate::config::BackendConfig]) -> bool {
    tools.iter().any(|tool| {
        tool.backend.kind == "pipeline"
            && tool
                .backend
                .spec
                .get("steps")
                .and_then(Value::as_array)
                .is_some_and(|steps| {
                    steps
                        .iter()
                        .any(|step| step.get("kind").and_then(Value::as_str) == Some("log"))
                })
    })
}

pub(crate) fn build_discover_result(
    services: &SharedServices,
    runtime: &GatewayRuntime,
    transport: &TransportKind,
) -> DiscoverResult {
    use crate::protocol::v_2026_07_28::extensions::tasks::wire::EXTENSION_NAMESPACE as TASKS_EXTENSION_NAMESPACE;

    // Gate each capability on whether the operator actually wired
    // anything that surfaces it. SEP-2575's
    // `DiscoverCapabilitiesMatchHandlers` says advertising a
    // capability MUST mean its handler returns real results, not
    // `-32601` (the operator hasn't configured it). Advertising
    // an empty surface is acceptable only if the operator did
    // configure backends and the catalog is genuinely empty —
    // we treat "configured backends > 0" as the gate.
    //
    // Config is only half the catalog. Federated, registry-synthesized and
    // gateway-app capabilities arrive after boot and live in the capability
    // registry, so the live runtime is consulted too: a gateway whose tools
    // ALL come from upstreams — the registry-sync mainline — advertises them.
    let caps = &services.config_snapshot.mcp.capabilities;
    let has_tools = !caps.tools.is_empty() || runtime.has_live_tools();
    let has_prompts = !caps.prompts.is_empty() || runtime.has_live_prompts();
    let has_resources = !caps.resources.is_empty()
        || !caps.resource_templates.is_empty()
        || runtime.has_live_resources();
    let has_completions = caps.has_completions() || runtime.has_live_completions();
    let has_logging = emits_log_messages(&caps.tools);

    // SEP-2133 extensions map. Each entry is keyed by the
    // extension's reverse-DNS namespace; the value is a free-form
    // capability object the extension owns. Tasks is advertised
    // whenever any operator tool has `task_support` enabled.
    let mut extensions = serde_json::Map::new();
    // `task_support` is an opt-in per-tool string (e.g.
    // `"required"` / `"optional"`). Any tool declaring it
    // means the tasks extension is reachable on this gateway.
    let tasks_enabled = caps.tools.iter().any(|t| t.task_support.is_some());
    // The extension defines no settings: an empty object declares it.
    if tasks_enabled {
        extensions.insert(TASKS_EXTENSION_NAMESPACE.to_owned(), serde_json::json!({}));
    }

    // SEP-1865 MCP Apps — advertised when
    // `mcp.configurations.apps.enabled`. The extension carries no MCP
    // methods (the `ui/*` protocol is host↔iframe over postMessage), so
    // the value is just the supported `mimeTypes`.
    if services.config_snapshot.mcp.configurations.apps.enabled {
        extensions.insert(
            crate::protocol::shared::apps::EXTENSION_ID.to_owned(),
            crate::protocol::shared::apps::capability_value(&[]),
        );
    }

    // Enterprise-Managed Authorization: declared while the embedded
    // authorization server is installed. The runtime is authoritative
    // because a reload rebuilds the server but not this config snapshot.
    // An HTTP-transport auth flow; stdio carries no bearer.
    if runtime.ema_authorization_server().is_some() && *transport == TransportKind::Http {
        extensions.insert(
            crate::runtime::authorization_server::EXTENSION_ID.to_owned(),
            serde_json::json!({}),
        );
    }

    // SEP-2640 Skills, from the runtime: a reload that adds or drops every
    // source changes it.
    if let Some(skills) = runtime.skills_capability() {
        extensions.insert(
            crate::protocol::shared::skills::EXTENSION_ID.to_owned(),
            skills,
        );
    }

    // `dev.mcpg/idempotency`: advertised only while the operator enabled
    // the extension.
    if let Some(idempotency) = runtime.idempotency_capability() {
        extensions.insert(
            crate::runtime::idempotency::EXTENSION_ID.to_owned(),
            idempotency.clone(),
        );
    }

    // MCP Events: the extensions entry, and the top-level copy when the
    // operator asks for it. Config and the
    // installed core decide it, never the caller, because this result is
    // publicly cacheable.
    let events_config = runtime.events_config();
    let events_served = crate::protocol::v_2026_07_28::dispatch::events::events_served(
        events_config,
        services,
        transport,
    );
    // A reload that changes the event types sends
    // `notifications/events/list_changed` to `subscriptions/listen`.
    let served_capability = EventsCapability {
        list_changed: Some(true),
    };
    let events_capability =
        (events_served && events_config.advertises_capability()).then(|| served_capability.clone());
    if events_served && events_config.advertises_extension() {
        extensions.insert(EVENTS_EXTENSION_ID.to_owned(), served_capability.to_value());
    }

    // The same list the `-32022` refusal carries in `data.supported`, so
    // the conformance suite's `ServerUnsupportedVersionError` check sees
    // the two agree.
    let supported_versions = vec![crate::protocol::SUPPORTED_PROTOCOL_VERSION.to_owned()];

    let identity = &services.config_snapshot.mcp.server_info;
    DiscoverResult {
        result_type: crate::protocol::shared::caching::default_result_type_complete(),
        supported_versions,
        server_info: ImplementationInfo {
            name: identity.name.clone().unwrap_or_else(|| "mcpg".to_owned()),
            title: Some(
                identity
                    .title
                    .clone()
                    .unwrap_or_else(|| "MCPG — MCP Gateway".to_owned()),
            ),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            description: Some(identity.description.clone().unwrap_or_else(|| {
                "Cluster-aware MCP gateway with policy, quota, and observability plugins."
                    .to_owned()
            })),
            icons: crate::config::binding_icons(identity.icons.as_ref()),
            website_url: identity.website_url.clone(),
        },
        capabilities: ServerCapabilities {
            tools: has_tools.then_some(ToolsCapability {
                list_changed: Some(true),
                cache: Some(CacheCapability {}),
            }),
            prompts: has_prompts.then_some(PromptsCapability {
                list_changed: Some(true),
                cache: Some(CacheCapability {}),
            }),
            resources: has_resources.then_some(ResourcesCapability {
                list_changed: Some(true),
                // The runtime's `subscriptions/listen` delivery bus +
                // watch engine surface per-resource `resources/updated`
                // events whenever resources are configured.
                subscribe: Some(true),
                cache: Some(CacheCapability {}),
            }),
            // SEP-2575: advertise the `completions` capability (plural
            // wire key) only when the operator wired an
            // argument-completion source.
            completions: has_completions.then_some(CompletionCapability {}),
            logging: has_logging.then_some(LoggingCapability {}),
            events: events_capability,
            extensions: if extensions.is_empty() {
                None
            } else {
                Some(extensions)
            },
        },
        instructions: Some(
            services
                .config_snapshot
                .mcp
                .instructions
                .clone()
                .unwrap_or_else(|| DEFAULT_INSTRUCTIONS.to_owned()),
        ),
        // Discovery is identical for every client of this gateway, so
        // the result is publicly cacheable.
        ttl_ms: crate::protocol::shared::caching::DEFAULT_LIST_TTL_MS,
        cache_scope: CacheScope::Public,
        // SEP-2596 feature-lifecycle advisory: surface the deprecation
        // status of Roots/Sampling/Logging and Dynamic Client
        // Registration under the vendor-namespaced `_meta` key so a
        // client can steer migration before the removal window closes.
        meta: Some(discover_meta_advisory()),
    }
}

/// Build the SEP-2596 deprecation advisory value for the
/// `server/discover` result `_meta`. Each entry names the feature, its
/// lifecycle state, the deprecating SEP, and the migration pointer the
/// spec prose carries.
pub(crate) fn discover_meta_advisory() -> Value {
    json!({
        DEPRECATIONS_META_KEY: {
            "policy": "SEP-2596",
            "features": [
                {
                    "feature": FEATURE_ROOTS,
                    "state": "deprecated",
                    "sep": "SEP-2577",
                    "since": "2026-07-28",
                },
                {
                    "feature": FEATURE_SAMPLING,
                    "state": "deprecated",
                    "sep": "SEP-2577",
                    "since": "2026-07-28",
                },
                {
                    "feature": FEATURE_LOGGING,
                    "state": "deprecated",
                    "sep": "SEP-2577",
                    "since": "2026-07-28",
                },
                {
                    "feature": FEATURE_DYNAMIC_CLIENT_REGISTRATION,
                    "state": "deprecated",
                    "since": "2026-07-28",
                    "replacement": "client_id_metadata_documents",
                },
            ],
        }
    })
}

#[cfg(test)]
mod events_advertisement_tests {
    use super::*;
    use crate::config::{AppConfig, EventsAdvertiseLocation};
    use crate::protocol::v_2026_07_28::dispatch::events::EventsHandler;
    use crate::protocol::v_2026_07_28::extensions::events::errors::EventsError;
    use crate::protocol::v_2026_07_28::extensions::events::wire::{
        ListEventsParams, ListEventsResult, PollEventsParams, PollEventsResult,
        SubscribeEventsParams, SubscribeEventsResult, UnsubscribeEventsParams,
        UnsubscribeEventsResult,
    };
    use crate::runtime::RequestContext;
    use std::sync::Arc;

    struct NoCore;

    #[async_trait::async_trait]
    impl EventsHandler for NoCore {
        async fn list(
            &self,
            _: &RequestContext,
            _: ListEventsParams,
        ) -> Result<ListEventsResult, EventsError> {
            Ok(ListEventsResult::new(Vec::new(), None))
        }
        async fn subscribe(
            &self,
            _: &RequestContext,
            _: SubscribeEventsParams,
        ) -> Result<SubscribeEventsResult, EventsError> {
            Err(EventsError::internal("unused"))
        }
        async fn unsubscribe(
            &self,
            _: &RequestContext,
            _: UnsubscribeEventsParams,
        ) -> Result<UnsubscribeEventsResult, EventsError> {
            Ok(UnsubscribeEventsResult::default())
        }
        async fn poll(
            &self,
            _: &RequestContext,
            _: PollEventsParams,
        ) -> Result<PollEventsResult, EventsError> {
            Err(EventsError::internal("unused"))
        }
    }

    fn services(
        enabled: bool,
        advertise: Vec<EventsAdvertiseLocation>,
        installed: bool,
    ) -> SharedServices {
        let mut config = AppConfig::default();
        config.mcp.configurations.events.enabled = enabled;
        config.mcp.configurations.events.advertise = advertise;
        let services = SharedServices::for_tests(Arc::new(config));
        if installed {
            services
                .events
                .install(Arc::new(NoCore))
                .unwrap_or_else(|_| panic!("first install"));
        }
        services
    }

    /// `server/discover` over the runtime the services' config builds.
    fn discover(services: &SharedServices, transport: TransportKind) -> DiscoverResult {
        let runtime = crate::runtime::shared_services::test_runtime(&services.config_snapshot);
        build_discover_result(services, &runtime, &transport)
    }

    fn capabilities(services: &SharedServices, transport: TransportKind) -> Value {
        serde_json::to_value(discover(services, transport)).unwrap()["capabilities"].clone()
    }

    fn both() -> Vec<EventsAdvertiseLocation> {
        vec![
            EventsAdvertiseLocation::Capability,
            EventsAdvertiseLocation::Extension,
        ]
    }

    /// By default the extensions entry alone advertises events, with no
    /// `revision` and no other setting than `listChanged`.
    #[test]
    fn enabled_events_are_advertised_in_the_extensions_entry() {
        let caps = capabilities(
            &services(true, vec![EventsAdvertiseLocation::Extension], true),
            TransportKind::Http,
        );
        assert!(caps.get("events").is_none(), "{caps}");
        assert_eq!(
            caps["extensions"]["io.modelcontextprotocol/events"],
            json!({"listChanged": true})
        );
    }

    #[test]
    fn the_top_level_copy_is_opt_in() {
        let caps = capabilities(&services(true, both(), true), TransportKind::Http);
        assert_eq!(caps["events"], json!({"listChanged": true}));
        assert_eq!(
            caps["extensions"]["io.modelcontextprotocol/events"],
            json!({"listChanged": true})
        );
    }

    /// With events off, discover carries no `events` key and no extensions
    /// entry.
    #[test]
    fn disabled_events_leave_discover_unchanged() {
        let off = discover(&services(false, both(), true), TransportKind::Http);
        let baseline = discover(
            &SharedServices::for_tests(Arc::new(AppConfig::default())),
            TransportKind::Http,
        );
        let off = serde_json::to_string(&off).unwrap();
        assert_eq!(off, serde_json::to_string(&baseline).unwrap());
        assert!(!off.contains("events"), "{off}");
    }

    /// Advertising a capability promises a handler behind it, so nothing
    /// is advertised until the events core is installed.
    #[test]
    fn nothing_is_advertised_without_a_core() {
        let caps = capabilities(&services(true, both(), false), TransportKind::Http);
        assert!(caps.get("events").is_none());
        assert!(caps.get("extensions").is_none());
    }

    #[test]
    fn stdio_never_advertises_events() {
        let caps = capabilities(&services(true, both(), true), TransportKind::Stdio);
        assert!(caps.get("events").is_none());
        assert!(caps.get("extensions").is_none());
    }
}

#[cfg(test)]
mod advisory_tests {
    use super::*;

    #[test]
    fn advisory_carries_every_deprecated_feature() {
        let v = discover_meta_advisory();
        let features = v[DEPRECATIONS_META_KEY]["features"].as_array().unwrap();
        let names: Vec<&str> = features
            .iter()
            .map(|f| f["feature"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                FEATURE_ROOTS,
                FEATURE_SAMPLING,
                FEATURE_LOGGING,
                FEATURE_DYNAMIC_CLIENT_REGISTRATION,
            ]
        );
        for f in features {
            assert_eq!(f["state"], "deprecated");
            assert_eq!(f["since"], "2026-07-28");
        }
        let dcr = &features[3];
        assert!(dcr.get("sep").is_none());
        assert_eq!(dcr["replacement"], "client_id_metadata_documents");
    }
}
