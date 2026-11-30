//! The in-gateway federation engine.
//!
//! At boot, connect to each configured upstream, import its tools, and
//! publish them as synthetic capabilities into the
//! [`CapabilityRegistry`](crate::backends::CapabilityRegistry) federated
//! overlay. Dispatch runs through per-client satellite sessions.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde_json::{Value, json};

use crate::backends::{
    BackendInvocationRoute, FederatedCatalog, FederatedPrompt, FederatedResource,
    FederatedResourceTemplate, FederatedTool, PromptArgument, PromptDescriptor, PromptRoute,
    ResourceDescriptor, ResourceRoute, ToolDescriptor,
};
use crate::config::federation::{AuthConfig, SubjectToken};
use crate::config::{AuthMode, FederationConfig, SynthesizeMode};
use crate::protocol::{JSONRPC_VERSION, ListChangedNotification, ResourceTemplate};
use crate::runtime::RequestTrustLevel;
use crate::runtime::delivery_bus::DeliveryBus;
use crate::runtime::events::catalog::{FederatedEventType, FederatedEvents};
use crate::runtime::pipeline_store::{DeliveryKind, DeliveryMessage};
use crate::runtime::policy::{FederatedToolPolicies, FederationGovernance};
use crate::runtime::session_store::SessionStore;
use mcpg_plugin_host::PluginRegistry;
use mcpg_plugin_host::credential_cache_clustered::CredentialCacheKind;
use mcpg_plugin_protocol::credential::{CredentialError, CredentialIssuer};
use mcpg_plugin_protocol::types::PluginIdentity;

use super::idp_sessions::{self, IdpSessionSource, SubjectTokenOutcome};
use super::upstream::{
    McpUpstream, SubscriptionSpec, ToolCallOptions, UpstreamConnectOptions, UpstreamError,
    connect_upstream,
};
use super::wire::{UpstreamPrompt, UpstreamResource, UpstreamResourceTemplate, UpstreamTool};

/// Time budget for a capability-import connect + list round-trip.
const IMPORT_TIMEOUT: Duration = Duration::from_secs(30);

/// Most event types imported from one upstream.
const MAX_IMPORTED_EVENT_TYPES: usize = 1_000;

/// Whether `capabilities`, as an upstream advertised them, include MCP
/// Events at a revision this build implements; `None` when the upstream
/// showed none.
fn advertises_events(capabilities: Option<&Value>) -> Option<bool> {
    use mcpg_mcp_wire::shared::extension_revision::revision_is_supported_in;
    use mcpg_mcp_wire::v_2026_07_28::extensions::events::wire::{EXTENSION_ID, EventsCapability};
    capabilities.map(|capabilities| {
        EventsCapability::advertised_in(capabilities).is_some()
            && revision_is_supported_in(capabilities, EXTENSION_ID)
    })
}

/// Every event type `upstream` lists. An upstream that does not serve MCP
/// Events lists none, with a warning: `fed` asked for its event types.
async fn list_upstream_events(
    fed: &FederationConfig,
    upstream: &dyn McpUpstream,
) -> Result<
    Vec<mcpg_mcp_wire::v_2026_07_28::extensions::events::wire::EventDescriptor>,
    UpstreamError,
> {
    let not_served = || {
        tracing::warn!(
            federation = %fed.name,
            "import.events is set, but the upstream does not serve MCP Events; no event types are imported"
        );
        Ok(Vec::new())
    };
    if advertises_events(upstream.server_capabilities()) == Some(false) {
        return not_served();
    }
    let mut events = match upstream.list_events().await {
        Ok(events) => events,
        Err(UpstreamError::Unsupported(_)) => return not_served(),
        Err(error)
            if error.jsonrpc_code() == Some(i64::from(crate::protocol::METHOD_NOT_FOUND_CODE)) =>
        {
            return not_served();
        }
        Err(error) => return Err(error),
    };
    if events.len() > MAX_IMPORTED_EVENT_TYPES {
        tracing::warn!(
            federation = %fed.name,
            limit = MAX_IMPORTED_EVENT_TYPES,
            "the upstream lists more event types than are imported; the rest are left out"
        );
        events.truncate(MAX_IMPORTED_EVENT_TYPES);
    }
    Ok(events)
}

/// The `inputSchema` of tool `upstream_name` as `upstream` lists it now.
/// `None` when it no longer lists the tool, or lists it with `x-mcp-header`
/// annotations a client refuses (SEP-2243).
async fn relisted_input_schema(upstream: &dyn McpUpstream, upstream_name: &str) -> Option<Value> {
    let tool = upstream
        .list_tools()
        .await
        .ok()?
        .into_iter()
        .find(|tool| tool.name == upstream_name)?;
    let schema = tool
        .input_schema
        .unwrap_or_else(|| json!({ "type": "object" }));
    crate::protocol::v_2026_07_28::wire::x_mcp_header_violation(&schema)
        .is_none()
        .then_some(schema)
}

/// The client-credentials authorization extension (SEP-1046).
const OAUTH_CLIENT_CREDENTIALS_EXTENSION: &str = "io.modelcontextprotocol/oauth-client-credentials";

/// The credential issuer that redeems an ID-JAG (Cross App Access).
const ID_JAG_ISSUER: &str = "dev.mcpg.credential.oauth-id-jag";

/// The authorization extension the upstream credential of `auth` follows,
/// declared to the upstream as a client capability: client credentials
/// (SEP-1046), or Enterprise-Managed Authorization (SEP-990) for an ID-JAG
/// issued through the `oauth-id-jag` issuer.
fn auth_extension(auth: &AuthConfig) -> Option<&'static str> {
    match auth.mode {
        AuthMode::OauthClientCredentials => Some(OAUTH_CLIENT_CREDENTIALS_EXTENSION),
        AuthMode::OauthImpersonation
            if auth
                .credential
                .as_deref()
                .and_then(|uri| uri.strip_prefix("cred://"))
                .and_then(|rest| rest.split_once('/'))
                .is_some_and(|(plugin_id, _)| plugin_id == ID_JAG_ISSUER) =>
        {
            Some(crate::runtime::authorization_server::EXTENSION_ID)
        }
        _ => None,
    }
}

/// The upstream `icons` array (SEP-973) the gateway re-serves: each icon
/// that parses and whose `src` is an `https://` URL or a `data:` URI, the
/// rule configured icons follow. `None` when none is left.
fn federated_icons(icons: Option<Value>) -> Option<Vec<crate::protocol::Icon>> {
    let Value::Array(items) = icons? else {
        return None;
    };
    let kept: Vec<crate::protocol::Icon> = items
        .into_iter()
        .filter_map(|item| serde_json::from_value::<crate::protocol::Icon>(item).ok())
        .filter(|icon| {
            let src = icon.src.trim().to_ascii_lowercase();
            src.starts_with("https://") || src.starts_with("data:")
        })
        .collect();
    (!kept.is_empty()).then_some(kept)
}

/// An upstream `annotations` object in the typed shape `T`; one that does
/// not parse is left out.
fn federated_annotations<T: serde::de::DeserializeOwned>(annotations: Option<Value>) -> Option<T> {
    annotations.and_then(|value| serde_json::from_value(value).ok())
}

/// Why the federated name `name` cannot be served, or `None` when it keeps
/// the SEP-986 tool-name format: 1 to 128 characters of `A-Z a-z 0-9 _ - .`.
pub(crate) fn tool_name_violation(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("the name is empty");
    }
    if name.len() > 128 {
        return Some("the name is longer than 128 characters");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Some("the name has a character other than A-Z, a-z, 0-9, `_`, `-` or `.`");
    }
    None
}

/// Whether the upstream tool `tool` of `fed` can be imported: its
/// `x-mcp-header` annotations keep the transport's rules (SEP-2243) and
/// its federated name `name` keeps the tool-name format (SEP-986). A tool
/// that cannot is left out, with a warning naming it and why.
fn admits_upstream_tool(fed: &FederationConfig, tool: &UpstreamTool, name: &str) -> bool {
    if let Some(schema) = tool.input_schema.as_ref()
        && let Some(violation) = crate::protocol::v_2026_07_28::wire::x_mcp_header_violation(schema)
    {
        tracing::warn!(
            federation = %fed.name,
            tool = %tool.name,
            reason = %violation,
            "the upstream's tool is left out: its x-mcp-header annotations break the transport's rules"
        );
        return false;
    }
    if let Some(reason) = tool_name_violation(name) {
        tracing::warn!(
            federation = %fed.name,
            tool = %tool.name,
            name = %name,
            reason,
            "the upstream's tool is left out: its federated name is not a valid MCP tool name"
        );
        return false;
    }
    true
}

/// Map an upstream resource URI to the gateway-side URI MCPG re-serves
/// it under.
///
/// For ordinary resources this is the configured
/// `naming.resource_uri_prefix` prepended (the historical behaviour).
/// For SEP-1865 **`ui://`** resources, the prefix would destroy the
/// `ui://` scheme the host special-cases (`mcp://notion/ui://…` is no
/// longer a UI resource), so we instead namespace inside the scheme:
/// `ui://srv/widget` → `ui://<federation>/srv/widget`. The federation
/// name namespaces the URI (collision-free across sources), and the
/// `ResourceRoute::Federated { upstream_uri }` map handles reversal at
/// read time, so the encoding only needs to be deterministic.
///
/// Tool `_meta.ui.resourceUri` references are rewritten through this
/// same function ([`FederationEngine::to_federated_tool`]) so they keep
/// pointing at the resource MCPG actually serves.
fn federated_resource_uri(fed: &FederationConfig, upstream_uri: &str) -> String {
    use crate::protocol::shared::apps::{UI_URI_SCHEME, is_ui_uri};
    if is_ui_uri(upstream_uri) {
        let rest = &upstream_uri[UI_URI_SCHEME.len()..];
        format!("{UI_URI_SCHEME}{}/{rest}", fed.name)
    } else {
        let prefix = fed.naming.resource_uri_prefix.as_deref().unwrap_or("");
        format!("{prefix}{upstream_uri}")
    }
}

/// Merge MCPG's `mcpg.source.federatedFrom` tag into an upstream
/// descriptor's `_meta`, **preserving** every other upstream `_meta`
/// key — crucially `_meta.ui`, the SEP-1865 Apps metadata, which the
/// gateway must pass through rather than discard.
fn merge_source_tag(upstream_meta: Option<Value>, fed_name: &str) -> Value {
    let mut meta = match upstream_meta {
        Some(Value::Object(m)) => Value::Object(m),
        _ => json!({}),
    };
    if let Value::Object(obj) = &mut meta {
        obj.insert(
            "mcpg".to_owned(),
            json!({ "source": { "federatedFrom": fed_name } }),
        );
    }
    meta
}

/// The downstream caller a federated dispatch runs on behalf of. Drives
/// satellite keying (per-caller isolation) and per-mode upstream auth.
#[derive(Clone, Copy, Default)]
pub struct FederationCaller<'a> {
    /// Trust-qualified principal key
    /// ([`RequestIdentity::synthetic_principal_key`](crate::runtime::RequestIdentity));
    /// `None` for anonymous callers.
    pub principal: Option<&'a str>,
    /// Downstream mcpg session id: the session a connect link is offered
    /// on.
    pub session_id: Option<&'a str>,
    /// Inbound `Authorization` bearer (`pass_through` forwarding; the
    /// RFC 8693 subject token for the impersonation modes).
    pub bearer: Option<&'a str>,
    /// The caller's resolved transport identity (absent on
    /// import/listen sessions, which have no caller) — the
    /// impersonation modes issue credentials under it, so issuer trust
    /// gates and cache keys see the real subject.
    pub identity: Option<&'a crate::runtime::RequestIdentity>,
    /// The gateway request the dispatch serves, for its audit records.
    pub request_id: Option<&'a str>,
    /// Where a request that may answer with a URL-mode elicitation
    /// receives the link a caller with no stored sign-in is offered.
    pub connect_link: Option<&'a idp_sessions::ConnectLinkSlot>,
}

/// A per-caller upstream session. Keyed by
/// `(caller_key, federation_name)` — see [`satellite_caller_key`] —
/// lazily created on first dispatch and reused for that caller's
/// subsequent federated calls.
struct Satellite {
    upstream: Arc<dyn McpUpstream>,
    /// The resolved bearer this connection authenticated with. Compared
    /// against a fresh resolution on every reuse so a rotated credential
    /// replaces the connection instead of riding a stale token.
    bearer: Option<String>,
    last_used: Mutex<Instant>,
}

impl Satellite {
    fn new(upstream: Arc<dyn McpUpstream>, bearer: Option<String>) -> Self {
        Self {
            upstream,
            bearer,
            last_used: Mutex::new(Instant::now()),
        }
    }

    fn touch(&self) {
        *self.last_used.lock().expect("satellite last_used lock") = Instant::now();
    }
}

/// The first element of the key an anonymous caller's satellite is kept
/// under. Principal keys start with their trust tier, so none equals it.
const ANONYMOUS_SATELLITE_KEY: &str = "_anon";

/// First element of the satellite map key: the caller's principal
/// (stable across that principal's sessions and replicas), or
/// [`ANONYMOUS_SATELLITE_KEY`], which every anonymous caller shares: the
/// upstream wire keeps no state per caller, and an anonymous session lasts
/// one request. For the auth modes whose upstream
/// credential derives from the caller's own bearer, a fingerprint of
/// that bearer joins the key so two tokens of the same principal (e.g.
/// different scopes, or a mid-session rotation) never share an upstream
/// session. A mode that presents the principal's stored IdP sign-in
/// joins its kind and a digest of the rest of what the credential cache
/// keys the upstream credential on (the caller's roles, groups, scopes
/// and folded attributes) instead: the upstream session outlives the
/// caller's gateway access token, and two callers of one principal that
/// resolve different upstream credentials keep separate sessions.
fn satellite_caller_key(
    fed: &FederationConfig,
    caller: &FederationCaller<'_>,
    key_attributes: &[String],
) -> String {
    let mut key = caller
        .principal
        .unwrap_or(ANONYMOUS_SATELLITE_KEY)
        .to_owned();
    let auth = &fed.upstream.auth;
    if auth.mode == AuthMode::OauthImpersonation
        && let Some(kind) = idp_sessions::subject_token_kind(auth.subject_token)
    {
        key.push_str("#v");
        key.push_str(kind.as_str());
        if let Some(identity) = caller.identity {
            key.push_str("#i");
            key.push_str(&idp_sessions::credential_key_digest(
                identity,
                key_attributes,
            ));
        }
        return key;
    }
    if matches!(
        fed.upstream.auth.mode,
        AuthMode::PassThrough | AuthMode::OauthImpersonation
    ) && let Some(bearer) = caller.bearer
    {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(bearer.as_bytes());
        key.push_str("#b");
        for byte in &digest[..8] {
            use std::fmt::Write;
            let _ = write!(key, "{byte:02x}");
        }
    }
    key
}

/// Why a credential issuer yielded no bearer.
#[derive(Debug)]
enum IssueFailure {
    /// The credential subsystem is not wired.
    NotWired,
    /// The issuer refused or failed.
    Refused(CredentialError),
    /// The issuer answered without a token value.
    NoValue,
}

impl IssueFailure {
    fn into_upstream(self) -> UpstreamError {
        UpstreamError::Connect(self.to_string())
    }

    /// The outcome of presenting a stored sign-in that ended in `self`: the
    /// issuer refused it, or it could not be exchanged now.
    fn subject_token_outcome(&self) -> SubjectTokenOutcome {
        match self {
            Self::Refused(
                CredentialError::Misconfigured { .. } | CredentialError::NotAuthorized { .. },
            )
            | Self::NotWired => SubjectTokenOutcome::Refused,
            Self::Refused(CredentialError::Backend { .. } | CredentialError::Throttled { .. })
            | Self::NoValue => SubjectTokenOutcome::Unavailable,
        }
    }
}

impl std::fmt::Display for IssueFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotWired => {
                f.write_str("oauth credential modes require the credential subsystem (not wired)")
            }
            Self::Refused(error) => write!(f, "credential issue failed: {error}"),
            Self::NoValue => f.write_str("credential issuer returned no token value"),
        }
    }
}

/// What the engine needs to resolve `oauth_client_credentials` bearers
/// through the gateway's credential-issuer subsystem: look up the
/// issuer plugin by id and get-or-issue a cached, auto-refreshed token. The
/// engine never holds raw client secrets — the issuer plugin owns those.
struct FederationCredentials {
    registry: Arc<PluginRegistry>,
    cache: Arc<CredentialCacheKind>,
}

/// Lets the engine push notifications to MCPG's own connected clients when an
/// upstream signals a change: broadcast `*/list_changed` after a refresh.
/// Wired from the runtime (which owns the session + delivery machinery);
/// `None` in unit tests. Best-effort — a publish failure is logged, never
/// fatal.
struct FederationNotifier {
    session_store: Arc<dyn SessionStore>,
    delivery_bus: Arc<dyn DeliveryBus>,
}

impl FederationNotifier {
    /// Broadcast the given `*/list_changed` methods to every session this
    /// replica holds; the listen streams of each pick out what they asked
    /// for (mirrors the config-reload broadcast in `app::mod`).
    async fn broadcast_list_changed(&self, methods: &[&'static str]) {
        let sessions = self.session_store.list_sessions();
        for session in &sessions {
            for method in methods {
                let notification = ListChangedNotification {
                    jsonrpc: JSONRPC_VERSION,
                    method,
                };
                if let Ok(jsonrpc_message) = serde_json::to_value(&notification) {
                    let message = DeliveryMessage {
                        kind: DeliveryKind::Notification,
                        jsonrpc_message,
                    };
                    if let Err(e) = self
                        .delivery_bus
                        .publish(&session.session_id, message)
                        .await
                    {
                        tracing::debug!(
                            session = %session.session_id, %method, error = %e,
                            "federation list_changed publish failed"
                        );
                    }
                }
            }
        }
    }
}

/// One federation's last successful import, cached so a single upstream's
/// `list_changed` (or TTL refresh) re-imports just that federation and
/// republishes the merged overlay — without re-listing every other upstream.
#[derive(Default, Clone)]
struct ImportedParts {
    tools: Vec<FederatedTool>,
    resources: Vec<FederatedResource>,
    resource_templates: Vec<FederatedResourceTemplate>,
    prompts: Vec<FederatedPrompt>,
    events: Vec<FederatedEventType>,
}

impl ImportedParts {
    /// What `fed`'s `import` switches and filters still admit of an import
    /// made under an earlier config.
    fn admitted_by(mut self, fed: &FederationConfig) -> Self {
        if !fed.import.events {
            self.events.clear();
        }
        self.events
            .retain(|event| fed.filter.admits_event(&event.upstream_name));
        if !fed.import.tools {
            self.tools.clear();
        }
        self.tools.retain(|tool| match &tool.route {
            BackendInvocationRoute::Federated { upstream_name, .. } => {
                fed.filter.admits(upstream_name)
            }
            _ => false,
        });
        if !fed.import.resources {
            self.resources.clear();
        }
        if !fed.import.resource_templates {
            self.resource_templates.clear();
        }
        if !fed.import.prompts {
            self.prompts.clear();
        }
        self
    }

    /// Per-kind fingerprints over the client-visible descriptors (routes /
    /// rules are dispatch detail — a change there is not a list change).
    /// Templates fold into the resources fingerprint: both surface under
    /// `notifications/resources/list_changed`.
    fn fingerprints(&self) -> [u64; 3] {
        fn digest(parts: &[impl serde::Serialize]) -> u64 {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            for part in parts {
                serde_json::to_vec(part)
                    .unwrap_or_default()
                    .hash(&mut hasher);
            }
            hasher.finish()
        }
        let tool_descriptors: Vec<_> = self.tools.iter().map(|t| &t.descriptor).collect();
        let resource_descriptors: Vec<_> = self.resources.iter().map(|r| &r.descriptor).collect();
        let template_descriptors: Vec<_> = self
            .resource_templates
            .iter()
            .map(|t| &t.descriptor)
            .collect();
        let prompt_descriptors: Vec<_> = self.prompts.iter().map(|p| &p.descriptor).collect();
        [
            digest(&tool_descriptors),
            digest(&resource_descriptors) ^ digest(&template_descriptors).rotate_left(1),
            digest(&prompt_descriptors),
        ]
    }
}

/// Which capability kinds a re-import actually changed, computed by
/// descriptor fingerprint against the previous import — so `list_changed`
/// broadcasts fire only when the client-visible catalog moved (and a
/// TTL-poll refresh against a push-less upstream synthesizes them).
#[derive(Clone, Copy, Default)]
struct ChangedKinds {
    tools: bool,
    resources: bool,
    prompts: bool,
}

impl ChangedKinds {
    fn from_fingerprints(prior: [u64; 3], new: [u64; 3]) -> Self {
        Self {
            tools: prior[0] != new[0],
            resources: prior[1] != new[1],
            prompts: prior[2] != new[2],
        }
    }

    fn any(self) -> bool {
        self.tools || self.resources || self.prompts
    }

    fn methods(self) -> Vec<&'static str> {
        let mut methods = Vec::new();
        if self.tools {
            methods.push("notifications/tools/list_changed");
        }
        if self.resources {
            methods.push("notifications/resources/list_changed");
        }
        if self.prompts {
            methods.push("notifications/prompts/list_changed");
        }
        methods
    }
}

pub(crate) struct FederationEngine {
    federations: Vec<FederationConfig>,
    /// Shared with `CapabilityRegistry`: the engine `store`s a fresh
    /// overlay after import / refresh; the registry reads it atomically.
    overlay: Arc<ArcSwap<FederatedCatalog>>,
    /// Loop-detection id sent as `Mcpg-Upstream-Via` on every upstream
    /// request.
    gateway_via: String,
    /// Federated-tool governance rules (prefixed tool name → rule),
    /// shared with the `PreDispatchPolicyGate` so synthetic tools enforce
    /// their federation's `minimum_trust` / `required_scopes` / `allow_if`.
    policy: Arc<ArcSwap<FederatedToolPolicies>>,
    /// Per-(caller, federation) upstream connections used for dispatch,
    /// separate from the transient import connections.
    satellites: DashMap<(String, String), Satellite>,
    /// Credential subsystem handle. `Some` in production (wired from the
    /// runtime), `None` in unit tests. Required only by federations using
    /// `oauth_client_credentials`.
    credentials: Option<FederationCredentials>,
    /// The IdP sign-ins the gateway keeps per user, for federations whose
    /// `subject_token` presents one. `None` without interactive sign-in.
    idp_sessions: Option<Arc<dyn IdpSessionSource>>,
    /// Client-notification sink. `Some` in production; `None` in unit tests
    /// (re-import still happens, the client broadcast is just skipped).
    notifier: Option<Arc<FederationNotifier>>,
    /// Per-federation last-import cache (keyed by federation name), so a
    /// single upstream's refresh republishes the overlay without re-listing
    /// the others.
    imported: Mutex<HashMap<String, ImportedParts>>,
    /// Where every republish puts the imported MCP Events types, for the
    /// events core. `None` in unit tests that do not import events.
    event_types: Option<Arc<tokio::sync::watch::Sender<FederatedEvents>>>,
    /// When true, MCPG advertises the SEP-1865
    /// `io.modelcontextprotocol/ui` extension in the client capabilities of
    /// every upstream connection (including the transient import one). A
    /// spec-compliant upstream checks this client capability before
    /// emitting UI-enabled tools, so without it federated servers
    /// withhold their UI tools. Mirrors
    /// `mcp.configurations.apps.federate_upstream`.
    apps_advertise_upstream: bool,
    /// Reverse-federation ingress. `Some` when
    /// `gateway.server.tunnel_federation` is configured; resolves
    /// `tunnel://<name>/<path>` upstreams to the relay's federation ingress.
    tunnel_federation: Option<TunnelFederation>,
}

/// Resolved reverse-federation ingress: the relay federation-ingress base URL
/// (trailing slash trimmed) and the org token presented in `X-MCPG-Tunnel-Token`.
#[derive(Clone)]
pub(crate) struct TunnelFederation {
    pub relay_ingress_url: String,
    pub token: Option<String>,
}

impl TunnelFederation {
    /// Resolve from `gateway.server.tunnel_federation`. The org token falls back
    /// to `MCPG_TUNNEL_TOKEN` (the same token used for egress dial) when the
    /// config leaves `token` unset. Read at boot, before any post-boot env scrub.
    pub(crate) fn from_config(cfg: &crate::config::TunnelFederationConfig) -> Self {
        Self {
            relay_ingress_url: cfg.relay_ingress_url.trim_end_matches('/').to_owned(),
            token: cfg
                .token
                .clone()
                .or_else(|| std::env::var("MCPG_TUNNEL_TOKEN").ok()),
        }
    }
}

impl FederationEngine {
    pub fn new(
        federations: Vec<FederationConfig>,
        overlay: Arc<ArcSwap<FederatedCatalog>>,
        policy: Arc<ArcSwap<FederatedToolPolicies>>,
        gateway_via: impl Into<String>,
    ) -> Self {
        Self {
            federations,
            overlay,
            policy,
            gateway_via: gateway_via.into(),
            satellites: DashMap::new(),
            credentials: None,
            idp_sessions: None,
            notifier: None,
            imported: Mutex::new(HashMap::new()),
            event_types: None,
            apps_advertise_upstream: false,
            tunnel_federation: None,
        }
    }

    /// Publish the imported MCP Events types on `sink` now and at every
    /// republish.
    #[must_use]
    pub fn with_event_types(
        mut self,
        sink: Arc<tokio::sync::watch::Sender<FederatedEvents>>,
    ) -> Self {
        self.event_types = Some(sink);
        let cache = self.imported.lock().expect("imported lock").clone();
        self.publish_event_types(&cache);
        self
    }

    /// Opt into advertising the SEP-1865 `io.modelcontextprotocol/ui`
    /// extension on every upstream connection, so federated servers emit
    /// their UI-enabled tools.
    #[must_use]
    pub fn with_apps_upstream_advertisement(mut self, enabled: bool) -> Self {
        self.apps_advertise_upstream = enabled;
        self
    }

    /// Configure the reverse-federation ingress that resolves
    /// `tunnel://<name>/<path>` upstreams to the relay's federation ingress.
    #[must_use]
    pub fn with_tunnel_federation(mut self, tf: Option<TunnelFederation>) -> Self {
        self.tunnel_federation = tf;
        self
    }

    /// Attach the credential subsystem so `oauth_client_credentials`
    /// federations can resolve upstream bearers via the issuer plugins.
    #[must_use]
    pub fn with_credentials(
        mut self,
        registry: Arc<PluginRegistry>,
        cache: Arc<CredentialCacheKind>,
    ) -> Self {
        self.credentials = Some(FederationCredentials { registry, cache });
        self
    }

    /// Attach the store of the IdP sign-ins the gateway keeps per user, so
    /// `subject_token: idp_refresh_token` and `idp_id_token` federations
    /// can present the caller's.
    #[must_use]
    pub fn with_idp_sessions(mut self, source: Option<Arc<dyn IdpSessionSource>>) -> Self {
        self.idp_sessions = source;
        self
    }

    /// Attach the client-notification sink so upstream-signalled changes can
    /// be forwarded as `*/list_changed` to MCPG's own connected clients.
    #[must_use]
    pub fn with_notifier(
        mut self,
        session_store: Arc<dyn SessionStore>,
        delivery_bus: Arc<dyn DeliveryBus>,
    ) -> Self {
        self.notifier = Some(Arc::new(FederationNotifier {
            session_store,
            delivery_bus,
        }));
        self
    }

    /// Whether any upstream is configured.
    pub fn is_enabled(&self) -> bool {
        !self.federations.is_empty()
    }

    /// Connect to every configured upstream, import its tools, and
    /// publish the merged synthetic-tool set into the overlay.
    ///
    /// A failing upstream is logged and skipped — its capabilities simply
    /// are not registered; other federations and native
    /// bindings are unaffected. Replaces the overlay wholesale, so this
    /// is also the refresh path.
    pub async fn import_all(&self) {
        let mut cache: HashMap<String, ImportedParts> = HashMap::new();
        for fed in &self.federations {
            match self.import_one(fed).await {
                Ok(parts) => {
                    tracing::info!(
                        federation = %fed.name,
                        tools = parts.tools.len(),
                        resources = parts.resources.len(),
                        resource_templates = parts.resource_templates.len(),
                        prompts = parts.prompts.len(),
                        events = parts.events.len(),
                        "federation capabilities imported"
                    );
                    cache.insert(fed.name.clone(), parts);
                }
                Err(e) => {
                    record_import_failure(fed, &e);
                    tracing::error!(
                        federation = %fed.name,
                        error = %e,
                        "federation import failed; its capabilities are not registered"
                    );
                }
            }
        }
        *self.imported.lock().expect("imported lock") = cache;
        self.republish();
    }

    /// Re-import a single federation (on its `list_changed` push or TTL
    /// refresh) and republish the merged overlay, preserving every other
    /// federation's capabilities. Returns which kinds the re-import
    /// changed (fingerprint diff against the prior import) so the caller
    /// can broadcast precise `*/list_changed` notifications; `None` when
    /// the re-import failed (previous import kept).
    async fn reimport_one(&self, fed_name: &str) -> Option<ChangedKinds> {
        let fed = self
            .federations
            .iter()
            .find(|f| f.name == fed_name)
            .cloned()?;
        match self.import_one(&fed).await {
            Ok(parts) => {
                let new_fingerprints = parts.fingerprints();
                let changed = {
                    let mut imported = self.imported.lock().expect("imported lock");
                    let prior_fingerprints = imported
                        .get(fed_name)
                        .map(ImportedParts::fingerprints)
                        .unwrap_or_default();
                    imported.insert(fed_name.to_owned(), parts);
                    ChangedKinds::from_fingerprints(prior_fingerprints, new_fingerprints)
                };
                self.republish();
                Some(changed)
            }
            Err(e) => {
                record_import_failure(&fed, &e);
                tracing::warn!(
                    federation = %fed_name, error = %e,
                    "single-federation re-import failed; keeping previous capabilities"
                );
                None
            }
        }
    }

    /// Rebuild + atomically swap the overlay and governance from the
    /// per-federation import cache. Synchronous (no await) so holding the
    /// cache lock is safe.
    ///
    /// Governance is derived from this engine's federation config on every
    /// publish, never carried from an earlier one, so capabilities imported
    /// under a previous config answer to the config in force.
    fn republish(&self) {
        // Both stores happen under the cache lock. Two refreshes that
        // published outside it could interleave into one's governance beside
        // the other's newer catalog, leaving a new capability with no rule.
        let cache = self.imported.lock().expect("imported lock");
        let mut tools = Vec::new();
        let mut resources = Vec::new();
        let mut resource_templates = Vec::new();
        let mut prompts = Vec::new();
        let mut governance = Vec::with_capacity(self.federations.len());
        for fed in &self.federations {
            if let Some(parts) = cache.get(&fed.name) {
                tools.extend(parts.tools.iter().cloned());
                resources.extend(parts.resources.iter().cloned());
                resource_templates.extend(parts.resource_templates.iter().cloned());
                prompts.extend(parts.prompts.iter().cloned());
            }
            governance.push(federation_governance(fed));
        }
        // Governance first: a capability must never be listed before the
        // rule that guards it is in place. An unchanged rule keeps its
        // version, so the decisions cached under it survive the refresh.
        let next = self.policy.load().republished(governance);
        self.policy.store(Arc::new(next));
        self.overlay.store(Arc::new(FederatedCatalog::from_parts(
            tools,
            resources,
            resource_templates,
            prompts,
        )));
        self.publish_event_types(&cache);
        drop(cache);
    }

    /// Put the imported MCP Events types of `cache` on the event type
    /// sink, when they changed.
    fn publish_event_types(&self, cache: &HashMap<String, ImportedParts>) {
        let Some(sink) = &self.event_types else {
            return;
        };
        let events = crate::runtime::events::catalog::ImportedEvents {
            types: self
                .federations
                .iter()
                .filter_map(|fed| cache.get(&fed.name))
                .flat_map(|parts| parts.events.iter().cloned())
                .collect(),
            pending: self
                .federations
                .iter()
                .any(|fed| fed.import.events && !cache.contains_key(&fed.name)),
        };
        sink.send_if_modified(|current| {
            let changed = **current != events;
            if changed {
                *current = Arc::new(events);
            }
            changed
        });
    }

    async fn import_one(&self, fed: &FederationConfig) -> Result<ImportedParts, UpstreamError> {
        let bearer = self.catalog_bearer(fed).await?;
        let upstream = connect_upstream(self.connect_opts(fed, bearer)?).await?;
        let listed_tools = if fed.import.tools {
            upstream.list_tools().await
        } else {
            Ok(Vec::new())
        };
        let listed_resources = if fed.import.resources {
            upstream.list_resources().await
        } else {
            Ok(Vec::new())
        };
        let listed_templates = if fed.import.resource_templates {
            upstream.list_resource_templates().await
        } else {
            Ok(Vec::new())
        };
        let listed_prompts = if fed.import.prompts {
            upstream.list_prompts().await
        } else {
            Ok(Vec::new())
        };
        let listed_events = if fed.import.events {
            list_upstream_events(fed, upstream.as_ref()).await
        } else {
            Ok(Vec::new())
        };
        // The import session is transient — dispatch uses its own
        // per-client satellites.
        upstream.close().await;

        let tools = listed_tools?
            .into_iter()
            .filter(|t| fed.filter.admits(&t.name))
            .filter(|t| admits_upstream_tool(fed, t, &format!("{}{}", fed.tool_prefix(), t.name)))
            .map(|t| self.to_federated_tool(fed, t))
            .collect();
        let resources = listed_resources?
            .into_iter()
            .map(|r| self.to_federated_resource(fed, r))
            .collect();
        let resource_templates = listed_templates?
            .into_iter()
            .map(|t| self.to_federated_resource_template(fed, t))
            .collect();
        let prompts = listed_prompts?
            .into_iter()
            .map(|p| self.to_federated_prompt(fed, p))
            .collect();
        let events = listed_events?
            .into_iter()
            .filter(|descriptor| fed.filter.admits_event(&descriptor.name))
            .map(|descriptor| FederatedEventType {
                federation: fed.name.clone(),
                name: format!("{}{}", fed.event_prefix(), descriptor.name),
                upstream_name: descriptor.name.clone(),
                descriptor,
                delivery: fed.events.delivery,
                sharing: fed.events.sharing,
                retention: fed.events.retention.clone(),
            })
            .collect();
        Ok(ImportedParts {
            tools,
            resources,
            resource_templates,
            prompts,
            events,
        })
    }

    /// A connection to the upstream of `federation` for reading its MCP
    /// Events. Without `subscriber` it is made with the federation's
    /// catalogue credential: the upstream subscription serves every
    /// downstream subscriber of its arguments, so it is held as the gateway.
    /// With `subscriber`, a verified identity, it is made with that
    /// subscriber's own upstream credential, minted from their stored
    /// sign-in, and serves them alone.
    pub(crate) async fn events_upstream(
        &self,
        federation: &str,
        subscriber: Option<&crate::runtime::RequestIdentity>,
    ) -> Result<Arc<dyn McpUpstream>, UpstreamError> {
        let fed = self
            .federations
            .iter()
            .find(|fed| fed.name == federation)
            .ok_or_else(|| UpstreamError::Connect(format!("no federation `{federation}`")))?;
        let bearer = match subscriber {
            None => self.catalog_bearer(fed).await?,
            Some(identity) => {
                let principal = identity.synthetic_principal_key();
                let caller = FederationCaller {
                    principal: principal.as_deref(),
                    identity: Some(identity),
                    ..FederationCaller::default()
                };
                self.bearer_for(fed, caller).await?
            }
        };
        connect_upstream(self.connect_opts(fed, bearer)?).await
    }

    /// Whether `source` should have `resources/updated` synthesized by
    /// polling (the watch engine asks on the first downstream subscribe).
    /// `Some(interval_ms)` = poll at that cadence; `None` = don't. An
    /// upstream's listen stream carries only `*/list_changed`, so a
    /// federated resource's updates come from polling it.
    pub(crate) fn synthesized_poll_interval_ms(&self, source: &str) -> Option<u64> {
        let fed = self.federations.iter().find(|f| f.name == source)?;
        match fed.synthesize.resources_updated {
            SynthesizeMode::Poll => Some(fed.synthesize.poll_interval_ms),
            SynthesizeMode::Off => None,
        }
    }

    fn connect_opts(
        &self,
        fed: &FederationConfig,
        bearer_token: Option<String>,
    ) -> Result<UpstreamConnectOptions, UpstreamError> {
        // MCPG answers no server-to-client request for an upstream, so it
        // advertises no client capability but extensions: MCP Apps
        // (SEP-1865), which makes the upstream emit its UI-enabled tools
        // (the import connection carries it too, since that is when tools
        // are listed), and the authorization extension its credential mode
        // uses.
        let mut client_capabilities = serde_json::Map::new();
        let mut extensions = serde_json::Map::new();
        if self.apps_advertise_upstream {
            extensions.insert(
                crate::protocol::shared::apps::EXTENSION_ID.to_owned(),
                crate::protocol::shared::apps::capability_value(&[]),
            );
        }
        if let Some(extension) = auth_extension(&fed.upstream.auth) {
            extensions.insert(extension.to_owned(), json!({}));
        }
        if !extensions.is_empty() {
            client_capabilities.insert("extensions".to_owned(), Value::Object(extensions));
        }
        let (url, tunnel_token) = self.resolve_upstream_url(fed)?;
        Ok(UpstreamConnectOptions {
            url,
            tunnel_token,
            bearer_token,
            allow_private: fed.upstream.upstream_safety.allow_private_backends,
            max_response_bytes: fed.response.max_response_bytes,
            timeout: IMPORT_TIMEOUT,
            gateway_via: self.gateway_via.clone(),
            client_capabilities: Value::Object(client_capabilities),
            discover: true,
            transport: fed.upstream.transport,
            headers: fed.upstream.headers.clone(),
            command: fed.upstream.command.clone(),
            args: fed.upstream.args.clone(),
            env: fed.upstream.env.clone(),
            tap: None,
            capture_stdio_stderr: false,
            signer: None,
        })
    }

    /// Resolve a federation upstream URL to the effective `(url, tunnel_token)`.
    /// A direct `http(s)`/`stdio` upstream passes through unchanged with no
    /// tunnel token. A `tunnel://<name>/<path>` reverse-federation
    /// upstream rewrites to `<relay_ingress>/federate/<name>/<path>` and
    /// carries the org token: the relay resolves the token to an org, enforces
    /// same-org isolation, strips the token, and forwards the rest onto the
    /// named tunnel. Fails closed if `tunnel://` is used without a configured
    /// `tunnel_federation` ingress (a boot-time cross-check also catches this).
    fn resolve_upstream_url(
        &self,
        fed: &FederationConfig,
    ) -> Result<(String, Option<String>), UpstreamError> {
        let Some(rest) = fed.upstream.url.strip_prefix("tunnel://") else {
            return Ok((fed.upstream.url.clone(), None));
        };
        let tf = self.tunnel_federation.as_ref().ok_or_else(|| {
            UpstreamError::Connect(
                "tunnel:// upstream requires gateway.server.tunnel_federation (relay ingress)"
                    .to_owned(),
            )
        })?;
        let (name, path) = match rest.split_once('/') {
            Some((n, p)) => (n, p),
            None => (rest, ""),
        };
        if name.is_empty() {
            return Err(UpstreamError::Connect(
                "tunnel:// upstream needs a name: tunnel://<name>/<path>".to_owned(),
            ));
        }
        let base = tf.relay_ingress_url.trim_end_matches('/');
        let url = if path.is_empty() {
            format!("{base}/federate/{name}")
        } else {
            format!("{base}/federate/{name}/{path}")
        };
        Ok((url, tf.token.clone()))
    }

    /// Bearer credential for a dispatch session (tool call, resource
    /// read, prompt fetch) on behalf of `caller`. Never consults
    /// `auth.import`.
    async fn bearer_for(
        &self,
        fed: &FederationConfig,
        caller: FederationCaller<'_>,
    ) -> Result<Option<String>, UpstreamError> {
        self.bearer_for_auth(fed, &fed.upstream.auth, caller).await
    }

    /// Bearer credential for the sessions that have no caller: import,
    /// re-import and the notification listener. `auth.import` wins when
    /// set; otherwise the outer mode resolves without a caller, which is
    /// anonymous for `pass_through` and `oauth_impersonation`.
    async fn catalog_bearer(
        &self,
        fed: &FederationConfig,
    ) -> Result<Option<String>, UpstreamError> {
        match fed.upstream.auth.import.as_deref() {
            Some(import) if import.mode.authenticates_without_caller() => {
                self.bearer_for_auth(fed, import, FederationCaller::default())
                    .await
            }
            Some(_) => Err(UpstreamError::Connect(
                "auth.import supports only service_token and oauth_client_credentials".into(),
            )),
            None => self.bearer_for(fed, FederationCaller::default()).await,
        }
    }

    /// Bearer credential one `auth` block yields. `service_token` uses
    /// the static token; `pass_through` forwards the inbound caller's
    /// bearer; `oauth_client_credentials` mints a machine token via the
    /// credential-issuer subsystem (cached + auto-refreshed), for the
    /// upstream's canonical URI as RFC 8707 `resource` unless
    /// `credential_config` names one; `oauth_impersonation` exchanges the caller's bearer for an upstream
    /// token via the same subsystem (the caller bearer is the RFC 8693
    /// subject token), or, per `subject_token`, the caller's stored IdP
    /// sign-in. The two caller-derived modes yield no bearer when there
    /// is no caller, and refuse a caller whose bearer this gateway minted
    /// unless the stored sign-in is exchanged instead; `none` => no auth.
    async fn bearer_for_auth(
        &self,
        fed: &FederationConfig,
        auth: &AuthConfig,
        caller: FederationCaller<'_>,
    ) -> Result<Option<String>, UpstreamError> {
        let federation = fed.name.as_str();
        match auth.mode {
            AuthMode::ServiceToken => Ok(auth.token.clone()),
            AuthMode::PassThrough => {
                refuse_gateway_minted(auth.mode, &caller)?;
                Ok(caller.bearer.map(str::to_owned))
            }
            AuthMode::OauthClientCredentials => self
                .resolve_oauth_credential(
                    auth,
                    machine_identity(),
                    canonical_resource(&fed.upstream.url).as_deref(),
                )
                .await
                .map(Some),
            AuthMode::OauthImpersonation => {
                if let Some(kind) = idp_sessions::subject_token_kind(auth.subject_token) {
                    return self.vault_bearer(federation, auth, caller, kind).await;
                }
                refuse_gateway_minted(auth.mode, &caller)?;
                match caller.bearer {
                    // Exchange the caller's bearer (the subject token) under
                    // the caller's resolved identity — issuer plugins gate on
                    // its trust level and the credential cache keys on its
                    // subject/scopes.
                    Some(bearer) => self
                        .resolve_oauth_credential(
                            auth,
                            impersonation_identity(caller.identity, bearer),
                            None,
                        )
                        .await
                        .map(Some),
                    None => Ok(None),
                }
            }
            AuthMode::None => Ok(None),
        }
    }

    /// The upstream bearer the credential issuer of `auth` mints from the
    /// caller's stored IdP sign-in of `kind`. Sessions without a caller
    /// connect anonymously, as with the caller's own bearer. A caller with
    /// no usable stored sign-in is refused before any request, and so is a
    /// caller that is not verified: only the principal of a verified caller
    /// names whose sign-in to read.
    async fn vault_bearer(
        &self,
        federation: &str,
        auth: &AuthConfig,
        caller: FederationCaller<'_>,
        kind: crate::runtime::authorization_server::vault::SubjectTokenKind,
    ) -> Result<Option<String>, UpstreamError> {
        use crate::runtime::authorization_server::vault::IdpSubjectToken;
        let mode = auth.subject_token;
        let Some(identity) = caller.identity else {
            if caller.bearer.is_none() {
                return Ok(None);
            }
            idp_sessions::count(mode, SubjectTokenOutcome::Refused);
            return Err(UpstreamError::Connect(format!(
                "federation `{federation}` presents the caller's stored enterprise sign-in \
                 (`subject_token: {}`), which needs a resolved caller identity",
                mode.as_str()
            )));
        };
        let principal = match identity {
            crate::runtime::RequestIdentity::Verified { .. } => identity.synthetic_principal_key(),
            _ => None,
        };
        let Some(principal) = principal else {
            let reason = "the caller is not verified";
            idp_sessions::count(mode, SubjectTokenOutcome::Refused);
            self.audit_subject_token(
                federation,
                mode,
                SubjectTokenOutcome::Refused,
                reason,
                caller,
            )
            .await;
            return Err(UpstreamError::Connect(format!(
                "federation `{federation}` presents the caller's stored enterprise sign-in \
                 (`subject_token: {}`), which only a verified caller has, and {reason}",
                mode.as_str()
            )));
        };
        let Some(source) = self.idp_sessions.as_deref() else {
            idp_sessions::count(mode, SubjectTokenOutcome::Refused);
            return Err(UpstreamError::Connect(format!(
                "federation `{federation}` presents the caller's stored enterprise sign-in \
                 (`subject_token: {}`), but this gateway keeps none: configure interactive \
                 sign-in with a governance.access.authorization_server.trusted_idps[].login block",
                mode.as_str()
            )));
        };
        let (issuer, target) = match self.vault_issuer(federation, auth) {
            Ok(found) => found,
            Err((reason, error)) => {
                idp_sessions::count(mode, SubjectTokenOutcome::Refused);
                self.audit_subject_token(
                    federation,
                    mode,
                    SubjectTokenOutcome::Refused,
                    &reason,
                    caller,
                )
                .await;
                return Err(error);
            }
        };
        let (outcome, reason, message) = match source.subject_token(&principal, kind).await {
            IdpSubjectToken::Linked(token) => {
                let identity = idp_sessions::vault_identity(identity, &token);
                match self
                    .issue_oauth_credential(auth, &issuer, target, identity, None)
                    .await
                {
                    Ok(bearer) => {
                        idp_sessions::count(mode, SubjectTokenOutcome::Used);
                        return Ok(Some(bearer));
                    }
                    Err(failure) => {
                        let reason = failure.to_string();
                        (
                            failure.subject_token_outcome(),
                            reason.clone(),
                            format!("federation `{federation}`: {reason}"),
                        )
                    }
                }
            }
            IdpSubjectToken::NoLogin => {
                let reason = "no trusted IdP of the authorization server has a login block";
                (
                    SubjectTokenOutcome::Refused,
                    reason.to_owned(),
                    format!(
                        "federation `{federation}` presents the caller's stored enterprise \
                         sign-in, but {reason}"
                    ),
                )
            }
            IdpSubjectToken::NotLinked { reason, events } => {
                self.audit_grant_events(&events, caller.request_id).await;
                let ended = !events.is_empty();
                if let Some(slot) = caller.connect_link {
                    idp_sessions::offer_link(
                        federation,
                        source,
                        identity,
                        &principal,
                        slot,
                        caller.session_id,
                    )
                    .await;
                }
                (
                    SubjectTokenOutcome::NotLinked,
                    reason.to_owned(),
                    idp_sessions::not_linked_message(federation, source, identity, ended),
                )
            }
            IdpSubjectToken::Unusable { reason } => (
                SubjectTokenOutcome::Refused,
                reason.to_owned(),
                format!("federation `{federation}`: {reason}"),
            ),
            IdpSubjectToken::Unavailable { reason } => (
                SubjectTokenOutcome::Unavailable,
                reason.clone(),
                format!(
                    "federation `{federation}`: the caller's stored enterprise sign-in cannot be \
                     read now, retry shortly: {reason}"
                ),
            ),
        };
        idp_sessions::count(mode, outcome);
        self.audit_subject_token(federation, mode, outcome, &reason, caller)
            .await;
        Err(match outcome {
            SubjectTokenOutcome::NotLinked => UpstreamError::NotLinked { message },
            _ => UpstreamError::Connect(message),
        })
    }

    /// The credential issuer of `auth` and its target, when it may be handed
    /// a stored sign-in: one of [`IDP_VAULT_ISSUERS`], which exchange it only
    /// at the token endpoint that issued it. Else why not, for the audit
    /// record, and the error.
    ///
    /// [`IDP_VAULT_ISSUERS`]: crate::config::interactive_login::IDP_VAULT_ISSUERS
    fn vault_issuer<'a>(
        &self,
        federation: &str,
        auth: &'a AuthConfig,
    ) -> Result<(Arc<dyn CredentialIssuer>, &'a str), (String, UpstreamError)> {
        use crate::config::interactive_login::IDP_VAULT_ISSUERS;
        let (issuer, target) = self.oauth_issuer(auth).map_err(|error| {
            let reason = match error {
                UpstreamError::Connect(ref reason) => reason.clone(),
                _ => "the credential issuer cannot be resolved".to_owned(),
            };
            (reason, error)
        })?;
        let manifest = issuer.manifest().id.as_str();
        if IDP_VAULT_ISSUERS.contains(&manifest) {
            return Ok((issuer, target));
        }
        let reason = format!(
            "credential issuer `{manifest}` may not be handed a stored sign-in: only {} send it \
             solely to the token endpoint that issued it",
            IDP_VAULT_ISSUERS.join(" and ")
        );
        let error = UpstreamError::Connect(format!(
            "federation `{federation}` presents the caller's stored enterprise sign-in \
             (`subject_token: {}`), but {reason}",
            auth.subject_token.as_str()
        ));
        Err((reason, error))
    }

    /// Record that `federation` could not present the stored sign-in of
    /// `caller`. Without the credential subsystem there is no audit sink.
    async fn audit_subject_token(
        &self,
        federation: &str,
        mode: SubjectToken,
        outcome: SubjectTokenOutcome,
        reason: &str,
        caller: FederationCaller<'_>,
    ) {
        let Some(creds) = self.credentials.as_ref() else {
            return;
        };
        let actor = caller
            .identity
            .map(crate::runtime::plugin_identity_from_request_identity)
            .unwrap_or_else(machine_identity);
        let event =
            idp_sessions::audit_event(federation, mode, outcome, reason, actor, caller.request_id);
        let _ = creds.registry.emit_audit_event(&event).await;
    }

    /// Record what reading a stored sign-in did to the user's grants: the
    /// IdP ended the sign-in, so it and the user's grants are gone.
    async fn audit_grant_events(
        &self,
        events: &[crate::runtime::authorization_server::grants::GrantEvent],
        request_id: Option<&str>,
    ) {
        let Some(creds) = self.credentials.as_ref() else {
            return;
        };
        for event in events {
            let mut audit = event.event(request_id.unwrap_or_default());
            audit.request_id = request_id.map(str::to_owned);
            let _ = creds.registry.emit_audit_event(&audit).await;
        }
    }

    /// Resolve an OAuth bearer through the credential-issuer
    /// subsystem. `auth.credential` is a standard
    /// `cred://<plugin_id>/<target>` URI; we look up the issuer plugin and
    /// `get_or_issue` (host-cached per identity). `identity` is the fixed
    /// machine identity for `oauth_client_credentials` (one shared token per
    /// `(plugin_id, target)`) or the per-caller identity carrying the subject
    /// token for `oauth_impersonation` (token exchange, cached per caller).
    /// Secrets / subject tokens stay inside the issuer plugin.
    /// `default_resource` is the per-call `resource` when
    /// `auth.credential_config` names none.
    async fn resolve_oauth_credential(
        &self,
        auth: &AuthConfig,
        identity: PluginIdentity,
        default_resource: Option<&str>,
    ) -> Result<String, UpstreamError> {
        let (issuer, target) = self.oauth_issuer(auth)?;
        self.issue_oauth_credential(auth, &issuer, target, identity, default_resource)
            .await
            .map_err(IssueFailure::into_upstream)
    }

    /// The credential issuer `auth.credential` names
    /// (`cred://<plugin_id>/<target>`), and the target.
    fn oauth_issuer<'a>(
        &self,
        auth: &'a AuthConfig,
    ) -> Result<(Arc<dyn CredentialIssuer>, &'a str), UpstreamError> {
        let creds = self.credentials.as_ref().ok_or_else(|| {
            UpstreamError::Connect(
                "oauth credential modes require the credential subsystem (not wired)".into(),
            )
        })?;
        let uri = auth.credential.as_deref().ok_or_else(|| {
            UpstreamError::Connect(
                "oauth credential modes require auth.credential (a cred:// URI)".into(),
            )
        })?;
        let (plugin_id, target) = uri
            .strip_prefix("cred://")
            .and_then(|rest| rest.split_once('/'))
            .ok_or_else(|| {
                UpstreamError::Connect(format!(
                    "auth.credential {uri:?} must be cred://<plugin_id>/<target>"
                ))
            })?;
        let issuer = creds.registry.credential_issuer(plugin_id).ok_or_else(|| {
            UpstreamError::Connect(format!("no credential_issuer plugin id={plugin_id:?}"))
        })?;
        Ok((issuer, target))
    }

    /// The bearer `issuer` mints for `identity` and `target`, through the
    /// host credential cache.
    async fn issue_oauth_credential(
        &self,
        auth: &AuthConfig,
        issuer: &Arc<dyn CredentialIssuer>,
        target: &str,
        identity: PluginIdentity,
        default_resource: Option<&str>,
    ) -> Result<String, IssueFailure> {
        let creds = self.credentials.as_ref().ok_or(IssueFailure::NotWired)?;
        // Per-call issuer config from the federation (registry OAuth
        // discovery / operator overrides for template issuers).
        let call_config = call_config(auth.credential_config.as_ref(), default_resource);
        let issued = creds
            .cache
            .get_or_issue(issuer, &identity, target, &call_config)
            .await
            .map_err(IssueFailure::Refused)?;
        issued.value.ok_or(IssueFailure::NoValue)
    }

    /// Dispatch a federated tool call: get-or-create the caller's satellite
    /// for `(caller, source)` and forward the call. The caller's progress
    /// token travels upstream as `_meta.progressToken`, so the upstream
    /// reports progress under it.
    pub async fn call_tool(
        &self,
        source: &str,
        upstream_name: &str,
        args: Option<&Value>,
        caller: FederationCaller<'_>,
        progress_token: Option<&Value>,
    ) -> Result<Value, UpstreamError> {
        let satellite = self.get_or_connect_satellite(source, caller).await?;
        self.dispatch_tool_call(
            &satellite,
            source,
            upstream_name,
            args,
            progress_token,
            None,
            None,
        )
        .await
        .map(|answer| answer.unwrap_or(Value::Null))
    }

    /// [`Self::call_tool`] that `cancel` ends. A cancel before the call goes
    /// out sends nothing; a cancel while it runs stops the wait and tells
    /// the upstream as its transport cancels a request. `Ok(None)` is a
    /// cancelled call. With no `cancel`, the call runs to its end. `meta`
    /// holds request-scoped `params._meta` entries, the caller's trace
    /// context (SEP-414) among them.
    #[allow(clippy::too_many_arguments)]
    pub async fn call_tool_cancellable(
        &self,
        source: &str,
        upstream_name: &str,
        args: Option<&Value>,
        caller: FederationCaller<'_>,
        progress_token: Option<&Value>,
        meta: Option<&Value>,
        cancel: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<Option<Value>, UpstreamError> {
        if cancel.is_some_and(tokio_util::sync::CancellationToken::is_cancelled) {
            return Ok(None);
        }
        let satellite = self.get_or_connect_satellite(source, caller).await?;
        self.dispatch_tool_call(
            &satellite,
            source,
            upstream_name,
            args,
            progress_token,
            meta,
            cancel,
        )
        .await
    }

    /// One `tools/call` on `satellite`. The upstream tool's declared
    /// `inputSchema` drives the SEP-2243 `Mcp-Param-{Name}` promotion; a
    /// `HeaderMismatch` refusal lists the upstream's tools again and retries
    /// once with the headers the current `inputSchema` calls for.
    #[allow(clippy::too_many_arguments)]
    async fn dispatch_tool_call(
        &self,
        satellite: &Arc<dyn McpUpstream>,
        source: &str,
        upstream_name: &str,
        args: Option<&Value>,
        progress_token: Option<&Value>,
        meta: Option<&Value>,
        cancel: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<Option<Value>, UpstreamError> {
        let send = move |input_schema: Option<Value>| async move {
            let options = ToolCallOptions {
                input_schema: input_schema.as_ref(),
                progress_token,
                meta,
                ..ToolCallOptions::default()
            };
            match cancel {
                Some(cancel) => {
                    satellite
                        .call_tool_cancellable(
                            upstream_name,
                            args,
                            &options,
                            Box::pin(cancel.cancelled()),
                        )
                        .await
                }
                None => satellite
                    .call_tool_with(upstream_name, args, &options)
                    .await
                    .map(Some),
            }
        };
        match send(self.upstream_input_schema(source, upstream_name)).await {
            Err(error)
                if error.jsonrpc_code()
                    == Some(i64::from(crate::protocol::HEADER_MISMATCH_CODE)) =>
            {
                match relisted_input_schema(satellite.as_ref(), upstream_name).await {
                    Some(schema) => send(Some(schema)).await,
                    None => Err(error),
                }
            }
            other => other,
        }
    }

    /// The declared `inputSchema` of a federated tool, looked up from the
    /// last successful import of its owning federation (keyed by `source`
    /// → `upstream_name`). `None` when the federation/tool is unknown
    /// (e.g. before the first import). Used only to promote SEP-2243
    /// `Mcp-Param-{Name}` headers.
    fn upstream_input_schema(&self, source: &str, upstream_name: &str) -> Option<Value> {
        let imported = self.imported.lock().ok()?;
        let parts = imported.get(source)?;
        parts.tools.iter().find_map(|t| match &t.route {
            BackendInvocationRoute::Federated {
                source: s,
                upstream_name: u,
            } if s == source && u == upstream_name => Some(t.descriptor.input_schema.clone()),
            _ => None,
        })
    }

    /// Dispatch a federated resource read. Returns the upstream
    /// `resources/read` result.
    pub async fn read_resource(
        &self,
        source: &str,
        upstream_uri: &str,
        caller: FederationCaller<'_>,
    ) -> Result<Value, UpstreamError> {
        let satellite = self.get_or_connect_satellite(source, caller).await?;
        satellite.read_resource(upstream_uri).await
    }

    /// Dispatch a federated prompt fetch. Returns the upstream `prompts/get`
    /// result.
    pub async fn get_prompt(
        &self,
        source: &str,
        upstream_name: &str,
        args: Option<&Value>,
        caller: FederationCaller<'_>,
    ) -> Result<Value, UpstreamError> {
        let satellite = self.get_or_connect_satellite(source, caller).await?;
        satellite.get_prompt(upstream_name, args).await
    }

    async fn get_or_connect_satellite(
        &self,
        source: &str,
        caller: FederationCaller<'_>,
    ) -> Result<Arc<dyn McpUpstream>, UpstreamError> {
        let fed = self
            .federations
            .iter()
            .find(|f| f.name == source)
            .ok_or_else(|| UpstreamError::Connect(format!("unknown federation '{source}'")))?;
        let key_attributes = self
            .credentials
            .as_ref()
            .map_or(&[][..], |creds| creds.cache.local().key_attributes());
        let key = (
            satellite_caller_key(fed, &caller, key_attributes),
            source.to_owned(),
        );
        // Resolve the bearer on every dispatch (cheap: a static clone,
        // the caller's own token, or a credential-cache lookup) so a
        // rotated credential replaces the satellite instead of riding
        // the connect-time token to an upstream 401.
        let bearer = self.bearer_for(fed, caller).await?;
        if let Some(entry) = self.satellites.get(&key)
            && entry.bearer == bearer
        {
            entry.touch();
            return Ok(Arc::clone(&entry.upstream));
        }
        // A satellite reads no upstream capabilities, so it skips
        // `server/discover`; its first call fails if the upstream does not
        // serve this revision.
        let mut opts = self.connect_opts(fed, bearer.clone())?;
        opts.discover = false;
        let upstream = connect_upstream(opts).await?;
        // Check-then-insert can race two concurrent first calls; the
        // loser's session is dropped and idle-reaped upstream — bounded
        // and acceptable. A displaced STALE-bearer satellite is torn down
        // deliberately (in-flight calls on the rotated-out token fail
        // with it).
        if let Some(prev) = self
            .satellites
            .insert(key, Satellite::new(Arc::clone(&upstream), bearer.clone()))
            && prev.bearer != bearer
        {
            prev.upstream.close().await;
        }
        Ok(upstream)
    }

    /// Close + drop satellites idle longer than `idle`. Driven by a
    /// background sweeper wired at boot.
    pub async fn sweep_idle(&self, idle: Duration) {
        let now = Instant::now();
        let stale: Vec<(String, String)> = self
            .satellites
            .iter()
            .filter(|e| {
                now.duration_since(*e.value().last_used.lock().expect("last_used lock")) > idle
            })
            .map(|e| e.key().clone())
            .collect();
        for key in stale {
            if let Some((_, satellite)) = self.satellites.remove(&key) {
                satellite.upstream.close().await;
            }
        }
    }

    /// Adopt still-valid satellites from a `prior` engine across a config
    /// reload: keep a `(caller, federation)` upstream session only when that
    /// federation's config is byte-identical in both engines (so its URL /
    /// auth / safety are unchanged). Satellites for added, removed, or changed
    /// federations are left behind and re-established lazily — carrying one
    /// with stale auth or a stale target would be a correctness/security bug.
    /// Best-effort: a satellite created on `prior` during the reload window may
    /// be missed and simply re-established on the next call.
    pub(crate) fn adopt_satellites(&self, prior: &FederationEngine) {
        let unchanged = |fed_name: &String| {
            matches!(
                (
                    prior.federations.iter().find(|f| &f.name == fed_name),
                    self.federations.iter().find(|f| &f.name == fed_name),
                ),
                (Some(old), Some(new)) if old == new
            )
        };
        let mut carried = 0usize;
        for entry in prior.satellites.iter() {
            let (_caller, fed_name) = entry.key();
            if unchanged(fed_name) {
                self.satellites.insert(
                    entry.key().clone(),
                    Satellite::new(
                        Arc::clone(&entry.value().upstream),
                        entry.value().bearer.clone(),
                    ),
                );
                carried += 1;
            }
        }
        if carried > 0 {
            tracing::debug!(carried, "carried federated satellites across reload");
        }
    }

    /// Carry the prior engine's per-federation import cache across a reload.
    ///
    /// [`Self::republish`] rebuilds the whole overlay from this cache, so a
    /// fresh engine that starts empty would publish an empty catalog the
    /// first time a TTL refresh or an upstream `list_changed` for ONE
    /// federation republishes, wiping every other federation's capabilities.
    ///
    /// Scoped to federations this engine still declares: a removed one must
    /// not be resurrected. Entries for changed federations are carried so
    /// clients keep seeing them, and the re-import that a config change
    /// triggers refreshes them.
    ///
    /// Publishes at once, so the carried capabilities answer to this
    /// engine's config from the first request: a reload that tightens a
    /// federation's floor, scopes or `allow_if`, excludes a tool or turns an
    /// import off applies before its re-import completes, not after.
    pub(crate) fn adopt_imported(&self, prior: &FederationEngine) {
        let carried: Vec<(String, ImportedParts)> = match prior.imported.lock() {
            Ok(prior_cache) => self
                .federations
                .iter()
                .filter_map(|fed| {
                    let parts = prior_cache.get(&fed.name)?.clone();
                    Some((fed.name.clone(), parts.admitted_by(fed)))
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        if !carried.is_empty() {
            tracing::debug!(
                carried = carried.len(),
                "carried federated import cache across reload"
            );
        }
        if let Ok(mut cache) = self.imported.lock() {
            cache.extend(carried);
        }
        self.republish();
    }

    /// Spawn one persistent notification-listener task per federation. Each
    /// holds a `subscriptions/listen` stream on the upstream and, on a
    /// `*/list_changed` push, refreshes the overlay and forwards the change to
    /// MCPG's own clients. Tasks hold a `Weak` so they exit when the engine is
    /// dropped (e.g. replaced on a config reload), like the idle sweeper.
    pub fn spawn_listeners(self: &Arc<Self>) {
        for fed in &self.federations {
            // A stdio upstream holds no listen stream (its one pipe serves
            // every call), so it has no listener. TTL refresh (below) still
            // applies.
            if matches!(
                fed.upstream.transport,
                crate::config::UpstreamTransport::Stdio
            ) {
                continue;
            }
            let weak = Arc::downgrade(self);
            let name = fed.name.clone();
            tokio::spawn(async move { Self::run_listener(weak, name).await });
        }
    }

    /// Spawn one TTL poll-refresh task per federation: a
    /// fallback that re-imports `cache.capability_ttl_secs` apart even when the
    /// upstream never pushes `list_changed` (e.g. a stdio upstream).
    /// A refresh whose fingerprint diff shows the catalog moved broadcasts
    /// the changed `*/list_changed` kinds to connected clients — for a
    /// push-less upstream this poll IS the `list_changed` source.
    /// `Weak`-held, so it exits when the engine is dropped.
    pub fn spawn_refreshers(self: &Arc<Self>) {
        for fed in &self.federations {
            let secs = fed.cache.capability_ttl_secs;
            if secs == 0 {
                continue;
            }
            let weak = Arc::downgrade(self);
            let name = fed.name.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(secs));
                tick.tick().await; // consume the immediate first tick
                loop {
                    tick.tick().await;
                    match weak.upgrade() {
                        Some(engine) => {
                            if let Some(changed) = engine.reimport_one(&name).await
                                && changed.any()
                                && let Some(notifier) = &engine.notifier
                            {
                                notifier.broadcast_list_changed(&changed.methods()).await;
                            }
                        }
                        None => return,
                    }
                }
            });
        }
    }

    /// Reconnecting listen loop for one federation. Backs off (capped) when
    /// the stream ends or the upstream refuses it, and exits once the engine
    /// is gone.
    async fn run_listener(weak: Weak<Self>, fed_name: String) {
        const MAX_BACKOFF: Duration = Duration::from_secs(60);
        let mut backoff = Duration::from_secs(1);
        loop {
            let Some(engine) = weak.upgrade() else { return };
            let Some(fed) = engine
                .federations
                .iter()
                .find(|f| f.name == fed_name)
                .cloned()
            else {
                return;
            };
            match engine.listen_once(&fed).await {
                Ok(()) => backoff = Duration::from_secs(1),
                Err(e) => tracing::debug!(
                    federation = %fed_name, error = %e,
                    "federation notification stream ended; will reconnect"
                ),
            }
            drop(engine); // don't hold the Arc across the sleep
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Open one `subscriptions/listen` stream on the upstream for its catalog
    /// changes, and its event-type changes when this federation imports MCP
    /// Events, and process pushes until it ends.
    async fn listen_once(&self, fed: &FederationConfig) -> Result<(), UpstreamError> {
        use futures::StreamExt;
        let bearer = self.catalog_bearer(fed).await?;
        let upstream = connect_upstream(self.connect_opts(fed, bearer)?).await?;
        let spec = SubscriptionSpec {
            events_list_changed: fed.import.events
                && advertises_events(upstream.server_capabilities()) != Some(false),
            ..SubscriptionSpec::all_list_changed()
        };
        // The trait returns a boxed (Unpin) stream, so no `pin_mut!` needed.
        let mut stream = upstream.open_subscriptions(&spec).await?;
        while let Some(notif) = stream.next().await {
            self.handle_notification(fed, &notif).await;
        }
        upstream.close().await;
        Ok(())
    }

    /// React to one upstream notification. `*/list_changed` refreshes the
    /// overlay (re-import) and forwards the same kind to MCPG's clients;
    /// the events core announces a change of the event types itself. Other
    /// methods are ignored.
    async fn handle_notification(&self, fed: &FederationConfig, notif: &Value) {
        let Some(method) = notif.get("method").and_then(Value::as_str) else {
            return;
        };
        let is_list_changed = matches!(
            method,
            "notifications/tools/list_changed"
                | "notifications/resources/list_changed"
                | "notifications/prompts/list_changed"
        ) || method
            == mcpg_mcp_wire::v_2026_07_28::extensions::events::wire::METHOD_NOTIFICATIONS_LIST_CHANGED;
        if is_list_changed {
            tracing::info!(
                federation = %fed.name, %method,
                "upstream signalled list_changed; refreshing federated capabilities"
            );
            // Re-import just this federation (not every upstream) and
            // republish; broadcast only the kinds whose client-visible
            // catalog actually moved (an upstream churn our filters
            // exclude wakes nobody).
            if let Some(changed) = self.reimport_one(&fed.name).await
                && changed.any()
                && let Some(notifier) = &self.notifier
            {
                notifier.broadcast_list_changed(&changed.methods()).await;
            }
        }
    }

    /// Map an upstream tool to a synthetic gateway tool: prefix the name,
    /// tag the source in `_meta`, and route it back to the upstream.
    fn to_federated_tool(&self, fed: &FederationConfig, tool: UpstreamTool) -> FederatedTool {
        let name = format!("{}{}", fed.tool_prefix(), tool.name);
        // Preserve the upstream tool's `_meta` (notably SEP-1865
        // `_meta.ui`) and tag the source. Then rewrite any
        // `_meta.ui.resourceUri` through the same URI mapping the
        // federated resources use, so a UI tool still points at the
        // `ui://` resource MCPG re-serves.
        let mut meta = merge_source_tag(tool.meta, &fed.name);
        crate::protocol::shared::apps::rewrite_tool_resource_uri(&mut meta, |uri| {
            Some(federated_resource_uri(fed, uri))
        });
        FederatedTool {
            descriptor: ToolDescriptor {
                name,
                title: tool.title,
                description: tool.description.unwrap_or_default(),
                input_schema: tool
                    .input_schema
                    .unwrap_or_else(|| json!({ "type": "object" })),
                output_schema: tool.output_schema,
                annotations: federated_annotations(tool.annotations),
                execution: None,
                icons: federated_icons(tool.icons),
                meta: Some(meta),
            },
            route: BackendInvocationRoute::Federated {
                source: fed.name.clone(),
                upstream_name: tool.name,
            },
        }
    }

    /// Map an upstream resource to a synthetic gateway resource: prefix
    /// the URI, tag the source, and route reads back to the upstream.
    fn to_federated_resource(
        &self,
        fed: &FederationConfig,
        resource: UpstreamResource,
    ) -> FederatedResource {
        let uri = federated_resource_uri(fed, &resource.uri);
        FederatedResource {
            descriptor: ResourceDescriptor {
                uri: uri.clone(),
                name: resource.name,
                title: resource.title,
                description: resource.description,
                mime_type: resource.mime_type,
                size: None,
                icons: federated_icons(resource.icons),
                annotations: federated_annotations(resource.annotations),
                // Preserve upstream `_meta` (notably SEP-1865
                // `_meta.ui` carrying csp/permissions/domain) + tag
                // the source. Operator CSP/permission policy is applied
                // later, on egress.
                meta: Some(merge_source_tag(resource.meta, &fed.name)),
            },
            route: ResourceRoute::Federated {
                source: fed.name.clone(),
                upstream_uri: resource.uri,
                listed_as: uri,
            },
        }
    }

    /// Map an upstream resource *template* to a synthetic gateway template:
    /// prefix the `uriTemplate`, tag the source, and carry the prefix so a
    /// matched concrete URI can be de-prefixed back to the upstream URI at
    /// read time (read dispatch reuses [`ResourceRoute::Federated`]).
    fn to_federated_resource_template(
        &self,
        fed: &FederationConfig,
        tmpl: UpstreamResourceTemplate,
    ) -> FederatedResourceTemplate {
        let prefix = fed
            .naming
            .resource_uri_prefix
            .as_deref()
            .unwrap_or("")
            .to_owned();
        FederatedResourceTemplate {
            descriptor: ResourceTemplate {
                uri_template: format!("{prefix}{}", tmpl.uri_template),
                name: tmpl.name,
                title: tmpl.title,
                description: tmpl.description,
                mime_type: tmpl.mime_type,
                annotations: federated_annotations(tmpl.annotations),
                icons: federated_icons(tmpl.icons),
                // Preserve upstream `_meta` + tag the source. NOTE:
                // unlike concrete `ui://` resources, a `ui://` resource
                // *template* is not scheme-namespaced here — the read
                // path de-prefixes a matched concrete URI by stripping
                // `prefix`, which only works for plain string prefixing.
                // SEP-1865 UI resources are concrete `ui://` URIs in
                // practice, so this is a rare/unsupported shape.
                meta: Some(merge_source_tag(tmpl.meta, &fed.name)),
            },
            source: fed.name.clone(),
            prefix,
        }
    }

    /// Map an upstream prompt to a synthetic gateway prompt: prefix the
    /// name, tag the source, and route `get` back to the upstream.
    fn to_federated_prompt(
        &self,
        fed: &FederationConfig,
        prompt: UpstreamPrompt,
    ) -> FederatedPrompt {
        let prefix = fed.naming.prompt_prefix.as_deref().unwrap_or("");
        FederatedPrompt {
            descriptor: PromptDescriptor {
                name: format!("{prefix}{}", prompt.name),
                title: prompt.title,
                description: prompt.description,
                arguments: prompt
                    .arguments
                    .into_iter()
                    .map(|a| PromptArgument {
                        name: a.name,
                        title: None,
                        description: a.description,
                        required: a.required,
                    })
                    .collect(),
                icons: federated_icons(prompt.icons),
                meta: Some(merge_source_tag(prompt.meta, &fed.name)),
            },
            route: PromptRoute::Federated {
                source: fed.name.clone(),
                upstream_name: prompt.name,
            },
        }
    }
}

/// Metric label for a failed catalogue import: `unauthorized` when the
/// upstream refused the session with 401 or 403, `error` otherwise.
fn import_failure_reason(error: &UpstreamError) -> &'static str {
    match error {
        UpstreamError::Http {
            status: 401 | 403, ..
        } => "unauthorized",
        _ => "error",
    }
}

/// Whether an `unauthorized` import of `fed` is the anonymous catalogue
/// session of a caller-derived mode, which `auth.import` fixes.
fn needs_import_credential(fed: &FederationConfig, error: &UpstreamError) -> bool {
    import_failure_reason(error) == "unauthorized"
        && fed.upstream.auth.import.is_none()
        && matches!(
            fed.upstream.auth.mode,
            AuthMode::PassThrough | AuthMode::OauthImpersonation
        )
}

/// Count a failed catalogue import, and name `auth.import` when the
/// upstream refused an anonymous catalogue session.
fn record_import_failure(fed: &FederationConfig, error: &UpstreamError) {
    metrics::counter!(
        "mcpg_federation_import_failed_total",
        "reason" => import_failure_reason(error)
    )
    .increment(1);
    if needs_import_credential(fed, error) {
        tracing::warn!(
            federation = %fed.name,
            mode = ?fed.upstream.auth.mode,
            "upstream refused the anonymous catalogue session; set upstream.auth.import \
             to a service_token or oauth_client_credentials credential to list it"
        );
    }
}

/// The governance everything the router sends to `fed` inherits — its
/// whole `governance` block, as a native binding's is. A federation with
/// nothing imported still publishes its rule.
pub(crate) fn federation_governance(fed: &FederationConfig) -> FederationGovernance {
    governance_for(&fed.name, &fed.governance)
}

/// `governance` as the rule of the federation named `federation`.
pub(crate) fn governance_for(
    federation: &str,
    governance: &crate::config::BackendGovernanceConfig,
) -> FederationGovernance {
    FederationGovernance {
        federation: federation.to_owned(),
        minimum_trust: trust_from_config(
            governance
                .minimum_trust
                .unwrap_or(crate::config::FEDERATED_DEFAULT_MINIMUM_TRUST),
        ),
        cel_allow_if: governance.allow_if.clone(),
        required_scopes: governance.required_scopes.clone(),
    }
}

/// Map operator-config trust level to the runtime trust level (the same
/// mapping the native binding path uses).
fn trust_from_config(level: crate::config::policy::TrustLevelConfig) -> RequestTrustLevel {
    use crate::config::policy::TrustLevelConfig;
    match level {
        TrustLevelConfig::Unauthenticated => RequestTrustLevel::Unauthenticated,
        TrustLevelConfig::HeaderAsserted => RequestTrustLevel::HeaderAsserted,
        TrustLevelConfig::Verified => RequestTrustLevel::Verified,
    }
}

/// The canonical URI of an `http(s)` upstream, its RFC 8707 resource
/// identifier: lower-case scheme and host, no default port, no user
/// information, query or fragment, and no trailing `/` on an empty path.
/// `None` for any other scheme, such as `tunnel://`.
fn canonical_resource(upstream_url: &str) -> Option<String> {
    let mut url = url::Url::parse(upstream_url).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    url.set_fragment(None);
    url.set_query(None);
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    let canonical = url.as_str();
    Some(if url.path() == "/" {
        canonical.trim_end_matches('/').to_owned()
    } else {
        canonical.to_owned()
    })
}

/// The per-call issuer config: `configured`, with `default_resource` as
/// its `resource` when it names none.
fn call_config(configured: Option<&Value>, default_resource: Option<&str>) -> Value {
    let mut config = configured.cloned().unwrap_or(Value::Null);
    let Some(resource) = default_resource else {
        return config;
    };
    if config.is_null() {
        config = json!({});
    }
    if let Value::Object(ref mut map) = config {
        let named = map
            .get("resource")
            .and_then(Value::as_str)
            .is_some_and(|r| !r.is_empty());
        if !named {
            map.insert("resource".to_owned(), json!(resource));
        }
    }
    config
}

/// Fixed machine identity for `oauth_client_credentials` issuance. The grant
/// authenticates MCPG-as-itself (identity-independent), so a constant
/// identity lets the credential cache share one token per `(plugin_id,
/// target)` across all sessions rather than minting one per caller.
pub(crate) fn machine_identity() -> PluginIdentity {
    PluginIdentity {
        kind: "anonymous".into(),
        trust_level: "unauthenticated".into(),
        subject_id: None,
        auth_provider: None,
        issuer: None,
        roles: Vec::new(),
        groups: Vec::new(),
        scopes: Vec::new(),
        attributes: std::collections::BTreeMap::new(),
    }
}

/// Refuse a caller-derived mode (`pass_through`, `oauth_impersonation`) for
/// a caller whose bearer this gateway minted. Only this gateway can
/// validate that bearer, so no token service can exchange it, and an
/// upstream that received it could replay it here (MCP Security
/// Considerations, Access Token Privilege Restriction).
fn refuse_gateway_minted(
    mode: AuthMode,
    caller: &FederationCaller<'_>,
) -> Result<(), UpstreamError> {
    if !caller
        .identity
        .is_some_and(crate::runtime::RequestIdentity::is_gateway_minted)
    {
        return Ok(());
    }
    let (refused, stored_sign_in) = match mode {
        AuthMode::PassThrough => (
            "forwarded upstream (`pass_through`)",
            "set upstream.auth.mode to `oauth_impersonation` with \
             upstream.auth.subject_token: idp_refresh_token",
        ),
        _ => (
            "exchanged for an upstream token (`oauth_impersonation`)",
            "set upstream.auth.subject_token: idp_refresh_token",
        ),
    };
    Err(UpstreamError::Connect(format!(
        "a token minted by this gateway cannot be {refused}; {stored_sign_in} to exchange the \
         caller's stored enterprise sign-in instead, set upstream.auth.mode to `service_token` \
         or `oauth_client_credentials`, or have callers sign in with a token their identity \
         provider issued"
    )))
}

/// Attributes of the identity handed to a credential issuer that only this
/// engine may set: every name starting with `subject_token`. A caller
/// attribute with one of them (a mapped claim, say) is dropped: it must
/// not supply the subject token or claim the issuers'
/// `subject_token_source = "idp_vault"` exception.
pub(crate) const ISSUER_SUBJECT_ATTRIBUTES: [&str; 7] = idp_sessions::VAULT_ATTRIBUTES;

/// Per-caller identity for `oauth_impersonation`: the caller's fully
/// resolved transport identity (subject, trust level, scopes — the
/// credential-cache key and the issuer trust gate both read them) with
/// the caller's bearer attached as the RFC 8693 `subject_token`
/// attribute (the key the token-exchange issuers read). Callers without
/// a resolved identity (tests) degrade to a minimal
/// header-asserted identity — which credential issuers requiring
/// `verified` trust will refuse, exactly as an unverified caller should
/// never be impersonated.
fn impersonation_identity(
    identity: Option<&crate::runtime::RequestIdentity>,
    subject_token: &str,
) -> PluginIdentity {
    let mut plugin_identity = match identity {
        Some(identity) => crate::runtime::plugin_identity_from_request_identity(identity),
        None => PluginIdentity {
            kind: "header_asserted".into(),
            trust_level: "header_asserted".into(),
            subject_id: None,
            auth_provider: None,
            issuer: None,
            roles: Vec::new(),
            groups: Vec::new(),
            scopes: Vec::new(),
            attributes: std::collections::BTreeMap::new(),
        },
    };
    idp_sessions::strip_subject_attributes(&mut plugin_identity);
    plugin_identity
        .attributes
        .insert("subject_token".to_owned(), subject_token.to_owned());
    plugin_identity
}

#[cfg(test)]
#[path = "engine_idp_tests.rs"]
mod idp_tests;

#[cfg(test)]
#[path = "engine_cancel_tests.rs"]
mod cancel_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::CapabilityRegistry;
    use axum::Json;
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use axum::{Router, http::StatusCode};
    use serde_json::Value;

    #[test]
    fn an_upstream_events_extension_at_an_unknown_revision_is_not_used() {
        let events = "io.modelcontextprotocol/events";
        assert_eq!(advertises_events(None), None);
        assert_eq!(advertises_events(Some(&json!({}))), Some(false));
        assert_eq!(
            advertises_events(Some(&json!({ "extensions": { events: {} } }))),
            Some(true)
        );
        assert_eq!(
            advertises_events(Some(
                &json!({ "extensions": { events: { "revision": "2" } } })
            )),
            Some(false)
        );
        assert_eq!(
            advertises_events(Some(&json!({
                "events": {},
                "extensions": { events: { "revision": "2" } }
            }))),
            Some(false)
        );
    }

    /// The `server/discover` result of a mock upstream that serves MCP
    /// 2026-07-28 and advertises `capabilities`.
    pub(super) fn discover_result(capabilities: Value) -> Value {
        json!({
            "resultType": "complete",
            "supportedVersions": ["2026-07-28"],
            "serverInfo": { "name": "mock", "version": "1" },
            "capabilities": capabilities,
            "ttlMs": 60_000,
            "cacheScope": "public"
        })
    }

    /// An SSE response carrying `frames`, one JSON-RPC message each.
    fn event_stream(frames: &[Value]) -> Response {
        let body: String = frames
            .iter()
            .map(|frame| format!("data: {frame}\n\n"))
            .collect();
        let mut resp = Response::new(axum::body::Body::from(body));
        resp.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            "text/event-stream".parse().unwrap(),
        );
        resp
    }

    /// A mock upstream: `server/discover`, a `subscriptions/listen` stream
    /// that pushes one `tools/list_changed` and ends, `tools/list`, and a
    /// `tools/call` that echoes the tool and the `Authorization` it got.
    async fn mock_handler(headers: axum::http::HeaderMap, Json(body): Json<Value>) -> Response {
        let method = body.get("method").and_then(Value::as_str).unwrap_or("");
        let id = body.get("id").cloned();
        match method {
            "server/discover" => Json(json!({
                "jsonrpc": "2.0", "id": id,
                "result": discover_result(json!({ "tools": { "listChanged": true } }))
            }))
            .into_response(),
            "subscriptions/listen" => event_stream(&[json!({
                "jsonrpc": "2.0", "method": "notifications/tools/list_changed"
            })]),
            "tools/list" => Json(json!({
                "jsonrpc": "2.0", "id": id,
                "result": { "tools": [
                    { "name": "search", "description": "Search", "inputSchema": {"type": "object"} },
                    { "name": "create_page", "description": "Create" },
                    { "name": "internal_reset", "description": "danger" }
                ] }
            }))
            .into_response(),
            "tools/call" => {
                let name = body
                    .get("params")
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                // Echo the inbound Authorization so tests can assert
                // auth-mode plumbing (e.g. pass_through bearer forwarding).
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                Json(json!({
                    "jsonrpc": "2.0", "id": id,
                    "result": { "content": [{ "type": "text", "text": format!("ran {name} auth={auth}") }],
                                "isError": false }
                }))
                .into_response()
            }
            _ => Json(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"nope"}}))
                .into_response(),
        }
    }

    async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/mcp")
    }

    async fn spawn_mock() -> String {
        serve(Router::new().route("/mcp", post(mock_handler))).await
    }

    pub(super) fn empty_policy() -> Arc<ArcSwap<FederatedToolPolicies>> {
        Arc::new(ArcSwap::from_pointee(FederatedToolPolicies::default()))
    }

    pub(super) fn fed_config(url: &str) -> FederationConfig {
        serde_yaml::from_str(&format!(
            r#"
name: notion
upstream:
  url: "{url}"
  upstream_safety: {{ allow_private_backends: true, allow_insecure_http: true }}
naming: {{ tool_prefix: "notion." }}
filter: {{ exclude_tools: ["internal_*"] }}
"#
        ))
        .expect("parse fed config")
    }

    fn caller<'a>(session_id: Option<&'a str>, bearer: Option<&'a str>) -> FederationCaller<'a> {
        FederationCaller {
            principal: None,
            session_id,
            bearer,
            identity: None,
            request_id: None,
            connect_link: None,
        }
    }

    /// The upstream connection each satellite holds, by satellite key, as
    /// the address of its handle: a satellite that reconnected holds
    /// another one.
    pub(super) fn connections(
        engine: &FederationEngine,
    ) -> std::collections::BTreeMap<(String, String), usize> {
        engine
            .satellites
            .iter()
            .map(|entry| {
                let handle = Arc::as_ptr(&entry.value().upstream) as *const () as usize;
                (entry.key().clone(), handle)
            })
            .collect()
    }

    fn engine_with_tunnel(tf: Option<TunnelFederation>) -> FederationEngine {
        let registry = CapabilityRegistry::default();
        FederationEngine::new(
            vec![],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        )
        .with_tunnel_federation(tf)
    }

    #[test]
    fn resolve_upstream_url_passes_through_http_with_no_token() {
        let engine = engine_with_tunnel(None);
        let (url, token) = engine
            .resolve_upstream_url(&fed_config("https://api.example.com/mcp"))
            .unwrap();
        assert_eq!(url, "https://api.example.com/mcp");
        assert_eq!(token, None);
    }

    #[test]
    fn resolve_upstream_url_rewrites_tunnel_scheme_and_carries_org_token() {
        // Trailing slash on the ingress base is trimmed so the join is clean.
        let engine = engine_with_tunnel(Some(TunnelFederation {
            relay_ingress_url: "https://relay.example.com/".to_owned(),
            token: Some("org-tok".to_owned()),
        }));
        let (url, token) = engine
            .resolve_upstream_url(&fed_config("tunnel://acme-gw/mcp"))
            .unwrap();
        assert_eq!(url, "https://relay.example.com/federate/acme-gw/mcp");
        assert_eq!(token.as_deref(), Some("org-tok"));
    }

    #[test]
    fn resolve_upstream_url_tunnel_without_path_targets_the_named_tunnel_root() {
        let engine = engine_with_tunnel(Some(TunnelFederation {
            relay_ingress_url: "https://relay.example.com".to_owned(),
            token: None,
        }));
        let (url, token) = engine
            .resolve_upstream_url(&fed_config("tunnel://acme-gw"))
            .unwrap();
        assert_eq!(url, "https://relay.example.com/federate/acme-gw");
        assert_eq!(token, None);
    }

    #[test]
    fn resolve_upstream_url_tunnel_without_ingress_config_fails_closed() {
        let engine = engine_with_tunnel(None);
        let err = engine
            .resolve_upstream_url(&fed_config("tunnel://acme-gw/mcp"))
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Connect(_)), "got {err:?}");
    }

    #[test]
    fn to_federated_tool_prefixes_and_tags_source() {
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        let fed = fed_config("https://x/mcp");
        let ft = engine.to_federated_tool(
            &fed,
            UpstreamTool {
                name: "search".into(),
                title: None,
                description: Some("Search".into()),
                input_schema: Some(json!({"type": "object"})),
                output_schema: None,
                annotations: None,
                icons: None,
                meta: None,
            },
        );
        assert_eq!(ft.descriptor.name, "notion.search");
        assert_eq!(
            ft.descriptor.meta.unwrap()["mcpg"]["source"]["federatedFrom"],
            "notion"
        );
        match ft.route {
            BackendInvocationRoute::Federated {
                source,
                upstream_name,
            } => {
                assert_eq!(source, "notion");
                assert_eq!(upstream_name, "search"); // unprefixed
            }
            other => panic!("expected Federated route, got {other:?}"),
        }
    }

    #[test]
    fn to_federated_tool_forwards_icons_and_annotations() {
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        let fed = fed_config("https://x/mcp");
        let tool: UpstreamTool = serde_json::from_value(json!({
            "name": "search",
            "inputSchema": { "type": "object" },
            "annotations": { "readOnlyHint": true, "title": "Search" },
            "icons": [
                { "src": "https://cdn.example/icon.png", "mimeType": "image/png" },
                { "src": "http://cdn.example/plain.png" },
                { "src": "javascript:alert(1)" },
                { "src": "data:image/svg+xml;base64,PHN2Zy8+" },
                { "sizes": ["48x48"] }
            ]
        }))
        .unwrap();
        let ft = engine.to_federated_tool(&fed, tool);
        let annotations = ft.descriptor.annotations.expect("annotations forwarded");
        assert_eq!(annotations.read_only_hint, Some(true));
        let icons = ft.descriptor.icons.expect("icons forwarded");
        let srcs: Vec<&str> = icons.iter().map(|icon| icon.src.as_str()).collect();
        assert_eq!(
            srcs,
            [
                "https://cdn.example/icon.png",
                "data:image/svg+xml;base64,PHN2Zy8+"
            ]
        );
        let only_http: UpstreamTool = serde_json::from_value(json!({
            "name": "x", "icons": [{ "src": "http://cdn.example/plain.png" }]
        }))
        .unwrap();
        assert!(
            engine
                .to_federated_tool(&fed, only_http)
                .descriptor
                .icons
                .is_none()
        );
    }

    #[test]
    fn federated_tool_names_follow_the_tool_name_format() {
        assert_eq!(tool_name_violation("notion.search_v2-x"), None);
        assert!(tool_name_violation("").is_some());
        assert!(tool_name_violation("notion.has space").is_some());
        assert!(tool_name_violation("notion/search").is_some());
        assert!(tool_name_violation("notion.ünï").is_some());
        assert_eq!(tool_name_violation(&"a".repeat(128)), None);
        assert!(tool_name_violation(&"a".repeat(129)).is_some());

        let fed = fed_config("https://x/mcp");
        let tool = |name: &str, schema: Value| -> UpstreamTool {
            serde_json::from_value(json!({ "name": name, "inputSchema": schema })).unwrap()
        };
        let plain = json!({ "type": "object" });
        assert!(admits_upstream_tool(
            &fed,
            &tool("search", plain.clone()),
            "notion.search"
        ));
        assert!(!admits_upstream_tool(
            &fed,
            &tool("bad name", plain),
            "notion.bad name"
        ));
        let header_under_items = json!({ "type": "object", "properties": { "ids": {
            "type": "array", "items": { "type": "string", "x-mcp-header": "Id" }
        } } });
        assert!(!admits_upstream_tool(
            &fed,
            &tool("search", header_under_items),
            "notion.search"
        ));
    }

    fn fed_config_with_resource_prefix(url: &str) -> FederationConfig {
        serde_yaml::from_str(&format!(
            r#"
name: notion
upstream:
  url: "{url}"
  upstream_safety: {{ allow_private_backends: true, allow_insecure_http: true }}
naming: {{ tool_prefix: "notion.", resource_uri_prefix: "mcp://notion/" }}
import: {{ resources: true }}
"#
        ))
        .expect("parse fed config")
    }

    #[test]
    fn to_federated_tool_preserves_ui_meta_and_rewrites_resource_uri() {
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        let fed = fed_config("https://x/mcp");
        let ft = engine.to_federated_tool(
            &fed,
            UpstreamTool {
                name: "chart".into(),
                title: None,
                description: Some("Chart".into()),
                input_schema: Some(json!({"type": "object"})),
                output_schema: None,
                annotations: None,
                icons: None,
                // SEP-1865 Apps metadata on the upstream tool.
                meta: Some(json!({
                    "ui": { "resourceUri": "ui://srv/chart", "visibility": ["model", "app"] }
                })),
            },
        );
        let meta = ft.descriptor.meta.unwrap();
        // source tag added …
        assert_eq!(meta["mcpg"]["source"]["federatedFrom"], "notion");
        // … upstream `_meta.ui` preserved (NOT discarded) …
        assert_eq!(meta["ui"]["visibility"], json!(["model", "app"]));
        // … and resourceUri rewritten scheme-preserving to the URI the
        // gateway re-serves the `ui://` resource under.
        assert_eq!(meta["ui"]["resourceUri"], "ui://notion/srv/chart");
    }

    #[test]
    fn to_federated_resource_rewrites_ui_uri_scheme_preserving() {
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        let fed = fed_config_with_resource_prefix("https://x/mcp");
        let fr = engine.to_federated_resource(
            &fed,
            UpstreamResource {
                uri: "ui://srv/chart".into(),
                name: "chart-ui".into(),
                title: None,
                description: None,
                mime_type: Some("text/html;profile=mcp-app".into()),
                annotations: None,
                icons: None,
                meta: Some(json!({ "ui": { "csp": { "connectDomains": ["api.example.com"] } } })),
            },
        );
        // ui:// scheme preserved + namespaced by federation (NOT
        // mcp://notion/ui://… which would destroy the scheme).
        assert_eq!(fr.descriptor.uri, "ui://notion/srv/chart");
        // resource `_meta.ui` (csp) preserved for the egress policy stage.
        assert_eq!(
            fr.descriptor.meta.unwrap()["ui"]["csp"]["connectDomains"],
            json!(["api.example.com"])
        );
        // the route still de-prefixes back to the original upstream URI.
        match fr.route {
            ResourceRoute::Federated {
                source,
                upstream_uri,
                listed_as,
            } => {
                assert_eq!(source, "notion");
                assert_eq!(upstream_uri, "ui://srv/chart");
                assert_eq!(listed_as, "ui://notion/srv/chart");
            }
            other => panic!("expected Federated route, got {other:?}"),
        }
    }

    #[test]
    fn connect_opts_advertises_apps_upstream_when_enabled() {
        let registry = CapabilityRegistry::default();
        let engine =
            FederationEngine::new(vec![], registry.federated_overlay(), empty_policy(), "via")
                .with_apps_upstream_advertisement(true);
        let fed = fed_config("https://x/mcp");
        let opts = engine.connect_opts(&fed, None).expect("connect opts build");
        // The Apps capability is advertised upstream so the server emits
        // its UI tools — including on this (import) connection.
        assert_eq!(
            opts.client_capabilities["extensions"]["io.modelcontextprotocol/ui"]["mimeTypes"],
            json!(["text/html;profile=mcp-app"])
        );
    }

    /// MCPG answers no server-to-client request for an upstream, so by
    /// default it advertises no client capability at all.
    #[test]
    fn connect_opts_advertises_no_client_capability_by_default() {
        let registry = CapabilityRegistry::default();
        let engine =
            FederationEngine::new(vec![], registry.federated_overlay(), empty_policy(), "via");
        let fed = fed_config("https://x/mcp");
        let opts = engine.connect_opts(&fed, None).expect("connect opts build");
        assert_eq!(opts.client_capabilities, json!({}));
    }

    #[test]
    fn connect_opts_declares_the_authorization_extension_of_the_credential() {
        let registry = CapabilityRegistry::default();
        let engine =
            FederationEngine::new(vec![], registry.federated_overlay(), empty_policy(), "via");
        let with_auth = |auth: Value| -> FederationConfig {
            serde_json::from_value(json!({
                "name": "crm",
                "upstream": { "url": "https://crm.example/mcp", "auth": auth }
            }))
            .expect("parse fed config")
        };
        let extensions = |fed: &FederationConfig| {
            engine
                .connect_opts(fed, None)
                .expect("connect opts build")
                .client_capabilities["extensions"]
                .clone()
        };
        let client_credentials = with_auth(json!({
            "mode": "oauth_client_credentials",
            "credential": "cred://dev.mcpg.credential.oauth-client-credentials/crm"
        }));
        assert_eq!(
            extensions(&client_credentials),
            json!({ "io.modelcontextprotocol/oauth-client-credentials": {} })
        );
        let id_jag = with_auth(json!({
            "mode": "oauth_impersonation",
            "credential": "cred://dev.mcpg.credential.oauth-id-jag/crm"
        }));
        assert_eq!(
            extensions(&id_jag),
            json!({ "io.modelcontextprotocol/enterprise-managed-authorization": {} })
        );
        let token_exchange = with_auth(json!({
            "mode": "oauth_impersonation",
            "credential": "cred://dev.mcpg.credential.oauth-token-exchange/crm"
        }));
        assert_eq!(extensions(&token_exchange), Value::Null);
    }

    #[test]
    fn to_federated_resource_plain_uri_uses_string_prefix() {
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        let fed = fed_config_with_resource_prefix("https://x/mcp");
        let fr = engine.to_federated_resource(
            &fed,
            UpstreamResource {
                uri: "file:///doc.txt".into(),
                name: "doc".into(),
                title: None,
                description: None,
                mime_type: Some("text/plain".into()),
                annotations: None,
                icons: None,
                meta: None,
            },
        );
        // non-ui resources keep the historical string-prefix behaviour.
        assert_eq!(fr.descriptor.uri, "mcp://notion/file:///doc.txt");
    }

    #[tokio::test]
    async fn import_all_publishes_filtered_prefixed_tools_into_overlay() {
        let url = spawn_mock().await;
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed_config(&url)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );

        engine.import_all().await;

        // `internal_reset` is filtered out; `search` + `create_page` import.
        let names: Vec<String> = registry.tools().into_iter().map(|t| t.name).collect();
        assert!(names.contains(&"notion.search".to_owned()), "{names:?}");
        assert!(
            names.contains(&"notion.create_page".to_owned()),
            "{names:?}"
        );
        assert!(
            !names.iter().any(|n| n.contains("internal_reset")),
            "{names:?}"
        );

        // The route resolves and points back to the upstream.
        match registry.tool_route("notion.search") {
            Some(BackendInvocationRoute::Federated {
                source,
                upstream_name,
            }) => {
                assert_eq!(source, "notion");
                assert_eq!(upstream_name, "search");
            }
            other => panic!("expected Federated route, got {other:?}"),
        }
    }

    /// What [`spec_rules_mock`] saw: the `tools/call` requests (headers and
    /// body) and how many `tools/list` it answered.
    #[derive(Clone, Default)]
    struct SpecRulesSeen {
        calls: Arc<Mutex<Vec<(axum::http::HeaderMap, Value)>>>,
        lists: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// A mock upstream that lists one valid tool beside two a client must
    /// leave out (an `x-mcp-header` under `items`, a name with a space), and
    /// refuses the first `tools/call` with `HeaderMismatch`.
    async fn spec_rules_mock(
        axum::extract::State(seen): axum::extract::State<SpecRulesSeen>,
        headers: axum::http::HeaderMap,
        Json(body): Json<Value>,
    ) -> Response {
        let method = body.get("method").and_then(Value::as_str).unwrap_or("");
        let id = body.get("id").cloned();
        match method {
            "server/discover" => Json(json!({
                "jsonrpc": "2.0", "id": id, "result": discover_result(json!({ "tools": {} }))
            }))
            .into_response(),
            "tools/list" => {
                seen.lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Json(json!({
                    "jsonrpc": "2.0", "id": id,
                    "result": { "tools": [
                        { "name": "good", "inputSchema": { "type": "object", "properties": {
                            "region": { "type": "string", "x-mcp-header": "Region" } } } },
                        { "name": "bad_header", "inputSchema": { "type": "object", "properties": {
                            "ids": { "type": "array",
                                     "items": { "type": "string", "x-mcp-header": "Id" } } } } },
                        { "name": "bad name", "inputSchema": { "type": "object" } }
                    ] }
                }))
                .into_response()
            }
            "tools/call" => {
                let first = {
                    let mut calls = seen.calls.lock().unwrap();
                    calls.push((headers, body.clone()));
                    calls.len() == 1
                };
                if first {
                    return (
                        axum::http::StatusCode::BAD_REQUEST,
                        Json(json!({ "jsonrpc": "2.0", "id": id, "error": {
                            "code": -32020, "message": "header mismatch" } })),
                    )
                        .into_response();
                }
                Json(json!({
                    "jsonrpc": "2.0", "id": id,
                    "result": { "content": [{ "type": "text", "text": "ok" }] }
                }))
                .into_response()
            }
            _ => Json(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"nope"}}))
                .into_response(),
        }
    }

    #[tokio::test]
    async fn import_leaves_out_tools_a_client_must_refuse() {
        let seen = SpecRulesSeen::default();
        let url = serve(
            Router::new()
                .route("/mcp", post(spec_rules_mock))
                .with_state(seen),
        )
        .await;
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed_config(&url)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        engine.import_all().await;
        let names: Vec<String> = registry.tools().into_iter().map(|t| t.name).collect();
        assert_eq!(names, ["notion.good"], "{names:?}");
    }

    #[tokio::test]
    async fn a_header_mismatch_relists_and_retries_once_with_the_trace_context() {
        let seen = SpecRulesSeen::default();
        let url = serve(
            Router::new()
                .route("/mcp", post(spec_rules_mock))
                .with_state(seen.clone()),
        )
        .await;
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed_config(&url)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        engine.import_all().await;
        let trace_id = "0af7651916cd43dd8448eb211c80319c";
        let meta = json!({
            "traceparent": format!("00-{trace_id}-00f067aa0ba902b7-01"),
            "baggage": "tenant=acme"
        });
        let result = engine
            .call_tool_cancellable(
                "notion",
                "good",
                Some(&json!({ "region": "eu" })),
                caller(Some("sess-1"), None),
                None,
                Some(&meta),
                None,
            )
            .await
            .expect("the retried call answers")
            .expect("not cancelled");
        assert_eq!(result["content"][0]["text"], "ok");
        assert_eq!(seen.lists.load(std::sync::atomic::Ordering::SeqCst), 2);
        let calls = seen.calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "one retry");
        for (headers, body) in calls.iter() {
            assert_eq!(headers.get("mcp-param-region").unwrap(), "eu");
            let sent = body["params"]["_meta"]["traceparent"].as_str().unwrap();
            assert!(sent.contains(trace_id), "{sent}");
            let header = headers.get("traceparent").unwrap().to_str().unwrap();
            assert!(header.contains(trace_id), "{header}");
            assert_eq!(body["params"]["_meta"]["baggage"], "tenant=acme");
            assert_eq!(headers.get("baggage").unwrap(), "tenant=acme");
        }
    }

    #[tokio::test]
    async fn failed_upstream_leaves_overlay_empty() {
        let registry = CapabilityRegistry::default();
        // Nothing listening on this loopback port → connect fails.
        let engine = FederationEngine::new(
            vec![fed_config("http://127.0.0.1:1/mcp")],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        engine.import_all().await;
        assert!(registry.federated_overlay().load().is_empty());
        assert!(registry.tools().is_empty());
    }

    #[tokio::test]
    async fn call_tool_dispatches_via_satellite_and_reuses_it() {
        let url = spawn_mock().await;
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed_config(&url)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );

        let result = engine
            .call_tool(
                "notion",
                "search",
                Some(&json!({ "q": "x" })),
                caller(Some("sess-1"), None),
                None,
            )
            .await
            .expect("call_tool");
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("ran search")
        );
        assert_eq!(result["isError"], false);

        // Same (session, source) reuses the satellite; a second call
        // still succeeds.
        let again = engine
            .call_tool(
                "notion",
                "create_page",
                None,
                caller(Some("sess-1"), None),
                None,
            )
            .await
            .expect("reuse satellite");
        assert!(
            again["content"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("ran create_page")
        );
    }

    #[tokio::test]
    async fn pass_through_forwards_caller_bearer_to_upstream() {
        let url = spawn_mock().await;
        let registry = CapabilityRegistry::default();
        let mut fed = fed_config(&url);
        fed.upstream.auth.mode = crate::config::AuthMode::PassThrough;
        let engine = FederationEngine::new(
            vec![fed],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        let result = engine
            .call_tool(
                "notion",
                "search",
                None,
                caller(Some("sess-1"), Some("caller-tok")),
                None,
            )
            .await
            .expect("call_tool");
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("auth=Bearer caller-tok"),
            "expected forwarded caller bearer, got {result:?}"
        );
    }

    #[tokio::test]
    async fn distinct_principals_never_share_a_satellite() {
        let url = spawn_mock().await;
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed_config(&url)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        // Two principals under the SAME session id each get their own
        // upstream connection.
        for principal in ["verified::idp::iss::alice", "verified::idp::iss::bob"] {
            engine
                .call_tool(
                    "notion",
                    "search",
                    None,
                    FederationCaller {
                        principal: Some(principal),
                        session_id: Some("shared-sess"),
                        bearer: None,
                        identity: None,
                        request_id: None,
                        connect_link: None,
                    },
                    None,
                )
                .await
                .expect("call_tool");
        }
        assert_eq!(engine.satellites.len(), 2);
    }

    #[tokio::test]
    async fn same_principal_coalesces_across_sessions() {
        let url = spawn_mock().await;
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed_config(&url)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        for session in ["sess-1", "sess-2"] {
            engine
                .call_tool(
                    "notion",
                    "search",
                    None,
                    FederationCaller {
                        principal: Some("verified::idp::iss::alice"),
                        session_id: Some(session),
                        bearer: None,
                        identity: None,
                        request_id: None,
                        connect_link: None,
                    },
                    None,
                )
                .await
                .expect("call_tool");
        }
        assert_eq!(engine.satellites.len(), 1);
    }

    /// Every anonymous request runs under a session of its own, and every
    /// anonymous caller shares one satellite: a call opens no connection
    /// of its own.
    #[tokio::test]
    async fn anonymous_callers_share_one_satellite() {
        let url = spawn_mock().await;
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed_config(&url)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        for session in ["ephemeral-1", "ephemeral-2", "ephemeral-3"] {
            engine
                .call_tool(
                    "notion",
                    "search",
                    None,
                    FederationCaller {
                        principal: None,
                        session_id: Some(session),
                        bearer: None,
                        identity: None,
                        request_id: None,
                        connect_link: None,
                    },
                    None,
                )
                .await
                .expect("call_tool");
        }
        assert_eq!(engine.satellites.len(), 1);
    }

    #[tokio::test]
    async fn pass_through_bearer_partitions_satellites() {
        let url = spawn_mock().await;
        let registry = CapabilityRegistry::default();
        let mut fed = fed_config(&url);
        fed.upstream.auth.mode = crate::config::AuthMode::PassThrough;
        let engine = FederationEngine::new(
            vec![fed],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        // Same principal, two tokens (scope change / rotation): each token
        // gets its own upstream session — never a call on the other's.
        for bearer in ["tok-scope-read", "tok-scope-admin"] {
            engine
                .call_tool(
                    "notion",
                    "search",
                    None,
                    FederationCaller {
                        principal: Some("verified::idp::iss::alice"),
                        session_id: Some("sess-1"),
                        bearer: Some(bearer),
                        identity: None,
                        request_id: None,
                        connect_link: None,
                    },
                    None,
                )
                .await
                .expect("call_tool");
        }
        assert_eq!(engine.satellites.len(), 2);
    }

    #[test]
    fn satellite_caller_key_prefers_principal_and_fingerprints_bearer() {
        let fed = fed_config("http://127.0.0.1:1/mcp");
        let with_principal = satellite_caller_key(
            &fed,
            &FederationCaller {
                principal: Some("verified::idp::iss::alice"),
                session_id: Some("sess-1"),
                bearer: Some("tok"),
                identity: None,
                request_id: None,
                connect_link: None,
            },
            &[],
        );
        assert_eq!(with_principal, "verified::idp::iss::alice");

        let anonymous = satellite_caller_key(
            &fed,
            &FederationCaller {
                principal: None,
                session_id: Some("sess-1"),
                bearer: Some("tok"),
                identity: None,
                request_id: None,
                connect_link: None,
            },
            &[],
        );
        assert_eq!(anonymous, ANONYMOUS_SATELLITE_KEY);

        let mut pass_through = fed.clone();
        pass_through.upstream.auth.mode = crate::config::AuthMode::PassThrough;
        let keyed_a = satellite_caller_key(
            &pass_through,
            &FederationCaller {
                principal: Some("verified::idp::iss::alice"),
                session_id: None,
                bearer: Some("tok-a"),
                identity: None,
                request_id: None,
                connect_link: None,
            },
            &[],
        );
        let keyed_b = satellite_caller_key(
            &pass_through,
            &FederationCaller {
                principal: Some("verified::idp::iss::alice"),
                session_id: None,
                bearer: Some("tok-b"),
                identity: None,
                request_id: None,
                connect_link: None,
            },
            &[],
        );
        assert!(keyed_a.starts_with("verified::idp::iss::alice#b"));
        assert_ne!(keyed_a, keyed_b);
    }

    #[test]
    fn reimport_fingerprints_flag_only_changed_kinds() {
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            Vec::new(),
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        let fed = fed_config("http://127.0.0.1:1/mcp");
        let tool = |desc: &str| {
            engine.to_federated_tool(
                &fed,
                UpstreamTool {
                    name: "search".into(),
                    title: None,
                    description: Some(desc.into()),
                    input_schema: Some(json!({ "type": "object" })),
                    output_schema: None,
                    annotations: None,
                    icons: None,
                    meta: None,
                },
            )
        };
        let base = ImportedParts {
            tools: vec![tool("v1")],
            ..ImportedParts::default()
        };
        let unchanged = ChangedKinds::from_fingerprints(
            base.fingerprints(),
            ImportedParts {
                tools: vec![tool("v1")],
                ..ImportedParts::default()
            }
            .fingerprints(),
        );
        assert!(!unchanged.any());

        // A description edit is a client-visible catalog change even
        // though the tool NAME set is identical.
        let description_changed = ChangedKinds::from_fingerprints(
            base.fingerprints(),
            ImportedParts {
                tools: vec![tool("v2")],
                ..ImportedParts::default()
            }
            .fingerprints(),
        );
        assert!(description_changed.tools);
        assert!(!description_changed.resources);
        assert!(!description_changed.prompts);
        assert_eq!(
            description_changed.methods(),
            vec!["notifications/tools/list_changed"]
        );
    }

    struct StubIssuer {
        manifest: mcpg_plugin_protocol::manifest::PluginManifest,
    }

    #[async_trait::async_trait]
    impl mcpg_plugin_protocol::credential::CredentialIssuer for StubIssuer {
        fn manifest(&self) -> &mcpg_plugin_protocol::manifest::PluginManifest {
            &self.manifest
        }
        async fn issue(
            &self,
            _identity: &PluginIdentity,
            _target: &str,
            config: &Value,
        ) -> Result<
            mcpg_plugin_protocol::credential::IssuedCredential,
            mcpg_plugin_protocol::credential::CredentialError,
        > {
            // Echo a per-call config audience into the token so tests can
            // prove the engine forwarded `credential_config`.
            let token = match config.get("audience").and_then(Value::as_str) {
                Some(audience) => format!("tok-for-{audience}"),
                None => "tok-oauth-123".to_owned(),
            };
            Ok(mcpg_plugin_protocol::credential::IssuedCredential::from_value(token, 60))
        }
    }

    #[tokio::test]
    async fn oauth_client_credentials_mints_bearer_for_upstream() {
        use mcpg_plugin_protocol::manifest::{PluginClass, PluginManifest};
        let url = spawn_mock().await;

        // Register a stub credential issuer that mints a known token, then
        // wire it into the engine via the credential subsystem.
        let mut registry = PluginRegistry::new();
        registry
            .register_credential_issuer(
                Arc::new(StubIssuer {
                    manifest: PluginManifest {
                        id: "stub.oauth".into(),
                        version: "0.0.1".into(),
                        name: "stub".into(),
                        plugin_class: PluginClass::CredentialIssuer,
                        protocol_version: "1.0".into(),
                        license: None,
                        required_capabilities: vec![],
                        tags: vec![],
                        provides: vec![],
                        provides_schemes: vec![],
                        module_path_prefix: "stub".into(),
                        backend_profile: None,
                    },
                }),
                mcpg_plugin_protocol::PluginTier::Native,
            )
            .expect("register issuer");
        let cache = Arc::new(CredentialCacheKind::Local(Arc::new(
            mcpg_plugin_host::credential_cache::CredentialCache::default(),
        )));

        let mut fed = fed_config(&url);
        fed.upstream.auth.mode = crate::config::AuthMode::OauthClientCredentials;
        fed.upstream.auth.credential = Some("cred://stub.oauth/notion".into());

        let cap = CapabilityRegistry::default();
        let engine =
            FederationEngine::new(vec![fed], cap.federated_overlay(), empty_policy(), "via-1")
                .with_credentials(Arc::new(registry), cache);

        // Dispatch mints + attaches the machine token; the mock echoes it.
        let result = engine
            .call_tool("notion", "search", None, caller(Some("sess-1"), None), None)
            .await
            .expect("call_tool");
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("auth=Bearer tok-oauth-123"),
            "expected minted client-credentials bearer, got {result:?}"
        );
    }

    #[tokio::test]
    async fn oauth_credential_config_reaches_the_issuer() {
        use mcpg_plugin_protocol::manifest::{PluginClass, PluginManifest};
        let url = spawn_mock().await;

        let mut registry = PluginRegistry::new();
        registry
            .register_credential_issuer(
                Arc::new(StubIssuer {
                    manifest: PluginManifest {
                        id: "stub.oauth".into(),
                        version: "0.0.1".into(),
                        name: "stub".into(),
                        plugin_class: PluginClass::CredentialIssuer,
                        protocol_version: "1.0".into(),
                        license: None,
                        required_capabilities: vec![],
                        tags: vec![],
                        provides: vec![],
                        provides_schemes: vec![],
                        module_path_prefix: "stub".into(),
                        backend_profile: None,
                    },
                }),
                mcpg_plugin_protocol::PluginTier::Native,
            )
            .expect("register issuer");
        let cache = Arc::new(CredentialCacheKind::Local(Arc::new(
            mcpg_plugin_host::credential_cache::CredentialCache::default(),
        )));

        let mut fed = fed_config(&url);
        fed.upstream.auth.mode = crate::config::AuthMode::OauthClientCredentials;
        fed.upstream.auth.credential = Some("cred://stub.oauth/notion".into());
        // The federation's per-call issuer config (what registry OAuth
        // discovery injects) must reach the issuer's `config` argument.
        fed.upstream.auth.credential_config =
            Some(serde_json::json!({ "audience": "https://aud.example" }));

        let cap = CapabilityRegistry::default();
        let engine =
            FederationEngine::new(vec![fed], cap.federated_overlay(), empty_policy(), "via-1")
                .with_credentials(Arc::new(registry), cache);

        let result = engine
            .call_tool("notion", "search", None, caller(Some("sess-1"), None), None)
            .await
            .expect("call_tool");
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("auth=Bearer tok-for-https://aud.example"),
            "expected the issuer to receive credential_config, got {result:?}"
        );
    }

    /// Stub issuer that mints `res-<resource>` from the per-call
    /// `resource`, or `res-none` without one.
    struct ResourceEchoIssuer {
        manifest: mcpg_plugin_protocol::manifest::PluginManifest,
    }

    #[async_trait::async_trait]
    impl mcpg_plugin_protocol::credential::CredentialIssuer for ResourceEchoIssuer {
        fn manifest(&self) -> &mcpg_plugin_protocol::manifest::PluginManifest {
            &self.manifest
        }
        async fn issue(
            &self,
            _identity: &PluginIdentity,
            _target: &str,
            config: &Value,
        ) -> Result<
            mcpg_plugin_protocol::credential::IssuedCredential,
            mcpg_plugin_protocol::credential::CredentialError,
        > {
            let resource = config
                .get("resource")
                .and_then(Value::as_str)
                .unwrap_or("none");
            Ok(
                mcpg_plugin_protocol::credential::IssuedCredential::from_value(
                    format!("res-{resource}"),
                    60,
                ),
            )
        }
    }

    /// The bearer a client-credentials federation on `url` presents, with
    /// `credential_config` as its per-call issuer config.
    async fn client_credentials_bearer(url: &str, credential_config: Option<Value>) -> String {
        use mcpg_plugin_protocol::manifest::{PluginClass, PluginManifest};
        let mut registry = PluginRegistry::new();
        registry
            .register_credential_issuer(
                Arc::new(ResourceEchoIssuer {
                    manifest: PluginManifest {
                        id: "stub.resource".into(),
                        version: "0.0.1".into(),
                        name: "stub".into(),
                        plugin_class: PluginClass::CredentialIssuer,
                        protocol_version: "1.0".into(),
                        license: None,
                        required_capabilities: vec![],
                        tags: vec![],
                        provides: vec![],
                        provides_schemes: vec![],
                        module_path_prefix: "stub".into(),
                        backend_profile: None,
                    },
                }),
                mcpg_plugin_protocol::PluginTier::Native,
            )
            .expect("register issuer");
        let cache = Arc::new(CredentialCacheKind::Local(Arc::new(
            mcpg_plugin_host::credential_cache::CredentialCache::default(),
        )));
        let mut fed = fed_config(url);
        fed.upstream.auth.mode = crate::config::AuthMode::OauthClientCredentials;
        fed.upstream.auth.credential = Some("cred://stub.resource/notion".into());
        fed.upstream.auth.credential_config = credential_config;
        let cap = CapabilityRegistry::default();
        let engine =
            FederationEngine::new(vec![fed], cap.federated_overlay(), empty_policy(), "via-1")
                .with_credentials(Arc::new(registry), cache);
        let result = engine
            .call_tool("notion", "search", None, caller(Some("sess-1"), None), None)
            .await
            .expect("call_tool");
        result["content"][0]["text"]
            .as_str()
            .expect("echoed text")
            .to_owned()
    }

    /// RFC 8707: a client-credentials token is requested for the upstream's
    /// canonical URI unless the per-call config names another resource.
    #[tokio::test]
    async fn client_credentials_request_the_upstream_as_resource() {
        let url = spawn_mock().await;
        let canonical = canonical_resource(&url).expect("an http upstream");
        let text = client_credentials_bearer(&url, None).await;
        assert!(
            text.contains(&format!("auth=Bearer res-{canonical}")),
            "expected the upstream as resource, got {text}"
        );

        let text = client_credentials_bearer(
            &url,
            Some(json!({ "audience": "https://aud.example", "resource": "https://named.example/mcp" })),
        )
        .await;
        assert!(
            text.contains("auth=Bearer res-https://named.example/mcp"),
            "a named resource wins, got {text}"
        );
    }

    #[test]
    fn canonical_resource_is_the_rfc_8707_form_of_the_upstream() {
        for (upstream, canonical) in [
            (
                "https://MCP.Example.com/mcp",
                Some("https://mcp.example.com/mcp"),
            ),
            (
                "https://mcp.example.com:443/mcp/",
                Some("https://mcp.example.com/mcp/"),
            ),
            ("https://mcp.example.com", Some("https://mcp.example.com")),
            ("https://mcp.example.com/", Some("https://mcp.example.com")),
            (
                "https://user:pw@mcp.example.com/mcp?key=secret#frag",
                Some("https://mcp.example.com/mcp"),
            ),
            (
                "http://127.0.0.1:8080/mcp",
                Some("http://127.0.0.1:8080/mcp"),
            ),
            ("tunnel://crm/mcp", None),
            ("not a url", None),
        ] {
            assert_eq!(
                canonical_resource(upstream).as_deref(),
                canonical,
                "{upstream}"
            );
        }
    }

    #[test]
    fn call_config_adds_the_default_resource_only_when_none_is_named() {
        let default = Some("https://up.example/mcp");
        assert_eq!(call_config(None, None), Value::Null);
        assert_eq!(
            call_config(None, default),
            json!({ "resource": "https://up.example/mcp" })
        );
        assert_eq!(
            call_config(Some(&json!({ "audience": "a" })), default),
            json!({ "audience": "a", "resource": "https://up.example/mcp" })
        );
        assert_eq!(
            call_config(Some(&json!({ "resource": "" })), default),
            json!({ "resource": "https://up.example/mcp" })
        );
        let named = json!({ "resource": "https://named.example/mcp" });
        assert_eq!(call_config(Some(&named), default), named);
        assert_eq!(
            call_config(Some(&json!({ "audience": "a" })), None),
            json!({ "audience": "a" })
        );
    }

    /// Stub token-exchange issuer: echoes the caller's `subject_token` (from
    /// the identity attributes) as `exchanged-<subject>`, so a test can prove
    /// the caller's bearer was passed through + exchanged.
    struct ExchangeStubIssuer {
        manifest: mcpg_plugin_protocol::manifest::PluginManifest,
    }

    #[async_trait::async_trait]
    impl mcpg_plugin_protocol::credential::CredentialIssuer for ExchangeStubIssuer {
        fn manifest(&self) -> &mcpg_plugin_protocol::manifest::PluginManifest {
            &self.manifest
        }
        async fn issue(
            &self,
            identity: &PluginIdentity,
            _target: &str,
            _config: &Value,
        ) -> Result<
            mcpg_plugin_protocol::credential::IssuedCredential,
            mcpg_plugin_protocol::credential::CredentialError,
        > {
            let subject = identity
                .attributes
                .get("subject_token")
                .cloned()
                .unwrap_or_default();
            Ok(
                mcpg_plugin_protocol::credential::IssuedCredential::from_value(
                    format!("exchanged-{subject}"),
                    60,
                ),
            )
        }
    }

    #[tokio::test]
    async fn oauth_impersonation_exchanges_caller_bearer_for_upstream() {
        use mcpg_plugin_protocol::manifest::{PluginClass, PluginManifest};
        let url = spawn_mock().await;

        let mut registry = PluginRegistry::new();
        registry
            .register_credential_issuer(
                Arc::new(ExchangeStubIssuer {
                    manifest: PluginManifest {
                        id: "stub.exchange".into(),
                        version: "0.0.1".into(),
                        name: "stub-exchange".into(),
                        plugin_class: PluginClass::CredentialIssuer,
                        protocol_version: "1.0".into(),
                        license: None,
                        required_capabilities: vec![],
                        tags: vec![],
                        provides: vec![],
                        provides_schemes: vec![],
                        module_path_prefix: "stub".into(),
                        backend_profile: None,
                    },
                }),
                mcpg_plugin_protocol::PluginTier::Native,
            )
            .expect("register issuer");
        let cache = Arc::new(CredentialCacheKind::Local(Arc::new(
            mcpg_plugin_host::credential_cache::CredentialCache::default(),
        )));

        let mut fed = fed_config(&url);
        fed.upstream.auth.mode = crate::config::AuthMode::OauthImpersonation;
        fed.upstream.auth.credential = Some("cred://stub.exchange/notion".into());

        let cap = CapabilityRegistry::default();
        let engine =
            FederationEngine::new(vec![fed], cap.federated_overlay(), empty_policy(), "via-1")
                .with_credentials(Arc::new(registry), cache);

        // Dispatch carries the caller's bearer; it is exchanged and the
        // upstream sees the exchanged (not the original) token.
        let result = engine
            .call_tool(
                "notion",
                "search",
                None,
                caller(Some("sess-1"), Some("caller-xyz")),
                None,
            )
            .await
            .expect("call_tool");
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("auth=Bearer exchanged-caller-xyz"),
            "expected the exchanged caller token at the upstream, got {result:?}"
        );
    }

    pub(super) fn stub_manifest(id: &str) -> mcpg_plugin_protocol::manifest::PluginManifest {
        use mcpg_plugin_protocol::manifest::{PluginClass, PluginManifest};
        PluginManifest {
            id: id.into(),
            version: "0.0.1".into(),
            name: id.into(),
            plugin_class: PluginClass::CredentialIssuer,
            protocol_version: mcpg_plugin_protocol::PROTOCOL_VERSION.into(),
            license: None,
            required_capabilities: vec![],
            tags: vec![],
            provides: vec![],
            provides_schemes: vec![],
            module_path_prefix: "stub".into(),
            backend_profile: None,
        }
    }

    /// The client-credentials stub as `stub.oauth` (mints `tok-oauth-123`)
    /// and the token-exchange stub as `stub.exchange` (mints
    /// `exchanged-<subject>`), behind a local credential cache.
    fn stub_credentials() -> (Arc<PluginRegistry>, Arc<CredentialCacheKind>) {
        let mut registry = PluginRegistry::new();
        registry
            .register_credential_issuer(
                Arc::new(StubIssuer {
                    manifest: stub_manifest("stub.oauth"),
                }),
                mcpg_plugin_protocol::PluginTier::Native,
            )
            .expect("register stub.oauth");
        registry
            .register_credential_issuer(
                Arc::new(ExchangeStubIssuer {
                    manifest: stub_manifest("stub.exchange"),
                }),
                mcpg_plugin_protocol::PluginTier::Native,
            )
            .expect("register stub.exchange");
        let cache = Arc::new(CredentialCacheKind::Local(Arc::new(
            mcpg_plugin_host::credential_cache::CredentialCache::default(),
        )));
        (Arc::new(registry), cache)
    }

    /// `(method, Authorization)` pairs an auth-gated mock accepted.
    pub(super) type SeenAuth = Arc<Mutex<Vec<(String, String)>>>;

    pub(super) fn seen_for(seen: &SeenAuth, method: &str) -> Vec<String> {
        seen.lock()
            .expect("seen lock")
            .iter()
            .filter(|(m, _)| m == method)
            .map(|(_, auth)| auth.clone())
            .collect()
    }

    /// A mock that answers 401 to every request without an
    /// `Authorization` header, as enterprise-managed upstreams do for
    /// `server/discover` and `tools/list`. Accepted requests are recorded
    /// and served by `mock_handler`.
    pub(super) async fn spawn_auth_gated_mock() -> (String, SeenAuth) {
        let seen = SeenAuth::default();
        let post_seen = Arc::clone(&seen);
        let app = Router::new().route(
            "/mcp",
            post(
                move |headers: axum::http::HeaderMap, Json(body): Json<Value>| {
                    let seen = Arc::clone(&post_seen);
                    async move {
                        let Some(auth) = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned)
                        else {
                            return StatusCode::UNAUTHORIZED.into_response();
                        };
                        let method = body
                            .get("method")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        seen.lock().expect("seen lock").push((method, auth));
                        mock_handler(headers, Json(body)).await
                    }
                },
            ),
        );
        (serve(app).await, seen)
    }

    /// An `oauth_impersonation` federation (per-call bearer from
    /// `stub.exchange`) with an optional catalogue credential.
    fn impersonating_fed(url: &str, import: Option<AuthConfig>) -> FederationConfig {
        let mut fed = fed_config(url);
        fed.upstream.auth.mode = AuthMode::OauthImpersonation;
        fed.upstream.auth.credential = Some("cred://stub.exchange/notion".into());
        fed.upstream.auth.import = import.map(Box::new);
        fed
    }

    fn service_token_import(token: &str) -> AuthConfig {
        AuthConfig {
            mode: AuthMode::ServiceToken,
            token: Some(token.to_owned()),
            ..AuthConfig::default()
        }
    }

    #[tokio::test]
    async fn import_credential_lists_an_auth_gated_upstream_while_calls_impersonate() {
        let (url, seen) = spawn_auth_gated_mock().await;
        let (registry, cache) = stub_credentials();
        let cap = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![impersonating_fed(
                &url,
                Some(service_token_import("import-tok")),
            )],
            cap.federated_overlay(),
            empty_policy(),
            "via-1",
        )
        .with_credentials(registry, cache);

        engine.import_all().await;
        let names: Vec<String> = cap.tools().into_iter().map(|t| t.name).collect();
        assert!(names.contains(&"notion.search".to_owned()), "{names:?}");
        let listed = seen_for(&seen, "tools/list");
        assert!(!listed.is_empty(), "tools/list never reached the upstream");
        assert!(
            listed.iter().all(|auth| auth == "Bearer import-tok"),
            "the catalogue must be listed with the import credential, saw {listed:?}"
        );

        let result = engine
            .call_tool(
                "notion",
                "search",
                None,
                caller(Some("sess-1"), Some("caller-xyz")),
                None,
            )
            .await
            .expect("call_tool");
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("auth=Bearer exchanged-caller-xyz"),
            "a tool call must carry the caller's exchanged token, got {result:?}"
        );
        assert_eq!(
            seen_for(&seen, "tools/call"),
            vec!["Bearer exchanged-caller-xyz".to_owned()]
        );
    }

    #[tokio::test]
    async fn without_import_credential_an_auth_gated_upstream_imports_nothing() {
        let (url, seen) = spawn_auth_gated_mock().await;
        let (registry, cache) = stub_credentials();
        let fed = impersonating_fed(&url, None);
        let cap = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed.clone()],
            cap.federated_overlay(),
            empty_policy(),
            "via-1",
        )
        .with_credentials(registry, cache);

        engine.import_all().await;
        assert!(cap.tools().is_empty());
        assert!(seen.lock().expect("seen lock").is_empty());

        let err = match engine.import_one(&fed).await {
            Ok(_) => panic!("an anonymous import of an auth-gated upstream must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, UpstreamError::Http { status: 401, .. }),
            "got {err:?}"
        );
        assert!(needs_import_credential(&fed, &err));
    }

    #[tokio::test]
    async fn client_credentials_import_mints_the_catalogue_bearer() {
        let (url, seen) = spawn_auth_gated_mock().await;
        let (registry, cache) = stub_credentials();
        let import = AuthConfig {
            mode: AuthMode::OauthClientCredentials,
            credential: Some("cred://stub.oauth/notion-catalogue".into()),
            ..AuthConfig::default()
        };
        let cap = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![impersonating_fed(&url, Some(import))],
            cap.federated_overlay(),
            empty_policy(),
            "via-1",
        )
        .with_credentials(registry, cache);

        engine.import_all().await;
        assert!(cap.tools().iter().any(|t| t.name == "notion.search"));
        let listed = seen_for(&seen, "tools/list");
        assert!(!listed.is_empty(), "tools/list never reached the upstream");
        assert!(
            listed.iter().all(|auth| auth == "Bearer tok-oauth-123"),
            "saw {listed:?}"
        );
    }

    #[tokio::test]
    async fn a_call_without_a_caller_bearer_never_borrows_the_import_credential() {
        let (url, seen) = spawn_auth_gated_mock().await;
        let (registry, cache) = stub_credentials();
        let cap = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![impersonating_fed(
                &url,
                Some(service_token_import("import-tok")),
            )],
            cap.federated_overlay(),
            empty_policy(),
            "via-1",
        )
        .with_credentials(registry, cache);

        let err = engine
            .call_tool("notion", "search", None, caller(Some("sess-1"), None), None)
            .await
            .expect_err("a caller with no bearer has nothing to impersonate");
        assert!(
            matches!(err, UpstreamError::Http { status: 401, .. }),
            "got {err:?}"
        );
        assert!(
            !seen
                .lock()
                .expect("seen lock")
                .iter()
                .any(|(_, auth)| auth.contains("import-tok")),
            "the import credential reached a dispatch session"
        );
    }

    #[tokio::test]
    async fn listener_and_its_reimport_use_the_import_credential() {
        let (url, seen) = spawn_auth_gated_mock().await;
        let mut fed = fed_config(&url);
        fed.upstream.auth.mode = AuthMode::PassThrough;
        fed.upstream.auth.import = Some(Box::new(service_token_import("import-tok")));
        let cap = CapabilityRegistry::default();
        let engine = Arc::new(FederationEngine::new(
            vec![fed],
            cap.federated_overlay(),
            empty_policy(),
            "via-1",
        ));

        engine.spawn_listeners();

        let mut imported = false;
        for _ in 0..40 {
            if cap.tools().iter().any(|t| t.name == "notion.search") {
                imported = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            imported,
            "the listener's list_changed re-import never landed"
        );
        let streamed = seen_for(&seen, "subscriptions/listen");
        assert!(!streamed.is_empty());
        assert!(streamed.iter().all(|auth| auth == "Bearer import-tok"));
        assert!(
            seen_for(&seen, "tools/list")
                .iter()
                .all(|auth| auth == "Bearer import-tok")
        );
    }

    #[tokio::test]
    async fn catalog_bearer_refuses_an_import_mode_that_needs_a_caller() {
        let cap = CapabilityRegistry::default();
        let engine =
            FederationEngine::new(Vec::new(), cap.federated_overlay(), empty_policy(), "via-1");
        let mut fed = fed_config("http://127.0.0.1:1/mcp");
        fed.upstream.auth.import = Some(Box::new(AuthConfig {
            mode: AuthMode::PassThrough,
            ..AuthConfig::default()
        }));
        assert!(matches!(
            engine.catalog_bearer(&fed).await,
            Err(UpstreamError::Connect(_))
        ));

        fed.upstream.auth.import = Some(Box::new(service_token_import("import-tok")));
        assert_eq!(
            engine
                .catalog_bearer(&fed)
                .await
                .expect("bearer")
                .as_deref(),
            Some("import-tok")
        );
    }

    pub(super) const SSO_ISSUER: &str = "https://acme.okta.com/oauth2/default";

    /// A caller as the HTTP transport resolves it: `source` names the
    /// credential; `issuer` and `auth_provider` are those an OIDC provider
    /// with `SSO_ISSUER` reports, which is also what an EMA caller whose IdP
    /// sets `principal_issuer` reports.
    pub(super) fn sso_principal(
        source: &str,
        attributes: &[(&str, &str)],
    ) -> crate::runtime::RequestIdentity {
        crate::runtime::RequestIdentity::Verified {
            subject_id: "user-42".to_owned(),
            issuer: SSO_ISSUER.to_owned(),
            auth_provider: format!("oidc_oauth:{SSO_ISSUER}"),
            source: source.to_owned(),
            roles: Vec::new(),
            groups: Vec::new(),
            scopes: Vec::new(),
            attributes: attributes
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    /// The identities a recording issuer was asked to issue for, in order.
    type Issued = Arc<Mutex<Vec<PluginIdentity>>>;

    fn issuances(issued: &Issued) -> Vec<PluginIdentity> {
        issued.lock().expect("issued lock").clone()
    }

    /// The token-exchange stub as `stub.exchange` (mints
    /// `exchanged-<subject>`), recording the identity of each issuance.
    fn recording_exchange() -> (Arc<PluginRegistry>, Arc<CredentialCacheKind>, Issued) {
        struct RecordingExchange {
            manifest: mcpg_plugin_protocol::manifest::PluginManifest,
            issued: Issued,
        }
        #[async_trait::async_trait]
        impl mcpg_plugin_protocol::credential::CredentialIssuer for RecordingExchange {
            fn manifest(&self) -> &mcpg_plugin_protocol::manifest::PluginManifest {
                &self.manifest
            }
            async fn issue(
                &self,
                identity: &PluginIdentity,
                _target: &str,
                _config: &Value,
            ) -> Result<
                mcpg_plugin_protocol::credential::IssuedCredential,
                mcpg_plugin_protocol::credential::CredentialError,
            > {
                self.issued
                    .lock()
                    .expect("issued lock")
                    .push(identity.clone());
                let subject = identity
                    .attributes
                    .get("subject_token")
                    .cloned()
                    .unwrap_or_default();
                Ok(
                    mcpg_plugin_protocol::credential::IssuedCredential::from_value(
                        format!("exchanged-{subject}"),
                        60,
                    ),
                )
            }
        }
        let issued = Issued::default();
        let mut registry = PluginRegistry::new();
        registry
            .register_credential_issuer(
                Arc::new(RecordingExchange {
                    manifest: stub_manifest("stub.exchange"),
                    issued: Arc::clone(&issued),
                }),
                mcpg_plugin_protocol::PluginTier::Native,
            )
            .expect("register stub.exchange");
        let cache = Arc::new(CredentialCacheKind::Local(Arc::new(
            mcpg_plugin_host::credential_cache::CredentialCache::default(),
        )));
        (Arc::new(registry), cache, issued)
    }

    /// A wiremock that fails any request it receives, and its `/mcp` URL.
    pub(super) async fn untouchable_upstream() -> (wiremock::MockServer, String) {
        let upstream = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&upstream)
            .await;
        let url = format!("{}/mcp", upstream.uri());
        (upstream, url)
    }

    /// Dispatch one tool call for `identity` presenting `bearer`, through a
    /// federation in `mode`, and return the refusal.
    async fn refused_call(
        mode: AuthMode,
        identity: &crate::runtime::RequestIdentity,
        bearer: &str,
    ) -> (String, usize, usize) {
        let (upstream, url) = untouchable_upstream().await;
        let (registry, cache, issued) = recording_exchange();
        let mut fed = impersonating_fed(&url, None);
        fed.upstream.auth.mode = mode;
        let cap = CapabilityRegistry::default();
        let engine =
            FederationEngine::new(vec![fed], cap.federated_overlay(), empty_policy(), "via-1")
                .with_credentials(registry, cache);
        let principal = identity.synthetic_principal_key();
        let err = engine
            .call_tool(
                "notion",
                "search",
                None,
                FederationCaller {
                    principal: principal.as_deref(),
                    session_id: Some("sess-1"),
                    bearer: Some(bearer),
                    identity: Some(identity),
                    request_id: None,
                    connect_link: None,
                },
                None,
            )
            .await
            .expect_err("a gateway-minted caller must be refused");
        let UpstreamError::Connect(message) = err else {
            panic!("expected a connect-stage refusal, got {err:?}");
        };
        let upstream_calls = upstream
            .received_requests()
            .await
            .expect("request recording")
            .len();
        (message, issuances(&issued).len(), upstream_calls)
    }

    /// An EMA caller whose IdP sets `principal_issuer` looks like an OIDC
    /// caller by issuer and `auth_provider`; its gateway-minted bearer is
    /// still never handed to the token service or the upstream.
    #[tokio::test]
    async fn oauth_impersonation_refuses_a_gateway_minted_caller_before_any_request() {
        let ema = sso_principal(
            crate::runtime::EMA_ACCESS_TOKEN_SOURCE,
            &[("token_issuer", "https://mcp.acme.example")],
        );
        let inspector = sso_principal(crate::runtime::INSPECTOR_TOKEN_SOURCE, &[]);
        for identity in [&ema, &inspector] {
            let (message, issued, upstream_calls) =
                refused_call(AuthMode::OauthImpersonation, identity, "gw-minted-at").await;
            assert!(
                message.contains("minted by this gateway")
                    && message.contains("oauth_impersonation"),
                "{message}"
            );
            assert!(
                message.contains("oauth_client_credentials")
                    && message.contains("upstream.auth.subject_token: idp_refresh_token"),
                "names the fixes: {message}"
            );
            assert!(!message.contains("gw-minted-at"), "{message}");
            assert_eq!(issued, 0, "the credential issuer was called");
            assert_eq!(upstream_calls, 0, "the upstream was called");
        }
    }

    #[tokio::test]
    async fn pass_through_refuses_a_gateway_minted_caller_before_any_request() {
        let ema = sso_principal(
            crate::runtime::EMA_ACCESS_TOKEN_SOURCE,
            &[("token_issuer", "https://mcp.acme.example")],
        );
        let (message, issued, upstream_calls) =
            refused_call(AuthMode::PassThrough, &ema, "gw-minted-at").await;
        assert!(
            message.contains("minted by this gateway") && message.contains("pass_through"),
            "{message}"
        );
        assert!(
            message.contains("service_token")
                && message.contains(
                    "`oauth_impersonation` with upstream.auth.subject_token: idp_refresh_token"
                ),
            "names the fixes: {message}"
        );
        assert!(!message.contains("gw-minted-at"), "{message}");
        assert_eq!(issued, 0);
        assert_eq!(
            upstream_calls, 0,
            "the gateway-minted bearer reached the upstream"
        );
    }

    /// The refusal keys on how the caller authenticated, not on who it is:
    /// an OIDC caller with the same issuer and subject is still exchanged.
    #[tokio::test]
    async fn oauth_impersonation_still_exchanges_an_external_oidc_caller() {
        let (url, seen) = spawn_auth_gated_mock().await;
        let (registry, cache, issued) = recording_exchange();
        let cap = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![impersonating_fed(&url, None)],
            cap.federated_overlay(),
            empty_policy(),
            "via-1",
        )
        .with_credentials(registry, cache);
        let sso = sso_principal("authorization:oidc_oauth", &[]);
        assert!(!sso.is_gateway_minted());
        let principal = sso.synthetic_principal_key();
        let result = engine
            .call_tool(
                "notion",
                "search",
                None,
                FederationCaller {
                    principal: principal.as_deref(),
                    session_id: Some("sess-1"),
                    bearer: Some("okta-at"),
                    identity: Some(&sso),
                    request_id: None,
                    connect_link: None,
                },
                None,
            )
            .await
            .expect("call_tool");
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("auth=Bearer exchanged-okta-at"),
            "got {result:?}"
        );
        assert_eq!(issuances(&issued).len(), 1);
        assert_eq!(
            seen_for(&seen, "tools/call"),
            vec!["Bearer exchanged-okta-at".to_owned()]
        );
    }

    /// A caller attribute named like one the engine sets for an issuer (a
    /// mapped claim, say) never reaches the issuer: the subject token is
    /// the caller's bearer, and `subject_token_source` is the engine's
    /// alone to set.
    #[tokio::test]
    async fn a_callers_subject_attributes_never_reach_the_issuer() {
        let mapped = [
            ("token_issuer", "https://mcp.acme.example"),
            ("subject_token_source", "idp_vault"),
            ("subject_token", "mapped-claim"),
            ("acr", "mfa"),
        ];
        let expect_engine_subject = |identity: &PluginIdentity, bearer: &str| {
            let attributes = &identity.attributes;
            assert_eq!(
                attributes.get("subject_token").map(String::as_str),
                Some(bearer)
            );
            assert!(
                !attributes.contains_key("subject_token_source"),
                "{attributes:?}"
            );
            assert_eq!(attributes["token_issuer"], "https://mcp.acme.example");
            assert_eq!(attributes["acr"], "mfa");
        };

        let ema = sso_principal(crate::runtime::EMA_ACCESS_TOKEN_SOURCE, &mapped);
        expect_engine_subject(
            &impersonation_identity(Some(&ema), "gw-minted-at"),
            "gw-minted-at",
        );

        let (url, seen) = spawn_auth_gated_mock().await;
        let (registry, cache, issued) = recording_exchange();
        let cap = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![impersonating_fed(&url, None)],
            cap.federated_overlay(),
            empty_policy(),
            "via-1",
        )
        .with_credentials(registry, cache);
        let sso = sso_principal("authorization:oidc_oauth", &mapped);
        let principal = sso.synthetic_principal_key();
        engine
            .call_tool(
                "notion",
                "search",
                None,
                FederationCaller {
                    principal: principal.as_deref(),
                    session_id: Some("sess-1"),
                    bearer: Some("okta-at"),
                    identity: Some(&sso),
                    request_id: None,
                    connect_link: None,
                },
                None,
            )
            .await
            .expect("call_tool");
        let recorded = issuances(&issued);
        assert_eq!(recorded.len(), 1);
        expect_engine_subject(&recorded[0], "okta-at");
        assert_eq!(
            seen_for(&seen, "tools/call"),
            vec!["Bearer exchanged-okta-at".to_owned()]
        );
    }

    /// Only the caller-derived modes refuse a gateway-minted caller: a
    /// federation that authenticates with its own credential still serves
    /// it, and the caller's bearer never reaches the upstream.
    #[tokio::test]
    async fn a_gateway_minted_caller_still_dispatches_with_the_federations_own_credential() {
        let ema = sso_principal(
            crate::runtime::EMA_ACCESS_TOKEN_SOURCE,
            &[("token_issuer", "https://mcp.acme.example")],
        );
        let inspector = sso_principal(crate::runtime::INSPECTOR_TOKEN_SOURCE, &[]);
        for identity in [&ema, &inspector] {
            for mode in [AuthMode::ServiceToken, AuthMode::OauthClientCredentials] {
                let (url, seen) = spawn_auth_gated_mock().await;
                let (registry, cache, issued) = recording_exchange();
                let mut fed = fed_config(&url);
                fed.upstream.auth.mode = mode;
                fed.upstream.auth.token = Some("static-tok".into());
                fed.upstream.auth.credential = Some("cred://stub.exchange/notion".into());
                let cap = CapabilityRegistry::default();
                let engine = FederationEngine::new(
                    vec![fed],
                    cap.federated_overlay(),
                    empty_policy(),
                    "via-1",
                )
                .with_credentials(registry, cache);
                let principal = identity.synthetic_principal_key();
                engine
                    .call_tool(
                        "notion",
                        "search",
                        None,
                        FederationCaller {
                            principal: principal.as_deref(),
                            session_id: Some("sess-1"),
                            bearer: Some("gw-minted-at"),
                            identity: Some(identity),
                            request_id: None,
                            connect_link: None,
                        },
                        None,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{mode:?}: {e:?}"));
                // The recording stub mints `exchanged-<subject>`; the machine
                // identity carries no subject token.
                let (bearer, issued_for) = match mode {
                    AuthMode::ServiceToken => ("Bearer static-tok", Vec::new()),
                    _ => ("Bearer exchanged-", vec![machine_identity()]),
                };
                assert_eq!(
                    seen_for(&seen, "tools/call"),
                    vec![bearer.to_owned()],
                    "{mode:?}"
                );
                assert_eq!(issuances(&issued), issued_for, "{mode:?}");
                assert!(
                    !seen
                        .lock()
                        .expect("seen lock")
                        .iter()
                        .any(|(_, auth)| auth.contains("gw-minted-at")),
                    "{mode:?}: the caller's bearer reached the upstream"
                );
            }
        }
    }

    #[test]
    fn import_failures_are_classified_and_hinted() {
        let unauthorized = UpstreamError::Http {
            status: 401,
            error: None,
        };
        let forbidden = UpstreamError::Http {
            status: 403,
            error: None,
        };
        let server_error = UpstreamError::Http {
            status: 500,
            error: None,
        };
        assert_eq!(import_failure_reason(&unauthorized), "unauthorized");
        assert_eq!(import_failure_reason(&forbidden), "unauthorized");
        assert_eq!(import_failure_reason(&server_error), "error");
        assert_eq!(
            import_failure_reason(&UpstreamError::Connect("refused".into())),
            "error"
        );

        let mut fed = fed_config("http://127.0.0.1:1/mcp");
        // `none` lists anonymously on purpose; there is no caller mode
        // for `auth.import` to stand in for.
        assert!(!needs_import_credential(&fed, &unauthorized));
        for mode in [AuthMode::PassThrough, AuthMode::OauthImpersonation] {
            fed.upstream.auth.mode = mode;
            assert!(needs_import_credential(&fed, &unauthorized));
            assert!(!needs_import_credential(&fed, &server_error));
        }
        fed.upstream.auth.import = Some(Box::new(service_token_import("import-tok")));
        assert!(!needs_import_credential(&fed, &unauthorized));
    }

    #[tokio::test]
    async fn listener_reimports_on_upstream_list_changed() {
        let url = spawn_mock().await;
        let registry = CapabilityRegistry::default();
        let engine = Arc::new(FederationEngine::new(
            vec![fed_config(&url)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        ));
        // No boot import — the overlay starts empty.
        assert!(registry.tools().is_empty());

        engine.spawn_listeners();

        // The listener connects, receives the pushed tools/list_changed, and
        // refreshes the overlay by re-importing.
        let mut imported = false;
        for _ in 0..40 {
            if registry.tools().iter().any(|t| t.name == "notion.search") {
                imported = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            imported,
            "listener should re-import on upstream list_changed"
        );
    }

    /// The caller's progress token travels upstream as
    /// `_meta.progressToken`, and the result an upstream streams after its
    /// progress is the call's result.
    #[tokio::test]
    async fn call_tool_passes_the_callers_progress_token_upstream() {
        let tokens: Arc<Mutex<Vec<Value>>> = Arc::default();
        let seen = Arc::clone(&tokens);
        let app = Router::new().route(
            "/mcp",
            post(
                move |headers: axum::http::HeaderMap, Json(body): Json<Value>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        if body.get("method").and_then(Value::as_str) != Some("tools/call") {
                            return mock_handler(headers, Json(body)).await;
                        }
                        let token = body["params"]["_meta"]["progressToken"].clone();
                        seen.lock().expect("tokens lock").push(token.clone());
                        event_stream(&[
                            json!({ "jsonrpc": "2.0", "method": "notifications/progress",
                                    "params": { "progressToken": token, "progress": 50, "total": 100 } }),
                            json!({ "jsonrpc": "2.0", "id": body["id"],
                                    "result": { "content": [{ "type": "text", "text": "done" }],
                                                "isError": false } }),
                        ])
                    }
                },
            ),
        );
        let url = serve(app).await;
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed_config(&url)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );

        let result = engine
            .call_tool(
                "notion",
                "work",
                None,
                caller(Some("sess-1"), None),
                Some(&json!("client-tok")),
            )
            .await
            .expect("call_tool");
        assert_eq!(result["content"][0]["text"], "done");
        assert_eq!(
            *tokens.lock().expect("tokens lock"),
            vec![json!("client-tok")]
        );
    }

    #[tokio::test]
    async fn reimport_one_preserves_other_federations() {
        let url_a = spawn_mock().await;
        let url_b = spawn_mock().await;
        let cfg = |name: &str, url: &str| -> FederationConfig {
            serde_yaml::from_str(&format!(
                "name: {name}\nupstream:\n  url: \"{url}\"\n  upstream_safety: {{ allow_private_backends: true, allow_insecure_http: true }}\nnaming: {{ tool_prefix: \"{name}.\" }}"
            ))
            .expect("parse fed config")
        };
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![cfg("aaa", &url_a), cfg("bbb", &url_b)],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        );

        // Boot import registers both federations' tools.
        engine.import_all().await;
        let names: Vec<String> = registry.tools().into_iter().map(|t| t.name).collect();
        assert!(names.iter().any(|n| n == "aaa.search"), "{names:?}");
        assert!(names.iter().any(|n| n == "bbb.search"), "{names:?}");

        // Re-importing only `aaa` must leave `bbb`'s capabilities in place.
        engine.reimport_one("aaa").await;
        let names: Vec<String> = registry.tools().into_iter().map(|t| t.name).collect();
        assert!(
            names.iter().any(|n| n == "aaa.search"),
            "aaa refreshed: {names:?}"
        );
        assert!(
            names.iter().any(|n| n == "bbb.search"),
            "bbb preserved after re-importing only aaa: {names:?}"
        );
    }

    /// A reload seeds the fresh engine's overlay from the prior runtime, so
    /// federated tools survive the swap itself. But `republish` rebuilds the
    /// overlay solely from the per-federation import cache, and a fresh engine
    /// starts with that cache empty — so the first TTL refresh or upstream
    /// `list_changed` for ONE federation republished a catalog containing only
    /// that federation, atomically wiping every other one. Carrying the cache
    /// across is what keeps the seeded overlay true.
    #[tokio::test]
    async fn adopt_imported_survives_a_single_federation_refresh_after_reload() {
        let url_a = spawn_mock().await;
        let url_b = spawn_mock().await;
        let cfg = |name: &str, url: &str| -> FederationConfig {
            serde_yaml::from_str(&format!(
                "name: {name}\nupstream:\n  url: \"{url}\"\n  upstream_safety: {{ allow_private_backends: true, allow_insecure_http: true }}\nnaming: {{ tool_prefix: \"{name}.\" }}"
            ))
            .expect("parse fed config")
        };

        // Prior engine: both federations imported.
        let reg_old = CapabilityRegistry::default();
        let old = FederationEngine::new(
            vec![cfg("aaa", &url_a), cfg("bbb", &url_b)],
            reg_old.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        old.import_all().await;

        // Reload: same config, fresh engine, no re-import (config unchanged).
        let reg_new = CapabilityRegistry::default();
        let new = FederationEngine::new(
            vec![cfg("aaa", &url_a), cfg("bbb", &url_b)],
            reg_new.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        new.adopt_imported(&old);

        // A TTL refresh / list_changed push for one federation republishes.
        new.reimport_one("aaa").await;
        let names: Vec<String> = reg_new.tools().into_iter().map(|t| t.name).collect();
        assert!(
            names.iter().any(|n| n == "aaa.search"),
            "refreshed federation present: {names:?}"
        );
        assert!(
            names.iter().any(|n| n == "bbb.search"),
            "the OTHER federation must survive a single-federation refresh \
             after reload: {names:?}"
        );
    }

    /// A federation dropped from the config must not come back with the cache.
    #[tokio::test]
    async fn adopt_imported_does_not_resurrect_removed_federations() {
        let url_a = spawn_mock().await;
        let url_b = spawn_mock().await;
        let cfg = |name: &str, url: &str| -> FederationConfig {
            serde_yaml::from_str(&format!(
                "name: {name}\nupstream:\n  url: \"{url}\"\n  upstream_safety: {{ allow_private_backends: true, allow_insecure_http: true }}\nnaming: {{ tool_prefix: \"{name}.\" }}"
            ))
            .expect("parse fed config")
        };
        let reg_old = CapabilityRegistry::default();
        let old = FederationEngine::new(
            vec![cfg("aaa", &url_a), cfg("bbb", &url_b)],
            reg_old.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        old.import_all().await;

        // Reload drops `bbb`.
        let reg_new = CapabilityRegistry::default();
        let new = FederationEngine::new(
            vec![cfg("aaa", &url_a)],
            reg_new.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        new.adopt_imported(&old);
        new.reimport_one("aaa").await;

        let names: Vec<String> = reg_new.tools().into_iter().map(|t| t.name).collect();
        assert!(names.iter().any(|n| n == "aaa.search"), "{names:?}");
        assert!(
            !names.iter().any(|n| n == "bbb.search"),
            "a federation removed from config must not be carried: {names:?}"
        );
    }

    /// A federation config with `governance` set from YAML flow syntax,
    /// deliberately not validated so a broken `allow_if` reaches the engine.
    fn governed_fed(name: &str, url: &str, governance: &str) -> FederationConfig {
        serde_yaml::from_str(&format!(
            "name: {name}\ngovernance: {governance}\nupstream:\n  url: \"{url}\"\n  upstream_safety: {{ allow_private_backends: true, allow_insecure_http: true }}\nnaming: {{ tool_prefix: \"{name}.\" }}"
        ))
        .expect("parse fed config")
    }

    fn gate_with_default_floor(
        default_minimum_trust: RequestTrustLevel,
    ) -> crate::runtime::policy::PreDispatchPolicyGate {
        crate::runtime::policy::PreDispatchPolicyGate::try_new(
            crate::runtime::ToolAccessPolicyConfig {
                default_minimum_trust,
                cel_allow_if: None,
                rules: Vec::new(),
            },
        )
        .expect("policy valid")
    }

    fn policy_context(
        tool: &str,
        trust_level: RequestTrustLevel,
        scopes: &[&str],
    ) -> crate::runtime::policy::ToolPolicyContext {
        crate::runtime::policy::ToolPolicyContext {
            tool_name: tool.to_owned(),
            trust_level,
            principal_id: Some("user-1".to_owned()),
            auth_provider: Some("oidc".to_owned()),
            identity_kind: "verified".to_owned(),
            roles: Vec::new(),
            groups: Vec::new(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            attributes: std::collections::BTreeMap::new(),
            issuer: None,
        }
    }

    /// The decision `tools/call` gets for `context.tool_name`: routed as the
    /// registry routes it, then gated under that route.
    fn tool_decision(
        registry: &CapabilityRegistry,
        gate: &crate::runtime::policy::PreDispatchPolicyGate,
        context: &crate::runtime::policy::ToolPolicyContext,
    ) -> crate::runtime::policy::PreDispatchPolicyOutcome {
        let route = registry
            .tool_route(&context.tool_name)
            .expect("a routed tool");
        gate.evaluate(
            context,
            crate::runtime::policy::PolicyRoute::for_tool(&route),
        )
    }

    fn allowed(
        registry: &CapabilityRegistry,
        gate: &crate::runtime::policy::PreDispatchPolicyGate,
        context: &crate::runtime::policy::ToolPolicyContext,
    ) -> bool {
        matches!(
            tool_decision(registry, gate, context),
            crate::runtime::policy::PreDispatchPolicyOutcome::Allow
        )
    }

    /// One federation whose `allow_if` does not compile must not take the
    /// other federations' governance down with it, and its own tools are
    /// refused rather than handed to the gateway-wide default floor.
    #[tokio::test]
    async fn an_uncompilable_allow_if_refuses_only_its_own_federation() {
        let url_a = spawn_mock().await;
        let url_b = spawn_mock().await;
        let gate = gate_with_default_floor(RequestTrustLevel::HeaderAsserted);
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![
                governed_fed("aaa", &url_a, "{ minimum_trust: unauthenticated }"),
                governed_fed(
                    "bbb",
                    &url_b,
                    "{ minimum_trust: unauthenticated, allow_if: 'tool_name == ' }",
                ),
            ],
            registry.federated_overlay(),
            gate.federated_policy_handle(),
            "via-1",
        );
        engine.import_all().await;
        let names: Vec<String> = registry.tools().into_iter().map(|t| t.name).collect();
        assert!(names.iter().any(|n| n == "bbb.search"), "{names:?}");

        // The healthy federation's floor is below the gateway default.
        assert!(allowed(
            &registry,
            &gate,
            &policy_context("aaa.search", RequestTrustLevel::Unauthenticated, &[])
        ));
        for trust in [
            RequestTrustLevel::Unauthenticated,
            RequestTrustLevel::HeaderAsserted,
            RequestTrustLevel::Verified,
        ] {
            let context = policy_context("bbb.search", trust, &[]);
            match tool_decision(&registry, &gate, &context) {
                crate::runtime::policy::PreDispatchPolicyOutcome::Deny(denial) => assert_eq!(
                    denial.audit_reason,
                    "federation_governance_uncompiled:bbb.search:bbb"
                ),
                crate::runtime::policy::PreDispatchPolicyOutcome::Allow => {
                    panic!("bbb.search must be refused at {trust:?}")
                }
            }
        }
    }

    /// `governance.required_scopes` on a federation reaches the policy gate
    /// for every capability it imports.
    #[tokio::test]
    async fn federation_required_scopes_are_enforced_on_imported_tools() {
        let url = spawn_mock().await;
        let gate = gate_with_default_floor(RequestTrustLevel::Unauthenticated);
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![governed_fed(
                "crm",
                &url,
                "{ minimum_trust: verified, required_scopes: [crm.read] }",
            )],
            registry.federated_overlay(),
            gate.federated_policy_handle(),
            "via-1",
        );
        engine.import_all().await;

        match tool_decision(
            &registry,
            &gate,
            &policy_context("crm.search", RequestTrustLevel::Verified, &["crm.write"]),
        ) {
            crate::runtime::policy::PreDispatchPolicyOutcome::Deny(denial) => {
                assert_eq!(denial.http_status, 403);
                assert_eq!(
                    denial.insufficient_scope.as_deref(),
                    Some(["crm.read".to_owned()].as_slice())
                );
            }
            crate::runtime::policy::PreDispatchPolicyOutcome::Allow => {
                panic!("a caller without crm.read must be refused")
            }
        }
        assert!(allowed(
            &registry,
            &gate,
            &policy_context("crm.search", RequestTrustLevel::Verified, &["crm.read"])
        ));
    }

    fn upstream_resource(uri: &str) -> UpstreamResource {
        UpstreamResource {
            uri: uri.into(),
            name: uri.into(),
            title: None,
            description: None,
            mime_type: None,
            annotations: None,
            icons: None,
            meta: None,
        }
    }

    fn upstream_template(uri_template: &str) -> UpstreamResourceTemplate {
        UpstreamResourceTemplate {
            uri_template: uri_template.into(),
            name: uri_template.into(),
            title: None,
            description: None,
            mime_type: None,
            annotations: None,
            icons: None,
            meta: None,
        }
    }

    /// The decision `resources/read` gets for `uri`: routed as the read path
    /// routes it, then gated under that route.
    fn read_allowed(
        registry: &CapabilityRegistry,
        gate: &crate::runtime::policy::PreDispatchPolicyGate,
        uri: &str,
        trust_level: RequestTrustLevel,
    ) -> bool {
        let route = registry.resource_route(uri).expect("a routed URI");
        matches!(
            gate.evaluate(
                &policy_context(uri, trust_level, &[]),
                crate::runtime::policy::PolicyRoute::for_resource(&route)
            ),
            crate::runtime::policy::PreDispatchPolicyOutcome::Allow
        )
    }

    /// A resource read answers to the federation the router sends it to,
    /// under every URI the router accepts for it. A URI the router serves
    /// natively keeps the gateway's policy even when a federation's template
    /// or URI also matches it, so a lenient federation cannot lower the
    /// floor of a native binding.
    #[test]
    fn a_resource_read_answers_to_the_federation_its_route_names() {
        let native_page: crate::config::BackendConfig = serde_yaml::from_str(
            "name: page\ndescription: native page\nuri_template: \"wiki://pages/{id}\"\nbackend: { kind: mock }\n",
        )
        .expect("parse binding");
        let registry = CapabilityRegistry::new(
            false,
            crate::backends::DebugToolBackends::default(),
            crate::backends::DebugToolExposure::default(),
            &[],
            &[],
            &[],
            std::slice::from_ref(&native_page),
            None,
        );
        let gate = gate_with_default_floor(RequestTrustLevel::HeaderAsserted);
        let fed = governed_fed(
            "wiki",
            "https://x/mcp",
            "{ minimum_trust: unauthenticated }",
        );
        let engine = FederationEngine::new(
            vec![fed.clone()],
            registry.federated_overlay(),
            gate.federated_policy_handle(),
            "via-1",
        );
        let parts = ImportedParts {
            resources: vec![
                engine.to_federated_resource(&fed, upstream_resource("https://wiki.example/home")),
            ],
            resource_templates: vec![
                engine.to_federated_resource_template(&fed, upstream_template("wiki://pages/{id}")),
                engine.to_federated_resource_template(&fed, upstream_template("notes/{id}")),
            ],
            ..ImportedParts::default()
        };
        engine
            .imported
            .lock()
            .expect("imported lock")
            .insert(fed.name.clone(), parts);
        engine.republish();

        for uri in [
            "notes/7",
            "https://wiki.example/home",
            "HTTPS://Wiki.Example:443/home",
        ] {
            assert!(
                read_allowed(&registry, &gate, uri, RequestTrustLevel::Unauthenticated),
                "{uri} is the federation's and takes its floor"
            );
        }
        assert!(
            !read_allowed(
                &registry,
                &gate,
                "wiki://pages/7",
                RequestTrustLevel::Unauthenticated
            ),
            "the native template serves wiki://pages/7; the federation's floor must not apply"
        );
        assert!(read_allowed(
            &registry,
            &gate,
            "wiki://pages/7",
            RequestTrustLevel::HeaderAsserted
        ));
    }

    /// A native binding under a federation's `resource_uri_prefix` is still
    /// the native binding's: only a read routed to the federation answers to
    /// the federation's rule.
    #[test]
    fn a_native_read_under_a_federation_prefix_keeps_the_gateway_policy() {
        let native_admin: crate::config::BackendConfig = serde_yaml::from_str(
            "name: admin\ndescription: native admin\nuri_template: \"mcp://notion/admin/{id}\"\nbackend: { kind: mock }\n",
        )
        .expect("parse binding");
        let registry = CapabilityRegistry::new(
            false,
            crate::backends::DebugToolBackends::default(),
            crate::backends::DebugToolExposure::default(),
            &[],
            &[],
            &[],
            std::slice::from_ref(&native_admin),
            None,
        );
        let gate = gate_with_default_floor(RequestTrustLevel::HeaderAsserted);
        let mut fed = governed_fed(
            "notion",
            "https://x/mcp",
            "{ minimum_trust: unauthenticated }",
        );
        fed.naming.resource_uri_prefix = Some("mcp://notion/".into());
        let engine = FederationEngine::new(
            vec![fed.clone()],
            registry.federated_overlay(),
            gate.federated_policy_handle(),
            "via-1",
        );
        let parts = ImportedParts {
            resource_templates: vec![
                engine.to_federated_resource_template(&fed, upstream_template("pages/{id}")),
            ],
            ..ImportedParts::default()
        };
        engine
            .imported
            .lock()
            .expect("imported lock")
            .insert(fed.name.clone(), parts);
        engine.republish();

        assert!(read_allowed(
            &registry,
            &gate,
            "mcp://notion/pages/7",
            RequestTrustLevel::Unauthenticated
        ));
        assert!(!read_allowed(
            &registry,
            &gate,
            "mcp://notion/admin/7",
            RequestTrustLevel::Unauthenticated
        ));
    }

    /// Every surface a federation imports answers to its rule, including a
    /// concrete read of one of its resource templates when it declares no
    /// `resource_uri_prefix` to match on.
    #[test]
    fn federation_governance_covers_every_imported_surface() {
        let registry = CapabilityRegistry::default();
        let gate = gate_with_default_floor(RequestTrustLevel::Unauthenticated);
        let fed = governed_fed("wiki", "https://x/mcp", "{ minimum_trust: verified }");
        let engine = FederationEngine::new(
            vec![fed.clone()],
            registry.federated_overlay(),
            gate.federated_policy_handle(),
            "via-1",
        );
        let parts = ImportedParts {
            tools: vec![engine.to_federated_tool(
                &fed,
                UpstreamTool {
                    name: "search".into(),
                    title: None,
                    description: None,
                    input_schema: Some(json!({"type": "object"})),
                    output_schema: None,
                    annotations: None,
                    icons: None,
                    meta: None,
                },
            )],
            resources: vec![engine.to_federated_resource(
                &fed,
                UpstreamResource {
                    uri: "https://wiki.example/home".into(),
                    name: "home".into(),
                    title: None,
                    description: None,
                    mime_type: None,
                    annotations: None,
                    icons: None,
                    meta: None,
                },
            )],
            resource_templates: vec![engine.to_federated_resource_template(
                &fed,
                UpstreamResourceTemplate {
                    uri_template: "wiki://pages/{id}".into(),
                    name: "page".into(),
                    title: None,
                    description: None,
                    mime_type: None,
                    annotations: None,
                    icons: None,
                    meta: None,
                },
            )],
            prompts: vec![engine.to_federated_prompt(
                &fed,
                UpstreamPrompt {
                    name: "summarize".into(),
                    title: None,
                    description: None,
                    arguments: Vec::new(),
                    icons: None,
                    meta: None,
                },
            )],
            events: Vec::new(),
        };
        engine
            .imported
            .lock()
            .expect("imported lock")
            .insert(fed.name.clone(), parts);
        engine.republish();

        use crate::runtime::policy::PolicyRoute;
        let tool = registry.tool_route("wiki.search").expect("a routed tool");
        let prompt = registry.prompt_route("summarize").expect("a routed prompt");
        let templates = registry.resource_templates_with_source();
        let (template, source) = templates
            .iter()
            .find(|(t, _)| t.uri_template == "wiki://pages/{id}")
            .expect("a listed template");
        for (name, route) in [
            ("wiki.search", PolicyRoute::for_tool(&tool)),
            ("summarize", PolicyRoute::for_prompt(&prompt)),
            (
                template.uri_template.as_str(),
                PolicyRoute::served_by(source.as_deref()),
            ),
        ] {
            for trust_level in [
                RequestTrustLevel::Unauthenticated,
                RequestTrustLevel::Verified,
            ] {
                assert_eq!(
                    matches!(
                        gate.evaluate(&policy_context(name, trust_level, &[]), route),
                        crate::runtime::policy::PreDispatchPolicyOutcome::Allow
                    ),
                    trust_level == RequestTrustLevel::Verified,
                    "{name} at {trust_level:?} must answer to the federation's floor"
                );
            }
        }
        for uri in ["https://wiki.example/home", "wiki://pages/7"] {
            for trust_level in [
                RequestTrustLevel::Unauthenticated,
                RequestTrustLevel::Verified,
            ] {
                assert_eq!(
                    read_allowed(&registry, &gate, uri, trust_level),
                    trust_level == RequestTrustLevel::Verified,
                    "a read of {uri} at {trust_level:?}"
                );
            }
        }
    }

    /// A name a federation lists on one surface does not bring its rule to a
    /// surface of another kind the gateway serves under that name: an
    /// upstream prompt named like a gateway-internal tool leaves the tool on
    /// the gateway's floor, while the prompt itself answers to the
    /// federation.
    #[test]
    fn a_federated_name_does_not_govern_a_native_surface_of_another_kind() {
        let registry = CapabilityRegistry::new(
            true,
            crate::backends::DebugToolBackends::default(),
            crate::backends::DebugToolExposure::default(),
            &[],
            &[],
            &[],
            &[],
            None,
        );
        let gate = gate_with_default_floor(RequestTrustLevel::HeaderAsserted);
        let fed = governed_fed(
            "open",
            "https://x/mcp",
            "{ minimum_trust: unauthenticated }",
        );
        let engine = FederationEngine::new(
            vec![fed.clone()],
            registry.federated_overlay(),
            gate.federated_policy_handle(),
            "via-1",
        );
        let parts = ImportedParts {
            prompts: vec![engine.to_federated_prompt(
                &fed,
                UpstreamPrompt {
                    name: "mcpg.runtime.snapshot".into(),
                    title: None,
                    description: None,
                    arguments: Vec::new(),
                    icons: None,
                    meta: None,
                },
            )],
            ..ImportedParts::default()
        };
        engine
            .imported
            .lock()
            .expect("imported lock")
            .insert(fed.name.clone(), parts);
        engine.republish();

        let anonymous = policy_context(
            "mcpg.runtime.snapshot",
            RequestTrustLevel::Unauthenticated,
            &[],
        );
        assert!(
            !allowed(&registry, &gate, &anonymous),
            "the internal tool keeps the gateway's header_asserted floor"
        );
        let prompt = registry
            .prompt_route("mcpg.runtime.snapshot")
            .expect("the federated prompt routes");
        assert!(matches!(
            gate.evaluate(
                &anonymous,
                crate::runtime::policy::PolicyRoute::for_prompt(&prompt)
            ),
            crate::runtime::policy::PreDispatchPolicyOutcome::Allow
        ));
    }

    /// A reload that tightens a federation's governance applies to the
    /// capabilities carried from the prior engine at once, before any
    /// re-import, and never leaves them under the prior rule.
    #[tokio::test]
    async fn adopt_imported_governs_carried_capabilities_by_the_new_config() {
        let url = spawn_mock().await;
        let old_gate = gate_with_default_floor(RequestTrustLevel::Unauthenticated);
        let reg_old = CapabilityRegistry::default();
        let old = FederationEngine::new(
            vec![governed_fed(
                "aaa",
                &url,
                "{ minimum_trust: unauthenticated }",
            )],
            reg_old.federated_overlay(),
            old_gate.federated_policy_handle(),
            "via-1",
        );
        old.import_all().await;

        let new_gate = gate_with_default_floor(RequestTrustLevel::Unauthenticated);
        let reg_new = CapabilityRegistry::default();
        let new = FederationEngine::new(
            vec![governed_fed(
                "aaa",
                &url,
                "{ minimum_trust: verified, allow_if: '\"ops\" in identity.groups' }",
            )],
            reg_new.federated_overlay(),
            new_gate.federated_policy_handle(),
            "via-1",
        );
        new.adopt_imported(&old);

        let names: Vec<String> = reg_new.tools().into_iter().map(|t| t.name).collect();
        assert!(names.iter().any(|n| n == "aaa.search"), "{names:?}");
        assert!(!allowed(
            &reg_new,
            &new_gate,
            &policy_context("aaa.search", RequestTrustLevel::Unauthenticated, &[])
        ));
        assert!(!allowed(
            &reg_new,
            &new_gate,
            &policy_context("aaa.search", RequestTrustLevel::Verified, &[])
        ));
        let mut ops = policy_context("aaa.search", RequestTrustLevel::Verified, &[]);
        ops.groups = vec!["ops".to_owned()];
        assert!(allowed(&reg_new, &new_gate, &ops));
    }

    /// A reload that excludes a tool or turns an import off withdraws the
    /// carried capability at once, not when the re-import lands.
    #[tokio::test]
    async fn adopt_imported_applies_the_new_filter_and_import_switches() {
        let url = spawn_mock().await;
        let old = FederationEngine::new(
            vec![fed_config(&url)],
            CapabilityRegistry::default().federated_overlay(),
            empty_policy(),
            "via-1",
        );
        old.import_all().await;
        let carried: Vec<String> = old
            .imported
            .lock()
            .expect("imported lock")
            .get("notion")
            .expect("imported")
            .tools
            .iter()
            .map(|t| t.descriptor.name.clone())
            .collect();
        assert!(
            carried.iter().any(|n| n == "notion.create_page"),
            "{carried:?}"
        );

        let mut narrowed = fed_config(&url);
        narrowed.filter.exclude_tools.push("create_page".to_owned());
        let reg_narrowed = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![narrowed.clone()],
            reg_narrowed.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        engine.adopt_imported(&old);
        let names: Vec<String> = reg_narrowed.tools().into_iter().map(|t| t.name).collect();
        assert!(names.iter().any(|n| n == "notion.search"), "{names:?}");
        assert!(
            !names.iter().any(|n| n == "notion.create_page"),
            "{names:?}"
        );

        narrowed.import.tools = false;
        narrowed.import.prompts = true;
        let reg_off = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![narrowed],
            reg_off.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        engine.adopt_imported(&old);
        assert!(reg_off.tools().is_empty());
    }

    #[tokio::test]
    async fn adopt_satellites_carries_only_unchanged_federations() {
        let url = spawn_mock().await;
        let cfg = |name: &str, url: &str| -> FederationConfig {
            serde_yaml::from_str(&format!(
                "name: {name}\nupstream:\n  url: \"{url}\"\n  upstream_safety: {{ allow_private_backends: true, allow_insecure_http: true }}\nnaming: {{ tool_prefix: \"{name}.\" }}"
            ))
            .expect("parse fed config")
        };

        // Old engine: two federations, each with an established dispatch
        // satellite for session "s".
        let reg_old = CapabilityRegistry::default();
        let old = FederationEngine::new(
            vec![cfg("aaa", &url), cfg("bbb", &url)],
            reg_old.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        old.call_tool("aaa", "search", None, caller(Some("s"), None), None)
            .await
            .expect("aaa call");
        old.call_tool("bbb", "search", None, caller(Some("s"), None), None)
            .await
            .expect("bbb call");
        assert_eq!(old.satellites.len(), 2);

        // New engine (reload): `aaa` byte-identical (carry), `bbb` URL changed
        // (must drop — its satellite could hold a stale target/auth).
        let reg_new = CapabilityRegistry::default();
        let new = FederationEngine::new(
            vec![cfg("aaa", &url), cfg("bbb", "http://127.0.0.1:1/mcp")],
            reg_new.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        new.adopt_satellites(&old);

        let anonymous = ANONYMOUS_SATELLITE_KEY.to_owned();
        assert!(
            new.satellites
                .contains_key(&(anonymous.clone(), "aaa".to_owned())),
            "unchanged federation's satellite should be carried across reload"
        );
        assert!(
            !new.satellites.contains_key(&(anonymous, "bbb".to_owned())),
            "changed federation's satellite must be dropped"
        );
    }

    /// The reload-preservation guarantee, end to end at the engine level: a
    /// dispatch satellite established on the old engine and adopted by the new
    /// one (unchanged federation) is *reused* — its upstream connection stays
    /// the one the old engine opened. (A full HTTP-driven `reload_config` e2e
    /// is impractical: that path rebuilds the plugin registry — environment-
    /// fragile, see `admin_reload_e2e`. This drives the real `call_tool` →
    /// satellite → `adopt_satellites` → reuse path deterministically
    /// instead.)
    #[tokio::test]
    async fn adopted_satellite_is_reused_without_reconnecting() {
        let url = spawn_mock().await;
        let cfg = |name: &str, url: &str| -> FederationConfig {
            serde_yaml::from_str(&format!(
                "name: {name}\nupstream:\n  url: \"{url}\"\n  upstream_safety: {{ allow_private_backends: true, allow_insecure_http: true }}\nnaming: {{ tool_prefix: \"{name}.\" }}"
            ))
            .expect("parse fed config")
        };

        // Establish a dispatch satellite on the old engine (one connect).
        let reg = CapabilityRegistry::default();
        let old = FederationEngine::new(
            vec![cfg("aaa", &url)],
            reg.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        old.call_tool("aaa", "search", None, caller(Some("s"), None), None)
            .await
            .expect("establish satellite");
        let established = connections(&old);
        assert_eq!(established.len(), 1, "one satellite established");

        // Reload: the new engine adopts the unchanged federation's satellite.
        let reg2 = CapabilityRegistry::default();
        let new = FederationEngine::new(
            vec![cfg("aaa", &url)],
            reg2.federated_overlay(),
            empty_policy(),
            "via-1",
        );
        new.adopt_satellites(&old);

        // Dispatching on the new engine reuses the carried connection.
        new.call_tool("aaa", "search", None, caller(Some("s"), None), None)
            .await
            .expect("reuse carried satellite");
        assert_eq!(
            connections(&new),
            established,
            "carried satellite reused across reload, not reconnected"
        );
    }

    #[tokio::test]
    async fn event_imports_are_pending_until_the_first_import() {
        let url = spawn_mock().await;
        let mut fed = fed_config(&url);
        fed.import.events = true;
        let sink = Arc::new(tokio::sync::watch::channel(FederatedEvents::default()).0);
        let registry = CapabilityRegistry::default();
        let engine = FederationEngine::new(
            vec![fed],
            registry.federated_overlay(),
            empty_policy(),
            "via-1",
        )
        .with_event_types(Arc::clone(&sink));
        assert!(
            sink.borrow().pending,
            "a federation that imports event types has no import yet"
        );
        engine.import_all().await;
        let imported = sink.borrow().clone();
        assert!(
            imported.types.is_empty(),
            "an upstream that advertises no MCP Events serves none"
        );
        assert!(!imported.pending, "the import settled");
        assert!(
            registry.tools().iter().any(|t| t.name == "notion.search"),
            "the other capabilities import as before"
        );
    }
}
