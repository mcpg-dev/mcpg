//! Unauthenticated discovery surfaces.
//!
//! OAuth 2.1 Protected Resource Metadata (RFC 9728) and Authorization Server
//! Metadata (RFC 8414), the token, revocation and client registration
//! endpoints, and the MCP registry `v0.1` catalog view of this gateway's own
//! servers.

use super::*;

/// AAuth resource metadata (draft-hardt-oauth-aauth-protocol).
///
/// Serves the operator-declared document at
/// `GET /.well-known/aauth-resource.json`, letting an AAuth agent that knows
/// only this gateway's hostname learn the credential flow (`access_mode`),
/// the signature window, any extra covered components, exactly which
/// signature algorithms the verifier accepts, the scopes it grants, and the
/// endpoints of its resource role (`jwks_uri`, `authorization_endpoint`,
/// `revocation_endpoint`) — before its first signed call.
pub(crate) async fn aauth_resource_metadata_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Response {
    let runtime = state.runtime.load();
    let Some(resource) = runtime.aauth_resource() else {
        // The route is only mounted when configured; a config reload that
        // removed the block still answers coherently.
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "aauth resource metadata not configured",
            })),
        )
            .into_response();
    };
    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "public, max-age=300")],
        Json(resource.metadata_document()),
    )
        .into_response()
}

/// The resource's JWKS at `GET /.well-known/aauth-jwks.json` — the public
/// half of the key that signs resource tokens. Person servers verify our
/// resource tokens against it (discovered through `aauth-resource.json`).
pub(crate) async fn aauth_jwks_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Response {
    let runtime = state.runtime.load();
    let Some(resource) = runtime.aauth_resource() else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "public, max-age=300")],
        Json(resource.jwks_document().clone()),
    )
        .into_response()
}

/// AAuth authorization endpoint (`POST /aauth/authorize`).
///
/// An agent that holds a person token for this gateway asks for a resource
/// token naming the `scope` it wants; it takes that token to its person
/// server, which returns an auth token the agent then signs with. The
/// request MUST be signed with a person token — a caller presenting only an
/// agent token (or nothing) is answered `401` with
/// `AAuth-Requirement: requirement=person-token`.
pub(crate) async fn aauth_authorize_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let runtime = state.runtime.load();
    let Some(resource) = runtime.aauth_resource() else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let (parts, body) = req.into_parts();
    let body = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return axum::http::StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let connection =
        crate::transports::attested::ConnectionFacts::from_extensions(&parts.extensions);
    let trust_subject_header = state.config.load().gateway.server.trust_subject_header;
    let ctx = match crate::transports::http_request_context(
        &parts.headers,
        &runtime,
        connection,
        trust_subject_header,
        &parts.method,
        parts.uri.path_and_query().map(|pq| pq.as_str()),
        None,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    // The protocol requires a person token here. Anything else is told so.
    let is_person = matches!(
        crate::runtime::aauth_resource::AauthTokenType::of(&ctx.identity),
        Some(crate::runtime::aauth_resource::AauthTokenType::Person)
    );
    if !is_person {
        return aauth_problem(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_request",
            "the authorization endpoint requires a person token presented via Signature-Key",
            &[("aauth-requirement", "requirement=person-token")],
        );
    }

    #[derive(serde::Deserialize)]
    struct AuthorizeBody {
        scope: String,
        #[serde(default)]
        account: Option<String>,
    }
    let parsed: AuthorizeBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => {
            return aauth_problem(
                axum::http::StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("body must be JSON with a `scope` string: {e}"),
                &[],
            );
        }
    };
    let scopes: Vec<String> = parsed.scope.split_whitespace().map(str::to_owned).collect();
    if scopes.is_empty() {
        return aauth_problem(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_request",
            "`scope` must name at least one scope value",
            &[],
        );
    }
    match resource.mint_resource_token(&ctx.identity, &scopes, parsed.account.as_deref()) {
        Ok(token) => (
            axum::http::StatusCode::OK,
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({ "resource_token": token })),
        )
            .into_response(),
        Err(crate::runtime::aauth_resource::MintRefusal::UnknownScope(s)) => aauth_problem(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_scope",
            &format!("scope {s:?} is not one this resource grants (see scope_descriptions)"),
            &[],
        ),
        Err(crate::runtime::aauth_resource::MintRefusal::PersonTokenRequired) => aauth_problem(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_request",
            "a verified person token is required before a resource token can be issued",
            &[("aauth-requirement", "requirement=person-token")],
        ),
        Err(crate::runtime::aauth_resource::MintRefusal::NoSigningKey) => aauth_problem(
            axum::http::StatusCode::NOT_FOUND,
            "invalid_request",
            "this resource does not issue resource tokens (no signing key configured)",
            &[],
        ),
    }
}

/// AAuth revocation endpoint (`POST /aauth/revoke`).
///
/// A person server (or access server) tells this resource that a token it
/// issued is revoked, by `(iss, jti)`, in a request signed as itself. Only
/// the issuer of a token may revoke it. Answers `200` whether or not the
/// token was ever seen — a revocation that arrives before the token does
/// must not be lost — and denies every later request presenting it.
pub(crate) async fn aauth_revoke_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let runtime = state.runtime.load();
    let Some(resource) = runtime.aauth_resource() else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let (parts, body) = req.into_parts();
    let body = match axum::body::to_bytes(body, 16 * 1024).await {
        Ok(b) => b,
        Err(_) => return axum::http::StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(n, v)| {
            v.to_str()
                .ok()
                .map(|v| (n.as_str().to_owned(), v.to_owned()))
        })
        .collect();
    let authority = parts
        .headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| {
            let lowered = h.trim().to_ascii_lowercase();
            lowered
                .strip_suffix(":443")
                .map(str::to_owned)
                .unwrap_or(lowered)
        })
        .unwrap_or_default();
    let query = parts
        .uri
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    match resource
        .verify_revocation(
            parts.method.as_str(),
            &authority,
            parts.uri.path(),
            &query,
            &headers,
            &body,
        )
        .await
    {
        Ok((iss, jti)) => {
            // Keep the entry for the longest token lifetime the protocol
            // allows to be outstanding under this issuer.
            let until =
                mcpg_aauth_core::now_unix() + mcpg_aauth_core::tokens::AGENT_TOKEN_MAX_TTL_SECS;
            resource.revoke(&iss, &jti, until);
            tracing::info!(iss = %iss, jti = %jti, "AAuth token revoked by its issuer");
            (
                axum::http::StatusCode::OK,
                [(axum::http::header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({ "revoked": true })),
            )
                .into_response()
        }
        Err(e) => {
            let mut sig_error = format!("error={}", e.code.as_str());
            if let Some(required) = &e.required_input {
                let refs: Vec<&str> = required.iter().map(|s| s.as_str()).collect();
                sig_error.push_str(&format!(
                    ", required_input={}",
                    mcpg_aauth_core::sfv::serialize_string_list(&refs)
                ));
            }
            let mut extra: Vec<(&str, String)> = vec![("signature-error", sig_error)];
            if e.code == mcpg_aauth_core::sig::SigErrorCode::UnsupportedScheme {
                extra.push(("accept-signature-scheme", "jwks_uri".to_owned()));
            }
            let extra_refs: Vec<(&str, &str)> =
                extra.iter().map(|(n, v)| (*n, v.as_str())).collect();
            aauth_problem(
                axum::http::StatusCode::UNAUTHORIZED,
                e.code.as_str(),
                &e.detail,
                &extra_refs,
            )
        }
    }
}

/// An RFC 9457 problem response in the AAuth error shape (`error` + `detail`
/// members) with any extra headers.
fn aauth_problem(
    status: axum::http::StatusCode,
    error: &str,
    detail: &str,
    extra_headers: &[(&str, &str)],
) -> Response {
    let mut resp = (
        status,
        Json(serde_json::json!({
            "error": error,
            "detail": detail,
            "status": status.as_u16(),
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/problem+json"),
    );
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    for (name, value) in extra_headers {
        if let (Ok(n), Ok(v)) = (
            axum::http::HeaderName::try_from(*name),
            axum::http::HeaderValue::try_from(*value),
        ) {
            resp.headers_mut().append(n, v);
        }
    }
    resp
}

/// `GET /.well-known/poppy.json`: the Personal Agent Protocol document of
/// `governance.access.personal_agent.discovery` (PAP §3), or 404 while it
/// is unset.
pub(crate) async fn poppy_document_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Response {
    let config = state.config.load();
    let Some(document) = config
        .governance
        .access
        .personal_agent
        .as_ref()
        .and_then(|profile| profile.poppy_document())
    else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "poppy.json not configured",
                "detail": "set governance.access.personal_agent.discovery.document",
            })),
        )
            .into_response();
    };
    (
        [(axum::http::header::CACHE_CONTROL, "max-age=300")],
        Json(document),
    )
        .into_response()
}

/// OAuth 2.1 Protected Resource Metadata (RFC 9728).
///
/// Returns JSON document at `GET /.well-known/oauth-protected-resource` that lets
/// MCP clients discover which authorization server(s) protect this gateway.
/// The published `resource` is the configured identifier bound to the
/// hostname the request arrived on (a client compares it with the URL it
/// connected to, RFC 9728 §3.3), falling back to the canonical one.
pub(crate) async fn oauth_protected_resource_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    let config = state.config.load();

    // RFC 8707/9728: the published `resource` MUST be the canonical
    // external URL the authorization server binds tokens to as `aud`.
    // A `bind_address`-derived value (e.g. `0.0.0.0:8080`) would not
    // match any real token audience, so audience-bound validation would
    // silently fail. Require an explicit, validated
    // `resource_metadata.resource`; refuse to publish a guessed value.
    let Some(ref rm) = config.governance.access.resource_metadata else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "protected resource metadata not configured",
                "detail": "set governance.access.resource_metadata.resource to the canonical \
                           external URL of this gateway (RFC 9728)",
            })),
        )
            .into_response();
    };
    let mut auth_servers = rm.authorization_servers.clone();
    // Fall back to OIDC provider issuers if authorization_servers is empty.
    if auth_servers.is_empty() {
        auth_servers = derive_authorization_servers(&config.governance.access);
    }
    let host = super::request_host(&headers, config.gateway.server.trust_proxy_ip);
    let mut document = serde_json::json!({
        "resource": rm.resource_for_host(host.as_deref()),
        "authorization_servers": auth_servers,
        "scopes_supported": rm.scopes_supported,
        "bearer_methods_supported": rm.bearer_methods_supported,
    });
    // RFC 9728 §2: while the embedded authorization server binds tokens,
    // or `governance.access.dpop` covers the other verifiers, this resource
    // takes tokens with the DPoP scheme.
    let access = &config.governance.access;
    let embedded_dpop = access
        .authorization_server
        .as_ref()
        .map(|authz| &authz.dpop)
        .filter(|dpop| dpop.enabled);
    let external_dpop = access.dpop.as_ref().filter(|dpop| dpop.enabled);
    if embedded_dpop.is_some() || external_dpop.is_some() {
        let runtime = state.runtime.load();
        let identity_plugins = runtime.plugin_registry().has_identity_plugins();
        let mut algs: Vec<&str> = Vec::new();
        for alg in embedded_dpop
            .into_iter()
            .chain(external_dpop)
            .flat_map(|dpop| dpop.allowed_algs.iter())
        {
            if !algs.contains(&alg.as_str()) {
                algs.push(alg);
            }
        }
        let required = match external_dpop {
            None => {
                embedded_dpop.is_some_and(|dpop| dpop.required)
                    && embedded_server_only(access, &auth_servers, identity_plugins)
            }
            Some(external) => {
                external.required
                    && !identity_plugins
                    && access
                        .authorization_server
                        .as_ref()
                        .is_none_or(|authz| authz.dpop.enabled && authz.dpop.required)
            }
        };
        document["dpop_signing_alg_values_supported"] = serde_json::json!(algs);
        document["dpop_bound_access_tokens_required"] = serde_json::json!(required);
    }
    // RFC 9728 §2: the authorization details types this resource's own
    // tokens may be limited to.
    if let Some(details) = config
        .governance
        .access
        .authorization_server
        .as_ref()
        .map(|authz| &authz.authorization_details)
        .filter(|details| details.enabled())
    {
        let types: Vec<&str> = details
            .types
            .iter()
            .map(|rule| rule.type_name.as_str())
            .collect();
        document["authorization_details_types_supported"] = serde_json::json!(types);
    }
    Json(document).into_response()
}

/// The one server entry the registry surface publishes: this gateway.
/// `None` when no canonical MCP URL is resolvable
/// (`mcp.registry.url` unset and no
/// `governance.access.resource_metadata.resource`).
pub(crate) fn served_registry_entry(
    config: &crate::config::AppConfig,
) -> Option<serde_json::Value> {
    let served = &config.mcp.registry;
    let url = served.url.clone().or_else(|| {
        config
            .governance
            .access
            .resource_metadata
            .as_ref()
            .map(|rm| rm.resource.clone())
    })?;
    let mut server = serde_json::json!({
        "name": served.name,
        "version": env!("CARGO_PKG_VERSION"),
        "remotes": [{ "type": "streamable-http", "url": url }],
    });
    if let Some(description) = served.description.as_deref() {
        server["description"] = serde_json::json!(description);
    }
    Some(serde_json::json!({
        "server": server,
        "_meta": {
            "io.modelcontextprotocol.registry/official": {
                "status": "active",
                "isLatest": true,
            }
        }
    }))
}

/// The `$schema` of a Server Card.
pub(crate) const SERVER_CARD_SCHEMA: &str =
    "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json";
/// The media type a Server Card is served as.
pub(crate) const SERVER_CARD_MEDIA_TYPE: &str = "application/mcp-server-card+json";
/// The path of the Server Card under the MCP endpoint.
pub(crate) const SERVER_CARD_SUFFIX: &str = "/server-card";

/// The public URL of the MCP endpoint: `mcp.registry.url`, else
/// `governance.access.resource_metadata.resource`, else
/// `gateway.server.canonical_url` with the MCP path.
fn public_mcp_url(config: &crate::config::AppConfig) -> Option<String> {
    config
        .mcp
        .registry
        .url
        .clone()
        .or_else(|| {
            config
                .governance
                .access
                .resource_metadata
                .as_ref()
                .map(|rm| rm.resource.clone())
        })
        .or_else(|| {
            config.gateway.server.canonical_url.as_ref().map(|base| {
                format!(
                    "{}{}",
                    base.trim_end_matches('/'),
                    config.gateway.server.mcp_path
                )
            })
        })
}

/// Longest `title` and `description` a Server Card takes, in characters.
const SERVER_CARD_TEXT_MAX: usize = 100;

/// `text` when a Server Card takes it as a `title` or `description`.
fn card_text(text: Option<&str>) -> Option<String> {
    text.filter(|t| !t.is_empty() && t.chars().count() <= SERVER_CARD_TEXT_MAX)
        .map(str::to_owned)
}

/// This gateway's Server Card: one `streamable-http` remote, the MCP
/// endpoint, whose `extensionsInfo` carries `extensions_info`. `version`
/// is the `serverInfo.version` of `server/discover`; `title` is
/// `mcp.server_info.title` when set. `None` when no public URL of the
/// endpoint is known.
pub(crate) fn server_card(
    config: &crate::config::AppConfig,
    extensions_info: serde_json::Map<String, serde_json::Value>,
) -> Option<serde_json::Value> {
    let url = public_mcp_url(config)?;
    let served = &config.mcp.registry;
    let identity = &config.mcp.server_info;
    let name = if crate::config::registry::is_server_card_name(&served.name) {
        served.name.clone()
    } else {
        crate::config::registry::DEFAULT_SERVER_CARD_NAME.to_owned()
    };
    let description = match served.description.as_deref() {
        Some(description) => card_text(Some(description)),
        None => card_text(identity.description.as_deref()),
    }
    .unwrap_or_else(|| "MCP gateway".to_owned());
    let mut remote = serde_json::json!({
        "type": "streamable-http",
        "url": url,
        "supportedProtocolVersions": [crate::protocol::SUPPORTED_PROTOCOL_VERSION],
    });
    if !extensions_info.is_empty() {
        remote["extensionsInfo"] = serde_json::Value::Object(extensions_info);
    }
    let mut card = serde_json::json!({
        "$schema": SERVER_CARD_SCHEMA,
        "name": name,
        "version": env!("CARGO_PKG_VERSION"),
        "description": description,
        "remotes": [remote],
    });
    if let Some(title) = card_text(identity.title.as_deref()) {
        card["title"] = serde_json::json!(title);
    }
    if let Some(website) = identity.website_url.as_deref().filter(|u| is_web_url(u)) {
        card["websiteUrl"] = serde_json::json!(website);
    }
    let icons: Vec<serde_json::Value> = identity
        .icons
        .iter()
        .flatten()
        .filter_map(card_icon)
        .collect();
    if !icons.is_empty() {
        card["icons"] = serde_json::Value::Array(icons);
    }
    Some(card)
}

/// An absolute `http` or `https` URL.
fn is_web_url(text: &str) -> bool {
    url::Url::parse(text).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host())
}

/// `icon` as a Server Card `Icon`; `None` when the card schema refuses it:
/// a `src` that is not a web URL or a `data:` URI, a size that is not `WxH`
/// or `any`, or a theme other than `dark` or `light`.
fn card_icon(icon: &crate::config::BackendIconConfig) -> Option<serde_json::Value> {
    if !(is_web_url(&icon.src) || icon.src.starts_with("data:")) {
        return None;
    }
    let size_ok = |s: &String| {
        s == "any"
            || s.split_once('x').is_some_and(|(w, h)| {
                !w.is_empty()
                    && !h.is_empty()
                    && w.bytes().all(|b| b.is_ascii_digit())
                    && h.bytes().all(|b| b.is_ascii_digit())
            })
    };
    if icon.sizes.iter().flatten().any(|s| !size_ok(s)) {
        return None;
    }
    if icon
        .theme
        .as_deref()
        .is_some_and(|t| t != "dark" && t != "light")
    {
        return None;
    }
    let mut out = serde_json::json!({ "src": icon.src });
    if let Some(mime_type) = &icon.mime_type {
        out["mimeType"] = serde_json::json!(mime_type);
    }
    if let Some(sizes) = icon.sizes.as_ref().filter(|s| !s.is_empty()) {
        out["sizes"] = serde_json::json!(sizes);
    }
    if let Some(theme) = &icon.theme {
        out["theme"] = serde_json::json!(theme);
    }
    Some(out)
}

/// Where a domain publishes its AI Catalog (RFC 8615).
pub(crate) const AI_CATALOG_PATH: &str = "/.well-known/ai-catalog.json";
/// The media type an AI Catalog is served as.
pub(crate) const AI_CATALOG_MEDIA_TYPE: &str = "application/ai-catalog+json";
/// The catalog `specVersion` of the Server Card discovery document.
pub(crate) const AI_CATALOG_SPEC_VERSION: &str = "1.0";

/// The catalog identifier of a card `name`: `com.example/weather` is
/// `urn:air:example.com:mcp:weather`, the reverse-DNS namespace read back as
/// the publisher's domain.
pub(crate) fn ai_catalog_identifier(card_name: &str) -> String {
    let (namespace, server) = card_name.split_once('/').unwrap_or((card_name, ""));
    let publisher: Vec<&str> = namespace.split('.').rev().collect();
    format!("urn:air:{}:mcp:{server}", publisher.join("."))
}

/// This host's AI Catalog: one entry, the Server Card of the MCP endpoint.
/// `None` when the gateway serves no card.
pub(crate) fn ai_catalog(config: &crate::config::AppConfig) -> Option<serde_json::Value> {
    let card = server_card(config, serde_json::Map::new())?;
    let mcp_url = card["remotes"][0]["url"].as_str()?.trim_end_matches('/');
    let name = card["name"].as_str()?;
    let mut entry = serde_json::json!({
        "identifier": ai_catalog_identifier(name),
        "type": SERVER_CARD_MEDIA_TYPE,
        "url": format!("{mcp_url}{SERVER_CARD_SUFFIX}"),
    });
    if let Some(title) = card.get("title") {
        entry["displayName"] = title.clone();
    }
    entry["description"] = card["description"].clone();
    entry["version"] = card["version"].clone();
    Some(serde_json::json!({
        "specVersion": AI_CATALOG_SPEC_VERSION,
        "entries": [entry],
    }))
}

/// How long a client may reuse a discovery document. Short, because the
/// card carries the webhook signing keys, which rotate; the `ETag` makes a
/// refetch after that cheap.
const DISCOVERY_MAX_AGE_SECS: u32 = 300;

/// Paths whose discovery documents are public to every origin. The
/// `server.cors` layer leaves them alone: its origin list is for the MCP
/// endpoint, and a listed-origins-only card is one no other page can read.
pub(crate) fn public_document_paths(mcp_path: &str) -> Vec<String> {
    vec![
        format!("{}{SERVER_CARD_SUFFIX}", mcp_path.trim_end_matches('/')),
        AI_CATALOG_PATH.to_owned(),
    ]
}

/// The CORS headers of a public discovery document.
fn public_cors(headers: &mut axum::http::HeaderMap) {
    use axum::http::{HeaderValue, header};
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, If-None-Match"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("ETag"),
    );
}

/// The preflight answer of a public discovery document.
pub(crate) async fn public_document_preflight() -> Response {
    let mut response = axum::http::StatusCode::NO_CONTENT.into_response();
    public_cors(response.headers_mut());
    response
}

/// Whether an `If-None-Match` value names `etag`; weak and strong forms of
/// one tag match, as RFC 9110 has `If-None-Match` compare weakly.
fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let bare = |t: &str| t.trim().trim_start_matches("W/").to_owned();
    let etag = bare(etag);
    if_none_match
        .split(',')
        .any(|t| t.trim() == "*" || bare(t) == etag)
}

/// `document` as `media_type`, with the public CORS headers, a
/// `Cache-Control`, and an `ETag` of its bytes; `304` when the request's
/// `If-None-Match` already names it.
fn public_document(
    request: &axum::http::HeaderMap,
    media_type: &'static str,
    document: &serde_json::Value,
) -> Response {
    use axum::http::{HeaderValue, StatusCode, header};
    use sha2::Digest as _;
    let body = serde_json::to_vec(document).unwrap_or_default();
    let etag = format!("\"{}\"", &hex::encode(sha2::Sha256::digest(&body))[..32]);
    let not_modified = request
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| etag_matches(v, &etag));
    let mut response = if not_modified {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        (
            [(header::CONTENT_TYPE, HeaderValue::from_static(media_type))],
            body,
        )
            .into_response()
    };
    let headers = response.headers_mut();
    public_cors(headers);
    if let Ok(value) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, value);
    }
    if let Ok(value) = HeaderValue::from_str(&format!("public, max-age={DISCOVERY_MAX_AGE_SECS}")) {
        headers.insert(header::CACHE_CONTROL, value);
    }
    response
}

/// `GET /.well-known/ai-catalog.json`: the domain-level index that points a
/// client knowing only this host's name at its Server Card. `404` while the
/// gateway serves no card.
pub(crate) async fn ai_catalog_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    let config = state.config.load();
    match ai_catalog(&config) {
        Some(catalog) => public_document(&headers, AI_CATALOG_MEDIA_TYPE, &catalog),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no public URL of the MCP endpoint is configured" })),
        )
            .into_response(),
    }
}

/// `GET {mcp_path}/server-card`: this gateway's Server Card. While MCP
/// Events delivers webhooks, the events entry of `extensionsInfo` carries
/// the keys that sign them and the ranges they leave from, when set. A
/// receiver trusts those only from the origin it connects to for MCP, so
/// the card is served there, never redirected. `404` while no public URL
/// of the MCP endpoint is known.
pub(crate) async fn server_card_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    let config = state.config.load();
    let runtime = state.runtime.load_full();
    let events = runtime.events_config();
    let mut extensions_info = serde_json::Map::new();
    if events.enabled && events.webhook.enabled {
        let identity = runtime
            .shared_services
            .load_full()
            .and_then(|services| services.events_core.get().cloned())
            .and_then(|core| core.identity());
        if let Some(info) =
            crate::runtime::events::identity::webhooks_info(&events.webhook, identity.as_deref())
        {
            extensions_info.insert(
                crate::protocol::v_2026_07_28::extensions::events::wire::EXTENSION_ID.to_owned(),
                info,
            );
        }
    }
    match server_card(&config, extensions_info) {
        Some(card) => public_document(&headers, SERVER_CARD_MEDIA_TYPE, &card),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no public URL of the MCP endpoint is configured" })),
        )
            .into_response(),
    }
}

/// `GET /v0.1/servers` — the standard registry list envelope with this
/// gateway as the single entry.
pub(crate) async fn served_registry_list_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Response {
    let config = state.config.load();
    let servers: Vec<serde_json::Value> = served_registry_entry(&config).into_iter().collect();
    if servers.is_empty() {
        tracing::warn!(
            "mcp.registry enabled but no canonical URL is resolvable; set \
             mcp.registry.url or governance.access.resource_metadata.resource"
        );
    }
    Json(serde_json::json!({ "servers": servers, "metadata": {} })).into_response()
}

/// `GET /v0.1/servers/{name}/versions/{version}` — the pinned-fetch
/// half of the registry contract. Only the current version exists
/// (`latest` or the exact crate version); anything else is 404.
pub(crate) async fn served_registry_version_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path((name, version)): axum::extract::Path<(String, String)>,
) -> Response {
    let config = state.config.load();
    let known = name == config.mcp.registry.name
        && (version == "latest" || version == env!("CARGO_PKG_VERSION"));
    match served_registry_entry(&config).filter(|_| known) {
        Some(entry) => Json(entry).into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "server or version not found" })),
        )
            .into_response(),
    }
}

/// Whether the embedded authorization server is the one verifier of this
/// resource's access tokens: the only authorization server listed, with no
/// `oidc_oauth` provider, `jwks` verifier or identity plugin beside it. Its
/// `dpop.required` binds its own tokens only, so only then does every
/// token the resource accepts have to be DPoP-bound.
fn embedded_server_only(
    access: &crate::config::AccessConfig,
    auth_servers: &[String],
    identity_plugins: bool,
) -> bool {
    let Some(ref authz) = access.authorization_server else {
        return false;
    };
    auth_servers.iter().all(|server| *server == authz.issuer)
        && access
            .oidc_oauth
            .as_ref()
            .is_none_or(|oidc| oidc.providers.is_empty())
        && access.jwks.is_none()
        && !identity_plugins
}

/// Extract authorization server URLs from auth config.
pub(crate) fn derive_authorization_servers(auth: &crate::config::AccessConfig) -> Vec<String> {
    let mut servers = Vec::new();
    // The embedded EMA authorization server fronts this very gateway —
    // list it first so EMA-capable clients discover the ID-JAG grant
    // profile without extra configuration. Verbatim: a client compares the
    // metadata `issuer` with this string exactly (RFC 8414 §3.3).
    if let Some(ref authz) = auth.authorization_server {
        servers.push(authz.issuer.clone());
        // With interactive sign-in it is the only one listed: a client
        // signs in at the first entry, and a longer list invites guessing.
        if authz.login_idp().is_some() {
            return servers;
        }
    }
    if let Some(ref oidc) = auth.oidc_oauth {
        for provider in &oidc.providers {
            servers.push(provider.issuer.clone());
        }
    }
    if let Some(ref jwks) = auth.jwks
        && let Some(ref issuer) = jwks.issuer
    {
        servers.push(issuer.clone());
    }
    servers
}

/// Every endpoint of the embedded authorization server answers `503` while
/// the licence holds one of its surfaces: the surface is part of the server,
/// so a sign-in, a token or a registration it served would run the feature
/// the licence does not cover. The protected-resource metadata is the
/// resource's, not the server's, and keeps answering.
pub(crate) async fn refuse_while_authorization_server_held(
    axum::extract::State(state): axum::extract::State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let hold = state
        .runtime
        .load()
        .license_state()
        .authorization_server_hold
        .clone();
    let Some(hold) = hold else {
        return next.run(request).await;
    };
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "error": "temporarily_unavailable",
            "error_description": hold,
        })),
    )
        .into_response()
}

/// RFC 8414 authorization-server metadata for the embedded EMA
/// authorization server. Answers 404 while
/// `governance.access.authorization_server` is unset.
pub(crate) async fn oauth_authorization_server_metadata_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Response {
    let runtime = state.runtime.load();
    match runtime.ema_authorization_server() {
        Some(server) => Json(server.metadata()).into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "authorization server not configured",
            })),
        )
            .into_response(),
    }
}

/// `GET /oauth/jwks` — the public keys of the embedded authorization
/// server's asymmetric signing keys, advertised as `jwks_uri` in its
/// metadata. 404 while it has none: an HMAC secret is never published.
pub(crate) async fn oauth_jwks_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Response {
    let runtime = state.runtime.load();
    let Some(jwks) = runtime
        .ema_authorization_server()
        .and_then(|server| server.jwks())
    else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no published signing keys" })),
        )
            .into_response();
    };
    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "public, max-age=300")],
        Json(jwks.clone()),
    )
        .into_response()
}

/// `GET /oauth/client-metadata.json` — the gateway's own Client ID Metadata
/// Document, whose URL is its client id at a login IdP without a
/// pre-registered `login.client_id`. The IdP fetches it from this origin
/// and compares its `client_id` with the URL exactly, so it is served
/// here, never redirected. Public metadata, cached for five minutes. `404`
/// while the document is not the client id in use: no authorization
/// server, no login IdP, a pre-registered client, the document disabled,
/// or an issuer that is not `https://`.
pub(crate) async fn oauth_client_metadata_document_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Response {
    let config = state.config.load();
    let runtime = state.runtime.load();
    let document = runtime
        .ema_authorization_server()
        .and_then(|server| server.login_idp())
        .and_then(|login| login.client_metadata_document(&config.mcp.server_info));
    match document {
        Some(document) => (
            axum::http::StatusCode::OK,
            [(axum::http::header::CACHE_CONTROL, "public, max-age=300")],
            Json(document),
        )
            .into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no client metadata document is published" })),
        )
            .into_response(),
    }
}

/// `POST /oauth/token` — ID-JAG redemption and, with a login IdP, the
/// authorization code and the refresh token of an interactive sign-in.
/// Token responses and errors are never cacheable (RFC 6749 §5.1/§5.2).
/// Every request within the per-IP rate limit is audited, under the
/// `x-mcpg-request-id` it answers with, together with what it did to
/// grants (a replayed code, a reused refresh token, a revoked grant, an
/// ended IdP sign-in). Only refused requests spend the limit: a successful
/// redemption gives back what it took. The `DPoP` headers go to the
/// server, which reads them while DPoP is on.
pub(crate) async fn oauth_token_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: HeaderMap,
    peer: Option<axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    form: Result<
        axum::extract::Form<crate::runtime::authorization_server::TokenRequestForm>,
        axum::extract::rejection::FormRejection,
    >,
) -> Response {
    use crate::runtime::authorization_server::TokenRedemption;
    use crate::runtime::authorization_server::dpop::{self, DpopPresentation};

    let runtime = state.runtime.load();
    let Some(server) = runtime.ema_authorization_server() else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "authorization server not configured" })),
        )
            .into_response();
    };
    // Before any redemption work: signature checks and key or metadata
    // document fetches are what a flood would buy. An unattributable
    // source is not limited, as on `/mcp`.
    let per_min = server.rate_limit_per_min();
    let limited_ip = if per_min > 0 {
        crate::transports::anon_limit::client_ip(
            state.config.load().gateway.server.trust_proxy_ip,
            headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
            peer.map(|ext| ext.0.0.ip()),
        )
    } else {
        None
    };
    if let Some(ip) = limited_ip
        && let Err(wait) = crate::transports::anon_limit::OAUTH_TOKEN.acquire(ip, per_min, per_min)
    {
        return token_rate_limited_response(ip, wait);
    }
    let request_id = GatewayRequestId::new();
    let redemption = match form {
        Ok(axum::extract::Form(form)) => {
            let authorization = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            let presentation = DpopPresentation::from_values(
                headers
                    .get_all(dpop::DPOP_HEADER)
                    .iter()
                    .map(axum::http::HeaderValue::as_bytes),
            );
            server
                .redeem_with_dpop(form, authorization, &presentation)
                .await
        }
        Err(rejection) => TokenRedemption {
            dpop_nonce: server.token_endpoint_nonce(),
            ..TokenRedemption::malformed(format!("malformed token request: {rejection}"))
        },
    };
    // Clients behind one address (a NAT, a proxy, a hosted MCP client)
    // share the budget, so their successful redemptions, and the nonce
    // round trip before them, must not spend it.
    if let Some(ip) = limited_ip
        && (redemption.result.is_ok() || redemption.nonce_requested())
    {
        crate::transports::anon_limit::OAUTH_TOKEN.refund(ip, per_min, per_min);
    }
    let upstream_request_id = headers
        .get(UPSTREAM_REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    for event in redemption.audit_events(request_id.as_str()) {
        let event = event.with_upstream_request_id(upstream_request_id.clone());
        let _ = runtime.plugin_registry().emit_audit_event(&event).await;
    }
    let mut resp = token_endpoint_response(redemption);
    if let Ok(value) = axum::http::HeaderValue::from_str(request_id.as_str()) {
        resp.headers_mut().insert(REQUEST_ID_RESPONSE_HEADER, value);
    }
    resp
}

/// `POST /oauth/revoke` — RFC 7009 token revocation, offered with a login
/// IdP (404 otherwise). The client authenticates as at the token endpoint
/// and shares its per-IP budget. Answers 200 with no body whether or not
/// the token was known (RFC 7009 §2.2), an RFC 6749 §5.2 error otherwise;
/// never cacheable. Audited like a token request; the IdP refresh token of
/// a sign-in the revocation released is revoked at the IdP after the
/// answer.
pub(crate) async fn oauth_revoke_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: HeaderMap,
    peer: Option<axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    form: Result<
        axum::extract::Form<
            crate::runtime::authorization_server::revocation::RevocationRequestForm,
        >,
        axum::extract::rejection::FormRejection,
    >,
) -> Response {
    use crate::runtime::authorization_server::revocation::TokenRevocation;

    let runtime = state.runtime.load();
    let Some(server) = runtime
        .ema_authorization_server()
        .filter(|server| server.login_idp().is_some())
    else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "token revocation is not offered" })),
        )
            .into_response();
    };
    let per_min = server.rate_limit_per_min();
    let limited_ip = if per_min > 0 {
        crate::transports::anon_limit::client_ip(
            state.config.load().gateway.server.trust_proxy_ip,
            headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
            peer.map(|ext| ext.0.0.ip()),
        )
    } else {
        None
    };
    if let Some(ip) = limited_ip
        && let Err(wait) = crate::transports::anon_limit::OAUTH_TOKEN.acquire(ip, per_min, per_min)
    {
        return token_rate_limited_response(ip, wait);
    }
    let request_id = GatewayRequestId::new();
    let mut revocation = match form {
        Ok(axum::extract::Form(form)) => {
            let authorization = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            server.revoke_token(form, authorization).await
        }
        Err(rejection) => {
            TokenRevocation::malformed(format!("malformed revocation request: {rejection}"))
        }
    };
    if let Some(ip) = limited_ip
        && revocation.result.is_ok()
    {
        crate::transports::anon_limit::OAUTH_TOKEN.refund(ip, per_min, per_min);
    }
    let upstream_request_id = headers
        .get(UPSTREAM_REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    for event in revocation.audit_events(request_id.as_str()) {
        let event = event.with_upstream_request_id(upstream_request_id.clone());
        let _ = runtime.plugin_registry().emit_audit_event(&event).await;
    }
    if let Some(released) = revocation.released.take() {
        let runtime = state.runtime.load_full();
        tokio::spawn(async move {
            if let Some(server) = runtime.ema_authorization_server() {
                server.revoke_superseded(released).await;
            }
        });
    }
    let mut resp = match revocation.result {
        Ok(()) => {
            let mut resp = axum::http::StatusCode::OK.into_response();
            let h = resp.headers_mut();
            h.insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            h.insert(
                axum::http::header::PRAGMA,
                axum::http::HeaderValue::from_static("no-cache"),
            );
            resp
        }
        Err(ref err) => oauth_error_response(err),
    };
    if let Ok(value) = axum::http::HeaderValue::from_str(request_id.as_str()) {
        resp.headers_mut().insert(REQUEST_ID_RESPONSE_HEADER, value);
    }
    resp
}

/// `POST /oauth/register` — RFC 7591 dynamic client registration, offered
/// with a login IdP while `interactive.dynamic_client_registration` is on
/// (404 otherwise). It shares the token endpoint's per-IP budget; a
/// successful registration gives back what it took. Answers 201 with the
/// registered client, or an RFC 7591 §3.2.2 error (401 with a Bearer
/// challenge for a missing or unknown initial access token, 429 with
/// `Retry-After` over the hourly allowance, 503 at `max_clients`); never
/// cacheable. Audited, except a request over the hourly allowance.
pub(crate) async fn oauth_register_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: HeaderMap,
    peer: Option<axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    body: axum::body::Body,
) -> Response {
    use crate::runtime::authorization_server::dcr::{ClientRegistration, MAX_REGISTRATION_BYTES};

    let runtime = state.runtime.load();
    let Some(server) = runtime
        .ema_authorization_server()
        .filter(|server| server.registers_clients())
    else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "dynamic client registration is not offered" })),
        )
            .into_response();
    };
    let client_ip = crate::transports::anon_limit::client_ip(
        state.config.load().gateway.server.trust_proxy_ip,
        headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
        peer.map(|ext| ext.0.0.ip()),
    );
    let per_min = server.rate_limit_per_min();
    let limited_ip = client_ip.filter(|_| per_min > 0);
    if let Some(ip) = limited_ip
        && let Err(wait) = crate::transports::anon_limit::OAUTH_TOKEN.acquire(ip, per_min, per_min)
    {
        return token_rate_limited_response(ip, wait);
    }
    let request_id = GatewayRequestId::new();
    let is_json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"));
    let registration = if !is_json {
        ClientRegistration::malformed(
            "the registration request must be sent as application/json".to_owned(),
        )
    } else {
        match axum::body::to_bytes(body, MAX_REGISTRATION_BYTES).await {
            Ok(body) => {
                let authorization = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok());
                server
                    .register_client(&body, authorization, client_ip)
                    .await
            }
            Err(_) => ClientRegistration::malformed(format!(
                "the registration request exceeds {MAX_REGISTRATION_BYTES} bytes"
            )),
        }
    };
    if let Some(ip) = limited_ip
        && registration.result.is_ok()
    {
        crate::transports::anon_limit::OAUTH_TOKEN.refund(ip, per_min, per_min);
    }
    if let Some(event) = registration.audit_event(request_id.as_str()) {
        let upstream_request_id = headers
            .get(UPSTREAM_REQUEST_ID_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let event = event.with_upstream_request_id(upstream_request_id);
        let _ = runtime.plugin_registry().emit_audit_event(&event).await;
    }
    let mut resp = match registration.result {
        Ok(ref registered) => {
            (axum::http::StatusCode::CREATED, Json(registered.body())).into_response()
        }
        Err(ref error) => {
            let status = axum::http::StatusCode::from_u16(error.status())
                .unwrap_or(axum::http::StatusCode::BAD_REQUEST);
            let mut resp = (status, Json(error.body())).into_response();
            let h = resp.headers_mut();
            if let Some(challenge) = error.www_authenticate() {
                h.insert(
                    axum::http::header::WWW_AUTHENTICATE,
                    axum::http::HeaderValue::from_static(challenge),
                );
            }
            if let crate::runtime::authorization_server::dcr::RegistrationError::RateLimited {
                retry_after_secs,
            } = *error
            {
                h.insert(axum::http::header::RETRY_AFTER, retry_after_secs.into());
            }
            resp
        }
    };
    let h = resp.headers_mut();
    h.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    h.insert(
        axum::http::header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    if let Ok(value) = axum::http::HeaderValue::from_str(request_id.as_str()) {
        h.insert(REQUEST_ID_RESPONSE_HEADER, value);
    }
    resp
}

/// `429` for a client address over the token endpoint's rate limit, as an
/// RFC 6749 §5.2 error body with `Retry-After`. Not audited: a flood would
/// otherwise fill the audit log.
fn token_rate_limited_response(ip: std::net::IpAddr, wait: std::time::Duration) -> Response {
    let retry_after = (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1);
    metrics::counter!("mcpg_ema_token_rate_limited_total").increment(1);
    tracing::debug!(%ip, retry_after, "EMA token endpoint rate limit exceeded");
    let mut resp = (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({
            "error": "temporarily_unavailable",
            "error_description": format!(
                "too many token requests from this address; retry in {retry_after} s"
            ),
        })),
    )
        .into_response();
    let h = resp.headers_mut();
    h.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    h.insert(axum::http::header::RETRY_AFTER, retry_after.into());
    resp
}

/// The token response or error of `redemption`, with the `DPoP-Nonce` it
/// carries while DPoP proofs at the token endpoint need one (RFC 9449 §8).
fn token_endpoint_response(
    redemption: crate::runtime::authorization_server::TokenRedemption,
) -> Response {
    let mut resp = match redemption.result {
        Ok((token, _)) => {
            let mut resp = Json(token).into_response();
            let h = resp.headers_mut();
            h.insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            h.insert(
                axum::http::header::PRAGMA,
                axum::http::HeaderValue::from_static("no-cache"),
            );
            resp
        }
        Err(ref err) => oauth_error_response(err),
    };
    if let Some(nonce) = redemption.dpop_nonce
        && let Ok(value) = axum::http::HeaderValue::from_str(nonce.as_str())
    {
        resp.headers_mut().insert(
            crate::runtime::authorization_server::dpop::DPOP_NONCE_HEADER,
            value,
        );
    }
    resp
}

/// An RFC 6749 §5.2 error of the token or revocation endpoint: never
/// cacheable, with a Basic challenge after a failed HTTP Basic
/// authentication.
fn oauth_error_response(err: &crate::runtime::authorization_server::OAuthError) -> Response {
    let status =
        axum::http::StatusCode::from_u16(err.status).unwrap_or(axum::http::StatusCode::BAD_REQUEST);
    let mut resp = (status, Json(err.body())).into_response();
    let h = resp.headers_mut();
    h.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    if err.basic_challenge {
        h.insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Basic realm=\"mcpg\""),
        );
    }
    resp
}
