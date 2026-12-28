//! Response mapping for the HTTP transport.
//!
//! Projects the runtime's outcomes — `GatewayResponse`,
//! `ProtocolHttpResponse`, `ProtocolError`, `TransportRejection` — onto HTTP
//! status codes, bodies and headers, and stamps the headers every surface
//! shares (`Mcp-Protocol-Version`, `x-mcpg-request-id`, the RFC 9728
//! `WWW-Authenticate` challenge).

use super::*;
use crate::runtime::ReadinessStatus;
use crate::runtime::authorization_server::dpop::{DPOP_JKT_ATTRIBUTE, DPOP_SCHEME, DpopChallenge};

const PROTOCOL_VERSION_HEADER_NAME: HeaderName = HeaderName::from_static(PROTOCOL_VERSION_HEADER);
const SUPPORTED_PROTOCOL_VERSION_VALUE: HeaderValue =
    HeaderValue::from_static(crate::protocol::SUPPORTED_PROTOCOL_VERSION);
const REQUEST_ID_HEADER_NAME: HeaderName = HeaderName::from_static(REQUEST_ID_RESPONSE_HEADER);
const INSUFFICIENT_SCOPE_HEADER_NAME: HeaderName =
    HeaderName::from_static(INSUFFICIENT_SCOPE_HEADER);
const SIGN_IN_REQUIRED_HEADER_NAME: HeaderName = HeaderName::from_static(SIGN_IN_REQUIRED_HEADER);

pub(crate) fn map_gateway_response(response: GatewayResponse) -> Response {
    let request_id = response.request_id.clone();
    let response = match response.payload {
        GatewayResponsePayload::Readiness(snapshot) => {
            // A probe reads the status code only.
            let status = match snapshot.status {
                ReadinessStatus::Ready | ReadinessStatus::Degraded => axum::http::StatusCode::OK,
                ReadinessStatus::NotReady => axum::http::StatusCode::SERVICE_UNAVAILABLE,
            };
            let body = serde_json::to_value(snapshot).expect("readiness snapshot serialized");
            (status, Json(body)).into_response()
        }
        GatewayResponsePayload::Runtime(snapshot) => {
            Json(serde_json::to_value(snapshot).expect("runtime snapshot serialized"))
                .into_response()
        }
    };

    with_request_id_header(response, &request_id)
}

pub(crate) fn map_protocol_http_response(response: ProtocolHttpResponse) -> Response {
    // Inspect the result envelope BEFORE we move the response
    // into the JSON serializer — we need to surface the SEP-2133
    // replay marker as a non-normative
    // `Idempotent-Replayed: true` HTTP response header (Increase
    // / Chargebee convention) so clients that prefer header-side
    // signalling don't have to peek inside `_meta`.
    let mut idempotent_replayed: Option<String> = None;
    let mut retry_after: Option<u64> = None;
    if let ProtocolResponse::JsonRpcSuccess(success) = &response.response {
        let meta = success
            .result
            .get("_meta")
            .and_then(serde_json::Value::as_object);
        if let Some(meta) = meta
            && meta
                .get(crate::runtime::idempotency::META_KEY_REPLAYED)
                .and_then(serde_json::Value::as_bool)
                == Some(true)
        {
            idempotent_replayed = meta
                .get(crate::runtime::idempotency::META_KEY_ORIGINAL_COMPLETED_AT)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .or_else(|| Some(String::new()));
        }
    }
    if response.http_status == 409
        && let ProtocolResponse::JsonRpcError(err) = &response.response
        && err.error.code == crate::runtime::idempotency::ERROR_CODE_IN_FLIGHT
    {
        retry_after = Some(1);
    }
    let mut response = response;
    // A refusal that names when to come back carries the seconds under
    // `RETRY_AFTER_DATA_KEY`: they become `Retry-After` and leave the body.
    if let ProtocolResponse::JsonRpcError(err) = &mut response.response
        && let Some(data) = err.error.data.as_mut().and_then(Value::as_object_mut)
        && let Some(secs) = data.remove(RETRY_AFTER_DATA_KEY)
    {
        retry_after = secs.as_u64().map(|secs| secs.max(1)).or(retry_after);
        if data.is_empty() {
            err.error.data = None;
        }
    }
    // SEP-2350 step-up: a policy scope denial tags the JSON-RPC error
    // `data` with the missing-scope list. Lift it into the internal
    // header so the transport-level challenge builder can mint the
    // `insufficient_scope` 403 challenge, and strip the marker from the
    // wire body (the challenge carries it).
    let mut insufficient_scope: Option<String> = None;
    let mut sign_in_required = false;
    if response.http_status == 403
        && let ProtocolResponse::JsonRpcError(err) = &mut response.response
        && let Some(data) = err.error.data.as_mut().and_then(Value::as_object_mut)
    {
        if let Some(scope_value) = data.remove(INSUFFICIENT_SCOPE_DATA_KEY) {
            insufficient_scope = scope_value.as_str().map(str::to_owned);
        }
        sign_in_required = data
            .remove(SIGN_IN_REQUIRED_DATA_KEY)
            .is_some_and(|marker| marker == Value::Bool(true));
        // Drop a now-empty `data` object so the error body stays clean.
        if data.is_empty() {
            err.error.data = None;
        }
    }
    let mut http_response = match response.response {
        ProtocolResponse::JsonRpcSuccess(success) => Json(success).into_response(),
        ProtocolResponse::JsonRpcError(error) => Json(error).into_response(),
        ProtocolResponse::NotificationAccepted => axum::http::StatusCode::ACCEPTED.into_response(),
    };

    *http_response.status_mut() =
        // Plugin-supplied and never clamped on the way in, so an out-of-range
        // value would panic the response mapper. The three sibling mapping
        // sites already fall back rather than expect.
        axum::http::StatusCode::from_u16(response.http_status)
            .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);

    // `Mcp-Protocol-Version` is stamped by the MCP endpoint's router layer.
    if let Some(completed_at) = idempotent_replayed {
        http_response
            .headers_mut()
            .insert("idempotent-replayed", HeaderValue::from_static("true"));
        if !completed_at.is_empty()
            && let Ok(value) = HeaderValue::from_str(&completed_at)
        {
            http_response
                .headers_mut()
                .insert("idempotent-replayed-at", value);
        }
    }
    if let Some(secs) = retry_after {
        http_response
            .headers_mut()
            .insert("retry-after", HeaderValue::from(secs));
    }
    if let Some(scope) = insufficient_scope
        && let Ok(value) = HeaderValue::from_str(&scope)
    {
        http_response
            .headers_mut()
            .insert(INSUFFICIENT_SCOPE_HEADER_NAME, value);
    }
    if sign_in_required {
        http_response
            .headers_mut()
            .insert(SIGN_IN_REQUIRED_HEADER_NAME, HeaderValue::from_static("1"));
    }
    http_response
}

/// Stamp `Mcp-Protocol-Version` with the one revision the gateway serves.
pub(crate) fn with_protocol_version_header(mut response: Response) -> Response {
    response.headers_mut().insert(
        PROTOCOL_VERSION_HEADER_NAME,
        SUPPORTED_PROTOCOL_VERSION_VALUE,
    );
    response
}

/// Internal response header used to pipe insufficient-scope hints from the
/// auth / policy / plugin layer up to the `WWW-Authenticate` challenge
/// builder. The header is stripped before the response leaves the gateway —
/// it never appears on the wire. Value is a space-separated list of OAuth
/// scope identifiers the caller needs to acquire for the operation to
/// succeed. A 403 carrying this header is an authenticated-but-under-scoped
/// denial and earns an `insufficient_scope` step-up challenge (SEP-2350);
/// a 403 without it is an ordinary authorization denial and gets no
/// challenge.
pub const INSUFFICIENT_SCOPE_HEADER: &str = "x-mcpg-insufficient-scope";

/// JSON-RPC error `data` marker carrying the space-separated missing-scope
/// list from a policy scope denial. `map_protocol_http_response` lifts it
/// into [`INSUFFICIENT_SCOPE_HEADER`] so the transport-level challenge
/// builder can mint the SEP-2350 `insufficient_scope` step-up challenge.
pub const INSUFFICIENT_SCOPE_DATA_KEY: &str = "mcpg_insufficient_scope";

/// JSON-RPC error `data` marker of a scope denial whose caller is a
/// signed-out Personal Agent Protocol Session: `map_protocol_http_response`
/// lifts it into [`SIGN_IN_REQUIRED_HEADER`], and the challenge builder
/// answers `error="sign_in_required"` (PAP §6) instead of
/// `insufficient_scope`.
pub const SIGN_IN_REQUIRED_DATA_KEY: &str = "mcpg_sign_in_required";

/// Internal header of [`SIGN_IN_REQUIRED_DATA_KEY`]; it never appears on
/// the wire.
pub const SIGN_IN_REQUIRED_HEADER: &str = "x-mcpg-sign-in-required";

/// JSON-RPC error `data` marker carrying the whole seconds a refused caller
/// should wait. `map_protocol_http_response` turns it into `Retry-After`
/// and strips it from the wire body.
pub const RETRY_AFTER_DATA_KEY: &str = "mcpg_retry_after_secs";

/// Remove the gateway's internal `data` markers from an error that leaves
/// on a transport without HTTP headers, where nothing would lift them.
pub(crate) fn strip_internal_markers(error: &mut crate::protocol::shared::jsonrpc::JsonRpcError) {
    if let Some(data) = error.error.data.as_mut().and_then(Value::as_object_mut) {
        data.remove(RETRY_AFTER_DATA_KEY);
        data.remove(INSUFFICIENT_SCOPE_DATA_KEY);
        data.remove(SIGN_IN_REQUIRED_DATA_KEY);
        if data.is_empty() {
            error.error.data = None;
        }
    }
}

/// JSON-RPC error `data` that asks for `Retry-After: secs`, keeping the
/// entries `data` already has. A `data` that is not an object has nowhere to
/// carry the marker and stays as it is.
pub(crate) fn retry_after_data(data: Option<Value>, secs: u64) -> Option<Value> {
    let mut object = match data {
        Some(Value::Object(object)) => object,
        None => serde_json::Map::new(),
        other => return other,
    };
    object.insert(RETRY_AFTER_DATA_KEY.to_owned(), Value::from(secs));
    Some(Value::Object(object))
}

/// The `scope` a protected resource never asks for: a refresh token is the
/// client's concern, not a requirement of the resource.
pub(crate) const OFFLINE_ACCESS_SCOPE: &str = "offline_access";

/// Resolve the absolute `resource_metadata` URL advertised in
/// `WWW-Authenticate` challenges. RFC 9728 wants the absolute well-known
/// URL; we derive it from the configured resource identifier bound to the
/// hostname the request arrived on (`request_host`, see [`request_host`]),
/// falling back to the canonical `resource`. `None` without
/// `resource_metadata`: the well-known document is not served then, so a
/// challenge names no pointer.
pub(crate) fn resource_metadata_url(
    config: &crate::config::AppConfig,
    request_host: Option<&str>,
) -> Option<String> {
    config
        .governance
        .access
        .resource_metadata
        .as_ref()
        .map(|rm| rm.well_known_url_for_host(request_host))
}

/// The `scope` an unauthenticated 401 challenge names: the resource's
/// `scopes_supported` that are valid scope tokens, `offline_access`
/// excluded, space-separated. `None` when there are none.
pub(crate) fn challenge_scope(config: &crate::config::AppConfig) -> Option<String> {
    config
        .governance
        .access
        .resource_metadata
        .as_ref()
        .map(|rm| {
            rm.scopes_supported
                .iter()
                .map(String::as_str)
                .filter(|scope| is_scope_token(scope) && *scope != OFFLINE_ACCESS_SCOPE)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|scope| !scope.is_empty())
}

/// A challenge in `scheme` with `params`, the auth-params that are set,
/// comma-separated (RFC 9110 §11.6.1). A scheme with no params stands
/// alone.
fn challenge_value(scheme: &str, params: &[Option<String>]) -> Option<HeaderValue> {
    let params: Vec<&str> = params.iter().flatten().map(String::as_str).collect();
    let value = if params.is_empty() {
        scheme.to_owned()
    } else {
        format!("{scheme} {}", params.join(", "))
    };
    HeaderValue::from_str(&value).ok()
}

/// The `name="value"` auth-param, with the value quote-sanitized.
fn quoted_param(name: &str, value: &str) -> String {
    format!("{name}=\"{}\"", sanitize_header_quotes(value))
}

/// RFC 6749 §3.3 `scope-token`: `1*( %x21 / %x23-5B / %x5D-7E )`, the
/// only scopes a `scope` auth-param can carry.
fn is_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

/// The hostname a request arrived for, as `host[:port]`: the
/// `trusted_hops`-th `X-Forwarded-Host` entry from the right
/// ([`crate::config::ServerConfig::trusted_hops`]), else the `Host` header.
/// The value is only compared, with the configured resource identifiers, the
/// canonical URL and the issuer; no answer repeats it.
pub(crate) fn request_host(headers: &HeaderMap, trusted_hops: usize) -> Option<String> {
    crate::transports::anon_limit::forwarded_entry(headers, "x-forwarded-host", trusted_hops)
        .or_else(|| {
            headers
                .get(axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
        })
        .map(str::to_owned)
}

/// Complete the identity gate's `Bearer error="invalid_token"` or
/// `DPoP error="…"` challenge with the `resource_metadata` pointer (RFC
/// 9728 §5.1) so a client whose credential was refused can re-discover the
/// authorization server. Only a 401 carrying a `WWW-Authenticate` value
/// without the pointer is touched.
pub(crate) fn with_resource_metadata_pointer(mut response: Response, url: &str) -> Response {
    if response.status() != axum::http::StatusCode::UNAUTHORIZED {
        return response;
    }
    let Some(existing) = response
        .headers()
        .get(axum::http::header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return response;
    };
    let dpop = existing
        .strip_prefix(DPOP_SCHEME)
        .is_some_and(|rest| rest.starts_with(' '));
    if existing.contains("resource_metadata=") || !(existing.starts_with("Bearer") || dpop) {
        return response;
    }
    let url = sanitize_header_quotes(url);
    if let Ok(value) = HeaderValue::from_str(&format!("{existing}, resource_metadata=\"{url}\"")) {
        response
            .headers_mut()
            .insert(axum::http::header::WWW_AUTHENTICATE, value);
    }
    response
}

/// Attach the RFC 6750 / RFC 9728 `WWW-Authenticate` challenge to 401
/// (unauthenticated) and to 403 (authenticated-but-under-scoped, SEP-2350)
/// responses.
///
/// - **401**: a `Bearer resource_metadata="…"` challenge so an
///   unauthenticated client can discover the authorization server, plus
///   `scope="…"` when `scope` (see [`challenge_scope`]) is given.
/// - **403 + [`INSUFFICIENT_SCOPE_HEADER`]**: a step-up challenge
///   `Bearer resource_metadata="…", error="insufficient_scope", scope="a b c"`
///   per RFC 6750 §3.1 / SEP-2350. A bare 403 (ordinary authorization
///   denial, no missing-scope hint) is left untouched — it is not a
///   re-authentication signal.
///
/// - **bare 403 to an unauthenticated caller**: lifted to a **401** with
///   the `Bearer resource_metadata="…"` challenge. A caller that presented
///   no verifiable credential and was refused by policy (a trust floor, a
///   CEL rule) lacks valid credentials in the RFC 9110 §15.5.2 sense, and
///   an OAuth-capable host starts its flow from exactly that status. An
///   authenticated caller that is still refused keeps its 403 —
///   re-authenticating cannot help it. `caller` is the resolved identity;
///   `None` (unknown) never lifts.
///
/// `resource_metadata` is the absolute well-known URL (see
/// [`resource_metadata_url`]); an empty one names no pointer, for a
/// gateway that serves no protected resource metadata. The internal scope
/// header is always
/// stripped, even on paths that mint no challenge, so it never reaches the
/// wire.
///
/// `aauth` additionally mints the AAuth challenge on 401s: the protocol's
/// `AAuth-Requirement: requirement=agent-token` (asking specifically for an
/// AAuth agent token) plus `Accept-Signature-Scheme` / `Accept-Signature-Alg`
/// so the agent can select a scheme and algorithm before signing.
/// `AAuth-Requirement` and `WWW-Authenticate` are independent fields — the
/// draft is explicit that a response MAY carry both. Existing AAuth headers
/// (e.g. a plugin-minted `Signature-Error` path) are left untouched.
///
/// `dpop` is set while the embedded authorization server takes DPoP (RFC
/// 9449). A caller that authenticated with a DPoP-bound token gets the
/// challenge in the `DPoP` scheme with its `algs` (§7.1). While only bound
/// tokens are accepted, every other 401 carries a second
/// `WWW-Authenticate: DPoP algs="…", resource_metadata="…"` field after the
/// Bearer one; otherwise the challenges are the Bearer ones alone.
pub(crate) fn with_www_authenticate_challenge(
    response: Response,
    auth_enabled: bool,
    resource_metadata: &str,
    scope: Option<&str>,
    aauth: Option<AauthChallenge<'_>>,
    caller: Option<&crate::runtime::RequestIdentity>,
    dpop: Option<DpopChallenge<'_>>,
) -> Response {
    // The scope hint is read here (before it is stripped below) so the AAuth
    // step-up can name the scopes the caller lacks.
    let scope_hint = response
        .headers()
        .get(INSUFFICIENT_SCOPE_HEADER_NAME)
        .and_then(|v| v.to_str().ok().map(|s| s.to_owned()))
        .filter(|s| !s.is_empty());
    let mut response = with_aauth_challenge(response, aauth, scope_hint.as_deref());
    // Lift the scope hint regardless of status so it is always stripped.
    let insufficient_scope = response
        .headers_mut()
        .remove(INSUFFICIENT_SCOPE_HEADER_NAME)
        .and_then(|v| v.to_str().ok().map(|s| s.to_owned()))
        .filter(|s| !s.is_empty());
    let sign_in_required = response
        .headers_mut()
        .remove(SIGN_IN_REQUIRED_HEADER_NAME)
        .is_some();

    if !auth_enabled {
        return response;
    }

    if response.status() == axum::http::StatusCode::FORBIDDEN
        && insufficient_scope.is_none()
        && caller.is_some_and(|identity| {
            identity.trust_level() < crate::runtime::RequestTrustLevel::Verified
        })
    {
        *response.status_mut() = axum::http::StatusCode::UNAUTHORIZED;
    }

    let status = response.status();
    let pointer = (!resource_metadata.is_empty())
        .then(|| quoted_param("resource_metadata", resource_metadata));
    let error = |code: &str| Some(quoted_param("error", code));
    let scope_param = |scope: &str| Some(quoted_param("scope", scope));
    let header_value = if status == axum::http::StatusCode::UNAUTHORIZED {
        let bare = || challenge_value("Bearer", std::slice::from_ref(&pointer));
        // A 401 always carries a challenge (RFC 9110 §15.5.2): one whose
        // scope cannot be sent in a header falls back to the bare form.
        match &insufficient_scope {
            Some(scope) => challenge_value(
                "Bearer",
                &[
                    pointer.clone(),
                    error("insufficient_scope"),
                    scope_param(scope),
                ],
            )
            .or_else(|| challenge_value("Bearer", &[pointer.clone(), error("insufficient_scope")]))
            .or_else(bare),
            None => match scope {
                Some(scope) => {
                    challenge_value("Bearer", &[pointer.clone(), scope_param(scope)]).or_else(bare)
                }
                None => bare(),
            },
        }
    } else if status == axum::http::StatusCode::FORBIDDEN {
        // SEP-2350 step-up: only a 403 that names the missing scopes is a
        // re-authentication signal. A bare authorization 403 is not. A
        // signed-out Personal Agent Protocol Session is told to sign in
        // instead (PAP §6).
        match &insufficient_scope {
            _ if sign_in_required => {
                challenge_value("Bearer", &[pointer.clone(), error("sign_in_required")])
            }
            Some(scope) => challenge_value(
                "Bearer",
                &[
                    pointer.clone(),
                    error("insufficient_scope"),
                    scope_param(scope),
                ],
            ),
            None => None,
        }
    } else {
        None
    };

    let Some(value) = header_value else {
        return response;
    };
    // Only the gateway's own DPoP checks set `dpop_jkt`, for the embedded
    // server's tokens and for those `governance.access.dpop` covers.
    let dpop_caller =
        caller.is_some_and(|identity| identity.attributes().contains_key(DPOP_JKT_ATTRIBUTE));
    let value = match dpop {
        Some(dpop) if dpop_caller => in_dpop_scheme(&value, dpop.algs).unwrap_or(value),
        _ => value,
    };
    response
        .headers_mut()
        .insert(axum::http::header::WWW_AUTHENTICATE, value);
    if status == axum::http::StatusCode::UNAUTHORIZED
        && !dpop_caller
        && let Some(dpop) = dpop.filter(|dpop| dpop.required)
        && let Some(value) = challenge_value(
            DPOP_SCHEME,
            &[Some(quoted_param("algs", dpop.algs)), pointer],
        )
    {
        response
            .headers_mut()
            .append(axum::http::header::WWW_AUTHENTICATE, value);
    }
    response
}

/// What [`with_www_authenticate_challenge`] does to a response whose status
/// is neither 401 nor 403: strip the internal headers.
pub(crate) fn without_internal_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.remove(INSUFFICIENT_SCOPE_HEADER_NAME);
    headers.remove(SIGN_IN_REQUIRED_HEADER_NAME);
    response
}

/// `challenge`, a `Bearer …` challenge, in the `DPoP` scheme with `algs`
/// (RFC 9449 §7.1).
fn in_dpop_scheme(challenge: &HeaderValue, algs: &str) -> Option<HeaderValue> {
    let params = challenge
        .to_str()
        .ok()?
        .strip_prefix("Bearer")?
        .trim_start();
    let params = (!params.is_empty()).then(|| params.to_owned());
    challenge_value(DPOP_SCHEME, &[params, Some(quoted_param("algs", algs))])
}

/// What the AAuth challenge needs: the resource role (its `access_mode`,
/// accepted algorithms, and — in `auth-token` mode — the signing key that
/// mints the resource token a step-up carries) and the caller's identity,
/// when one was resolved.
#[derive(Clone, Copy)]
pub(crate) struct AauthChallenge<'a> {
    pub resource: &'a crate::runtime::aauth_resource::AauthResource,
    pub identity: Option<&'a crate::runtime::RequestIdentity>,
}

/// Attach the AAuth challenge the gateway's `access_mode` calls for.
///
/// - Unauthenticated `401`: `requirement=agent-token` for an identity-only
///   resource, `requirement=person-token` where the resource authorizes on
///   the person (`person-token` / `auth-token` modes) — plus the
///   `Accept-Signature-Scheme` / `Accept-Signature-Alg` capability statements.
/// - An AAuth person or auth-token caller denied for insufficient scope, at
///   an `auth-token` resource: `requirement=auth-token` carrying a resource
///   token for the scopes it holds plus the ones it lacks. This is answered
///   as a `401`, the status the AAuth deferred-response state machine acts
///   on for that requirement (a `403` is terminal "denied" to an AAuth agent);
///   non-AAuth callers keep the SEP-2350 `403` step-up untouched.
///
/// A response already carrying `aauth-requirement` is left alone.
fn with_aauth_challenge(
    mut response: Response,
    aauth: Option<AauthChallenge<'_>>,
    scope_hint: Option<&str>,
) -> Response {
    use crate::runtime::aauth_resource::{AauthTokenType, MintRefusal};

    let Some(challenge) = aauth else {
        return response;
    };
    if response.headers().contains_key("aauth-requirement") {
        return response;
    }
    let cfg = challenge.resource.config();
    let status = response.status();
    let aauth_caller = challenge.identity.and_then(AauthTokenType::of);

    // Step-up: an AAuth caller that authenticated but lacks scope.
    let scope_denied = status == axum::http::StatusCode::FORBIDDEN && scope_hint.is_some();
    if (scope_denied || status == axum::http::StatusCode::UNAUTHORIZED)
        && cfg.access_mode == "auth-token"
        && challenge.resource.can_mint()
        && let Some(identity) = challenge.identity
        && matches!(
            aauth_caller,
            Some(AauthTokenType::Person | AauthTokenType::Auth)
        )
    {
        let mut scopes: Vec<String> = identity.scopes().to_vec();
        if let Some(hint) = scope_hint {
            for s in hint.split_whitespace() {
                if !scopes.iter().any(|h| h == s) {
                    scopes.push(s.to_owned());
                }
            }
        }
        // Only scopes this resource declares can be requested; unknown
        // ones (a tool naming a scope outside `scope_descriptions`) are
        // dropped rather than failing the challenge.
        scopes.retain(|s| cfg.scope_descriptions.contains_key(s));
        let requirement = if scopes.is_empty() {
            None
        } else {
            match challenge
                .resource
                .mint_resource_token(identity, &scopes, None)
            {
                Ok(token) => Some(format!(
                    "requirement=auth-token; resource-token={}",
                    mcpg_aauth_core::sfv::serialize_string(&token)
                )),
                Err(MintRefusal::PersonTokenRequired) => {
                    Some("requirement=person-token".to_owned())
                }
                Err(_) => None,
            }
        };
        if let Some(value) = requirement
            && let Ok(v) = HeaderValue::from_str(&value)
        {
            *response.status_mut() = axum::http::StatusCode::UNAUTHORIZED;
            response
                .headers_mut()
                .insert(HeaderName::from_static("aauth-requirement"), v);
            return response;
        }
    }

    // An unauthenticated caller refused at the trust floor: mcpg answers
    // that with a policy 403, but at a declared AAuth resource the caller
    // needs the protocol's 401 challenge to learn what credential to bring
    // (a 403 is terminal "denied" to an AAuth agent), and 401 is the correct
    // status for "no credential" under RFC 9110 too. Authenticated callers
    // (any verified identity) keep their 403.
    let unauthenticated = challenge
        .identity
        .map(|i| i.trust_level() < crate::runtime::RequestTrustLevel::Verified)
        .unwrap_or(true);
    let floor_denial = status == axum::http::StatusCode::FORBIDDEN
        && scope_hint.is_none()
        && unauthenticated
        && aauth_caller.is_none();
    if floor_denial {
        *response.status_mut() = axum::http::StatusCode::UNAUTHORIZED;
    } else if status != axum::http::StatusCode::UNAUTHORIZED {
        return response;
    }
    let requirement = match cfg.access_mode.as_str() {
        "person-token" | "auth-token" => "requirement=person-token",
        _ => "requirement=agent-token",
    };
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("aauth-requirement"),
        HeaderValue::from_static(requirement),
    );
    headers.insert(
        HeaderName::from_static("accept-signature-scheme"),
        HeaderValue::from_static("jwt"),
    );
    if let Ok(algs) = HeaderValue::from_str(&cfg.accept_signature_algs.join(", ")) {
        headers.insert(HeaderName::from_static("accept-signature-alg"), algs);
    }
    response
}

/// Strip `"` so an attacker-influenced scope/URL string can't break out of
/// the quoted `WWW-Authenticate` auth-param grammar (RFC 7235 §2.1).
pub(crate) fn sanitize_header_quotes(value: &str) -> String {
    value.chars().filter(|c| *c != '"').collect()
}

pub(crate) fn map_protocol_error_response(
    error: ProtocolError,
    request_id: &GatewayRequestId,
) -> Response {
    let response = Json(error.into_jsonrpc_error()).into_response();
    with_request_id_header(with_protocol_version_header(response), request_id)
}

/// Status-aware variant of [`map_protocol_error_response`] for callers that
/// carry a JSON-RPC error at a specific HTTP status (a `-32601` is a `404`).
pub(crate) fn map_protocol_error_with_status(
    error: ProtocolError,
    status: axum::http::StatusCode,
    request_id: &GatewayRequestId,
) -> Response {
    let response = (status, Json(error.into_jsonrpc_error())).into_response();
    with_request_id_header(with_protocol_version_header(response), request_id)
}

/// Render a rejection made before dispatch (the protocol version, a routing
/// header, the request `_meta`, session capacity) as an HTTP response.
pub(crate) fn map_transport_rejection(
    rejection: crate::protocol::shared::messages::TransportRejection,
    request_id: &GatewayRequestId,
) -> Response {
    use axum::http::StatusCode;
    let body = crate::transports::dispatch::transport_rejection_body(&rejection);
    let status = StatusCode::from_u16(rejection.status).unwrap_or(StatusCode::BAD_REQUEST);
    let response = (status, Json(body)).into_response();
    with_request_id_header(with_protocol_version_header(response), request_id)
}

/// Frame a `tools/call` response as a per-request SSE stream: each
/// notification the request emitted, in order, then the JSON-RPC response;
/// the stream then closes. No frame carries an SSE event id: the stream is
/// not resumable.
pub(crate) fn map_response_stream(frames: Vec<String>) -> Response {
    let stream = iter(
        frames
            .into_iter()
            .map(|data| Ok::<_, Infallible>(Event::default().event("message").data(data))),
    );
    with_protocol_version_header(
        Sse::new(stream)
            .keep_alive(KeepAlive::default())
            .into_response(),
    )
}

pub(crate) fn with_request_id_header(
    mut response: Response,
    request_id: &GatewayRequestId,
) -> Response {
    match HeaderValue::from_str(request_id.as_str()) {
        Ok(value) => {
            response.headers_mut().insert(REQUEST_ID_HEADER_NAME, value);
        }
        Err(error) => {
            warn!(
                request_id = %request_id,
                error = %error,
                "failed to write request id response header"
            );
        }
    }
    response
}
