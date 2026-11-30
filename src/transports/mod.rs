//! Transport layer of the MCP gateway: HTTP (`http`), stdio (`stdio`), the
//! server transport plugins hand their requests to (`ingress`), and the
//! outbound relay tunnel (`tunnel`).
//!
//! HTTP and stdio share one MCP dispatch ([`dispatch`]) and one
//! `subscriptions/listen` stream ([`listen`]). Also defines the shared
//! `TraceContext` for W3C trace propagation.

pub mod anon_limit;
pub mod attested;
pub(crate) mod dispatch;
pub mod http;
pub mod http_route;
pub mod ingress;
pub(crate) mod listen;
pub(crate) mod request_deadline;
pub mod stdio;
pub mod tls;
pub mod tunnel;

/// Pub(crate) bridge used by [`http_route`] to build a
/// [`crate::runtime::RequestContext`] from the inbound HTTP headers.
/// Lives here so the http_route dispatcher doesn't have to re-implement
/// the identity resolution pipeline.
///
/// `connection` carries what the connection vouches for: the TLS
/// metadata [`tls::McpgTlsAcceptor`] stamped onto the request and a
/// transport-attested peer — the default is correct for plain-HTTP
/// requests or when the route dispatcher couldn't recover an extension
/// (defensive on transport flips).
pub(crate) async fn http_request_context(
    headers: &axum::http::HeaderMap,
    runtime: &crate::runtime::GatewayRuntime,
    connection: attested::ConnectionFacts,
    trust_subject_header: bool,
    method: &axum::http::Method,
    path: Option<&str>,
    peer_ip: Option<std::net::IpAddr>,
) -> Result<crate::runtime::RequestContext, axum::response::Response> {
    http::build_full_request_context(
        headers,
        runtime,
        connection,
        trust_subject_header,
        method,
        path,
        peer_ip,
    )
    .await
}

use serde::{Deserialize, Serialize};

/// W3C Trace Context (traceparent + tracestate) and W3C Baggage extracted
/// from inbound requests. See <https://www.w3.org/TR/trace-context/> and
/// <https://www.w3.org/TR/baggage/>.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceContext {
    /// Full `traceparent` header value, e.g. `00-<trace_id>-<parent_id>-<flags>`
    pub traceparent: String,
    /// Optional `tracestate` value (vendor-specific key-value pairs). An
    /// invalid one is dropped, never forwarded.
    pub tracestate: Option<String>,
    /// Optional `baggage` value (application key-value pairs). An invalid
    /// one is dropped, never forwarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baggage: Option<String>,
    /// Parsed 16-byte trace ID (hex-encoded, 32 chars)
    pub trace_id: String,
    /// Parsed 8-byte parent span ID (hex-encoded, 16 chars)
    pub parent_span_id: String,
    /// Trace flags (1 byte)
    pub trace_flags: u8,
}

impl TraceContext {
    /// Parse a W3C `traceparent` header value.
    /// Format: `version-trace_id-parent_id-trace_flags` (all hex, dash-separated)
    /// Returns `None` if the header is missing, empty, or malformed.
    pub fn parse(traceparent: &str, tracestate: Option<&str>) -> Option<Self> {
        let traceparent = traceparent.trim();
        let parts: Vec<&str> = traceparent.split('-').collect();
        if parts.len() < 4 {
            return None;
        }

        let version = parts[0];
        let trace_id = parts[1];
        let parent_span_id = parts[2];
        let flags_str = parts[3];

        // Version must be 2 hex chars; `ff` is forbidden.
        if version.len() != 2
            || !version.chars().all(|c| c.is_ascii_hexdigit())
            || version.eq_ignore_ascii_case("ff")
        {
            return None;
        }
        // trace-id: 32 hex chars, must not be all zeros
        if trace_id.len() != 32
            || !trace_id.chars().all(|c| c.is_ascii_hexdigit())
            || trace_id.chars().all(|c| c == '0')
        {
            return None;
        }
        // parent-id: 16 hex chars, must not be all zeros
        if parent_span_id.len() != 16
            || !parent_span_id.chars().all(|c| c.is_ascii_hexdigit())
            || parent_span_id.chars().all(|c| c == '0')
        {
            return None;
        }
        // flags: 2 hex chars
        if flags_str.len() != 2 || !flags_str.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let trace_flags = u8::from_str_radix(flags_str, 16).ok()?;

        // For version 00, reject if there are extra fields (future version may have them)
        if version == "00" && parts.len() != 4 {
            return None;
        }

        Some(Self {
            traceparent: traceparent.to_owned(),
            tracestate: tracestate
                .map(str::trim)
                .filter(|s| valid_tracestate(s))
                .map(str::to_owned),
            baggage: None,
            trace_id: trace_id.to_lowercase(),
            parent_span_id: parent_span_id.to_lowercase(),
            trace_flags,
        })
    }

    /// Attach a W3C `baggage` value; an invalid one is dropped.
    pub fn with_baggage(mut self, baggage: Option<&str>) -> Self {
        self.baggage = baggage
            .map(str::trim)
            .filter(|s| valid_baggage(s))
            .map(str::to_owned);
        self
    }

    /// The W3C propagation headers for an outbound call: a child
    /// `traceparent`, then `tracestate` and `baggage` when present.
    pub fn propagation_headers(&self) -> Vec<(&'static str, String)> {
        let mut headers = vec![("traceparent", self.child_traceparent())];
        if let Some(tracestate) = &self.tracestate {
            headers.push(("tracestate", tracestate.clone()));
        }
        if let Some(baggage) = &self.baggage {
            headers.push(("baggage", baggage.clone()));
        }
        headers
    }

    /// Generate a new `traceparent` header for a child span.
    /// Creates a new random span ID while preserving trace_id and flags.
    pub fn child_traceparent(&self) -> String {
        let child_span_id = Self::random_span_id();
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id, child_span_id, self.trace_flags
        )
    }

    /// Render this trace context as the unprefixed `_meta` keys of an
    /// outbound JSON-RPC request: `traceparent` (a child span of this
    /// context), and `tracestate` and `baggage` when present.
    pub fn to_meta_object(&self) -> serde_json::Value {
        serde_json::Value::Object(
            self.propagation_headers()
                .into_iter()
                .map(|(key, value)| (key.to_owned(), serde_json::Value::String(value)))
                .collect(),
        )
    }

    /// Parse a TraceContext out of an inbound `params._meta` object's
    /// `traceparent`, `tracestate` and `baggage`. Returns `None` when
    /// `traceparent` is missing or malformed.
    pub fn from_meta_object(meta: &serde_json::Value) -> Option<Self> {
        let obj = meta.as_object()?;
        let traceparent = obj.get("traceparent")?.as_str()?;
        let tracestate = obj.get("tracestate").and_then(|v| v.as_str());
        let baggage = obj.get("baggage").and_then(|v| v.as_str());
        Some(Self::parse(traceparent, tracestate)?.with_baggage(baggage))
    }

    /// Generate a random 8-byte span ID as 16 hex chars.
    fn random_span_id() -> String {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        // Mix nanos + thread id for uniqueness
        let thread_id = std::thread::current().id();
        let hash = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            nanos.hash(&mut hasher);
            thread_id.hash(&mut hasher);
            hasher.finish()
        };
        format!("{:016x}", hash)
    }
}

/// Whether `value` is a W3C `tracestate`: at most 32 `key=value` list
/// members with unique keys. Empty members between commas are allowed.
fn valid_tracestate(value: &str) -> bool {
    fn key_char(c: u8) -> bool {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-' | b'*' | b'/')
    }
    fn valid_key(key: &str) -> bool {
        let simple = |key: &str, max: usize, digit_first: bool| {
            let bytes = key.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= max
                && (bytes[0].is_ascii_lowercase() || (digit_first && bytes[0].is_ascii_digit()))
                && bytes.iter().all(|&c| key_char(c))
        };
        match key.split_once('@') {
            Some((tenant, system)) => simple(tenant, 241, true) && simple(system, 14, false),
            None => simple(key, 256, false),
        }
    }
    fn valid_value(value: &str) -> bool {
        let bytes = value.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 256
            && bytes.last() != Some(&b' ')
            && bytes
                .iter()
                .all(|&c| (0x20..=0x7e).contains(&c) && c != b',' && c != b'=')
    }
    if value.is_empty() {
        return false;
    }
    let mut keys = std::collections::HashSet::new();
    for member in value.split(',').map(|m| m.trim_matches([' ', '\t'])) {
        if member.is_empty() {
            continue;
        }
        let Some((key, val)) = member.split_once('=') else {
            return false;
        };
        if !valid_key(key) || !valid_value(val) || !keys.insert(key) || keys.len() > 32 {
            return false;
        }
    }
    !keys.is_empty()
}

/// Whether `value` is a W3C `baggage`: at most 8192 bytes and 180
/// `key=value` list members, each with optional `;`-separated properties.
fn valid_baggage(value: &str) -> bool {
    fn token(s: &str) -> bool {
        !s.is_empty()
            && s.bytes().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
    }
    fn octets(s: &str) -> bool {
        s.bytes()
            .all(|c| matches!(c, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
    }
    let ows = |s: &str| s.trim_matches([' ', '\t']).to_owned();
    if value.is_empty() || value.len() > 8192 {
        return false;
    }
    let members: Vec<&str> = value.split(',').collect();
    members.len() <= 180
        && members.iter().all(|member| {
            let mut parts = member.split(';');
            let pair = parts.next().unwrap_or_default();
            let Some((key, val)) = pair.split_once('=') else {
                return false;
            };
            token(&ows(key))
                && octets(&ows(val))
                && parts.all(|property| match property.split_once('=') {
                    Some((key, val)) => token(&ows(key)) && octets(&ows(val)),
                    None => token(&ows(property)),
                })
        })
}

/// The HTTP transport's origin-admission rule, for config validation: a CORS
/// grant for an origin the DNS-rebinding guard refuses is a contradiction, and
/// the two must answer from one implementation.
pub fn http_origin_admitted(allowed_origins: &[String], origin: &str) -> bool {
    http::origin_admitted(allowed_origins, origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_traceparent() {
        let ctx = TraceContext::parse(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            Some("congo=t61rcWkgMzE"),
        )
        .unwrap();
        assert_eq!(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.parent_span_id, "00f067aa0ba902b7");
        assert_eq!(ctx.trace_flags, 1);
        assert_eq!(ctx.tracestate.as_deref(), Some("congo=t61rcWkgMzE"));
    }

    #[test]
    fn parse_traceparent_without_tracestate() {
        let ctx = TraceContext::parse(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
            None,
        )
        .unwrap();
        assert_eq!(ctx.trace_flags, 0);
        assert!(ctx.tracestate.is_none());
    }

    #[test]
    fn reject_all_zero_trace_id() {
        assert!(
            TraceContext::parse(
                "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn reject_all_zero_parent_id() {
        assert!(
            TraceContext::parse(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn reject_short_traceparent() {
        assert!(TraceContext::parse("00-abc-def-01", None).is_none());
    }

    #[test]
    fn reject_non_hex_characters() {
        assert!(
            TraceContext::parse(
                "00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-00f067aa0ba902b7-01",
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn reject_version_00_with_extra_fields() {
        assert!(
            TraceContext::parse(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn child_traceparent_preserves_trace_id_and_flags() {
        let ctx = TraceContext::parse(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            None,
        )
        .unwrap();
        let child = ctx.child_traceparent();
        assert!(child.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert!(child.ends_with("-01"));
        // Child span ID should NOT be the same as parent
        let parts: Vec<&str> = child.split('-').collect();
        assert_ne!(parts[2], "00f067aa0ba902b7");
        assert_eq!(parts[2].len(), 16);
    }

    #[test]
    fn parse_with_whitespace() {
        let ctx = TraceContext::parse(
            "  00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01  ",
            Some("  "),
        )
        .unwrap();
        assert_eq!(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert!(ctx.tracestate.is_none()); // whitespace-only tracestate → None
    }

    #[test]
    fn reject_version_ff() {
        assert!(
            TraceContext::parse(
                "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                None,
            )
            .is_none()
        );
    }

    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn a_valid_tracestate_is_kept() {
        for tracestate in [
            "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE",
            "rojo=1, ,congo=2",
            "tenant@vendor=opaque value",
        ] {
            let ctx = TraceContext::parse(TRACEPARENT, Some(tracestate)).unwrap();
            assert_eq!(ctx.tracestate.as_deref(), Some(tracestate), "{tracestate}");
        }
    }

    #[test]
    fn an_invalid_tracestate_is_dropped() {
        let too_many = (0..33)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join(",");
        for tracestate in [
            "novalue",
            "Upper=v",
            "k=a,k=b",
            "k=bad,value",
            "k=a=b",
            too_many.as_str(),
        ] {
            let ctx = TraceContext::parse(TRACEPARENT, Some(tracestate)).unwrap();
            assert!(ctx.tracestate.is_none(), "{tracestate}");
        }
        let thirty_two = (0..32)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join(",");
        let ctx = TraceContext::parse(TRACEPARENT, Some(&thirty_two)).unwrap();
        assert_eq!(ctx.tracestate.as_deref(), Some(thirty_two.as_str()));
    }

    #[test]
    fn baggage_is_read_from_meta_and_forwarded() {
        let meta = serde_json::json!({
            "traceparent": TRACEPARENT,
            "tracestate": "rojo=1",
            "baggage": "userId=alice,serverNode=DF%2028;prop",
        });
        let ctx = TraceContext::from_meta_object(&meta).unwrap();
        assert_eq!(
            ctx.baggage.as_deref(),
            Some("userId=alice,serverNode=DF%2028;prop")
        );
        let out = ctx.to_meta_object();
        assert_eq!(out["baggage"], "userId=alice,serverNode=DF%2028;prop");
        assert_eq!(out["tracestate"], "rojo=1");
        assert!(out["traceparent"].as_str().unwrap().starts_with("00-4bf9"));
        let headers = ctx.propagation_headers();
        assert!(headers.iter().any(|(name, _)| *name == "baggage"));
    }

    #[test]
    fn invalid_baggage_is_dropped() {
        for baggage in ["novalue", "k=has space", "k=a\"b", "=v"] {
            let ctx = TraceContext::parse(TRACEPARENT, None)
                .unwrap()
                .with_baggage(Some(baggage));
            assert!(ctx.baggage.is_none(), "{baggage}");
        }
    }

    #[test]
    fn uppercase_hex_normalized_to_lowercase() {
        let ctx = TraceContext::parse(
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01",
            None,
        )
        .unwrap();
        assert_eq!(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.parent_span_id, "00f067aa0ba902b7");
    }
}
