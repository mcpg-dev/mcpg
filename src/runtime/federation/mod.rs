//! In-gateway MCP federation engine.
//!
//! The engine lives in the gateway, not a cdylib plugin: it must
//! mutate the `CapabilityRegistry`, own live upstream connections that
//! survive config reload, and reuse the delivery-bus machinery — none of
//! which crosses the plugin FFI/ABI cleanly.
//!
//! Submodules: the outbound MCP client ([`upstream`] + [`wire`]), the
//! engine + capability overlay, the caller's stored IdP sign-in as a
//! subject token ([`idp_sessions`]), and dispatch wiring. Parts of the
//! client surface are exercised only by tests, so dead-code is
//! silenced module-wide.
#![allow(dead_code)]

pub(crate) mod engine;
pub(crate) mod idp_sessions;

pub(crate) use mcpg_mcp_client::{upstream, wire};

pub(crate) use engine::FederationCaller;

/// Why an upstream result of `method` cannot be served as a final answer,
/// or `None` when its `resultType` is `complete` (an absent `resultType`
/// counts as `complete`).
///
/// The gateway declares no elicitation or sampling capability and no
/// tasks extension to an upstream, so an `input_required` result asks for
/// input the gateway cannot give, and a `task` result is one it never
/// requested. Any other value is unrecognized, which the protocol makes
/// invalid.
pub(crate) fn upstream_result_refusal(method: &str, result: &serde_json::Value) -> Option<String> {
    use crate::protocol::v_2026_07_28::wire::tools::{
        RESULT_TYPE_COMPLETE, RESULT_TYPE_INPUT_REQUIRED, RESULT_TYPE_TASK,
    };
    let kind = match result.get("resultType") {
        None => return None,
        Some(serde_json::Value::String(kind)) => kind.as_str(),
        Some(_) => {
            return Some(format!(
                "the upstream {method} result has a non-string resultType"
            ));
        }
    };
    match kind {
        RESULT_TYPE_COMPLETE => None,
        RESULT_TYPE_INPUT_REQUIRED => Some(format!(
            "the upstream {method} asked for client input (resultType input_required), \
             which the gateway does not provide to upstream servers"
        )),
        RESULT_TYPE_TASK => Some(format!(
            "the upstream {method} answered with a task the gateway did not request"
        )),
        other => Some(format!(
            "the upstream {method} result has an unrecognized resultType `{other}`"
        )),
    }
}

#[cfg(test)]
mod result_type_tests {
    use super::upstream_result_refusal;
    use serde_json::json;

    #[test]
    fn only_a_complete_result_is_served() {
        assert_eq!(
            upstream_result_refusal("tools/call", &json!({ "content": [] })),
            None
        );
        assert_eq!(
            upstream_result_refusal("tools/call", &json!({ "resultType": "complete" })),
            None
        );
        for kind in [
            json!("input_required"),
            json!("task"),
            json!("later"),
            json!(3),
        ] {
            assert!(
                upstream_result_refusal("tools/call", &json!({ "resultType": kind })).is_some(),
                "{kind}"
            );
        }
    }
}
