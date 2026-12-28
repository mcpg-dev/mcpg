//! The one way from the result of a backend to the answer of a tool call:
//! `outputSchema`, the post-dispatch tool gates, the global transform chain.
//!
//! Every path that ends a tool call goes through [`ResultExit`], so an inline
//! answer, a resumed pipeline and a task give the same answer for the same
//! result. [`FinalResult`] is the proof: code that stores or captures a
//! result takes one, and only this module makes them.

use super::*;

/// The result of a tool call after every check, as the client gets it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FinalResult(Value);

impl FinalResult {
    /// The result of an answer that the client already gets.
    pub(crate) fn of_answer(answer: &JsonRpcSuccess) -> Self {
        Self(answer.result.clone())
    }

    pub(crate) fn as_value(&self) -> &Value {
        &self.0
    }

    pub(crate) fn into_value(self) -> Value {
        self.0
    }

    #[cfg(test)]
    pub(crate) fn for_test(value: Value) -> Self {
        Self(value)
    }
}

/// The JSON-RPC error that takes the place of a result, because a
/// post-dispatch gate did not allow it.
#[derive(Debug, Clone)]
pub(crate) struct RefusedResult {
    pub http_status: u16,
    pub error: JsonRpcErrorBody,
}

impl RefusedResult {
    pub(crate) fn into_response(self, request_id: Value) -> ProtocolHttpResponse {
        protocol_http_error(
            self.http_status,
            Some(request_id),
            self.error.code,
            self.error.message,
            self.error.data,
        )
    }

    /// The refusal as a tool error, for an answer that has no error slot.
    pub(crate) fn into_tool_error(self) -> FinalResult {
        let result = crate::protocol::ToolCallResult {
            content: vec![crate::protocol::ToolContent::text(self.error.message)],
            structured_content: None,
            is_error: true,
            meta: None,
        };
        FinalResult(serde_json::to_value(result).expect("tool call result serialized"))
    }
}

/// The answer to a `tools/call` with this final result.
pub(crate) fn final_tool_response(
    request_id: Value,
    outcome: Result<FinalResult, RefusedResult>,
) -> ProtocolHttpResponse {
    match outcome {
        Ok(result) => ProtocolHttpResponse {
            http_status: 200,
            response: ProtocolResponse::JsonRpcSuccess(JsonRpcSuccess {
                jsonrpc: JSONRPC_VERSION,
                id: request_id,
                result: result.into_value(),
            }),
        },
        Err(refused) => refused.into_response(request_id),
    }
}

/// The call whose result leaves.
pub(crate) struct ExitCall<'a> {
    pub request_context: &'a RequestContext,
    pub tool_name: &'a str,
    /// The arguments the backend got.
    pub arguments: Option<&'a Value>,
    pub execution_ms: u64,
    /// Metadata of the pre-dispatch gates, merged into the answer.
    pub gate_meta: &'a Option<Value>,
}

/// The registries that the checks read. A background run keeps its own copy,
/// so a config reload does not change the checks in the middle of a call.
#[derive(Clone)]
pub(crate) struct ResultExit {
    plugin_registry: Arc<mcpg_plugin_host::PluginRegistry>,
    capability_registry: Arc<CapabilityRegistry>,
}

impl GatewayRuntime {
    pub(crate) fn result_exit(&self) -> ResultExit {
        ResultExit {
            plugin_registry: Arc::clone(&self.plugin_registry),
            capability_registry: Arc::clone(&self.capability_registry),
        }
    }
}

impl ResultExit {
    /// Check a result and make it final.
    pub(crate) async fn finish(
        &self,
        call: &ExitCall<'_>,
        result: crate::protocol::ToolCallResult,
    ) -> Result<FinalResult, RefusedResult> {
        self.run(call, result, true).await
    }

    /// The final answer of a call whose argument transform failed. The post
    /// gates see the refusal, as for an inputSchema refusal. The result
    /// transforms do not: the text is fixed, and the same transform can fail
    /// on it again.
    pub(crate) async fn finish_untransformed_arguments(
        &self,
        call: &ExitCall<'_>,
    ) -> Result<FinalResult, RefusedResult> {
        self.run(call, untransformed_arguments_result(call.tool_name), false)
            .await
    }

    async fn run(
        &self,
        call: &ExitCall<'_>,
        mut result: crate::protocol::ToolCallResult,
        run_transforms: bool,
    ) -> Result<FinalResult, RefusedResult> {
        self.enforce_output_schema(call, &mut result);

        let runs_gates = self.plugin_registry.has_tool_gate_plugins()
            || self.plugin_registry.emits_tool_call_completed();
        let has_transforms = run_transforms && self.plugin_registry.has_transform_plugins();
        let mut value = serde_json::to_value(&result).expect("tool call result serialized");
        if !runs_gates && !has_transforms {
            return Ok(FinalResult(merge_plugin_gate_meta(value, call.gate_meta)));
        }
        let plugin_ctx = mcpg_plugin_protocol::PluginContext {
            request_id: call.request_context.request_id.as_str().to_owned(),
            session_id: call.request_context.session_id.clone(),
            tool_name: call.tool_name.to_owned(),
            identity: plugin_identity_from_request(call.request_context),
            transport: transport_label(&call.request_context.transport).to_owned(),
            surface: "tool".to_owned(),
        };

        // An empty gate chain still owns the `mcpg.tool.call.completed` record.
        if runs_gates {
            let no_arguments = Value::Object(serde_json::Map::new());
            let decision = self
                .plugin_registry
                .evaluate_tool_gates_post(
                    &plugin_ctx,
                    call.arguments.unwrap_or(&no_arguments),
                    &value,
                    call.execution_ms,
                    call.request_context.upstream_request_id.as_deref(),
                )
                .await;
            if let Some(modified) = self.allowed_rewrite(call, decision)? {
                value = modified;
            }
        }

        if has_transforms {
            value = match self
                .plugin_registry
                .apply_transforms_post(&plugin_ctx, &value)
                .await
            {
                Ok(transformed) => transformed,
                Err(mcpg_plugin_host::TransformChainStopped) => {
                    serde_json::to_value(untransformed_result(call.tool_name))
                        .expect("tool call result serialized")
                }
            };
        }
        Ok(FinalResult(merge_plugin_gate_meta(value, call.gate_meta)))
    }

    /// MCP requires a tool that declares an `outputSchema` to return
    /// conforming structured output, so another output fails the call.
    fn enforce_output_schema(
        &self,
        call: &ExitCall<'_>,
        result: &mut crate::protocol::ToolCallResult,
    ) {
        if result.is_error {
            return;
        }
        let Err(validation_err) = self
            .capability_registry
            .validate_structured_output(call.tool_name, &result.structured_content)
        else {
            return;
        };
        warn!(
            request_id = %call.request_context.request_id,
            tool_name = %call.tool_name,
            "structuredContent failed outputSchema validation, failing tool"
        );
        result.structured_content = None;
        result.is_error = true;
        result
            .content
            .push(crate::protocol::ToolContent::text(format!(
                "tool '{}' declared an outputSchema but returned non-conforming structuredContent: {validation_err}",
                call.tool_name
            )));
    }

    /// The result that the post gates put in the place of the backend's, if
    /// they allow the call.
    fn allowed_rewrite(
        &self,
        call: &ExitCall<'_>,
        decision: mcpg_plugin_protocol::GateDecision,
    ) -> Result<Option<Value>, RefusedResult> {
        use mcpg_plugin_protocol::GateDecision;
        let refused = |http_status, code, message, data| {
            Err(RefusedResult {
                http_status,
                error: JsonRpcErrorBody {
                    code,
                    message,
                    data,
                },
            })
        };
        match decision {
            GateDecision::Allow {
                modified_result, ..
            } => Ok(modified_result),
            GateDecision::Deny {
                http_status,
                code,
                message,
                error_data,
            } => refused(http_status, code, message, error_data),
            GateDecision::Challenge {
                http_status,
                code,
                message,
                challenge_data,
            } => refused(http_status, code, message, Some(challenge_data)),
            GateDecision::PendingApproval { approval_id, .. } => {
                warn!(
                    request_id = %call.request_context.request_id,
                    tool_name = %call.tool_name,
                    approval_id = %approval_id,
                    "post-dispatch tool gate returned PendingApproval; treating as deny (approvals only valid pre-dispatch)",
                );
                refused(
                    500,
                    -32603,
                    format!(
                        "tool '{}' post-dispatch gate returned invalid PendingApproval decision",
                        call.tool_name
                    ),
                    None,
                )
            }
        }
    }
}
