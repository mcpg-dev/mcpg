//! `tasks` dispatch arms (SEP-2663 tasks extension).

use crate::protocol::shared::jsonrpc::{
    JSONRPC_VERSION, JsonRpcError, JsonRpcErrorBody, ProtocolHttpResponse, ProtocolResponse,
};
use crate::protocol::v_2026_07_28::dispatch::mrtr::{
    MrtrResumption, dispatch_mrtr_resumption, resume_did_not_commit,
};
use crate::protocol::v_2026_07_28::dispatch::support::{
    handler_client_error, handler_internal_error, serialize_jsonrpc_success,
};
use crate::protocol::v_2026_07_28::extensions::tasks::wire::{
    TASKS_CAPABILITY_REQUIRED_MESSAGE, Task as WireTask, TaskStatus as WireTaskStatus,
    required_capabilities_data,
};
use crate::runtime::shared_services::SharedServices;
use crate::runtime::{GatewayRuntime, RequestContext};
use serde_json::Value;

/// True when the per-request client capabilities declare the
/// `io.modelcontextprotocol/tasks` extension at a revision this build
/// implements. A server MUST NOT surface tasks to a client that did not
/// declare it — both the `tasks/*` methods and the `tools/call` →
/// `resultType:"task"` materialization gate on this.
pub(crate) fn client_declared_tasks_extension(ctx: &RequestContext) -> bool {
    ctx.request_capabilities.as_ref().is_some_and(|caps| {
        caps.supported_extension(
            crate::protocol::v_2026_07_28::extensions::tasks::wire::EXTENSION_NAMESPACE,
        )
        .is_some()
    })
}

/// The `-32021` Missing Required Client Capability refusal of a request
/// the gateway serves only as a task, to a client that did not declare
/// `io.modelcontextprotocol/tasks`.
pub(crate) fn tasks_extension_required(id: Option<Value>) -> ProtocolHttpResponse {
    ProtocolHttpResponse {
        http_status: 400,
        response: ProtocolResponse::JsonRpcError(JsonRpcError {
            jsonrpc: JSONRPC_VERSION,
            id,
            error: JsonRpcErrorBody {
                code: crate::protocol::MISSING_REQUIRED_CLIENT_CAPABILITY_CODE,
                message: TASKS_CAPABILITY_REQUIRED_MESSAGE.to_owned(),
                data: Some(required_capabilities_data()),
            },
        }),
    }
}

/// Dispatch one of the three bare SEP-2663 tasks methods
/// (`tasks/get` / `tasks/update` / `tasks/cancel`).
///
/// Gated on the per-request extension declaration: a client that did
/// not declare `io.modelcontextprotocol/tasks` gets `-32021`. Task
/// authorization binds to the
/// request **principal** (`RequestContext::task_owner_key`) so a task
/// minted on one cluster replica is pollable from another.
///
/// `tasks/update` is the client→server `inputResponses` channel: it
/// routes through the MRTR resume codec (`dispatch_mrtr_resumption`)
/// rather than duplicating the resume machinery — a task awaiting
/// input is a suspended MRTR pipeline.
pub(crate) async fn dispatch_tasks_extension(
    ctx: &RequestContext,
    runtime: &GatewayRuntime,
    services: &SharedServices,
    op: crate::protocol::v_2026_07_28::wire::operations::TasksExtensionOperation,
) -> ProtocolHttpResponse {
    use crate::protocol::v_2026_07_28::extensions::tasks::wire::{CancelTaskResult, GetTaskResult};
    use crate::protocol::v_2026_07_28::wire::operations::TasksExtensionOperation;

    if !client_declared_tasks_extension(ctx) {
        return tasks_extension_required(op.request_id_owned());
    }

    let task_store = runtime.task_store();

    // Principal-bound ownership: cross-instance pollable.
    let Some(owner_key) = ctx.task_owner_key() else {
        return handler_internal_error(
            op.request_id_owned(),
            "tasks extension requires a bound principal or session",
        );
    };

    match op {
        TasksExtensionOperation::GetTask { request_id, params } => {
            match task_store.get_task(&params.task_id, &owner_key) {
                Ok(record) => serialize_jsonrpc_success(
                    request_id,
                    &GetTaskResult::new(task_record_to_wire_task(&record)),
                    "tasks/get",
                ),
                Err(error) => task_store_error_to_response(error, Some(request_id), "tasks/get"),
            }
        }
        TasksExtensionOperation::CancelTask { request_id, params } => {
            // SEP-2663: cancellation is cooperative and the ack is
            // empty (`resultType:"complete"`), NOT the task body.
            match task_store.cancel_task(&params.task_id, &owner_key) {
                Ok(_) => {
                    // The cluster broadcast reaches a peer replica that
                    // executes the task.
                    runtime.broadcast_task_cancellation(
                        &params.task_id,
                        &owner_key,
                        ctx.identity.principal_id(),
                    );
                    serialize_jsonrpc_success(
                        request_id,
                        &CancelTaskResult::default(),
                        "tasks/cancel",
                    )
                }
                // A finished task keeps its terminal status; the cancel is
                // still acknowledged, since the work finished first.
                Err(crate::runtime::task_store::TaskStoreError::AlreadyTerminal) => {
                    serialize_jsonrpc_success(
                        request_id,
                        &CancelTaskResult::default(),
                        "tasks/cancel",
                    )
                }
                Err(error) => task_store_error_to_response(error, Some(request_id), "tasks/cancel"),
            }
        }
        TasksExtensionOperation::UpdateTask { request_id, params } => {
            dispatch_tasks_update(ctx, runtime, services, &owner_key, request_id, params).await
        }
    }
}

/// SEP-2663 `tasks/update` — feed the client's `inputResponses` to an
/// `input_required` task and acknowledge with an empty result. Fused
/// with MRTR: the answers route through `dispatch_mrtr_resumption`
/// using the resume handle (`requestState`) the task recorded when it
/// suspended, and the resumed outcome drives the task to its next
/// state (terminal or re-suspended). The ack is eventually-consistent
/// per spec — it returns before the task's observable status
/// necessarily reflects the resume.
pub(crate) async fn dispatch_tasks_update(
    ctx: &RequestContext,
    runtime: &GatewayRuntime,
    services: &SharedServices,
    owner_key: &str,
    request_id: Value,
    params: crate::protocol::v_2026_07_28::extensions::tasks::wire::UpdateTaskParams,
) -> ProtocolHttpResponse {
    use crate::protocol::v_2026_07_28::extensions::tasks::wire::UpdateTaskResult;

    let task_store = runtime.task_store();

    // Ownership + existence check, and recover the MRTR resume handle
    // recorded at suspension time.
    let record = match task_store.get_task(&params.task_id, owner_key) {
        Ok(record) => record,
        Err(error) => {
            return task_store_error_to_response(error, Some(request_id), "tasks/update");
        }
    };
    let Some(request_state) = record.request_state.clone() else {
        // The task exists and is owned but is not awaiting input.
        // Spec: ignore inputResponses for a task with no
        // outstanding requests; ack empty.
        return serialize_jsonrpc_success(request_id, &UpdateTaskResult::default(), "tasks/update");
    };

    // Malformed answers are the caller's error, not the task's: refuse them
    // before the resume so the task stays `input_required`.
    if let Err(message) = validate_input_responses(&params.input_responses) {
        return handler_client_error(
            Some(request_id),
            400,
            crate::protocol::shared::error::INVALID_PARAMS_CODE,
            &message,
        );
    }

    // Answers to some of the outstanding requests are held on the task,
    // which stays `input_required` for the others; the pipeline resumes
    // once every request has its answer.
    let input_responses =
        merge_input_responses(record.input_responses.as_ref(), &params.input_responses);
    if let Some(remaining) =
        remaining_input_requests(record.input_requests.as_ref(), &input_responses)
    {
        if let Err(error) =
            task_store.hold_input_responses(&params.task_id, owner_key, input_responses, remaining)
        {
            return task_store_error_to_response(error, Some(request_id), "tasks/update");
        }
        return serialize_jsonrpc_success(request_id, &UpdateTaskResult::default(), "tasks/update");
    }

    // Route the answers through the exact MRTR resume codec (no
    // duplicated resume machinery). A new internal request id is used
    // for the resumption; the resumed outcome is folded back onto the
    // task, and the client gets the empty `tasks/update` ack.
    let resume = MrtrResumption {
        request_state,
        input_responses,
        retry_of: None,
    };
    let resume_response =
        dispatch_mrtr_resumption(ctx, runtime, services, request_id.clone(), resume).await;

    // Fold the resume outcome back onto the task record so the next
    // `tasks/get` reflects it.
    fold_resume_outcome_onto_task(
        task_store.as_ref(),
        &params.task_id,
        owner_key,
        &resume_response,
    );

    serialize_jsonrpc_success(request_id, &UpdateTaskResult::default(), "tasks/update")
}

/// Resume the MRTR retry of a `tools/call` whose pipeline creates its task
/// when its first input is answered (`task_creation: after_first_input`),
/// and answer with that task. As on `tasks/update`, the resume runs before
/// the answer, and its outcome is the task's state: terminal, or
/// `input_required` for the next input. A resume that fails answers its
/// error and creates no task.
pub(crate) async fn resume_into_task(
    ctx: &RequestContext,
    runtime: &GatewayRuntime,
    services: &SharedServices,
    request_id: Value,
    tool_name: &str,
    resumption: MrtrResumption,
) -> ProtocolHttpResponse {
    use crate::protocol::v_2026_07_28::extensions::tasks::wire::CreateTaskResult;

    let Some(owner_key) = ctx.task_owner_key() else {
        return handler_internal_error(
            Some(request_id),
            "a task needs a bound principal or session",
        );
    };
    let response =
        dispatch_mrtr_resumption(ctx, runtime, services, request_id.clone(), resumption).await;
    if matches!(response.response, ProtocolResponse::JsonRpcError(_)) {
        return response;
    }
    let task_store = runtime.task_store();
    let record = match task_store.create_task(&owner_key, request_id.clone(), tool_name) {
        Ok(record) => record,
        Err(error) => return task_store_error_to_response(error, Some(request_id), "tools/call"),
    };
    let task_id = record.task.task_id.clone();
    fold_resume_outcome_onto_task(task_store.as_ref(), &task_id, &owner_key, &response);
    let task = task_store
        .get_task(&task_id, &owner_key)
        .map_or(record.task, |folded| folded.task);
    serialize_jsonrpc_success(
        request_id,
        &CreateTaskResult::new(wire_task(&task)),
        "tools/call",
    )
}

/// The `held` answers with the `new` ones added; a new answer replaces a
/// held answer to the same request.
fn merge_input_responses(held: Option<&Value>, new: &Value) -> Value {
    let mut merged = held.and_then(Value::as_object).cloned().unwrap_or_default();
    if let Some(new) = new.as_object() {
        for (token, answer) in new {
            merged.insert(token.clone(), answer.clone());
        }
    }
    Value::Object(merged)
}

/// The outstanding requests `responses` leaves without an answer, when it
/// answers some but not all of them. `None` when it answers all of them,
/// or none: the resume then takes the answers as they are.
fn remaining_input_requests(outstanding: Option<&Value>, responses: &Value) -> Option<Value> {
    let outstanding = outstanding?.as_object()?;
    let answered = responses.as_object()?;
    let remaining: serde_json::Map<String, Value> = outstanding
        .iter()
        .filter(|(token, _)| !answered.contains_key(*token))
        .map(|(token, request)| (token.clone(), request.clone()))
        .collect();
    (!remaining.is_empty() && remaining.len() < outstanding.len())
        .then_some(Value::Object(remaining))
}

/// Check `inputResponses` the way the MRTR resume parses it: a JSON object
/// with at least one well-formed entry.
fn validate_input_responses(input_responses: &Value) -> Result<(), String> {
    let responses =
        crate::protocol::v_2026_07_28::wire::mrtr::InputResponses::from_value(input_responses)
            .map_err(|error| format!("invalid inputResponses: {error}"))?;
    if responses.entries.is_empty() {
        return Err("tasks/update requires at least one inputResponses entry".to_owned());
    }
    Ok(())
}

/// Translate the `ProtocolHttpResponse` an MRTR resume produced into
/// a task-store transition: a completed pipeline → terminal
/// `Completed`; a JSON-RPC error → terminal `Failed`; a
/// re-suspension (`resultType:"input_required"`) → record the new
/// `requestState` + `inputRequests` and stay `input_required`.
pub(crate) fn fold_resume_outcome_onto_task(
    task_store: &dyn crate::runtime::task_store::TaskStore,
    task_id: &str,
    owner_key: &str,
    response: &ProtocolHttpResponse,
) {
    use crate::runtime::task_store::TerminalEnvelope;

    match &response.response {
        ProtocolResponse::JsonRpcSuccess(success) => {
            let result = &success.result;
            let is_input_required =
                result.get("resultType").and_then(Value::as_str) == Some("input_required");
            if is_input_required {
                // Re-suspended: capture the fresh resume handle +
                // outstanding requests so the next tasks/get surfaces
                // them.
                if let Some(request_state) = result.get("requestState").and_then(Value::as_str) {
                    let input_requests =
                        result.get("inputRequests").cloned().unwrap_or(Value::Null);
                    let _ = task_store.set_task_awaiting_input(
                        task_id,
                        owner_key,
                        request_state.to_owned(),
                        input_requests,
                    );
                }
            } else {
                // Pipeline ran to completion; the result body is the
                // task's terminal envelope.
                let _ = task_store.store_task_terminal(
                    task_id,
                    crate::protocol::TaskStatus::Completed,
                    TerminalEnvelope::success(crate::runtime::FinalResult::of_answer(success)),
                );
            }
        }
        // Only a genuine (committed) failure latches a terminal `Failed`. A
        // retryable resume error (pending-not-found / expired / transient KV
        // — the codes `resume_did_not_commit` flags) advanced nothing and
        // left the `requestState` blob un-spent, so it falls through to the
        // no-op arm and the task stays `input_required` for a retry. Latching
        // `Failed` there would wedge the task: terminal tasks can't be
        // resumed, yet the blob is still claimable — the two must agree.
        ProtocolResponse::JsonRpcError(err) if !resume_did_not_commit(response) => {
            let _ = task_store.store_task_terminal(
                task_id,
                crate::protocol::TaskStatus::Failed,
                TerminalEnvelope::error(err.error.clone()),
            );
        }
        _ => {}
    }
}

/// Project the stored task metadata into the SEP-2663 `Task` shape:
/// status, timestamps and `ttlMs` / `pollIntervalMs`, with no terminal
/// body and no outstanding requests. The `resultType:"task"` answer of a
/// `tools/call` carries this.
pub(crate) fn wire_task(task: &crate::protocol::Task) -> WireTask {
    let status = match task.status {
        crate::protocol::TaskStatus::Working => WireTaskStatus::Working,
        crate::protocol::TaskStatus::InputRequired => WireTaskStatus::InputRequired,
        crate::protocol::TaskStatus::Completed => WireTaskStatus::Completed,
        crate::protocol::TaskStatus::Failed => WireTaskStatus::Failed,
        crate::protocol::TaskStatus::Cancelled => WireTaskStatus::Cancelled,
    };
    WireTask {
        task_id: task.task_id.clone(),
        status,
        status_message: task.status_message.clone(),
        created_at: task.created_at.clone(),
        last_updated_at: task.last_updated_at.clone(),
        ttl_ms: task.ttl,
        poll_interval_ms: task.poll_interval,
        result: None,
        error: None,
        input_requests: None,
        request_state: None,
    }
}

/// Project a stored `TaskRecord` into the SEP-2663 `Task` shape
/// `tasks/get` and `notifications/tasks` carry: [`wire_task`], plus the terminal `result`/`error`
/// from the `TerminalEnvelope`, and the outstanding `inputRequests` +
/// `requestState` for an `input_required` task.
pub(crate) fn task_record_to_wire_task(
    record: &crate::runtime::task_store::TaskRecord,
) -> WireTask {
    use crate::runtime::task_store::TerminalEnvelope;

    // SEP-2663 splits the terminal body across `result` (on
    // `completed`) and `error` (on `failed`); the internal envelope
    // carries one or the other.
    let (result, error) = match record.terminal_envelope.as_ref() {
        Some(TerminalEnvelope::Success { result }) => (Some(result.as_value().clone()), None),
        Some(TerminalEnvelope::Error { error }) => (
            None,
            Some(serde_json::json!({
                "code": error.code,
                "message": error.message,
                "data": error.data,
            })),
        ),
        None => (None, None),
    };

    let input_requests = record.input_requests.as_ref().and_then(|v| {
        serde_json::from_value::<
            std::collections::BTreeMap<
                String,
                crate::protocol::v_2026_07_28::wire::mrtr::InputRequest,
            >,
        >(v.clone())
        .ok()
    });

    WireTask {
        result,
        error,
        input_requests,
        request_state: record.request_state.clone(),
        ..wire_task(&record.task)
    }
}

/// Map a `TaskStoreError` to a JSON-RPC error response with the
/// right code per SEP-2663 + MCP spec § Errors.
pub(crate) fn task_store_error_to_response(
    error: crate::runtime::task_store::TaskStoreError,
    jsonrpc_id: Option<Value>,
    operation_label: &str,
) -> ProtocolHttpResponse {
    use crate::runtime::task_store::TaskStoreError;

    let (http_status, code, message) = match error {
        // Another owner's task answers exactly like a missing one, so a
        // caller cannot learn that a task id exists.
        TaskStoreError::NotFound | TaskStoreError::Forbidden => (
            200,
            -32602,
            format!("{operation_label}: task not found (may have expired)"),
        ),
        TaskStoreError::AlreadyTerminal => (
            200,
            -32602,
            format!("{operation_label}: task has reached a terminal state"),
        ),
        TaskStoreError::QuotaExceeded { limit } => (
            200,
            -32600,
            format!("{operation_label}: owner task quota exceeded (limit {limit})"),
        ),
        TaskStoreError::Internal(detail) => (
            500,
            -32603,
            format!("{operation_label}: task store error: {detail}"),
        ),
    };
    ProtocolHttpResponse {
        http_status,
        response: ProtocolResponse::JsonRpcError(JsonRpcError {
            jsonrpc: JSONRPC_VERSION,
            id: jsonrpc_id,
            error: JsonRpcErrorBody {
                code,
                message,
                data: None,
            },
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_answer_to_some_requests_leaves_the_others_outstanding() {
        let outstanding = json!({ "first": { "method": "elicitation/create" },
                                  "second": { "method": "elicitation/create" } });
        let first = json!({ "first": { "action": "accept" } });
        assert_eq!(
            remaining_input_requests(Some(&outstanding), &first),
            Some(json!({ "second": { "method": "elicitation/create" } }))
        );

        let held_then_second =
            merge_input_responses(Some(&first), &json!({ "second": { "action": "decline" } }));
        assert_eq!(
            held_then_second,
            json!({ "first": { "action": "accept" }, "second": { "action": "decline" } })
        );
        assert_eq!(
            remaining_input_requests(Some(&outstanding), &held_then_second),
            None
        );
        // An answer that names no outstanding request goes to the resume,
        // which refuses it.
        assert_eq!(
            remaining_input_requests(Some(&outstanding), &json!({ "other": {} })),
            None
        );
    }
}
