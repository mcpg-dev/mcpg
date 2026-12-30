use super::*;

impl ExecutionDispatcher {
    /// Run the pipeline's step list from `state.current_step_index`
    /// onward, advancing the index after each completed step so that a
    /// resume re-enters at the next pending one.
    ///
    /// Backend steps (HTTP / SQL / NATS / Kafka / gRPC / GraphQL /
    /// pipeline / mock) run inline and feed their output into the
    /// next step's expression context. Steps that need client input
    /// (elicitation and the SEP-2322 `gather`
    /// fan-out) cannot complete synchronously: the loop returns
    /// `Suspended` / `SuspendedMulti` with the server-to-client request
    /// to send, having already persisted `state` so `resume_pipeline`
    /// can pick up where it left off once the client answers.
    ///
    /// At each step boundary the loop also enforces the overall
    /// pipeline timeout and honours cooperative cancellation, returning
    /// an `is_error` `Complete` in either case. Returns `Complete`,
    /// `Suspended`, or `SuspendedMulti`.
    pub(super) fn execute_pipeline_steps(
        &self,
        state: &mut PipelineExecutionState,
        profile: &str,
        request: &BackendInvocationRequest,
        // Backend steps dispatch through the plugin helpers, which build
        // their own per-step context.
        _execution_context: &ToolExecutionContext,
        pipeline_store: &dyn PipelineStore,
    ) -> PipelineOutcome {
        let pipeline_start = state.created_at;
        let mut last_step_output = Value::Null;

        let args = state.original_args.clone();

        // Build the expression context for pipeline steps, carrying identity / transport info
        let mut pipeline_expr_ctx = request.expr_ctx.clone();

        while state.current_step_index < state.steps.len() {
            let i = state.current_step_index;
            let step = state.steps[i].clone();
            let step_id = step.id().to_owned();

            // Check overall pipeline timeout
            let elapsed_ms = (chrono::Utc::now() - pipeline_start)
                .num_milliseconds()
                .max(0) as u64;
            if elapsed_ms >= state.pipeline_timeout_ms {
                return PipelineOutcome::Complete(ToolCallResult {
                    content: vec![ToolContent::text("pipeline execution timed out".to_owned())],
                    structured_content: None,
                    is_error: true,
                    meta: None,
                });
            }

            // cooperative cancellation at step boundary. When the
            // cancellation-bus subscriber (T4-05) flipped the token for
            // this request or its owning task, abort here rather than
            // starting another downstream call.
            if let Some(token) = request.cancellation_token.as_ref()
                && token.is_cancelled()
            {
                metrics::counter!(
                    "mcpg_pipeline_cancelled_between_steps_total",
                    "pipeline" => profile.to_owned(),
                )
                .increment(1);
                return PipelineOutcome::Complete(ToolCallResult {
                    content: vec![ToolContent::text(
                        "pipeline cancelled before next step".to_owned(),
                    )],
                    structured_content: None,
                    is_error: true,
                    meta: None,
                });
            }

            // Enforce capability negotiation before emitting
            // any server-to-client request, and additionally enforce per-mode
            // elicitation capabilities for form vs URL mode.
            let caps = &state.client_capabilities;
            let gating_error: Option<(String, Value)> = match &step {
                crate::config::PipelineStepConfig::Elicitation(elicit)
                    if matches!(
                        elicit.mode,
                        crate::config::PipelineElicitationMode::Form
                    ) && !caps.supports_elicitation_form() =>
                {
                    Some((
                        "client did not advertise form-mode elicitation; this pipeline step requires it"
                            .to_owned(),
                        serde_json::json!({ "elicitation": { "form": {} } }),
                    ))
                }
                crate::config::PipelineStepConfig::Elicitation(elicit)
                    if matches!(
                        elicit.mode,
                        crate::config::PipelineElicitationMode::Url
                    ) && !caps.supports_elicitation_url() =>
                {
                    Some((
                        "client did not advertise url-mode elicitation; configure the step with mode: form or upgrade the client"
                            .to_owned(),
                        serde_json::json!({ "elicitation": { "url": {} } }),
                    ))
                }
                _ => None,
            };
            if let Some((message, required_capabilities)) = gating_error {
                // SEP-2322 capability-aware pruning. When the operator
                // marked this suspending step `skip_if_unsupported`, a
                // missing client capability skips the step (records an
                // empty skipped result and advances) rather than failing
                // the pipeline — so a pipeline offering a form and a URL
                // elicitation can still suspend on the one the client
                // declares. Default (flag unset) keeps the fail-closed
                // contract.
                let skip_if_unsupported = match &step {
                    crate::config::PipelineStepConfig::Elicitation(s) => s.skip_if_unsupported,
                    _ => false,
                };
                if skip_if_unsupported {
                    info!(
                        pipeline = %profile,
                        step_id = %step.id(),
                        reason = %message,
                        "pipeline step skipped (capability not advertised, skip_if_unsupported set)"
                    );
                    state.completed_steps.insert(
                        step.id().to_owned(),
                        StepResult {
                            output: serde_json::json!({ "skipped": true, "reason": message }),
                            is_error: false,
                            duration_ms: 0,
                        },
                    );
                    state.current_step_index += 1;
                    continue;
                }
                // MRTR (SEP-2322): a request that needs a client capability
                // the client did not declare fails with `-32021`.
                return PipelineOutcome::MissingCapability(MissingClientCapability {
                    message,
                    required_capabilities,
                });
            }

            // Update expression context with current step results
            pipeline_expr_ctx.steps = Some(completed_steps_to_value(&state.completed_steps));
            pipeline_expr_ctx.arguments = args.clone();

            // Handle elicitation/gather steps → suspend
            match &step {
                crate::config::PipelineStepConfig::Elicitation(elicitation) => {
                    let message = match render_elicitation_message(
                        &elicitation.message,
                        &pipeline_expr_ctx,
                    ) {
                        Ok(message) => message,
                        Err(e) => {
                            warn!(pipeline = %profile, step_id = %step_id, field = "message", error = %e, "an expression of the configuration failed");
                            return PipelineOutcome::Complete(ToolCallResult {
                                content: vec![ToolContent::text(format!(
                                    "elicitation step '{step_id}' message could not be rendered: {e}"
                                ))],
                                structured_content: None,
                                is_error: true,
                                meta: None,
                            });
                        }
                    };
                    let server_request_id = elicitation
                        .correlation_token
                        .clone()
                        .unwrap_or_else(|| mint_server_request_id(&request.context));
                    // The answer correlates through the `inputRequests` key
                    // (the `server_request_id`) and the sealed
                    // `requestState`, so the params carry only the spec
                    // fields of the mode.
                    let (mode_string, url, requested_schema) = match elicitation.mode {
                        crate::config::PipelineElicitationMode::Form => (
                            "form".to_owned(),
                            None,
                            elicitation.requested_schema.clone(),
                        ),
                        crate::config::PipelineElicitationMode::Url => {
                            ("url".to_owned(), elicitation.url.clone(), None)
                        }
                    };
                    // Propagate the trace context via `_meta`.
                    let meta_with_trace = inject_trace_into_meta(
                        with_presentation_hint(
                            elicitation.meta.clone(),
                            elicitation.presentation_hint.as_deref(),
                        ),
                        request.context.trace_context.as_ref(),
                    );
                    // (SEP-1330): reject schemas that would
                    // require a non-primitive form widget. Returning
                    // an error envelope (instead of suspending the
                    // pipeline) gives the client a clear failure.
                    if let Err(reason) =
                        validate_elicitation_requested_schema(elicitation.requested_schema.as_ref())
                    {
                        metrics::counter!("mcpg_elicitation_schema_rejected_total").increment(1);
                        return PipelineOutcome::Complete(ToolCallResult {
                            content: vec![ToolContent::text(format!(
                                "elicitation/create rejected: {reason}"
                            ))],
                            structured_content: None,
                            is_error: true,
                            meta: None,
                        });
                    }
                    let server_request = ServerJsonRpcRequest {
                        jsonrpc: JSONRPC_VERSION,
                        id: Value::String(server_request_id.clone()),
                        method: "elicitation/create".to_owned(),
                        params: serde_json::to_value(ElicitationCreateParams {
                            mode: mode_string.clone(),
                            message,
                            requested_schema,
                            url,
                            meta: meta_with_trace,
                        })
                        .expect("elicitation params serialized"),
                    };

                    // Persist the suspended state (and an index entry
                    // keyed by the server request id) BEFORE returning
                    // the request to the client. `resume_pipeline`
                    // reloads this state when the client's response
                    // arrives, so the save must happen first or a fast
                    // reply could race ahead of durable state.
                    state.suspended_at = Some(chrono::Utc::now());
                    state.pending_server_request_id = Some(server_request_id.clone());
                    state.elicitation_timeout_ms = Some(elicitation.timeout_ms);
                    state.state_version += 1;
                    let _ = pipeline_store.save_pipeline(state);
                    let _ = pipeline_store.save_pending_server_request(&PendingServerRequest {
                        server_request_id,
                        pipeline_id: state.pipeline_id.clone(),
                        session_id: state.session_id.clone(),
                        step_id: elicitation.id.clone(),
                        timeout_ms: elicitation.timeout_ms,
                        created_at: chrono::Utc::now(),
                    });

                    metrics::counter!(
                        "mcpg_pipeline_suspensions_total",
                        "step_type" => "elicitation",
                        "pipeline" => profile.to_owned(),
                    )
                    .increment(1);
                    // Audit the elicitation/create request.
                    if let Some(registry) = self.plugin_registry.clone() {
                        let actor = crate::runtime::plugin_identity_from_request(&request.context);
                        let request_id = request.context.request_id.as_str().to_owned();
                        let session_id = state.session_id.clone();
                        let pipeline_id = state.pipeline_id.clone();
                        let step_id = elicitation.id.clone();
                        let server_request_id_owned =
                            state.pending_server_request_id.clone().unwrap_or_default();
                        let mode_owned = mode_string.clone();
                        tokio::spawn(async move {
                            let event = mcpg_plugin_host::audit_events::elicitation_requested_event(
                                actor,
                                &request_id,
                                Some(&session_id),
                                &pipeline_id,
                                &step_id,
                                &server_request_id_owned,
                                &mode_owned,
                            );
                            let _ = registry.emit_audit_event(&event).await;
                        });
                    }
                    return PipelineOutcome::Suspended(server_request);
                }
                crate::config::PipelineStepConfig::Gather(gather) => {
                    // SEP-2322 multi-entry MRTR. Build one server
                    // request per input, pruning any whose required
                    // client capability wasn't advertised (the "only
                    // emit supported inputRequests" contract). All
                    // surviving requests are emitted in
                    // one suspension; the pipeline resumes when the
                    // client answers them together.
                    let mut requests: Vec<ServerJsonRpcRequest> = Vec::new();
                    let mut longest_timeout_ms: u64 = 0;
                    for input in &gather.inputs {
                        let token = input.correlation_token().to_owned();
                        let (request_opt, timeout_ms) = match input {
                            crate::config::GatherInputConfig::Elicitation {
                                message,
                                requested_schema,
                                ..
                            } => {
                                // A gather input elicits through a form, so
                                // a URL-only client cannot answer it.
                                if !caps.supports_elicitation_form() {
                                    (None, 0)
                                } else {
                                    if let Err(reason) = validate_elicitation_requested_schema(
                                        requested_schema.as_ref(),
                                    ) {
                                        metrics::counter!("mcpg_elicitation_schema_rejected_total")
                                            .increment(1);
                                        return PipelineOutcome::Complete(ToolCallResult {
                                            content: vec![ToolContent::text(format!(
                                                "elicitation/create rejected: {reason}"
                                            ))],
                                            structured_content: None,
                                            is_error: true,
                                            meta: None,
                                        });
                                    }
                                    let meta = inject_trace_into_meta(
                                        None,
                                        request.context.trace_context.as_ref(),
                                    );
                                    let params = serde_json::to_value(ElicitationCreateParams {
                                        mode: "form".to_owned(),
                                        message: message.clone(),
                                        requested_schema: requested_schema.clone(),
                                        url: None,
                                        meta,
                                    })
                                    .expect("gather elicitation params serialized");
                                    (
                                        Some(ServerJsonRpcRequest {
                                            jsonrpc: JSONRPC_VERSION,
                                            id: Value::String(token.clone()),
                                            method: "elicitation/create".to_owned(),
                                            params,
                                        }),
                                        60_000,
                                    )
                                }
                            }
                        };
                        if let Some(server_request) = request_opt {
                            longest_timeout_ms = longest_timeout_ms.max(timeout_ms);
                            let _ =
                                pipeline_store.save_pending_server_request(&PendingServerRequest {
                                    server_request_id: token.clone(),
                                    pipeline_id: state.pipeline_id.clone(),
                                    session_id: state.session_id.clone(),
                                    step_id: gather.id.clone(),
                                    timeout_ms,
                                    created_at: chrono::Utc::now(),
                                });
                            requests.push(server_request);
                        }
                    }

                    if requests.is_empty() {
                        // Every input pruned (client advertised none of
                        // the required capabilities). Complete the step
                        // with an empty output and continue rather than
                        // suspend on nothing.
                        info!(
                            pipeline = %profile,
                            step_id = %gather.id,
                            "gather step produced no inputRequests (no capabilities advertised); skipping"
                        );
                        state.completed_steps.insert(
                            gather.id.clone(),
                            StepResult {
                                output: serde_json::json!({}),
                                is_error: false,
                                duration_ms: 0,
                            },
                        );
                        state.current_step_index += 1;
                        continue;
                    }

                    state.suspended_at = Some(chrono::Utc::now());
                    // The gather step tracks its pending requests via the
                    // per-token PendingServerRequest rows (saved above)
                    // keyed to this step id; the single
                    // `pending_server_request_id` slot is left None.
                    state.pending_server_request_id = None;
                    state.elicitation_timeout_ms = Some(longest_timeout_ms);
                    state.state_version += 1;
                    let _ = pipeline_store.save_pipeline(state);

                    metrics::counter!(
                        "mcpg_pipeline_suspensions_total",
                        "step_type" => "gather",
                        "pipeline" => profile.to_owned(),
                    )
                    .increment(1);
                    return PipelineOutcome::SuspendedMulti(requests);
                }
                _ => {}
            }

            // Non-suspending steps: execute synchronously
            let step_start = std::time::Instant::now();
            let step_input = match resolve_step_input(&step, &pipeline_expr_ctx) {
                Ok(input) => input,
                Err(err_msg) => {
                    warn!(pipeline = %profile, step_id = %step_id, field = "input_transform", error = %err_msg, "an expression of the configuration failed");
                    return PipelineOutcome::Complete(ToolCallResult {
                        content: vec![ToolContent::text(format!(
                            "step '{}' input_transform failed: {}",
                            step_id, err_msg
                        ))],
                        structured_content: None,
                        is_error: true,
                        meta: None,
                    });
                }
            };

            let step_outcome = match &step {
                crate::config::PipelineStepConfig::CelGate(gate) => {
                    execute_cel_gate_step(gate, &pipeline_expr_ctx)
                }
                crate::config::PipelineStepConfig::Transform(transform) => {
                    execute_transform_step(&transform.expression, &pipeline_expr_ctx)
                }
                crate::config::PipelineStepConfig::PluginTransform(pt) => {
                    execute_plugin_transform_step(
                        self.plugin_registry.as_ref(),
                        pt,
                        &pipeline_expr_ctx,
                        request,
                    )
                }
                crate::config::PipelineStepConfig::Progress(progress_step) => {
                    publish_progress_notification(
                        self.delivery_bus.as_ref(),
                        self.pipeline_store.as_ref(),
                        &state.session_id,
                        request.context.request_id.as_str(),
                        request.progress_token.as_ref(),
                        progress_step.progress,
                        progress_step.total,
                        progress_step.message.as_deref(),
                    );
                    let body = serde_json::json!({
                        "progress": progress_step.progress,
                        "total": progress_step.total,
                        "message": progress_step.message,
                    });
                    StepOutcome::Success(body)
                }
                crate::config::PipelineStepConfig::SqlTx(sql_tx) => {
                    match self.plugin_registry.as_ref().and_then(|r| r.backend("sql")) {
                        Some(plugin) => tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current().block_on(execute_sql_tx_step(
                                plugin.as_ref(),
                                sql_tx,
                                &step_input,
                            ))
                        }),
                        None => StepOutcome::Error(
                            "sql_tx pipeline step: no 'sql' backend is registered".to_owned(),
                        ),
                    }
                }
                crate::config::PipelineStepConfig::SqlAwait(sql_await) => {
                    match self.plugin_registry.as_ref().and_then(|r| r.backend("sql")) {
                        Some(plugin) => tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current().block_on(execute_sql_await_step(
                                plugin.as_ref(),
                                sql_await,
                                &step_input,
                                request,
                            ))
                        }),
                        None => StepOutcome::Error(
                            "sql_await pipeline step: no 'sql' backend is registered".to_owned(),
                        ),
                    }
                }
                // Backend steps dispatch by their declared plugin kind.
                // `http`/`nats`/`kafka` keep their dedicated dispatch
                // helpers; `mock` runs the inline mock evaluator; every
                // other kind goes through the generic envelope plugin.
                crate::config::PipelineStepConfig::Backend(backend_step) => {
                    if backend_step.kind == "mock" {
                        let mock_config =
                            serde_json::from_value::<crate::config::MockBackendConfig>(
                                serde_json::Value::Object(backend_step.spec.clone()),
                            )
                            .unwrap_or_default();
                        execute_pipeline_mock_step(&mock_config, &step_input)
                    } else {
                        let sub_request = build_step_request(request, &step_input);
                        let step_profile = format!("{}._step_.{}", profile, step_id);
                        match backend_step.kind.as_str() {
                            "nats" => StepOutcome::from_tool_result(execute_nats_request(
                                &step_profile,
                                &sub_request,
                                self.plugin_registry.as_ref(),
                            )),
                            "kafka" => StepOutcome::from_tool_result(execute_kafka_request(
                                &step_profile,
                                &sub_request,
                                self.plugin_registry.as_ref(),
                            )),
                            "http" => StepOutcome::from_tool_result(execute_http_request(
                                &step_profile,
                                HttpDispatchMode::JsonBody,
                                &sub_request,
                                self.network_profiles.as_ref(),
                                self.plugin_registry.as_ref(),
                            )),
                            kind => StepOutcome::from_tool_result(execute_envelope_plugin(
                                kind,
                                &step_profile,
                                &sub_request,
                                self.plugin_registry.as_ref(),
                            )),
                        }
                    }
                }
                // Suspending steps are resolved by the suspend/resume
                // driver before reaching this synchronous dispatch match.
                crate::config::PipelineStepConfig::Elicitation(_)
                | crate::config::PipelineStepConfig::Gather(_) => {
                    unreachable!("suspending steps are handled before synchronous dispatch")
                }
            };

            let step_duration_ms = step_start.elapsed().as_millis() as u64;
            match step_outcome {
                StepOutcome::Success(output) => {
                    info!(
                        pipeline = %profile,
                        step_id = %step_id,
                        step_index = i,
                        duration_ms = step_duration_ms,
                        "pipeline step completed"
                    );
                    metrics::histogram!(
                        "mcpg_pipeline_step_duration_seconds",
                        "pipeline" => profile.to_owned(),
                        "step_id" => step_id.clone(),
                        "outcome" => "success",
                    )
                    .record(step_duration_ms as f64 / 1000.0);
                    last_step_output = output.clone();
                    state.completed_steps.insert(
                        step_id,
                        StepResult {
                            output,
                            is_error: false,
                            duration_ms: step_duration_ms,
                        },
                    );
                    state.current_step_index += 1;

                    // Emit progress notification if progressToken was provided
                    if let Some(ref token) = request.progress_token {
                        self.emit_pipeline_progress(
                            &request.context,
                            token,
                            state.current_step_index as f64,
                            state.steps.len() as f64,
                        );
                    }
                }
                stop @ (StepOutcome::Error(_) | StepOutcome::Failed(_)) => {
                    warn!(
                        pipeline = %profile,
                        step_id = %step_id,
                        step_index = i,
                        duration_ms = step_duration_ms,
                        error = %stop.reason(),
                        "pipeline step failed"
                    );
                    stop.log_detail(profile, &step_id);
                    return PipelineOutcome::Complete(stopped_result(
                        profile,
                        &step_id,
                        i,
                        state.steps.len(),
                        stop,
                    ));
                }
                stop @ StepOutcome::GateAbort(_) => {
                    warn!(
                        pipeline = %profile,
                        step_id = %step_id,
                        step_index = i,
                        "pipeline gate aborted execution"
                    );
                    return PipelineOutcome::Complete(stopped_result(
                        profile,
                        &step_id,
                        i,
                        state.steps.len(),
                        stop,
                    ));
                }
            }
        }

        info!(
            pipeline = %profile,
            steps_completed = state.completed_steps.len(),
            "pipeline execution completed"
        );
        metrics::counter!(
            "mcpg_pipeline_completions_total",
            "pipeline" => profile.to_owned(),
        )
        .increment(1);

        PipelineOutcome::Complete(completed_result(profile, last_step_output))
    }

    #[tracing::instrument(skip(self, request, _execution_context), fields(pipeline = %profile))]
    pub(super) fn execute_pipeline_binding(
        &self,
        profile: &str,
        request: &BackendInvocationRequest,
        // Backend steps dispatch through the plugin helpers, which build
        // their own per-step context.
        _execution_context: &ToolExecutionContext,
    ) -> ToolCallResult {
        use crate::config::PipelineStepConfig;

        let pipeline_config = match self.pipeline_configs.get(profile) {
            Some(config) => config,
            None => {
                return ToolCallResult {
                    content: vec![ToolContent::text(format!(
                        "pipeline '{}' not found",
                        profile
                    ))],
                    structured_content: None,
                    is_error: true,
                    meta: None,
                };
            }
        };

        let pipeline_start = Instant::now();
        let pipeline_timeout = Duration::from_millis(pipeline_config.pipeline_timeout_ms);
        let args = request.arguments.clone().unwrap_or(serde_json::json!({}));

        // Build expression context for pipeline steps
        let mut pipeline_expr_ctx = request.expr_ctx.clone();

        let mut step_results_map: std::collections::BTreeMap<String, StepResult> =
            std::collections::BTreeMap::new();
        let mut last_step_output = Value::Null;
        let step_count = pipeline_config.steps.len();

        for (i, step) in pipeline_config.steps.iter().enumerate() {
            // Check pipeline timeout
            if pipeline_start.elapsed() >= pipeline_timeout {
                return ToolCallResult {
                    content: vec![ToolContent::text(format!(
                        "pipeline '{}' timed out after {}ms at step '{}'",
                        profile,
                        pipeline_config.pipeline_timeout_ms,
                        step.id()
                    ))],
                    structured_content: None,
                    is_error: true,
                    meta: None,
                };
            }

            let step_start = Instant::now();
            let step_id = step.id().to_owned();

            info!(
                pipeline = %profile,
                step_id = %step_id,
                step_index = i,
                step_type = step.type_label(),
                "pipeline step started"
            );

            // Update expression context with current step results
            pipeline_expr_ctx.steps = Some(completed_steps_to_value(&step_results_map));
            pipeline_expr_ctx.arguments = args.clone();

            let step_input = match resolve_step_input(step, &pipeline_expr_ctx) {
                Ok(input) => input,
                Err(err_msg) => {
                    warn!(pipeline = %profile, step_id = %step_id, field = "input_transform", error = %err_msg, "an expression of the configuration failed");
                    return ToolCallResult {
                        content: vec![ToolContent::text(format!(
                            "pipeline '{}' step '{}' input_transform failed: {}",
                            profile, step_id, err_msg
                        ))],
                        structured_content: None,
                        is_error: true,
                        meta: None,
                    };
                }
            };

            let outcome = match step {
                PipelineStepConfig::Transform(transform_step) => {
                    execute_transform_step(&transform_step.expression, &pipeline_expr_ctx)
                }
                PipelineStepConfig::PluginTransform(pt) => execute_plugin_transform_step(
                    self.plugin_registry.as_ref(),
                    pt,
                    &pipeline_expr_ctx,
                    request,
                ),
                PipelineStepConfig::CelGate(gate_step) => {
                    execute_cel_gate_step(gate_step, &pipeline_expr_ctx)
                }
                // Backend step: dispatch by its declared plugin kind, the
                // kind being data rather than a literal. `mock` runs the
                // inline mock evaluator; `http` reads its method off the
                // flattened spec to pick the dispatch mode; `nats`/`kafka`
                // use their dedicated helpers; everything else routes
                // through the generic envelope plugin.
                PipelineStepConfig::Backend(backend_step) => {
                    if backend_step.kind == "mock" {
                        let mock_config =
                            serde_json::from_value::<crate::config::MockBackendConfig>(
                                serde_json::Value::Object(backend_step.spec.clone()),
                            )
                            .unwrap_or_default();
                        execute_pipeline_mock_step(&mock_config, &step_input)
                    } else {
                        let sub_request = build_step_request(request, &step_input);
                        let step_profile = format!("{}._step_.{}", profile, step_id);
                        match backend_step.kind.as_str() {
                            "http" => {
                                let mode = match serde_json::from_value::<
                                    crate::config::HttpBackendConfig,
                                >(
                                    serde_json::Value::Object(backend_step.spec.clone()),
                                ) {
                                    Ok(http) => match http.method {
                                        crate::config::HttpBackendMethod::Post => {
                                            HttpDispatchMode::JsonBody
                                        }
                                        crate::config::HttpBackendMethod::Get => {
                                            HttpDispatchMode::QueryString
                                        }
                                    },
                                    Err(_) => HttpDispatchMode::JsonBody,
                                };
                                StepOutcome::from_tool_result(execute_http_request(
                                    &step_profile,
                                    mode,
                                    &sub_request,
                                    self.network_profiles.as_ref(),
                                    self.plugin_registry.as_ref(),
                                ))
                            }
                            "nats" => StepOutcome::from_tool_result(execute_nats_request(
                                &step_profile,
                                &sub_request,
                                self.plugin_registry.as_ref(),
                            )),
                            "kafka" => StepOutcome::from_tool_result(execute_kafka_request(
                                &step_profile,
                                &sub_request,
                                self.plugin_registry.as_ref(),
                            )),
                            kind => StepOutcome::from_tool_result(execute_envelope_plugin(
                                kind,
                                &step_profile,
                                &sub_request,
                                self.plugin_registry.as_ref(),
                            )),
                        }
                    }
                }
                PipelineStepConfig::Elicitation(_) | PipelineStepConfig::Gather(_) => {
                    // Suspending steps (elicitation / gather)
                    // require the suspend/resume pipeline, which
                    // uses execute_pipeline + PipelineOutcome::Suspended.
                    // The synchronous execute_pipeline_binding path does
                    // not support them.
                    StepOutcome::Error(
                        "suspending steps require the pipeline execution path".to_owned(),
                    )
                }
                PipelineStepConfig::Progress(progress_step) => {
                    publish_progress_notification(
                        self.delivery_bus.as_ref(),
                        self.pipeline_store.as_ref(),
                        request.context.session_id.as_deref().unwrap_or(""),
                        request.context.request_id.as_str(),
                        request.progress_token.as_ref(),
                        progress_step.progress,
                        progress_step.total,
                        progress_step.message.as_deref(),
                    );
                    StepOutcome::Success(serde_json::json!({
                        "progress": progress_step.progress,
                        "total": progress_step.total,
                        "message": progress_step.message,
                    }))
                }
                PipelineStepConfig::SqlTx(sql_tx) => {
                    match self.plugin_registry.as_ref().and_then(|r| r.backend("sql")) {
                        Some(plugin) => tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current().block_on(execute_sql_tx_step(
                                plugin.as_ref(),
                                sql_tx,
                                &step_input,
                            ))
                        }),
                        None => StepOutcome::Error(
                            "sql_tx pipeline step: no 'sql' backend is registered".to_owned(),
                        ),
                    }
                }
                PipelineStepConfig::SqlAwait(sql_await) => {
                    match self.plugin_registry.as_ref().and_then(|r| r.backend("sql")) {
                        Some(plugin) => tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current().block_on(execute_sql_await_step(
                                plugin.as_ref(),
                                sql_await,
                                &step_input,
                                request,
                            ))
                        }),
                        None => StepOutcome::Error(
                            "sql_await pipeline step: no 'sql' backend is registered".to_owned(),
                        ),
                    }
                }
            };

            let step_duration_ms = step_start.elapsed().as_millis() as u64;

            match outcome {
                StepOutcome::Success(output) => {
                    info!(
                        pipeline = %profile,
                        step_id = %step_id,
                        step_index = i,
                        duration_ms = step_duration_ms,
                        "pipeline step completed"
                    );
                    last_step_output = output.clone();
                    step_results_map.insert(
                        step_id,
                        StepResult {
                            output,
                            is_error: false,
                            duration_ms: step_duration_ms,
                        },
                    );
                }
                stop @ (StepOutcome::Error(_) | StepOutcome::Failed(_)) => {
                    warn!(
                        pipeline = %profile,
                        step_id = %step_id,
                        step_index = i,
                        duration_ms = step_duration_ms,
                        error = %stop.reason(),
                        "pipeline step failed"
                    );
                    stop.log_detail(profile, &step_id);
                    return stopped_result(profile, &step_id, i, step_count, stop);
                }
                stop @ StepOutcome::GateAbort(_) => {
                    info!(
                        pipeline = %profile,
                        step_id = %step_id,
                        step_index = i,
                        duration_ms = step_duration_ms,
                        reason = %stop.reason(),
                        "pipeline gate aborted"
                    );
                    return stopped_result(profile, &step_id, i, step_count, stop);
                }
            }
        }

        info!(
            pipeline = %profile,
            completed_steps = step_count,
            duration_ms = pipeline_start.elapsed().as_millis() as u64,
            "pipeline completed"
        );

        completed_result(profile, last_step_output)
    }
}

/// Result of running a single non-suspending pipeline step. (Steps
/// that need client input never produce a `StepOutcome` — they short-
/// circuit the loop with `Suspended`/`SuspendedMulti` instead.)
pub(super) enum StepOutcome {
    /// Step ran and produced an output value to feed forward.
    Success(Value),
    /// Step failed (bad transform, missing binding, etc.); the whole
    /// pipeline ends as an `is_error` result.
    Error(String),
    /// A backend step answered with an error result; [`stopped_result`]
    /// decides what of it the caller sees.
    Failed(ToolCallResult),
    /// A CEL gate step evaluated to `false`. Distinct from `Error`
    /// because it's an intentional, operator-defined stop rather than
    /// a failure — but it still ends the pipeline as an `is_error`
    /// result with the gate's configured message.
    GateAbort(String),
}

/// The fields of a backend's envelope that hold what the backend answered.
const ANSWER_FIELDS: [&str; 8] = [
    "statusCode",
    "response",
    "responseJson",
    "responseContentType",
    "body",
    "bodyTruncated",
    "fault",
    "truncated",
];

/// The fields of a backend's envelope, beside those that start with
/// `request`, that hold what the gateway sent and where.
const SENT_FIELDS: [&str; 8] = [
    "url",
    "endpoint",
    "profile",
    "command",
    "operation",
    "service",
    "method",
    "soapAction",
];

/// The error a backend's envelope reports, when `result` is an envelope and
/// not a result that the step's author wrote.
fn envelope_error(result: &ToolCallResult) -> Option<&serde_json::Map<String, Value>> {
    result
        .structured_content
        .as_ref()?
        .get("downstreamError")?
        .as_object()
}

/// `value` without what the pipeline's own backend steps sent. The request of
/// a step comes from the operator's templates; the caller sees the answer.
fn without_step_requests(pipeline: &str, value: &mut Value) {
    match value {
        Value::Object(fields) => {
            let is_step_envelope = fields
                .get("profile")
                .and_then(Value::as_str)
                .and_then(|profile| profile.strip_prefix(pipeline))
                .is_some_and(|rest| rest.starts_with("._step_."));
            if is_step_envelope {
                fields.retain(|name, _| {
                    !name.starts_with("request") && !SENT_FIELDS.contains(&name.as_str())
                });
            }
            for field in fields.values_mut() {
                without_step_requests(pipeline, field);
            }
        }
        Value::Array(items) => {
            for item in items {
                without_step_requests(pipeline, item);
            }
        }
        _ => {}
    }
}

impl StepOutcome {
    /// The text a stopping outcome is logged with. An envelope gives the
    /// class of its error only: its text holds the whole request.
    fn reason(&self) -> String {
        match self {
            Self::Error(reason) | Self::GateAbort(reason) => reason.clone(),
            Self::Failed(result) => {
                if let Some(error) = envelope_error(result) {
                    return error
                        .get("code")
                        .or_else(|| error.get("kind"))
                        .and_then(Value::as_str)
                        .unwrap_or("error")
                        .to_owned();
                }
                match result.content.first() {
                    Some(ToolContent::Text { text, .. }) => text.clone(),
                    Some(_) => "an error result with non-text content".to_owned(),
                    None => "an error result with no content".to_owned(),
                }
            }
            Self::Success(_) => String::new(),
        }
    }

    /// The backend's own words about a failed step, for the operator's log at
    /// level debug.
    fn log_detail(&self, pipeline: &str, step_id: &str) {
        if let Self::Failed(result) = self
            && let Some(error) = envelope_error(result)
        {
            let message = error.get("message").and_then(Value::as_str);
            debug!(
                %pipeline,
                %step_id,
                error = message,
                details = error.get("details").map(tracing::field::display),
                "what the backend of the failed pipeline step reported"
            );
        }
    }

    pub(super) fn from_tool_result(result: ToolCallResult) -> Self {
        if result.is_error {
            Self::Failed(result)
        } else {
            let output = result
                .structured_content
                .or_else(|| {
                    result.content.first().and_then(|c| match c {
                        ToolContent::Text { text, .. } => serde_json::from_str(text).ok(),
                        _ => None,
                    })
                })
                .unwrap_or(Value::Null);
            Self::Success(output)
        }
    }
}

/// A pipeline's result once every step ran, on the synchronous and the
/// suspending path alike: the last step's output. An output carrying
/// `__mcpg_verbatim_result` is that `CallToolResult` as-is (the convention
/// backend bindings honour), so the last step can set `isError` itself. Of a
/// backend step's envelope the caller gets the answer and not the request.
pub(super) fn completed_result(profile: &str, mut output: Value) -> ToolCallResult {
    if let Some(verbatim) = output.get(super::VERBATIM_RESULT_KEY)
        && let Ok(result) = serde_json::from_value::<ToolCallResult>(verbatim.clone())
    {
        return result;
    }
    without_step_requests(profile, &mut output);
    let text = match &output {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".to_owned()),
    };
    ToolCallResult {
        content: vec![ToolContent::text(text)],
        // `structuredContent` is a JSON object on the wire.
        structured_content: output.is_object().then_some(output),
        is_error: false,
        meta: None,
    }
}

/// The result for a pipeline whose backend step failed: the class of the
/// error, where the pipeline stopped, and what the backend answered, if it
/// answered. Never what the step sent.
fn failed_step_result(
    profile: &str,
    step_id: &str,
    completed_steps: usize,
    total_steps: usize,
    result: ToolCallResult,
) -> ToolCallResult {
    let Some(error) = envelope_error(&result) else {
        return ToolCallResult {
            is_error: true,
            ..result
        };
    };
    let kind = error.get("kind").and_then(Value::as_str).unwrap_or("error");
    let retryable = error
        .get("retryable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut sentence = format!(
        "Step {} of {total_steps} failed: {kind}.",
        completed_steps + 1
    );
    if retryable {
        sentence.push_str(" The cause can be temporary.");
    }

    let mut structured = serde_json::Map::new();
    structured.insert("pipeline".to_owned(), profile.into());
    structured.insert("failed_step".to_owned(), step_id.into());
    structured.insert("error".to_owned(), sentence.as_str().into());
    structured.insert("kind".to_owned(), kind.into());
    if let Some(code) = error.get("code") {
        structured.insert("code".to_owned(), code.clone());
    }
    structured.insert("retryable".to_owned(), retryable.into());
    structured.insert("completed_steps".to_owned(), completed_steps.into());
    structured.insert("total_steps".to_owned(), total_steps.into());

    let envelope = result.structured_content.as_ref();
    let answer = |name: &str| envelope?.get(name).filter(|field| !field.is_null());
    for name in ANSWER_FIELDS {
        if let Some(field) = answer(name) {
            structured.insert(name.to_owned(), field.clone());
        }
    }
    let status = answer("statusCode").or_else(|| answer("response")?.get("statusCode"));
    if let Some(status) = status {
        sentence.push_str(&format!("\nThe service answered with status {status}."));
    }
    match answer("body").or_else(|| answer("response")) {
        Some(Value::String(body)) => sentence.push_str(&format!("\n{body}")),
        Some(body) => sentence.push_str(&format!("\n{body}")),
        None => {}
    }

    ToolCallResult {
        content: vec![ToolContent::text(sentence)],
        structured_content: Some(Value::Object(structured)),
        is_error: true,
        meta: result.meta,
    }
}

/// A pipeline's result when a step ends it: for a backend step
/// [`failed_step_result`], else the reason with where the pipeline stopped. A
/// `Success` is a completed result.
pub(super) fn stopped_result(
    profile: &str,
    step_id: &str,
    completed_steps: usize,
    total_steps: usize,
    outcome: StepOutcome,
) -> ToolCallResult {
    let (text, structured) = match outcome {
        StepOutcome::Failed(result) => {
            return failed_step_result(profile, step_id, completed_steps, total_steps, result);
        }
        StepOutcome::Error(error) => (
            format!("pipeline '{profile}' failed at step '{step_id}': {error}"),
            serde_json::json!({
                "pipeline": profile,
                "failed_step": step_id,
                "error": error,
                "completed_steps": completed_steps,
                "total_steps": total_steps,
            }),
        ),
        StepOutcome::GateAbort(reason) => (
            reason.clone(),
            serde_json::json!({
                "pipeline": profile,
                "gate_step": step_id,
                "reason": reason,
                "completed_steps": completed_steps,
                "total_steps": total_steps,
            }),
        ),
        StepOutcome::Success(output) => return completed_result(profile, output),
    };
    ToolCallResult {
        content: vec![ToolContent::text(text)],
        structured_content: Some(structured),
        is_error: true,
        meta: None,
    }
}

pub(super) fn resolve_step_input(
    step: &crate::config::PipelineStepConfig,
    expr_ctx: &super::expr::ExprContext,
) -> Result<Value, String> {
    let input_transform = step.input_transform();
    match input_transform {
        Some(expr) => evaluate_pipeline_cel_transform(expr, expr_ctx),
        None => Ok(expr_ctx.arguments.clone()),
    }
}

pub(super) fn build_step_request(
    original_request: &BackendInvocationRequest,
    step_input: &Value,
) -> BackendInvocationRequest {
    let mut expr_ctx = original_request.expr_ctx.clone();
    expr_ctx.arguments = step_input.clone();
    BackendInvocationRequest {
        context: original_request.context.clone(),
        tool_name: original_request.tool_name.clone(),
        arguments: Some(step_input.clone()),
        expr_ctx,
        progress_token: original_request.progress_token.clone(),
        client_capabilities: original_request.client_capabilities.clone(),
        cancellation_token: original_request.cancellation_token.clone(),
        // Sub-steps inherit the same hint (no per-hop derivation;
        // design doc §5), which is surfaced to backend plugins via
        // `BackendRequest.idempotency`.
        idempotency_hint: original_request.idempotency_hint.clone(),
    }
}

/// Convert `BTreeMap<String, StepResult>` to `serde_json::Value` for the expr context.
pub(super) fn completed_steps_to_value(
    completed: &std::collections::BTreeMap<String, StepResult>,
) -> Value {
    let mut map = serde_json::Map::new();
    for (id, result) in completed {
        map.insert(
            id.clone(),
            serde_json::json!({
                "output": result.output,
                "is_error": result.is_error,
                "duration_ms": result.duration_ms,
            }),
        );
    }
    Value::Object(map)
}

pub(super) fn execute_pipeline_mock_step(
    config: &crate::config::MockBackendConfig,
    _step_input: &Value,
) -> StepOutcome {
    if config.delay_ms > 0 {
        std::thread::sleep(Duration::from_millis(config.delay_ms));
    }
    if config.error {
        let msg = config.error_message.as_deref().unwrap_or("mock step error");
        StepOutcome::Error(msg.to_owned())
    } else {
        StepOutcome::Success(config.response.clone())
    }
}

/// An elicitation `message` is a template: each `${…}` resolves against the
/// pipeline context (`arguments`, `steps`, `context`, `tool_name`) when the
/// step runs, so the user sees what they are asked to approve. Text with no
/// placeholder is sent as written.
pub(super) fn render_elicitation_message(
    template: &str,
    expr_ctx: &super::expr::ExprContext,
) -> Result<String, String> {
    if !template.contains("${") {
        return Ok(template.to_owned());
    }
    super::expr::DynamicValue::<String>::parse(template)
        .map_err(|_| anyhow::anyhow!("it is not a valid expression"))
        .and_then(|value| value.resolve(expr_ctx))
        .map_err(|e| e.to_string())
}

pub(super) fn execute_transform_step(
    expression: &str,
    expr_ctx: &super::expr::ExprContext,
) -> StepOutcome {
    match evaluate_pipeline_cel_transform(expression, expr_ctx) {
        Ok(value) => StepOutcome::Success(value),
        Err(e) => StepOutcome::Error(format!("transform evaluation failed: {}", e)),
    }
}

/// The `plugin_transform` step — reshape the pipeline context by invoking
/// a named `transform` plugin. The plugin receives the full pipeline context
/// (`steps` / `arguments` / `context` / `tool_name`, the same surface CEL
/// sees) and its `config`; its `Modified` output becomes the step result.
pub(super) fn execute_plugin_transform_step(
    plugin_registry: Option<&std::sync::Arc<mcpg_plugin_host::PluginRegistry>>,
    step: &crate::config::backend::PipelinePluginTransformStepConfig,
    expr_ctx: &super::expr::ExprContext,
    request: &BackendInvocationRequest,
) -> StepOutcome {
    let plugin = match plugin_registry.and_then(|r| r.transform_by_id(&step.plugin)) {
        Some(p) => p,
        None => {
            return StepOutcome::Error(format!(
                "plugin_transform step references transform plugin '{}' which is not registered",
                step.plugin
            ));
        }
    };

    let rc = &expr_ctx.context;
    let context_value = serde_json::json!({
        "arguments": expr_ctx.arguments,
        "tool_name": expr_ctx.tool_name,
        "steps": expr_ctx.steps.clone().unwrap_or(Value::Null),
        "context": {
            "principal_id": rc.principal_id,
            "trust_level": rc.trust_level,
            "session_id": rc.session_id,
            "transport": rc.transport,
            "roles": rc.roles,
            "groups": rc.groups,
            "scopes": rc.scopes,
            "attributes": rc.attributes,
        },
    });

    let plugin_ctx = mcpg_plugin_protocol::PluginContext {
        request_id: request.context.request_id.as_str().to_owned(),
        session_id: request.context.session_id.clone(),
        tool_name: request.tool_name.clone(),
        surface: "tool".to_owned(),
        identity: crate::runtime::plugin_identity_from_request(&request.context),
        transport: crate::runtime::transport_label(&request.context.transport).to_owned(),
    };

    match run_transform_in_sync_context(plugin, &plugin_ctx, &context_value, &step.config) {
        mcpg_plugin_protocol::TransformResult::Modified { value } => StepOutcome::Success(value),
        mcpg_plugin_protocol::TransformResult::Unchanged => StepOutcome::Success(context_value),
        mcpg_plugin_protocol::TransformResult::Error { message } => StepOutcome::Error(format!(
            "plugin_transform '{}' failed: {message}",
            step.plugin
        )),
    }
}

/// Block on a transform plugin's async `transform_result` from the sync
/// pipeline loop (mirrors `run_async_in_sync_context`).
pub(super) fn run_transform_in_sync_context(
    plugin: &dyn mcpg_plugin_protocol::TransformPlugin,
    ctx: &mcpg_plugin_protocol::PluginContext,
    value: &Value,
    config: &Value,
) -> mcpg_plugin_protocol::TransformResult {
    if let Ok(handle) = tokio::runtime::Handle::try_current()
        && matches!(
            handle.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        )
    {
        return tokio::task::block_in_place(|| {
            handle.block_on(plugin.transform_result(ctx, value, config))
        });
    }
    std::thread::scope(|s| {
        s.spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build temporary runtime");
            rt.block_on(plugin.transform_result(ctx, value, config))
        })
        .join()
        .expect("transform thread panicked")
    })
}

/// Publish a `notifications/progress` on a session's delivery bus.
/// Used by the `progress` pipeline step. Silently no-ops when the
/// inbound request didn't include a progress token (the client
/// didn't ask for streaming progress). The backlog copy is kept under
/// `request_id`, the request whose response carries it.
#[allow(clippy::too_many_arguments)]
pub(super) fn publish_progress_notification(
    bus: Option<&std::sync::Arc<dyn super::delivery_bus::DeliveryBus>>,
    pipeline_store: Option<&std::sync::Arc<dyn super::pipeline_store::PipelineStore>>,
    session_id: &str,
    request_id: &str,
    progress_token: Option<&Value>,
    progress: f64,
    total: Option<f64>,
    message_text: Option<&str>,
) {
    let Some(token) = progress_token else { return };
    if bus.is_none() && pipeline_store.is_none() {
        return;
    }
    let mut params = serde_json::Map::new();
    params.insert("progressToken".to_owned(), token.clone());
    let number =
        serde_json::Number::from_f64(progress).unwrap_or_else(|| serde_json::Number::from(0));
    params.insert("progress".to_owned(), Value::Number(number));
    if let Some(t) = total
        && let Some(total_num) = serde_json::Number::from_f64(t)
    {
        params.insert("total".to_owned(), Value::Number(total_num));
    }
    if let Some(message) = message_text {
        params.insert("message".to_owned(), Value::String(message.to_owned()));
    }
    let notification = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": Value::Object(params),
    });
    let message = super::pipeline_store::DeliveryMessage {
        kind: super::pipeline_store::DeliveryKind::ProgressNotification,
        jsonrpc_message: notification,
    };
    if let Some(store) = pipeline_store
        && let Err(error) = store.store_pending_delivery(session_id, request_id, &message)
    {
        tracing::warn!(
            session_id = %session_id,
            error = %error,
            "pipeline progress: failed to buffer notification in the session backlog"
        );
    }
    let Some(bus) = bus else { return };
    let bus_clone = bus.clone();
    let session_id = session_id.to_owned();
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(async move {
            let _ = bus_clone.publish(&session_id, message).await;
        })
    });
}

/// Dispatch a `type: sql_tx` pipeline step (P4.1).
///
/// Serializes the nested-step group + step input into the opaque
/// `tx_group` and forwards it to the SQL plugin's
/// `BackendPlugin::execute_transaction`, which opens one transaction,
/// runs every statement, and commits — rolling back the whole group on
/// any per-statement failure. The step's JSON output wraps per-statement
/// results keyed by their nested step IDs so downstream steps can
/// reference `steps.<tx_step_id>.output.steps.<nested_id>` via CEL.
/// Dispatch a `kind: sql_await` pipeline step (P3.4).
///
/// Forwards the step input as the binding payload to the plugin's
/// `execute()` trait method. The plugin's profile-router auto-routes
/// to `execute_await_loop` because the referenced binding declares an
/// `await:` block; same machinery as a direct `tools/call` against
/// the underlying SQL binding. On match the response payload becomes
/// the step output; on timeout the step errors and the pipeline aborts.
pub(super) async fn execute_sql_await_step(
    plugin: &dyn mcpg_plugin_protocol::BackendPlugin,
    cfg: &crate::config::PipelineSqlAwaitStepConfig,
    step_input: &Value,
    request: &BackendInvocationRequest,
) -> StepOutcome {
    use mcpg_plugin_protocol::BackendRequest;

    let payload = match serde_json::to_vec(step_input) {
        Ok(bytes) => bytes,
        Err(e) => {
            return StepOutcome::Error(format!(
                "sql_await '{}': failed to serialize step input as binding payload: {e}",
                cfg.id
            ));
        }
    };

    let mut headers = Vec::new();
    if let Some(tc) = request.context.trace_context.as_ref() {
        for (name, value) in tc.propagation_headers() {
            headers.push((name.to_owned(), value));
        }
    }

    let binding_request = BackendRequest {
        payload,
        headers,
        request_id: format!("{}::{}", request.context.request_id.as_str(), cfg.id),
        session_id: request.context.session_id.clone(),
        identity: Some(crate::runtime::plugin_identity_from_request(
            &request.context,
        )),
        // Sub-step backends inherit the same hint as the parent
        // tool-call (no per-hop derivation; design doc §5).
        idempotency: request
            .idempotency_hint
            .as_ref()
            .map(|h| h.to_plugin_hint()),
        client: request.context.client(),
    };

    match plugin.execute(&cfg.backend, binding_request).await {
        Ok(response) => match serde_json::from_slice::<Value>(&response.payload) {
            Ok(value) => StepOutcome::Success(value),
            Err(_) => StepOutcome::Success(Value::String(
                String::from_utf8_lossy(&response.payload).into_owned(),
            )),
        },
        Err(e) => StepOutcome::Error(format!(
            "sql_await '{}' on binding '{}': {e}",
            cfg.id, cfg.backend
        )),
    }
}

pub(super) async fn execute_sql_tx_step(
    plugin: &dyn mcpg_plugin_protocol::BackendPlugin,
    cfg: &PipelineSqlTxStepConfig,
    step_input: &Value,
) -> StepOutcome {
    // The whole transaction lifecycle (begin / per-step / commit-or-rollback
    // + the rewrite/bind/shape) lives plugin-side behind `execute_transaction`.
    // This dispatcher just serializes the nested steps + the step input into
    // the opaque tx_group and surfaces the result through the trait — no
    // host-side SQL machinery. The nested steps are independent (each binds
    // against `step_input`), so a single round-trip carries the whole
    // transaction.
    let tx_group = serde_json::json!({
        "steps": cfg.steps,
        "step_input": step_input,
    });
    match plugin.execute_transaction(&cfg.backend, &tx_group).await {
        Ok(value) => StepOutcome::Success(value),
        Err(e) => StepOutcome::Error(format!("sql_tx '{}': {e}", cfg.id)),
    }
}

pub(super) fn execute_cel_gate_step(
    gate: &crate::config::PipelineCelGateStepConfig,
    expr_ctx: &super::expr::ExprContext,
) -> StepOutcome {
    match evaluate_pipeline_cel_bool(&gate.expression, expr_ctx) {
        Ok(true) => StepOutcome::Success(serde_json::json!(true)),
        Ok(false) => {
            let msg = gate
                .error_message
                .as_deref()
                .map(|m| m.to_owned())
                .unwrap_or_else(|| crate::config::default_cel_gate_error_message(&gate.id));
            StepOutcome::GateAbort(msg)
        }
        Err(e) => StepOutcome::Error(format!("gate expression evaluation failed: {}", e)),
    }
}

/// Evaluate a pipeline CEL expression as a boolean.
///
/// Pipeline expressions are raw CEL (not `${...}` wrapped) and use the standard
/// variable registry: `args`, `context`, `steps`, `tool_name`.
pub(super) fn evaluate_pipeline_cel_bool(
    expression: &str,
    expr_ctx: &super::expr::ExprContext,
) -> Result<bool, String> {
    let trimmed = expression.trim();
    if trimmed == "true" {
        return Ok(true);
    }
    if trimmed == "false" {
        return Ok(false);
    }

    match evaluate_cel(trimmed, expr_ctx)? {
        cel::Value::Bool(b) => Ok(b),
        _ => Err("its result is not a boolean".to_owned()),
    }
}

/// The error goes to the caller of the tool: it holds neither the expression
/// nor a value.
fn evaluate_cel(source: &str, expr_ctx: &super::expr::ExprContext) -> Result<cel::Value, String> {
    let program =
        cel::Program::compile(source).map_err(|_| "it is not a valid expression".to_owned())?;
    let cel_ctx = expr_ctx
        .to_cel_context()
        .map_err(|_| "its variables cannot be read".to_owned())?;
    program
        .execute(&cel_ctx)
        .map_err(|e| super::expr::failure_reason(&e, source, &expr_ctx.arguments))
}

/// Evaluate a pipeline CEL transform expression, returning a JSON value.
pub(super) fn evaluate_pipeline_cel_transform(
    expression: &str,
    expr_ctx: &super::expr::ExprContext,
) -> Result<Value, String> {
    let result = evaluate_cel(expression.trim(), expr_ctx)?;
    Ok(super::expr::cel_value_to_json(&result))
}

/// cooperative cancellation check at backend-adapter entry and at
/// retry boundaries. Returns `Some(ToolCallResult)` when the caller
/// should short-circuit.
///
/// Sync adapters cannot hard-preempt an in-flight syscall; the best
/// they can do is (a) never *start* a call whose owning request has
/// been cancelled, and (b) drop out between retries / response reads.
/// Each adapter calls this helper at entry; HTTP additionally polls the
/// same token between response chunks via [`token_cancelled`].
pub(super) fn early_cancel_check(
    request: &BackendInvocationRequest,
    profile_name: &str,
    adapter_kind: &str,
) -> Option<ToolCallResult> {
    if let Some(token) = request.cancellation_token.as_ref()
        && token.is_cancelled()
    {
        metrics::counter!(
            "mcpg_adapter_cancelled_on_entry_total",
            "adapter" => adapter_kind.to_owned(),
            "profile" => profile_name.to_owned(),
        )
        .increment(1);
        return Some(ToolCallResult {
            content: vec![ToolContent::text(format!(
                "backend adapter '{adapter_kind}' aborted: request cancelled before dispatch"
            ))],
            structured_content: None,
            is_error: true,
            meta: None,
        });
    }
    None
}

pub(super) fn token_cancelled(token: Option<&tokio_util::sync::CancellationToken>) -> bool {
    token.map(|t| t.is_cancelled()).unwrap_or(false)
}

/// The result of a backend call that its request's cancellation ended while
/// it ran: the [`early_cancel_check`] result, counted as
/// `mcpg_adapter_cancelled_in_flight_total`.
pub(super) fn cancelled_in_flight_result(profile_name: &str, adapter_kind: &str) -> ToolCallResult {
    metrics::counter!(
        "mcpg_adapter_cancelled_in_flight_total",
        "adapter" => adapter_kind.to_owned(),
        "profile" => profile_name.to_owned(),
    )
    .increment(1);
    ToolCallResult {
        content: vec![ToolContent::text(format!(
            "backend adapter '{adapter_kind}' aborted: request cancelled while the call ran"
        ))],
        structured_content: None,
        is_error: true,
        meta: None,
    }
}

#[cfg(test)]
mod elicitation_message_tests {
    use super::*;

    fn ctx() -> super::super::expr::ExprContext {
        super::super::expr::ExprContext {
            arguments: serde_json::json!({ "tty": "/dev/ttys003", "text": "rm -rf build" }),
            tool_name: "terminal.send".to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn text_without_a_placeholder_is_sent_as_written() {
        assert_eq!(
            render_elicitation_message("Allow it?", &ctx()).unwrap(),
            "Allow it?"
        );
    }

    #[test]
    fn placeholders_show_the_call_arguments() {
        let rendered = render_elicitation_message(
            "Send ${arguments.text} to ${arguments.tty} (${tool_name})?",
            &ctx(),
        )
        .unwrap();
        assert_eq!(
            rendered,
            "Send rm -rf build to /dev/ttys003 (terminal.send)?"
        );
    }

    #[test]
    fn a_credential_reference_is_refused() {
        assert!(render_elicitation_message("token ${cred://vault/x}", &ctx()).is_err());
    }

    #[test]
    fn a_malformed_placeholder_is_an_error() {
        assert!(render_elicitation_message("Send ${arguments.}?", &ctx()).is_err());
    }
}
