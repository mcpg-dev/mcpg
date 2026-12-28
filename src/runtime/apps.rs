use super::*;

/// True when the request's client capabilities declare the
/// `io.modelcontextprotocol/ui` extension at a revision this build
/// implements: the client is an MCP Apps host.
pub(crate) fn client_declared_apps_extension(ctx: &RequestContext) -> bool {
    ctx.request_capabilities.as_ref().is_some_and(|caps| {
        caps.supported_extension(crate::protocol::shared::apps::EXTENSION_ID)
            .is_some()
    })
}

impl GatewayRuntime {
    /// True when `tool` is app-only (`_meta.ui.visibility` without
    /// `"model"`) and the caller is no MCP Apps host. Such a client would
    /// hand the tool to its model, so it neither lists nor calls it.
    pub(crate) fn tool_hidden_from_non_apps_client(
        &self,
        ctx: &RequestContext,
        tool: &str,
    ) -> bool {
        !client_declared_apps_extension(ctx) && self.capability_registry.tool_is_app_only(tool)
    }

    pub fn set_apps_config(
        &mut self,
        federate_upstream: bool,
        policy: Option<crate::protocol::shared::apps::AppsPolicy>,
        registry: &[crate::config::apps::GatewayAppConfig],
    ) {
        self.apps_federate_upstream = federate_upstream;
        // Snapshot the bound tools' schemas so omitted columns/fields can
        // be derived by introspection at compile time.
        let tools: std::collections::BTreeMap<String, gateway_apps::ToolIo> = self
            .capability_registry
            .tools()
            .into_iter()
            .map(|t| {
                (
                    t.name,
                    gateway_apps::ToolIo {
                        input_schema: Some(t.input_schema),
                        output_schema: t.output_schema,
                    },
                )
            })
            .collect();
        let compiled = gateway_apps::compile_apps(registry, policy.as_ref(), &tools);
        self.gateway_apps = compiled
            .into_iter()
            .map(|app| {
                // Key on the canonical URI so resolve_resource_route's
                // normalized lookup is symmetric with the stored key.
                (
                    crate::backends::normalize_resource_uri(&app.uri),
                    std::sync::Arc::new(app),
                )
            })
            .collect();
        self.apps_policy = policy;
    }

    /// Resolve a `resources/read`/`resources/list` URI to a route,
    /// checking the gateway-authored app registry first (it owns the
    /// `ui://mcpg/<id>` authority) before delegating to the capability
    /// registry.
    pub(crate) fn resolve_resource_route(
        &self,
        uri: &str,
    ) -> Option<crate::backends::ResourceRoute> {
        // Match the canonicalization the capability registry uses, so a
        // case-/encoding-variant `ui://mcpg/<id>` still resolves (the map is
        // keyed on the canonical compiled URI).
        let normalized = crate::backends::normalize_resource_uri(uri);
        if let Some(app) = self.gateway_apps.get(&normalized) {
            return Some(crate::backends::ResourceRoute::GatewayApp { id: app.id.clone() });
        }
        self.capability_registry.resource_route(uri)
    }

    /// Apply the SEP-1865 MCP Apps egress policy to a set of serialized
    /// resource descriptors or `resources/read` content blocks (each a
    /// JSON object that may carry `_meta.ui`). Intersects CSP, strips
    /// out-of-allow-list permissions, and drops out-of-allow-list
    /// sandbox domains in place; emits metrics for each narrowing.
    ///
    /// No-op (returns `Ok`) when Apps is disabled. In `strict` mode,
    /// returns `Err(message)` when any item's `_meta.ui` escaped the
    /// policy, so the caller can reject the response instead of serving
    /// the sanitized form. `uri` is used only for logs/metrics context.
    pub(crate) fn apply_apps_policy_to_items(
        &self,
        items: &mut [serde_json::Value],
        uri: &str,
    ) -> Result<(), String> {
        let Some(policy) = self.apps_policy.as_ref() else {
            return Ok(());
        };
        let mut violated = false;
        for item in items.iter_mut() {
            let Some(meta) = item.get_mut("_meta") else {
                continue;
            };
            let report = policy.apply_to_resource_meta(meta);
            for axis in &report.csp_axes_narrowed {
                metrics::counter!("mcpg_apps_csp_intersected_total", "axis" => *axis).increment(1);
            }
            for perm in &report.permissions_stripped {
                metrics::counter!(
                    "mcpg_apps_permission_stripped_total",
                    "permission" => perm.clone()
                )
                .increment(1);
            }
            if report.domain_dropped {
                metrics::counter!("mcpg_apps_domain_dropped_total").increment(1);
            }
            if report.has_violations() {
                violated = true;
                tracing::debug!(
                    uri = %uri,
                    violations = ?report.violations,
                    "mcp-apps: narrowed _meta.ui to operator policy"
                );
            }
        }
        if policy.strict && violated {
            return Err(format!(
                "MCP Apps strict mode: '{uri}' _meta.ui escaped operator policy \
                 (apps.strict = true)"
            ));
        }
        Ok(())
    }

    /// MCP Apps audit: record which UI apps a
    /// `tools/list` reply offered a principal, so the audit trail can
    /// answer "which apps did user X see?". Scans the page for tools
    /// carrying `_meta.ui.resourceUri` and, if any, emits one
    /// `mcp_apps.offered` audit event pairing the caller's identity with
    /// the `{tool, resourceUri}` list. No event when no tool is
    /// UI-enabled (so non-Apps deployments pay nothing beyond the scan).
    pub(crate) async fn audit_apps_offered(
        &self,
        request_context: &RequestContext,
        tools: &[crate::backends::ToolDescriptor],
    ) {
        let offered = apps_offered_from_tools(tools);
        if offered.is_empty() {
            return;
        }
        let event = mcpg_plugin_host::audit_events::apps_offered_event(
            plugin_identity_from_request(request_context),
            request_context.request_id.as_str(),
            request_context.session_id.as_deref(),
            transport_label(&request_context.transport),
            serde_json::Value::Array(offered),
        );
        let _ = self.plugin_registry.emit_audit_event(&event).await;
    }

    /// Run a tool result through the same post-dispatch pipeline a real
    /// backend result takes — outputSchema enforcement, the post-dispatch
    /// tool_gate chain (DLP/redaction/masking), the post transform chain,
    /// and the pre-chain metadata merge — then build the 200 response.
    /// Used for results that never reach a backend: a plugin-supplied
    /// cached result is constrained exactly like genuine backend output
    /// (cached values are untrusted within the gateway trust boundary),
    /// and an inputSchema refusal gets the post records its pre records
    /// promised.
    pub(crate) async fn finalize_tool_result(
        &self,
        request_context: &RequestContext,
        request_id: Value,
        tool_name: &str,
        arguments: &Value,
        result: crate::protocol::ToolCallResult,
        execution_ms: u64,
        plugin_gate_meta: &Option<Value>,
    ) -> ProtocolHttpResponse {
        let call = ExitCall {
            request_context,
            tool_name,
            arguments: Some(arguments),
            execution_ms,
            gate_meta: plugin_gate_meta,
        };
        final_tool_response(request_id, self.result_exit().finish(&call, result).await)
    }

    /// Answer a call whose argument transform failed.
    pub(crate) async fn finalize_untransformed_arguments(
        &self,
        request_context: &RequestContext,
        request_id: Value,
        tool_name: &str,
        arguments: &Value,
        plugin_gate_meta: &Option<Value>,
    ) -> ProtocolHttpResponse {
        let call = ExitCall {
            request_context,
            tool_name,
            arguments: Some(arguments),
            execution_ms: 0,
            gate_meta: plugin_gate_meta,
        };
        final_tool_response(
            request_id,
            self.result_exit()
                .finish_untransformed_arguments(&call)
                .await,
        )
    }

    /// Walk a slice of dynamic-list providers (each with its own
    /// optional cursor), append their returned resources onto the
    /// in-flight `resources/list` response, and return the subset
    /// of providers that reported a non-null `next_cursor` along
    /// with that cursor — the caller threads this back into the
    /// outgoing composite cursor.
    ///
    /// `targets` items are `(backend_name, kind, cursor)`. Each
    /// provider runs with a per-call deadline so a slow listing
    /// query can't hold up the whole response.
    pub(crate) async fn merge_dynamic_resources(
        &self,
        page: &mut Vec<crate::backends::ResourceDescriptor>,
        targets: &[(String, String, Option<String>)],
    ) -> Vec<DynCursor> {
        const PER_PROVIDER_TIMEOUT_MS: u64 = 3_000;
        let mut remaining = Vec::new();
        for (backend_name, kind, cursor) in targets {
            let Some(plugin) = self.plugin_registry.backend(kind) else {
                continue;
            };
            let fut = plugin.list_resources(backend_name, cursor.as_deref());
            let result = match tokio::time::timeout(
                std::time::Duration::from_millis(PER_PROVIDER_TIMEOUT_MS),
                fut,
            )
            .await
            {
                Ok(Ok(page)) => page,
                Ok(Err(e)) => {
                    warn!(
                        backend = %backend_name,
                        kind = %kind,
                        error = %e,
                        "resources/list: dynamic provider list_resources failed; skipping"
                    );
                    continue;
                }
                Err(_) => {
                    warn!(
                        backend = %backend_name,
                        kind = %kind,
                        timeout_ms = PER_PROVIDER_TIMEOUT_MS,
                        "resources/list: dynamic provider timed out; skipping"
                    );
                    continue;
                }
            };
            if let Some(next) = result.next_cursor {
                remaining.push(DynCursor {
                    b: backend_name.clone(),
                    c: next,
                });
            }
            for listed in result.resources {
                page.push(crate::backends::ResourceDescriptor {
                    uri: listed.uri,
                    name: listed.name.unwrap_or_else(|| backend_name.clone()),
                    title: None,
                    description: listed.description,
                    mime_type: listed.mime_type,
                    size: None,
                    icons: None,
                    annotations: None,
                    meta: None,
                });
            }
        }
        remaining
    }
}
