use super::*;

impl GatewayRuntime {
    /// The session store: the internal session rows and who owns each.
    pub(crate) fn session_store(&self) -> &Arc<dyn SessionStore> {
        &self.session_store
    }

    /// Access the delivery bus (used by config hot-reload for list_changed notifications).
    pub(crate) fn delivery_bus(&self) -> &Arc<dyn DeliveryBus> {
        &self.delivery_bus
    }

    /// Install the [`SharedServices`] bundle [`crate::protocol::Handler`]
    /// consumes during dispatch. Bootstrap calls this after the runtime
    /// is wrapped in its `ArcSwap`, because the bundle downgrades that
    /// swap handle into its `Weak` runtime field. Until then
    /// [`Self::handle_protocol_message`] answers `-32603`.
    pub(crate) fn set_shared_services(&self, services: Arc<SharedServices>) {
        self.shared_services.store(Some(services));
    }

    /// Replace the cancellation bus (used during app bootstrapping to select
    /// NATS or Redis backend based on cluster config).
    pub(crate) fn set_cancellation_bus(&mut self, bus: Arc<dyn cancellation_bus::CancellationBus>) {
        self.cancellation_bus = bus;
    }

    /// Take over the in-flight cancellation registry of the runtime a reload
    /// replaces, so a cancellation heard after the reload still reaches the
    /// work that began before it.
    pub(crate) fn adopt_cancellation_tokens(&mut self, previous: &GatewayRuntime) {
        self.cancellation_tokens = Arc::clone(&previous.cancellation_tokens);
    }

    /// Take over the open listen streams of the runtime a reload replaces:
    /// what this runtime publishes reaches them.
    pub(crate) fn adopt_listen_streams(&mut self, previous: &GatewayRuntime) {
        self.listen_streams = previous.listen_streams.next();
    }

    /// The end of a listen stream opened now, with or without
    /// `resources/updated` targets.
    pub(crate) fn listen_stream_end(
        &self,
        with_resources: bool,
    ) -> tokio_util::sync::CancellationToken {
        self.listen_streams.end(with_resources)
    }

    /// End the listen streams that `next` did not take over, after the last
    /// message of the reload is published.
    pub(crate) fn end_listen_streams(&self, next: &GatewayRuntime) {
        self.listen_streams.replaced_by(&next.listen_streams);
    }

    /// Install the bus this runtime tells and hears the ends of sessions on.
    pub(crate) fn set_session_fleet(&mut self, fleet: session_fleet::SessionFleet) {
        self.session_fleet = fleet;
    }

    /// Start hearing the fleet: the cancellation bus, the ends of sessions
    /// the other replicas record, and the replicas that come and go. A no-op
    /// while they run.
    pub(crate) fn start_cluster_listeners(self: &Arc<Self>) {
        let mut listeners = self
            .cluster_listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !listeners.is_empty() {
            return;
        }
        listeners.push(self.spawn_cancellation_subscriber());
        listeners.extend(self.session_fleet.listen(Arc::downgrade(self)));
        listeners.extend(crate::app::audit_cluster_members(&self.plugin_registry));
    }

    #[cfg(test)]
    pub(crate) fn hears_the_fleet(&self) -> bool {
        !self.cluster_listeners.lock().unwrap().is_empty()
    }

    /// Cancelled once a reload or the stop retires this runtime.
    pub(crate) fn retired(&self) -> tokio_util::sync::CancellationToken {
        self.retired.clone()
    }

    /// Stop hearing the fleet: a runtime a reload retired acts on nothing
    /// more, and its subscriptions end before its coordinator does.
    pub(crate) async fn stop_cluster_listeners(&self) {
        self.retired.cancel();
        let listeners = std::mem::take(
            &mut *self
                .cluster_listeners
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for listener in &listeners {
            listener.abort();
        }
        // An abort lands at a listener's next yield: one inside a poll still
        // handles the messages already buffered, so wait for each to end.
        for listener in listeners {
            let _ = listener.await;
        }
    }

    /// The live federation engine, if any — used to carry upstream sessions
    /// across a config reload.
    pub(crate) fn federation_engine(&self) -> Option<Arc<federation::engine::FederationEngine>> {
        self.execution_dispatcher.federation_engine()
    }

    /// The MCP Events types this runtime's federations imported, as they
    /// change.
    pub(crate) fn federated_events(
        &self,
    ) -> tokio::sync::watch::Receiver<events::catalog::FederatedEvents> {
        self.federated_events.subscribe()
    }

    /// Snapshot of the idempotency advertisement currently
    /// installed, used by `server/discover` and by tests that
    /// want to assert on the advertised capability shape.
    pub fn idempotency_capability(&self) -> Option<&serde_json::Value> {
        self.idempotency_capability.as_ref()
    }

    /// `mcp.configurations.events` of the config this runtime serves.
    pub fn events_config(&self) -> &crate::config::EventsConfig {
        &self.events_config
    }

    /// Install the idempotency record store. The boot path threads
    /// either a `KvBackedIdempotencyStore` (feature on) or a
    /// `NoopIdempotencyStore` (feature off) so the dispatcher can
    /// hold a stable Arc.
    pub fn set_idempotency_store(
        &mut self,
        store: std::sync::Arc<dyn idempotency::IdempotencyStore>,
    ) {
        self.idempotency_store = store;
    }

    /// Read-only handle to the installed store, used by the
    /// dispatcher's pipeline insertion and by tests.
    pub fn idempotency_store(&self) -> &std::sync::Arc<dyn idempotency::IdempotencyStore> {
        &self.idempotency_store
    }

    /// The compiled MCP Apps egress policy, if Apps is enabled.
    pub fn apps_policy(&self) -> Option<&crate::protocol::shared::apps::AppsPolicy> {
        self.apps_policy.as_ref()
    }

    pub fn jwt_verifier(&self) -> Option<&identity::JwtVerifier> {
        self.jwt_verifier.as_ref()
    }

    /// The path of the MCP endpoint (`server.mcp_path`).
    pub fn mcp_path(&self) -> &str {
        &self.mcp_path
    }

    /// The MCP Events core, once the gateway installed one.
    pub fn events_core(&self) -> Option<std::sync::Arc<crate::runtime::events::EventsCore>> {
        self.shared_services
            .load_full()
            .and_then(|services| services.events_core.get().cloned())
    }

    /// Count one request on `surface` against the licence's per-gateway
    /// request ceiling, which `tools/call`, the `events/*` methods and the
    /// event webhooks share. `Err` carries the ceiling when this request is
    /// past it and must be refused.
    pub(crate) fn admit_plan_rps(&self, surface: &'static str) -> Result<(), u32> {
        let Some(rps) = self
            .cp_quota_status
            .current()
            .and_then(|status| status.rps_limit)
        else {
            return Ok(());
        };
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if self.cp_rps_limiter.allow(rps, now_secs) {
            return Ok(());
        }
        metrics::counter!("mcpg_cp_rps_refusals_total", "surface" => surface).increment(1);
        Err(rps)
    }

    pub fn ema_authorization_server(
        &self,
    ) -> Option<&crate::runtime::authorization_server::AuthorizationServer> {
        self.ema_authorization_server.as_deref()
    }

    /// Install the embedded EMA authorization server. Called once right
    /// after construction (and after each config-reload rebuild),
    /// before the runtime is shared. The plugin registry digests audit
    /// records' authorization details under the server's key from then on.
    pub fn set_ema_authorization_server(
        &mut self,
        server: Option<std::sync::Arc<crate::runtime::authorization_server::AuthorizationServer>>,
    ) {
        self.plugin_registry
            .set_audit_digest_key(server.as_deref().map(|server| server.audit_digest_key()));
        self.ema_authorization_server = server;
    }

    /// DPoP for externally issued access tokens, while
    /// `governance.access.dpop` is on.
    pub fn external_dpop(&self) -> Option<&crate::runtime::authorization_server::ExternalDpop> {
        self.external_dpop.as_deref()
    }

    /// Install DPoP for externally issued access tokens. Called once right
    /// after construction (and after each config-reload rebuild), before
    /// the runtime is shared.
    pub fn set_external_dpop(
        &mut self,
        dpop: Option<std::sync::Arc<crate::runtime::authorization_server::ExternalDpop>>,
    ) {
        self.external_dpop = dpop;
    }

    /// The Personal Agent Protocol profile, while
    /// `governance.access.personal_agent` is set.
    pub fn personal_agent(&self) -> Option<&crate::runtime::personal_agent::PersonalAgentProfile> {
        self.personal_agent.as_deref()
    }

    /// The installed profile, shared, for a reload to keep while its config
    /// is unchanged, and with it the documents it has read.
    pub fn personal_agent_shared(
        &self,
    ) -> Option<std::sync::Arc<crate::runtime::personal_agent::PersonalAgentProfile>> {
        self.personal_agent.clone()
    }

    /// Install the Personal Agent Protocol profile. Called once right after
    /// construction (and after each config-reload rebuild), before the
    /// runtime is shared.
    pub fn set_personal_agent(
        &mut self,
        profile: Option<std::sync::Arc<crate::runtime::personal_agent::PersonalAgentProfile>>,
    ) {
        self.personal_agent = profile;
    }

    /// What the resource's challenges say about DPoP: the embedded
    /// authorization server's while its DPoP is on, else that of
    /// `governance.access.dpop`.
    pub fn dpop_challenge(
        &self,
    ) -> Option<crate::runtime::authorization_server::dpop::DpopChallenge<'_>> {
        self.ema_authorization_server()
            .and_then(|server| server.dpop_challenge())
            .or_else(|| self.external_dpop().map(|dpop| dpop.challenge()))
    }

    /// The AAuth resource role, when `server.aauth_resource_metadata` is set.
    pub fn aauth_resource(&self) -> Option<&crate::runtime::aauth_resource::AauthResource> {
        self.aauth_resource.as_deref()
    }

    /// Install the AAuth resource role. Called once right after construction
    /// (and after each config-reload rebuild), before the runtime is shared.
    pub fn set_aauth_resource(
        &mut self,
        resource: Option<std::sync::Arc<crate::runtime::aauth_resource::AauthResource>>,
    ) {
        self.aauth_resource = resource;
    }

    pub fn backend_health(&self) -> &backend_health::BackendHealth {
        &self.backend_health
    }

    pub fn oidc_resolver(&self) -> Option<&oidc::OidcOAuthResolver> {
        self.oidc_resolver.as_deref()
    }

    pub fn plugin_registry(&self) -> &mcpg_plugin_host::PluginRegistry {
        &self.plugin_registry
    }

    /// Replace the registry the gate and transform chains read. Backends
    /// keep dispatching through the execution dispatcher's own handle.
    #[cfg(test)]
    pub(crate) fn replace_gate_registry_for_test(
        &mut self,
        registry: Arc<mcpg_plugin_host::PluginRegistry>,
    ) {
        self.plugin_registry = registry;
    }

    /// Shared handle to the credential cache. Held here so the
    /// (deferred) credential-resolver call site at request
    /// dispatch time can reach it via `&self`. Today exercised
    /// only by the boot-time mode metric + the future
    /// `resolve_credential_refs` integration in dispatch_tool_call.
    pub fn credential_cache(
        &self,
    ) -> &Arc<mcpg_plugin_host::credential_cache_clustered::CredentialCacheKind> {
        &self.credential_cache
    }

    /// Shared handle to the plugin registry for long-lived background
    /// consumers (health prober, future admin endpoints). The runtime
    /// already holds the registry as `Arc<PluginRegistry>`, so a clone
    /// here is cheap.
    pub fn plugin_registry_arc(&self) -> std::sync::Arc<mcpg_plugin_host::PluginRegistry> {
        std::sync::Arc::clone(&self.plugin_registry)
    }

    /// Keeps the plugins of a replaced runtime running while a task that
    /// does not hold the runtime uses them.
    pub(crate) fn hold_plugins(&self) -> Arc<()> {
        Arc::clone(&self.plugin_use)
    }

    /// Whether anything but the caller still uses this runtime. Once a
    /// reload has replaced it, `false` is final.
    pub(crate) fn in_use(self: &Arc<Self>) -> bool {
        Arc::strong_count(self) > 1 || Arc::strong_count(&self.plugin_use) > 1
    }

    /// Shared handle to the built-in pre-dispatch policy gate (trust
    /// floor + CEL `allow_if`). The child `invoke_tool` path holds a
    /// clone so it runs the same built-in authz layer a direct
    /// `tools/call` runs.
    pub(crate) fn pre_dispatch_policy_arc(&self) -> Arc<PreDispatchPolicyGate> {
        Arc::clone(&self.pre_dispatch_policy)
    }

    /// Narrow seam for cache consumers. Returns the
    /// cache plugin bound to the given namespace via
    /// `plugins.caches.<namespace>: <plugin_id>`, or `None` if
    /// no operator binding exists. Callers that find `None` fall
    /// back to their own in-process state (typical pattern:
    /// response-cache LRU stays local until an operator opts
    /// into a shared cache by binding the namespace to, say,
    /// `dev.example.cache.redis`).
    ///
    /// Thin passthrough to `registry.cache_for_namespace`; lives
    /// on the runtime so consumer code doesn't have to reach
    /// through `plugin_registry()` + know about entity kinds.
    pub fn cache_for_namespace(
        &self,
        namespace: &str,
    ) -> Option<std::sync::Arc<dyn mcpg_plugin_protocol::cache::Cache>> {
        self.plugin_registry.cache_for_namespace(namespace)
    }

    /// Narrow seam for cluster_backend consumers.
    /// Returns the currently-installed coordinator (or `None` if
    /// none is registered; shouldn't happen at runtime because
    /// the app layer auto-installs the single-node built-in when
    /// no operator binding exists).
    ///
    /// **Intended consumers:** future singleton-role takeovers
    /// (pipeline_reaper / task_reaper / replay_compactor
    /// acquiring leadership before running; delivery_bus
    /// migrating to cluster publish/subscribe for cross-node
    /// notification fan-out). Today's gateway background jobs
    /// run in-process regardless of how many nodes are
    /// deployed — migration happens when an operator drives
    /// multi-node deployment.
    ///
    /// Thin passthrough to `registry.cluster_backend`;
    /// lives on the runtime so consumer code doesn't have to
    /// reach through `plugin_registry()`.
    pub fn cluster_backend(&self) -> Option<std::sync::Arc<dyn mcpg_cluster_api::ClusterBackend>> {
        self.plugin_registry.cluster_backend()
    }

    /// Narrow seam for store consumers. Returns the
    /// store plugin bound to the given role via
    /// `plugins.kv.<role>: <plugin_id>`, or `None` if no
    /// operator binding exists.
    ///
    /// **Intended consumers:** plugin-internal state that wants
    /// to outlive process restarts or be shared across gateway
    /// nodes — a tool_gate plugin tracking per-principal state,
    /// a policy engine keeping rule-cache hashes, etc. The
    /// gateway's own session / task / pipeline / subscription /
    /// request-state stores DON'T go through this seam: they use the
    /// separate `mcpg-backend-api` trait family because their surface
    /// is richer than KV get/put (CAS, sequence-counted appends).
    ///
    /// Thin passthrough to `registry.store_for_role`; lives on
    /// the runtime so consumer code doesn't have to reach
    /// through `plugin_registry()` + know about entity kinds.
    pub fn store_for_role(
        &self,
        role: &mcpg_plugin_protocol::store::StoreRole,
    ) -> Option<std::sync::Arc<dyn mcpg_plugin_protocol::store::Store>> {
        self.plugin_registry.store_for_role(role)
    }

    pub fn pipeline_store(&self) -> std::sync::Arc<dyn pipeline_store::PipelineStore> {
        self.pipeline_store.clone()
    }

    /// Whether the LIVE catalog carries anything on each surface.
    ///
    /// `mcp.capabilities` in config is not the catalog: federated,
    /// registry-synthesized and gateway-app capabilities arrive after boot and
    /// exist only here. Capability advertisement has to consult both.
    ///
    /// Each check materialises the surface's descriptor list, which is fine at
    /// the once-per-connection call sites that use it and would not be on a
    /// per-request path.
    pub fn has_live_tools(&self) -> bool {
        !self.capability_registry.tools().is_empty()
    }

    pub fn has_live_prompts(&self) -> bool {
        !self.capability_registry.prompts().is_empty()
    }

    pub fn has_live_resources(&self) -> bool {
        !self.capability_registry.resources().is_empty()
            || !self.capability_registry.resource_templates().is_empty()
            // A server declaring the Skills extension declares `resources`.
            || self.skills.is_some()
    }

    pub fn has_live_completions(&self) -> bool {
        self.capability_registry.has_completions()
    }

    /// The resource-subscription registry. Exposed for the transports:
    /// the `subscriptions/listen` stream owns its registrations and
    /// releases them when the stream ends.
    pub fn subscription_store(
        &self,
    ) -> std::sync::Arc<dyn stores::subscription_store::SubscriptionStore> {
        self.subscription_store.clone()
    }

    /// Resource subscriptions — store rows, watch-engine refcounts, and the
    /// holders that keep both alive. Every subscribe goes through this rather
    /// than touching [`Self::subscription_store`] directly, which is left for
    /// read-only queries (notification fan-out, diagnostics).
    pub fn subscriptions(&self) -> &std::sync::Arc<subscriptions::SubscriptionService> {
        &self.subscription_service
    }

    pub fn task_store(&self) -> std::sync::Arc<dyn task_store::TaskStore> {
        self.task_store.clone()
    }

    /// Plugin-registry handle for handlers that need to emit
    /// audit events directly (the protocol dispatch arms).
    pub(crate) fn plugin_registry_handle(&self) -> Arc<mcpg_plugin_host::PluginRegistry> {
        Arc::clone(&self.plugin_registry)
    }

    /// Read-only view of the operator-declared policy_engine
    /// chain. Empty `[]` when no chain is configured.
    pub fn policy_chain(&self) -> &[String] {
        &self.policy_chain
    }

    pub fn uptime_secs(&self) -> i64 {
        (Utc::now() - self.started_at).num_seconds().max(0)
    }

    /// Effective `taskSupport` for a tool (SEP-2663 materialization
    /// decision). `None` when the tool is unknown; absent
    /// `execution.taskSupport` resolves to `Forbidden`.
    pub fn tool_task_support(&self, name: &str) -> Option<crate::backends::TaskSupport> {
        self.capability_registry.tool_task_support(name)
    }

    /// True when the tool is a pipeline that creates its task once its
    /// first input is answered (`task_creation: after_first_input`).
    pub(crate) fn tool_creates_task_after_first_input(&self, name: &str) -> bool {
        matches!(
            self.capability_registry.tool_route(name),
            Some(crate::backends::BackendInvocationRoute::Pipeline { profile })
                if self.execution_dispatcher.pipeline_creates_task_after_first_input(&profile)
        )
    }
}
