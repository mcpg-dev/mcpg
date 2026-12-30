use super::*;

/// Reload configuration from disk and rebuild the gateway runtime.
///
/// The session store is preserved across reloads (held in AppState).
/// In-flight requests on the old runtime complete safely because they
/// hold an Arc reference to the previous GatewayRuntime.
pub async fn reload_config(state: &AppState) -> Result<()> {
    // File layers are re-read from disk; inline (remote/base64) layers reuse
    // their boot snapshot — so a signal/admin reload picks up edited files
    // without silently dropping a URL/base64 layer.
    let outcome = match AppConfig::load_sources(&state.config_sources) {
        Ok(new_config) => reload_with_config(state, new_config, config_dir_of(state)).await,
        Err(error) => Err(error),
    };
    state.reloads().count(&outcome);
    outcome
}

/// The folder relative paths of the boot configuration resolve against
/// (`schemas[].file`, `mcp.skills.sources[].path`): the LAST file layer's
/// directory. Inline layers have no directory to anchor against.
fn config_dir_of(state: &AppState) -> Option<std::path::PathBuf> {
    state.config_sources.iter().rev().find_map(|s| match s {
        crate::config::ConfigSource::File(p) => p.parent().map(std::path::Path::to_path_buf),
        crate::config::ConfigSource::Inline { .. } => None,
    })
}

/// Hot-reload from an in-memory config (control-plane push), where the on-disk
/// config is a read-only mount so a file-write-then-reload isn't possible. Same
/// atomic ArcSwap swap as the disk-driven [`reload_config`]; on any error the
/// gateway keeps its prior config + runtime (the swap only happens at the end).
pub async fn reload_config_from_yaml(state: &AppState, yaml: &str) -> Result<()> {
    let outcome = match AppConfig::load_from_yaml_str(yaml) {
        Ok(new_config) => reload_with_config(state, new_config, None).await,
        Err(error) => Err(error),
    };
    state.reloads().count(&outcome);
    outcome
}

/// Re-run the reload pipeline on the current base config. The registry
/// syncer calls this after updating the overlay so the standard
/// compose → validate → atomic-swap → `list_changed`-diff path applies
/// it; nothing swaps outside that pipeline. It brings no new config, so it
/// does not change the count of failed reloads.
pub(crate) async fn reapply_config(state: &AppState) -> Result<()> {
    let base = state.base_config.load_full();
    // The base config is the boot configuration (or a pushed one, which
    // cannot carry relative paths), so its paths anchor where boot's did.
    reload_with_config(state, (*base).clone(), config_dir_of(state)).await
}

/// Shared core of the reload entry points: take a freshly-loaded config,
/// rebuild every subsystem, and atomically swap it in.
///
/// It runs on a task of its own: a caller that goes away does not end a
/// reload between the swap and the shutdown of the replaced plugins.
/// Fails with [`GatewayStopping`] once the gateway stops.
pub(crate) async fn reload_with_config(
    state: &AppState,
    new_config: AppConfig,
    config_dir: Option<std::path::PathBuf>,
) -> Result<()> {
    use tracing::Instrument as _;

    let running = state.reloads().enter()?;
    let state = state.clone();
    let work = async move { rebuild_and_swap(&state, new_config, config_dir, running).await };
    #[cfg(test)]
    let work = crate::license_gate::keeping_reported_status(work);
    tokio::spawn(work.in_current_span())
        .await
        .context("the reload did not end normally")?
}

/// What a reload has built and not put in service yet.
#[derive(Default)]
struct Built {
    /// The plugins, until the new runtime takes them.
    plugins: mcpg_plugin_host::PluginRegistry,
    content_stores:
        Option<std::sync::Arc<crate::runtime::content_store_registry::ContentStoreRegistry>>,
    /// The watchers and the plugins of the new runtime.
    runtime: Option<(
        std::sync::Arc<crate::runtime::subscriptions::SubscriptionService>,
        std::sync::Arc<mcpg_plugin_host::PluginRegistry>,
    )>,
}

impl Built {
    /// Stop the watchers, the plugins with the cluster coordinator, and the
    /// content stores.
    async fn discard(self) {
        self.plugins.shutdown_all().await;
        if let Some((subscriptions, plugins)) = self.runtime {
            subscriptions.shutdown().await;
            plugins.shutdown_all().await;
        }
        if let Some(content_stores) = self.content_stores {
            content_stores
                .shutdown(std::time::Duration::from_secs(5))
                .await;
        }
    }
}

/// Build the new runtime and swap it in, or stop what was built for it.
/// `running` is held until nothing of the reload is left to stop.
async fn rebuild_and_swap(
    state: &AppState,
    new_config: AppConfig,
    config_dir: Option<std::path::PathBuf>,
    running: tokio::sync::OwnedRwLockReadGuard<()>,
) -> Result<()> {
    let mut built = Built::default();
    match build_and_swap(state, new_config, config_dir, &mut built).await {
        Ok(replaced) => {
            let state = state.clone();
            tokio::spawn(async move {
                retire(&state, replaced).await;
                release_free_memory().await;
                drop(running);
            });
            Ok(())
        }
        Err(error) => {
            built.discard().await;
            release_free_memory().await;
            Err(error)
        }
    }
}

/// Give the memory that the stopped plugins freed back to the system. A native
/// plugin allocates with the C library, and glibc keeps the freed memory in
/// many heaps: each reload runs on other threads and so fills other heaps.
async fn release_free_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        static TRIM: OneAtATime = OneAtATime::new();
        TRIM.run(|| async {
            let started = std::time::Instant::now();
            // SAFETY: the call has no precondition; glibc locks each heap itself.
            let trim = || unsafe { libc::malloc_trim(0) };
            let _ = tokio::task::spawn_blocking(trim).await;
            tracing::debug!(
                elapsed_ms = started.elapsed().as_millis() as u64,
                "free memory given back after a config reload"
            );
        })
        .await;
    }
}

/// Work that never overlaps itself. While one run waits for its turn, further
/// calls return at once: that run starts after them and does their work too.
#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
pub(super) struct OneAtATime {
    waits: std::sync::atomic::AtomicBool,
    turn: tokio::sync::Mutex<()>,
}

#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
impl OneAtATime {
    pub(super) const fn new() -> Self {
        Self {
            waits: std::sync::atomic::AtomicBool::new(false),
            turn: tokio::sync::Mutex::const_new(()),
        }
    }

    pub(super) async fn run<W: Future<Output = ()>>(&self, work: impl FnOnce() -> W) {
        use std::sync::atomic::Ordering;
        if self.waits.swap(true, Ordering::AcqRel) {
            return;
        }
        let _turn = self.turn.lock().await;
        self.waits.swap(false, Ordering::AcqRel);
        work().await;
    }
}

/// Stop the plugins and the content stores of a replaced runtime once the
/// calls that started on it have ended. New calls and the next reload do not
/// wait for this.
async fn retire(state: &AppState, replaced: std::sync::Arc<GatewayRuntime>) {
    let limit =
        std::time::Duration::from_millis(state.config.load().gateway.server.shutdown_timeout_ms);
    if !state.reloads().unused(&replaced, limit).await {
        warn!(
            limit_ms = limit.as_millis() as u64,
            "calls that started before the config reload still run; their plugins stop now"
        );
    }
    let plugins = replaced.plugin_registry_arc();
    let content_stores = replaced.content_stores().cloned();
    drop(replaced);
    // The last audit records of a call are written by tasks that hold only
    // the plugins. A health probe holds them too, so this wait is short.
    let written = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::sync::Arc::strong_count(&plugins) > 1 && tokio::time::Instant::now() < written {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    plugins.shutdown_all().await;
    if let Some(content_stores) = content_stores {
        content_stores
            .shutdown(std::time::Duration::from_secs(5))
            .await;
    }
}

/// Returns the runtime it replaced, whose plugins still run. On an error,
/// `built` holds what the caller has to stop.
async fn build_and_swap(
    state: &AppState,
    mut new_config: AppConfig,
    config_dir: Option<std::path::PathBuf>,
    built: &mut Built,
) -> Result<std::sync::Arc<GatewayRuntime>> {
    new_config
        .resolve_schema_refs(config_dir.as_deref())
        .await?;

    let license =
        crate::license_gate::gate_at_reload(&new_config, state.runtime.load().license_state())?;

    // Registry auto-federation composes here — the single point every
    // reload trigger passes through — so a CP push or file reload can
    // never wipe registry-synthesized federations, and the syncer can
    // never resurrect a superseded base config.
    state.base_config.store(Arc::new(new_config.clone()));
    // The base keeps withheld plugins, so a reload once a licence covers
    // them loads them.
    crate::license_gate::withhold(&mut new_config, &license);
    let withheld_backend_kinds = crate::license_gate::withheld_backend_kinds(&license);
    if let Some(merged) = crate::runtime::registry_sync::merged_with_overlay(
        &new_config,
        &state.registry_overlay.load(),
    ) {
        new_config = merged;
    }

    let jwt_verifier = build_jwt_verifier(&new_config).await?;
    let oidc_resolver = build_oidc_resolver(&new_config)?.map(std::sync::Arc::new);

    // Mirror the boot ordering on the reload path: build the new
    // plugin registry first, then extract the cluster coordinator and
    // let capabilities inherit primitives from it.
    #[cfg(test)]
    state
        .reloads()
        .probe
        .watch(&mut built.plugins, new_config.cluster.is_single_node());
    let PluginBundle {
        registry,
        backend_late_host,
        host_services_late,
        config_overlay: config_overlay_outcome,
        credential_cache,
        content_stores,
        response_cache,
        response_cache_overrides,
        policy_chain,
        #[cfg(feature = "governance-quotas")]
        quota_gate,
        resolved_secret_refs,
        secrets_digest,
        authorization_server,
    } = build_plugin_registry_in(
        &mut built.plugins,
        &mut new_config,
        jwt_verifier.as_ref(),
        oidc_resolver.clone(),
        &withheld_backend_kinds,
    )
    .await?;
    built.plugins = registry;
    built.content_stores = content_stores.clone();

    let cluster_backend = built.plugins.cluster_backend();

    // Rebuild the opt-in state cipher from the reloaded config (the
    // key env-ref may have been added/removed across a hot reload).
    let state_cipher = build_state_cipher(&new_config.cluster)?;
    let tenant_seg = new_config.cluster.tenant_segment.clone();

    // Reload's delivery_bus rebuild uses the same inherit-or-default
    // path the boot wiring follows: when a `delivery_bus.bus: { kind,
    // … }` override is set, build it; otherwise inherit from the
    // freshly-built coordinator (or fall back to a fresh in-process
    // MemoryBus). The in-process bus of a single node goes on: a new one
    // would not reach the open listen streams.
    let delivery_bus: std::sync::Arc<dyn crate::runtime::delivery_bus::DeliveryBus> =
        if new_config.cluster.is_single_node() && delivers_alike(&state.config.load(), &new_config)
        {
            Arc::clone(state.runtime.load().delivery_bus())
        } else {
            let delivery_pubsub: Arc<dyn mcpg_cluster_api::PubSub> = resolve_capability_bus(
                new_config.mcp.configurations.delivery.bus.as_ref(),
                "delivery",
                cluster_backend.as_ref(),
            )
            .await?;
            std::sync::Arc::new(crate::runtime::delivery_bus::BusBackedDeliveryBus::new(
                wrap_tenant_bus(wrap_state_bus(delivery_pubsub, &state_cipher), &tenant_seg),
            ))
        };

    // Same override-or-default path the boot wiring uses:
    // `kind: cluster` (or omitted) → inherit primitive from the
    // freshly-built coordinator, or a new MemoryKv when the
    // coordinator can't expose one.
    let pipeline_kv: std::sync::Arc<dyn mcpg_cluster_api::KeyValueStore> = resolve_capability_kv(
        new_config.mcp.configurations.pipelines.store.as_ref(),
        "pipelines",
        cluster_backend.as_ref(),
        &built.plugins,
        mcpg_plugin_protocol::store::StoreRole::Pipeline,
    )
    .await?;
    let pipeline_kv = wrap_tenant_kv(wrap_state_kv(pipeline_kv, &state_cipher), &tenant_seg);
    let pipeline_store: std::sync::Arc<dyn crate::runtime::pipeline_store::PipelineStore> =
        std::sync::Arc::new(crate::runtime::pipeline_store::KvBackedPipelineStore::new(
            pipeline_kv,
        ));

    let task_policy = crate::runtime::task_store::TaskRetentionPolicy {
        default_ttl_ms: new_config.mcp.capabilities.tasks.default_ttl_ms,
        max_tasks_per_session: new_config.mcp.capabilities.tasks.max_tasks_per_session,
    };
    let task_kv: std::sync::Arc<dyn mcpg_cluster_api::KeyValueStore> = resolve_capability_kv(
        new_config.mcp.capabilities.tasks.store.as_ref(),
        "tasks",
        cluster_backend.as_ref(),
        &built.plugins,
        mcpg_plugin_protocol::store::StoreRole::Task,
    )
    .await?;
    let task_kv = wrap_tenant_kv(wrap_state_kv(task_kv, &state_cipher), &tenant_seg);
    let task_store: std::sync::Arc<dyn crate::runtime::task_store::TaskStore> = std::sync::Arc::new(
        crate::runtime::task_store::KvBackedTaskStore::new(task_kv, task_policy),
    );

    let subscription_kv: std::sync::Arc<dyn mcpg_cluster_api::KeyValueStore> =
        resolve_capability_kv(
            new_config.mcp.configurations.subscriptions.store.as_ref(),
            "subscriptions",
            cluster_backend.as_ref(),
            &built.plugins,
            mcpg_plugin_protocol::store::StoreRole::Subscription,
        )
        .await?;
    let subscription_kv =
        wrap_tenant_kv(wrap_state_kv(subscription_kv, &state_cipher), &tenant_seg);
    let subscription_store_for_reload: std::sync::Arc<
        dyn crate::runtime::subscription_store::SubscriptionStore,
    > = std::sync::Arc::new(
        crate::runtime::subscription_store::KvBackedSubscriptionStore::new(
            subscription_kv,
            new_config.mcp.configurations.subscriptions.max_per_session,
        ),
    );

    // Reload-side wiring for `dev.mcpg/idempotency`.
    let new_idempotency_cfg = &new_config.mcp.configurations.idempotency;
    let new_idempotency_store: std::sync::Arc<dyn crate::runtime::idempotency::IdempotencyStore> =
        if new_idempotency_cfg.enabled {
            let kv: std::sync::Arc<dyn mcpg_cluster_api::KeyValueStore> = resolve_capability_kv(
                new_idempotency_cfg.store.as_ref(),
                "idempotency",
                cluster_backend.as_ref(),
                &built.plugins,
                mcpg_plugin_protocol::store::StoreRole::Custom("idempotency".to_owned()),
            )
            .await?;
            let kv = wrap_tenant_kv(wrap_state_kv(kv, &state_cipher), &tenant_seg);
            let policy = crate::runtime::idempotency::IdempotencyRetentionPolicy {
                default_ttl_ms: new_idempotency_cfg.default_ttl_ms,
                max_ttl_ms: new_idempotency_cfg.max_ttl_ms,
            };
            std::sync::Arc::new(crate::runtime::idempotency::KvBackedIdempotencyStore::new(
                kv, policy,
            ))
        } else {
            crate::runtime::idempotency::noop_idempotency_store()
        };
    let new_idempotency_capability = if new_idempotency_cfg.enabled {
        let methods: Vec<&str> = new_idempotency_cfg
            .supported_methods
            .iter()
            .map(String::as_str)
            .collect();
        Some(crate::runtime::idempotency::capability_advertisement(
            new_idempotency_cfg.default_ttl_ms / 1000,
            new_idempotency_cfg.max_ttl_ms / 1000,
            new_idempotency_cfg.scope.advertisement_label(),
            &methods,
            new_idempotency_cfg.conflict_policy.advertisement_label(),
        ))
    } else {
        None
    };

    let (watched_resources, watched_templates) =
        super::boot::resolved_resource_watches(&new_config, &built.plugins).await?;
    let mut new_runtime = GatewayRuntime::try_new_with_runtime_controls_and_cache(
        "mcpg",
        env!("CARGO_PKG_VERSION"),
        new_config.gateway.server.bind_address.clone(),
        new_config.gateway.server.health_path.clone(),
        new_config.gateway.server.mcp_path.clone(),
        new_config.observability.logs.level.clone(),
        new_config.observability.logs.sinks.clone(),
        true,
        state.session_store.clone(), // Preserve session store across reload
        build_tool_access_policy_config(&new_config),
        RuntimeDebugConfig {
            enabled: new_config.feature_flags.debug_tools_enabled,
            command_profiles: new_config
                .debug
                .tools
                .command_profiles
                .iter()
                .map(|(name, profile)| {
                    (
                        name.clone(),
                        CommandToolRuntimeConfig {
                            command: profile.command.clone(),
                            args: profile.args.clone(),
                            timeout_ms: profile.timeout_ms,
                            max_output_bytes: profile.max_output_bytes,
                        },
                    )
                })
                .collect(),
            network_profiles: new_config
                .debug
                .tools
                .network_profiles
                .iter()
                .map(|(name, profile)| {
                    (
                        name.clone(),
                        NetworkToolRuntimeConfig {
                            url: profile.url.clone(),
                            timeout_ms: profile.timeout_ms,
                            max_response_bytes: profile.max_response_bytes,
                            expected_status_codes: profile.expected_status_codes.clone(),
                            require_json_response: profile.require_json_response,
                            headers: profile.headers.clone(),
                            allow_private_backends: new_config
                                .gateway
                                .server
                                .allow_private_backends,
                        },
                    )
                })
                .collect(),
            bindings: DebugToolBackends {
                command_probe_profile: new_config
                    .debug
                    .tools
                    .bindings
                    .command_probe_profile
                    .clone(),
                network_probe_profile: new_config
                    .debug
                    .tools
                    .bindings
                    .network_probe_profile
                    .clone(),
                network_json_call_profile: new_config
                    .debug
                    .tools
                    .bindings
                    .network_json_call_profile
                    .clone(),
            },
            exposure: DebugToolExposure {
                command_probe: new_config.debug.tools.exposure.command_probe,
                network_probe: new_config.debug.tools.exposure.network_probe,
                network_json_call: new_config.debug.tools.exposure.network_json_call,
                operational_overview_prompt: new_config
                    .debug
                    .tools
                    .exposure
                    .operational_overview_prompt,
                runtime_overview_resource: new_config
                    .debug
                    .tools
                    .exposure
                    .runtime_overview_resource,
            },
            default_allow_private_backends: new_config.gateway.server.allow_private_backends,
        },
        &new_config.mcp.capabilities.tools,
        &new_config.mcp.capabilities.prompts,
        &watched_resources,
        &watched_templates,
        jwt_verifier,
        oidc_resolver,
        pipeline_store,
        task_store,
        delivery_bus,
        subscription_store_for_reload,
        if new_config.governance.policy.cache.enabled {
            Some(&new_config.governance.policy.cache)
        } else {
            None
        },
        &mut built.plugins,
        credential_cache,
        policy_chain.clone(),
    )?;
    built.runtime = Some((
        new_runtime.subscriptions().clone(),
        new_runtime.plugin_registry_arc(),
    ));

    new_runtime.set_content_stores(content_stores.clone());
    new_runtime.set_secrets_digest(secrets_digest);
    {
        let old_runtime = state.runtime.load();
        new_runtime.set_ema_authorization_server(wire_ema_authorization_server(
            &with_resolved_authorization_server(&new_config, authorization_server),
            cluster_backend.as_ref(),
            &state_cipher,
            &tenant_seg,
            old_runtime.ema_authorization_server(),
        )?);
        let external_dpop = crate::app::auth_wiring::wire_external_dpop(
            &new_config,
            cluster_backend.as_ref(),
            &state_cipher,
            &tenant_seg,
            new_runtime.ema_authorization_server(),
            old_runtime.external_dpop(),
        )?;
        new_runtime.set_external_dpop(external_dpop);
        new_runtime.set_personal_agent(crate::app::auth_wiring::wire_personal_agent(
            &new_config,
            old_runtime.personal_agent_shared(),
        )?);
        new_runtime.set_pap_operations(crate::app::auth_wiring::wire_pap_operations(
            &new_config,
            cluster_backend.as_ref(),
            &state_cipher,
            &tenant_seg,
            old_runtime.pap_operations(),
        )?);
    }
    new_runtime.set_aauth_resource(crate::app::auth_wiring::build_aauth_resource(&new_config)?);
    #[cfg(feature = "governance-quotas")]
    new_runtime.set_quota_gate(quota_gate.clone());
    new_runtime.set_idempotency_store(new_idempotency_store.clone());
    new_runtime.set_idempotency_capability(new_idempotency_capability.clone());
    new_runtime.set_events_config(new_config.mcp.configurations.events.clone());
    new_runtime.set_idempotency_replay_revalidation(
        new_idempotency_cfg.enabled && new_idempotency_cfg.replay_revalidation,
    );
    new_runtime.set_revalidate_mutated_tool_arguments(
        new_config.gateway.server.revalidate_mutated_tool_arguments,
    );
    new_runtime.set_bind_session_owner(new_config.mcp.configurations.sessions.bind_session_owner);

    // SEP-1865 MCP Apps — re-wire on reload (mirrors boot path).
    let new_apps_cfg = &new_config.mcp.configurations.apps;
    let new_apps_policy = new_apps_cfg.enabled.then(|| new_apps_cfg.compiled_policy());
    new_runtime.set_apps_config(
        new_apps_cfg.federate_upstream_enabled(),
        new_apps_policy,
        &new_apps_cfg.registry,
    );
    new_runtime.set_skills(crate::runtime::skills::SkillCatalog::load(
        &new_config.mcp.skills,
        config_dir.as_deref(),
    )?);
    new_runtime.set_realtime_admission(new_config.mcp.realtime.admission.as_ref());
    new_runtime.set_tunnel_federation(new_config.gateway.server.tunnel_federation.as_ref());
    new_runtime.set_list_page_size(new_config.mcp.list_page_size());
    new_runtime.set_license_state((&license).into());
    // The cluster buses ride the new coordinator: the old one shuts down
    // with the old registry below. The work in flight across the swap stays
    // cancellable through the registry the new runtime takes over.
    new_runtime.set_cancellation_bus(
        cancellation_bus(&new_config, cluster_backend.as_ref(), &state_cipher).await?,
    );
    new_runtime.set_session_fleet(
        session_fleet(&new_config, cluster_backend.as_ref(), &state_cipher).await?,
    );
    new_runtime.adopt_cancellation_tokens(&state.runtime.load());
    // The new engine shares the watchers through the new coordinator. The
    // old engine gives its shards back once the swap is done; the new one
    // is attached again then, so it takes them at once.
    let fleet_watch = watch_cluster(
        &new_config,
        cluster_backend.as_ref(),
        &state_cipher,
        new_runtime.session_store(),
    )
    .await?;
    new_runtime
        .watch_engine
        .attach_cluster(fleet_watch.clone())
        .await;
    let new_watch_engine = new_runtime.watch_engine.clone();

    #[cfg(test)]
    state.reloads().probe.before_swap.pass().await;

    // One reload at a time from here to its end, and none once the gateway
    // stops.
    let _swap = state.reloads().enter_swap().await?;

    // CP-attached hooks are installed once, at attach time; a fresh runtime
    // starts on the no-op defaults, so they must be carried across every
    // reload or the CP stops receiving its own telemetry.
    {
        let old_runtime = state.runtime.load();
        new_runtime.adopt_cp_hooks(&old_runtime);
    }

    // The open listen streams go on where the messages of the new runtime
    // reach them: over the same in-process bus, or through the same
    // coordinator.
    {
        let old_runtime = state.runtime.load();
        let through_a_coordinator = |runtime: &GatewayRuntime| {
            let coordinator = runtime.plugin_registry().cluster_backend();
            coordinator.is_some_and(|c| c.pub_sub().is_some())
        };
        if Arc::ptr_eq(old_runtime.delivery_bus(), new_runtime.delivery_bus())
            || (!new_config.cluster.is_single_node()
                && delivers_alike(&state.config.load(), &new_config)
                && through_a_coordinator(&old_runtime)
                && through_a_coordinator(&new_runtime))
        {
            new_runtime.adopt_listen_streams(&old_runtime);
        }
    }

    // Re-wire federation, preserving imported capabilities across the swap:
    // the new engine republishes the old engine's imports under the new
    // config's governance (no flicker, no stale rule), carries the old
    // engine's upstream sessions for unchanged federations, and skips the
    // re-import when the federation config is unchanged (no upstream
    // reconnect).
    {
        let old_runtime = state.runtime.load();
        let federations_unchanged =
            state.config.load().mcp.federations == new_config.mcp.federations;
        new_runtime.rewire_federations(
            new_config.mcp.federations.clone(),
            format!("mcpg/{}", env!("CARGO_PKG_VERSION")),
            old_runtime.federation_engine(),
            !federations_unchanged,
        );
    }

    // Mirror of the boot-time wiring in `run`: install the concrete
    // `GatewayBackendHost` on the late-bound host the LLM plugin
    // received during `build_plugin_registry`. See `run` for the
    // rationale.
    let rotations;
    {
        let plugin_registry_arc = new_runtime.plugin_registry_arc();
        let mut host = crate::backends::host::GatewayBackendHost::new(
            &plugin_registry_arc,
            &new_config.mcp.capabilities.tools,
            8,
            content_stores.clone(),
            response_cache.clone(),
            response_cache_overrides.clone(),
            Some(std::sync::Arc::clone(new_runtime.credential_cache())),
        );
        host.set_child_invoke_gates(
            new_config.governance.child_invoke.enforce_gates,
            policy_chain.clone(),
            new_runtime.pre_dispatch_policy_arc(),
        );
        let host = std::sync::Arc::new(host);
        rotations = host.secret_rotation_broadcaster();

        // Mirror the boot-time wiring: replay every buffered backend
        // plugin subscription onto the new `GatewayBackendHost` so
        // revocation + rotation fan-out stays live across hot-reload.
        backend_late_host.set(host.clone());

        // Re-bind GatewayHostServices to the
        // freshly-built registry. Mirrors the boot-time wiring at
        // `build_from_config`. Without this, adapters constructed by
        // the new registry would resolve host services against the
        // OLD registry handle and miss any newly-bound providers.
        // `host` (GatewayBackendHost) is passed so the backend
        // host-FFI slots also re-bind to the fresh registry.
        let gateway_host_services = std::sync::Arc::new(
            crate::app::host_services_impl::GatewayHostServices::new(&plugin_registry_arc, host)
                .with_binding_owners(crate::app::host_services_impl::binding_owners(
                    &new_config,
                    &plugin_registry_arc,
                )),
        );
        host_services_late.set(gateway_host_services);
    }

    // Capture old inventory for list_changed diffing
    let old_runtime = state.runtime.load_full();
    let (old_tools, old_prompts, old_resources) = old_runtime.inventory_names();
    let (new_tools, new_prompts, new_resources) = new_runtime.inventory_names();
    let session_store = state.session_store.clone();
    let new_delivery_bus = new_runtime.delivery_bus().clone();

    // Carry the SharedServices installed on the previous runtime onto the
    // new one: an immutable Arc handle that outlives any single reload, so
    // the protocol handler keeps its requestState codec across hot reloads.
    // (`SharedServices.runtime` is a `Weak` to the `Arc<ArcSwap<...>>` swap
    // cell, so the swap below is transparent to it — no rebuild needed.)
    if let Some(services) = old_runtime.shared_services.load_full() {
        new_runtime.set_shared_services(services);
    }

    // MCP Events: compile the new config against the new registry before
    // anything is swapped, so a declaration that does not compile keeps the
    // previous config in force. Committed right after the swap, while the
    // old registry's coordinator can still release the owner lease.
    let events_core = new_runtime
        .shared_services
        .load_full()
        .and_then(|services| services.events_core.get().cloned());
    let prepared_events = match &events_core {
        Some(core) => Some(
            core.prepare(&new_config, &new_runtime)
                .await
                .context("mcp.configurations.events")?,
        ),
        None => None,
    };

    // Nothing below can fail: `built` goes into service. Until here the
    // secret watchers of the running runtime stay, because a refused reload
    // must leave them.
    *built = Built::default();

    // Secret rotation: cancel the PREVIOUS watcher set, then respawn
    // against the new registry. The set is held in AppState and
    // cancelled-before-replace (honoring SecretWatcherSet's reload
    // contract) so a reload doesn't leak a watcher set and its tasks
    // still bound to the swapped-out registry.
    {
        let mut watcher_guard = state.secret_watcher.lock().await;
        if let Some(old) = watcher_guard.take() {
            old.cancel().await;
        }
        if !resolved_secret_refs.is_empty() {
            let fan_out: mcpg_plugin_host::secret_watcher::RotationFanOut =
                std::sync::Arc::new(move |secret_ref: &str, version: u64| -> usize {
                    rotations.notify(secret_ref, version)
                });
            let watcher_set = mcpg_plugin_host::secret_watcher::SecretWatcherSet::spawn(
                new_runtime.plugin_registry_arc(),
                resolved_secret_refs,
                fan_out,
                mcpg_plugin_host::secret_watcher::DEFAULT_DEBOUNCE,
            )
            .await;
            *watcher_guard = Some(watcher_set);
        }
    }

    // Build the reloaded health-prober config BEFORE `new_config` is
    // moved into the swap below. The prober itself is (re)started after the
    // swap so it targets the new registry.
    let reloaded_prober_cfg =
        if !new_config.plugins.is_empty() && new_config.observability.plugin_health_probe.enabled {
            let p = &new_config.observability.plugin_health_probe;
            Some(mcpg_plugin_host::health_prober::HealthProbeConfig {
                interval: std::time::Duration::from_millis(p.interval_ms),
                probe_timeout: std::time::Duration::from_millis(p.probe_timeout_ms),
                failure_threshold: p.failure_threshold,
            })
        } else {
            None
        };

    // Atomically swap config, runtime, overlay, and policy chain
    crate::runtime::feature_flags::install(&new_config.feature_flags);
    state.runtime.store(Arc::new(new_runtime));
    #[cfg(test)]
    state.reloads().probe.after_swap.pass().await;
    // The new runtime hears the fleet from here on, the old one no more;
    // what is told in between, the cancellation backstop and the recorded
    // ends of sessions recover.
    old_runtime.stop_cluster_listeners().await;
    state.runtime.load_full().start_cluster_listeners();
    let mut events_listed_changed = false;
    if let (Some(core), Some(prepared)) = (events_core.as_ref(), prepared_events) {
        events_listed_changed = core.commit(prepared, &state.runtime).await;
        // The task store is new with every reload; it reports to the core.
        crate::runtime::events::builtin::observe_tasks(core, &state.runtime.load());
    }
    crate::license_gate::report(&license);
    state.config.store(Arc::new(new_config));
    state
        .config_overlay
        .store(Arc::new(config_overlay_outcome.merged));
    state.policy_chain.store(Arc::new(policy_chain));
    #[cfg(feature = "governance-quotas")]
    state.quota_gate.store(Arc::new(quota_gate));

    // Stop the prober that targeted the now-swapped-out registry and
    // start a fresh one on the reloaded registry, otherwise the boot prober
    // keeps probing a detached registry. Dropping the old handle signals it
    // to stop.
    {
        let mut prober_guard = state.plugin_health_prober.lock().await;
        *prober_guard = None;
        if let Some(cfg) = reloaded_prober_cfg {
            match cfg.validate() {
                Ok(()) => {
                    let handle = mcpg_plugin_host::health_prober::spawn(
                        state.runtime.load().plugin_registry_arc(),
                        cfg,
                    );
                    *prober_guard = Some(handle);
                }
                Err(e) => {
                    warn!(
                        error = %e,
                        "reloaded plugin health prober config invalid; prober NOT restarted"
                    );
                }
            }
        }
    }

    // Stop the OLD watch engine and every watcher it started. The engine's
    // control loop would otherwise outlive the reload for as long as any clone
    // of its sender survives — and each reload would add another generation of
    // watchers polling the same resources. Before the old registry drains, so
    // its coordinator can still release the watch shards.
    old_runtime.subscriptions().shutdown().await;
    new_watch_engine.attach_cluster(fleet_watch).await;

    wire_cluster_audit(&state.runtime.load());

    if events_listed_changed {
        crate::runtime::events::builtin::announce_list_changed(&session_store, &new_delivery_bus);
    }

    // Emit list_changed notifications for any inventory changes to every
    // session; its listen streams keep the ones they subscribed to.
    let tools_changed = old_tools != new_tools;
    let prompts_changed = old_prompts != new_prompts;
    let resources_changed = old_resources != new_resources;

    if tools_changed || prompts_changed || resources_changed {
        let methods: Vec<&str> = [
            if tools_changed {
                Some("notifications/tools/list_changed")
            } else {
                None
            },
            if prompts_changed {
                Some("notifications/prompts/list_changed")
            } else {
                None
            },
            if resources_changed {
                Some("notifications/resources/list_changed")
            } else {
                None
            },
        ]
        .into_iter()
        .flatten()
        .collect();

        let sessions = session_store.list_sessions();

        info!(
            tools_changed,
            prompts_changed,
            resources_changed,
            session_count = sessions.len(),
            "emitting list_changed notifications after config reload"
        );
        // list_changed broadcast on the audit lane.
        // One event per kind (tools / prompts / resources) carrying
        // the recipient session count.
        let registry_for_audit = state.runtime.load().plugin_registry_arc();
        let session_count = sessions.len() as u64;
        for kind_label in [
            tools_changed.then_some("tools"),
            prompts_changed.then_some("prompts"),
            resources_changed.then_some("resources"),
        ]
        .into_iter()
        .flatten()
        {
            let event =
                mcpg_plugin_host::audit_events::list_changed_event(kind_label, session_count);
            let _ = registry_for_audit.emit_audit_event(&event).await;
        }

        for session in &sessions {
            for method in &methods {
                let notification = crate::protocol::ListChangedNotification {
                    jsonrpc: crate::protocol::JSONRPC_VERSION,
                    method,
                };
                if let Ok(json_value) = serde_json::to_value(&notification) {
                    let message = crate::runtime::pipeline_store::DeliveryMessage {
                        kind: crate::runtime::pipeline_store::DeliveryKind::Notification,
                        jsonrpc_message: json_value,
                    };
                    let bus = new_delivery_bus.clone();
                    let sid = session.session_id.clone();
                    tokio::spawn(async move {
                        let _ = bus.publish(&sid, message).await;
                    });
                }
            }
        }
    }

    old_runtime.end_listen_streams(&state.runtime.load());

    info!("gateway runtime reloaded successfully");
    Ok(old_runtime)
}
