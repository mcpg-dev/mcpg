//! A reload while the gateway stops, a reload whose caller goes away, a
//! reload during a call, a reload that fails after it has built plugins, and a
//! file that stays wrong.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mcpg_cluster_api::ClusterBackend;

use super::{AppState, GatewayStopping, reload_config_from_yaml};
use crate::config::AppConfig;

const QUIET: &str = "observability: { logs: { enabled: false } }";
const LIMIT: Duration = Duration::from_secs(20);

/// A running gateway whose plugin set came from a reload, so the probe has a
/// sink in it.
async fn running() -> AppState {
    let config = AppConfig::load_from_yaml_str(QUIET).expect("the config loads");
    let state = super::build_from_config(config, Vec::new())
        .await
        .expect("the gateway boots");
    state.reloads().probe.watching.store(true, Ordering::SeqCst);
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("a reload of a running gateway");
    assert_eq!(state.reloads().probe.sinks().len(), 1);
    state
}

fn is_refusal(outcome: &anyhow::Result<()>) -> bool {
    outcome
        .as_ref()
        .is_err_and(|e| e.downcast_ref::<GatewayStopping>().is_some())
}

#[tokio::test]
async fn a_reload_after_the_stop_signal_is_refused_and_starts_nothing() {
    let state = running().await;
    let before = state.runtime.load_full();

    state.reloads().close();
    before.stop_cluster_listeners().await;
    let outcome = reload_config_from_yaml(&state, QUIET).await;

    assert!(
        !state.runtime.load().hears_the_fleet(),
        "the reload started the cluster listeners again"
    );
    assert!(is_refusal(&outcome), "not refused: {outcome:?}");
    assert!(Arc::ptr_eq(&before, &state.runtime.load_full()));
    assert_eq!(
        state.reloads().probe.sinks().len(),
        1,
        "the refused reload built a plugin set"
    );
}

#[tokio::test]
async fn a_reload_that_has_not_swapped_when_the_stop_comes_is_refused_and_cleans_up() {
    let state = running().await;
    let before = state.runtime.load_full();
    let probe = &state.reloads().probe;

    probe.before_swap.arm();
    let reload = tokio::spawn({
        let state = state.clone();
        async move { reload_config_from_yaml(&state, QUIET).await }
    });
    tokio::time::timeout(LIMIT, probe.before_swap.reached())
        .await
        .expect("the reload builds its runtime");
    state.reloads().close();
    probe.before_swap.release();
    let outcome = tokio::time::timeout(LIMIT, reload)
        .await
        .expect("the reload ends")
        .expect("the reload does not panic");

    assert!(is_refusal(&outcome), "not refused: {outcome:?}");
    assert!(Arc::ptr_eq(&before, &state.runtime.load_full()));
    let sinks = probe.sinks();
    assert_eq!(sinks.len(), 2);
    assert!(
        sinks[1].is_shut_down(),
        "the plugins the refused reload built keep running"
    );
    assert!(!sinks[0].is_shut_down(), "the serving plugins were stopped");
}

#[tokio::test]
async fn a_reload_past_the_swap_ends_when_its_caller_is_gone_and_the_stop_waits_for_it() {
    let state = running().await;
    let probe = &state.reloads().probe;
    let event = mcpg_plugin_host::audit_events::lifecycle_event(
        "test.before_the_reload",
        mcpg_plugin_protocol::audit::AuditOutcome::Success,
        serde_json::Value::Null,
    );
    let _ = state
        .runtime
        .load()
        .plugin_registry_arc()
        .emit_audit_event(&event)
        .await;

    probe.after_swap.arm();
    let caller = tokio::spawn({
        let state = state.clone();
        async move { reload_config_from_yaml(&state, QUIET).await }
    });
    tokio::time::timeout(LIMIT, probe.after_swap.reached())
        .await
        .expect("the reload swaps");
    caller.abort();
    assert!(caller.await.is_err_and(|e| e.is_cancelled()));

    state.reloads().close();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), state.reloads().idle())
            .await
            .is_err(),
        "the stop does not wait for the reload"
    );
    probe.after_swap.release();
    tokio::time::timeout(LIMIT, state.reloads().idle())
        .await
        .expect("the reload ends");

    let sinks = probe.sinks();
    assert_eq!(
        sinks[0].written(),
        [event.event_id],
        "the replaced audit sink lost its buffer"
    );
    assert!(!sinks[1].is_shut_down(), "the serving plugins were stopped");
}

/// Let `time` pass on the clock of the runtime, and then give a shutdown that
/// became due the real time that it needs.
async fn later(time: Duration) {
    tokio::time::pause();
    tokio::time::sleep(time).await;
    tokio::time::resume();
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// Reload while something of the running gateway is held, and check that the
/// replaced plugins run until it is dropped. A call holds its plugins too, so
/// the check comes after the wait for the last audit records.
async fn plugins_run_while_held<H>(hold: impl FnOnce(&AppState) -> H) {
    let state = running().await;
    let held = hold(&state);
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("the reload does not wait for the old calls");
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("the next reload does not wait for them either");

    later(Duration::from_secs(10)).await;
    let sinks = state.reloads().probe.sinks();
    assert!(!sinks[0].is_shut_down(), "the call lost its plugins");
    assert!(sinks[1].is_shut_down(), "unused plugins keep running");

    drop(held);
    tokio::time::timeout(LIMIT, async {
        while !sinks[0].is_shut_down() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the plugins stop after the last call");
    assert!(!sinks[2].is_shut_down(), "the serving plugins were stopped");
}

#[tokio::test]
async fn a_call_keeps_the_plugins_it_started_with_across_reloads() {
    plugins_run_while_held(|state| state.runtime.load_full()).await;
}

#[tokio::test]
async fn a_background_task_keeps_the_plugins_it_started_with_across_reloads() {
    plugins_run_while_held(|state| state.runtime.load().hold_plugins()).await;
}

/// A call hands its last records to tasks that hold only the plugins.
#[tokio::test]
async fn an_audit_record_written_after_its_call_reaches_the_old_sink() {
    let state = running().await;
    let plugins = state.runtime.load().plugin_registry_arc();
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("the reload");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let sinks = state.reloads().probe.sinks();
    assert!(!sinks[0].is_shut_down());

    let event = mcpg_plugin_host::audit_events::lifecycle_event(
        "test.after_the_call",
        mcpg_plugin_protocol::audit::AuditOutcome::Success,
        serde_json::Value::Null,
    );
    let _ = plugins.emit_audit_event(&event).await;
    drop(plugins);
    tokio::time::timeout(LIMIT, state.reloads().idle())
        .await
        .expect("the old plugins stop");
    assert_eq!(sinks[0].written(), [event.event_id], "the record is lost");
}

#[tokio::test]
async fn a_call_that_does_not_end_keeps_the_old_plugins_up_to_the_shutdown_timeout() {
    let state = running().await;
    let call = state.runtime.load_full();
    let config = format!("{QUIET}\ngateway: {{ server: {{ shutdown_timeout_ms: 20000 }} }}");
    reload_config_from_yaml(&state, &config)
        .await
        .expect("the reload");

    let sinks = state.reloads().probe.sinks();
    later(Duration::from_secs(10)).await;
    assert!(!sinks[0].is_shut_down(), "stopped before the limit");
    later(Duration::from_secs(15)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !sinks[0].is_shut_down() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the plugins stop at the limit");
    drop(call);
}

#[tokio::test]
async fn a_gateway_that_stops_does_not_wait_for_a_call_that_does_not_end() {
    let state = running().await;
    let call = state.runtime.load_full();
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("the reload");
    let sinks = state.reloads().probe.sinks();
    assert!(!sinks[0].is_shut_down());

    state.reloads().close();
    tokio::time::timeout(Duration::from_secs(5), state.reloads().idle())
        .await
        .expect("the stop waits for the call");
    assert!(sinks[0].is_shut_down(), "the old plugins keep running");
    drop(call);
}

/// The bus of a [`Fleet`]. As with a coordinator plugin, a subscription keeps
/// the coordinator alive and ends only when it is dropped. The in-memory bus is
/// kinder: its subscriptions end with it, which hides a task that waits only
/// for the next message.
#[derive(Debug)]
struct FleetBus {
    inner: Arc<dyn mcpg_cluster_api::PubSub>,
    alive: Arc<()>,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_cluster_api::PubSub for FleetBus {
    async fn publish(
        &self,
        topic: &str,
        payload: bytes::Bytes,
    ) -> Result<(), mcpg_cluster_api::ClusterError> {
        self.inner.publish(topic, payload).await
    }

    async fn subscribe(
        &self,
        pattern: &str,
        queue_group: Option<&str>,
    ) -> Result<mcpg_cluster_api::Subscription, mcpg_cluster_api::ClusterError> {
        use futures::StreamExt as _;

        let held = (Arc::clone(&self.inner), Arc::clone(&self.alive));
        let messages = self.inner.subscribe(pattern, queue_group).await?;
        Ok(Box::pin(messages.map(move |message| {
            let _held = &held;
            message
        })))
    }
}

/// The store of a [`Fleet`]. As with a coordinator plugin, whoever holds it
/// keeps the coordinator alive.
#[derive(Debug)]
struct FleetStore {
    inner: Arc<dyn mcpg_cluster_api::KeyValueStore>,
    _alive: Arc<()>,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_cluster_api::KeyValueStore for FleetStore {
    async fn get(
        &self,
        key: &str,
    ) -> Result<Option<mcpg_cluster_api::Entry>, mcpg_cluster_api::ClusterError> {
        self.inner.get(key).await
    }

    async fn put(
        &self,
        key: &str,
        value: bytes::Bytes,
        ttl: Option<Duration>,
    ) -> Result<(), mcpg_cluster_api::ClusterError> {
        self.inner.put(key, value, ttl).await
    }

    async fn put_if_absent(
        &self,
        key: &str,
        value: bytes::Bytes,
        ttl: Option<Duration>,
    ) -> Result<bool, mcpg_cluster_api::ClusterError> {
        self.inner.put_if_absent(key, value, ttl).await
    }

    async fn delete(&self, key: &str) -> Result<bool, mcpg_cluster_api::ClusterError> {
        self.inner.delete(key).await
    }

    async fn list_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<mcpg_cluster_api::KvPage, mcpg_cluster_api::ClusterError> {
        self.inner.list_page(prefix, cursor, limit).await
    }

    async fn expire(
        &self,
        key: &str,
        ttl: Option<Duration>,
    ) -> Result<bool, mcpg_cluster_api::ClusterError> {
        self.inner.expire(key, ttl).await
    }

    async fn incr(
        &self,
        key: &str,
        delta: i64,
        ttl: Option<Duration>,
    ) -> Result<i64, mcpg_cluster_api::ClusterError> {
        self.inner.incr(key, delta, ttl).await
    }
}

/// A lease on a [`Fleet`]. As with a coordinator plugin, whoever holds it
/// keeps the coordinator alive.
struct FleetLease {
    inner: mcpg_cluster_api::BoxActiveLease,
    _alive: Arc<()>,
    _held: Option<Arc<()>>,
    /// The coordinator does not answer when the lease is given back.
    silent: bool,
}

#[mcpg_plugin_protocol::async_trait]
impl mcpg_cluster_api::ActiveLease for FleetLease {
    fn fencing_token(&self) -> u64 {
        self.inner.fencing_token()
    }

    fn expires_at(&self) -> String {
        self.inner.expires_at()
    }

    async fn renew(&self) -> Result<(), mcpg_cluster_api::ClusterError> {
        self.inner.renew().await
    }

    async fn release(&self) -> Result<(), mcpg_cluster_api::ClusterError> {
        if self.silent {
            std::future::pending::<()>().await;
        }
        self.inner.release().await
    }
}

/// A coordinator with a generated node id. Its stream of members does not end
/// and, as with a coordinator plugin, keeps it alive.
struct Fleet {
    inner: Arc<crate::builtins::cluster_single_node::SingleNodeClusterBackend>,
    manifest: mcpg_plugin_protocol::PluginManifest,
    alive: Arc<()>,
    /// Shared by the leaderships it gave to the registry sync.
    leads: Arc<()>,
    /// It does not answer when a lease is given back.
    silent: bool,
}

/// `config` with the coordinator that the probe of the gateway makes.
fn clustered(config: &str) -> String {
    const KEY: &str = "MCPG_TEST_FLEET_STATE_KEY";
    static SET: std::sync::Once = std::sync::Once::new();
    // SAFETY: no other test reads or writes this variable.
    SET.call_once(|| unsafe {
        std::env::set_var(KEY, "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=");
    });
    format!("{config}\ncluster: {{ kind: test, state_encryption_key_env: {KEY} }}")
}

/// The coordinators the reloads built, in order, while they are alive.
static FLEETS: std::sync::Mutex<Vec<std::sync::Weak<()>>> = std::sync::Mutex::new(Vec::new());

/// The coordinators of the test about the lead, with the leaderships each
/// gave.
static LED: std::sync::Mutex<Vec<(std::sync::Weak<()>, std::sync::Weak<()>)>> =
    std::sync::Mutex::new(Vec::new());

/// The leaderships of the coordinators after a silent one.
static AFTER_SILENCE: std::sync::Mutex<Vec<std::sync::Weak<()>>> =
    std::sync::Mutex::new(Vec::new());

/// The coordinators of the test about a client that reads nothing.
static SILENT_CLIENT: std::sync::Mutex<Vec<std::sync::Weak<()>>> =
    std::sync::Mutex::new(Vec::new());

impl Fleet {
    fn new() -> Self {
        let inner = crate::builtins::cluster_single_node::SingleNodeClusterBackend::new();
        let mut manifest = inner.manifest().clone();
        manifest.id = "dev.mcpg.cluster.test".to_owned();
        Self {
            inner,
            manifest,
            alive: Arc::new(()),
            leads: Arc::new(()),
            silent: false,
        }
    }

    fn counted() -> Arc<dyn ClusterBackend> {
        let fleet = Self::new();
        FLEETS.lock().unwrap().push(Arc::downgrade(&fleet.alive));
        Arc::new(fleet)
    }

    /// A connection to the one cluster of the test: as with a
    /// coordinator plugin, what one publishes the others hear.
    fn connected() -> Arc<dyn ClusterBackend> {
        Arc::new(Self::in_the_shared_cluster())
    }

    fn in_the_shared_cluster() -> Self {
        // Each test has its own thread, and with it its own cluster.
        thread_local! {
            static CLUSTER: Arc<crate::builtins::cluster_single_node::SingleNodeClusterBackend> =
                crate::builtins::cluster_single_node::SingleNodeClusterBackend::new();
        }
        Self {
            inner: CLUSTER.with(Arc::clone),
            ..Self::new()
        }
    }

    /// The first one does not answer when it gets a lease back.
    fn first_silent() -> Arc<dyn ClusterBackend> {
        static MADE: AtomicUsize = AtomicUsize::new(0);
        let fleet = Self {
            silent: MADE.fetch_add(1, Ordering::SeqCst) == 0,
            ..Self::new()
        };
        AFTER_SILENCE
            .lock()
            .unwrap()
            .push(Arc::downgrade(&fleet.leads));
        Arc::new(fleet)
    }

    fn beside_a_silent_client() -> Arc<dyn ClusterBackend> {
        let fleet = Self::in_the_shared_cluster();
        SILENT_CLIENT
            .lock()
            .unwrap()
            .push(Arc::downgrade(&fleet.alive));
        Arc::new(fleet)
    }

    fn led() -> Arc<dyn ClusterBackend> {
        let fleet = Self::new();
        LED.lock()
            .unwrap()
            .push((Arc::downgrade(&fleet.alive), Arc::downgrade(&fleet.leads)));
        Arc::new(fleet)
    }
}

#[mcpg_plugin_protocol::async_trait]
impl ClusterBackend for Fleet {
    fn manifest(&self) -> &mcpg_plugin_protocol::PluginManifest {
        &self.manifest
    }

    fn key_value_store(&self) -> Option<Arc<dyn mcpg_cluster_api::KeyValueStore>> {
        Some(Arc::new(FleetStore {
            inner: self.inner.key_value_store()?,
            _alive: Arc::clone(&self.alive),
        }))
    }

    fn pub_sub(&self) -> Option<Arc<dyn mcpg_cluster_api::PubSub>> {
        Some(Arc::new(FleetBus {
            inner: self.inner.pub_sub()?,
            alive: Arc::clone(&self.alive),
        }))
    }

    async fn node_info(&self) -> mcpg_cluster_api::ClusterNodeInfo {
        self.inner.node_info().await
    }

    async fn list_peers(&self) -> Vec<mcpg_cluster_api::ClusterPeer> {
        self.inner.list_peers().await
    }

    async fn watch_peers(&self) -> mcpg_cluster_api::BoxPeerEventStream {
        use futures::StreamExt as _;

        let alive = Arc::clone(&self.alive);
        let own_node = self.inner.node_info().await.node_id;
        let left = [own_node, "node-b".to_owned()]
            .map(|node_id| mcpg_cluster_api::PeerEvent::Left { node_id });
        Box::pin(
            futures::stream::iter(left)
                .chain(futures::stream::pending())
                .map(move |event| {
                    let _alive = &alive;
                    event
                }),
        )
    }

    async fn acquire_leadership(
        &self,
        role: &str,
        lease_ttl: Duration,
    ) -> Result<mcpg_cluster_api::BoxActiveLease, mcpg_cluster_api::ClusterError> {
        Ok(Box::new(FleetLease {
            inner: self.inner.acquire_leadership(role, lease_ttl).await?,
            _alive: Arc::clone(&self.alive),
            _held: (role == "gateway.registry_sync").then(|| Arc::clone(&self.leads)),
            silent: self.silent,
        }))
    }

    async fn acquire_lock(
        &self,
        key: &str,
        lease_ttl: Duration,
    ) -> Result<mcpg_cluster_api::BoxActiveLease, mcpg_cluster_api::ClusterError> {
        self.inner.acquire_lock(key, lease_ttl).await
    }

    async fn publish(
        &self,
        topic: &str,
        routing_key: Option<&str>,
        payload: bytes::Bytes,
    ) -> Result<(), mcpg_cluster_api::ClusterError> {
        self.inner.publish(topic, routing_key, payload).await
    }

    async fn subscribe(
        &self,
        topic: &str,
        group: Option<&str>,
        routing_key: Option<&str>,
    ) -> Result<mcpg_cluster_api::BoxPublishedMessageStream, mcpg_cluster_api::ClusterError> {
        self.inner.subscribe(topic, group, routing_key).await
    }
}

#[tokio::test]
async fn each_reload_with_a_coordinator_frees_the_plugins_and_the_coordinator_it_replaces() {
    let config = clustered(QUIET);
    let state = running().await;
    assert!(
        state
            .reloads()
            .probe
            .coordinator
            .set(Fleet::counted)
            .is_ok()
    );

    let mut registries = Vec::new();
    for _ in 0..4 {
        reload_config_from_yaml(&state, &config)
            .await
            .expect("the reload");
        registries.push(Arc::downgrade(&state.runtime.load().plugin_registry_arc()));
        // Let the tasks of the runtime take what they hold.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let serving = registries.pop().expect("four reloads");
    let fleets = FLEETS.lock().unwrap().clone();
    let (serving_fleet, replaced_fleets) = fleets.split_last().expect("four coordinators");
    let kept = || {
        (
            registries.iter().filter(|w| w.strong_count() > 0).count(),
            replaced_fleets
                .iter()
                .filter(|w| w.strong_count() > 0)
                .count(),
        )
    };
    let freed = tokio::time::timeout(LIMIT, async {
        while kept() != (0, 0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        freed.is_ok(),
        "(registries, coordinators) kept: {:?}",
        kept()
    );
    assert!(serving.strong_count() > 0, "the serving plugins are gone");
    assert!(
        serving_fleet.strong_count() > 1,
        "nothing listens to the members of the serving coordinator"
    );
}

#[tokio::test]
async fn the_registry_sync_leads_on_the_coordinator_in_use_and_only_that_one_lives() {
    /// The next tick comes long after a reload: it does not free anything.
    const TICK: Duration = Duration::from_secs(2);

    let config = clustered(QUIET);
    // Fails after the runtime of the new config is built.
    let broken = clustered(&format!(
        "{QUIET}\nmcp: {{ skills: {{ sources: [{{ path: /no/such/skills }}] }} }}"
    ));
    let state = running().await;
    assert!(state.reloads().probe.coordinator.set(Fleet::led).is_ok());
    reload_config_from_yaml(&state, &config)
        .await
        .expect("the first reload");
    let sync = tokio::spawn(
        crate::runtime::registry_sync::RegistrySyncer::new(state.clone()).run(Duration::ZERO, TICK),
    );

    for generation in 0..3 {
        let (alive, leads) = LED.lock().unwrap().last().unwrap().clone();
        // The coordinator itself holds one.
        let led = async {
            while leads.strong_count() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(LIMIT, led)
            .await
            .unwrap_or_else(|_| panic!("nothing leads on coordinator {generation}"));

        let outcome = reload_config_from_yaml(&state, &broken).await;
        let failure = format!("{:#}", outcome.expect_err("the config is not valid"));
        assert!(failure.contains("/no/such/skills"), "{failure}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(leads.strong_count(), 2, "a failed reload took the lead");

        reload_config_from_yaml(&state, &config)
            .await
            .expect("the reload");
        let freed = async {
            while alive.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(TICK / 2, freed)
            .await
            .unwrap_or_else(|_| panic!("the replaced coordinator {generation} is kept"));
    }

    let fleets = LED.lock().unwrap().clone();
    let alive: Vec<bool> = fleets.iter().map(|(w, _)| w.strong_count() > 0).collect();
    assert_eq!(
        alive,
        [false, false, false, false, false, false, true],
        "only the coordinator of the last good reload lives"
    );
    sync.abort();
}

#[tokio::test]
async fn the_registry_sync_leads_again_after_a_coordinator_that_does_not_answer() {
    const TICK: Duration = Duration::from_millis(100);

    let config = clustered(QUIET);
    let state = running().await;
    let coordinator = &state.reloads().probe.coordinator;
    assert!(coordinator.set(Fleet::first_silent).is_ok());
    reload_config_from_yaml(&state, &config)
        .await
        .expect("the first reload");
    let sync = tokio::spawn(
        crate::runtime::registry_sync::RegistrySyncer::new(state.clone()).run(Duration::ZERO, TICK),
    );

    for generation in 0..2 {
        let leads = AFTER_SILENCE.lock().unwrap().last().unwrap().clone();
        let led = async {
            while leads.strong_count() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(LIMIT, led)
            .await
            .unwrap_or_else(|_| panic!("nothing leads on coordinator {generation}"));
        if generation == 0 {
            reload_config_from_yaml(&state, &config)
                .await
                .expect("the reload");
        }
    }
    sync.abort();
}

#[tokio::test]
async fn the_audit_log_names_the_other_members_and_not_this_node() {
    use mcpg_plugin_protocol::audit::AuditSink as _;

    let probe = super::reload_gate::probe::ReloadProbe::default();
    probe.watching.store(true, Ordering::SeqCst);
    let mut registry = mcpg_plugin_host::PluginRegistry::new();
    registry
        .register_cluster_backend(
            Arc::new(Fleet::new()),
            mcpg_plugin_protocol::PluginTier::Native,
        )
        .expect("register the coordinator");
    probe.watch(&mut registry, false);
    let registry = Arc::new(registry);
    let sink = probe.sinks().remove(0);

    let task = super::audit_cluster_members(&registry).expect("a coordinator is registered");
    tokio::time::timeout(LIMIT, async {
        while sink.written().is_empty() {
            sink.shutdown().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the other member is recorded");
    // This node left first, so its record would be there by now.
    assert_eq!(sink.written().len(), 1);
    task.abort();
}

/// Serve `backend` at an address of this host.
async fn serve(backend: axum::Router) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the backend");
    let addr = listener.local_addr().expect("its address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, backend).await;
    });
    addr
}

/// A config with a tool for each name, at the backend beside it.
fn with_tools(tools: &[(&str, std::net::SocketAddr)]) -> String {
    let tools: String = tools
        .iter()
        .map(|(name, addr)| {
            format!(
                r#"
      - name: {name}
        description: Answers.
        governance: {{ minimum_trust: unauthenticated }}
        backend: {{ kind: http, url: "http://{addr}/", method: get }}"#
            )
        })
        .collect();
    format!(
        r#"
{QUIET}
gateway: {{ server: {{ health_check: {{ interval_ms: 20 }}, allow_private_backends: true }} }}
mcp:
  capabilities:
    tools:{tools}
"#
    )
}

async fn booted(config: &str) -> AppState {
    super::build_from_config(
        AppConfig::load_from_yaml_str(config).expect("the config loads"),
        Vec::new(),
    )
    .await
    .expect("the gateway boots")
}

/// What `/health?detail=bindings` answers for the bindings.
async fn binding_health(state: &AppState) -> serde_json::Value {
    use tower::ServiceExt as _;

    let request = axum::http::Request::get("/health?detail=bindings")
        .body(axum::body::Body::empty())
        .expect("the request");
    let response = crate::transports::http::router(state.clone(), "/health", "/mcp")
        .oneshot(request)
        .await
        .expect("the answer");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("its body");
    let mut body: serde_json::Value = serde_json::from_slice(&body).expect("is JSON");
    body["bindings"].take()
}

/// Wait until the bindings of the health answer are `names`, all healthy.
async fn until_healthy(state: &AppState, names: &[&str]) {
    let mut last = serde_json::Value::Null;
    let healthy = tokio::time::timeout(LIMIT, async {
        loop {
            last = binding_health(state).await;
            let bindings = last.as_object().expect("the bindings");
            if bindings.keys().eq(names) && bindings.values().all(|b| b["status"] == "healthy") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(healthy.is_ok(), "not {names:?}, all healthy: {last}");
}

/// A backend that is up, and the number of its requests.
async fn counting() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let addr = serve(axum::Router::new().fallback({
        let requests = requests.clone();
        move || async move {
            requests.fetch_add(1, Ordering::SeqCst);
            "up"
        }
    }))
    .await;
    (addr, requests)
}

/// Reload `state`, which serves `in_both` and `in_the_old`, to a config with
/// `in_both` and `in_the_new`: the checks follow, and the old plugins go.
async fn the_health_checks_follow(
    state: AppState,
    (kept, kept_checks): (std::net::SocketAddr, Arc<AtomicUsize>),
    removed_checks: Arc<AtomicUsize>,
    config: impl Fn(&str) -> String,
) {
    let replaced = Arc::downgrade(&state.runtime.load().plugin_registry_arc());
    let prober = crate::runtime::backend_health::spawn_prober(state.clone());
    until_healthy(&state, &["in_both", "in_the_old"]).await;

    let next = config(&with_tools(&[("in_both", kept), ("in_the_new", kept)]));
    reload_config_from_yaml(&state, &next)
        .await
        .expect("the reload");
    until_healthy(&state, &["in_both", "in_the_new"]).await;

    // The rounds run one after the other, so none of the old bindings is left.
    let removed = removed_checks.load(Ordering::SeqCst);
    let later = kept_checks.load(Ordering::SeqCst) + 6;
    tokio::time::timeout(LIMIT, async {
        while kept_checks.load(Ordering::SeqCst) < later || replaced.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the checks go on and the old plugins are freed");
    assert_eq!(
        removed_checks.load(Ordering::SeqCst),
        removed,
        "a backend that is not in the config any more is checked"
    );
    prober.abort();
}

#[tokio::test]
async fn a_reload_moves_the_health_checks_to_its_bindings_and_frees_the_first_plugins() {
    let (kept, (removed, removed_checks)) = (counting().await, counting().await);
    let state = booted(&with_tools(&[("in_both", kept.0), ("in_the_old", removed)])).await;
    the_health_checks_follow(state, kept, removed_checks, str::to_owned).await;
}

#[tokio::test]
async fn a_reload_with_a_coordinator_moves_the_health_checks_too() {
    let (kept, (removed, removed_checks)) = (counting().await, counting().await);
    let state = running().await;
    let coordinator = &state.reloads().probe.coordinator;
    assert!(coordinator.set(|| Arc::new(Fleet::new())).is_ok());
    let config = with_tools(&[("in_both", kept.0), ("in_the_old", removed)]);
    reload_config_from_yaml(&state, &clustered(&config))
        .await
        .expect("the reload");
    the_health_checks_follow(state, kept, removed_checks, clustered).await;
}

#[tokio::test]
async fn a_health_check_that_a_reload_overtakes_says_nothing_about_the_new_bindings() {
    let reached = Arc::new(tokio::sync::Notify::new());
    let answer = Arc::new(tokio::sync::Notify::new());
    let slow = serve(axum::Router::new().fallback({
        let (reached, answer) = (reached.clone(), answer.clone());
        move || async move {
            reached.notify_one();
            answer.notified().await;
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        }
    }))
    .await;
    let state = booted(&with_tools(&[("in_both", slow)])).await;
    let config = crate::config::HealthCheckConfig {
        timeout_ms: LIMIT.as_millis() as u64,
        ..Default::default()
    };
    let round = tokio::spawn({
        let health = state.runtime.load().backend_health().clone();
        async move {
            health.probe_all(&config).await;
            health
        }
    });
    tokio::time::timeout(LIMIT, reached.notified())
        .await
        .expect("the check reaches the old backend");

    let new = serve(axum::Router::new().fallback(|| async { "up" })).await;
    reload_config_from_yaml(&state, &with_tools(&[("in_both", new)]))
        .await
        .expect("the reload");
    answer.notify_one();
    let old = tokio::time::timeout(LIMIT, round)
        .await
        .expect("the check ends")
        .expect("and does not panic");

    assert_eq!(
        old.map().get("in_both").unwrap().consecutive_failures,
        1,
        "the check did not run"
    );
    assert_eq!(binding_health(&state).await["in_both"]["status"], "unknown");
}

/// `config` fails with `error`, and nothing of it stays: its plugins are shut
/// down, and the runtime, its plugins and its feature flags are as before.
async fn fails_and_cleans_up(config: &str, error: &str) {
    let state = running().await;
    let before = state.runtime.load_full();

    let config = format!("{config}\nfeature_flags: {{ allow_header_passthrough: true }}");
    let outcome = reload_config_from_yaml(&state, &config).await;

    let failure = format!("{:#}", outcome.expect_err("the config is not valid"));
    assert!(failure.contains(error), "another error: {failure}");
    assert!(Arc::ptr_eq(&before, &state.runtime.load_full()));
    assert!(!crate::runtime::feature_flags::allow_header_passthrough());
    let sinks = state.reloads().probe.sinks();
    assert_eq!(sinks.len(), 2, "the reload failed before it built plugins");
    assert!(
        sinks[1].is_shut_down(),
        "the plugins the failed reload built keep running"
    );
    assert!(!sinks[0].is_shut_down(), "the serving plugins were stopped");
}

#[tokio::test]
async fn a_reload_that_fails_while_it_loads_plugins_cleans_up() {
    fails_and_cleans_up(
        "storage: { providers: [{ id: files, kind: absent }] }",
        "unknown kind 'absent'",
    )
    .await;
}

#[tokio::test]
async fn a_reload_that_fails_before_its_runtime_is_built_cleans_up() {
    fails_and_cleans_up(
        "cluster: { state_encryption_key_env: MCPG_TEST_NO_SUCH_KEY }",
        "MCPG_TEST_NO_SUCH_KEY",
    )
    .await;
}

#[tokio::test]
async fn a_reload_whose_policy_does_not_compile_cleans_up() {
    fails_and_cleans_up(
        "governance: { policy: { tool_access: { cel_allow_if: \"((\" } } }",
        "cel_allow_if",
    )
    .await;
}

#[tokio::test]
async fn a_reload_that_fails_after_its_runtime_is_built_cleans_up() {
    fails_and_cleans_up(
        "mcp: { skills: { sources: [{ path: /no/such/skills }] } }",
        "/no/such/skills",
    )
    .await;
}

/// Without an audit file: its writer is a thread, and the paused clock does
/// not wait for a thread.
const WATCHED: &str = "
observability: { logs: { enabled: false } }
governance: { audit: { enabled: false } }
gateway: { config_watch: { enabled: true, poll_interval_ms: 1000 } }
";
const WRONG: &str = "gateway: { server: { mcp_path: no-slash } }";

/// A watched config file and its gateway, on a clock that runs only while
/// nothing works.
async fn watched() -> (tempfile::TempDir, std::path::PathBuf, AppState) {
    let dir = tempfile::tempdir().expect("a folder");
    let file = dir.path().join("mcpg.yaml");
    std::fs::write(&file, WATCHED).expect("write the config");
    let config = AppConfig::load_from_yaml_str(WATCHED).expect("the config loads");
    let state = super::build_from_config(config, vec![file.clone()])
        .await
        .expect("the gateway boots");
    super::config_watch::spawn(state.clone()).expect("the watcher runs");
    tokio::time::pause();
    // Between two polls from here on.
    tokio::time::sleep(Duration::from_millis(500)).await;
    (dir, file, state)
}

async fn polls(count: u64) {
    tokio::time::sleep(Duration::from_secs(count)).await;
}

#[tokio::test]
async fn a_wrong_file_is_tried_at_growing_distances_and_a_repair_at_the_next_poll() {
    let (_dir, file, state) = watched().await;
    let before = state.runtime.load_full();

    std::fs::write(&file, WRONG).expect("write the config");
    let mut failures = Vec::new();
    for _ in 0..16 {
        polls(1).await;
        failures.push(state.reloads().failures());
    }
    assert_eq!(failures, [1, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5]);
    assert!(Arc::ptr_eq(&before, &state.runtime.load_full()));

    std::fs::write(&file, format!("{WATCHED}mcp: {{ list_page_size: 7 }}\n"))
        .expect("write the config");
    polls(1).await;
    assert_eq!(state.runtime.load().list_page_size(), 7);
    assert_eq!(state.reloads().failures(), 0);
}

#[tokio::test]
async fn the_old_content_put_back_ends_the_failure() {
    let (_dir, file, state) = watched().await;

    std::fs::write(&file, WRONG).expect("write the config");
    polls(3).await;
    assert_eq!(state.reloads().failures(), 2);

    std::fs::write(&file, WATCHED).expect("write the config");
    polls(1).await;
    assert_eq!(state.reloads().failures(), 0);
    let after = state.runtime.load_full();
    polls(20).await;
    assert!(
        Arc::ptr_eq(&after, &state.runtime.load_full()),
        "an unchanged file was reloaded"
    );
}

#[tokio::test]
async fn the_admin_api_answers_503_to_a_reload_while_the_gateway_stops() {
    use tower::ServiceExt;

    let state = running().await;
    let router = crate::admin::admin_router(crate::admin::AdminService::new(
        state.session_store.clone(),
        state.runtime.clone(),
        crate::config::AdminConfig {
            enabled: true,
            bind_address: "127.0.0.1:0".to_owned(),
            base_path: "/admin/v1".to_owned(),
            auth: crate::config::AdminAuthConfig::Disabled,
            disclosure: crate::config::DisclosureLevel::Summary,
        },
        crate::config::AuditOnFailure::FailOpen,
        state.clone(),
    ));
    state.reloads().close();

    let response = router
        .oneshot(
            axum::http::Request::post("/admin/v1/config:reload")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], GatewayStopping.to_string());
}

/// A client with an open `subscriptions/listen` stream.
struct Listening {
    frames: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
}

impl Listening {
    /// Listen for changes of the tools and, with `resource`, of the document.
    async fn open(state: &AppState, resource: bool) -> Self {
        Self::read(Self::unread(state, resource).await).await
    }

    /// The same stream, of which the client reads nothing.
    async fn unread(state: &AppState, resource: bool) -> axum::response::Response {
        use tower::ServiceExt as _;

        let mut notifications = serde_json::json!({ "toolsListChanged": true });
        if resource {
            notifications["resourceSubscriptions"] = serde_json::json!([DOCUMENT]);
        }
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "subscriptions/listen",
            "params": {
                "notifications": notifications,
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": crate::protocol::SUPPORTED_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            },
        });
        let request = axum::http::Request::post("/mcp")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header(
                "mcp-protocol-version",
                crate::protocol::SUPPORTED_PROTOCOL_VERSION,
            )
            .header("mcp-method", "subscriptions/listen")
            .body(axum::body::Body::from(body.to_string()))
            .expect("the request");
        let response = crate::transports::http::router(state.clone(), "/health", "/mcp")
            .oneshot(request)
            .await
            .expect("the answer");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        response
    }

    async fn read(response: axum::response::Response) -> Self {
        use futures::StreamExt as _;

        let frames = Arc::new(std::sync::Mutex::new(Vec::new()));
        let read = Arc::clone(&frames);
        let mut chunks = response.into_body().into_data_stream();
        tokio::spawn(async move {
            let mut text = String::new();
            while let Some(Ok(chunk)) = chunks.next().await {
                text.push_str(std::str::from_utf8(&chunk).expect("is text"));
                while let Some(end) = text.find('\n') {
                    let line: String = text.drain(..=end).collect();
                    if let Some(data) = line.strip_prefix("data:") {
                        let frame = serde_json::from_str(data.trim()).expect("is JSON");
                        read.lock().unwrap().push(frame);
                    }
                }
            }
        });
        let listening = Self { frames };
        let opened = async {
            while listening.heard().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(LIMIT, opened)
            .await
            .expect("the acknowledgement");
        listening
    }

    /// The last part of each method it got, or `end` for the result.
    fn heard(&self) -> Vec<String> {
        let frames = self.frames.lock().unwrap();
        let name = |frame: &serde_json::Value| match frame["method"].as_str() {
            Some(method) => method.trim_start_matches("notifications/").to_owned(),
            None if frame.get("result").is_some() => "end".to_owned(),
            None => frame.to_string(),
        };
        frames.iter().map(name).collect()
    }

    /// Whether the acknowledgement names the document.
    fn hears_the_document(&self) -> bool {
        let frames = self.frames.lock().unwrap();
        let established = &frames[0]["params"]["notifications"]["resourceSubscriptions"];
        established.as_array().is_some_and(|uris| !uris.is_empty())
    }

    /// Wait until it got the acknowledgement and `expected`, and no more.
    async fn hears(&self, what: &str, expected: &[&str]) {
        let mut all = vec![ACKNOWLEDGED];
        all.extend(expected);
        let _ = tokio::time::timeout(LIMIT, async {
            while self.heard().len() < all.len() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        // A message that comes twice comes soon.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(self.heard(), all, "{what}");
    }
}

const DOCUMENT: &str = "test://document";
const ACKNOWLEDGED: &str = "subscriptions/acknowledged";
const TOOLS: &str = "tools/list_changed";
const UPDATED: &str = "resources/updated";
const END: &str = "end";

/// A config with one tool, and a document for callers of `trust`.
fn with_document(tool: &str, trust: &str) -> String {
    let nowhere = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
    let tools = with_tools(&[(tool, nowhere)]);
    format!(
        r#"{tools}    resources:
      - name: document
        description: Changes.
        uri: "{DOCUMENT}"
        governance: {{ minimum_trust: {trust} }}
        backend: {{ kind: http, url: "http://{nowhere}/", method: get }}
"#
    )
}

/// `config` with a mistake that shows after its runtime is built.
fn broken(config: &str) -> String {
    format!("{config}  skills: {{ sources: [{{ path: /no/such/skills }}] }}\n")
}

async fn reloaded(state: &AppState, config: &str) {
    reload_config_from_yaml(state, config)
        .await
        .expect("the reload");
}

/// Longer than a stream that a reload ends stays open.
const PAST_THE_END: Duration = Duration::from_millis(1200);

async fn not_reloaded(state: &AppState, config: &str) {
    let outcome = reload_config_from_yaml(state, config).await;
    let failure = format!("{:#}", outcome.expect_err("the config is not valid"));
    assert!(failure.contains("/no/such/skills"), "{failure}");
    tokio::time::sleep(PAST_THE_END).await;
}

async fn document_changes(state: &AppState) {
    let runtime = state.runtime.load_full();
    runtime.watch_engine.notify_resource_changed(DOCUMENT).await;
}

/// `config` without a coordinator, as beside [`clustered`].
fn plain(config: &str) -> String {
    config.to_owned()
}

/// A gateway with a tool `t0`, configured by `setup`.
async fn listened_to(setup: fn(&str) -> String) -> AppState {
    let first = with_document("t0", "unauthenticated");
    let state = booted(&first).await;
    let coordinator = &state.reloads().probe.coordinator;
    assert!(coordinator.set(Fleet::connected).is_ok());
    reloaded(&state, &setup(&first)).await;
    state
}

async fn a_listen_stream_hears_the_tools_of_each_reload(setup: fn(&str) -> String) {
    let state = listened_to(setup).await;
    let config = |tool| setup(&with_document(tool, "unauthenticated"));

    let before = Listening::open(&state, false).await;
    reloaded(&state, &config("t1")).await;
    before.hears("the first change", &[TOOLS]).await;
    let between = Listening::open(&state, false).await;
    let mistake = broken(&with_document("t2", "unauthenticated"));
    not_reloaded(&state, &setup(&mistake)).await;
    before.hears("nothing of a failed reload", &[TOOLS]).await;
    reloaded(&state, &config("t3")).await;
    tokio::time::sleep(PAST_THE_END).await;

    before.hears("both changes", &[TOOLS, TOOLS]).await;
    between
        .hears("the change after its opening", &[TOOLS])
        .await;
}

#[tokio::test]
async fn a_listen_stream_goes_on_over_a_reload() {
    a_listen_stream_hears_the_tools_of_each_reload(plain).await;
}

#[tokio::test]
async fn a_listen_stream_goes_on_over_a_reload_with_a_coordinator() {
    a_listen_stream_hears_the_tools_of_each_reload(clustered).await;
}

async fn a_reload_ends_a_listen_stream_with_a_resource(setup: fn(&str) -> String) {
    let state = listened_to(setup).await;
    let config = |tool, trust| setup(&with_document(tool, trust));

    let first = Listening::open(&state, true).await;
    document_changes(&state).await;
    first.hears("a change of the document", &[UPDATED]).await;
    let mistake = broken(&with_document("t1", "unauthenticated"));
    not_reloaded(&state, &setup(&mistake)).await;
    document_changes(&state).await;
    first
        .hears("a failed reload ends nothing", &[UPDATED, UPDATED])
        .await;
    reloaded(&state, &config("t2", "unauthenticated")).await;
    first
        .hears("the tools, then the end", &[UPDATED, UPDATED, TOOLS, END])
        .await;

    let again = Listening::open(&state, true).await;
    assert!(again.hears_the_document());
    document_changes(&state).await;
    again.hears("a change after the reload", &[UPDATED]).await;

    reloaded(&state, &config("t2", "verified")).await;
    again.hears("the end", &[UPDATED, END]).await;
    let refused = Listening::open(&state, true).await;
    assert!(
        !refused.hears_the_document(),
        "the new config does not let this client read the document"
    );
    document_changes(&state).await;
    refused.hears("nothing of the document", &[]).await;
}

#[tokio::test]
async fn a_reload_ends_a_listen_stream_that_waits_for_a_resource() {
    a_reload_ends_a_listen_stream_with_a_resource(plain).await;
}

#[tokio::test]
async fn a_reload_with_a_coordinator_ends_a_listen_stream_that_waits_for_a_resource() {
    a_reload_ends_a_listen_stream_with_a_resource(clustered).await;
}

#[tokio::test]
async fn a_listen_stream_ends_when_the_reload_changes_the_bus() {
    let state = listened_to(plain).await;
    let config = with_document("t0", "unauthenticated");
    let own_bus =
        format!("{config}  configurations: {{ delivery: {{ bus: {{ kind: memory }} }} }}\n");

    for (what, next) in [
        ("a coordinator comes", clustered(&config)),
        ("the coordinator goes", config.clone()),
        ("a bus of its own comes", own_bus.clone()),
        ("a bus of its own is new", own_bus),
        ("the bus of its own goes", config),
    ] {
        let listening = Listening::open(&state, false).await;
        reloaded(&state, &next).await;
        listening.hears(what, &[END]).await;
    }
}

#[tokio::test]
async fn a_client_that_reads_nothing_does_not_keep_the_coordinator_a_reload_replaces() {
    let config = |tool| clustered(&with_document(tool, "unauthenticated"));
    let state = booted(&with_document("t0", "unauthenticated")).await;
    let coordinator = &state.reloads().probe.coordinator;
    assert!(coordinator.set(Fleet::beside_a_silent_client).is_ok());
    reloaded(&state, &config("t0")).await;
    let unread = Listening::unread(&state, true).await;
    let replaced = SILENT_CLIENT.lock().unwrap()[0].clone();

    reloaded(&state, &config("t1")).await;
    let freed = async {
        while replaced.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(LIMIT, freed)
        .await
        .expect("the coordinator goes while the connection is open");

    Listening::read(unread)
        .await
        .hears("what waited for the client", &[TOOLS, END])
        .await;
}

#[tokio::test]
async fn a_reload_does_not_wait_for_the_listen_streams_it_ends() {
    let state = listened_to(plain).await;
    let mut streams = Vec::new();
    for _ in 0..200 {
        streams.push(Listening::open(&state, true).await);
    }

    reloaded(&state, &with_document("t1", "unauthenticated")).await;

    let ended = |stream: &&Listening| stream.heard().last().is_some_and(|last| last == END);
    assert_eq!(streams.iter().filter(ended).count(), 0);
    let all = async {
        while streams.iter().filter(ended).count() < streams.len() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(LIMIT, all)
        .await
        .expect("every stream ends");
    for stream in &streams {
        assert_eq!(stream.heard(), [ACKNOWLEDGED, TOOLS, END]);
    }
}

#[tokio::test(start_paused = true)]
async fn many_calls_make_one_run_at_a_time_and_one_that_starts_after_them() {
    let once = super::reload::OneAtATime::new();
    let (runs, at_once) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let work = || async {
        assert_eq!(at_once.fetch_add(1, Ordering::SeqCst), 0, "two at once");
        tokio::time::sleep(Duration::from_secs(1)).await;
        at_once.fetch_sub(1, Ordering::SeqCst);
        runs.fetch_add(1, Ordering::SeqCst);
    };
    let later = || async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        futures::future::join_all((0..10).map(|_| once.run(work))).await;
    };

    tokio::join!(once.run(work), later());
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    once.run(work).await;
    assert_eq!(runs.load(Ordering::SeqCst), 3);
}
