//! The gate every reload passes, whatever triggers it: a signal, the admin
//! API, a file watcher, the registry sync, or the control plane.
//!
//! The gateway closes it before it stops its first subsystem. A reload that
//! has not reached the swap is refused from then on, and the stop waits for
//! one that has.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, MutexGuard, OwnedRwLockReadGuard, RwLock};

use crate::runtime::GatewayRuntime;

/// A reload refused because the gateway stops. It says nothing about the
/// config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayStopping;

impl std::fmt::Display for GatewayStopping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the gateway is stopping; the reload is refused")
    }
}

impl std::error::Error for GatewayStopping {}

#[derive(Default)]
pub(crate) struct ReloadGate {
    closed: AtomicBool,
    /// Set once the stop waits for the reloads: the calls have ended.
    stop_waits: AtomicBool,
    /// Read-locked by each reload from its start until the plugins it
    /// replaced are shut down.
    running: Arc<RwLock<()>>,
    /// Held from before the first change of shared state to the end of the
    /// reload.
    swap: Mutex<()>,
    /// Failed reloads since the last good one.
    failed: AtomicU32,
    #[cfg(test)]
    pub(crate) probe: probe::ReloadProbe,
}

impl ReloadGate {
    /// Refuse every reload that has not reached the swap.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    fn check(&self) -> Result<(), GatewayStopping> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(GatewayStopping);
        }
        Ok(())
    }

    /// Start a reload. [`Self::idle`] waits until the guard is dropped.
    pub(crate) fn enter(&self) -> Result<OwnedRwLockReadGuard<()>, GatewayStopping> {
        // Only a stop takes the write lock.
        let running = Arc::clone(&self.running)
            .try_read_owned()
            .map_err(|_| GatewayStopping)?;
        self.check()?;
        Ok(running)
    }

    /// Wait for the turn to swap. A reload that gets it runs to its end.
    pub(crate) async fn enter_swap(&self) -> Result<MutexGuard<'_, ()>, GatewayStopping> {
        let turn = self.swap.lock().await;
        self.check()?;
        Ok(turn)
    }

    /// Publish how many reloads failed since the last good one: above zero,
    /// the gateway serves an older config than the one it was given.
    pub(crate) fn count(&self, outcome: &anyhow::Result<()>) {
        let failed = match outcome {
            Ok(()) => {
                self.failed.store(0, Ordering::Relaxed);
                0
            }
            Err(error) if error.is::<GatewayStopping>() => return,
            Err(_) => self.failed.fetch_add(1, Ordering::Relaxed) + 1,
        };
        metrics::gauge!("mcpg_config_reload_consecutive_failures").set(f64::from(failed));
    }

    #[cfg(test)]
    pub(crate) fn failures(&self) -> u32 {
        self.failed.load(Ordering::Relaxed)
    }

    /// Resolves when no reload runs. Close the gate and end the calls first.
    pub(crate) async fn idle(&self) {
        self.stop_waits.store(true, Ordering::SeqCst);
        let _ = self.running.write().await;
    }

    /// Wait for what still uses the `replaced` runtime, at most `limit` and
    /// not longer than the calls of a gateway that stops. Returns whether
    /// everything has ended.
    pub(crate) async fn unused(&self, replaced: &Arc<GatewayRuntime>, limit: Duration) -> bool {
        let end = tokio::time::Instant::now() + limit;
        while replaced.in_use() {
            if self.stop_waits.load(Ordering::SeqCst) || tokio::time::Instant::now() >= end {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        true
    }
}

/// What a test sees of a reload, and where it can hold one.
#[cfg(test)]
pub(crate) mod probe {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use mcpg_cluster_api::ClusterBackend;
    use mcpg_plugin_host::PluginRegistry;
    use mcpg_plugin_protocol::audit::{AuditError, AuditEvent, AuditReceipt, AuditSink};
    use mcpg_plugin_protocol::transport::Transport;
    use mcpg_plugin_protocol::{PluginManifest, PluginTier};
    use tokio::sync::Notify;

    #[derive(Default)]
    pub(crate) struct ReloadProbe {
        /// The built runtime is complete and nothing shared has changed.
        pub(crate) before_swap: Hold,
        /// The new runtime serves and the old one has not been stopped.
        pub(crate) after_swap: Hold,
        /// Whether each registry a reload builds gets a sink.
        pub(crate) watching: AtomicBool,
        /// One sink for each registry a reload built, in order.
        sinks: std::sync::Mutex<Vec<Arc<BufferedSink>>>,
        /// Makes the cluster coordinator of each registry a reload builds,
        /// where the config asks for one.
        pub(crate) coordinator: std::sync::OnceLock<fn() -> Arc<dyn ClusterBackend>>,
        /// A transport that each registry a reload builds gets.
        pub(crate) transport: std::sync::OnceLock<Arc<dyn Transport>>,
    }

    impl ReloadProbe {
        pub(crate) fn watch(&self, registry: &mut PluginRegistry, single_node: bool) {
            if let Some(coordinator) = self.coordinator.get()
                && !single_node
            {
                registry
                    .register_cluster_backend(coordinator(), PluginTier::Native)
                    .expect("register the test coordinator");
            }
            if let Some(transport) = self.transport.get() {
                registry
                    .register_transport(transport.clone(), PluginTier::Native)
                    .expect("register the test transport");
            }
            if self.watching.load(Ordering::SeqCst) {
                let sink = Arc::new(BufferedSink::new());
                registry
                    .register_audit_sink(sink.clone(), PluginTier::Native)
                    .expect("register the probe sink");
                self.sinks.lock().unwrap().push(sink);
            }
        }

        pub(crate) fn sinks(&self) -> Vec<Arc<BufferedSink>> {
            self.sinks.lock().unwrap().clone()
        }
    }

    /// A point a reload waits at when a test asks for it.
    #[derive(Default)]
    pub(crate) struct Hold {
        armed: AtomicBool,
        reached: Notify,
        go: Notify,
    }

    impl Hold {
        pub(crate) fn arm(&self) {
            self.armed.store(true, Ordering::SeqCst);
        }

        pub(crate) async fn reached(&self) {
            self.reached.notified().await;
        }

        pub(crate) fn release(&self) {
            self.go.notify_one();
        }

        pub(crate) async fn pass(&self) {
            if self.armed.swap(false, Ordering::SeqCst) {
                self.reached.notify_one();
                self.go.notified().await;
            }
        }
    }

    /// An audit sink that writes its records only when it is shut down.
    pub(crate) struct BufferedSink {
        manifest: PluginManifest,
        buffered: std::sync::Mutex<Vec<String>>,
        written: std::sync::Mutex<Vec<String>>,
        shut_down: AtomicBool,
    }

    impl BufferedSink {
        fn new() -> Self {
            Self {
                manifest: PluginManifest {
                    id: "test.reload-probe".to_owned(),
                    version: "0.1.0".to_owned(),
                    name: "test.reload-probe".to_owned(),
                    plugin_class: mcpg_plugin_protocol::PluginClass::AuditSink,
                    protocol_version: "1.0".to_owned(),
                    license: None,
                    required_capabilities: Vec::new(),
                    tags: Vec::new(),
                    provides: Vec::new(),
                    provides_schemes: Vec::new(),
                    module_path_prefix: String::new(),
                    backend_profile: None,
                },
                buffered: Default::default(),
                written: Default::default(),
                shut_down: AtomicBool::new(false),
            }
        }

        pub(crate) fn is_shut_down(&self) -> bool {
            self.shut_down.load(Ordering::SeqCst)
        }

        pub(crate) fn written(&self) -> Vec<String> {
            self.written.lock().unwrap().clone()
        }
    }

    #[mcpg_plugin_protocol::async_trait]
    impl AuditSink for BufferedSink {
        fn manifest(&self) -> &PluginManifest {
            &self.manifest
        }

        async fn emit(&self, event: &AuditEvent) -> Result<AuditReceipt, AuditError> {
            self.buffered.lock().unwrap().push(event.event_id.clone());
            Ok(AuditReceipt {
                sink_id: self.manifest.id.clone(),
                persisted_at: "2026-11-19T00:00:00Z".to_owned(),
                durable_hash: "0".repeat(64),
            })
        }

        async fn shutdown(&self) {
            let records = std::mem::take(&mut *self.buffered.lock().unwrap());
            self.written.lock().unwrap().extend(records);
            self.shut_down.store(true, Ordering::SeqCst);
        }
    }
}
