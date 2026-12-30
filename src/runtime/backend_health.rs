//! Per-binding health checking — background probing of backend health.
//!
//! A background task periodically probes each binding's backend and maintains
//! a shared `BackendHealthMap` that the `/health?detail=bindings` endpoint
//! can expose to operators.

use dashmap::DashMap;
use mcpg_plugin_protocol::manifest::HealthProbeDecl;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

use crate::config::{BackendConfig, HealthCheckConfig};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct BackendHealthStatus {
    pub status: HealthStatus,
    #[serde(skip)]
    pub last_check: Option<Instant>,
    #[serde(skip)]
    pub last_success: Option<Instant>,
    pub consecutive_failures: u32,
    pub latency_ms: Option<u64>,
}

impl Default for BackendHealthStatus {
    fn default() -> Self {
        Self {
            status: HealthStatus::Unknown,
            last_check: None,
            last_success: None,
            consecutive_failures: 0,
            latency_ms: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
    Unknown,
}

impl std::fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Healthy => write!(f, "healthy"),
            Self::Degraded => write!(f, "degraded"),
            Self::Unhealthy => write!(f, "unhealthy"),
            Self::Unknown => write!(f, "unknown"),
        }
    }
}

/// Shared binding health map, keyed by binding name.
pub type BackendHealthMap = Arc<DashMap<String, BackendHealthStatus>>;

/// Create a new empty health map, pre-populated with Unknown for each binding.
pub fn new_health_map(bindings: &[BackendConfig]) -> BackendHealthMap {
    let map = DashMap::new();
    for binding in bindings {
        map.insert(binding.name.clone(), BackendHealthStatus::default());
    }
    Arc::new(map)
}

// ---------------------------------------------------------------------------
// Prober
// ---------------------------------------------------------------------------

/// How the backend of one binding is probed.
struct BackendProbe {
    binding: String,
    probe: HealthProbeDecl,
    /// The connection URL of the backend.
    target: Option<String>,
}

/// The bindings of one runtime: how each is probed, and what the probes
/// found. A runtime has its own, so a round that a reload overtakes reports
/// to the runtime that it read the bindings from.
#[derive(Clone)]
pub struct BackendHealth {
    probes: Arc<[BackendProbe]>,
    map: BackendHealthMap,
}

impl BackendHealth {
    pub(crate) fn new(
        bindings: &[BackendConfig],
        registry: &mcpg_plugin_host::PluginRegistry,
    ) -> Self {
        Self {
            probes: bindings
                .iter()
                .map(|binding| BackendProbe::new(binding, registry))
                .collect(),
            map: new_health_map(bindings),
        }
    }

    pub fn map(&self) -> &BackendHealthMap {
        &self.map
    }
}

/// Probe the backends of the runtime that serves, one round each
/// `health_check.interval_ms`. A round holds neither the runtime nor its
/// plugins, so a reload frees the ones it replaces.
pub(crate) fn spawn_prober(state: crate::app::AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let started = tokio::time::Instant::now();
            let config = state.config.load().gateway.server.health_check.clone();
            if config.enabled {
                let health = state.runtime.load().backend_health().clone();
                health.probe_all(&config).await;
            }
            let interval = Duration::from_millis(config.interval_ms.max(1));
            tokio::time::sleep_until(started + interval).await;
        }
    })
}

impl BackendHealth {
    /// Probe each binding once.
    pub(crate) async fn probe_all(&self, config: &HealthCheckConfig) {
        let timeout = Duration::from_millis(config.timeout_ms);
        for probe in self.probes.iter() {
            let start = Instant::now();
            let probe_result = probe.run(timeout).await;
            let latency = start.elapsed();

            let mut entry = self.map.entry(probe.binding.clone()).or_default();

            entry.last_check = Some(Instant::now());
            entry.latency_ms = Some(latency.as_millis() as u64);

            match probe_result {
                ProbeResult::Success => {
                    entry.consecutive_failures = 0;
                    entry.last_success = Some(Instant::now());
                    if latency.as_millis() as u64 > config.degraded_latency_threshold_ms {
                        entry.status = HealthStatus::Degraded;
                        debug!(backend = %probe.binding, latency_ms = latency.as_millis(), "binding health: degraded (slow)");
                    } else {
                        entry.status = HealthStatus::Healthy;
                    }
                }
                ProbeResult::Failure(reason) => {
                    entry.consecutive_failures += 1;
                    if entry.consecutive_failures >= config.unhealthy_threshold {
                        entry.status = HealthStatus::Unhealthy;
                        warn!(
                            backend = %probe.binding,
                            failures = entry.consecutive_failures,
                            reason = %reason,
                            "binding health: unhealthy"
                        );
                    } else {
                        entry.status = HealthStatus::Degraded;
                    }
                }
                ProbeResult::Skip => {
                    // No-op: keep current status (Unknown for unprobeable types)
                }
            }

            metrics::gauge!("mcpg_binding_health_status",
                "binding" => probe.binding.clone(),
                "status" => entry.status.to_string(),
            )
            .set(match entry.status {
                HealthStatus::Healthy => 1.0,
                HealthStatus::Degraded => 0.5,
                HealthStatus::Unhealthy => 0.0,
                HealthStatus::Unknown => -1.0,
            });
        }
    }
}

impl BackendProbe {
    /// The probe that the manifest of the binding's kind declares. `http`
    /// without its plugin is probed at its URL; any other kind without a
    /// declaration is not probed (a `pipeline` has the health of its steps).
    fn new(binding: &BackendConfig, registry: &mcpg_plugin_host::PluginRegistry) -> Self {
        let kind_and_spec = crate::backends::binding_kind_and_spec(&binding.backend, false);
        let probe = match &kind_and_spec {
            Some((kind, _)) => match registry.backend_profile(kind) {
                Some(profile) => profile.health_probe,
                None if kind == "http" => HealthProbeDecl::Http {
                    path: String::new(),
                },
                None => HealthProbeDecl::Skip,
            },
            None => HealthProbeDecl::Skip,
        };
        // The connection URL lives under the conventional `url` field; a few
        // backends name it `endpoint` (e.g. soap). Trying both keeps the
        // gateway kind-agnostic instead of enumerating kinds.
        let target = kind_and_spec.and_then(|(_, spec)| {
            spec.get("url")
                .or_else(|| spec.get("endpoint"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        });
        Self {
            binding: binding.name.clone(),
            probe,
            target,
        }
    }

    /// `Skip` / `Plugin` are advisory-unknown (no standing connection to
    /// probe generically).
    async fn run(&self, timeout: Duration) -> ProbeResult {
        let Some(target) = self.target.as_deref() else {
            return ProbeResult::Skip;
        };
        match &self.probe {
            HealthProbeDecl::Skip | HealthProbeDecl::Plugin => ProbeResult::Skip,
            // Strip any `scheme://` so a plain `host:port` reaches the TCP
            // probe (e.g. `ldap://host:389`).
            HealthProbeDecl::Tcp => {
                let host_port = target.rsplit_once("://").map_or(target, |(_, rest)| rest);
                probe_tcp(host_port, timeout).await
            }
            HealthProbeDecl::Http { path } => {
                probe_http(&format!("{}{path}", target.trim_end_matches('/')), timeout).await
            }
        }
    }
}

enum ProbeResult {
    Success,
    Failure(String),
    Skip,
}

async fn probe_http(url: &str, timeout: Duration) -> ProbeResult {
    match tokio::time::timeout(timeout, async {
        reqwest::Client::new().head(url).send().await
    })
    .await
    {
        Ok(Ok(resp)) if resp.status().is_success() || resp.status().is_redirection() => {
            ProbeResult::Success
        }
        Ok(Ok(resp)) => ProbeResult::Failure(format!("HTTP {}", resp.status())),
        Ok(Err(e)) => ProbeResult::Failure(format!("request error: {e}")),
        Err(_) => ProbeResult::Failure("timeout".to_owned()),
    }
}

async fn probe_tcp(address: &str, timeout: Duration) -> ProbeResult {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(address)).await {
        Ok(Ok(_)) => ProbeResult::Success,
        Ok(Err(e)) => ProbeResult::Failure(format!("TCP connect failed: {e}")),
        Err(_) => ProbeResult::Failure("timeout".to_owned()),
    }
}
