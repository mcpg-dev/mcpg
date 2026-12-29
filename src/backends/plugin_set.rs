//! The plugin set as the host services of its own plugins reach it.
//!
//! The runtime owns the set, and a plugin keeps its host services. The host
//! services hold the set weakly, so that the set and its plugins are freed
//! with the runtime that a reload replaces.

use std::sync::{Arc, Weak};

use mcpg_plugin_host::PluginRegistry;

pub(crate) struct PluginSet {
    registry: Weak<PluginRegistry>,
    /// Entered while the set is freed: a plugin's teardown can need it.
    gateway: Option<tokio::runtime::Handle>,
}

impl PluginSet {
    pub(crate) fn new(registry: &Arc<PluginRegistry>) -> Self {
        Self {
            registry: Arc::downgrade(registry),
            gateway: tokio::runtime::Handle::try_current().ok(),
        }
    }

    /// The set for the length of one host call, or `None` once it is freed.
    pub(crate) fn get(&self) -> Option<HeldPluginSet> {
        Some(HeldPluginSet {
            registry: Some(self.registry.upgrade()?),
            gateway: self.gateway.clone(),
        })
    }
}

/// Holds the set during one host call. The call can come from a thread of a
/// plugin in the set. When this is the last owner, a thread of the gateway
/// frees the set, because a plugin cannot wait there for its own thread.
pub(crate) struct HeldPluginSet {
    registry: Option<Arc<PluginRegistry>>,
    gateway: Option<tokio::runtime::Handle>,
}

impl std::ops::Deref for HeldPluginSet {
    type Target = PluginRegistry;

    fn deref(&self) -> &PluginRegistry {
        self.registry.as_ref().expect("held until drop")
    }
}

impl Drop for HeldPluginSet {
    fn drop(&mut self) {
        let Some(registry) = self.registry.take().and_then(Arc::into_inner) else {
            return;
        };
        let gateway = self.gateway.take();
        std::thread::spawn(move || {
            let _entered = gateway.as_ref().map(tokio::runtime::Handle::enter);
            drop(registry);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpg_plugin_protocol::PluginTier;
    use mcpg_plugin_protocol::credential::{CredentialError, CredentialIssuer, IssuedCredential};
    use mcpg_plugin_protocol::manifest::{PluginClass, PluginManifest};
    use mcpg_plugin_protocol::types::PluginIdentity;

    /// Tells which thread frees it.
    struct Freed(
        PluginManifest,
        std::sync::mpsc::Sender<std::thread::ThreadId>,
    );

    #[mcpg_plugin_protocol::async_trait]
    impl CredentialIssuer for Freed {
        fn manifest(&self) -> &PluginManifest {
            &self.0
        }
        async fn issue(
            &self,
            _identity: &PluginIdentity,
            _target: &str,
            _config: &serde_json::Value,
        ) -> Result<IssuedCredential, CredentialError> {
            unreachable!("not called")
        }
    }

    impl Drop for Freed {
        fn drop(&mut self) {
            let _ = self.1.send(std::thread::current().id());
        }
    }

    #[test]
    fn the_last_host_call_frees_the_set_on_another_thread() {
        let (freed_on, freed) = std::sync::mpsc::channel();
        let mut registry = PluginRegistry::new();
        let manifest = PluginManifest {
            id: "dev.test.freed".to_owned(),
            version: "0.1.0".into(),
            name: "freed".into(),
            plugin_class: PluginClass::CredentialIssuer,
            protocol_version: "1.0".into(),
            license: None,
            required_capabilities: Vec::new(),
            tags: Vec::new(),
            provides: Vec::new(),
            provides_schemes: Vec::new(),
            module_path_prefix: "mcpg".to_owned(),
            backend_profile: None,
        };
        registry
            .register_credential_issuer(Arc::new(Freed(manifest, freed_on)), PluginTier::Native)
            .expect("registers");
        let registry = Arc::new(registry);
        let set = PluginSet::new(&registry);

        let held = set.get().expect("the runtime owns the set");
        drop(registry);
        assert!(freed.try_recv().is_err(), "the call still holds the set");
        drop(held);

        let thread = freed
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the set is freed");
        assert_ne!(thread, std::thread::current().id());
        assert!(set.get().is_none());
    }
}
