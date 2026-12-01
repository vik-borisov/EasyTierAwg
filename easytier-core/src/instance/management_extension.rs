use super::{CoreInstance, CoreInstanceHost, CoreInstanceHostConfig};

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    pub fn toml_config(&self) -> Option<crate::config::toml::TomlConfig> {
        self.management.toml_config()
    }

    /// Copy the saved configuration before adding addresses learned by this instance.
    pub fn export_config(&self) -> Option<crate::config::toml::TomlConfig> {
        use crate::config::toml::ConfigLoader;
        let copy = self.toml_config()?.detached_snapshot();
        let mut peers = copy.get_peers();
        for peer in &mut peers {
            for uri in self.confirmed_peer_endpoints(&peer.uri) {
                if uri != peer.uri && !peer.alternatives.contains(&uri) {
                    peer.alternatives.push(uri);
                }
            }
        }
        if !peers.is_empty() {
            copy.set_peers(peers);
        }
        copy.clear_local_transport_files();
        Some(copy)
    }

    pub(crate) fn host_config(&self) -> &CoreInstanceHostConfig {
        self.management.host_config()
    }
}
