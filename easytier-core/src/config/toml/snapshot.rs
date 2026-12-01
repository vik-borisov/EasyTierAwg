use super::{Arc, Mutex, TomlConfig};

impl TomlConfig {
    pub(crate) fn detached_snapshot(&self) -> Self {
        let config = self.config.lock().unwrap().clone();
        Self {
            config: Arc::new(Mutex::new(config)),
        }
    }

    pub(crate) fn clear_local_transport_files(&self) {
        let mut config = self.config.lock().unwrap();
        if config.transport_tls.is_some() {
            config.transport_tls = Some(super::TransportTlsConfig::default());
        }
    }

    pub(crate) fn replace_from_snapshot(&self, snapshot: &Self) {
        let config = snapshot.config.lock().unwrap().clone();
        *self.config.lock().unwrap() = config;
    }
}

#[cfg(test)]
mod tests {
    use crate::config::toml::{ConfigLoader as _, TomlConfigLoader, TransportTlsConfig};

    #[test]
    fn clearing_transport_file_paths_preserves_verification_marker() {
        let config = TomlConfigLoader::new_from_str(
            "[transport_tls]\ncertificate = '/local/server.pem'\nprivate_key = '/local/key.pem'\nca_certificate = '/local/ca.pem'\n",
        )
        .unwrap();
        let snapshot = config.detached_snapshot();
        snapshot.clear_local_transport_files();

        assert!(snapshot.transport_tls_configured());
        let paths = snapshot.transport_tls().unwrap();
        assert!(paths.certificate.is_none());
        assert!(paths.private_key.is_none());
        assert!(paths.ca_certificate.is_none());

        let serialized = snapshot.dump();
        assert!(!serialized.contains("/local/"));
        let restored = TomlConfigLoader::new_from_str(&serialized).unwrap();
        assert!(restored.transport_tls_configured());
        assert_eq!(
            restored.transport_tls(),
            Some(TransportTlsConfig::default())
        );
    }
}
