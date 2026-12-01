use std::sync::Arc;

use easytier_core::{
    config::{
        peers::HostRoutingPolicy,
        toml::{AwgProtocolImitation, ConfigLoader},
    },
    instance::{CoreConnectivityMode, CoreInstanceHostConfig},
    peers::credential_manager::CredentialStorage,
};
use strum::VariantArray as _;

#[cfg(feature = "management")]
use crate::common::credential_manager::runtime_credential_storage;
#[cfg(test)]
use crate::common::global_ctx::GlobalCtxEvent;
use crate::{
    common::{constants::EASYTIER_VERSION, global_ctx::ArcGlobalCtx},
    tunnel::IpScheme,
};

#[cfg(feature = "amneziawg")]
use crate::tunnel::amneziawg::config::AwgConfig;

#[derive(Default)]
pub(crate) struct RuntimeAwgConfig {
    #[cfg(feature = "amneziawg")]
    pub profile: Option<Arc<AwgConfig>>,
}

impl RuntimeAwgConfig {
    fn urls(config: &dyn ConfigLoader) -> impl Iterator<Item = (url::Url, bool)> {
        config
            .get_listener_uris()
            .into_iter()
            .map(|url| (url, true))
            .chain(
                config
                    .get_mapped_listeners()
                    .into_iter()
                    .map(|url| (url, false)),
            )
            .chain(config.get_peers().into_iter().flat_map(|peer| {
                std::iter::once(peer.uri)
                    .chain(peer.alternatives)
                    .map(|url| (url, false))
            }))
            .filter(|(url, _)| url.scheme() == "awg")
    }

    pub(crate) fn is_configured(config: &dyn ConfigLoader) -> bool {
        config.amneziawg_profile().is_some()
            || config.amneziawg_protocol_imitation() == Some(AwgProtocolImitation::Quic)
            || config.get_flags().default_protocol == "awg"
            || Self::urls(config).next().is_some()
    }

    // An unsupported outbound option must not prevent a compatible peer alternative from running.
    pub(crate) fn requires_awg(config: &dyn ConfigLoader) -> bool {
        if !Self::is_configured(config) {
            return false;
        }
        let peers = config.get_peers();
        let has_fallback = peers.iter().any(|p| {
            std::iter::once(&p.uri)
                .chain(&p.alternatives)
                .any(|u| u.scheme() != "awg")
        });
        !has_fallback || Self::urls(config).any(|(_, listener)| listener)
    }

    pub(crate) fn validate_urls_before_logging(config: &dyn ConfigLoader) -> anyhow::Result<()> {
        use easytier_core::connectivity::protocol::validate_awg_url;

        for (url, listener) in Self::urls(config) {
            validate_awg_url(&url, listener)?;
        }
        Ok(())
    }

    pub(crate) fn load(config: &dyn ConfigLoader) -> anyhow::Result<Self> {
        Self::validate_urls_before_logging(config)?;

        #[cfg(not(feature = "amneziawg"))]
        {
            anyhow::ensure!(
                !Self::requires_awg(config),
                "AmneziaWG requires a build with the amneziawg feature"
            );
            Ok(Self::default())
        }

        #[cfg(feature = "amneziawg")]
        {
            let profile = if let Some(path) = config.amneziawg_profile() {
                anyhow::ensure!(
                    config.get_network_config_source()
                        == easytier_core::config::toml::ConfigSource::User,
                    "Custom AmneziaWG profiles require a local configuration"
                );
                anyhow::ensure!(
                    config.amneziawg_protocol_imitation().is_none(),
                    "With amneziawg_profile, set protocol_imitation in the profile file"
                );
                AwgConfig::load(&path)?
            } else {
                let identity = config.get_network_identity();
                AwgConfig::for_network_with_imitation(
                    &identity.network_name,
                    identity.network_secret.as_deref(),
                    config.amneziawg_protocol_imitation().unwrap_or_default(),
                )?
            };
            Ok(Self {
                profile: Some(Arc::new(profile)),
            })
        }
    }
}

/// Projects only native Host policy and build capabilities. All TOML-derived
/// Instance configuration is normalized by `easytier-core`.
pub(crate) fn runtime_core_host_config() -> CoreInstanceHostConfig {
    let hostname = gethostname::gethostname().to_string_lossy().to_string();
    CoreInstanceHostConfig {
        hostname_fallback: (!hostname.is_empty()).then_some(hostname),
        transport_history_dir: crate::common::machine_id::transport_history_dir(),
        host_routing: HostRoutingPolicy {
            local_exit_node_fallback: cfg!(target_env = "ohos"),
        },
        force_exit_node: cfg!(target_env = "ohos"),
        allow_interface_bind: !cfg!(any(
            target_os = "android",
            target_os = "ios",
            all(target_os = "macos", feature = "macos-ne"),
            target_env = "ohos"
        )),
        smoltcp_available: cfg!(feature = "smoltcp"),
        requires_smoltcp: cfg!(any(
            target_os = "android",
            target_os = "ios",
            all(target_os = "macos", feature = "macos-ne"),
            target_env = "ohos"
        )),
        icmp_failure_is_fatal: cfg!(not(any(
            target_os = "android",
            target_os = "ios",
            all(target_os = "macos", feature = "macos-ne"),
            target_env = "ohos"
        ))),
        public_ipv6_provider_supported: cfg!(all(
            target_os = "linux",
            feature = "public-ipv6-provider"
        )),
        gateway_enabled: cfg!(feature = "socks5"),
        proxy_enabled: cfg!(any(feature = "kcp", feature = "quic")),
        vpn_portal_enabled: cfg!(feature = "wireguard"),
        magic_dns_enabled: cfg!(feature = "magic-dns"),
        kcp_enabled: cfg!(feature = "kcp"),
        quic_enabled: cfg!(feature = "quic"),
        udp_broadcast_enabled: cfg!(all(target_os = "windows", feature = "tun")),
        upnp_enabled: cfg!(feature = "upnp"),
        tcp_hole_punching_enabled: cfg!(feature = "tcp-hole-punch"),
        ignore_unsupported_config: false,
        connectivity: CoreConnectivityMode::Full,
        easytier_version: EASYTIER_VERSION.to_owned(),
        endpoint_protocols: IpScheme::VARIANTS.iter().map(ToString::to_string).collect(),
    }
}

pub(crate) fn compact_runtime_core_host_config() -> CoreInstanceHostConfig {
    let mut config = runtime_core_host_config();
    config.force_exit_node = false;
    config.host_routing.local_exit_node_fallback = false;
    config.public_ipv6_provider_supported = false;
    config.gateway_enabled = false;
    config.proxy_enabled = cfg!(feature = "smoltcp");
    config.vpn_portal_enabled = false;
    config.magic_dns_enabled = false;
    config.kcp_enabled = false;
    config.quic_enabled = false;
    config.udp_broadcast_enabled = false;
    config.upnp_enabled = false;
    config.tcp_hole_punching_enabled = false;
    config.ignore_unsupported_config = true;
    config.endpoint_protocols = vec!["tcp".to_owned(), "udp".to_owned()];
    config
}

pub(crate) fn runtime_peer_credential_storage(
    global_ctx: &ArcGlobalCtx,
) -> Option<Arc<dyn CredentialStorage>> {
    #[cfg(not(feature = "management"))]
    {
        let _ = global_ctx;
        None
    }
    #[cfg(feature = "management")]
    runtime_credential_storage(global_ctx.config.get_credential_file())
}

#[cfg(test)]
pub(crate) fn test_core_instance_config(
    global_ctx: &ArcGlobalCtx,
) -> easytier_core::instance::CoreInstanceConfig {
    use easytier_core::config::toml::{ConfigLoader as _, TomlConfig};

    let config = TomlConfig::new_from_str(&global_ctx.config.dump())
        .expect("test configuration should round-trip through TOML");
    config.set_ipv4(global_ctx.get_ipv4());
    config.set_ipv6(global_ctx.get_ipv6());
    config.set_flags(global_ctx.get_flags());
    let mut host = runtime_core_host_config();
    let hostname = global_ctx.get_hostname();
    host.hostname_fallback = (!hostname.is_empty()).then_some(hostname);
    easytier_core::instance::CoreInstanceConfig::from_toml_with_host(&config, &host)
        .expect("test configuration should normalize")
}

#[cfg(test)]
pub(crate) fn test_runtime_instance_config(
    global_ctx: &ArcGlobalCtx,
) -> easytier_core::config::runtime::CoreInstanceRuntimeConfig {
    let config = test_core_instance_config(global_ctx);
    easytier_core::config::runtime::CoreInstanceRuntimeConfig {
        services: config.connectivity.runtime,
        peer: Arc::new(config.peer.snapshot),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn amneziawg_toml_accepts_only_the_fixed_imitation() {
        let enabled = TomlConfig::new_from_str(r#"amneziawg_protocol_imitation = "quic""#).unwrap();
        assert_eq!(
            enabled.amneziawg_protocol_imitation(),
            Some(AwgProtocolImitation::Quic)
        );
        assert!(RuntimeAwgConfig::is_configured(&enabled));
        assert_eq!(
            RuntimeAwgConfig::load(&enabled).is_ok(),
            cfg!(feature = "amneziawg")
        );
        let disabled =
            TomlConfig::new_from_str(r#"amneziawg_protocol_imitation = "none""#).unwrap();
        assert!(!RuntimeAwgConfig::is_configured(&disabled));
        assert!(RuntimeAwgConfig::load(&disabled).is_ok());
        assert!(TomlConfig::new_from_str(r#"amneziawg_protocol_imitation = "auto""#).is_err());
    }

    #[cfg(feature = "amneziawg")]
    #[test]
    fn amneziawg_named_profile_owns_its_imitation_setting() {
        let config = TomlConfig::new_from_str(
            r#"
            amneziawg_profile = "peer.toml"
            amneziawg_protocol_imitation = "quic"
            "#,
        )
        .unwrap();
        let error = RuntimeAwgConfig::load(&config).err().unwrap().to_string();
        assert!(
            error.contains("set protocol_imitation in the profile file"),
            "{error}"
        );
    }

    #[test]
    fn amneziawg_uses_network_profile_by_default() {
        let config = TomlConfig::new_from_str(r#"listeners = ["awg://127.0.0.1:0"]"#).unwrap();
        let result = RuntimeAwgConfig::load(&config);
        if cfg!(feature = "amneziawg") {
            assert!(result.is_ok(), "{}", result.err().unwrap());
        } else {
            let error = result.err().unwrap().to_string();
            assert!(
                error.contains("requires a build with the amneziawg feature"),
                "{error}"
            );
        }
    }

    #[cfg(feature = "amneziawg")]
    #[test]
    fn amneziawg_loads_profile_for_credential_only_network() {
        let config = TomlConfig::new_from_str(
            r#"
            listeners = ["awg://127.0.0.1:0", "awg://[::1]:0"]
            [[peer]]
            uri = "awg://192.0.2.1"
            [[peer]]
            uri = "awg://192.0.2.2"
            [flags]
            mtu = 1380
            [network_identity]
            network_name = "credential-network"
            [secure_mode]
            enabled = true
        "#,
        )
        .unwrap();
        assert!(config.get_network_identity().network_secret.is_none());
        assert!(RuntimeAwgConfig::load(&config).unwrap().profile.is_some());
    }

    use easytier_core::{
        config::toml::TomlConfig,
        events::{CoreEvent, CoreEventSink},
    };

    use crate::common::global_ctx::tests::get_mock_global_ctx;

    use super::*;

    #[test]
    fn native_host_config_contains_only_platform_policy() {
        let config = runtime_core_host_config();
        let hostname = gethostname::gethostname().to_string_lossy().to_string();

        assert_eq!(
            config.hostname_fallback,
            (!hostname.is_empty()).then_some(hostname)
        );
        assert_eq!(config.gateway_enabled, cfg!(feature = "socks5"));
        assert_eq!(config.smoltcp_available, cfg!(feature = "smoltcp"));
        assert_eq!(
            config.public_ipv6_provider_supported,
            cfg!(all(target_os = "linux", feature = "public-ipv6-provider"))
        );
        assert_eq!(config.easytier_version, EASYTIER_VERSION);
    }

    #[test]
    fn clearing_configured_hostname_does_not_reuse_the_old_value() {
        let host = runtime_core_host_config();
        let initial = TomlConfig::new_from_str("hostname = \"configured-host\"").unwrap();
        let cleared = TomlConfig::new_from_str("hostname = \"\"").unwrap();

        let initial =
            easytier_core::instance::CoreInstanceConfig::from_toml_with_host(&initial, &host)
                .unwrap();
        let cleared =
            easytier_core::instance::CoreInstanceConfig::from_toml_with_host(&cleared, &host)
                .unwrap();

        assert_eq!(
            initial.peer.snapshot.runtime.core.node.hostname.as_deref(),
            Some("configured-host")
        );
        assert_ne!(
            cleared.peer.snapshot.runtime.core.node.hostname.as_deref(),
            Some("configured-host")
        );
        assert_eq!(
            cleared.peer.snapshot.runtime.core.node.hostname.as_deref(),
            host.hostname_fallback.as_deref()
        );
    }

    #[test]
    fn test_config_uses_current_global_context_hostname_as_fallback() {
        let global_ctx = get_mock_global_ctx();
        global_ctx.set_hostname("test-hostname".to_owned());

        let config = test_core_instance_config(&global_ctx);

        assert_eq!(
            config.peer.snapshot.runtime.core.node.hostname.as_deref(),
            Some("test-hostname")
        );
    }

    #[tokio::test]
    async fn core_event_sink_projects_peer_events_to_global_context() {
        let global_ctx = get_mock_global_ctx();
        let mut events = global_ctx.subscribe();
        CoreEventSink::emit(global_ctx.as_ref(), CoreEvent::PeerAdded(7));

        assert!(matches!(
            events.recv().await.unwrap(),
            GlobalCtxEvent::PeerAdded(7)
        ));
    }

    #[tokio::test]
    async fn core_event_sink_projects_credential_changes_to_global_context() {
        let global_ctx = get_mock_global_ctx();
        let mut events = global_ctx.subscribe();
        CoreEventSink::emit(global_ctx.as_ref(), CoreEvent::CredentialChanged);

        assert!(matches!(
            events.recv().await.unwrap(),
            GlobalCtxEvent::CredentialChanged
        ));
    }
}
