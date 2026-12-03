pub fn transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();

    config
        .max_concurrent_bidi_streams(u8::MAX.into())
        .max_concurrent_uni_streams(0u8.into())
        .keep_alive_interval(Some(Duration::from_secs(5)))
        .initial_mtu(1200)
        .min_mtu(1200)
        .enable_segmentation_offload(true)
        .congestion_controller_factory(Arc::new(BbrConfig::default()));

    Arc::new(config)
}
pub(crate) fn endpoint_config_with_versions(versions: Vec<u32>) -> EndpointConfig {
    let mut config = EndpointConfig::default();
    config.max_udp_payload_size(1200).unwrap();
    config.supported_versions(versions);
    config
}
fn tunnel_endpoint_config() -> EndpointConfig {
    endpoint_config_with_versions(vec![1])
}

fn tunnel_client_config(verify_tls: bool) -> anyhow::Result<ClientConfig> {
    let tls = if verify_tls {
        super::tls::verified_client_config()
    } else {
        super::tls::peer_client_config()
    };
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.version(1);
    config.transport_config(transport_config());
    Ok(config)
}

fn tunnel_server_config() -> anyhow::Result<ServerConfig> {
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(super::tls::peer_server_config()?)?;
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport_config());
    Ok(config)
}
