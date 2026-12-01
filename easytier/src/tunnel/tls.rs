use std::sync::Arc;

#[derive(Debug)]
struct OverlayServerVerifier(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for OverlayServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Peer identity is authenticated by the EasyTier overlay handshake.
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub(super) fn peer_client_config() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("ring supports TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(OverlayServerVerifier(provider)))
        .with_no_client_auth();
    config.enable_early_data = false;
    config
}

pub(super) fn verified_client_config() -> rustls::ClientConfig {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

pub(super) fn peer_server_config() -> anyhow::Result<rustls::ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(Vec::new())?;
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    Ok(rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())?)
}

pub(super) fn server_name(
    url: &url::Url,
) -> anyhow::Result<rustls::pki_types::ServerName<'static>> {
    Ok(
        match url
            .host()
            .ok_or_else(|| anyhow::anyhow!("TLS endpoint requires a host"))?
        {
            url::Host::Domain(domain) => {
                rustls::pki_types::ServerName::try_from(domain.to_owned())?
            }
            url::Host::Ipv4(ip) => rustls::pki_types::ServerName::IpAddress(ip.into()),
            url::Host::Ipv6(ip) => rustls::pki_types::ServerName::IpAddress(ip.into()),
        },
    )
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};

    use super::*;

    #[test]
    fn peer_tls_uses_tls13_keeps_dns_sni_and_encrypts_records() {
        let name = server_name(&"wss://vpn.example.test/".parse().unwrap()).unwrap();
        let mut client =
            rustls::ClientConnection::new(Arc::new(peer_client_config()), name).unwrap();
        let mut server =
            rustls::ServerConnection::new(Arc::new(peer_server_config().unwrap())).unwrap();
        for _ in 0..10 {
            let mut client_bytes = Vec::new();
            client.write_tls(&mut client_bytes).unwrap();
            server.read_tls(&mut Cursor::new(client_bytes)).unwrap();
            server.process_new_packets().unwrap();
            let mut server_bytes = Vec::new();
            server.write_tls(&mut server_bytes).unwrap();
            client.read_tls(&mut Cursor::new(server_bytes)).unwrap();
            client.process_new_packets().unwrap();
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert_eq!(server.server_name(), Some("vpn.example.test"));
        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());

        let payload = b"private transport payload for regression";
        client.writer().write_all(payload).unwrap();
        let mut record = Vec::new();
        client.write_tls(&mut record).unwrap();
        assert!(
            !record
                .windows(payload.len())
                .any(|window| window == payload)
        );
        server.read_tls(&mut Cursor::new(record)).unwrap();
        server.process_new_packets().unwrap();
        let mut received = vec![0; payload.len()];
        server.reader().read_exact(&mut received).unwrap();
        assert_eq!(received, payload);
    }

    #[test]
    fn ip_endpoints_use_ip_identity_without_localhost_sni() {
        for url in ["wss://127.0.0.1/", "quic://[::1]:11010/"] {
            let name = server_name(&url.parse().unwrap()).unwrap();
            assert!(matches!(name, rustls::pki_types::ServerName::IpAddress(_)));
        }
    }
}
