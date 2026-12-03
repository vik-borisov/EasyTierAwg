use std::io::Cursor;
use std::sync::Arc;

use rustls::client::EchStatus;
use rustls::pki_types::ServerName;
use rustls::server::Acceptor;
use rustls::{ClientConfig, ClientConnection};

mod easytier_tls {
    include!(env!("EASYTIER_TLS_SOURCE"));
}

mod easytier_transport_tls {
    use std::fs::File;
    use std::io::BufReader;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct TransportTlsConfig {
        ca_certificate: Option<PathBuf>,
    }

    struct Config(TransportTlsConfig);

    impl Config {
        fn transport_tls(&self) -> Option<TransportTlsConfig> {
            Some(self.0.clone())
        }
    }

    pub(crate) struct GlobalCtx {
        config: Config,
    }

    type ArcGlobalCtx = Arc<GlobalCtx>;

    include!(env!("EASYTIER_TRANSPORT_TLS_SOURCE"));

    pub(super) fn with_default_roots() -> rustls::ClientConfig {
        let context = Arc::new(GlobalCtx {
            config: Config(TransportTlsConfig::default()),
        });
        client_config(&context).expect("build configured WSS client")
    }
}

const INNER_NAME: &str = "inner.lab.test";

fn observe(profile: &str, config: ClientConfig, expected_status: EchStatus, expected_sni: &str) {
    let name = ServerName::try_from(INNER_NAME).expect("valid synthetic TLS name");
    let mut connection = ClientConnection::new(Arc::new(config), name).expect("create TLS client");
    let mut records = Vec::new();
    connection
        .write_tls(&mut records)
        .expect("write TLS records");

    let mut acceptor = Acceptor::default();
    acceptor
        .read_tls(&mut Cursor::new(records))
        .expect("read TLS records");
    let accepted = acceptor
        .accept()
        .expect("valid TLS record")
        .expect("complete ClientHello");
    let hello = accepted.client_hello();
    assert_eq!(hello.server_name(), Some(expected_sni), "{profile}");
    assert_eq!(connection.ech_status(), expected_status, "{profile}");
    println!("{profile} ech={expected_status:?} outer_sni={expected_sni}");
}

#[cfg(feature = "hpke-control")]
fn opt_in_control() {
    use rustls::client::{EchConfig, EchMode};
    use rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
    use rustls::crypto::hpke::Hpke;
    use rustls::pki_types::EchConfigListBytes;

    fn with_len(data: &[u8]) -> Vec<u8> {
        let length = u16::try_from(data.len()).expect("fixture fits u16");
        let mut bytes = length.to_be_bytes().to_vec();
        bytes.extend_from_slice(data);
        bytes
    }

    const OUTER_NAME: &str = "public.lab.test";
    let suite = DH_KEM_X25519_HKDF_SHA256_AES_128;
    let (public_key, _) = suite.generate_key_pair().expect("ephemeral HPKE key");
    let mut body = vec![7, 0, 0x20];
    body.extend_from_slice(&with_len(&public_key.0));
    body.extend_from_slice(&with_len(&[0, 1, 0, 1]));
    body.extend_from_slice(&[64, u8::try_from(OUTER_NAME.len()).expect("short name")]);
    body.extend_from_slice(OUTER_NAME.as_bytes());
    body.extend_from_slice(&[0, 0]);
    let mut config_bytes = vec![0xfe, 0x0d];
    config_bytes.extend_from_slice(&with_len(&body));
    let configs = EchConfigListBytes::from(with_len(&config_bytes));
    let config = EchConfig::new(configs, &[suite]).expect("compatible ECH config");
    let provider = rustls::crypto::ring::default_provider();
    let client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_ech(EchMode::Enable(config))
        .expect("TLS 1.3 with explicit ECH configuration")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();

    observe(
        "rustls-ring-with-explicit-hpke",
        client,
        EchStatus::Offered,
        OUTER_NAME,
    );
}

fn main() {
    observe(
        "pinned-main-peer",
        easytier_tls::peer_client_config(),
        EchStatus::NotOffered,
        INNER_NAME,
    );
    observe(
        "pinned-main-public-ca",
        easytier_tls::verified_client_config(),
        EchStatus::NotOffered,
        INNER_NAME,
    );
    observe(
        "pinned-main-configured-wss",
        easytier_transport_tls::with_default_roots(),
        EchStatus::NotOffered,
        INNER_NAME,
    );
    #[cfg(feature = "hpke-control")]
    opt_in_control();
}
