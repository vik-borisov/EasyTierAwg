use std::sync::Arc;

use rcgen::CertifiedKey;
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::quic::{
    ClientConnection, Connection, KeyChange, Keys, PacketKey, ServerConnection, Version,
};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

const NAME: &str = "localhost";
const HEADER: &[u8] = b"probe header";
const PAYLOAD: &[u8] = b"synthetic test data";

#[derive(Default)]
struct FlightKeys {
    handshake: Option<Keys>,
    application: Option<Keys>,
    chunks: usize,
}

fn pump(sender: &mut Connection, receiver: &mut Connection, keys: &mut FlightKeys) -> bool {
    let mut flight = Vec::new();
    let change = sender.write_hs(&mut flight);
    let progress = !flight.is_empty() || change.is_some();

    if !flight.is_empty() {
        keys.chunks += 1;
        receiver.read_hs(&flight).unwrap();
    }
    match change {
        Some(KeyChange::Handshake { keys: installed }) => {
            assert!(keys.handshake.replace(installed).is_none());
        }
        Some(KeyChange::OneRtt {
            keys: installed, ..
        }) => {
            assert!(keys.application.replace(installed).is_none());
        }
        None => {}
    }
    progress
}

fn compatible(sender: &dyn PacketKey, receiver: &dyn PacketKey) -> bool {
    let mut payload = PAYLOAD.to_vec();
    let tag = sender.encrypt_in_place(42, HEADER, &mut payload).unwrap();
    payload.extend_from_slice(tag.as_ref());
    receiver
        .decrypt_in_place(42, HEADER, &mut payload)
        .is_ok_and(|received| received == PAYLOAD)
}

fn run(
    client_config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
    client_version: Version,
    server_version: Version,
    expected: bool,
    switch: bool,
) {
    let mut client = Connection::Client(
        ClientConnection::new(
            client_config,
            client_version,
            ServerName::try_from(NAME).unwrap(),
            Vec::new(),
        )
        .unwrap(),
    );
    let mut server = Connection::Server(
        ServerConnection::new(server_config, server_version, Vec::new()).unwrap(),
    );
    let mut client_keys = FlightKeys::default();
    let mut server_keys = FlightKeys::default();
    assert!(pump(&mut client, &mut server, &mut client_keys));
    if switch {
        #[cfg(not(feature = "probe-version-hook"))]
        unreachable!("the stock provider has no version switch");
        #[cfg(feature = "probe-version-hook")]
        {
            let Connection::Client(connection) = &mut client else {
                unreachable!();
            };
            connection.select_packet_version_for_probe(server_version);
        }
    }
    for _ in 0..16 {
        let client_progress = pump(&mut client, &mut server, &mut client_keys);
        let server_progress = pump(&mut server, &mut client, &mut server_keys);
        if !client_progress && !server_progress {
            break;
        }
    }
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    let client_hs = client_keys.handshake.unwrap();
    let server_hs = server_keys.handshake.unwrap();
    let client_app = client_keys.application.unwrap();
    let server_app = server_keys.application.unwrap();
    let handshake = (
        compatible(&*client_hs.local.packet, &*server_hs.remote.packet),
        compatible(&*server_hs.local.packet, &*client_hs.remote.packet),
    );
    let application = (
        compatible(&*client_app.local.packet, &*server_app.remote.packet),
        compatible(&*server_app.local.packet, &*client_app.remote.packet),
    );
    println!(
        "{client_version:?} -> {server_version:?}: switch={switch} TLS=ok Handshake={handshake:?} 1-RTT={application:?} nonempty_chunks=({}, {})",
        client_keys.chunks, server_keys.chunks
    );
    assert_eq!(handshake, (expected, expected));
    assert_eq!(application, (expected, expected));
    assert_eq!((client_keys.chunks, server_keys.chunks), (2, 3));
}

fn main() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();
    let CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let client = Arc::new(
        ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server = Arc::new(
        ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap(),
    );

    for (client_version, server_version, expected, switch) in [
        (Version::V1, Version::V1, true, false),
        (Version::V2, Version::V2, true, false),
        (Version::V1, Version::V2, false, false),
        (Version::V2, Version::V1, false, false),
        (Version::V1, Version::V2, true, true),
        (Version::V2, Version::V1, true, true),
    ] {
        if !switch || cfg!(feature = "probe-version-hook") {
            run(
                client.clone(),
                server.clone(),
                client_version,
                server_version,
                expected,
                switch,
            );
        }
    }
}
