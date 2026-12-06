use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use rcgen::CertifiedKey;
use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
use rustls::client::{Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::quic::{
    ClientConnection, Connection, KeyChange, Keys, PacketKey, Secrets, ServerConnection, Space,
    Version,
};
use rustls::{
    CipherSuite, ClientConfig, HandshakeKind, NamedGroup, RootCertStore, ServerConfig, Side,
};

const NAME: &str = "localhost";

fn slot(version: Version) -> usize {
    match version {
        Version::V1 => 0,
        Version::V2 => 1,
        _ => unreachable!(),
    }
}

fn wire(version: Version) -> u32 {
    [1, 0x6b33_43cf][slot(version)]
}

fn version_info(chosen: Version, available: &[Version]) -> Vec<u8> {
    let length = u8::try_from((available.len() + 1) * 4).unwrap();
    let mut params = vec![0x11, length];
    params.extend(wire(chosen).to_be_bytes());
    for version in available {
        params.extend(wire(*version).to_be_bytes());
    }
    params
}

#[derive(Default)]
struct Flight {
    handshake: Option<Keys>,
    application: Option<Keys>,
    updates: Option<Secrets>,
    chunks: usize,
}

fn pump(sender: &mut Connection, receiver: &mut Connection, result: &mut Flight) -> bool {
    let space = if result.application.is_some() {
        Space::ApplicationData
    } else if result.handshake.is_some() {
        Space::Handshake
    } else {
        Space::Initial
    };
    let mut bytes = Vec::new();
    let keys = sender.write_hs(&mut bytes);
    let progress = !bytes.is_empty() || keys.is_some();
    if !bytes.is_empty() {
        result.chunks += 1;
        receiver.read_hs_in_space(&bytes, space).unwrap();
    }
    match keys {
        Some(KeyChange::Handshake { keys }) => assert!(result.handshake.replace(keys).is_none()),
        Some(KeyChange::OneRtt { keys, next }) => {
            assert!(result.application.replace(keys).is_none());
            assert!(result.updates.replace(next).is_none());
        }
        None => (),
    }
    progress
}

fn compatible(sender: &dyn PacketKey, receiver: &dyn PacketKey) -> bool {
    let header = b"probe header";
    let message = b"probe payload";
    let mut payload = message.to_vec();
    let tag = sender.encrypt_in_place(42, header, &mut payload).unwrap();
    payload.extend_from_slice(tag.as_ref());
    receiver
        .decrypt_in_place(42, header, &mut payload)
        .is_ok_and(|bytes| bytes == message)
}

#[derive(Debug)]
struct TicketScope {
    caches: Arc<[ClientSessionMemoryCache; 2]>,
    original_slot: usize,
    issue_slot: AtomicU8,
    tickets_read: AtomicUsize,
    tickets_written: AtomicUsize,
}

impl ClientSessionStore for TicketScope {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}

    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, name: ServerName<'static>, ticket: Tls13ClientSessionValue) {
        let version = self.issue_slot.load(Ordering::Acquire);
        self.caches[usize::from(version)].insert_tls13_ticket(name, ticket);
        self.tickets_written.fetch_add(1, Ordering::Relaxed);
    }

    fn take_tls13_ticket(&self, name: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        let ticket = self.caches[self.original_slot].take_tls13_ticket(name);
        if ticket.is_some() {
            self.tickets_read.fetch_add(1, Ordering::Relaxed);
        }
        ticket
    }
}

struct Scenario {
    original: Version,
    preferred: Version,
    lookup: Version,
    expect_ticket: bool,
    expect_resume: bool,
    expect_early: bool,
}

fn ticket_caches() -> Arc<[ClientSessionMemoryCache; 2]> {
    Arc::new([
        ClientSessionMemoryCache::new(4),
        ClientSessionMemoryCache::new(4),
    ])
}

fn new_client(config: Arc<ClientConfig>, original: Version) -> ClientConnection {
    ClientConnection::new(
        config,
        original,
        ServerName::try_from(NAME).unwrap(),
        version_info(original, &[Version::V1, Version::V2]),
    )
    .unwrap()
}

fn run(
    client_config: &ClientConfig,
    server_config: Arc<ServerConfig>,
    caches: Arc<[ClientSessionMemoryCache; 2]>,
    scenario: Scenario,
) {
    run_case(client_config, server_config, caches, scenario, false);
}

fn run_case(
    client_config: &ClientConfig,
    server_config: Arc<ServerConfig>,
    caches: Arc<[ClientSessionMemoryCache; 2]>,
    scenario: Scenario,
    expect_hrr: bool,
) {
    let Scenario {
        original,
        preferred,
        lookup,
        expect_ticket,
        expect_resume,
        expect_early,
    } = scenario;
    let selected = preferred;
    let offerings = [Version::V1, Version::V2];
    let ticket_scope = Arc::new(TicketScope {
        caches,
        original_slot: slot(lookup),
        issue_slot: AtomicU8::new(slot(original) as u8),
        tickets_read: AtomicUsize::new(0),
        tickets_written: AtomicUsize::new(0),
    });
    let mut client_config = client_config.clone();
    client_config.resumption = Resumption::store(ticket_scope.clone());
    let mut client = new_client(Arc::new(client_config), original);
    let mut server =
        ServerConnection::new(server_config, original, version_info(original, &offerings)).unwrap();

    let select_count = Arc::new(AtomicUsize::new(0));
    let observed = select_count.clone();
    server
        .set_quic_version_selector(move |params| {
            assert_eq!(params, version_info(original, &offerings));
            assert_eq!(observed.fetch_add(1, Ordering::Relaxed), 0);
            let allowed = params[6..]
                .chunks_exact(4)
                .any(|bytes| bytes == wire(preferred).to_be_bytes());
            let chosen = if allowed { preferred } else { original };
            Ok((chosen, version_info(chosen, &offerings)))
        })
        .unwrap();
    assert!(
        server
            .set_quic_version_selector(|_| unreachable!())
            .is_err()
    );
    assert!(client.select_quic_version(selected).is_err());
    let mut client_hello = Vec::new();
    assert!(client.write_hs(&mut client_hello).is_none());
    assert!(client_hello.len() > 5);
    let early_before = client.zero_rtt_keys();

    // Split the TLS handshake header and deliver the rest of ClientHello byte by byte.
    let (last_byte, first_bytes) = client_hello.split_last().unwrap();
    for byte in first_bytes {
        server
            .read_hs_in_space(std::slice::from_ref(byte), Space::Initial)
            .unwrap();
        assert_eq!(select_count.load(Ordering::Relaxed), 0);
        let mut reply = Vec::new();
        assert!(server.write_hs(&mut reply).is_none());
        assert!(reply.is_empty());
    }
    server
        .read_hs_in_space(std::slice::from_ref(last_byte), Space::Initial)
        .unwrap();
    assert_eq!(select_count.load(Ordering::Relaxed), 1);
    assert_eq!(
        server.quic_transport_parameters(),
        Some(version_info(original, &offerings).as_slice())
    );
    assert!(
        server
            .set_quic_version_selector(|_| unreachable!())
            .is_err()
    );

    // Quinn supplies a candidate from the first decryptable server Initial and
    // later verifies it against the server's authenticated TLS transport parameters.
    client.select_quic_version(selected).unwrap();
    assert!(client.select_quic_version(original).is_err());
    ticket_scope
        .issue_slot
        .store(slot(selected) as u8, Ordering::Release);
    if expect_early {
        let early_before = early_before.unwrap();
        let early_after = client.zero_rtt_keys().unwrap();
        let server_early = server.zero_rtt_keys().unwrap();
        assert!(compatible(&*early_before.packet, &*server_early.packet));
        assert!(compatible(&*early_after.packet, &*server_early.packet));
    } else {
        assert!(server.zero_rtt_keys().is_none());
    }

    let mut client = Connection::Client(client);
    let mut server = Connection::Server(server);
    let mut client_keys = Flight {
        chunks: 1,
        ..Flight::default()
    };
    let mut server_keys = Flight::default();
    for _ in 0..16 {
        let client_progress = pump(&mut client, &mut server, &mut client_keys);
        let server_progress = pump(&mut server, &mut client, &mut server_keys);
        if !client_progress && !server_progress {
            break;
        }
    }

    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(select_count.load(Ordering::Relaxed), 1);
    assert_eq!(
        matches!(
            client.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        ),
        expect_hrr,
    );
    assert_eq!(
        matches!(
            server.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        ),
        expect_hrr,
    );
    assert_eq!(
        client.quic_transport_parameters(),
        Some(version_info(selected, &offerings).as_slice())
    );
    assert_eq!(
        matches!(client.handshake_kind(), Some(HandshakeKind::Resumed)),
        expect_resume
    );
    assert_eq!(
        matches!(server.handshake_kind(), Some(HandshakeKind::Resumed)),
        expect_resume
    );
    let Connection::Client(client) = client else {
        unreachable!()
    };
    assert_eq!(client.is_early_data_accepted(), expect_early);
    assert_eq!(
        ticket_scope.tickets_read.load(Ordering::Relaxed) == 1,
        expect_ticket
    );
    assert!(ticket_scope.tickets_written.load(Ordering::Relaxed) > 0);
    for (client, server) in [
        (
            client_keys.handshake.unwrap(),
            server_keys.handshake.unwrap(),
        ),
        (
            client_keys.application.unwrap(),
            server_keys.application.unwrap(),
        ),
    ] {
        assert!(compatible(&*client.local.packet, &*server.remote.packet));
        assert!(compatible(&*server.local.packet, &*client.remote.packet));
    }
    let client_update = client_keys.updates.unwrap().next_packet_keys();
    let server_update = server_keys.updates.unwrap().next_packet_keys();
    assert!(compatible(&*client_update.local, &*server_update.remote));
    assert!(compatible(&*server_update.local, &*client_update.remote));
    let extra = usize::from(expect_hrr);
    assert_eq!(
        (client_keys.chunks, server_keys.chunks),
        (2 + extra, 3 + extra)
    );
    println!(
        "{original:?}→{selected:?} lookup={lookup:?} offered_ticket={expect_ticket} resumed={expect_resume} early={expect_early} hrr={expect_hrr} fragments={} chunks={}/{} ticket_version={selected:?} keys=handshake,1rtt,update PASS",
        client_hello.len(),
        client_keys.chunks,
        server_keys.chunks
    );
}

fn check_rejected_fragment(client: &ClientConfig, server: Arc<ServerConfig>) {
    let mut client = new_client(Arc::new(client.clone()), Version::V1);
    let mut server = ServerConnection::new(
        server,
        Version::V1,
        version_info(Version::V1, &[Version::V1, Version::V2]),
    )
    .unwrap();
    let mut hello = Vec::new();
    assert!(client.write_hs(&mut hello).is_none());
    server
        .read_hs_in_space(&hello[..1], Space::Initial)
        .unwrap();
    assert!(matches!(
        server.read_hs_in_space(&hello[1..], Space::Handshake),
        Err(rustls::Error::PeerMisbehaved(
            rustls::PeerMisbehaved::KeyEpochWithPendingFragment
        ))
    ));
    assert_eq!(
        server.alert(),
        Some(rustls::AlertDescription::UnexpectedMessage)
    );
    println!("ClientHello split across encryption spaces rejected PASS");
}

fn check_rejected_second_hello(client: &ClientConfig, server: Arc<ServerConfig>) {
    let mut client = new_client(Arc::new(client.clone()), Version::V1);
    let mut server = ServerConnection::new(
        server,
        Version::V1,
        version_info(Version::V2, &[Version::V1, Version::V2]),
    )
    .unwrap();
    server
        .set_quic_version_selector(|_| {
            Ok((
                Version::V2,
                version_info(Version::V2, &[Version::V1, Version::V2]),
            ))
        })
        .unwrap();

    let mut first_hello = Vec::new();
    assert!(client.write_hs(&mut first_hello).is_none());
    server
        .read_hs_in_space(&first_hello, Space::Initial)
        .unwrap();
    let mut retry = Vec::new();
    assert!(server.write_hs(&mut retry).is_none());
    assert!(!retry.is_empty());
    client.select_quic_version(Version::V2).unwrap();
    client.read_hs_in_space(&retry, Space::Initial).unwrap();
    assert!(client.select_quic_version(Version::V1).is_err());

    let mut second_hello = Vec::new();
    assert!(client.write_hs(&mut second_hello).is_none());
    let params = version_info(Version::V1, &[Version::V1, Version::V2]);
    let index = second_hello
        .windows(params.len())
        .position(|window| window == params)
        .expect("find transport parameters in the second ClientHello");
    second_hello[index + params.len() - 1] ^= 1;
    assert!(matches!(
        server.read_hs_in_space(&second_hello, Space::Initial),
        Err(rustls::Error::PeerMisbehaved(
            rustls::PeerMisbehaved::QuicTransportParametersDifferedOnRetry
        ))
    ));
    assert_eq!(
        server.alert(),
        Some(rustls::AlertDescription::IllegalParameter)
    );
    println!("Changed QUIC transport parameters after HRR rejected PASS");
}

fn check_explicit_initial_suite(roots: RootCertStore, cert: CertificateDer<'static>, key: Vec<u8>) {
    let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
    let suite = |id| {
        provider
            .cipher_suites
            .iter()
            .find(|suite| suite.suite() == id)
            .unwrap()
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap()
    };
    let initial = suite(CipherSuite::TLS13_AES_128_GCM_SHA256);
    let chacha = suite(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    let mut restricted = provider.as_ref().clone();
    restricted
        .cipher_suites
        .retain(|suite| suite.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    let restricted = Arc::new(restricted);
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(restricted.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(restricted)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], PrivatePkcs8KeyDer::from(key).into())
            .unwrap(),
    );
    let client_params = || version_info(Version::V1, &[Version::V1, Version::V2]);
    let name = || ServerName::try_from(NAME).unwrap();
    assert!(
        ClientConnection::new(client_config.clone(), Version::V1, name(), client_params()).is_err()
    );
    assert!(ServerConnection::new(server_config.clone(), Version::V1, client_params()).is_err());
    assert!(
        ClientConnection::new_with_initial_suite(
            client_config.clone(),
            Version::V1,
            name(),
            client_params(),
            chacha
        )
        .is_err()
    );
    assert!(
        ServerConnection::new_with_initial_suite(
            server_config.clone(),
            Version::V1,
            client_params(),
            chacha
        )
        .is_err()
    );
    let mut invalid_early_data = server_config.as_ref().clone();
    invalid_early_data.max_early_data_size = 1;
    assert!(
        ServerConnection::new_with_initial_suite(
            Arc::new(invalid_early_data),
            Version::V1,
            client_params(),
            initial
        )
        .is_err()
    );

    let mut client = ClientConnection::new_with_initial_suite(
        client_config,
        Version::V1,
        name(),
        client_params(),
        initial,
    )
    .unwrap();
    let mut server = ServerConnection::new_with_initial_suite(
        server_config,
        Version::V1,
        client_params(),
        initial,
    )
    .unwrap();
    server
        .set_quic_version_selector(|_| {
            Ok((
                Version::V2,
                version_info(Version::V2, &[Version::V1, Version::V2]),
            ))
        })
        .unwrap();

    let cid = b"initial connection ID";
    let client_initial = initial.keys(cid, Side::Client, Version::V1);
    let server_initial = initial.keys(cid, Side::Server, Version::V1);
    assert!(compatible(
        &*client_initial.local.packet,
        &*server_initial.remote.packet
    ));
    let mut hello = Vec::new();
    assert!(client.write_hs(&mut hello).is_none());
    server.read_hs_in_space(&hello, Space::Initial).unwrap();
    client.select_quic_version(Version::V2).unwrap();
    let mut client = Connection::Client(client);
    let mut server = Connection::Server(server);
    let mut client_keys = Flight::default();
    let mut server_keys = Flight::default();
    for _ in 0..16 {
        let server_progress = pump(&mut server, &mut client, &mut server_keys);
        let client_progress = pump(&mut client, &mut server, &mut client_keys);
        if !client_progress && !server_progress {
            break;
        }
    }
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(
        client.negotiated_cipher_suite().unwrap().suite(),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    );
    assert_eq!(
        server.negotiated_cipher_suite().unwrap().suite(),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    );
    let client_keys = client_keys.application.unwrap();
    let server_keys = server_keys.application.unwrap();
    assert!(compatible(
        &*client_keys.local.packet,
        &*server_keys.remote.packet
    ));
    assert!(compatible(
        &*server_keys.local.packet,
        &*client_keys.remote.packet
    ));
    println!("Explicit AES128 Initial and CHACHA-only TLS during v1→v2 PASS");
}

#[cfg(feature = "aws-lc-rs")]
use rustls::crypto::aws_lc_rs::Ticketer;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use rustls::crypto::ring::Ticketer;

fn main() {
    #[cfg(feature = "aws-lc-rs")]
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .unwrap();
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();

    let CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let mut client = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    client.enable_early_data = true;
    let mut server = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.max_early_data_size = u32::MAX;
    let mut stateless = server.clone();
    stateless.max_early_data_size = 0;
    stateless.ticketer = Ticketer::new().unwrap();
    let stateless = Arc::new(stateless);

    for (original, other) in [(Version::V1, Version::V2), (Version::V2, Version::V1)] {
        let control = ticket_caches();
        run(
            &client,
            Arc::new(server.clone()),
            control.clone(),
            Scenario {
                original,
                preferred: original,
                lookup: original,
                expect_ticket: false,
                expect_resume: false,
                expect_early: false,
            },
        );
        // A ticket for the original version can resume during a compatible switch.
        // Early keys are still original-version keys on both sides.
        run(
            &client,
            Arc::new(server.clone()),
            control,
            Scenario {
                original,
                preferred: other,
                lookup: original,
                expect_ticket: true,
                expect_resume: true,
                expect_early: true,
            },
        );

        let switched = ticket_caches();
        let server = Arc::new(server.clone());
        run(
            &client,
            server.clone(),
            switched.clone(),
            Scenario {
                original,
                preferred: other,
                lookup: original,
                expect_ticket: false,
                expect_resume: false,
                expect_early: false,
            },
        );
        run(
            &client,
            server.clone(),
            switched.clone(),
            Scenario {
                original: other,
                preferred: other,
                lookup: other,
                expect_ticket: true,
                expect_resume: true,
                expect_early: true,
            },
        );
        // Emulate an invalid externally implemented cache returning a ticket of the
        // negotiated version rather than the original version. The server must fall
        // back to a full handshake, including rejection of early data.
        run(
            &client,
            server,
            switched,
            Scenario {
                original,
                preferred: other,
                lookup: other,
                expect_ticket: true,
                expect_resume: false,
                expect_early: false,
            },
        );

        let stateless_cache = ticket_caches();
        println!("Checking stateless tickets with initial version {original:?}");
        for (preferred, lookup, expect_ticket, expect_resume) in [
            (original, original, false, false),
            (other, original, true, true),
            (other, other, true, false),
        ] {
            run(
                &client,
                stateless.clone(),
                stateless_cache.clone(),
                Scenario {
                    original,
                    preferred,
                    lookup,
                    expect_ticket,
                    expect_resume,
                    expect_early: false,
                },
            );
        }
    }

    let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
    let group = |name| {
        *provider
            .kx_groups
            .iter()
            .find(|group| group.name() == name)
            .unwrap()
    };
    let x25519 = group(NamedGroup::X25519);
    let p256 = group(NamedGroup::secp256r1);
    let mut client_provider = provider.as_ref().clone();
    client_provider.kx_groups = vec![p256, x25519];
    let mut server_provider = provider.as_ref().clone();
    server_provider.kx_groups = vec![x25519];
    let hrr_client = ClientConfig::builder_with_provider(Arc::new(client_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let hrr_server = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap(),
    );
    for (original, preferred) in [
        (Version::V1, Version::V1),
        (Version::V2, Version::V2),
        (Version::V1, Version::V2),
        (Version::V2, Version::V1),
    ] {
        run_case(
            &hrr_client,
            hrr_server.clone(),
            ticket_caches(),
            Scenario {
                original,
                preferred,
                lookup: original,
                expect_ticket: false,
                expect_resume: false,
                expect_early: false,
            },
            true,
        );
    }

    check_rejected_fragment(&client, Arc::new(server));
    check_rejected_second_hello(&hrr_client, hrr_server);
    check_explicit_initial_suite(roots, cert.der().clone(), signing_key.serialize_der());
}
