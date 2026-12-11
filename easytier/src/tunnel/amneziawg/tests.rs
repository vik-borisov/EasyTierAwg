use boringtun_amneziawg::{
    noise::{amnezia::AmneziaConfig, handshake::ObfuscationRanges},
    x25519::{PublicKey, StaticSecret},
};
use easytier_core::packet::{PEER_MANAGER_HEADER_SIZE, WG_TUNNEL_HEADER_SIZE};
use futures::StreamExt;
use rstest::rstest;
use tokio::net::UdpSocket;

use super::framing::FrameCodec;
use super::*;

#[tokio::test]
async fn advertised_awg_profile_is_selected_on_both_endpoints() {
    let default = Arc::new(AwgConfig::for_network("test-peer-mode", Some("shared")).unwrap());
    for mode in ["plain", "quic"] {
        let url = Url::parse(&format!("awg://127.0.0.1:0?profile={mode}")).unwrap();
        let mut listener = AwgListener::new(url, SocketContext::new(), default.clone());
        listener.listen().await.unwrap();
        let endpoint = listener.local_url();
        assert_eq!(endpoint.query(), Some(format!("profile={mode}").as_str()));
        let tunnel = connect(&endpoint, SocketContext::new(), default.clone())
            .await
            .unwrap();
        let (mut client_rx, mut client_tx) = tunnel.split();
        time::timeout(Duration::from_secs(5), async {
            client_tx
                .send(ZCPacket::new_with_payload(b"selected"))
                .await
                .unwrap();
            let AcceptedTransport::Tunnel { tunnel, .. } = listener.accept().await.unwrap() else {
                panic!("expected AWG");
            };
            let (mut server_rx, mut server_tx) = tunnel.split();
            assert_eq!(
                server_rx.next().await.unwrap().unwrap().payload(),
                b"selected"
            );
            server_tx
                .send(ZCPacket::new_with_payload(b"reply"))
                .await
                .unwrap();
            assert_eq!(client_rx.next().await.unwrap().unwrap().payload(), b"reply");
        })
        .await
        .expect("profile must carry bidirectional traffic");
    }
}

fn load_wire_profile(
    local: [u8; 32],
    peer: [u8; 32],
    imitation: Option<&str>,
    data_prefix: u16,
) -> anyhow::Result<Arc<AwgConfig>> {
    use std::io::Write;

    use base64::{Engine, engine::general_purpose::STANDARD};
    use easytier_core::config::toml::TomlConfig;

    use crate::instance::config::RuntimeAwgConfig;

    let mut file = tempfile::NamedTempFile::new()?;
    writeln!(
        file,
        r#"private_key = "{}"
peer_public_key = "{}"
header_protection_key = "{}"
jc = 2
jmin = 73
jmax = 90
s1 = 64
s2 = 64
s3 = 64
s4 = {data_prefix}
h1 = [100, 100]
h2 = [200, 200]
h3 = [300, 300]
h4 = [400, 400]"#,
        STANDARD.encode(local),
        STANDARD.encode(PublicKey::from(&StaticSecret::from(peer)).as_bytes()),
        STANDARD.encode([33; 32]),
    )?;
    if let Some(imitation) = imitation {
        writeln!(file, "protocol_imitation = \"{imitation}\"")?;
    }
    let path = toml::Value::String(file.path().to_str().unwrap().to_owned());
    let config = TomlConfig::new_from_str(&format!("amneziawg_profile = {path}"))?;
    Ok(RuntimeAwgConfig::load(&config)?.profile.unwrap())
}

#[test]
fn awg_profile_toml_keeps_default_and_rejects_unknown_imitation() {
    for protocol in [None, Some("none")] {
        assert!(load_wire_profile([11; 32], [22; 32], protocol, 64).is_ok());
    }
    assert!(load_wire_profile([11; 32], [22; 32], Some("auto"), 64).is_err());
    assert!(load_wire_profile([11; 32], [22; 32], Some("quic"), 0).is_err());
}

#[rstest]
#[case::first_attempt(false)]
#[case::lost_initiation(true)]
#[tokio::test]
async fn awg_quic_profile_over_ipv6(#[case] drop_first_initiation: bool) {
    use chacha20::{
        ChaCha20,
        cipher::{KeyIvInit, StreamCipher},
    };

    let server = load_wire_profile([22; 32], [11; 32], Some("quic"), 64).unwrap();
    let client = load_wire_profile([11; 32], [22; 32], Some("quic"), 64).unwrap();
    let loopback: SocketAddr = "[::1]:0".parse().unwrap();
    let mut listener = AwgListener::new(awg_url(loopback), SocketContext::new(), server);
    listener.listen().await.unwrap();
    let server_addr = resolve(&listener.local_url(), IpVersion::V6).await.unwrap();
    let relay = UdpSocket::bind(loopback).await.unwrap();
    let endpoint = awg_url(relay.local_addr().unwrap());

    let exchange = async {
        let tunnel = connect(&endpoint, SocketContext::new(), client)
            .await
            .unwrap();
        let (mut client_rx, mut client_tx) = tunnel.split();
        let request = [0xA5; 1500];
        client_tx
            .send(ZCPacket::new_with_payload(&request))
            .await
            .unwrap();
        let AcceptedTransport::Tunnel { tunnel, .. } = listener.accept().await.unwrap() else {
            panic!("expected AWG tunnel")
        };
        let (mut server_rx, mut server_tx) = tunnel.split();
        assert_eq!(server_rx.next().await.unwrap().unwrap().payload(), request);
        let reply = [0x6D; 1500];
        server_tx
            .send(ZCPacket::new_with_payload(&reply))
            .await
            .unwrap();
        assert_eq!(client_rx.next().await.unwrap().unwrap().payload(), reply);
    };
    let mut observed = Vec::new();
    let mut initials = 0;
    let mut initiations = 0;
    let forward = async {
        let mut client_addr = None;
        // One extra byte makes oversized datagrams observable even if the socket truncates.
        let mut buffer = [0; 1280 - 40 - 8 + 1];
        loop {
            let (size, source) = relay.recv_from(&mut buffer).await.unwrap();
            assert!((1..=1280 - 40 - 8).contains(&size), "UDP payload {size}");
            let from_server = source == server_addr;
            if buffer[0] & 0xc0 == 0xc0 {
                assert!(!from_server);
                assert_eq!(initials, initiations);
                assert_eq!(size, 1200, "QUIC Initial UDP payload");
                assert_eq!(&buffer[1..5], &[0, 0, 0, 1]);
                initials += 1;
            } else {
                assert_eq!(buffer[0] & 0xc0, 0x40, "QUIC short header");
                // Recover the configured H1/H2/H4 from the protected AWG header.
                let nonce: &[u8; 12] = buffer[..12].try_into().unwrap();
                let mut tag: [u8; 4] = buffer[64..68].try_into().unwrap();
                ChaCha20::new((&[33; 32]).into(), nonce.into()).apply_keystream(&mut tag);
                let tag = u32::from_le_bytes(tag);
                assert!(matches!(tag, 100 | 200 | 400), "protected AWG tag {tag}");
                observed.push((from_server, tag, size));
                if tag == 100 {
                    assert!(!from_server);
                    initiations += 1;
                    assert_eq!(initials, initiations, "each H1 follows one QUIC Initial");
                    if drop_first_initiation && initiations == 1 {
                        continue;
                    }
                }
            }
            let destination = if from_server {
                client_addr.unwrap()
            } else {
                client_addr = Some(source);
                server_addr
            };
            relay.send_to(&buffer[..size], destination).await.unwrap();
        }
    };
    tokio::select! {
        result = time::timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(1), exchange) => result.unwrap(),
        () = forward => unreachable!(),
    }
    assert_eq!(initials, if drop_first_initiation { 2 } else { 1 });
    assert!(observed.contains(&(false, 100, 64 + 148)));
    assert!(observed.contains(&(true, 200, 64 + 92)));
    for from_server in [false, true] {
        assert!(observed.contains(&(from_server, 400, 1232)), "{observed:?}");
    }
}

fn profiles(obfuscate: bool) -> (AwgConfig, AwgConfig) {
    let a = StaticSecret::from([11; 32]);
    let b = StaticSecret::from([22; 32]);
    let obfuscation = ObfuscationRanges::new(100, 101, 200, 201, 300, 301, 400, 401).unwrap();
    let (profile, prefixes, header_key) = if obfuscate {
        (
            AmneziaConfig::new(20, 24, 16, 64)
                .with_pre_handshake_junk(2, 73, 90, 0)
                .with_header_protection([33; 32])
                .with_content_padding_addition(4, 18, MAX_INNER_IP as u16)
                .with_random_trailers(true),
            [20, 24, 16, 64],
            Some([33; 32]),
        )
    } else {
        (AmneziaConfig::default(), [0; 4], None)
    };
    profile.validate().unwrap();
    let server = AwgConfig::test_peer(
        b.clone(),
        PublicKey::from(&a),
        obfuscation,
        profile.clone(),
        prefixes,
        obfuscate,
        header_key,
    );
    let client = AwgConfig::test_peer(
        a,
        PublicKey::from(&b),
        obfuscation,
        profile,
        prefixes,
        obfuscate,
        header_key,
    );
    (client, server)
}

#[rstest]
#[case("127.0.0.1:0")]
#[case("[::1]:0")]
#[tokio::test]
async fn awg_transport_bounds_and_bidirectional_frames(#[case] loopback: SocketAddr) {
    let (client, server) = profiles(true);
    let mut listener = AwgListener::new(awg_url(loopback), SocketContext::new(), Arc::new(server));
    listener.listen().await.unwrap();
    let endpoint = listener.local_url();
    let address = resolve(&endpoint, IpVersion::Both).await.unwrap();
    assert!(UdpSocket::bind(address).await.is_err());

    let junk = UdpSocket::bind(loopback).await.unwrap();
    for frame in [
        vec![],
        vec![0xFF; 3],
        vec![0xFF; MAX_UDP_PAYLOAD + 1],
        vec![0xFF; 4096],
    ] {
        junk.send_to(&frame, address).await.unwrap();
    }
    assert!(
        time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );

    let client = connect(&endpoint, SocketContext::new(), Arc::new(client))
        .await
        .unwrap();
    let (mut client_rx, mut client_tx) = client.split();
    let capacity = MAX_INNER_IP - WG_TUNNEL_HEADER_SIZE - PEER_MANAGER_HEADER_SIZE;
    let fragmented = vec![0x7E; 1500];
    let boundary = vec![0x6D; capacity];
    client_tx
        .send(ZCPacket::new_with_payload(&fragmented))
        .await
        .unwrap();
    client_tx
        .send(ZCPacket::new_with_payload(&boundary))
        .await
        .unwrap();

    let accepted = time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let AcceptedTransport::Tunnel { tunnel, .. } = accepted else {
        panic!("expected AWG tunnel")
    };
    assert_eq!(tunnel.info().unwrap().tunnel_type, "awg");
    assert_eq!(listener.connection_counter().get(), Some(1));
    let (mut server_rx, mut server_tx) = tunnel.split();
    let first = time::timeout(Duration::from_secs(1), server_rx.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let second = time::timeout(Duration::from_secs(1), server_rx.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        (first.payload() == fragmented && second.payload() == boundary)
            || (first.payload() == boundary && second.payload() == fragmented)
    );
    server_tx
        .send(ZCPacket::new_with_payload(b"return"))
        .await
        .unwrap();
    let reply = time::timeout(Duration::from_secs(1), client_rx.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply.payload(), b"return");
    assert!(
        time::timeout(Duration::from_millis(100), server_rx.next())
            .await
            .is_err()
    );

    drop(listener);
    let closed = time::timeout(Duration::from_secs(1), server_rx.next())
        .await
        .unwrap();
    assert!(closed.is_none());
}

#[tokio::test]
async fn awg_transport_rejects_mismatched_profile() {
    let (mut client, server) = profiles(true);
    client.obfuscation = ObfuscationRanges::new(110, 111, 200, 201, 300, 301, 400, 401).unwrap();
    let mut listener = AwgListener::new(
        Url::parse("awg://127.0.0.1:0").unwrap(),
        SocketContext::new(),
        Arc::new(server),
    );
    listener.listen().await.unwrap();
    let endpoint = listener.local_url();
    let client = time::timeout(
        Duration::from_secs(1),
        connect(&endpoint, SocketContext::new(), Arc::new(client)),
    );
    let server = time::timeout(Duration::from_secs(1), listener.accept());
    let (client, server) = tokio::join!(client, server);
    assert!(client.is_err());
    assert!(server.is_err());
    assert_eq!(listener.connection_counter().get(), Some(0));
}

#[tokio::test]
async fn awg_transport_retries_lost_handshake() {
    let (client, server) = profiles(false);
    let loopback = Url::parse("awg://127.0.0.1:0").unwrap();
    let mut listener = AwgListener::new(loopback, SocketContext::new(), Arc::new(server));
    listener.listen().await.unwrap();

    let server = resolve(&listener.local_url(), IpVersion::V4).await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = awg_url(relay.local_addr().unwrap());
    let _relay = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut buffer = [0; MAX_UDP_PAYLOAD];
        let (size, client) = relay.recv_from(&mut buffer).await.unwrap();
        // The profile has no junk burst. This is the initial handshake packet.
        assert_eq!(size, 148);
        loop {
            let (size, source) = relay.recv_from(&mut buffer).await.unwrap();
            let destination = if source == server { client } else { server };
            relay.send_to(&buffer[..size], destination).await.unwrap();
        }
    }));

    let client = connect(&endpoint, SocketContext::new(), Arc::new(client))
        .await
        .unwrap();
    let (_client_rx, mut client_tx) = client.split();
    client_tx
        .send(ZCPacket::new_with_payload(b"after retry"))
        .await
        .unwrap();
    let accepted = time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let AcceptedTransport::Tunnel { tunnel, .. } = accepted else {
        panic!("expected AWG tunnel")
    };
    let (mut server_rx, _) = tunnel.split();
    let packet = time::timeout(Duration::from_secs(1), server_rx.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(packet.payload(), b"after retry");
}

#[test]
fn awg_frame_at_path_budget_is_borrowed() {
    let mut sender = FrameCodec::default();
    let payload = [0x26; MAX_INNER_IP - WG_TUNNEL_HEADER_SIZE - PEER_MANAGER_HEADER_SIZE];
    let frame = FrameCodec::prepare(ZCPacket::new_with_payload(&payload)).unwrap();
    let records = sender.encode(&frame, MAX_INNER_IP).unwrap();

    assert_eq!(frame.len(), MAX_INNER_IP);
    assert_eq!(records.len(), 1);
    assert!(std::ptr::eq(&records[0], &frame));
}

#[test]
fn awg_fragments_are_reassembled_out_of_order() {
    let mut sender = FrameCodec::default();
    let mut receiver = FrameCodec::default();
    let payload: Vec<u8> = (0..1600).map(|index| index as u8).collect();
    let frame = FrameCodec::prepare(ZCPacket::new_with_payload(&payload)).unwrap();
    let fragments = sender.encode(&frame, 400).unwrap();
    assert!(fragments.len() > 2);
    assert!(fragments.iter().all(|fragment| fragment.len() <= 400));
    for fragment in fragments.iter().skip(1).rev() {
        assert!(receiver.decode(fragment).is_none());
    }
    assert!(receiver.decode(&fragments[1]).is_none());
    let packet = receiver.decode(&fragments[0]).unwrap();
    assert_eq!(packet.payload(), payload);
}

#[test]
fn awg_malformed_fragments_do_not_poison_valid_reassembly() {
    let mut sender = FrameCodec::default();
    let mut receiver = FrameCodec::default();
    let payload = [0x26; 1400];
    let frame = FrameCodec::prepare(ZCPacket::new_with_payload(&payload)).unwrap();
    let fragments = sender.encode(&frame, MAX_INNER_IP).unwrap();
    let mut invalid = fragments[0].to_vec();
    let ip_header_len = usize::from(invalid[0] & 0x0f) * 4;
    invalid[ip_header_len + 8..ip_header_len + 10].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(receiver.decode(&invalid).is_none());
    assert!(receiver.decode(&fragments[0]).is_none());
    assert_eq!(receiver.decode(&fragments[1]).unwrap().payload(), payload);
}

#[test]
fn awg_network_keys_match_across_roles_and_separate_networks() {
    for secret in [Some("mesh-test-secret"), None] {
        let a = AwgConfig::for_network("network-one", secret).unwrap();
        let b = AwgConfig::for_network("network-one", secret).unwrap();
        let other = AwgConfig::for_network("network-two", secret).unwrap();
        let rotated = AwgConfig::for_network("network-one", Some("rotated-test-secret")).unwrap();
        assert!(a.ingress_profile().2.is_some());
        assert_eq!(a.ingress_profile().2, b.ingress_profile().2);
        assert_ne!(a.ingress_profile().2, other.ingress_profile().2);
        assert_ne!(a.ingress_profile().2, rotated.ingress_profile().2);
        let (initiator, expected_responder) = a.keys(false);
        let (responder, expected_initiator) = b.keys(true);
        assert_eq!(PublicKey::from(initiator), expected_initiator);
        assert_eq!(PublicKey::from(responder), expected_responder);
        assert_ne!(expected_initiator, expected_responder);
        assert_ne!(other.keys(false).1, expected_responder);
    }
}

#[tokio::test]
async fn awg_network_default_accepts_two_live_peers() {
    let config = Arc::new(AwgConfig::for_network("multi-peer", Some("mesh-test-secret")).unwrap());
    let mut listener = AwgListener::new(
        Url::parse("awg://127.0.0.1:0").unwrap(),
        SocketContext::new(),
        config.clone(),
    );
    listener.listen().await.unwrap();
    let endpoint = listener.local_url();
    let connect_peers = tokio::join!(
        connect(&endpoint, SocketContext::new(), config.clone()),
        connect(&endpoint, SocketContext::new(), config),
    );
    let first = connect_peers.0.unwrap();
    let second = connect_peers.1.unwrap();
    let (_first_rx, mut first_tx) = first.split();
    let (_second_rx, mut second_tx) = second.split();
    first_tx
        .send(ZCPacket::new_with_payload(b"first"))
        .await
        .unwrap();
    second_tx
        .send(ZCPacket::new_with_payload(b"second"))
        .await
        .unwrap();

    let mut received = Vec::new();
    let mut keep_open = Vec::new();
    for _ in 0..2 {
        let accepted = time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let AcceptedTransport::Tunnel { tunnel, .. } = accepted else {
            panic!("expected AWG tunnel")
        };
        let (mut rx, tx) = tunnel.split();
        let packet = time::timeout(Duration::from_secs(1), rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        received.push(packet.payload().to_vec());
        keep_open.push((rx, tx));
    }
    received.sort_unstable();
    assert_eq!(received, [b"first".to_vec(), b"second".to_vec()]);
    assert_eq!(listener.connection_counter().get(), Some(2));
}

#[cfg(unix)]
#[rstest]
#[case::ordinary("")]
#[case::quic(r#"amneziawg_protocol_imitation = "quic""#)]
#[tokio::test]
async fn awg_retries_a_frame_after_the_udp_mtu_decreases(#[case] selection: &str) {
    use std::sync::atomic::AtomicUsize;

    use easytier_core::config::toml::TomlConfig;

    use crate::instance::config::RuntimeAwgConfig;

    struct MtuLimitedSocket {
        inner: UdpSocket,
        limit: AtomicUsize,
    }

    #[async_trait]
    impl VirtualUdpSocket for MtuLimitedSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.inner.local_addr()
        }

        async fn send_to(&self, payload: &[u8], remote: SocketAddr) -> io::Result<usize> {
            if payload.len() > self.limit.load(Ordering::Relaxed) {
                return Err(io::Error::from_raw_os_error(nix::libc::EMSGSIZE));
            }
            self.inner.send_to(payload, remote).await
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.inner.recv_from(buf).await
        }
    }

    let native_config = TomlConfig::new_from_str(&format!(
        "{selection}
[network_identity]
network_name = 'path-mtu'
network_secret = 'mesh-test-secret'"
    ))
    .unwrap();
    let config = RuntimeAwgConfig::load(&native_config)
        .unwrap()
        .profile
        .unwrap();
    let mut listener = AwgListener::new(
        Url::parse("awg://127.0.0.1:0").unwrap(),
        SocketContext::new(),
        config.clone(),
    );
    listener.listen().await.unwrap();
    let socket = Arc::new(MtuLimitedSocket {
        inner: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        limit: AtomicUsize::new(MAX_UDP_PAYLOAD),
    });
    let path = UdpPath {
        socket: socket.clone(),
        remote: resolve(&listener.local_url(), IpVersion::V4).await.unwrap(),
        source_ip: None,
    };
    let mut session = Session::new(&config, None).unwrap();
    // BoringTun owns this large record while waiting for a session. A newer
    // path estimate must not truncate it when the handshake response drains it.
    let queued = [0x73; 1060];
    session
        .encapsulate(&path, ZCPacket::new_with_payload(&queued))
        .await
        .unwrap();
    session.udp_budget.store(720, Ordering::Relaxed);
    time::timeout(Duration::from_secs(2), session.dial(&path))
        .await
        .unwrap()
        .unwrap();
    let accepted = time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let AcceptedTransport::Tunnel { tunnel, .. } = accepted else {
        panic!("expected AWG tunnel")
    };
    let expected_profile = if selection.is_empty() {
        "plain"
    } else {
        "quic"
    };
    assert_eq!(tunnel.metadata().profile, Some(expected_profile));
    let client_metadata = session.metadata();
    assert_eq!(client_metadata.profile, Some(expected_profile));
    let client_frame_limit = client_metadata.unfragmented_frame_bytes.unwrap();
    let server_frame_limit = tunnel.metadata().unfragmented_frame_bytes.unwrap();
    let (mut receiver, _sender) = tunnel.split();
    let received = time::timeout(Duration::from_secs(1), receiver.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(received.payload(), queued);

    session.reset_path_budget();
    let initial_limit = client_frame_limit().unwrap();
    assert_eq!(server_frame_limit(), Some(initial_limit));
    socket.limit.store(720, Ordering::Relaxed);
    let payload = [0x5F; 1380];
    session
        .encapsulate(&path, ZCPacket::new_with_payload(&payload))
        .await
        .unwrap();
    let received = time::timeout(Duration::from_secs(1), receiver.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(received.payload(), payload);
    let reduced = session.udp_budget.load(Ordering::Relaxed);
    assert!(reduced < MAX_UDP_PAYLOAD);
    assert_eq!(
        client_frame_limit(),
        Some((Session::max_inner(reduced) - WG_TUNNEL_HEADER_SIZE) as u32)
    );
    assert!(client_frame_limit().unwrap() < initial_limit);
    assert_eq!(server_frame_limit(), Some(initial_limit));
}
