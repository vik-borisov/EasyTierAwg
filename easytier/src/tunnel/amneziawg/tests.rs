use boringtun_amneziawg::{
    noise::{amnezia::AmneziaConfig, handshake::ObfuscationRanges},
    x25519::StaticSecret,
};
use futures::StreamExt;
use rstest::rstest;
use tokio::net::UdpSocket;

use super::*;

fn profiles() -> (AwgConfig, AwgConfig) {
    let a = StaticSecret::from([11; 32]);
    let b = StaticSecret::from([22; 32]);
    let obfuscation = ObfuscationRanges::new(100, 101, 200, 201, 300, 301, 400, 401).unwrap();
    let profile = AmneziaConfig::new(20, 24, 16, 64)
        .with_pre_handshake_junk(2, 73, 90, 0)
        .with_header_protection([33; 32])
        .with_content_padding_addition(4, 18, MAX_INNER_IP as u16)
        .with_random_trailers(true);
    profile.validate().unwrap();
    let server = AwgConfig {
        peer_public_key: PublicKey::from(&a),
        private_key: b.clone(),
        obfuscation,
        profile: profile.clone(),
    };
    let client = AwgConfig {
        peer_public_key: PublicKey::from(&b),
        private_key: a,
        obfuscation,
        profile,
    };
    (client, server)
}

#[rstest]
#[case("127.0.0.1:0")]
#[case("[::1]:0")]
#[tokio::test]
async fn awg_transport_bounds_and_bidirectional_frames(#[case] loopback: SocketAddr) {
    let (client, server) = profiles();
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
    let capacity = MAX_INNER_IP - MIN_MESH_FRAME;
    client_tx
        .send(ZCPacket::new_with_payload(&vec![0; capacity + 1]))
        .await
        .unwrap();
    let boundary = vec![0x6D; capacity];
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
    let packet = time::timeout(Duration::from_secs(1), server_rx.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(packet.payload(), boundary);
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
    let (mut client, server) = profiles();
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
    let (mut client, mut server) = profiles();
    client.profile = AmneziaConfig::default();
    server.profile = AmneziaConfig::default();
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
