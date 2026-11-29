use std::sync::atomic::AtomicBool;

use easytier_core::tunnel::{ZCPacketSink, ZCPacketStream};
use futures::StreamExt;
use tokio::net::UdpSocket;

use super::*;

async fn exchange(
    tx: &mut (impl ZCPacketSink + Unpin),
    rx: &mut (impl ZCPacketStream + Unpin),
    payload: &[u8],
) {
    tx.send(ZCPacket::new_with_payload(payload)).await.unwrap();
    let packet = time::timeout(Duration::from_secs(2), rx.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(packet.payload(), payload);
}

async fn accept(
    listener: &mut AwgListener,
    tx: &mut (impl ZCPacketSink + Unpin),
    payload: &[u8],
) -> Box<dyn Tunnel> {
    tx.send(ZCPacket::new_with_payload(payload)).await.unwrap();
    let accepted = time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let AcceptedTransport::Tunnel { tunnel, .. } = accepted else {
        panic!("expected an AWG tunnel");
    };
    tunnel
}

#[tokio::test]
async fn awg_listener_keeps_two_peers_live_through_authenticated_roaming() {
    let profile = Arc::new(AwgConfig::for_network("mesh", Some("shared-test-secret")).unwrap());
    let mut listener = AwgListener::new(
        Url::parse("awg://127.0.0.1:0").unwrap(),
        SocketContext::new(),
        profile.clone(),
    );
    listener.listen().await.unwrap();
    let endpoint = listener.local_url();
    let server = resolve(&endpoint, IpVersion::V4).await.unwrap();

    let client_a = connect(&endpoint, SocketContext::new(), profile.clone())
        .await
        .unwrap();
    let (mut client_a_rx, mut client_a_tx) = client_a.split();
    let server_a = accept(&mut listener, &mut client_a_tx, b"first peer").await;
    let (mut server_a_rx, mut server_a_tx) = server_a.split();
    assert_eq!(
        server_a_rx.next().await.unwrap().unwrap().payload(),
        b"first peer"
    );

    // The front socket keeps the same endpoint from the dialer's perspective.
    // The listener sees a different UDP source port after the relay switches.
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let new = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_url = awg_url(front.local_addr().unwrap());
    let switched = Arc::new(AtomicBool::new(false));
    let relay_switched = switched.clone();
    let _relay = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut input = [0; MAX_UDP_PAYLOAD];
        let mut old_output = [0; MAX_UDP_PAYLOAD];
        let mut new_output = [0; MAX_UDP_PAYLOAD];
        let mut client = None;
        loop {
            tokio::select! {
                packet = front.recv_from(&mut input) => {
                    let (size, source) = packet.unwrap();
                    client = Some(source);
                    let uplink = if relay_switched.load(Ordering::Relaxed) { &new } else { &old };
                    uplink.send_to(&input[..size], server).await.unwrap();
                }
                packet = old.recv_from(&mut old_output) => {
                    let (size, _) = packet.unwrap();
                    if let Some(client) = client.filter(|_| !relay_switched.load(Ordering::Relaxed)) {
                        front.send_to(&old_output[..size], client).await.unwrap();
                    }
                }
                packet = new.recv_from(&mut new_output) => {
                    let (size, _) = packet.unwrap();
                    if let Some(client) = client {
                        front.send_to(&new_output[..size], client).await.unwrap();
                    }
                }
            }
        }
    }));

    let client_b = connect(&relay_url, SocketContext::new(), profile)
        .await
        .unwrap();
    let (mut client_b_rx, mut client_b_tx) = client_b.split();
    let server_b = accept(&mut listener, &mut client_b_tx, b"second peer").await;
    let (mut server_b_rx, mut server_b_tx) = server_b.split();
    assert_eq!(
        server_b_rx.next().await.unwrap().unwrap().payload(),
        b"second peer"
    );
    assert_eq!(listener.connection_counter().get(), Some(2));

    switched.store(true, Ordering::Relaxed);
    exchange(
        &mut client_b_tx,
        &mut server_b_rx,
        b"second peer after roaming",
    )
    .await;
    exchange(&mut server_b_tx, &mut client_b_rx, b"reply to new address").await;
    exchange(
        &mut server_a_tx,
        &mut client_a_rx,
        b"first peer still connected",
    )
    .await;
    assert_eq!(listener.connection_counter().get(), Some(2));
}
