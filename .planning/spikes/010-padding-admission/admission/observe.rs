// Included only in disposable copies of peer_conn_security_tests.rs.
const DPI010_CLIENT_PEER: PeerId = 0x514b2ba1;
const DPI010_SERVER_PEER: PeerId = 0x7a31935d;
const DPI010_NETWORK: &str = "dpi010.lab.test";

fn dpi010_basic(secret: &str) -> SecurityContext {
    let mut setup = context(DPI010_NETWORK, Some(secret), 1);
    setup.inner = NoopPeerContext::new(setup.inner.network_identity());
    setup
}

fn dpi010_frames(packets: &[ZCPacket]) -> Vec<serde_json::Value> {
    use crate::packet::{PEER_MANAGER_HEADER_SIZE, TCP_TUNNEL_HEADER_SIZE};
    use crate::tunnel::framed::{TcpZCPacketToBytes, ZCPacketToBytes};

    packets.iter().enumerate().map(|(index, packet)| {
        let frame = TcpZCPacketToBytes.zcpacket_into_bytes(packet.clone()).unwrap();
        let prefix = TCP_TUNNEL_HEADER_SIZE;
        let header = &frame[prefix..prefix + PEER_MANAGER_HEADER_SIZE];
        let packet_header = packet.peer_manager_header().unwrap();
        let from = u32::from_le_bytes(header[..4].try_into().unwrap());
        let to = u32::from_le_bytes(header[4..8].try_into().unwrap());
        assert_eq!(packet_header.from_peer_id.get(), from);
        assert_eq!(packet_header.to_peer_id.get(), to);
        assert_eq!(packet_header.packet_type, header[8]);
        assert_eq!(frame.len() - prefix, u32::from_le_bytes(frame[..prefix].try_into().unwrap()) as usize);
        assert_eq!(packet.payload_len(), frame.len() - prefix - PEER_MANAGER_HEADER_SIZE);
        let header_hex = header.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        serde_json::json!({
            "frame": index + 1,
            "header_hex": header_hex,
            "from": from,
            "to": to,
            "packet_type": header[8],
            "tcp_frame_bytes": frame.len(),
            "noise_payload_bytes": packet.payload_len(),
        })
    }).collect()
}

async fn dpi010_record(
    trial: u8,
    scenario: &str,
    mut pair: HandshakePair,
    expected_admitted: bool,
) {
    pair.client.my_peer_id = DPI010_CLIENT_PEER;
    pair.server.my_peer_id = DPI010_SERVER_PEER;
    let (client, server) = pair.handshake().await;
    assert_eq!(client.is_ok(), expected_admitted, "{scenario}: {client:?}");
    assert_eq!(server.is_ok(), expected_admitted, "{scenario}: {server:?}");
    let client_remote = client.is_ok().then(|| pair.client.get_peer_id());
    let server_remote = server.is_ok().then(|| pair.server.get_peer_id());
    if expected_admitted {
        assert_eq!(client_remote, Some(DPI010_SERVER_PEER));
        assert_eq!(server_remote, Some(DPI010_CLIENT_PEER));
    }
    let responder_root = pair.server.get_peer_session_store()
        .get(&SessionKey::new(DPI010_NETWORK.to_owned(), DPI010_CLIENT_PEER)).is_some();
    if !expected_admitted {
        assert!(!responder_root);
    }
    if scenario == "credential-trusted" {
        assert_eq!(
            pair.server.noise_handshake_result.as_ref().unwrap().peer_identity_type,
            PeerIdentityType::Credential,
        );
    }
    let evidence = serde_json::json!({
        "trial": trial,
        "scenario": scenario,
        "client_admitted": client.is_ok(),
        "server_admitted": server.is_ok(),
        "client_authenticated_peer_id": client_remote,
        "server_authenticated_peer_id": server_remote,
        "responder_root": responder_root,
        "client_to_server": dpi010_frames(&pair.client_wire.lock().unwrap()),
        "server_to_client": dpi010_frames(&pair.server_wire.lock().unwrap()),
    });
    println!("DPI010 {evidence}");
}

#[tokio::test(start_paused = true)]
async fn dpi010_compare_admission_frames() {
    for trial in 1..=3 {
        let client = context(DPI010_NETWORK, Some("lab-shared"), 1);
        let server = context(DPI010_NETWORK, Some("lab-shared"), 2);
        let client_store = Arc::new(PeerSessionStore::new());
        let server_store = Arc::new(PeerSessionStore::new());
        for scenario in ["secure-fresh", "secure-repeat"] {
            let pair = HandshakePair::with_stores(
                client.clone(), server.clone(), client_store.clone(), server_store.clone(), None,
            );
            dpi010_record(trial, scenario, pair, true).await;
        }
        dpi010_record(trial, "basic-fresh",
            HandshakePair::new(dpi010_basic("lab-shared"), dpi010_basic("lab-shared")), true).await;
        dpi010_record(trial, "secure-wrong-secret",
            HandshakePair::new(context(DPI010_NETWORK, Some("lab-wrong"), 1), server.clone()), false).await;
        dpi010_record(trial, "basic-wrong-secret",
            HandshakePair::new(dpi010_basic("lab-wrong"), dpi010_basic("lab-shared")), false).await;

        let mut credential = context(DPI010_NETWORK, None, 1);
        credential.pinned = Some(public_key(2));
        let mut trusted_server = server.clone();
        trusted_server.trusted.push((public_key(1), DPI010_NETWORK.to_owned()));
        dpi010_record(trial, "credential-trusted",
            HandshakePair::new(credential.clone(), trusted_server), true).await;
        dpi010_record(trial, "credential-untrusted",
            HandshakePair::new(credential, server), false).await;
    }
}
