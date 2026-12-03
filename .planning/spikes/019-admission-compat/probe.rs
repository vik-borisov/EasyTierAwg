// Included in peer_conn_security_tests.rs of the isolated, pinned source.
use crate::tunnel::filter::{TunnelFilter, TunnelFilterChain};

struct AdmissionHeaderProbe {
    omit_peer_ids: bool,
}

impl TunnelFilter for AdmissionHeaderProbe {
    type FilterOutput = ();

    fn before_send(&self, mut packet: ZCPacket) -> Option<ZCPacket> {
        let header = packet.mut_peer_manager_header().unwrap();
        if self.omit_peer_ids
            && [
                PacketType::NoiseHandshakeMsg1 as u8,
                PacketType::NoiseHandshakeMsg2 as u8,
                PacketType::NoiseHandshakeMsg3 as u8,
            ]
            .contains(&header.packet_type)
        {
            header.from_peer_id.set(0);
            header.to_peer_id.set(0);
        }
        Some(packet)
    }

    fn filter_output(&self) {}
}

fn admission_headers(packets: &[ZCPacket]) -> Vec<[u32; 3]> {
    packets
        .iter()
        .map(|packet| {
            let header = packet.peer_manager_header().unwrap();
            [
                header.packet_type.into(),
                header.from_peer_id.get(),
                header.to_peer_id.get(),
            ]
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn dpi019_admission_wire_compatibility() {
    const NETWORK: &str = "dpi019.lab.test";
    for trial in 1..=3 {
        for (scenario, client_omits, server_omits, valid_secret, valid_pin) in [
            ("stock-stock", false, false, true, true),
            ("zero-stock", true, false, true, true),
            ("stock-zero", false, true, true, true),
            ("zero-zero", true, true, true, true),
            ("wrong-secret", false, false, false, true),
            ("wrong-pin", false, false, true, false),
        ] {
            let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
            let client_recorder = PacketRecorderTunnelFilter::new();
            let server_recorder = PacketRecorderTunnelFilter::new();
            let client_wire = client_recorder.sent.clone();
            let server_wire = server_recorder.sent.clone();
            let client_tunnel = TunnelWithFilter::new(
                client_tunnel,
                TunnelFilterChain::new(
                    AdmissionHeaderProbe {
                        omit_peer_ids: client_omits,
                    },
                    client_recorder,
                ),
            );
            let server_tunnel = TunnelWithFilter::new(
                server_tunnel,
                TunnelFilterChain::new(
                    AdmissionHeaderProbe {
                        omit_peer_ids: server_omits,
                    },
                    server_recorder,
                ),
            );
            let mut client_context = context(
                NETWORK,
                Some(if valid_secret { "lab-shared" } else { "lab-wrong" }),
                1,
            );
            client_context.pinned = Some(public_key(if valid_pin { 2 } else { 3 }));
            let server_context = context(NETWORK, Some("lab-shared"), 2);
            let mut pair = HandshakePair {
                client: PeerConn::new(
                    1,
                    Arc::new(client_context),
                    Box::new(client_tunnel),
                    Arc::new(PeerSessionStore::new()),
                ),
                server: PeerConn::new(
                    2,
                    Arc::new(server_context),
                    Box::new(server_tunnel),
                    Arc::new(PeerSessionStore::new()),
                ),
                client_wire,
                server_wire,
            };
            let (client, server) = pair.handshake().await;
            let client_headers = admission_headers(&pair.client_wire.lock().unwrap());
            let server_headers = admission_headers(&pair.server_wire.lock().unwrap());
            if client_omits {
                assert!(!client_headers.is_empty());
                assert!(client_headers.iter().all(|header| header[1..] == [0, 0]));
            }
            if server_omits {
                assert!(!server_headers.is_empty());
                assert!(server_headers.iter().all(|header| header[1..] == [0, 0]));
            }
            let client_error = client.as_ref().err().map(ToString::to_string);
            let server_error = server.as_ref().err().map(ToString::to_string);
            let admitted = client.is_ok() && server.is_ok();
            let client_remote = client.is_ok().then(|| pair.client.get_peer_id());
            let server_remote = server.is_ok().then(|| pair.server.get_peer_id());
            let server_root = pair
                .server
                .get_peer_session_store()
                .get(&SessionKey::new(NETWORK.to_owned(), 1))
                .is_some();
            println!(
                "DPI019 {}",
                serde_json::json!({
                    "trial": trial,
                    "scenario": scenario,
                    "admitted": admitted,
                    "client_remote": client_remote,
                    "server_remote": server_remote,
                    "server_root": server_root,
                    "client_error": client_error,
                    "server_error": server_error,
                    "client_headers": client_headers,
                    "server_headers": server_headers,
                })
            );
            assert_eq!(admitted, scenario == "stock-stock", "{scenario}");
            match scenario {
                "stock-stock" => {
                    assert_eq!((client_remote, server_remote), (Some(2), Some(1)));
                    assert!(server_root);
                }
                "zero-stock" | "zero-zero" => {
                    assert!(server_error.unwrap().contains("initiator peer_id mismatch"));
                    assert!(!server_root);
                }
                "stock-zero" => {
                    assert!(client_error.unwrap().contains("peer_id mismatch"));
                    assert!(server_remote.is_none());
                }
                "wrong-secret" | "wrong-pin" => {
                    assert!(client_remote.is_none());
                    assert!(server_remote.is_none());
                    assert!(!server_root);
                }
                _ => unreachable!(),
            }
        }
    }
}
