// Included in the candidate's disposable peer_conn_security_tests.rs.
#[tokio::test(start_paused = true)]
async fn dpi019_candidate_has_anonymous_noise_headers_after_join() {
    let client = context("dpi019-candidate.lab.test", Some("lab-shared"), 1);
    let server = context("dpi019-candidate.lab.test", Some("lab-shared"), 2);
    let client_store = Arc::new(PeerSessionStore::new());
    let server_store = Arc::new(PeerSessionStore::new());
    for (phase, hint) in [("fresh", None), ("reconnect", Some(2))] {
        let mut pair = HandshakePair::with_stores(
            client.clone(),
            server.clone(),
            client_store.clone(),
            server_store.clone(),
            hint,
        );
        pair.succeed().await;
        assert_eq!((pair.client.get_peer_id(), pair.server.get_peer_id()), (2, 1));
        let client_wire = pair.client_wire.lock().unwrap();
        let server_wire = pair.server_wire.lock().unwrap();
        assert_eq!((client_wire.len(), server_wire.len()), (4, 2));
        for packet in client_wire.iter().chain(server_wire.iter()) {
            let header = packet.peer_manager_header().unwrap();
            assert_eq!(header.from_peer_id.get(), 0);
            assert_eq!(header.to_peer_id.get(), 0);
        }
        println!(
            "DPI019_CANDIDATE {phase} client={} server={} exposed_peer_id_fields=0",
            client_wire.len(),
            server_wire.len()
        );
    }
}
