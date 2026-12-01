use super::*;
use crate::{
    peers::{
        context::{NetworkIdentity, PeerContext},
        test_support::NoopPeerContext,
    },
    tunnel::{
        filter::{PacketRecorderTunnelFilter, TunnelWithFilter},
        ring::create_ring_tunnel_pair,
    },
};
use hmac::Hmac;
use sha2::Sha256;
use std::sync::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone)]
struct SecurityContext {
    inner: NoopPeerContext,
    pinned: Option<[u8; 32]>,
    trusted: Vec<([u8; 32], String)>,
    legacy_hmac_digest: bool,
}

fn public_key(key: u8) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from([key; 32])).to_bytes()
}

fn context(name: &str, secret: Option<&str>, key: u8) -> SecurityContext {
    let identity = match secret {
        Some(secret) => NetworkIdentity::new(name.to_owned(), secret.to_owned()),
        None => NetworkIdentity::new_credential(name.to_owned()),
    };
    SecurityContext {
        inner: NoopPeerContext::new(identity).with_secure_mode(
            crate::proto::common::SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode([key; 32])),
                local_public_key: Some(BASE64_STANDARD.encode(public_key(key))),
            },
        ),
        pinned: None,
        trusted: vec![],
        legacy_hmac_digest: false,
    }
}

impl PeerContext for SecurityContext {
    fn network_identity(&self) -> NetworkIdentity {
        self.inner.network_identity()
    }
    fn flags(&self) -> crate::proto::common::Flags {
        self.inner.flags()
    }
    fn secure_mode(&self) -> Option<crate::proto::common::SecureModeConfig> {
        self.inner.secure_mode()
    }
    fn secret_proof(&self, challenge: &[u8]) -> Option<Hmac<Sha256>> {
        self.inner.secret_proof(challenge)
    }
    fn pinned_remote_static_pubkey(&self, _: Option<&TunnelInfo>) -> Option<String> {
        self.pinned.map(|key| BASE64_STANDARD.encode(key))
    }
    fn is_pubkey_trusted(&self, key: &[u8], network: &str) -> bool {
        self.trusted
            .iter()
            .any(|(trusted, name)| trusted.as_slice() == key && name == network)
    }

    fn hmac_secret_digest(&self) -> bool {
        self.legacy_hmac_digest
    }

    fn secret_digest(&self, network: &NetworkIdentity) -> Vec<u8> {
        if self.legacy_hmac_digest {
            // Legacy guest contexts can produce a nonzero name HMAC with an
            // empty secret. Secure credential identity must ignore that value.
            vec![42; 32]
        } else {
            self.inner.secret_digest(network)
        }
    }
}

struct HandshakePair {
    client: PeerConn,
    server: PeerConn,
    client_wire: Arc<Mutex<Vec<ZCPacket>>>,
    server_wire: Arc<Mutex<Vec<ZCPacket>>>,
}

impl HandshakePair {
    fn new(client: SecurityContext, server: SecurityContext) -> Self {
        Self::with_stores(
            client,
            server,
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
            None,
        )
    }

    fn with_stores(
        client: SecurityContext,
        server: SecurityContext,
        client_store: Arc<PeerSessionStore>,
        server_store: Arc<PeerSessionStore>,
        hint: Option<PeerId>,
    ) -> Self {
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let client_recorder = PacketRecorderTunnelFilter::new();
        let server_recorder = PacketRecorderTunnelFilter::new();
        let client_wire = client_recorder.sent.clone();
        let server_wire = server_recorder.sent.clone();
        Self {
            client: PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(client),
                Box::new(TunnelWithFilter::new(client_tunnel, client_recorder)),
                hint,
                client_store,
                PeerConnectionOrigin::Manual,
            ),
            server: PeerConn::new(
                2,
                Arc::new(server),
                Box::new(TunnelWithFilter::new(server_tunnel, server_recorder)),
                server_store,
            ),
            client_wire,
            server_wire,
        }
    }

    async fn handshake(&mut self) -> (Result<(), Error>, Result<(), Error>) {
        timeout(Duration::from_secs(10), async {
            tokio::join!(
                self.client.do_handshake_as_client(),
                self.server.do_handshake_as_server_ext(|_, _| Ok(()))
            )
        })
        .await
        .expect("in-memory handshake must finish within its own deadline")
    }

    async fn succeed(&mut self) {
        let (client, server) = self.handshake().await;
        client.unwrap();
        server.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn same_network_admins_join_existing_root_and_refresh_on_restart() {
    let client = context("private-network", Some("shared-secret"), 1);
    let server = context("private-network", Some("shared-secret"), 2);
    let client_store = Arc::new(PeerSessionStore::new());
    let server_store = Arc::new(PeerSessionStore::new());
    let mut first = HandshakePair::with_stores(
        client.clone(),
        server.clone(),
        client_store.clone(),
        server_store.clone(),
        None,
    );
    first.succeed().await;
    let client_session = first
        .client
        .noise_handshake_result
        .as_ref()
        .unwrap()
        .session
        .clone();
    let server_session = first
        .server
        .noise_handshake_result
        .as_ref()
        .unwrap()
        .session
        .clone();
    assert_eq!(client_session.root_key(), server_session.root_key());
    assert!(first.client.matches_local_network_secret());
    assert!(first.server.matches_local_network_secret());
    assert_eq!(
        first
            .client
            .noise_handshake_result
            .as_ref()
            .unwrap()
            .secure_auth_level,
        SecureAuthLevel::NetworkSecretConfirmed
    );
    assert_eq!(
        first
            .server
            .noise_handshake_result
            .as_ref()
            .unwrap()
            .secure_auth_level,
        SecureAuthLevel::NetworkSecretConfirmed
    );

    let mut resumed = HandshakePair::with_stores(
        client.clone(),
        server.clone(),
        client_store,
        server_store.clone(),
        Some(2),
    );
    resumed.succeed().await;
    let resumed_client = &resumed
        .client
        .noise_handshake_result
        .as_ref()
        .unwrap()
        .session;
    let resumed_server = &resumed
        .server
        .noise_handshake_result
        .as_ref()
        .unwrap()
        .session;
    assert!(Arc::ptr_eq(&client_session, resumed_client));
    assert!(Arc::ptr_eq(&server_session, resumed_server));
    assert_eq!(client_session.root_key(), resumed_client.root_key());
    assert_eq!(
        client_session.session_generation(),
        resumed_client.session_generation()
    );

    // A restarted initiator may have sent nonces the responder never saw.
    // Authenticated Sync must establish a fresh root and generation.
    let previous_root = server_session.root_key();
    let previous_generation = server_session.session_generation();
    let mut restarted = HandshakePair::with_stores(
        client,
        server,
        Arc::new(PeerSessionStore::new()),
        server_store,
        Some(2),
    );
    restarted.succeed().await;
    let restarted_client = &restarted
        .client
        .noise_handshake_result
        .as_ref()
        .unwrap()
        .session;
    let restarted_server = &restarted
        .server
        .noise_handshake_result
        .as_ref()
        .unwrap()
        .session;
    assert_eq!(restarted_client.root_key(), restarted_server.root_key());
    assert_ne!(restarted_server.root_key(), previous_root);
    assert!(restarted_server.session_generation() > previous_generation);
    assert_eq!(
        restarted_client.session_generation(),
        restarted_server.session_generation()
    );
    assert!(!Arc::ptr_eq(&server_session, restarted_server));
    assert!(!server_session.is_valid());
}

#[tokio::test(start_paused = true)]
async fn pinned_admin_and_trusted_credential_authenticate_both_sides() {
    let mut credential = context("private-network", None, 1);
    credential.pinned = Some(public_key(2));
    let mut admin = context("private-network", Some("shared-secret"), 2);
    admin
        .trusted
        .push((public_key(1), "private-network".to_owned()));
    let mut pair = HandshakePair::new(credential, admin);
    pair.succeed().await;
    assert_eq!(
        pair.client
            .noise_handshake_result
            .as_ref()
            .unwrap()
            .secure_auth_level,
        SecureAuthLevel::PeerVerified
    );
    assert_eq!(
        pair.server
            .noise_handshake_result
            .as_ref()
            .unwrap()
            .secure_auth_level,
        SecureAuthLevel::PeerVerified
    );
    assert_eq!(
        pair.server
            .noise_handshake_result
            .as_ref()
            .unwrap()
            .peer_identity_type,
        PeerIdentityType::Credential
    );
}

#[tokio::test(start_paused = true)]
async fn trusted_static_key_cannot_override_a_presented_wrong_network_secret() {
    let mut client = context("private-network", Some("wrong-secret"), 1);
    client.pinned = Some(public_key(2));
    let mut server = context("private-network", Some("shared-secret"), 2);
    server
        .trusted
        .push((public_key(1), "private-network".to_owned()));
    let server_store = Arc::new(PeerSessionStore::new());
    let mut pair = HandshakePair::with_stores(
        client,
        server,
        Arc::new(PeerSessionStore::new()),
        server_store.clone(),
        None,
    );
    let (client_result, server_result) = pair.handshake().await;
    assert!(client_result.is_err());
    assert!(server_result.is_err());
    assert!(
        server_store
            .get(&SessionKey::new("private-network".to_owned(), 1))
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn credential_without_secret_stays_zero_tag_with_legacy_hmac_digest() {
    let mut credential = context("private-network", None, 1);
    credential.pinned = Some(public_key(2));
    credential.legacy_hmac_digest = true;
    let mut admin = context("private-network", Some("shared-secret"), 2);
    admin
        .trusted
        .push((public_key(1), "private-network".to_owned()));
    let mut pair = HandshakePair::new(credential, admin);
    pair.succeed().await;
    let remote = pair.server.noise_handshake_result.as_ref().unwrap();
    assert_eq!(remote.peer_identity_type, PeerIdentityType::Credential);
    assert_eq!(remote.secret_digest, vec![0; 32]);
}

#[tokio::test(start_paused = true)]
async fn untrusted_credential_and_wrong_secret_never_create_a_responder_root() {
    for client in [
        context("private-network", None, 1),
        context("private-network", Some("wrong-secret"), 1),
    ] {
        let server_store = Arc::new(PeerSessionStore::new());
        let mut pair = HandshakePair::with_stores(
            client,
            context("private-network", Some("shared-secret"), 2),
            Arc::new(PeerSessionStore::new()),
            server_store.clone(),
            None,
        );
        let (client_result, server_result) = pair.handshake().await;
        assert!(server_result.is_err());
        assert!(client_result.is_err());
        assert!(
            server_store
                .get(&SessionKey::new("private-network".to_owned(), 1))
                .is_none()
        );
        assert!(pair.server.noise_handshake_result.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn rejected_identity_preserves_existing_responder_root_and_generation() {
    let store = Arc::new(PeerSessionStore::new());
    let key = SessionKey::new("private-network".to_owned(), 1);
    let existing = store
        .upsert_responder_session(
            &key,
            None,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            Some(public_key(1)),
        )
        .unwrap()
        .session;
    let root = existing.root_key();
    let generation = existing.session_generation();
    let expected_next_epoch = existing.next_sync_epoch();
    let mut pair = HandshakePair::with_stores(
        context("private-network", Some("wrong-secret"), 1),
        context("private-network", Some("shared-secret"), 2),
        Arc::new(PeerSessionStore::new()),
        store.clone(),
        Some(2),
    );
    let (_, server_result) = pair.handshake().await;
    assert!(server_result.is_err());
    let preserved = store.get(&key).unwrap();
    assert!(Arc::ptr_eq(&existing, &preserved));
    assert_eq!(preserved.root_key(), root);
    assert_eq!(preserved.session_generation(), generation);
    assert_eq!(
        preserved.next_sync_epoch(),
        expected_next_epoch,
        "rejected identities must not advance the cached session epoch"
    );
    assert!(preserved.is_valid());
}

#[tokio::test(start_paused = true)]
async fn rejected_identity_cannot_bind_an_unbound_cached_static_key() {
    let store = Arc::new(PeerSessionStore::new());
    let key = SessionKey::new("private-network".to_owned(), 1);
    let existing = store
        .upsert_responder_session(&key, None, "aes-gcm".to_owned(), "aes-gcm".to_owned(), None)
        .unwrap()
        .session;
    let mut pair = HandshakePair::with_stores(
        context("private-network", Some("wrong-secret"), 1),
        context("private-network", Some("shared-secret"), 2),
        Arc::new(PeerSessionStore::new()),
        store.clone(),
        Some(2),
    );
    let (_, server_result) = pair.handshake().await;
    assert!(server_result.is_err());
    assert!(Arc::ptr_eq(&existing, &store.get(&key).unwrap()));
    // Binding a distinct authenticated key remains possible because the
    // rejected exchange must not have installed its own static key.
    existing
        .check_or_set_peer_static_pubkey(Some(public_key(3)))
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn pin_mismatch_stops_before_sending_identity_or_allocating_sessions() {
    let mut client = context("private-network", Some("shared-secret"), 1);
    client.pinned = Some(public_key(3));
    let mut pair = HandshakePair::new(client, context("private-network", Some("shared-secret"), 2));
    let (client_result, _) = pair.handshake().await;
    assert!(client_result.unwrap_err().to_string().contains("pinned"));
    assert_eq!(
        pair.client_wire.lock().unwrap().len(),
        1,
        "pin must be checked before XX message3 and the identity envelope"
    );
    assert!(pair.server.noise_handshake_result.is_none());
}

#[tokio::test(start_paused = true)]
async fn remembered_key_is_checked_before_the_client_releases_its_identity() {
    let client = context("private-network", Some("shared-secret"), 1);
    let server = context("private-network", Some("shared-secret"), 2);
    let mut pair = HandshakePair::new(client.clone(), server.clone());
    pair.client.set_expected_remote_key(Some(public_key(3)));
    let (result, _) = pair.handshake().await;
    assert!(result.unwrap_err().to_string().contains("pinned"));
    assert_eq!(pair.client_wire.lock().unwrap().len(), 1);

    let mut pair = HandshakePair::new(client.clone(), server.clone());
    pair.client.set_expected_remote_key(Some(public_key(2)));
    pair.succeed().await;

    let mut configured = client;
    configured.pinned = Some(public_key(3));
    let mut pair = HandshakePair::new(configured, server);
    pair.client.set_expected_remote_key(Some(public_key(2)));
    let (result, _) = pair.handshake().await;
    assert!(result.unwrap_err().to_string().contains("conflicts"));
    assert!(pair.client_wire.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn foreign_network_admission_preserves_anonymized_reply() {
    let mut pair = HandshakePair::new(
        context("foreign-network", Some("foreign-secret"), 1),
        context("private-network", Some("private-secret"), 2),
    );
    pair.succeed().await;
    assert_eq!(
        pair.client.get_network_identity().network_name,
        "fg-foreign-network"
    );
    assert_eq!(
        pair.server.get_network_identity().network_name,
        "foreign-network"
    );
    assert_eq!(
        pair.client
            .noise_handshake_result
            .as_ref()
            .unwrap()
            .peer_identity_type,
        PeerIdentityType::SharedNode
    );
}

#[tokio::test(start_paused = true)]
async fn denied_cross_network_admission_never_allocates_a_root() {
    let store = Arc::new(PeerSessionStore::new());
    let mut pair = HandshakePair::with_stores(
        context("foreign-network", Some("foreign-secret"), 1),
        context("private-network", Some("private-secret"), 2),
        Arc::new(PeerSessionStore::new()),
        store.clone(),
        None,
    );
    let (_, server_result) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            pair.client.do_handshake_as_client(),
            pair.server.do_handshake_as_server_ext(|_, network| {
                assert_eq!(network, "foreign-network");
                assert!(store.get(&SessionKey::new(network.to_owned(), 1)).is_none());
                Err(Error::WaitRespError(
                    "admission denied by test policy".to_owned(),
                ))
            })
        )
    })
    .await
    .unwrap();
    assert!(
        server_result
            .unwrap_err()
            .to_string()
            .contains("admission denied")
    );
    assert!(
        store
            .get(&SessionKey::new("foreign-network".to_owned(), 1))
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn initial_noise_frames_contain_no_application_identity() {
    let mut pair = HandshakePair::new(
        context("unique-private-network", Some("shared-secret"), 1),
        context("unique-private-network", Some("shared-secret"), 2),
    );
    pair.succeed().await;
    let client = pair.client_wire.lock().unwrap();
    let server = pair.server_wire.lock().unwrap();
    assert_eq!(
        client[0].payload().len(),
        32,
        "empty XX message1 contains only an ephemeral key"
    );
    assert_eq!(
        server[0].payload().len(),
        96,
        "empty XX message2 contains the standard Noise fields only"
    );
    assert_eq!(
        client[1].payload().len(),
        64,
        "empty XX message3 contains the standard Noise fields only"
    );
    for packet in client.iter().chain(server.iter()) {
        assert!(
            !packet
                .payload()
                .windows(b"unique-private-network".len())
                .any(|window| window == b"unique-private-network")
        );
        assert!(
            !packet
                .payload()
                .windows(b"shared-secret".len())
                .any(|window| window == b"shared-secret")
        );
    }
}

#[test]
fn secure_network_identifiers_are_separate_from_legacy_digests_and_bind_name_and_secret() {
    let identity = NetworkIdentity::new("private-network".to_owned(), "shared-secret".to_owned());
    let identifier = PeerConn::secure_network_identifier(&identity);
    assert_eq!(identifier.len(), 32);
    assert_eq!(
        identifier,
        PeerConn::secure_network_identifier(&identity.clone())
    );
    assert_ne!(identifier, identity.secret_digest().unwrap().to_vec());
    assert_ne!(
        identifier,
        PeerConn::secure_network_identifier(&NetworkIdentity::new(
            "other-network".to_owned(),
            "shared-secret".to_owned()
        ))
    );
    assert_ne!(
        identifier,
        PeerConn::secure_network_identifier(&NetworkIdentity::new(
            "private-network".to_owned(),
            "other-secret".to_owned()
        ))
    );
    assert_eq!(
        PeerConn::secure_network_identifier(&NetworkIdentity::new_credential(
            "private-network".to_owned()
        )),
        vec![0; 32]
    );
}
