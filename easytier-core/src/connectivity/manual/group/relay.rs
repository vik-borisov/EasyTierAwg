use super::*;
use crate::peers::{
    conn::peer_session::{PeerSession, SessionKey},
    route::NextHopPolicy,
};

pub(super) struct RelayIdentity {
    pub id: PeerId,
    pub key: [u8; 32],
    session: Arc<PeerSession>,
}

impl RelayIdentity {
    pub(super) fn still_authenticated(&self, manager: &PeerManagerCore) -> bool {
        if !self.session.authenticated_by_key(&self.key) {
            return false;
        }
        let peer = manager.get_peer_map().get_peer_by_id(self.id).or_else(|| {
            manager
                .get_foreign_network_client()
                .get_peer_map()
                .get_peer_by_id(self.id)
        });
        if let Some(peer) = peer
            && peer.has_directly_connected_conn()
            && peer.get_peer_public_key().as_deref() != Some(self.key.as_slice())
        {
            return false;
        }
        manager
            .get_peer_session_store()
            .get(&SessionKey::new(manager.network_name().to_owned(), self.id))
            .is_some_and(|current| Arc::ptr_eq(&current, &self.session))
    }
}

pub(super) async fn find_pinned_peer(
    manager: &PeerManagerCore,
    key: [u8; 32],
) -> Option<RelayIdentity> {
    let relay = manager.get_relay_peer_map();
    if !relay.is_secure_mode_enabled() {
        return None;
    }
    let peers = manager.get_peer_map();
    // A link-state announcement is a lookup hint. Only the matching Noise
    // session, established with the routed peer itself, can authorize an RPC.
    for route in peers.list_route_infos().await {
        if route.peer_id == manager.my_peer_id() {
            continue;
        }
        let Some(info) = peers.get_route_peer_info(route.peer_id).await else {
            continue;
        };
        if info.noise_static_pubkey.as_slice() != key {
            continue;
        }
        if let Ok(session) = relay
            .ensure_session(route.peer_id, NextHopPolicy::LeastHop)
            .await
        {
            let identity = RelayIdentity {
                id: route.peer_id,
                key,
                session,
            };
            if identity.still_authenticated(manager) {
                return Some(identity);
            }
        }
    }
    None
}
