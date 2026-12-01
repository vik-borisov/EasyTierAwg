use std::{
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::{DashMap, DashSet};
use parking_lot::{Mutex, RwLock};

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    path_quality::WINDOW,
    path_selection::{ArcPeerConn, ConnMap, PathSelection, PathStatus, standby_key},
    peer_conn::{PeerConn, PeerConnId},
    peer_flow::FlowBindings,
};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, PeerEvent},
    util::shrink_dashmap,
};
use crate::{
    config::PeerId,
    foundation::{small_map_shard_amount, time::Instant as Clock},
    packet::{FlowKey, ZCPacket},
    peers::error::Error,
    proto::{core_peer::peer::PeerConnInfo, peer_rpc::PeerIdentityType},
};
use tokio_util::task::AbortOnDropHandle;

pub struct Peer {
    pub peer_node_id: PeerId,
    conns: ConnMap,
    context: ArcPeerContext,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn: Arc<ArcSwapOption<PeerConn>>,
    path_selection: Arc<Mutex<PathSelection>>,
    flow_bindings: Mutex<FlowBindings>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    peer_public_key: Arc<RwLock<Option<Vec<u8>>>>,
    #[allow(dead_code)]
    path_monitor: AbortOnDropHandle<()>,
}

impl Peer {
    pub(crate) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        context: ArcPeerContext,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::with_shard_amount(small_map_shard_amount()));
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let peer_public_key = Arc::new(RwLock::new(None));
        let peer_public_key_copy = peer_public_key.clone();
        let default_conn = Arc::new(ArcSwapOption::empty());
        let path_selection = Arc::new(Mutex::new(PathSelection::default()));
        let flow_bindings = Mutex::new(FlowBindings::default());

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let context_copy = context.clone();
        let default_conn_copy = default_conn.clone();
        let selection_on_close = path_selection.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                loop {
                    select! {
                        ret = close_event_receiver.recv() => {
                            if ret.is_none() {
                                break;
                            }
                            let ret = ret.unwrap();
                            tracing::warn!(
                                ?peer_node_id,
                                ?ret,
                                "notified that peer conn is closed",
                            );

                            let removed_conn = {
                                let mut paths = selection_on_close.lock();
                                let removed_conn = conns_copy.remove(&ret);
                                if removed_conn.is_some() {
                                    paths.ensure_active(&conns_copy, &default_conn_copy, &context_copy.flags().default_protocol);
                                }
                                removed_conn
                            };

                            if let Some((_, conn)) = removed_conn {
                                context_copy.issue_event(PeerEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *peer_public_key_copy.write() = None;
                                }
                            }
                        }

                        _ = shutdown_notifier_copy.notified() => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                        }
                    }
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        let conns_copy = conns.clone();
        let default_conn_copy = default_conn.clone();
        let selection = path_selection.clone();
        let context_for_quality = context.clone();
        let path_monitor = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut next = Clock::now() + WINDOW;
            loop {
                crate::foundation::time::sleep_until(next).await;
                let now = Clock::now();
                let gap = now.saturating_duration_since(next) >= WINDOW;
                let end = if gap { now } else { next };
                selection.lock().evaluate(
                    &conns_copy,
                    &default_conn_copy,
                    &context_for_quality.flags().default_protocol,
                    end,
                    gap,
                );
                next = end + WINDOW;
                let fast_ping = conns_copy.len() > 1;
                for conn in conns_copy.iter() {
                    let watched = conn
                        .quality_watch_until
                        .load()
                        .is_some_and(|until| until > now);
                    conn.fast_ping
                        .store(fast_ping || watched, Ordering::Relaxed);
                }
            }
        }));

        Peer {
            peer_node_id,
            conns,
            packet_recv_chan,
            context,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn,
            path_selection,
            flow_bindings,
            peer_identity_type,
            peer_public_key,
            path_monitor,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_identity_type = conn.get_peer_identity_type();
        let peer_identity_type = self.peer_identity_type.load();
        if let Some(peer_identity_type) = peer_identity_type {
            if peer_identity_type != conn_identity_type {
                return Err(Error::SecretKeyError(format!(
                    "peer identity type mismatch. peer: {:?}, conn: {:?}",
                    peer_identity_type, conn_identity_type
                )));
            }
        } else {
            self.peer_identity_type.store(Some(conn_identity_type));
        }

        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut peer_pubkey = self.peer_public_key.write();
            if let Some(existing_pubkey) = peer_pubkey.as_ref() {
                if existing_pubkey != &conn_pubkey {
                    return Err(Error::SecretKeyError(format!(
                        "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                        self.peer_node_id,
                        existing_pubkey.len(),
                        conn_pubkey.len()
                    )));
                }
            } else {
                *peer_pubkey = Some(conn_pubkey);
            }
        }

        conn.start_recv_loop(self.packet_recv_chan.clone()).await;
        conn.start_pingpong();
        self.conns.insert(conn.get_conn_id(), Arc::new(conn));
        self.select_conn();
        if self.conns.len() > 1 {
            for conn in self.conns.iter() {
                conn.fast_ping.store(true, Ordering::Relaxed);
            }
        }

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.context
            .issue_event(PeerEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    fn select_conn(&self) -> Option<ArcPeerConn> {
        if let Some(conn) = self.default_conn.load_full()
            && !conn.is_closed()
        {
            return Some(conn);
        }
        self.path_selection.lock().ensure_active(
            &self.conns,
            &self.default_conn,
            &self.context.flags().default_protocol,
        )
    }

    fn select_flow_conn(&self, key: FlowKey) -> Option<ArcPeerConn> {
        let mut flows = self.flow_bindings.lock();
        let bucket = flows.bucket(key);
        let now = Instant::now();
        let path_now = Clock::now();
        let usable = |conn: &PeerConn| {
            !conn.is_closed() && conn.drain_until.load().is_none_or(|end| path_now < end)
        };
        if let Some(binding) = flows.get_mut(bucket, key)
            && now.duration_since(binding.last_active) < FlowBindings::IDLE_TIMEOUT
        {
            let bound = self
                .conns
                .get(&binding.conn_id)
                .map(|conn| conn.value().clone());
            if let Some(conn) = bound.filter(|conn| usable(conn)) {
                binding.last_active = now;
                return Some(conn);
            }
        }
        let conn = self.select_conn()?;
        flows.bind(bucket, key, conn.get_conn_id(), now, |id| {
            self.conns.get(id).is_some_and(|c| usable(&c))
        });
        Some(conn)
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        match self.try_send_msg(msg).await? {
            None => Ok(()),
            Some(_) => Err(Error::PeerNoConnectionError(self.peer_node_id)),
        }
    }

    /// Returns the unsent packet only when no usable connection can be selected.
    pub(crate) async fn try_send_msg(&self, msg: ZCPacket) -> Result<Option<ZCPacket>, Error> {
        if let Some(key) = msg.flow_key {
            let Some(conn) = self.select_flow_conn(key) else {
                return Ok(Some(msg));
            };
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        let default_conn = self.default_conn.load();
        if let Some(conn) = default_conn.as_ref()
            && !conn.is_closed()
        {
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        drop(default_conn);

        let Some(conn) = self.select_conn() else {
            return Ok(Some(msg));
        };
        conn.send_msg(msg).await?;

        Ok(None)
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let has_key = self.conns.contains_key(conn_id);
        if !has_key {
            return Err(Error::NotFound);
        }
        self.close_event_sender.send(*conn_id).await.unwrap();
        Ok(())
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // do not lock here, otherwise it will cause dashmap deadlock
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    pub fn has_live_conns(&self) -> bool {
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed())
        {
            return true;
        }
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub(crate) fn has_direct_attached_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_hole_punched() && conn.is_attached()
        })
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn
            .load()
            .as_ref()
            .map(|conn| conn.get_conn_id())
            .unwrap_or_default()
    }

    pub(crate) fn path_status(&self) -> PathStatus {
        let mut paths = self.path_selection.lock();
        let preferred = self.context.flags().default_protocol;
        let active = paths.ensure_active(&self.conns, &self.default_conn, &preferred);
        let standby = active.as_ref().and_then(|current| {
            self.conns
                .iter()
                .filter(|c| !c.is_closed() && c.get_conn_id() != current.get_conn_id())
                .min_by_key(|c| standby_key(c, Some(current), &preferred))
                .map(|c| c.get_conn_id())
        });
        PathStatus {
            active: active.map(|c| c.get_conn_id()),
            standby,
            reason: paths.reason,
            last_switch_unix_ms: paths.last_switch_unix_ms,
        }
    }

    /// An idle mobile standby can remain disconnected. Ask for enough probe
    /// density on its active connection to detect two complete degraded windows.
    pub(crate) fn connection_needs_alternative(&self, id: &PeerConnId) -> bool {
        let Some(active) = self.select_conn() else {
            return false;
        };
        if active.get_conn_id() != *id {
            return false;
        }
        active
            .quality_watch_until
            .store(Some(Clock::now() + 3 * WINDOW));
        active.fast_ping.store(true, Ordering::Relaxed);
        active.quality.lock().degraded()
    }

    pub(crate) fn reset_network_quality(&self) {
        let mut paths = self.path_selection.lock();
        let now = Clock::now();
        for conn in self.conns.iter() {
            *conn.quality.lock() = Default::default();
            conn.quality_watch_until.store(Some(now + 3 * WINDOW));
            conn.fast_ping.store(true, Ordering::Relaxed);
        }
        // Count complete quality windows on the new underlay.
        if paths.selected_at.is_some() {
            paths.selected_at = Some(now);
        }
    }

    pub(crate) fn is_draining(&self, id: &PeerConnId) -> bool {
        self.conns.get(id).is_some_and(|c| {
            !c.is_closed() && c.drain_until.load().is_some_and(|end| end > Clock::now())
        })
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        self.peer_identity_type.load()
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.peer_public_key.read().clone()
    }
}

// pritn on drop
impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|_, conn| {
            self.context
                .issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::super::path_selection::{DRAIN_PERIOD, conn_selection_key};
    use super::*;
    use crate::{
        packet::PacketType,
        peers::{
            PeerConnectionOrigin, conn::peer_session::PeerSessionStore, create_packet_recv_chan,
            recv_packet_envelope_from_chan, test_support::NoopPeerContext,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };
    use std::time::Duration;

    fn flow(port: u16) -> FlowKey {
        FlowKey {
            src: ([10, 0, 0, 1], port).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        }
    }

    async fn add_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        add_connection_with_scheme(peer, recv, rtt, "ring").await
    }

    async fn add_connection_with_scheme(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
        scheme: &str,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let context = Arc::new(NoopPeerContext::default());
        let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
        client.set_tunnel_type_for_test(scheme);
        let mut server = PeerConn::new(2, context, right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        let id = client.get_conn_id();
        peer.add_peer_conn(client).await.unwrap();
        (id, server)
    }

    fn new_peer() -> Peer {
        let (sender, _receiver) = create_packet_recv_chan();
        Peer::new(2, sender, Arc::new(NoopPeerContext::default()))
    }

    #[tokio::test]
    async fn connection_status_retains_actual_profile_and_live_frame_budget() {
        use crate::tunnel::{TunnelMetadata, wrapper::TunnelWrapper};
        use std::sync::atomic::{AtomicU32, Ordering};

        let (left, right) = create_ring_tunnel_pair();
        let reported_limit = Arc::new(AtomicU32::new(1100));
        let path_limit = reported_limit.clone();
        let (stream, sink) = left.split();
        let tunnel = TunnelWrapper::new(stream, sink, left.info()).with_metadata(TunnelMetadata {
            profile: Some("plain"),
            unfragmented_frame_bytes: Some(Arc::new(move || {
                Some(path_limit.load(Ordering::Relaxed))
            })),
        });
        let context = Arc::new(NoopPeerContext::default());
        let sessions = Arc::new(PeerSessionStore::new());
        let mut client = PeerConn::new(1, context.clone(), Box::new(tunnel), sessions.clone());
        let mut server = PeerConn::new(2, context, right, sessions);
        server.set_tunnel_type_for_test("https-txt-wss6");
        let (a, b) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        a.unwrap();
        b.unwrap();
        for limit in [1100, 588] {
            reported_limit.store(limit, Ordering::Relaxed);
            let status = easytier_proto::api::instance::PeerConnInfo::from(client.get_conn_info());
            assert_eq!(status.transport_profile, "plain");
            assert_eq!(status.unfragmented_frame_bytes, Some(limit));
        }
        let server = server.get_conn_info();
        assert_eq!(server.transport_profile, "wss");
        assert_eq!(server.unfragmented_frame_bytes, None);
    }

    #[tokio::test]
    async fn cached_live_connection_does_not_scan_connection_map() {
        let peer = Arc::new(new_peer());
        assert!(!peer.has_live_conns());
        let (sender, _receiver) = create_packet_recv_chan();
        let (conn_id, _server) = add_connection(&peer, sender, Some(1_000)).await;
        assert!(peer.has_live_conns());
        peer.select_conn().unwrap();

        // Cached availability must not wait for the connection map's shard lock.
        let conn_guard = peer.conns.get_mut(&conn_id).unwrap();
        let check_peer = peer.clone();
        let check = tokio::task::spawn_blocking(move || check_peer.has_live_conns());
        let result = crate::foundation::time::timeout(Duration::from_secs(1), check).await;
        drop(conn_guard);
        assert!(result.unwrap().unwrap());
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn live_pings_populate_quality_and_both_closed_sockets_clear_selection() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (first, first_remote) = add_connection(&peer, sender.clone(), None).await;
        let (second, second_remote) = add_connection(&peer, sender, None).await;
        let key = flow(123);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), first);
        // Only the normal ping/reply path supplies samples in this test.
        crate::foundation::time::sleep(2 * WINDOW + Duration::from_secs(1)).await;
        let conns = peer.list_peer_conns().await;
        assert_eq!(conns.len(), 2);
        for conn in conns {
            assert!(conn.quality_samples >= 5);
            assert!(conn.quality_rtt_us.is_some());
            assert_eq!(conn.quality_loss_rate, Some(0.0));
        }
        drop((first_remote, second_remote));
        crate::foundation::time::sleep(Duration::from_millis(10)).await;
        let status = peer.path_status();
        assert_eq!(status.active, None);
        assert_eq!(status.standby, None);
        assert_eq!(status.reason, "connection_closed");
        assert!(status.last_switch_unix_ms.is_some());
        assert!(peer.select_flow_conn(key).is_none());
        assert!(!peer.is_draining(&first));
        assert!(!peer.is_draining(&second));
    }

    #[tokio::test]
    async fn send_failure_marks_connection_closed_without_waiting_for_ping() {
        let (left, right) = create_ring_tunnel_pair();
        let (stream, _sink) = right.split();
        drop(stream);
        let conn = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            left,
            Arc::new(PeerSessionStore::new()),
        );
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed());
    }

    async fn packet_skips_failed_connection_before_cache_cleanup(flow_key: Option<FlowKey>) {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (_, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        let old_conn = peer.conns.get(&old).unwrap().value().clone();
        peer.default_conn.store(Some(old_conn.clone()));
        if let Some(key) = flow_key {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        // Keep the stale cache entry so the result cannot depend on task ordering.
        peer.close_event_listener.abort();
        drop(old_server);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if old_conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(old_conn.is_closed());
        assert!(peer.has_live_conns());
        assert_eq!(peer.get_default_conn_id(), old);

        let mut packet = ZCPacket::new_with_payload(b"packet after failure");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet.flow_key = flow_key;
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet after failure");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            new_server.get_conn_id()
        );
    }

    #[tokio::test]
    async fn unkeyed_packet_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(None).await;
    }

    #[tokio::test]
    async fn active_flow_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(Some(flow(1234))).await;
    }

    #[tokio::test]
    async fn unmeasured_regular_connection_precedes_unverified_hole_punch() {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let regular = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        for origin in [
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let (tunnel, _remote) = create_ring_tunnel_pair();
            let hole_punched = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );
            assert!(conn_selection_key(&regular) < conn_selection_key(&hole_punched));
            hole_punched.record_latency_for_test(1_000);
            assert!(conn_selection_key(&hole_punched) < conn_selection_key(&regular));
        }
    }

    fn distinct_flow(peer: &Peer, existing: FlowKey) -> FlowKey {
        let flows = peer.flow_bindings.lock();
        (1..=u16::MAX)
            .map(flow)
            .find(|key| flows.bucket(*key) != flows.bucket(existing))
            .unwrap()
    }

    #[tokio::test]
    async fn loss_switch_drains_existing_flow_and_preferred_path_requires_six_stable_windows() {
        use super::super::path_quality::ProbeOutcome::{Failed, Pong};
        let peer = new_peer();
        let (sender, mut recv) = create_packet_recv_chan();
        let (primary, primary_remote) =
            add_connection_with_scheme(&peer, sender.clone(), Some(1_000), "awg").await;
        let (backup, backup_remote) =
            add_connection_with_scheme(&peer, sender.clone(), Some(2_000), "wss").await;
        let (same_family, _other_remote) =
            add_connection_with_scheme(&peer, sender, Some(500), "txt-udp+quic6").await;
        let (active_flow, colliding_flow) = {
            let bindings = peer.flow_bindings.lock();
            let mut seen = std::collections::HashMap::new();
            (1..=FlowBindings::BUCKETS + 1)
                .map(|port| flow(port as u16))
                .find_map(|key| {
                    seen.insert(bindings.bucket(key), key)
                        .map(|other| (other, key))
                })
                .unwrap()
        };
        assert_eq!(
            peer.select_flow_conn(active_flow).unwrap().get_conn_id(),
            primary
        );
        assert_eq!(peer.path_status().standby, Some(backup));

        let start = Clock::now();
        let mut end = start;
        let mut tick = |primary_rtt: u64, failures: usize| {
            let sample_time = end + Duration::from_secs(1);
            end += WINDOW;
            for (id, rtt, lost) in [(primary, primary_rtt, failures), (backup, 2_000, 0)] {
                let c = peer.conns.get(&id).unwrap();
                for n in 0..10 {
                    c.quality
                        .lock()
                        .record(sample_time, if n < lost { Failed } else { Pong(rtt) });
                }
            }
            peer.path_selection
                .lock()
                .evaluate(&peer.conns, &peer.default_conn, "awg", end, false);
        };
        tick(1_000, 0);
        tick(1_000, 1);
        assert_eq!(peer.path_status().active, Some(primary));
        tick(1_000, 1);
        let status = peer.path_status();
        assert_eq!(status.active, Some(backup));
        assert_eq!(status.reason, "packet_loss");
        assert!(status.last_switch_unix_ms.is_some());
        let quality = peer.conns.get(&primary).unwrap().get_conn_info();
        assert_eq!(quality.quality_samples, 10);
        assert_eq!(quality.quality_rtt_us, Some(1_000));
        assert_eq!(quality.quality_loss_rate, Some(0.1));
        // A new flow colliding with a draining five-tuple uses the new path.
        for (key, expected) in [
            (colliding_flow, &backup_remote),
            (active_flow, &primary_remote),
            (colliding_flow, &backup_remote),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"traffic during drain");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_key = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut recv),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"traffic during drain");
            assert_eq!(ingress.peer_connection().unwrap().1, expected.get_conn_id());
        }
        let new_flow = distinct_flow(&peer, active_flow);
        assert_eq!(
            peer.select_flow_conn(new_flow).unwrap().get_conn_id(),
            backup
        );
        let draining = peer.conns.get(&primary).unwrap().value().clone();
        assert_eq!(
            draining.drain_until.load(),
            Some(start + 3 * WINDOW + DRAIN_PERIOD)
        );
        // An active bucket cannot renew its old connection past this deadline.
        draining.drain_until.store(Some(Clock::now()));
        assert_eq!(
            peer.select_flow_conn(active_flow).unwrap().get_conn_id(),
            backup
        );
        for _ in 0..5 {
            tick(2_400, 0);
            assert_eq!(peer.path_status().active, Some(backup));
        }
        tick(2_401, 0); // just above 120% restarts recovery
        for _ in 0..5 {
            tick(2_400, 0);
        }
        assert_eq!(peer.path_status().active, Some(backup));
        tick(2_400, 0);
        assert_eq!(peer.path_status().active, Some(primary));
        assert_eq!(peer.path_status().reason, "preferred_recovered");
        assert_eq!(draining.drain_until.load(), None);
        assert_ne!(peer.path_status().active, Some(same_family));
        tick(2_400, 0);
        tick(2_400, 0);
        assert_eq!(peer.path_status().active, Some(primary));
        peer.reset_network_quality();
        assert_eq!(peer.path_status().active, Some(primary));
        assert!(!peer.connection_needs_alternative(&primary));
        for conn in peer.conns.iter() {
            assert_eq!(conn.get_conn_info().quality_samples, 0);
        }
    }

    #[tokio::test]
    async fn active_flow_survives_new_connection_and_periodic_reselection() {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        // A slow but open connection must keep its existing flow.
        for _ in 0..15 {
            peer.conns
                .get(&old)
                .unwrap()
                .record_latency_for_test(500_000);
        }
        peer.default_conn.store(None);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key).unwrap().get_conn_id(), new);

        for (key, expected) in [
            (key, old_server.get_conn_id()),
            (new_key, new_server.get_conn_id()),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"business data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_key = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut receiver),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"business data");
            assert_eq!(ingress.peer_connection().unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn idle_flow_can_rebind_and_closed_connection_cannot_trap_active_flow() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        // Activity renews the idle timeout even across repeated intervals.
        for _ in 0..2 {
            {
                let mut flows = peer.flow_bindings.lock();
                let bucket = flows.bucket(key);
                flows.get_mut(bucket, key).unwrap().last_active -=
                    FlowBindings::IDLE_TIMEOUT - Duration::from_secs(1);
            }
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.get_mut(bucket, key).unwrap().last_active -= FlowBindings::IDLE_TIMEOUT;
        }
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), new);
        peer.close_peer_conn(&new).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.conns.contains_key(&new) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
    }

    #[tokio::test]
    async fn bucket_collisions_and_capacity_never_evict_an_active_binding() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
        assert_eq!(peer.flow_bindings.lock().len(), FlowBindings::BUCKETS);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                if usize::from(port) <= FlowBindings::BUCKETS {
                    old
                } else {
                    new
                }
            );
        }
        assert_eq!(peer.flow_bindings.lock().len(), FlowBindings::BUCKETS);
    }
}
