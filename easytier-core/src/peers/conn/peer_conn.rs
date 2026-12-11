use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use futures::{StreamExt, TryFutureExt};
use std::{
    any::Any,
    fmt::Debug,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

use tokio::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use guarden::guard;
use hmac::Mac;
use prost::Message;

use tokio::{sync::broadcast, task::JoinSet};

use tracing::Instrument;
use zerocopy::AsBytes;

use snow::{HandshakeState, params::NoiseParams};

use crate::foundation::time::{Duration, timeout};

use super::{
    fec::{PeerConnFec, PeerConnFecIo},
    path_quality::PathQuality,
    peer_conn_liveness::{FEATURE as LIVENESS_ECHO_FEATURE, PeerConnLiveness},
    peer_conn_ping::PeerConnPinger,
    peer_session::{PeerSession, PeerSessionAction},
};
use crate::peers::{
    PacketRecvChan, PeerConnectionOrigin, PeerPacketIngress,
    context::{ArcPeerContext, NetworkIdentity, NetworkSecretDigest},
    send_peer_packet_to_chan,
    traffic_metrics::data_packet_payload_len,
};
use crate::{
    config::PeerId,
    foundation::stats::CounterHandle,
    packet::{PacketType, ZCPacket},
    peers::conn::peer_session::{PeerSessionStore, SessionKey, UpsertResponderSessionReturn},
    peers::error::Error,
    proto::{
        common::{SecureModeConfig, TunnelInfo},
        core_peer::peer::{PeerConnInfo, PeerConnStats},
        peer_rpc::{
            HandshakeRequest, PeerConnNoiseMsg1Pb, PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb,
            PeerConnSessionActionPb, PeerIdentityType, SecureAuthLevel,
        },
    },
    tunnel::{
        Tunnel, TunnelError, ZCPacketStream,
        filter::{StatsRecorderTunnelFilter, TunnelFilter, TunnelFilterChain, TunnelWithFilter},
        mpsc::{MpscTunnel, MpscTunnelSender, is_heartbeat},
        stats::{Throughput, WindowLatency},
    },
};

pub type PeerConnId = uuid::Uuid;

const MAGIC: u32 = 0xd1e1a5e1;
const VERSION: u32 = 1;

/// The proof of client secret.
#[derive(Debug)]
struct SecretProof {
    challenge: Vec<u8>,
    proof: Vec<u8>,
}

/// The result of noise handshake.
#[derive(Debug)]
#[allow(dead_code)]
struct NoiseHandshakeResult {
    peer_id: PeerId,
    session: Arc<PeerSession>,
    local_static_pubkey: Vec<u8>,
    remote_static_pubkey: Vec<u8>,
    secure_auth_level: SecureAuthLevel,
    peer_identity_type: PeerIdentityType,
    remote_network_name: String,

    secret_digest: NetworkSecretDigest,

    // foreign network manager use this to verify peer.
    // the challenge will be sent to authorized peer and compare the proof against it.
    client_secret_proof: Option<SecretProof>,
    remote_features: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct PeerSessionTunnelFilter {
    enabled: bool,
    my_peer_id: Arc<AtomicCell<PeerId>>,
    peer_id: Arc<AtomicCell<Option<PeerId>>>,
    session: Arc<ArcSwapOption<PeerSession>>,
}

impl PeerSessionTunnelFilter {
    pub(crate) fn new_with_peer(my_peer_id: PeerId, enabled: bool) -> Self {
        Self {
            enabled,
            my_peer_id: Arc::new(AtomicCell::new(my_peer_id)),
            peer_id: Arc::new(AtomicCell::new(None)),
            session: Arc::new(ArcSwapOption::empty()),
        }
    }

    fn set_my_peer_id(&self, my_peer_id: PeerId) {
        self.my_peer_id.store(my_peer_id);
    }

    fn set_peer_id(&self, peer_id: PeerId) {
        self.peer_id.store(Some(peer_id));
    }

    fn set_session(&self, session: Arc<PeerSession>) {
        self.session.store(Some(session));
    }

    fn should_skip_encrypt(&self, hdr: &crate::packet::PeerManagerHeader) -> bool {
        hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg2 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg3 as u8
            || hdr.packet_type == PacketType::GatewayRouting as u8
            || hdr.packet_type == PacketType::RelayHandshake as u8
            || hdr.packet_type == PacketType::RelayHandshakeAck as u8
            || hdr.packet_type == PacketType::Ping as u8
            || hdr.packet_type == PacketType::Pong as u8
    }
}

impl TunnelFilter for PeerSessionTunnelFilter {
    type FilterOutput = ();

    fn before_send(&self, mut data: crate::tunnel::SinkItem) -> Option<crate::tunnel::SinkItem> {
        let relay_session = data.peer_session.take();
        if !self.enabled && relay_session.is_none() {
            return Some(data);
        }

        let Some(hdr) = data.peer_manager_header() else {
            if relay_session.is_some() {
                return None;
            }
            return Some(data);
        };

        if self.should_skip_encrypt(hdr) || hdr.is_encrypted() {
            return Some(data);
        }

        let from_peer_id = hdr.from_peer_id.get();
        let to_peer_id = hdr.to_peer_id.get();
        let session_guard = self.session.load();
        let session = if let Some(session) = relay_session.as_deref() {
            session
        } else {
            if from_peer_id != self.my_peer_id.load() || Some(to_peer_id) != self.peer_id.load() {
                return Some(data);
            }
            let Some(session) = session_guard.as_deref() else {
                return Some(data);
            };
            session
        };
        if let Err(e) = session.encrypt_payload(from_peer_id, to_peer_id, &mut data) {
            tracing::warn!(
                ?from_peer_id,
                ?to_peer_id,
                ?e,
                "PeerSessionTunnelFilter: encrypt failed, dropping packet"
            );
            return None;
        }

        Some(data)
    }

    fn after_received(&self, data: crate::tunnel::StreamItem) -> Option<crate::tunnel::StreamItem> {
        if !self.enabled {
            return Some(data);
        }

        let mut data = match data {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };

        let Some(hdr) = data.peer_manager_header() else {
            return Some(Ok(data));
        };

        if self.should_skip_encrypt(hdr) {
            return Some(Ok(data));
        }

        let from_peer_id = hdr.from_peer_id.get();
        if from_peer_id == 0 {
            return Some(Ok(data));
        }

        let Some(peer_id) = self.peer_id.load() else {
            return Some(Ok(data));
        };

        if from_peer_id != peer_id {
            return Some(Ok(data));
        }

        let session_guard = self.session.load();
        let Some(session) = session_guard.as_deref() else {
            return Some(Ok(data));
        };

        let my_peer_id = self.my_peer_id.load();
        if hdr.to_peer_id.get() != my_peer_id {
            return Some(Ok(data));
        }

        if let Err(e) = session.decrypt_payload(from_peer_id, my_peer_id, &mut data) {
            if !session.is_valid() {
                // Authenticated rotation retires the old shared session.
                // Close this connection so it rejoins the current session.
                tracing::error!(?e, "session invalidated, closing connection");
                return Some(Err(TunnelError::InternalError(
                    "session invalidated".to_string(),
                )));
            }
            // Transient failure, drop this packet but keep the connection alive.
            return None;
        }

        Some(Ok(data))
    }

    fn filter_output(&self) {}
}

pub struct PeerConnCloseNotify {
    conn_id: PeerConnId,
    sender: Arc<std::sync::Mutex<Option<broadcast::Sender<()>>>>,
}

impl PeerConnCloseNotify {
    fn new(conn_id: PeerConnId) -> Self {
        let (sender, _) = broadcast::channel(1);
        Self {
            conn_id,
            sender: Arc::new(std::sync::Mutex::new(Some(sender))),
        }
    }

    fn notify_close(&self) {
        self.sender.lock().unwrap().take();
    }

    pub async fn get_waiter(&self) -> Option<broadcast::Receiver<()>> {
        if let Some(sender) = self.sender.lock().unwrap().as_mut() {
            let receiver = sender.subscribe();
            return Some(receiver);
        }
        None
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub fn is_closed(&self) -> bool {
        self.sender.lock().unwrap().is_none()
    }
}

pub struct PeerConn {
    conn_id: PeerConnId,
    origin: PeerConnectionOrigin,

    my_peer_id: PeerId,
    peer_id_hint: Option<PeerId>,
    expected_remote_key: Option<[u8; 32]>,
    context: ArcPeerContext,

    secure_mode_cfg: Option<SecureModeConfig>,
    session_filter: PeerSessionTunnelFilter,
    noise_handshake_result: Option<NoiseHandshakeResult>,

    #[allow(dead_code)]
    tunnel: Arc<Mutex<Box<dyn Any + Send + 'static>>>,
    sink: MpscTunnelSender,
    send_queue_full: Option<CounterHandle>,
    recv: Mutex<Option<Pin<Box<dyn ZCPacketStream>>>>,
    tunnel_info: Option<TunnelInfo>,
    tunnel_metadata: crate::tunnel::TunnelMetadata,

    tasks: JoinSet<Result<(), TunnelError>>,

    info: Option<HandshakeRequest>,
    is_client: Option<bool>,

    close_event_notifier: Arc<PeerConnCloseNotify>,

    ctrl_resp_sender: broadcast::Sender<ZCPacket>,

    latency_stats: Arc<WindowLatency>,
    pub(super) quality: Arc<parking_lot::Mutex<PathQuality>>,
    pub(super) drain_until: AtomicCell<Option<crate::foundation::time::Instant>>,
    pub(super) quality_watch_until: AtomicCell<Option<crate::foundation::time::Instant>>,
    pub(super) fast_ping: Arc<AtomicBool>,
    throughput: Arc<Throughput>,
    loss_rate_stats: Arc<AtomicU32>,
    liveness: PeerConnLiveness,
    fec: Option<Arc<PeerConnFec>>,

    peer_session_store: Arc<PeerSessionStore>,
    my_encrypt_algo: String,
}

impl Debug for PeerConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConn")
            .field("conn_id", &self.conn_id)
            .field("my_peer_id", &self.my_peer_id)
            .field(
                "remote_peer_id",
                &self.info.as_ref().map(|info| info.my_peer_id),
            )
            .finish()
    }
}

impl PeerConn {
    #[cfg(test)]
    pub(crate) fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Self {
        Self::new_with_peer_id_hint_and_origin(
            my_peer_id,
            context,
            tunnel,
            None,
            peer_session_store,
            PeerConnectionOrigin::Manual,
        )
    }

    pub(crate) fn new_with_peer_id_hint_and_origin(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_id_hint: Option<PeerId>,
        peer_session_store: Arc<PeerSessionStore>,
        origin: PeerConnectionOrigin,
    ) -> Self {
        let flags = context.flags();
        let tunnel_info = tunnel.info();
        let tunnel_metadata = tunnel.metadata();
        let (ctrl_sender, _ctrl_receiver) = broadcast::channel(8);

        let secure_mode_cfg = context.secure_mode();
        let session_filter = PeerSessionTunnelFilter::new_with_peer(
            my_peer_id,
            secure_mode_cfg
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false),
        );

        let peer_conn_tunnel_filter = StatsRecorderTunnelFilter::new();
        let throughput = peer_conn_tunnel_filter.filter_output();
        let liveness = PeerConnLiveness::new();
        let filter_chain = TunnelFilterChain::new(session_filter.clone(), peer_conn_tunnel_filter)
            .chain(liveness.clone());
        let fec = tunnel_info
            .as_ref()
            .is_some_and(|info| info.tunnel_type == "udp")
            .then(|| Arc::new(PeerConnFec::new(&flags, context.udp_fec_metrics())));
        let (recv, sink, tunnel_owner): (_, _, Box<dyn Any + Send>) = if let Some(fec) = &fec {
            let mut io = PeerConnFecIo::new(tunnel, filter_chain, fec.clone());
            (io.get_stream(), io.get_sink(), Box::new(io))
        } else {
            let peer_conn_tunnel = TunnelWithFilter::new(tunnel, filter_chain);
            let mut mpsc_tunnel =
                MpscTunnel::new_peer_conn(peer_conn_tunnel, Duration::from_secs(7));
            (
                mpsc_tunnel.get_stream(),
                mpsc_tunnel.get_sink(),
                Box::new(guard!([mut mpsc_tunnel] mpsc_tunnel.close())),
            )
        };

        let conn_id = PeerConnId::new_v4();
        let my_encrypt_algo = flags.encryption_algorithm;

        PeerConn {
            conn_id,
            origin,

            my_peer_id,
            peer_id_hint,
            expected_remote_key: None,
            context,

            secure_mode_cfg,
            session_filter,
            noise_handshake_result: None,

            tunnel: Arc::new(Mutex::new(tunnel_owner)),
            sink,
            send_queue_full: None,
            recv: Mutex::new(Some(recv)),
            tunnel_info,
            tunnel_metadata,

            tasks: JoinSet::new(),

            info: None,
            is_client: None,

            close_event_notifier: Arc::new(PeerConnCloseNotify::new(conn_id)),

            ctrl_resp_sender: ctrl_sender,

            latency_stats: Arc::new(WindowLatency::new(15)),
            quality: Default::default(),
            drain_until: AtomicCell::new(None),
            quality_watch_until: AtomicCell::new(None),
            fast_ping: Arc::new(AtomicBool::new(false)),
            throughput,
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            liveness,
            fec,

            peer_session_store,
            my_encrypt_algo,
        }
    }

    fn local_features(&self) -> Vec<String> {
        let mut features = vec![LIVENESS_ECHO_FEATURE.to_owned()];
        if let Some(fec) = &self.fec {
            features.extend_from_slice(fec.local_features());
        }
        features
    }

    fn get_peer_session_store(&self) -> &Arc<PeerSessionStore> {
        &self.peer_session_store
    }

    pub fn is_secure_mode_enabled(&self) -> bool {
        self.secure_mode_cfg
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
    }

    // pri, pub
    fn get_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let cfg = self
            .secure_mode_cfg
            .as_ref()
            .ok_or_else(|| Error::WaitRespError("secure mode config not set".to_owned()))?;
        Ok((
            cfg.private_key()?.as_bytes().to_vec(),
            cfg.public_key()?.as_bytes().to_vec(),
        ))
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub(super) fn scheme(&self) -> &str {
        self.tunnel_info
            .as_ref()
            .map_or("", TunnelInfo::transport_scheme)
    }

    pub(crate) fn is_attached(&self) -> bool {
        self.origin == PeerConnectionOrigin::Attached
    }

    pub fn is_hole_punched(&self) -> bool {
        matches!(
            self.origin,
            PeerConnectionOrigin::TcpHolePunch | PeerConnectionOrigin::UdpHolePunch
        )
    }

    fn max_ping_interval(&self) -> Duration {
        match self.origin {
            // TCP hole-punched connections need frequent traffic to stay alive.
            PeerConnectionOrigin::TcpHolePunch => Duration::from_secs(1),
            PeerConnectionOrigin::Manual
            | PeerConnectionOrigin::Direct
            | PeerConnectionOrigin::Listener
            | PeerConnectionOrigin::UdpHolePunch
            | PeerConnectionOrigin::Attached => Duration::from_secs(32),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.close_event_notifier.is_closed()
    }

    async fn wait_handshake(&self, need_retry: &mut bool) -> Result<HandshakeRequest, Error> {
        *need_retry = false;

        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();
        let rsp = match recv.next().await {
            Some(Ok(rsp)) => rsp,
            Some(Err(e)) => {
                return Err(Error::WaitRespError(format!(
                    "conn recv error during wait handshake response, err: {:?}",
                    e
                )));
            }
            None => {
                return Err(Error::WaitRespError(
                    "conn closed during wait handshake response".to_owned(),
                ));
            }
        };

        *need_retry = true;
        let rsp_len = rsp.buf_len() as u64;

        let Some(peer_mgr_hdr) = rsp.peer_manager_header() else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet: {:?}, cannot decode peer manager hdr",
                rsp
            )));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}, packet: {:?}",
                peer_mgr_hdr.packet_type, rsp
            )));
        }

        let rsp = HandshakeRequest::decode(rsp.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        self.record_control_rx(&rsp.network_name, rsp_len);

        Ok(rsp)
    }

    async fn wait_handshake_loop(&self) -> Result<HandshakeRequest, Error> {
        timeout(Duration::from_secs(5), async move {
            loop {
                let mut need_retry = true;
                match self.wait_handshake(&mut need_retry).await {
                    Ok(rsp) => return Ok(rsp),
                    Err(e) => {
                        tracing::warn!("wait handshake error: {:?}", e);
                        if !need_retry {
                            return Err(e);
                        }
                    }
                }
            }
        })
        .map_err(|e| Error::WaitRespError(format!("wait handshake timeout: {:?}", e)))
        .await?
    }

    async fn send_handshake(
        &self,
        send_secret_digest: bool,
        metric_network_name: &str,
        network_name_override: Option<String>,
    ) -> Result<(), Error> {
        let network = self.context.network_identity();
        let mut req = HandshakeRequest {
            magic: MAGIC,
            my_peer_id: self.my_peer_id,
            version: VERSION,
            features: self.local_features(),
            network_name: network_name_override.unwrap_or_else(|| network.network_name.clone()),
            ..Default::default()
        };

        // only send network secret digest if the network is the same
        if send_secret_digest {
            req.network_secret_digest
                .extend_from_slice(&network.secret_digest().unwrap_or_default());
        } else {
            // fill zero
            req.network_secret_digest
                .extend_from_slice(&[0u8; std::mem::size_of::<NetworkSecretDigest>()]);
        }

        let hs_req = req.encode_to_vec();
        let mut zc_packet = ZCPacket::new_with_payload(hs_req.as_bytes());
        zc_packet.fill_peer_manager_hdr(
            self.my_peer_id,
            PeerId::default(),
            PacketType::HandShake as u8,
        );
        let pkt_len = zc_packet.buf_len() as u64;

        self.sink.send(zc_packet).await.map_err(|e| {
            tracing::warn!("send handshake request error: {:?}", e);
            Error::WaitRespError("send handshake request error".to_owned())
        })?;
        self.record_control_tx(metric_network_name, pkt_len);

        // yield to send the response packet
        tokio::task::yield_now().await;

        Ok(())
    }

    fn decode_handshake_packet(pkt: &ZCPacket) -> Result<HandshakeRequest, Error> {
        let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "unexpected packet: cannot decode peer manager hdr".to_owned(),
            ));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}",
                peer_mgr_hdr.packet_type
            )));
        }

        let rsp = HandshakeRequest::decode(pkt.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        Ok(rsp)
    }

    async fn recv_next_peer_manager_packet(
        &self,
        expected_pkt_type: Option<PacketType>,
    ) -> Result<ZCPacket, Error> {
        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();

        loop {
            let Some(ret) = recv.next().await else {
                return Err(Error::WaitRespError(
                    "conn closed during wait handshake response".to_owned(),
                ));
            };
            let pkt = match ret {
                Ok(v) => v,
                Err(e) => {
                    return Err(Error::WaitRespError(format!(
                        "conn recv error during wait handshake response, err: {:?}",
                        e
                    )));
                }
            };

            let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
                continue;
            };

            if expected_pkt_type.is_none()
                || peer_mgr_hdr.packet_type == *expected_pkt_type.as_ref().unwrap() as u8
            {
                return Ok(pkt);
            }
        }
    }

    fn decode_b64_32(input: &str) -> Result<Vec<u8>, Error> {
        let decoded = BASE64_STANDARD
            .decode(input)
            .map_err(|e| Error::WaitRespError(format!("base64 decode failed: {e:?}")))?;
        if decoded.len() != 32 {
            return Err(Error::WaitRespError(format!(
                "invalid key length: {}",
                decoded.len()
            )));
        }
        Ok(decoded)
    }

    pub(crate) fn set_expected_remote_key(&mut self, key: Option<[u8; 32]>) {
        self.expected_remote_key = key;
    }

    fn get_pinned_remote_static_pubkey_b64(&self) -> Option<String> {
        self.context
            .pinned_remote_static_pubkey(self.tunnel_info.as_ref())
    }

    async fn send_noise_payload(
        &self,
        payload: &[u8],
        packet_type: PacketType,
        remote_peer_id: PeerId,
        metric_network_name: &str,
    ) -> Result<(), Error> {
        let mut packet = ZCPacket::new_with_payload(payload);
        packet.fill_peer_manager_hdr(self.my_peer_id, remote_peer_id, packet_type as u8);
        let packet_len = packet.buf_len() as u64;
        self.sink.send(packet).await?;
        self.record_control_tx(metric_network_name, packet_len);
        Ok(())
    }

    async fn send_empty_noise_handshake(
        &self,
        state: &mut HandshakeState,
        packet_type: PacketType,
        remote_peer_id: PeerId,
        metric_network_name: &str,
    ) -> Result<(), Error> {
        let mut output = [0; 4096];
        let len = state.write_message(&[], &mut output).map_err(|error| {
            Error::WaitRespError(format!("Noise handshake write failed: {error}"))
        })?;
        self.send_noise_payload(
            &output[..len],
            packet_type,
            remote_peer_id,
            metric_network_name,
        )
        .await
    }

    fn read_empty_noise_handshake(
        state: &mut HandshakeState,
        packet: &ZCPacket,
    ) -> Result<(), Error> {
        let mut output = [0; 4096];
        let len = state
            .read_message(packet.payload(), &mut output)
            .map_err(|error| {
                Error::WaitRespError(format!("Noise handshake read failed: {error}"))
            })?;
        if len != 0 {
            return Err(Error::WaitRespError(
                "Noise XX handshake payload must be empty".to_owned(),
            ));
        }
        Ok(())
    }

    async fn send_noise_transport_message<M: prost::Message>(
        &self,
        state: &mut snow::TransportState,
        message: M,
        packet_type: PacketType,
        remote_peer_id: PeerId,
        metric_network_name: &str,
    ) -> Result<(), Error> {
        let mut output = [0; 4096];
        let len = state
            .write_message(&message.encode_to_vec(), &mut output)
            .map_err(|error| {
                Error::WaitRespError(format!("Noise transport write failed: {error}"))
            })?;
        self.send_noise_payload(
            &output[..len],
            packet_type,
            remote_peer_id,
            metric_network_name,
        )
        .await
    }

    async fn receive_noise_packet(
        &self,
        packet_type: PacketType,
        metric_network_name: &str,
    ) -> Result<ZCPacket, Error> {
        let packet = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(Some(packet_type)),
        )
        .await??;
        self.record_control_rx(metric_network_name, packet.buf_len() as u64);
        Ok(packet)
    }

    fn read_noise_transport_message<M: prost::Message + Default>(
        state: &mut snow::TransportState,
        packet: &ZCPacket,
    ) -> Result<M, Error> {
        let mut output = [0; 4096];
        let len = state
            .read_message(packet.payload(), &mut output)
            .map_err(|error| {
                Error::WaitRespError(format!("Noise transport read failed: {error}"))
            })?;
        M::decode(&output[..len]).map_err(|error| {
            Error::WaitRespError(format!("Noise transport message invalid: {error}"))
        })
    }

    fn noise_proof_challenge(handshake_hash: &[u8], initiator: bool) -> Vec<u8> {
        let domain: &[u8] = if initiator {
            b"easytier-peerconn-noise-v2-initiator\0"
        } else {
            b"easytier-peerconn-noise-v2-responder\0"
        };
        [domain, handshake_hash].concat()
    }

    fn secure_network_identifier(network: &NetworkIdentity) -> Vec<u8> {
        let Some(secret) = network.network_secret.as_deref() else {
            return vec![0; std::mem::size_of::<NetworkSecretDigest>()];
        };
        let challenge = [
            b"easytier-peerconn-secure-relay-group-v1\0".as_slice(),
            network.network_name.as_bytes(),
        ]
        .concat();
        crate::peers::context::secret_proof_from_secret(secret, &challenge)
            .expect("HMAC-SHA256 accepts every network secret length")
            .finalize()
            .into_bytes()
            .to_vec()
    }

    /// Unified remote peer authentication verification.
    ///
    /// Auth outcome matrix (current behavior):
    ///
    /// | Client role | Server role | Typical credential condition | Client auth level | Server auth level | Client sees server type | Server sees client type |
    /// | --- | --- | --- | --- | --- | --- | --- |
    /// | Admin | Admin | same network_secret, proof verified | NetworkSecretConfirmed | NetworkSecretConfirmed | Admin | Admin |
    /// | Credential | Admin | admin key is pinned and client key is trusted | PeerVerified | PeerVerified | Admin | Credential |
    /// | Credential | Admin | client pubkey is trusted, admin key is not pinned | EncryptedUnauthenticated | PeerVerified | Admin | Credential |
    /// | Credential | Admin | client pubkey is unknown | handshake may fail | handshake reject | unknown | unknown |
    /// | Admin | SharedNode | pinned key match | PeerVerified | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Admin | SharedNode | local has no pinned key requirement | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Credential | SharedNode | no pin and not trusted | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Credential |
    /// | Credential | Credential | should reject | handshake reject | handshake reject | unknown | unknown |
    ///
    /// Logic (in priority order):
    /// 1. **NetworkSecretConfirmed**: proof verification succeeds
    /// 2. **PeerVerified**: pinned_pubkey matches
    /// 3. **PeerVerified**: pubkey is in trusted list
    /// 4. **EncryptedUnauthenticated**: initiator without network_secret
    /// 5. **Reject**: none of the above
    #[allow(clippy::too_many_arguments)]
    fn verify_remote_auth(
        &self,
        proof: Option<&[u8]>,
        handshake_hash: &[u8],
        remote_pubkey: &[u8],
        pinned_pubkey: Option<&[u8]>,
        has_network_secret: bool,
        is_initiator: bool,
        remote_network_name: &str,
    ) -> Result<SecureAuthLevel, Error> {
        if pinned_pubkey.is_some_and(|pinned| pinned != remote_pubkey) {
            return Err(Error::WaitRespError(
                "pinned remote static pubkey mismatch".to_owned(),
            ));
        }
        // A claimed administrator proof must succeed independently of static
        // credential trust. A missing proof follows the credential path below.
        if let Some(proof) = proof {
            if self
                .context
                .secret_proof(handshake_hash)
                .is_some_and(|mac| mac.verify_slice(proof).is_ok())
            {
                return Ok(SecureAuthLevel::NetworkSecretConfirmed);
            }
            if has_network_secret && remote_network_name == self.context.network_name() {
                return Err(Error::WaitRespError(
                    "authentication failed: invalid network secret proof".to_owned(),
                ));
            }
        }

        // 2. Check pinned pubkey
        if pinned_pubkey.is_some() {
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 3. Check if pubkey is in trusted list
        if self
            .context
            .is_pubkey_trusted(remote_pubkey, remote_network_name)
        {
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 4. If we are the initiator without network_secret, keep encrypted channel only.
        if is_initiator && !has_network_secret {
            return Ok(SecureAuthLevel::EncryptedUnauthenticated);
        }

        // 5. Reject
        Err(Error::WaitRespError(
            "authentication failed: invalid proof and unknown credential".to_owned(),
        ))
    }

    fn classify_remote_identity(
        &self,
        remote_network_name: &str,
        secure_auth_level: SecureAuthLevel,
        remote_role_hint_is_same_network: bool,
        remote_sent_secret_proof: bool,
        is_client: bool,
    ) -> PeerIdentityType {
        if !remote_role_hint_is_same_network || remote_network_name != self.context.network_name() {
            if is_client {
                PeerIdentityType::SharedNode
            } else if remote_sent_secret_proof {
                PeerIdentityType::Admin
            } else {
                PeerIdentityType::Credential
            }
        } else {
            if matches!(secure_auth_level, SecureAuthLevel::NetworkSecretConfirmed)
                || remote_sent_secret_proof
            {
                return PeerIdentityType::Admin;
            }

            PeerIdentityType::Credential
        }
    }

    async fn do_noise_handshake_as_client(&self) -> Result<NoiseHandshakeResult, Error> {
        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|error| {
                Error::WaitRespError(format!("parse Noise parameters failed: {error}"))
            })?;
        let mut pinned = self
            .get_pinned_remote_static_pubkey_b64()
            .map(|value| Self::decode_b64_32(&value))
            .transpose()?;
        if let Some(expected) = self.expected_remote_key {
            if pinned
                .as_deref()
                .is_some_and(|configured| configured != expected.as_slice())
            {
                return Err(Error::WaitRespError(
                    "remembered peer key conflicts with the configured pin".into(),
                ));
            }
            pinned = Some(expected.to_vec());
        }
        let (local_private_key, local_static_pubkey) = self.get_keypair()?;
        let network = self.context.network_identity();
        let baseline_sessions = self
            .get_peer_session_store()
            .snapshot_network(&network.network_name);
        let mut handshake = snow::Builder::new(params)
            .prologue(b"easytier-peerconn-noise-v2")?
            .local_private_key(&local_private_key)?
            .build_initiator()?;

        // The first XX message has no encryption key. All three messages carry
        // empty payloads so network identity and credentials stay out of it.
        self.send_empty_noise_handshake(
            &mut handshake,
            PacketType::NoiseHandshakeMsg1,
            PeerId::default(),
            &network.network_name,
        )
        .await?;
        let mut packet = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(None),
        )
        .await??;
        self.record_control_rx(&network.network_name, packet.buf_len() as u64);
        if packet
            .peer_manager_header()
            .is_some_and(|header| header.packet_type == PacketType::GatewayRouting as u8)
        {
            let responses = crate::tunnel::gateway_routing::respond_to_gateway_request(
                &packet,
                &network.network_name,
                pinned.as_deref(),
            )?;
            for response in responses {
                let len = response.buf_len() as u64;
                self.sink.send(response).await?;
                self.record_control_tx(&network.network_name, len);
            }
            packet = timeout(
                Duration::from_secs(5),
                self.recv_next_peer_manager_packet(None),
            )
            .await??;
            self.record_control_rx(&network.network_name, packet.buf_len() as u64);
        }
        if packet
            .peer_manager_header()
            .is_none_or(|header| header.packet_type != PacketType::NoiseHandshakeMsg2 as u8)
        {
            return Err(Error::WaitRespError(
                "expected Noise responder handshake".to_owned(),
            ));
        }
        Self::read_empty_noise_handshake(&mut handshake, &packet)?;
        let responder_id = packet
            .get_src_peer_id()
            .ok_or_else(|| Error::WaitRespError("missing responder ID".to_owned()))?;
        let remote_static = handshake
            .get_remote_static()
            .ok_or_else(|| Error::WaitRespError("missing responder static key".to_owned()))?
            .to_vec();
        // A pin is an independent requirement, including when a secret proof
        // could otherwise succeed. Check it before releasing any identity.
        if pinned
            .as_deref()
            .is_some_and(|expected| expected != remote_static.as_slice())
        {
            return Err(Error::WaitRespError(
                "pinned remote static pubkey mismatch".to_owned(),
            ));
        }
        self.send_empty_noise_handshake(
            &mut handshake,
            PacketType::NoiseHandshakeMsg3,
            responder_id,
            &network.network_name,
        )
        .await?;
        let transcript = handshake.get_handshake_hash().to_vec();
        let mut transport = handshake.into_transport_mode()?;
        let client_challenge = Self::noise_proof_challenge(&transcript, true);
        let server_challenge = Self::noise_proof_challenge(&transcript, false);
        let wire_identifier = Self::secure_network_identifier(&network);
        let a_conn_id = uuid::Uuid::new_v4();
        let identity = PeerConnNoiseMsg1Pb {
            version: VERSION,
            a_network_name: network.network_name.clone(),
            a_session_generation: baseline_sessions
                .get(&self.peer_id_hint.unwrap_or(responder_id))
                .map(|session| session.session_generation()),
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: self.my_encrypt_algo.clone(),
            features: self.local_features(),
            secret_proof_32: self
                .context
                .secret_proof(&client_challenge)
                .map(|mac| mac.finalize().into_bytes().to_vec()),
            secret_digest: wire_identifier,
            a_peer_id: self.my_peer_id,
        };
        self.send_noise_transport_message(
            &mut transport,
            identity,
            PacketType::NoiseHandshakeMsg1,
            responder_id,
            &network.network_name,
        )
        .await?;
        let packet = self
            .receive_noise_packet(PacketType::NoiseHandshakeMsg2, &network.network_name)
            .await?;
        let reply: PeerConnNoiseMsg2Pb =
            Self::read_noise_transport_message(&mut transport, &packet)?;
        let remote_peer_id = packet
            .get_src_peer_id()
            .ok_or_else(|| Error::WaitRespError("missing responder ID".to_owned()))?;
        if reply.b_peer_id != remote_peer_id
            || self.peer_id_hint.is_some_and(|hint| hint != remote_peer_id)
        {
            return Err(Error::WaitRespError("peer_id mismatch".to_owned()));
        }
        if reply.a_conn_id_echo != Some(a_conn_id.into()) || reply.b_conn_id.is_none() {
            return Err(Error::WaitRespError(
                "Noise session connection ID mismatch".to_owned(),
            ));
        }
        let action = PeerConnSessionActionPb::try_from(reply.action)
            .map_err(|_| Error::WaitRespError("invalid session action".to_owned()))?;
        let remote_network_name = reply.b_network_name.clone();
        if !matches!(reply.role_hint, 1 | 2)
            || (remote_network_name == network.network_name) != (reply.role_hint == 1)
        {
            return Err(Error::WaitRespError(
                "responder network role does not match its identity".to_owned(),
            ));
        }
        let auth = if reply.role_hint != 1 && pinned.is_none() {
            SecureAuthLevel::EncryptedUnauthenticated
        } else {
            self.verify_remote_auth(
                reply.secret_proof_32.as_deref(),
                &server_challenge,
                &remote_static,
                pinned.as_deref(),
                network.network_secret.is_some(),
                true,
                &remote_network_name,
            )?
        };
        let identity_type = self.classify_remote_identity(
            &remote_network_name,
            auth,
            reply.role_hint == 1,
            reply.secret_proof_32.is_some(),
            true,
        );
        let root_key = reply
            .root_key_32
            .as_deref()
            .map(|value| {
                <[u8; 32]>::try_from(value)
                    .map_err(|_| Error::WaitRespError("invalid session root key length".to_owned()))
            })
            .transpose()?;
        let session_action = match action {
            PeerConnSessionActionPb::Join => PeerSessionAction::Join,
            PeerConnSessionActionPb::Sync => PeerSessionAction::Sync,
            PeerConnSessionActionPb::Create => PeerSessionAction::Create,
        };
        let remote_static_key = Some(
            <[u8; 32]>::try_from(remote_static.as_slice())
                .map_err(|_| Error::WaitRespError("invalid responder static key".to_owned()))?,
        );
        let session = self.get_peer_session_store().apply_initiator_action(
            &SessionKey::new(network.network_name.clone(), remote_peer_id),
            session_action,
            reply.b_session_generation,
            root_key,
            reply.initial_epoch,
            self.context.flags().encryption_algorithm.clone(),
            reply.server_encryption_algorithm.clone(),
            remote_static_key,
            baseline_sessions.get(&remote_peer_id),
        )?;
        // Acknowledge the authenticated identity exchange over the same Noise
        // transport before either side starts using the mesh session.
        self.send_noise_transport_message(
            &mut transport,
            PeerConnNoiseMsg3Pb {
                a_conn_id_echo: Some(a_conn_id.into()),
                b_conn_id_echo: reply.b_conn_id,
                ..Default::default()
            },
            PacketType::NoiseHandshakeMsg3,
            remote_peer_id,
            &network.network_name,
        )
        .await?;
        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            session,
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static,
            secure_auth_level: auth,
            peer_identity_type: identity_type,
            remote_network_name,
            secret_digest: network.secret_digest().unwrap_or_default(),
            client_secret_proof: None,
            remote_features: reply.features,
        })
    }

    fn noise_identity_digest(digest: &[u8]) -> Result<NetworkSecretDigest, Error> {
        NetworkSecretDigest::try_from(digest).map_err(|_| {
            Error::WaitRespError(format!(
                "invalid encrypted initiator identity digest length: {}",
                digest.len()
            ))
        })
    }

    async fn do_noise_handshake_as_server<Fn>(
        &mut self,
        first_packet: ZCPacket,
        mut handshake_recved: Fn,
    ) -> Result<NoiseHandshakeResult, Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|error| {
                Error::WaitRespError(format!("parse Noise parameters failed: {error}"))
            })?;
        let (local_private_key, local_static_pubkey) = self.get_keypair()?;
        let mut handshake = snow::Builder::new(params)
            .prologue(b"easytier-peerconn-noise-v2")?
            .local_private_key(&local_private_key)?
            .build_responder()?;
        let remote_peer_id = first_packet
            .get_src_peer_id()
            .ok_or_else(|| Error::WaitRespError("missing initiator ID".to_owned()))?;
        let metric_network = self.context.network_name();
        self.record_control_rx(&metric_network, first_packet.buf_len() as u64);
        Self::read_empty_noise_handshake(&mut handshake, &first_packet)?;
        self.send_empty_noise_handshake(
            &mut handshake,
            PacketType::NoiseHandshakeMsg2,
            remote_peer_id,
            &metric_network,
        )
        .await?;
        let packet = self
            .receive_noise_packet(PacketType::NoiseHandshakeMsg3, &metric_network)
            .await?;
        Self::read_empty_noise_handshake(&mut handshake, &packet)?;
        let transcript = handshake.get_handshake_hash().to_vec();
        let remote_static = handshake
            .get_remote_static()
            .ok_or_else(|| Error::WaitRespError("missing initiator static key".to_owned()))?
            .to_vec();
        let remote_static_key = Some(
            <[u8; 32]>::try_from(remote_static.as_slice())
                .map_err(|_| Error::WaitRespError("invalid initiator static key".to_owned()))?,
        );
        let mut transport = handshake.into_transport_mode()?;
        let packet = self
            .receive_noise_packet(PacketType::NoiseHandshakeMsg1, &metric_network)
            .await?;
        let identity: PeerConnNoiseMsg1Pb =
            Self::read_noise_transport_message(&mut transport, &packet)?;
        if identity.a_peer_id != remote_peer_id || packet.get_src_peer_id() != Some(remote_peer_id)
        {
            return Err(Error::WaitRespError(
                "initiator peer_id mismatch".to_owned(),
            ));
        }
        if identity.a_conn_id.is_none()
            || identity
                .secret_proof_32
                .as_ref()
                .is_some_and(|proof| proof.len() != 32)
        {
            return Err(Error::WaitRespError(
                "invalid encrypted initiator identity".to_owned(),
            ));
        }
        let identity_digest = Self::noise_identity_digest(&identity.secret_digest)?;
        let remote_network_name = identity.a_network_name.clone();
        let same_network = remote_network_name == self.context.network_name();
        let client_challenge = Self::noise_proof_challenge(&transcript, true);
        let server_challenge = Self::noise_proof_challenge(&transcript, false);
        let auth = if same_network {
            self.verify_remote_auth(
                identity.secret_proof_32.as_deref(),
                &client_challenge,
                &remote_static,
                None,
                self.context.network_identity().network_secret.is_some(),
                false,
                &remote_network_name,
            )?
        } else {
            // Public relay policy accepts foreign identities without knowing
            // their network secret. Their existing admission check runs below.
            SecureAuthLevel::EncryptedUnauthenticated
        };
        // Authentication precedes admission callbacks and every session store
        // mutation, including root creation, resynchronization and key binding.
        handshake_recved(self, &remote_network_name)?;
        let peer_identity_type = self.classify_remote_identity(
            &remote_network_name,
            auth,
            same_network,
            identity.secret_proof_32.is_some(),
            false,
        );
        let algo = self.context.flags().encryption_algorithm.clone();
        let UpsertResponderSessionReturn {
            session,
            action,
            session_generation,
            root_key,
            initial_epoch,
        } = self.get_peer_session_store().upsert_responder_session(
            &SessionKey::new(remote_network_name.clone(), remote_peer_id),
            identity.a_session_generation,
            algo.clone(),
            identity.client_encryption_algorithm,
            remote_static_key,
        )?;
        let b_conn_id = uuid::Uuid::new_v4();
        let reply = PeerConnNoiseMsg2Pb {
            b_network_name: if same_network {
                self.context.network_name()
            } else {
                format!("fg-{}", remote_network_name)
            },
            role_hint: if same_network { 1 } else { 2 },
            action: match action {
                PeerSessionAction::Join => PeerConnSessionActionPb::Join as i32,
                PeerSessionAction::Sync => PeerConnSessionActionPb::Sync as i32,
                PeerSessionAction::Create => PeerConnSessionActionPb::Create as i32,
            },
            b_session_generation: session_generation,
            root_key_32: root_key.map(|key| key.to_vec()),
            initial_epoch,
            b_conn_id: Some(b_conn_id.into()),
            a_conn_id_echo: identity.a_conn_id,
            secret_proof_32: same_network
                .then(|| self.context.secret_proof(&server_challenge))
                .flatten()
                .map(|mac| mac.finalize().into_bytes().to_vec()),
            server_encryption_algorithm: algo,
            features: self.local_features(),
            b_peer_id: self.my_peer_id,
        };
        self.send_noise_transport_message(
            &mut transport,
            reply,
            PacketType::NoiseHandshakeMsg2,
            remote_peer_id,
            &remote_network_name,
        )
        .await?;
        let packet = self
            .receive_noise_packet(PacketType::NoiseHandshakeMsg3, &remote_network_name)
            .await?;
        let ack: PeerConnNoiseMsg3Pb = Self::read_noise_transport_message(&mut transport, &packet)?;
        if ack.a_conn_id_echo != identity.a_conn_id
            || ack.b_conn_id_echo != Some(b_conn_id.into())
            || packet.get_src_peer_id() != Some(remote_peer_id)
        {
            return Err(Error::WaitRespError(
                "Noise session acknowledgement mismatch".to_owned(),
            ));
        }
        let secret_digest = if same_network && auth == SecureAuthLevel::NetworkSecretConfirmed {
            self.context
                .network_identity()
                .secret_digest()
                .unwrap_or_default()
        } else if !same_network && identity.secret_proof_32.is_some() {
            // A foreign relay cannot check another network's secret. This tag
            // groups its first publisher's peers without exporting a legacy
            // login digest. Credential peers always remain unclaimed.
            identity_digest
        } else {
            NetworkSecretDigest::default()
        };
        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            session,
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static,
            secure_auth_level: auth,
            peer_identity_type,
            remote_network_name,
            secret_digest,
            client_secret_proof: identity.secret_proof_32.map(|proof| SecretProof {
                challenge: client_challenge,
                proof,
            }),
            remote_features: identity.features,
        })
    }

    fn build_handshake_rsp(&self, noise: &NoiseHandshakeResult) -> HandshakeRequest {
        tracing::info!(peer_id = noise.peer_id, "build handshake response");
        HandshakeRequest {
            magic: MAGIC,
            my_peer_id: noise.peer_id,
            version: VERSION,
            network_name: noise.remote_network_name.clone(),

            features: noise.remote_features.clone(),
            network_secret_digest: noise.secret_digest.to_vec(),
        }
    }

    #[tracing::instrument(skip(handshake_recved))]
    pub async fn do_handshake_as_server_ext<Fn>(
        &mut self,
        mut handshake_recved: Fn,
    ) -> Result<(), Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        let first_pkt = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(None),
        )
        .await??;
        let Some(hdr) = first_pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "first packet must have peer manager header".to_owned(),
            ));
        };

        if self.is_secure_mode_enabled() && hdr.packet_type != PacketType::NoiseHandshakeMsg1 as u8
        {
            return Err(Error::WaitRespError(
                "secure mode requires a Noise handshake".to_owned(),
            ));
        }

        if self.is_secure_mode_enabled() && hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8
        {
            let noise = self
                .do_noise_handshake_as_server(first_pkt, handshake_recved)
                .await?;
            // construct handshake rsp from noise result for compat.
            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.session_filter.set_session(noise.session.clone());
            self.session_filter.set_peer_id(noise.peer_id);
            self.noise_handshake_result = Some(noise);

            self.info = Some(handshake_rsp);
            self.is_client = Some(false);
        } else if hdr.packet_type == PacketType::HandShake as u8 {
            let rsp = Self::decode_handshake_packet(&first_pkt)?;
            handshake_recved(self, &rsp.network_name)?;
            tracing::info!(peer_id = rsp.my_peer_id, "received handshake request");
            self.record_control_rx(&rsp.network_name, first_pkt.buf_len() as u64);
            self.info = Some(rsp);
            self.is_client = Some(false);

            let send_digest = self.get_network_identity() == self.context.network_identity();
            // Same rule as the noise msg2 path: reply with the real name only to a
            // peer that already declared it, echo from the peer's own name otherwise.
            let my_name = self.context.network_identity().network_name;
            let peer_name = self
                .info
                .as_ref()
                .map(|i| i.network_name.clone())
                .unwrap_or_default();
            let reply_name = if peer_name == my_name {
                None
            } else {
                Some(format!("fg-{}", peer_name))
            };
            self.send_handshake(
                send_digest,
                &self.get_network_identity().network_name,
                reply_name,
            )
            .await?;
        } else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type during handshake: {}",
                hdr.packet_type
            )));
        }

        self.liveness
            .set_remote_features(&self.info.as_ref().unwrap().features);
        if let Some(fec) = &self.fec {
            fec.set_remote_features(&self.info.as_ref().unwrap().features);
        }

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError("peer id conflict".to_owned()))
        } else {
            Ok(())
        }
    }

    #[tracing::instrument]
    pub async fn do_handshake_as_client(&mut self) -> Result<(), Error> {
        if (self.expected_remote_key.is_some()
            || self.get_pinned_remote_static_pubkey_b64().is_some())
            && !self.is_secure_mode_enabled()
        {
            return Err(Error::WaitRespError(
                "pinned peer requires secure mode".into(),
            ));
        }
        if self.is_secure_mode_enabled() {
            let noise = self.do_noise_handshake_as_client().await?;
            self.session_filter.set_session(noise.session.clone());
            self.session_filter.set_peer_id(noise.peer_id);

            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.noise_handshake_result = Some(noise);
            self.info = Some(handshake_rsp);
            self.is_client = Some(true);
        } else {
            let network = self.context.network_identity();
            self.send_handshake(true, &network.network_name, None)
                .await?;
            tracing::info!("waiting for handshake request from server");
            let rsp = self.wait_handshake_loop().await?;
            tracing::info!(peer_id = rsp.my_peer_id, "received handshake response");
            self.info = Some(rsp);
            self.is_client = Some(true);
        }

        self.liveness
            .set_remote_features(&self.info.as_ref().unwrap().features);
        if let Some(fec) = &self.fec {
            fec.set_remote_features(&self.info.as_ref().unwrap().features);
        }

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError(
                "peer id conflict, are you connecting to yourself?".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn record_control_tx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_tx(network_name, bytes);
    }

    fn record_control_rx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_rx(network_name, bytes);
    }

    pub async fn start_recv_loop(&mut self, packet_recv_chan: PacketRecvChan) {
        let mut stream = self.recv.lock().await.take().unwrap();
        let sink = self.sink.clone();
        let sender = packet_recv_chan.clone();
        let close_event_notifier = self.close_event_notifier.clone();
        let ctrl_sender = self.ctrl_resp_sender.clone();
        let conn_info_for_instrument = self.get_conn_info();
        let context = self.context.clone();
        let ingress = PeerPacketIngress::Peer {
            peer_id: self.get_peer_id(),
            conn_id: self.conn_id,
            origin: self.origin,
        };
        let control_network_name = conn_info_for_instrument.network_name.clone();

        let is_foreign_network =
            conn_info_for_instrument.network_name != self.context.network_identity().network_name;
        let recv_limiter = self
            .context
            .recv_limiter(&conn_info_for_instrument.network_name, is_foreign_network);

        self.tasks.spawn(
            async move {
                tracing::info!("start recving peer conn packet");
                let mut task_ret = Ok(());
                while let Some(ret) = stream.next().await {
                    if ret.is_err() {
                        tracing::error!(error = ?ret, "peer conn recv error");
                        task_ret = Err(ret.err().unwrap());
                        break;
                    }

                    let mut zc_packet = ret.unwrap();
                    let buf_len = zc_packet.buf_len() as u64;
                    if let Some(payload_len) = data_packet_payload_len(&zc_packet)
                        && let Some(limiter) = recv_limiter.as_ref()
                        && !limiter.try_consume(payload_len)
                    {
                        continue;
                    }
                    let Some(peer_mgr_hdr) = zc_packet.mut_peer_manager_header() else {
                        tracing::error!(
                            "unexpected packet: {:?}, cannot decode peer manager hdr",
                            zc_packet
                        );
                        break;
                    };

                    if peer_mgr_hdr.packet_type == PacketType::Ping as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        peer_mgr_hdr.packet_type = PacketType::Pong as u8;
                        if let Err(e) = sink.send(zc_packet).await {
                            tracing::error!(?e, "peer conn send req error");
                        } else {
                            context.record_control_tx(&control_network_name, buf_len);
                        }
                    } else if peer_mgr_hdr.packet_type == PacketType::Pong as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        if let Err(e) = ctrl_sender.send(zc_packet) {
                            tracing::error!(?e, "peer conn send ctrl resp error");
                        }
                    } else if send_peer_packet_to_chan(&sender, zc_packet, ingress)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }

                tracing::info!("end recving peer conn packet");

                drop(sink);
                close_event_notifier.notify_close();

                task_ret
            }
            .instrument(
                tracing::info_span!("peer conn recv loop", conn_info = ?conn_info_for_instrument),
            ),
        );
    }

    pub fn start_pingpong(&mut self) {
        let mut pingpong = PeerConnPinger::new(
            self.my_peer_id,
            self.get_peer_id(),
            self.sink.clone(),
            self.ctrl_resp_sender.clone(),
            self.latency_stats.clone(),
            self.loss_rate_stats.clone(),
            self.throughput.clone(),
            self.context.clone(),
            self.get_conn_info().network_name,
            self.liveness.clone(),
            self.max_ping_interval(),
        );
        pingpong.fast_ping = self.fast_ping.clone();
        // The window history starts when the authenticated connection is usable.
        self.quality = pingpong.quality.clone();

        let close_event_notifier = self.close_event_notifier.clone();
        let conn_id = self.conn_id;

        self.tasks.spawn(
            async move {
                pingpong.pingpong().await;

                tracing::warn!(?pingpong, "pingpong task exit");

                close_event_notifier.notify_close();

                Ok(())
            }
            .instrument(tracing::info_span!("peer_conn_pingpong", ?conn_id)),
        );
    }

    pub(super) fn set_network_queue_slots(&mut self, slots: Arc<tokio::sync::Semaphore>) {
        self.sink.set_network_slots(slots);
    }

    pub(super) fn set_send_queue_full_counter(&mut self, counter: CounterHandle) {
        self.send_queue_full = Some(counter);
    }

    pub(super) fn set_send_queue_expired_counter(&self, counter: CounterHandle) {
        self.sink.set_expired_counter(counter);
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        // A slow ordinary queue must not stall a shared packet dispatcher.
        // Drop the current item (including its whole RPC batch) on overflow.
        let result = if is_heartbeat(&msg) {
            self.sink.send(msg).await
        } else {
            let result = self.sink.try_send(msg);
            if result.is_ok() && self.sink.should_yield_after_send() {
                // Let the writer run before a ready producer fills the next
                // turn with drops. Do not wait for capacity or retry the item.
                tokio::task::yield_now().await;
            }
            result
        };
        if let Err(error) = result {
            if matches!(error, TunnelError::BufferFull) {
                if let Some(counter) = &self.send_queue_full {
                    counter.inc();
                }
            } else {
                self.close_event_notifier.notify_close();
            }
            return Err(error.into());
        }
        Ok(())
    }

    pub fn get_peer_id(&self) -> PeerId {
        self.info.as_ref().unwrap().my_peer_id
    }

    pub fn get_network_identity(&self) -> NetworkIdentity {
        let info = self.info.as_ref().unwrap();
        let mut ret = NetworkIdentity {
            network_name: info.network_name.clone(),
            network_secret: None,
            network_secret_digest: Some([0u8; 32]),
        };
        ret.network_secret_digest
            .as_mut()
            .unwrap()
            .copy_from_slice(&info.network_secret_digest);
        ret
    }

    fn network_secret_digest_is_empty(network: &NetworkIdentity) -> bool {
        network
            .secret_digest()
            .as_ref()
            .is_none_or(|digest| digest.iter().all(|byte| *byte == 0))
    }

    fn matches_local_secret_proof(&self) -> bool {
        let Some(secret_proof) = self
            .noise_handshake_result
            .as_ref()
            .and_then(|noise| noise.client_secret_proof.as_ref())
        else {
            return false;
        };

        self.context
            .secret_proof(&secret_proof.challenge)
            .is_some_and(|mac| mac.verify_slice(&secret_proof.proof).is_ok())
    }

    pub fn matches_local_network_secret(&self) -> bool {
        if let Some(noise) = &self.noise_handshake_result {
            return noise.secure_auth_level == SecureAuthLevel::NetworkSecretConfirmed
                || self.matches_local_secret_proof();
        }

        let my_identity = self.context.network_identity();
        let peer_identity = self.get_network_identity();

        !Self::network_secret_digest_is_empty(&my_identity)
            && !Self::network_secret_digest_is_empty(&peer_identity)
            && my_identity.secret_digest() == peer_identity.secret_digest()
    }

    pub fn get_close_notifier(&self) -> Arc<PeerConnCloseNotify> {
        self.close_event_notifier.clone()
    }

    #[cfg(test)]
    pub(super) fn record_latency_for_test(&self, latency_us: u32) {
        self.latency_stats.record_latency(latency_us);
    }

    #[cfg(test)]
    pub(super) fn set_tunnel_type_for_test(&mut self, scheme: &str) {
        self.tunnel_info
            .get_or_insert_with(Default::default)
            .tunnel_type = scheme.to_owned();
    }

    pub fn get_stats(&self) -> PeerConnStats {
        PeerConnStats {
            latency_us: self.latency_stats.get_latency_us(),

            tx_bytes: self.throughput.tx_bytes(),
            rx_bytes: self.throughput.rx_bytes(),

            tx_packets: self.throughput.tx_packets(),
            rx_packets: self.throughput.rx_packets(),
        }
    }

    pub fn get_conn_info(&self) -> PeerConnInfo {
        let info = self.info.as_ref().unwrap();
        let quality = self.quality.lock().latest();
        PeerConnInfo {
            quality_samples: quality.samples,
            quality_rtt_us: quality.rtt_us,
            quality_loss_rate: quality.loss_rate(),
            transport_profile: self
                .tunnel_metadata
                .profile
                .unwrap_or(self.scheme())
                .to_owned(),
            unfragmented_frame_bytes: self
                .tunnel_metadata
                .unfragmented_frame_bytes
                .as_ref()
                .and_then(|limit| limit()),
            conn_id: self.conn_id.to_string(),
            my_peer_id: self.my_peer_id,
            peer_id: self.get_peer_id(),
            features: info.features.clone(),
            tunnel: self.tunnel_info.clone(),
            stats: Some(self.get_stats()),
            fec: self.fec.as_ref().map(|fec| fec.stats()),
            loss_rate: (f64::from(self.loss_rate_stats.load(Ordering::Relaxed)) / 100.0) as f32,
            is_client: self.is_client.unwrap_or_default(),
            network_name: info.network_name.clone(),
            is_closed: self.close_event_notifier.is_closed(),
            noise_local_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.local_static_pubkey.clone())
                .unwrap_or_default(),
            noise_remote_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.remote_static_pubkey.clone())
                .unwrap_or_default(),
            secure_auth_level: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.secure_auth_level as i32)
                .unwrap_or_default(),
            peer_identity_type: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.peer_identity_type as i32)
                .unwrap_or(PeerIdentityType::Admin as i32),
        }
    }

    pub fn get_peer_identity_type(&self) -> PeerIdentityType {
        self.noise_handshake_result
            .as_ref()
            .map(|x| x.peer_identity_type)
            .unwrap_or(PeerIdentityType::Admin)
    }

    pub fn set_peer_id(&mut self, peer_id: PeerId) {
        if self.info.is_some() {
            panic!("set_peer_id should only be called before handshake");
        }
        self.my_peer_id = peer_id;
        self.session_filter.set_my_peer_id(peer_id);
    }

    pub fn get_my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }
}

impl Drop for PeerConn {
    fn drop(&mut self) {
        // if someone drop a conn manually, the notifier is not called.
        self.close_event_notifier.notify_close();
    }
}

#[cfg(test)]
#[path = "peer_conn_fec_tests.rs"]
mod fec_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        foundation::stats::{LabelSet, MetricName, StatsManager},
        peers::test_support::NoopPeerContext,
        tunnel::ring::create_ring_tunnel_pair,
    };
    use futures::FutureExt;

    #[test]
    fn noise_identity_digest_requires_exactly_32_bytes() {
        assert_eq!(PeerConn::noise_identity_digest(&[0; 32]).unwrap(), [0; 32]);
        assert_eq!(PeerConn::noise_identity_digest(&[7; 32]).unwrap(), [7; 32]);

        for digest_len in [0, 1, 31, 33, 64] {
            let result = PeerConn::noise_identity_digest(&vec![7; digest_len]);
            assert!(
                matches!(result, Err(Error::WaitRespError(_))),
                "accepted a digest of {digest_len} bytes"
            );
        }
    }

    #[tokio::test]
    async fn full_ordinary_queue_drops_items_without_blocking_other_connections() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        for tunnel_type in ["tcp", "ws", "wss", "quic", "udp"] {
            let (local, _remote) = create_ring_socket_pair(1);
            let info = TunnelInfo {
                tunnel_type: tunnel_type.to_owned(),
                ..Default::default()
            };
            let mut conn = PeerConn::new(
                1,
                Arc::new(NoopPeerContext::default()),
                Box::new(RingTunnel::new(local, Some(info))),
                Arc::new(PeerSessionStore::new()),
            );
            let network_slots = Arc::new(tokio::sync::Semaphore::new(1));
            conn.set_network_queue_slots(network_slots.clone());
            let stats = StatsManager::new();
            conn.set_send_queue_full_counter(
                stats.get_counter(MetricName::PeerSendQueueFull, LabelSet::new()),
            );
            let packet = |kind| {
                let mut packet = ZCPacket::new_with_payload(b"queued");
                packet.fill_peer_manager_hdr(1, 2, kind as u8);
                packet
            };
            // Pre-fill without yielding to the writer, then exercise the
            // connection's admission policy with its ordinary queue full.
            for _ in 0..32 {
                conn.sink.try_send(packet(PacketType::Data)).unwrap();
            }
            assert_eq!(network_slots.available_permits(), 1);
            conn.send_msg(packet(PacketType::Data))
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!(network_slots.available_permits(), 0, "{tunnel_type}");
            let session = Arc::new(PeerSession::new(
                2,
                [7; 32],
                0,
                0,
                "aes-gcm".to_owned(),
                "aes-gcm".to_owned(),
                None,
            ));
            let weak = Arc::downgrade(&session);
            let batch = ZCPacket::batch(
                (0..207)
                    .map(|_| {
                        let mut fragment = packet(PacketType::RpcReq);
                        fragment.peer_session = Some(session.clone());
                        fragment
                    })
                    .collect(),
            );
            drop(session);
            for rejected in [packet(PacketType::Data), batch] {
                assert!(matches!(
                    conn.send_msg(rejected).now_or_never(),
                    Some(Err(Error::Tunnel(TunnelError::BufferFull)))
                ));
                assert!(!conn.is_closed(), "{tunnel_type}");
            }
            assert!(
                weak.upgrade().is_none(),
                "rejected batch retained its session"
            );

            let (other, _remote) = create_ring_tunnel_pair();
            let other = PeerConn::new(
                1,
                Arc::new(NoopPeerContext::default()),
                other,
                Arc::new(PeerSessionStore::new()),
            );
            other
                .send_msg(packet(PacketType::Data))
                .now_or_never()
                .expect("the next connection must not wait for the full queue")
                .unwrap();

            for kind in [PacketType::Ping, PacketType::Pong]
                .into_iter()
                .cycle()
                .take(8)
            {
                conn.send_msg(packet(kind)).now_or_never().unwrap().unwrap();
            }
            assert!(
                conn.send_msg(packet(PacketType::Pong))
                    .now_or_never()
                    .is_none(),
                "a full heartbeat queue must keep its waiting behavior"
            );
            assert!(!conn.is_closed(), "{tunnel_type}");
            // One per rejected send, a whole batch included; waiting
            // heartbeats are not rejections.
            assert!(
                stats
                    .export_prometheus()
                    .contains("peer_send_queue_full 2\n"),
                "{tunnel_type}"
            );
        }
    }

    #[tokio::test]
    async fn closed_writer_still_marks_connection_closed() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        for tunnel_type in ["tcp", "ws", "wss", "quic", "udp"] {
            let (local, remote) = create_ring_socket_pair(1);
            drop(remote);
            let conn = PeerConn::new(
                1,
                Arc::new(NoopPeerContext::default()),
                Box::new(RingTunnel::new(
                    local,
                    Some(TunnelInfo {
                        tunnel_type: tunnel_type.to_owned(),
                        ..Default::default()
                    }),
                )),
                Arc::new(PeerSessionStore::new()),
            );
            timeout(Duration::from_secs(1), async {
                loop {
                    let mut packet = ZCPacket::new_with_payload(b"closed");
                    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                    match conn.send_msg(packet).await {
                        Err(Error::Tunnel(TunnelError::Shutdown)) => break,
                        Err(Error::Tunnel(TunnelError::BufferFull)) => {
                            assert!(!conn.is_closed(), "{tunnel_type}");
                        }
                        Ok(()) => {}
                        other => panic!("unexpected send result: {other:?}"),
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(conn.is_closed(), "{tunnel_type}");
        }
    }

    #[test]
    fn relay_session_is_consumed_once_and_invalid_sessions_fail_closed() {
        let session = Arc::new(PeerSession::new(
            2,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        ));
        let receiver = PeerSession::new(
            1,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        );
        let filter = PeerSessionTunnelFilter::new_with_peer(1, true);
        filter.set_peer_id(2);
        filter.set_session(session.clone());
        let mut packet = ZCPacket::new_with_payload(b"relay");
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet.peer_session = Some(session.clone());

        let encrypted = filter.before_send(packet).unwrap();
        assert!(encrypted.peer_session.is_none());
        // A route may now be direct. Do not allocate another nonce or encrypt
        // twice, including when an already encrypted packet is forwarded.
        let mut encrypted = filter.before_send(encrypted).unwrap();
        receiver.decrypt_payload(1, 2, &mut encrypted).unwrap();
        assert_eq!(encrypted.payload(), b"relay");

        let mut packet = ZCPacket::new_with_payload(b"invalid");
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet.peer_session = Some(session.clone());
        session.invalidate();
        assert!(filter.before_send(packet).is_none());

        let mut heartbeat = ZCPacket::new_with_payload(b"pong");
        heartbeat.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        assert!(filter.before_send(heartbeat).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_releases_queued_relay_sessions() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (local, _remote) = create_ring_socket_pair(1);
        let filter = PeerSessionTunnelFilter::new_with_peer(1, false);
        let tunnel = MpscTunnel::new_peer_conn(
            TunnelWithFilter::new(RingTunnel::new(local, None), filter),
            Duration::from_secs(7),
        );
        let session = Arc::new(PeerSession::new(
            3,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        ));
        let weak = Arc::downgrade(&session);
        let batch = ZCPacket::batch(
            (0..207)
                .map(|_| {
                    let mut packet = ZCPacket::new_with_payload(b"queued");
                    packet.fill_peer_manager_hdr(1, 3, PacketType::RpcReq as u8);
                    packet.peer_session = Some(session.clone());
                    packet
                })
                .collect(),
        );
        drop(session);
        let sender = tunnel.get_sink();
        sender.send(batch).await.unwrap();
        tokio::task::yield_now().await;
        assert!(weak.upgrade().is_some());
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::task::yield_now().await;
        assert!(weak.upgrade().is_none());
        let mut packet = ZCPacket::new_with_payload(b"closed");
        packet.fill_peer_manager_hdr(1, 3, PacketType::RpcReq as u8);
        assert!(matches!(
            sender.try_send(packet),
            Err(TunnelError::Shutdown)
        ));
    }

    #[tokio::test]
    async fn connection_origin_determines_hole_punch_and_ping_policy() {
        for (origin, is_hole_punched, max_interval) in [
            (PeerConnectionOrigin::Manual, false, 32),
            (PeerConnectionOrigin::Direct, false, 32),
            (PeerConnectionOrigin::Listener, false, 32),
            (PeerConnectionOrigin::TcpHolePunch, true, 1),
            (PeerConnectionOrigin::UdpHolePunch, true, 32),
            (PeerConnectionOrigin::Attached, false, 32),
        ] {
            // Admission determines the policy even when the transport is a ring.
            let (tunnel, _remote_tunnel) = create_ring_tunnel_pair();
            let conn = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );

            assert_eq!(conn.is_hole_punched(), is_hole_punched, "{origin:?}");
            assert_eq!(
                conn.max_ping_interval(),
                Duration::from_secs(max_interval),
                "{origin:?}",
            );
            assert_eq!(conn.is_attached(), origin == PeerConnectionOrigin::Attached);
        }
    }
}

#[cfg(test)]
#[path = "peer_conn_security_tests.rs"]
mod security_tests;
