use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use easytier_core::{
    connectivity::{
        protocol::{ServerProtocolAdmission, ServerTunnelAcceptor},
        transport::ConnectedUdpSession,
    },
    packet::{ZCPacket, ZCPacketType},
    socket::udp::UdpSession,
    tunnel::{Tunnel, TunnelError, wrapper::TunnelWrapper},
};
use futures::{Sink, Stream, stream::StreamExt};
use quinn::congestion::BbrConfig;
use quinn::{AsyncUdpSocket, ClientConfig, Connection, Endpoint, ServerConfig, default_runtime};
use tokio::sync::mpsc::{self, Receiver};
use tokio_util::task::AbortOnDropHandle;

use crate::{
    common::global_ctx::ArcGlobalCtx,
    proto::common::TunnelInfo,
    tunnel::{quic::QuicUdpSessionSocket, tls, tls_transport},
};

const HEADER_SIZE: usize = 12;
const MAX_PACKET_SIZE: usize = 65_535;
const MAX_FRAGMENTS: usize = 128;
const MAX_REASSEMBLIES: usize = 128;
const MAX_REASSEMBLY_BYTES: usize = 4 * 1024 * 1024;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
const DATAGRAM_BUFFER_SIZE: usize = 1024 * 1024;
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);

fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config
        .max_concurrent_bidi_streams(u8::MAX.into())
        .max_concurrent_uni_streams(0_u8.into())
        .keep_alive_interval(Some(Duration::from_secs(5)))
        .initial_mtu(1200)
        .min_mtu(1200)
        .enable_segmentation_offload(true)
        .congestion_controller_factory(Arc::new(BbrConfig::default()))
        .datagram_receive_buffer_size(Some(DATAGRAM_BUFFER_SIZE))
        .datagram_send_buffer_size(DATAGRAM_BUFFER_SIZE);
    Arc::new(config)
}

fn fragment_packet(
    packet: &[u8],
    id: u32,
    max_datagram_size: usize,
) -> Result<Vec<Bytes>, TunnelError> {
    validate_packet_size(packet.len())?;
    if max_datagram_size <= HEADER_SIZE {
        return Err(TunnelError::ProtocolError(
            "QUIC DATAGRAM is unavailable".into(),
        ));
    }
    let chunk_size = max_datagram_size - HEADER_SIZE;
    let fragment_count = packet.len().div_ceil(chunk_size).max(1);
    if fragment_count > MAX_FRAGMENTS {
        return Err(TunnelError::ExceedMaxPacketSize(
            chunk_size * MAX_FRAGMENTS,
            packet.len(),
        ));
    }
    let mut fragments = Vec::with_capacity(fragment_count);
    for index in 0..fragment_count {
        let start = index * chunk_size;
        let end = (start + chunk_size).min(packet.len());
        let mut datagram = Vec::with_capacity(HEADER_SIZE + end - start);
        datagram.extend_from_slice(&id.to_be_bytes());
        datagram.extend_from_slice(&(index as u16).to_be_bytes());
        datagram.extend_from_slice(&(fragment_count as u16).to_be_bytes());
        datagram.extend_from_slice(&(packet.len() as u32).to_be_bytes());
        datagram.extend_from_slice(&packet[start..end]);
        fragments.push(Bytes::from(datagram));
    }
    Ok(fragments)
}

fn validate_packet_size(packet_size: usize) -> Result<(), TunnelError> {
    if packet_size > MAX_PACKET_SIZE {
        return Err(TunnelError::ExceedMaxPacketSize(
            MAX_PACKET_SIZE,
            packet_size,
        ));
    }
    Ok(())
}

fn client_config(global_ctx: &ArcGlobalCtx) -> anyhow::Result<ClientConfig> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_transport::client_config(
        global_ctx,
    )?)?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport_config());
    Ok(config)
}

fn server_config(global_ctx: &ArcGlobalCtx) -> anyhow::Result<ServerConfig> {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_transport::server_config(
        global_ctx,
    )?)?;
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport_config());
    Ok(config)
}

fn endpoint_config() -> quinn::EndpointConfig {
    crate::tunnel::quic::endpoint_config_with_versions(vec![1])
}

fn endpoint_runtime() -> anyhow::Result<Arc<dyn quinn::Runtime>> {
    default_runtime().ok_or_else(|| anyhow::anyhow!("no async runtime found"))
}

fn tunnel_info(
    local_url: url::Url,
    remote_url: url::Url,
    resolved_remote_addr: SocketAddr,
) -> TunnelInfo {
    TunnelInfo {
        tunnel_type: "udp+quic".to_owned(),
        local_addr: Some(local_url.into()),
        remote_addr: Some(remote_url.into()),
        resolved_remote_addr: Some(
            super::build_url_from_socket_addr(&resolved_remote_addr.to_string(), "udp+quic").into(),
        ),
    }
}

pub(crate) async fn connect(
    connected: ConnectedUdpSession,
    remote_url: url::Url,
    global_ctx: &ArcGlobalCtx,
) -> anyhow::Result<Box<dyn Tunnel>> {
    let socket = Arc::new(QuicUdpSessionSocket::new(connected)?);
    let local_addr = AsyncUdpSocket::local_addr(socket.as_ref())?;
    let remote_addr = socket.peer_addr();
    let mut endpoint =
        Endpoint::new_with_abstract_socket(endpoint_config(), None, socket, endpoint_runtime()?)?;
    endpoint.set_default_client_config(client_config(global_ctx)?);
    let server_name = tls::server_name(&remote_url)?;
    let server_name = server_name.to_str().to_owned();
    let connection = endpoint
        .connect(remote_addr, &server_name)?
        .await
        .map_err(|error| anyhow::anyhow!("QUIC TLS handshake failed: {error}"))?;
    Ok(make_tunnel(
        connection,
        endpoint,
        super::build_url_from_socket_addr(&local_addr.to_string(), "udp+quic"),
        remote_url,
        remote_addr,
    ))
}

fn make_tunnel(
    connection: Connection,
    endpoint: Endpoint,
    local_url: url::Url,
    remote_url: url::Url,
    remote_addr: SocketAddr,
) -> Box<dyn Tunnel> {
    let (tx, rx) = mpsc::channel(64);
    let receive_connection = connection.clone();
    let receive_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut reassembler = Reassembler::default();
        loop {
            let datagram = match receive_connection.read_datagram().await {
                Ok(datagram) => datagram,
                Err(_) => break,
            };
            if let Some(packet) = reassembler.push(&datagram) {
                if tx.send(Ok(packet)).await.is_err() {
                    break;
                }
            }
        }
    }));
    let stream = DatagramReceiver { receiver: rx }.filter_map(|item| async move { Some(item) });
    let sink = DatagramSink::new(connection.clone());
    let info = tunnel_info(local_url, remote_url, remote_addr);
    let path = connection.clone();
    let metadata = easytier_core::tunnel::TunnelMetadata {
        profile: None,
        unfragmented_frame_bytes: Some(Arc::new(move || {
            let limit = path.max_datagram_size()?.min(MAX_PACKET_SIZE + HEADER_SIZE);
            limit
                .checked_sub(HEADER_SIZE + easytier_core::packet::UDP_TUNNEL_HEADER_SIZE)?
                .try_into()
                .ok()
        })),
    };
    Box::new(
        TunnelWrapper::new_with_associate_data(
            stream,
            sink,
            Some(info),
            Some(Box::new(QuicConnectionGuard {
                connection,
                _endpoint: endpoint,
                _receive_task: receive_task,
            })),
        )
        .with_metadata(metadata),
    )
}

struct QuicConnectionGuard {
    connection: Connection,
    _endpoint: Endpoint,
    _receive_task: AbortOnDropHandle<()>,
}

impl Drop for QuicConnectionGuard {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"done");
    }
}

struct DatagramReceiver {
    receiver: Receiver<Result<ZCPacket, TunnelError>>,
}

impl Stream for DatagramReceiver {
    type Item = Result<ZCPacket, TunnelError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.receiver.poll_recv(cx)
    }
}

struct DatagramSink {
    connection: Connection,
    next_id: u32,
    pending: Option<Pin<Box<dyn Future<Output = Result<u32, TunnelError>> + Send>>>,
}

const MAX_MTU_RETRIES: usize = 3;

async fn send_frame<F>(
    packet: Bytes,
    mut next_id: u32,
    current_limit: impl Fn() -> Option<usize>,
    mut send: impl FnMut(Bytes) -> F,
) -> Result<u32, TunnelError>
where
    F: Future<Output = Result<(), quinn::SendDatagramError>>,
{
    for _ in 0..=MAX_MTU_RETRIES {
        let limit = current_limit()
            .ok_or_else(|| TunnelError::ProtocolError("QUIC DATAGRAM is unavailable".into()))?;
        let fragments = match fragment_packet(&packet, next_id, limit) {
            Ok(fragments) => fragments,
            Err(TunnelError::ExceedMaxPacketSize(_, _)) => {
                tracing::debug!(
                    limit,
                    "dropping QUIC DATAGRAM frame beyond the current path budget"
                );
                return Ok(next_id);
            }
            Err(error) => return Err(error),
        };
        // Earlier fragments can already be on the wire when the path MTU drops.
        // Allocate a new reassembly ID for the entire frame on each attempt.
        next_id = next_id.wrapping_add(1);
        let mut resized = false;
        for fragment in fragments {
            match send(fragment).await {
                Ok(()) => {}
                Err(quinn::SendDatagramError::TooLarge) => {
                    resized = true;
                    break;
                }
                Err(error) => return Err(TunnelError::ProtocolError(error.to_string())),
            }
        }
        if !resized {
            return Ok(next_id);
        }
    }
    // DATAGRAM frames are unreliable. A continuously changing MTU can lose
    // this frame without tearing down the authenticated peer connection.
    tracing::debug!("dropping QUIC DATAGRAM frame after repeated path MTU changes");
    Ok(next_id)
}

impl DatagramSink {
    fn new(connection: Connection) -> Self {
        Self {
            connection,
            next_id: 0,
            pending: None,
        }
    }

    fn enqueue(&mut self, packet: ZCPacket) -> Result<(), TunnelError> {
        let packet = packet.convert_type(ZCPacketType::UDP).into_bytes();
        validate_packet_size(packet.len())?;
        let connection = self.connection.clone();
        let next_id = self.next_id;
        self.pending = Some(Box::pin(async move {
            send_frame(
                packet,
                next_id,
                || connection.max_datagram_size(),
                |fragment| connection.send_datagram_wait(fragment),
            )
            .await
        }));
        Ok(())
    }

    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TunnelError>> {
        if let Some(pending) = self.pending.as_mut() {
            let result = std::task::ready!(pending.as_mut().poll(cx));
            self.pending = None;
            self.next_id = result?;
        }
        Poll::Ready(Ok(()))
    }
}

impl Sink<ZCPacket> for DatagramSink {
    type Error = TunnelError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_send_pending(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: ZCPacket) -> Result<(), Self::Error> {
        self.enqueue(item)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_send_pending(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.poll_send_pending(cx) {
            Poll::Ready(Ok(())) => {
                self.connection.close(0u32.into(), b"done");
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[derive(Default)]
struct PartialPacket {
    total_len: usize,
    fragments: Vec<Option<Bytes>>,
    received_len: usize,
    created_at: Option<Instant>,
}

#[derive(Default)]
struct Reassembler {
    packets: HashMap<u32, PartialPacket>,
    buffered_bytes: usize,
}

impl Reassembler {
    fn push(&mut self, datagram: &[u8]) -> Option<ZCPacket> {
        self.expire_old();
        if datagram.len() <= HEADER_SIZE {
            return None;
        }
        let id = u32::from_be_bytes(datagram[0..4].try_into().ok()?);
        let index = u16::from_be_bytes(datagram[4..6].try_into().ok()?) as usize;
        let count = u16::from_be_bytes(datagram[6..8].try_into().ok()?) as usize;
        let total_len = u32::from_be_bytes(datagram[8..12].try_into().ok()?) as usize;
        let chunk = Bytes::copy_from_slice(&datagram[HEADER_SIZE..]);
        if total_len == 0
            || total_len > MAX_PACKET_SIZE
            || count == 0
            || count > MAX_FRAGMENTS
            || index >= count
            || chunk.len() > total_len
        {
            return None;
        }
        if !self.packets.contains_key(&id) {
            if self.packets.len() >= MAX_REASSEMBLIES
                || self.buffered_bytes.saturating_add(total_len) > MAX_REASSEMBLY_BYTES
            {
                return None;
            }
            self.buffered_bytes += total_len;
            self.packets.insert(
                id,
                PartialPacket {
                    total_len,
                    fragments: vec![None; count],
                    received_len: 0,
                    created_at: Some(Instant::now()),
                },
            );
        }
        let overflow = {
            let packet = self.packets.get_mut(&id)?;
            if packet.total_len != total_len || packet.fragments.len() != count {
                return None;
            }
            if packet.fragments[index].is_some() {
                false
            } else if packet.received_len.saturating_add(chunk.len()) > packet.total_len {
                true
            } else {
                packet.received_len += chunk.len();
                packet.fragments[index] = Some(chunk);
                false
            }
        };
        if overflow {
            let packet = self.packets.remove(&id)?;
            self.buffered_bytes = self.buffered_bytes.saturating_sub(packet.total_len);
            return None;
        }
        let packet = self.packets.get(&id)?;
        if packet.fragments.iter().any(Option::is_none) {
            return None;
        }
        let packet = self.packets.remove(&id)?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(packet.total_len);
        if packet.received_len != packet.total_len {
            return None;
        }
        let mut bytes = BytesMut::with_capacity(packet.total_len);
        for fragment in packet.fragments.into_iter().flatten() {
            bytes.extend_from_slice(&fragment);
        }
        if bytes.len() != packet.total_len {
            return None;
        }
        Some(ZCPacket::new_from_buf(bytes, ZCPacketType::UDP))
    }

    fn expire_old(&mut self) {
        let now = Instant::now();
        self.packets.retain(|_, packet| {
            let alive = packet
                .created_at
                .is_some_and(|created| now.duration_since(created) < REASSEMBLY_TIMEOUT);
            alive
        });
        self.buffered_bytes = self.packets.values().map(|packet| packet.total_len).sum();
    }
}

pub(crate) struct QuicDatagramAcceptedSession {
    endpoint: Endpoint,
    local_url: url::Url,
    handshakes: Arc<tokio::sync::Semaphore>,
}

impl QuicDatagramAcceptedSession {
    pub(crate) fn new(
        session: UdpSession,
        local_url: url::Url,
        admission: ServerProtocolAdmission,
        global_ctx: &ArcGlobalCtx,
    ) -> anyhow::Result<Self> {
        let (active_session, handshakes) = admission.into_parts();
        let socket = Arc::new(QuicUdpSessionSocket::from_accepted(
            session,
            active_session,
        )?);
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config(),
            Some(server_config(global_ctx)?),
            socket,
            endpoint_runtime()?,
        )?;
        Ok(Self {
            endpoint,
            local_url,
            handshakes,
        })
    }
}

#[async_trait::async_trait]
impl ServerTunnelAcceptor for QuicDatagramAcceptedSession {
    async fn accept(&mut self) -> anyhow::Result<Box<dyn Tunnel>> {
        loop {
            let incoming = self
                .endpoint
                .accept()
                .await
                .ok_or_else(|| anyhow::anyhow!("QUIC endpoint shut down"))?;
            let _handshake = self.handshakes.clone().acquire_owned().await?;
            let remote_addr = incoming.remote_address();
            let connection = tokio::time::timeout(ACCEPT_TIMEOUT, async {
                incoming.accept()?.await.map_err(anyhow::Error::from)
            })
            .await??;
            return Ok(make_tunnel(
                connection,
                self.endpoint.clone(),
                self.local_url.clone(),
                super::build_url_from_socket_addr(&remote_addr.to_string(), "udp+quic"),
                remote_addr,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::{
            config::TomlConfigLoader,
            global_ctx::{ArcGlobalCtx, GlobalCtx},
        },
        host_runtime::native_host_runtime,
        socket::udp::new_runtime_udp_session_listener,
    };
    use easytier_core::{
        connectivity::{
            protocol::{
                ServerProtocolAdmissionController, ServerProtocolUpgrade,
            },
            transport::{ConnectedTransport, UdpSessionMode, connect_udp},
        },
        socket::SocketListener,
        socket::udp::{
            UdpBindOptions, UdpSessionAcceptKind, UdpSessionListenRequest, UdpSessionProtocol,
            VirtualUdpSocket,
        },
    };
    use futures::{SinkExt, StreamExt};

    fn tls_test_context(directory: &tempfile::TempDir) -> ArcGlobalCtx {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate_path = directory.path().join("server.pem");
        let key_path = directory.path().join("server-key.pem");
        std::fs::write(&certificate_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
        let config = TomlConfigLoader::new_from_str(&format!(
            "[transport_tls]\ncertificate = {:?}\nprivate_key = {:?}\nca_certificate = {:?}\n",
            certificate_path.to_string_lossy(),
            key_path.to_string_lossy(),
            certificate_path.to_string_lossy(),
        ))
        .unwrap();
        Arc::new(GlobalCtx::new(config))
    }

    fn fragments(id: u32, payload: &[u8], chunk_size: usize) -> Vec<Bytes> {
        let count = payload.len().div_ceil(chunk_size);
        (0..count)
            .map(|index| {
                let start = index * chunk_size;
                let end = (start + chunk_size).min(payload.len());
                let mut datagram = Vec::new();
                datagram.extend_from_slice(&id.to_be_bytes());
                datagram.extend_from_slice(&(index as u16).to_be_bytes());
                datagram.extend_from_slice(&(count as u16).to_be_bytes());
                datagram.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                datagram.extend_from_slice(&payload[start..end]);
                Bytes::from(datagram)
            })
            .collect()
    }

    #[test]
    fn reassembles_fragments_in_order_and_out_of_order() {
        let payload = b"datagram packet split over several QUIC datagrams";
        let pieces = fragments(8, payload, 7);
        let mut reassembler = Reassembler::default();
        assert!(reassembler.push(&pieces[1]).is_none());
        assert!(reassembler.push(&pieces[0]).is_none());
        let packet = pieces[2..]
            .iter()
            .find_map(|piece| reassembler.push(piece))
            .unwrap();
        assert_eq!(packet.into_bytes().as_ref(), payload);
    }

    #[tokio::test]
    async fn smaller_path_mtu_reframes_partial_packet_and_keeps_the_connection_usable() {
        use std::{cell::Cell, future::ready};

        let original = Bytes::from(vec![0x5a; 4096]);
        let mtu = Cell::new(1200);
        let mut receiver = Reassembler::default();
        let mut completed = Vec::new();
        let mut attempts = 0;
        let next_id = send_frame(
            original.clone(),
            17,
            || Some(mtu.get()),
            |fragment| {
                attempts += 1;
                if attempts == 2 {
                    mtu.set(840);
                }
                if fragment.len() > mtu.get() {
                    return ready(Err(quinn::SendDatagramError::TooLarge));
                }
                if let Some(packet) = receiver.push(&fragment) {
                    completed.push(packet.into_bytes());
                }
                ready(Ok(()))
            },
        )
        .await
        .unwrap();
        assert_eq!(completed, [original]);
        assert_eq!(next_id, 19);

        let mut attempts = 0;
        let next_id = send_frame(
            Bytes::from_static(b"lost"),
            next_id,
            || Some(840),
            |_| {
                attempts += 1;
                ready(Err(quinn::SendDatagramError::TooLarge))
            },
        )
        .await
        .unwrap();
        assert_eq!(attempts, 1 + MAX_MTU_RETRIES);
        let oversized_on_this_path = send_frame(
            Bytes::from(vec![0; MAX_PACKET_SIZE]),
            next_id,
            || Some(HEADER_SIZE + 8),
            |_| ready(Err(quinn::SendDatagramError::TooLarge)),
        )
        .await
        .unwrap();
        assert_eq!(oversized_on_this_path, next_id);
        let mut next_frame = None;
        send_frame(
            Bytes::from_static(b"next"),
            next_id,
            || Some(840),
            |fragment| {
                next_frame = receiver.push(&fragment);
                ready(Ok(()))
            },
        )
        .await
        .unwrap();
        assert_eq!(next_frame.unwrap().into_bytes().as_ref(), b"next");
    }

    #[test]
    fn rejects_oversized_and_invalid_fragment_metadata() {
        let mut reassembler = Reassembler::default();
        let mut oversized = vec![0; HEADER_SIZE + 1];
        oversized[6..8].copy_from_slice(&1_u16.to_be_bytes());
        oversized[8..12].copy_from_slice(&((MAX_PACKET_SIZE + 1) as u32).to_be_bytes());
        assert!(reassembler.push(&oversized).is_none());
        assert!(reassembler.push(&[0; HEADER_SIZE]).is_none());
        assert!(matches!(
            validate_packet_size(MAX_PACKET_SIZE + 1),
            Err(TunnelError::ExceedMaxPacketSize(MAX_PACKET_SIZE, _))
        ));
        assert!(validate_packet_size(MAX_PACKET_SIZE).is_ok());
    }

    #[test]
    fn drops_fragments_that_exceed_the_declared_packet_size() {
        let fragment = |index: u16| {
            let mut datagram = Vec::new();
            datagram.extend_from_slice(&7_u32.to_be_bytes());
            datagram.extend_from_slice(&index.to_be_bytes());
            datagram.extend_from_slice(&2_u16.to_be_bytes());
            datagram.extend_from_slice(&10_u32.to_be_bytes());
            datagram.extend_from_slice(&[0; 6]);
            Bytes::from(datagram)
        };
        let mut reassembler = Reassembler::default();
        assert!(reassembler.push(&fragment(0)).is_none());
        assert!(reassembler.push(&fragment(1)).is_none());
        assert!(reassembler.packets.is_empty());
        assert_eq!(reassembler.buffered_bytes, 0);
    }

    #[test]
    fn enforces_datagram_payload_cap_and_reassembles_fragmented_packet() {
        let packet = vec![0xa5; 4096];
        let fragments = fragment_packet(&packet, 12, 1200).unwrap();
        assert!(fragments.iter().all(|fragment| fragment.len() <= 1200));
        assert!(fragments.len() > 1);

        let mut reassembler = Reassembler::default();
        let received = fragments
            .iter()
            .rev()
            .find_map(|fragment| reassembler.push(fragment))
            .unwrap();
        assert_eq!(received.into_bytes().as_ref(), packet);
        assert!(fragment_packet(&packet, 12, HEADER_SIZE).is_err());
    }

    #[test]
    fn enforces_reassembly_capacity() {
        let mut reassembler = Reassembler::default();
        for id in 0..MAX_REASSEMBLIES as u32 {
            let first = fragments(id, &[1; 40], 20).remove(0);
            assert!(reassembler.push(&first).is_none());
        }
        let overflow = fragments(MAX_REASSEMBLIES as u32, &[1; 20], 5).remove(0);
        assert!(reassembler.push(&overflow).is_none());
        assert_eq!(reassembler.packets.len(), MAX_REASSEMBLIES);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn runtime_udp_quic_datagram_listener_round_trips_fragmented_packets() {
        let directory = tempfile::tempdir().unwrap();
        let global_ctx = tls_test_context(&directory);
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let local_url: url::Url = format!("udp+quic://{bind_addr}").parse().unwrap();
        let mut listener = new_runtime_udp_session_listener(
            local_url,
            UdpSessionListenRequest::new(
                UdpBindOptions::direct_connect().with_local_addr(Some(bind_addr)),
            ),
            UdpSessionAcceptKind::Classified(UdpSessionProtocol::Quic),
            crate::common::netns::NetNS::new(None),
        );
        listener.listen().await.unwrap();
        let remote_addr = listener.bound_socket().unwrap().local_addr().unwrap();
        let local_url = listener.local_url();
        let client_ctx = global_ctx.clone();
        let client = crate::tunnel::protocol::runtime_client_protocol_upgrader(client_ctx.clone());
        let client_task = tokio::spawn(async move {
            let connected = connect_udp(
                native_host_runtime(),
                remote_addr,
                Vec::new(),
                UdpBindOptions::direct_connect(),
                UdpSessionMode::Classified(UdpSessionProtocol::Quic),
            )
            .await
            .unwrap();
            client
                .upgrade_client(
                    ConnectedTransport::Udp(connected),
                    format!("udp+quic://localhost:{}", remote_addr.port())
                        .parse()
                        .unwrap(),
                )
                .await
                .unwrap()
        });

        let server = crate::tunnel::protocol::runtime_server_protocol_upgrader(global_ctx);
        let (release_echo_tx, release_echo_rx) = tokio::sync::oneshot::channel();
        let mut server_task = tokio::spawn(async move {
            let session = listener.accept().await.unwrap();
            let admission = ServerProtocolAdmissionController::new(1, 2)
                .try_admit()
                .unwrap();
            let ServerProtocolUpgrade::Acceptor(mut accepted) = server
                .upgrade_udp(session, local_url, Some(admission))
                .await
                .unwrap()
            else {
                panic!("udp+quic must keep accepting connections from its UDP session");
            };
            let tunnel = accepted.accept().await.unwrap();
            let (mut receive, mut send) = tunnel.split();
            let packet = receive.next().await.unwrap().unwrap();
            send.send(packet).await.unwrap();
            let _ = release_echo_rx.await;
        });

        let tunnel = client_task.await.unwrap();
        let frame_limit = tunnel.metadata().unfragmented_frame_bytes.unwrap();
        assert!(frame_limit().is_some_and(|limit| limit > 0));
        let payload = vec![0x5a; 4096];
        let (mut receive, mut send) = tunnel.split();
        send.send(ZCPacket::new_with_payload(&payload))
            .await
            .unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                packet = receive.next() => packet.unwrap().unwrap(),
                result = &mut server_task => panic!("QUIC echo server exited before replying: {result:?}"),
            }
        })
        .await
        .unwrap();
        let _ = release_echo_tx.send(());
        assert_eq!(packet.payload(), payload.as_slice());
        send.close().await.unwrap();
        server_task.await.unwrap();
    }
}
