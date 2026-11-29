use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result};
use async_trait::async_trait;
use boringtun_amneziawg::{
    noise::{
        AuthenticatedPacketKind, Tunn, TunnResult, errors::WireGuardError,
        rate_limiter::RateLimiter,
    },
    x25519::PublicKey,
};
use bytes::BytesMut;
use easytier_core::{
    connectivity::protocol::validate_awg_url,
    listener::transport::AcceptedTransport,
    packet::{PEER_MANAGER_HEADER_SIZE, WG_TUNNEL_HEADER_SIZE, ZCPacket, ZCPacketType},
    socket::{
        IpVersion, ListenerConnectionCounter, SocketContext, SocketListener,
        udp::{UdpBindOptions, UdpSocketSendMeta, VirtualUdpSocket, VirtualUdpSocketFactory},
    },
    tunnel::{StreamItem, Tunnel, TunnelError, wrapper::TunnelWrapper},
};
use easytier_proto::common::TunnelInfo;
use futures::{SinkExt, stream};
use tokio::{
    sync::mpsc,
    time::{self, Instant, MissedTickBehavior},
};
use tokio_util::{sync::PollSender, task::AbortOnDropHandle};
use url::Url;

use crate::{
    common::dns::socket_addrs, host_runtime::native_host_runtime, socket::tcp::RuntimeTcpSocket,
};

pub(crate) mod config;
#[cfg(test)]
mod tests;
use config::AwgConfig;

// A 1280-byte IPv6 path has 1232 bytes available after the IPv6 and UDP headers.
const MAX_UDP_PAYLOAD: usize = 1232;
// 16-byte aligned plaintext, plus a 32-byte WireGuard envelope and up to 64 bytes of S4.
pub(super) const MAX_INNER_IP: usize = MAX_UDP_PAYLOAD - 32 - 64;
const MIN_MESH_FRAME: usize = WG_TUNNEL_HEADER_SIZE + PEER_MANAGER_HEADER_SIZE;
const QUEUE_CAPACITY: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);

type Accepted = AcceptedTransport<RuntimeTcpSocket>;

#[derive(Debug, Default)]
struct ConnectionCounter {
    active: AtomicBool,
}

impl ListenerConnectionCounter for ConnectionCounter {
    fn get(&self) -> Option<u32> {
        Some(u32::from(self.active.load(Ordering::Relaxed)))
    }
}

pub(crate) struct AwgListener {
    url: Url,
    context: SocketContext,
    config: Arc<AwgConfig>,
    counter: Arc<ConnectionCounter>,
    incoming: Option<mpsc::Receiver<Result<Accepted>>>,
    task: Option<AbortOnDropHandle<()>>,
}

impl AwgListener {
    pub(crate) fn new(url: Url, context: SocketContext, config: Arc<AwgConfig>) -> Self {
        Self {
            url,
            context,
            config,
            counter: Arc::default(),
            incoming: None,
            task: None,
        }
    }
}

impl std::fmt::Debug for AwgListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwgListener")
            .field("url", &self.url)
            .finish()
    }
}

#[async_trait]
impl SocketListener for AwgListener {
    type Accepted = Accepted;

    async fn listen(&mut self) -> Result<()> {
        if self.task.is_some() {
            return Ok(());
        }
        validate_awg_url(&self.url, true)?;
        let address = resolve(&self.url, self.context.ip_version).await?;
        let socket = native_host_runtime()
            .bind_udp(
                UdpBindOptions::port_bound_listener(address)
                    .with_context(self.context.clone())
                    .with_only_v6(address.is_ipv6()),
            )
            .await
            .context("bind dedicated AmneziaWG UDP listener")?;
        let local = socket.local_addr()?;
        self.url = awg_url(local);
        let (incoming, receiver) = mpsc::channel(1);
        self.incoming = Some(receiver);
        let config = self.config.clone();
        let counter = self.counter.clone();
        let bound_url = self.url.clone();
        self.task = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            if let Err(error) =
                run_listener(socket, local, bound_url, config, counter, &incoming).await
            {
                let _ = incoming.send(Err(error)).await;
            }
        })));
        Ok(())
    }

    async fn accept(&mut self) -> Result<Self::Accepted> {
        self.incoming
            .as_mut()
            .context("AmneziaWG listener is not bound")?
            .recv()
            .await
            .context("AmneziaWG listener stopped")?
    }

    fn local_url(&self) -> Url {
        self.url.clone()
    }

    fn connection_counter(&self) -> Arc<dyn ListenerConnectionCounter> {
        self.counter.clone()
    }
}

pub(crate) async fn connect(
    url: &Url,
    context: SocketContext,
    config: Arc<AwgConfig>,
) -> Result<Box<dyn Tunnel>> {
    validate_awg_url(url, false)?;
    let remote = resolve(url, context.ip_version).await?;
    anyhow::ensure!(
        !remote.ip().is_unspecified() && !remote.ip().is_multicast(),
        "AmneziaWG requires a unicast peer endpoint"
    );
    let bind_addr = if remote.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket: Arc<dyn VirtualUdpSocket> = native_host_runtime()
        .bind_udp(
            UdpBindOptions::direct_connect()
                .with_local_addr(Some(bind_addr))
                .with_context(context),
        )
        .await
        .context("bind AmneziaWG client UDP socket")?;
    let mut session = Session::new(&config, None)?;
    let path = UdpPath {
        socket,
        remote,
        source_ip: None,
    };
    let local = time::timeout(HANDSHAKE_TIMEOUT, session.dial(&path))
        .await
        .context("AmneziaWG handshake timed out (check endpoint, peer keys and wire profile)")??;
    let (tunnel, io) = tunnel_channels(local, path.remote, url.clone());
    tokio::spawn(async move {
        if let Err(error) = session.run(path, io).await {
            tracing::debug!(%error, "AmneziaWG client session closed");
        }
    });
    Ok(tunnel)
}

async fn resolve(url: &Url, ip_version: IpVersion) -> Result<SocketAddr> {
    socket_addrs(url, || None)
        .await?
        .into_iter()
        .find(|addr| match ip_version {
            IpVersion::V4 => addr.is_ipv4(),
            IpVersion::V6 => addr.is_ipv6(),
            IpVersion::Both => true,
        })
        .context("no address for the requested AmneziaWG IP family")
}

fn awg_url(address: SocketAddr) -> Url {
    super::build_url_from_socket_addr(&address.to_string(), "awg")
}

async fn run_listener(
    socket: Arc<dyn VirtualUdpSocket>,
    local: SocketAddr,
    bound_url: Url,
    config: Arc<AwgConfig>,
    counter: Arc<ConnectionCounter>,
    incoming: &mpsc::Sender<Result<Accepted>>,
) -> Result<()> {
    // A single engine at a time, including before authentication. Keep the
    // shared cookie limiter across attempts and active session replacements.
    let limiter = Arc::new(RateLimiter::new(&PublicKey::from(&config.private_key), 10));
    loop {
        let mut session = Session::new(&config, Some(limiter.clone()))?;
        let Some((path, first_frame)) = session.wait_for_peer(&socket).await? else {
            continue;
        };
        let actual_local = SocketAddr::new(path.source_ip.unwrap_or(local.ip()), local.port());
        let (tunnel, io) = tunnel_channels(actual_local, path.remote, awg_url(path.remote));
        io.incoming
            .try_send(Ok(first_frame))
            .context("queue first AmneziaWG frame")?;
        let _active = ActiveConnection::new(&counter);
        if incoming
            .send(Ok(AcceptedTransport::Tunnel {
                tunnel,
                local_url: bound_url.clone(),
            }))
            .await
            .is_err()
        {
            return Ok(());
        }
        if let Err(error) = session.run(path, io).await {
            tracing::debug!(%error, "AmneziaWG accepted session closed");
        }
    }
}

struct ActiveConnection<'a>(&'a ConnectionCounter);

impl<'a> ActiveConnection<'a> {
    fn new(counter: &'a ConnectionCounter) -> Self {
        counter.active.store(true, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveConnection<'_> {
    fn drop(&mut self) {
        self.0.active.store(false, Ordering::Relaxed);
    }
}

struct TunnelIo {
    incoming: mpsc::Sender<StreamItem>,
    outgoing: mpsc::Receiver<ZCPacket>,
}

fn tunnel_channels(
    local: SocketAddr,
    remote: SocketAddr,
    remote_url: Url,
) -> (Box<dyn Tunnel>, TunnelIo) {
    let (incoming, mut receiver) = mpsc::channel(QUEUE_CAPACITY);
    let (sender, outgoing) = mpsc::channel(QUEUE_CAPACITY);
    let reader = stream::poll_fn(move |cx| receiver.poll_recv(cx));
    let writer = PollSender::new(sender).sink_map_err(|_| TunnelError::Shutdown);
    let info = TunnelInfo {
        tunnel_type: "awg".to_owned(),
        local_addr: Some(awg_url(local).into()),
        remote_addr: Some(remote_url.into()),
        resolved_remote_addr: Some(awg_url(remote).into()),
    };
    (
        Box::new(TunnelWrapper::new(reader, writer, Some(info))),
        TunnelIo { incoming, outgoing },
    )
}

struct UdpPath {
    socket: Arc<dyn VirtualUdpSocket>,
    remote: SocketAddr,
    source_ip: Option<std::net::IpAddr>,
}

impl UdpPath {
    async fn send(&self, datagram: &[u8]) -> Result<()> {
        let result = if self.source_ip.is_some() {
            self.socket
                .send_to_with_meta(
                    datagram,
                    self.remote,
                    UdpSocketSendMeta {
                        src_ip: self.source_ip,
                        src_ifindex: None,
                    },
                )
                .await
        } else {
            self.socket.send_to(datagram, self.remote).await
        };
        match result {
            Ok(size) if size == datagram.len() => Ok(()),
            Ok(_) => anyhow::bail!("partial AmneziaWG UDP send"),
            // UDP cannot fragment when the OS enforces PMTU. Drop this packet
            // without retrying the already committed engine operation.
            Err(error) if message_too_long(&error) => {
                tracing::debug!(
                    size = datagram.len(),
                    "AmneziaWG datagram exceeds the UDP path MTU"
                );
                Ok(())
            }
            Err(error) => Err(error).context("send AmneziaWG datagram"),
        }
    }
}

fn message_too_long(error: &io::Error) -> bool {
    #[cfg(unix)]
    return error.raw_os_error() == Some(nix::libc::EMSGSIZE);
    #[cfg(windows)]
    return error.raw_os_error() == Some(10040); // WSAEMSGSIZE
    #[cfg(not(any(unix, windows)))]
    return false;
}

async fn receive(
    socket: &dyn VirtualUdpSocket,
    buffer: &mut [u8],
) -> Result<(usize, SocketAddr, Option<std::net::IpAddr>)> {
    loop {
        match socket.recv_from_with_meta(buffer).await {
            Ok((size, source, meta)) if (1..=MAX_UDP_PAYLOAD).contains(&size) => {
                return Ok((size, source, meta.dst_ip));
            }
            Ok((size, _, _)) => {
                tracing::trace!(size, "discard empty or oversized AmneziaWG datagram")
            }
            Err(error) if message_too_long(&error) => {
                tracing::trace!("discard oversized AmneziaWG datagram")
            }
            Err(error) => return Err(error).context("receive AmneziaWG datagram"),
        }
    }
}

struct Session {
    engine: Tunn,
    output: [u8; MAX_UDP_PAYLOAD],
    limiter: Option<Arc<RateLimiter>>,
}

impl Session {
    fn new(config: &AwgConfig, responder: Option<Arc<RateLimiter>>) -> Result<Self> {
        let profile = if responder.is_some() {
            config.profile.clone().as_responder()
        } else {
            config.profile.clone()
        };
        let engine = Tunn::new_with_obfuscation(
            config.private_key.clone(),
            config.peer_public_key,
            None,
            None,
            rand::random::<u32>() & 0x00ff_ffff,
            responder.clone(),
            config.obfuscation,
            profile,
        )
        .map_err(|_| anyhow::anyhow!("could not initialize the AmneziaWG engine"))?;
        Ok(Self {
            engine,
            output: [0; MAX_UDP_PAYLOAD],
            limiter: responder,
        })
    }

    async fn dial(&mut self, path: &UdpPath) -> Result<SocketAddr> {
        let start = self
            .engine
            .format_handshake_initiation(&mut self.output, false);
        send_output(path, start).await?;
        let mut clock = tick_interval();
        let mut buffer = [0; MAX_UDP_PAYLOAD + 1];
        loop {
            tokio::select! {
                received = receive(path.socket.as_ref(), &mut buffer) => {
                    let (size, remote, local_ip) = received?;
                    if remote != path.remote {
                        continue;
                    }
                    let (kind, _) = self.ingest(path, &buffer[..size]).await?;
                    if kind == Some(AuthenticatedPacketKind::HandshakeResponse) {
                        let local = path.socket.local_addr()?;
                        return Ok(SocketAddr::new(local_ip.unwrap_or(local.ip()), local.port()));
                    }
                }
                _ = clock.tick() => self.tick(path).await?,
            }
        }
    }

    async fn wait_for_peer(
        &mut self,
        socket: &Arc<dyn VirtualUdpSocket>,
    ) -> Result<Option<(UdpPath, ZCPacket)>> {
        let mut clock = tick_interval();
        let mut buffer = [0; MAX_UDP_PAYLOAD + 1];
        let mut pending = None;
        loop {
            tokio::select! {
                received = receive(socket.as_ref(), &mut buffer) => {
                    let (size, remote, source_ip) = received?;
                    let path = UdpPath { socket: socket.clone(), remote, source_ip };
                    let (kind, frame) = match self.ingest(&path, &buffer[..size]).await {
                        Ok(inbound) => inbound,
                        Err(error) => {
                            tracing::trace!(%error, "could not reply on pending AmneziaWG path");
                            continue;
                        }
                    };
                    if kind == Some(AuthenticatedPacketKind::HandshakeInitiation) {
                        pending = Some(Instant::now());
                    }
                    if let Some(frame) = frame {
                        return Ok(Some((path, frame)));
                    }
                }
                _ = clock.tick() => {
                    self.reset_limiter();
                    if pending.is_some_and(|started| started.elapsed() >= HANDSHAKE_TIMEOUT) {
                        return Ok(None);
                    }
                }
            }
        }
    }

    async fn run(&mut self, path: UdpPath, mut io: TunnelIo) -> Result<()> {
        let mut clock = tick_interval();
        let mut buffer = [0; MAX_UDP_PAYLOAD + 1];
        loop {
            tokio::select! {
                received = receive(path.socket.as_ref(), &mut buffer) => {
                    let (size, remote, _) = received?;
                    if remote != path.remote {
                        continue;
                    }
                    if let (_, Some(frame)) = self.ingest(&path, &buffer[..size]).await? {
                        match io.incoming.try_send(Ok(frame)) {
                            Ok(()) => (),
                            Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                            Err(mpsc::error::TrySendError::Full(_)) => tracing::trace!("AmneziaWG receive queue is full"),
                        }
                    }
                }
                _ = io.incoming.closed() => return Ok(()),
                frame = io.outgoing.recv() => {
                    let Some(frame) = frame else { return Ok(()) };
                    self.encapsulate(&path, frame).await?;
                }
                _ = clock.tick() => self.tick(&path).await?,
            }
        }
    }

    async fn ingest(
        &mut self,
        path: &UdpPath,
        datagram: &[u8],
    ) -> Result<(Option<AuthenticatedPacketKind>, Option<ZCPacket>)> {
        let (action, kind) = self.engine.decapsulate_from_with_metadata(
            Some(path.remote),
            datagram,
            &mut self.output,
        );
        let frame = match action {
            TunnResult::Err(error) => {
                tracing::trace!(?error, "discard AmneziaWG datagram");
                return Ok((None, None));
            }
            TunnResult::WriteToNetwork(packet) => {
                path.send(packet).await?;
                None
            }
            TunnResult::WriteToTunnelV4(packet, _) => unwrap_mesh_frame(packet),
            TunnResult::Done | TunnResult::WriteToTunnelV6(..) => None,
        };
        // A cookie or junk datagram must not drain application data to a source.
        if kind.is_some_and(|packet| packet.moves_endpoint()) {
            while let TunnResult::WriteToNetwork(packet) =
                self.engine.decapsulate_from(None, &[], &mut self.output)
            {
                path.send(packet).await?;
            }
        }
        Ok((kind, frame))
    }

    async fn encapsulate(&mut self, path: &UdpPath, frame: ZCPacket) -> Result<()> {
        let mut frame = frame.convert_type(ZCPacketType::WG);
        let len = frame.buf_len();
        if !(MIN_MESH_FRAME..=MAX_INNER_IP).contains(&len) {
            tracing::debug!(
                len,
                max = MAX_INNER_IP,
                "drop mesh frame outside AmneziaWG inner size limit"
            );
            return Ok(());
        }
        let ip = &mut frame
            .mut_wg_tunnel_header()
            .context("missing AmneziaWG mesh envelope")?
            .ipv4_header;
        ip.fill(0);
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        ip[8] = 64;
        send_output(
            path,
            self.engine
                .encapsulate(&frame.into_bytes(), &mut self.output),
        )
        .await
    }

    async fn tick(&mut self, path: &UdpPath) -> Result<()> {
        self.reset_limiter();
        send_output(path, self.engine.update_timers(&mut self.output)).await
    }

    fn reset_limiter(&self) {
        if let Some(limiter) = &self.limiter {
            limiter.reset_count();
        }
    }
}

fn tick_interval() -> time::Interval {
    let mut clock = time::interval(Duration::from_millis(100));
    clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
    clock
}

async fn send_output(path: &UdpPath, result: TunnResult<'_>) -> Result<()> {
    match result {
        TunnResult::Done => Ok(()), // The engine may already own a queued frame.
        TunnResult::WriteToNetwork(packet) => path.send(packet).await,
        TunnResult::Err(
            error @ (WireGuardError::DestinationBufferTooSmall | WireGuardError::PacketQueueFull),
        ) => {
            tracing::debug!(
                ?error,
                "AmneziaWG output could not be produced within limits"
            );
            Ok(())
        }
        TunnResult::Err(error) => anyhow::bail!("AmneziaWG engine output failed: {error:?}"),
        _ => anyhow::bail!("unexpected AmneziaWG engine output"),
    }
}

fn unwrap_mesh_frame(packet: &[u8]) -> Option<ZCPacket> {
    if !(MIN_MESH_FRAME..=MAX_INNER_IP).contains(&packet.len())
        || packet[0] != 0x45
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
    {
        return None;
    }
    Some(ZCPacket::new_from_buf(
        BytesMut::from(packet),
        ZCPacketType::WG,
    ))
}
