use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result};
use async_trait::async_trait;
use boringtun_amneziawg::noise::{
    AuthenticatedPacketKind, Tunn, TunnResult, amnezia::AmneziaImitationProtocol,
    errors::WireGuardError, rate_limiter::RateLimiter,
};
use easytier_core::{
    connectivity::protocol::{protocol_default_port, validate_awg_url},
    listener::transport::AcceptedTransport,
    packet::{WG_TUNNEL_HEADER_SIZE, ZCPacket},
    socket::{
        IpVersion, ListenerConnectionCounter, SocketContext, SocketListener,
        udp::{UdpBindOptions, UdpSocketSendMeta, VirtualUdpSocket, VirtualUdpSocketFactory},
    },
    tunnel::{StreamItem, Tunnel, TunnelError, TunnelMetadata, wrapper::TunnelWrapper},
};
use easytier_proto::common::TunnelInfo;
use futures::{SinkExt, stream};
use tokio::{
    sync::mpsc,
    time::{self, MissedTickBehavior},
};
use tokio_util::{sync::PollSender, task::AbortOnDropHandle};
use url::Url;

use crate::{
    common::dns::socket_addrs, host_runtime::native_host_runtime, socket::tcp::RuntimeTcpSocket,
};

pub(crate) mod config;
mod framing;
mod listener;
mod quic_initial;
#[cfg(test)]
mod sessions_tests;
#[cfg(test)]
mod tests;
use config::AwgConfig;
use framing::FrameCodec;

// A 1280-byte IPv6 path has 1232 bytes available after the IPv6 and UDP headers.
const MAX_UDP_PAYLOAD: usize = 1232;
// 16-byte aligned plaintext, plus a 32-byte WireGuard envelope and up to 64 bytes of S4.
const MAX_DATA_OVERHEAD: usize = 32 + 64;
pub(super) const MAX_INNER_IP: usize = MAX_UDP_PAYLOAD - MAX_DATA_OVERHEAD;
const MIN_UDP_BUDGET: usize = 512;
const UDP_BUDGET_STEP: usize = 128;
const QUEUE_CAPACITY: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);

type Accepted = AcceptedTransport<RuntimeTcpSocket>;

#[derive(Debug, Default)]
struct ConnectionCounter {
    active: AtomicU32,
}

impl ListenerConnectionCounter for ConnectionCounter {
    fn get(&self) -> Option<u32> {
        Some(self.active.load(Ordering::Relaxed))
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
                    .with_bind_device(super::TunnelUrl::from(self.url.clone()).bind_dev())
                    .with_only_v6(address.is_ipv6()),
            )
            .await
            .context("bind dedicated AmneziaWG UDP listener")?;
        let local = socket.local_addr()?;
        let config = self.config.for_endpoint(&self.url)?;
        let mut bound_url = awg_url(local);
        bound_url.set_query(self.url.query());
        self.url = bound_url;
        let (incoming, receiver) = mpsc::channel(QUEUE_CAPACITY);
        self.incoming = Some(receiver);
        let counter = self.counter.clone();
        let bound_url = self.url.clone();
        self.task = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            if let Err(error) =
                listener::run(socket, local, bound_url, config, counter, &incoming).await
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
    let config = config.for_endpoint(url)?;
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
    let (tunnel, io) = tunnel_channels(local, path.remote, url.clone(), session.metadata());
    tokio::spawn(async move {
        if let Err(error) = session.run(path, io).await {
            tracing::debug!(%error, "AmneziaWG client session closed");
        }
    });
    Ok(tunnel)
}

async fn resolve(url: &Url, ip_version: IpVersion) -> Result<SocketAddr> {
    socket_addrs(url, || protocol_default_port("awg"))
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

struct TunnelIo {
    incoming: mpsc::Sender<StreamItem>,
    outgoing: mpsc::Receiver<ZCPacket>,
}

fn tunnel_channels(
    local: SocketAddr,
    remote: SocketAddr,
    remote_url: Url,
    metadata: TunnelMetadata,
) -> (Box<dyn Tunnel>, TunnelIo) {
    let (incoming, mut receiver) = mpsc::channel(QUEUE_CAPACITY);
    let (sender, outgoing) = mpsc::channel(QUEUE_CAPACITY);
    let reader = stream::poll_fn(move |cx| receiver.poll_recv(cx));
    let writer = PollSender::new(sender).sink_map_err(|_| TunnelError::Shutdown);
    let info = tunnel_info(local, remote, remote_url);
    (
        Box::new(TunnelWrapper::new(reader, writer, Some(info)).with_metadata(metadata)),
        TunnelIo { incoming, outgoing },
    )
}

fn tunnel_info(local: SocketAddr, remote: SocketAddr, remote_url: Url) -> TunnelInfo {
    TunnelInfo {
        tunnel_type: "awg".to_owned(),
        local_addr: Some(awg_url(local).into()),
        remote_addr: Some(remote_url.into()),
        resolved_remote_addr: Some(awg_url(remote).into()),
    }
}

#[derive(Clone)]
struct UdpPath {
    socket: Arc<dyn VirtualUdpSocket>,
    remote: SocketAddr,
    source_ip: Option<std::net::IpAddr>,
}

impl UdpPath {
    async fn send(&self, datagram: &[u8]) -> Result<bool> {
        anyhow::ensure!(
            datagram.len() <= MAX_UDP_PAYLOAD,
            "oversized AmneziaWG output"
        );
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
            Ok(size) if size == datagram.len() => Ok(true),
            Ok(_) => anyhow::bail!("partial AmneziaWG UDP send"),
            Err(error) if message_too_long(&error) => {
                tracing::debug!(
                    size = datagram.len(),
                    "AmneziaWG datagram exceeds the UDP path MTU"
                );
                Ok(false)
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
    frames: FrameCodec,
    udp_budget: Arc<AtomicUsize>,
}

#[derive(Default)]
struct Ingress {
    kind: Option<AuthenticatedPacketKind>,
    frame: Option<ZCPacket>,
    replied: bool,
}

impl Ingress {
    fn handled(&self) -> bool {
        self.kind.is_some() || self.replied
    }

    fn moves_endpoint(&self) -> bool {
        self.kind
            .is_some_and(AuthenticatedPacketKind::moves_endpoint)
    }
}

impl Session {
    fn new(config: &AwgConfig, responder: Option<Arc<RateLimiter>>) -> Result<Self> {
        Self::with_index(config, responder, rand::random::<u32>() & 0x00ff_ffff)
    }

    fn with_index(
        config: &AwgConfig,
        responder: Option<Arc<RateLimiter>>,
        index: u32,
    ) -> Result<Self> {
        let profile = if responder.is_some() {
            config.profile.clone().as_responder()
        } else {
            config.profile.clone()
        };
        let (local_key, peer_key) = config.keys(responder.is_some());
        let engine = Tunn::new_with_obfuscation(
            local_key.clone(),
            peer_key,
            None,
            None,
            index,
            responder,
            config.obfuscation,
            profile,
        )
        .map_err(|_| anyhow::anyhow!("could not initialize the AmneziaWG engine"))?;
        Ok(Self {
            engine,
            output: [0; MAX_UDP_PAYLOAD],
            frames: FrameCodec::default(),
            udp_budget: Arc::new(AtomicUsize::new(MAX_UDP_PAYLOAD)),
        })
    }

    fn max_inner(udp_budget: usize) -> usize {
        (udp_budget - MAX_DATA_OVERHEAD) & !15
    }

    fn metadata(&self) -> TunnelMetadata {
        let budget = self.udp_budget.clone();
        let profile = if self.engine.imitation_protocol() == AmneziaImitationProtocol::Quic {
            "quic"
        } else {
            "plain"
        };
        TunnelMetadata {
            profile: Some(profile),
            unfragmented_frame_bytes: Some(Arc::new(move || {
                let inner = Self::max_inner(budget.load(Ordering::Relaxed));
                u32::try_from(inner - WG_TUNNEL_HEADER_SIZE).ok()
            })),
        }
    }

    async fn dial(&mut self, path: &UdpPath) -> Result<SocketAddr> {
        self.emit(path, |engine, dst| {
            engine.format_handshake_initiation(dst, false)
        })
        .await?;
        let mut clock = tick_interval();
        let mut buffer = [0; MAX_UDP_PAYLOAD + 1];
        loop {
            tokio::select! {
                received = receive(path.socket.as_ref(), &mut buffer) => {
                    let (size, remote, local_ip) = received?;
                    if remote != path.remote {
                        continue;
                    }
                    let result = self.ingest(path, &buffer[..size]).await?;
                    if result.kind == Some(AuthenticatedPacketKind::HandshakeResponse) {
                        let local = path.socket.local_addr()?;
                        return Ok(SocketAddr::new(local_ip.unwrap_or(local.ip()), local.port()));
                    }
                }
                _ = clock.tick() => self.tick(path).await?,
            }
        }
    }

    async fn run(&mut self, mut path: UdpPath, mut io: TunnelIo) -> Result<()> {
        let mut clock = tick_interval();
        let mut buffer = [0; MAX_UDP_PAYLOAD + 1];
        loop {
            tokio::select! {
                received = receive(path.socket.as_ref(), &mut buffer) => {
                    let (size, remote, source_ip) = received?;
                    let candidate = UdpPath {
                        socket: path.socket.clone(),
                        remote,
                        // This outbound socket need not rely on packet-info to send.
                        source_ip: path.source_ip.and(source_ip),
                    };
                    let result = self.ingest(&candidate, &buffer[..size]).await?;
                    if result.moves_endpoint() {
                        if candidate.remote != path.remote {
                            self.reset_path_budget();
                        }
                        path = candidate;
                    }
                    if let Some(frame) = result.frame {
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

    async fn ingest(&mut self, path: &UdpPath, datagram: &[u8]) -> Result<Ingress> {
        let (action, kind) = self.engine.decapsulate_from_with_metadata(
            Some(path.remote),
            datagram,
            &mut self.output,
        );
        let mut result = Ingress {
            kind,
            ..Ingress::default()
        };
        result.frame = match action {
            TunnResult::Err(error) => {
                tracing::trace!(?error, "discard AmneziaWG datagram");
                return Ok(Ingress::default());
            }
            TunnResult::WriteToNetwork(packet) => {
                result.replied = path.send(packet).await?;
                None
            }
            TunnResult::WriteToTunnelV4(packet, _) => self.frames.decode(packet),
            TunnResult::Done | TunnResult::WriteToTunnelV6(..) => None,
        };
        // A cookie or junk datagram must not drain application data to a source.
        if result.moves_endpoint() {
            // Queued records may predate a lower path budget. Drain them with the
            // original wire capacity. A refused preamble remains pending for tick.
            while let TunnResult::WriteToNetwork(packet) =
                self.engine.decapsulate_from(None, &[], &mut self.output)
            {
                path.send(packet).await?;
            }
        }
        Ok(result)
    }

    async fn encapsulate(&mut self, path: &UdpPath, frame: ZCPacket) -> Result<()> {
        let Some(frame) = FrameCodec::prepare(frame) else {
            tracing::debug!("drop invalid AmneziaWG mesh frame");
            return Ok(());
        };
        loop {
            let max_inner = Self::max_inner(self.udp_budget.load(Ordering::Relaxed));
            let Some(records) = self.frames.encode(&frame, max_inner) else {
                tracing::debug!(
                    max_inner,
                    "drop AmneziaWG mesh frame beyond the path budget"
                );
                return Ok(());
            };
            let mut sent = true;
            for record in records.iter() {
                if !self
                    .emit(path, |engine, dst| engine.encapsulate(record, dst))
                    .await?
                {
                    sent = false;
                    break;
                }
            }
            if sent || !self.reduce_path_budget() {
                return Ok(());
            }
            // A rejected UDP send never reached the peer. Reframe using a new
            // ID and encrypt again with fresh nonces. Any preceding incomplete
            // set of fragments will expire at the receiver.
        }
    }

    async fn tick(&mut self, path: &UdpPath) -> Result<()> {
        if !self.emit(path, Tunn::update_timers).await? {
            self.reduce_path_budget();
        }
        Ok(())
    }

    async fn emit(
        &mut self,
        path: &UdpPath,
        mut operation: impl for<'a> FnMut(&mut Tunn, &'a mut [u8]) -> TunnResult<'a>,
    ) -> Result<bool> {
        let budget = self.udp_budget.load(Ordering::Relaxed);
        let action = operation(&mut self.engine, &mut self.output[..budget]);
        if matches!(
            action,
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ) && self.engine.imitation_protocol() == AmneziaImitationProtocol::Quic
        {
            // Control frames fit MIN_UDP_BUDGET and new records were framed to
            // udp_budget. Only the standalone curl Initial needs extra room.
            // WireSock retains that Initial on a capacity refusal. Retry the
            // same call so a queued application record is admitted exactly once.
            // This scratch capacity must never enlarge the wire or data budget.
            let mut scratch = [0; quic_initial::WIRESOCK_SIZE];
            let TunnResult::WriteToNetwork(packet) = operation(&mut self.engine, &mut scratch)
            else {
                anyhow::bail!("could not obtain pending AmneziaWG QUIC Initial")
            };
            let initial = quic_initial::fit(packet)?;
            anyhow::ensure!(
                path.send(initial).await?,
                "AmneziaWG QUIC imitation requires a path supporting 1200-byte UDP payloads"
            );
            return Ok(true);
        }
        send_output(path, action).await
    }

    fn reset_path_budget(&mut self) {
        self.udp_budget.store(MAX_UDP_PAYLOAD, Ordering::Relaxed);
    }

    fn reduce_path_budget(&mut self) -> bool {
        let budget = self.udp_budget.load(Ordering::Relaxed);
        if budget == MIN_UDP_BUDGET {
            return false;
        }
        self.udp_budget.store(
            (budget - UDP_BUDGET_STEP).max(MIN_UDP_BUDGET),
            Ordering::Relaxed,
        );
        true
    }
}

fn tick_interval() -> time::Interval {
    let mut clock = time::interval(Duration::from_millis(100));
    clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
    clock
}

async fn send_output(path: &UdpPath, result: TunnResult<'_>) -> Result<bool> {
    match result {
        TunnResult::Done => Ok(true), // The engine may already own a queued frame.
        TunnResult::WriteToNetwork(packet) => path.send(packet).await,
        TunnResult::Err(
            error @ (WireGuardError::DestinationBufferTooSmall | WireGuardError::PacketQueueFull),
        ) => {
            tracing::debug!(
                ?error,
                "AmneziaWG output could not be produced within limits"
            );
            Ok(true)
        }
        TunnResult::Err(error) => anyhow::bail!("AmneziaWG engine output failed: {error:?}"),
        _ => anyhow::bail!("unexpected AmneziaWG engine output"),
    }
}
