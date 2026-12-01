use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use anyhow::Result;
use boringtun_amneziawg::{
    noise::{AuthenticatedPacketKind, handshake::ObfuscationRanges, rate_limiter::RateLimiter},
    x25519::PublicKey,
};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use easytier_core::{
    listener::transport::AcceptedTransport,
    packet::ZCPacket,
    socket::udp::VirtualUdpSocket,
    tunnel::{StreamItem, TunnelError, wrapper::TunnelWrapper},
};
use futures::{SinkExt, future, stream};
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::PollSender;
use url::Url;

use super::{
    Accepted, AwgConfig, ConnectionCounter, HANDSHAKE_TIMEOUT, MAX_UDP_PAYLOAD, QUEUE_CAPACITY,
    Session, UdpPath, awg_url, receive, tick_interval, tunnel_info,
};

const PENDING_CAPACITY: usize = 128;
const SESSION_CAPACITY: usize = 4096;
const REPLAY_CACHE_CAPACITY: usize = 4096;
const REPLAY_WINDOW: Duration = Duration::from_secs(180);

type Outbound = (u32, ZCPacket);

pub(super) async fn run(
    socket: Arc<dyn VirtualUdpSocket>,
    local: SocketAddr,
    bound_url: Url,
    config: Arc<AwgConfig>,
    counter: Arc<ConnectionCounter>,
    incoming: &mpsc::Sender<Result<Accepted>>,
) -> Result<()> {
    let (local_key, _) = config.keys(true);
    let limiter = Arc::new(RateLimiter::new(&PublicKey::from(local_key), 10));
    let (outgoing, mut outbound) = mpsc::channel(QUEUE_CAPACITY * 8);
    let counting = CounterReset(counter);
    let mut listener = Listener {
        socket,
        config,
        limiter,
        scratch: None,
        peers: HashMap::new(),
        by_initiator: HashMap::new(),
        replay: RecentInitiations::default(),
        pending: 0,
        local,
        bound_url,
        counter: &counting.0,
        accepted: incoming,
        outgoing,
    };
    let mut clock = tick_interval();
    let mut buffer = [0; MAX_UDP_PAYLOAD + 1];
    loop {
        tokio::select! {
            received = receive(listener.socket.as_ref(), &mut buffer) => {
                let (size, remote, source_ip) = received?;
                let path = UdpPath { socket: listener.socket.clone(), remote, source_ip };
                listener.ingest(path, &buffer[..size]).await?;
            }
            frame = outbound.recv() => {
                if let Some((index, frame)) = frame {
                    listener.send(index, frame).await;
                }
            }
            _ = clock.tick() => listener.tick().await,
            _ = incoming.closed() => return Ok(()),
        }
    }
}

struct CounterReset(Arc<ConnectionCounter>);

impl Drop for CounterReset {
    fn drop(&mut self) {
        self.0.active.store(0, Ordering::Relaxed);
    }
}

struct Listener<'a> {
    socket: Arc<dyn VirtualUdpSocket>,
    config: Arc<AwgConfig>,
    limiter: Arc<RateLimiter>,
    // An unauthenticated address never owns an engine. One scratch engine
    // consumes new initiations and answers cookie challenges for the socket.
    scratch: Option<(u32, Session)>,
    peers: HashMap<u32, Peer>,
    by_initiator: HashMap<(u32, SocketAddr), u32>,
    replay: RecentInitiations,
    pending: usize,
    local: SocketAddr,
    bound_url: Url,
    counter: &'a ConnectionCounter,
    accepted: &'a mpsc::Sender<Result<Accepted>>,
    outgoing: mpsc::Sender<Outbound>,
}

struct Peer {
    initiator: u32,
    path: UdpPath,
    session: Session,
    state: PeerState,
}

enum PeerState {
    Pending(Instant),
    Active(mpsc::Sender<StreamItem>),
}

impl Listener<'_> {
    async fn ingest(&mut self, path: UdpPath, datagram: &[u8]) -> Result<()> {
        let (prefixes, trailers, header_key) = self.config.ingress_profile();
        let hints = header_hints(
            self.config.obfuscation,
            prefixes,
            trailers,
            header_key,
            datagram,
        );
        if let Some(init) = hints.init {
            if let Some(&index) = self.by_initiator.get(&(init.index, path.remote)) {
                // The initiation belongs to this peer. A replay that the
                // peer rejects must not be offered to another engine sharing
                // the same network-level credentials.
                self.deliver(index, &path, datagram).await;
                return Ok(());
            } else if self.start(init, &path, datagram).await? {
                return Ok(());
            }
        }
        let mut visited = [None; 3];
        for (i, receiver) in hints.receivers.into_iter().enumerate() {
            let Some(index) = receiver else { continue };
            // A cookie is only relevant on the path that sent its handshake.
            let allowed = self
                .peers
                .get(&index)
                .is_some_and(|peer| i != COOKIE_SLOT || peer.path.remote == path.remote);
            if allowed && !visited.contains(&Some(index)) {
                visited[i] = Some(index);
                if self.deliver(index, &path, datagram).await {
                    break;
                }
            }
        }
        Ok(())
    }

    async fn start(&mut self, init: Initiation, path: &UdpPath, datagram: &[u8]) -> Result<bool> {
        if self.pending >= PENDING_CAPACITY
            || self.peers.len() >= SESSION_CAPACITY
            || self.replay.contains(&init.ephemeral)
        {
            // Reserve candidate fallback for packets actually rejected by the
            // scratch engine. Do not forward a suppressed initiation to an
            // existing peer based solely on a second apparent header.
            return Ok(true);
        }
        if self.scratch.is_none() {
            let index = loop {
                let index = rand::random::<u32>() & 0x00ff_ffff;
                if !self.peers.contains_key(&index) {
                    break index;
                }
            };
            self.scratch = Some((
                index,
                Session::with_index(&self.config, Some(self.limiter.clone()), index)?,
            ));
        }
        let Some((_, session)) = self.scratch.as_mut() else {
            unreachable!()
        };
        let result = match session.ingest(path, datagram).await {
            Ok(result) => result,
            Err(error) => {
                self.scratch = None;
                tracing::trace!(%error, "could not reply to AmneziaWG handshake");
                return Ok(true);
            }
        };
        if result.kind == Some(AuthenticatedPacketKind::HandshakeInitiation) {
            let (index, session) = self
                .scratch
                .take()
                .expect("handshake used the scratch engine");
            self.replay.insert(init.ephemeral, Instant::now());
            self.pending += 1;
            self.by_initiator.insert((init.index, path.remote), index);
            self.peers.insert(
                index,
                Peer {
                    initiator: init.index,
                    path: path.clone(),
                    session,
                    state: PeerState::Pending(Instant::now() + HANDSHAKE_TIMEOUT),
                },
            );
        }
        Ok(result.handled())
    }

    async fn deliver(&mut self, index: u32, path: &UdpPath, datagram: &[u8]) -> bool {
        let Some(peer) = self.peers.get_mut(&index) else {
            return false;
        };
        let result = match peer.session.ingest(path, datagram).await {
            Ok(result) => result,
            Err(error) => {
                tracing::trace!(%error, "could not reply on AmneziaWG path");
                return true;
            }
        };
        if result.moves_endpoint()
            && (peer.path.remote != path.remote || peer.path.source_ip != path.source_ip)
        {
            let old_key = (peer.initiator, peer.path.remote);
            if self.by_initiator.get(&old_key) == Some(&index) {
                self.by_initiator.remove(&old_key);
            }
            let new_key = (peer.initiator, path.remote);
            self.by_initiator.insert(new_key, index);
            peer.path = path.clone();
            peer.session.reset_path_budget();
        }
        let handled = result.handled();
        if let Some(frame) = result.frame {
            match &peer.state {
                PeerState::Active(incoming) => match incoming.try_send(Ok(frame)) {
                    Ok(()) => (),
                    Err(mpsc::error::TrySendError::Closed(_)) => self.remove(index),
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        tracing::trace!("AmneziaWG receive queue is full")
                    }
                },
                PeerState::Pending(_) => self.accept(index, frame),
            }
        }
        handled
    }

    fn accept(&mut self, index: u32, first_frame: ZCPacket) {
        let peer = self
            .peers
            .get_mut(&index)
            .expect("pending session to accept");
        let (sender, mut receiver) = mpsc::channel(QUEUE_CAPACITY);
        let reader = stream::poll_fn(move |cx| receiver.poll_recv(cx));
        let writer = PollSender::new(self.outgoing.clone())
            .sink_map_err(|_| TunnelError::Shutdown)
            .with(move |frame| future::ok::<_, TunnelError>((index, frame)));
        let local = SocketAddr::new(
            peer.path.source_ip.unwrap_or(self.local.ip()),
            self.local.port(),
        );
        let remote = peer.path.remote;
        let tunnel = Box::new(
            TunnelWrapper::new(
                reader,
                writer,
                Some(tunnel_info(local, remote, awg_url(remote))),
            )
            .with_metadata(peer.session.metadata()),
        );
        let accepted = AcceptedTransport::Tunnel {
            tunnel,
            local_url: self.bound_url.clone(),
        };
        if sender.try_send(Ok(first_frame)).is_err() {
            self.remove(index);
            return;
        }
        peer.state = PeerState::Active(sender);
        self.pending -= 1;
        self.counter.active.fetch_add(1, Ordering::Relaxed);
        if self.accepted.try_send(Ok(accepted)).is_err() {
            self.remove(index);
        }
    }

    async fn send(&mut self, index: u32, frame: ZCPacket) {
        if let Some(peer) = self.peers.get_mut(&index)
            && let Err(error) = peer.session.encapsulate(&peer.path, frame).await
        {
            tracing::debug!(%error, "AmneziaWG accepted session closed on send");
            self.remove(index);
        }
    }

    async fn tick(&mut self) {
        self.limiter.reset_count();
        let now = Instant::now();
        self.replay.prune(now);
        let mut expired = Vec::new();
        for (&index, peer) in &mut self.peers {
            match &peer.state {
                PeerState::Pending(deadline) if *deadline <= now => expired.push(index),
                PeerState::Active(incoming) if incoming.is_closed() => expired.push(index),
                PeerState::Active(_) => {
                    if let Err(error) = peer.session.tick(&peer.path).await {
                        tracing::debug!(%error, "AmneziaWG accepted session expired");
                        expired.push(index);
                    }
                }
                PeerState::Pending(_) => (),
            }
        }
        for index in expired {
            self.remove(index);
        }
    }

    fn remove(&mut self, index: u32) {
        if let Some(peer) = self.peers.remove(&index) {
            let key = (peer.initiator, peer.path.remote);
            if self.by_initiator.get(&key) == Some(&index) {
                self.by_initiator.remove(&key);
            }
            match peer.state {
                PeerState::Pending(_) => self.pending -= 1,
                PeerState::Active(_) => {
                    self.counter.active.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    }
}

#[derive(Default)]
struct RecentInitiations {
    queue: VecDeque<(Instant, [u8; 32])>,
    known: HashSet<[u8; 32]>,
}

impl RecentInitiations {
    fn contains(&self, ephemeral: &[u8; 32]) -> bool {
        self.known.contains(ephemeral)
    }

    fn insert(&mut self, ephemeral: [u8; 32], now: Instant) {
        if self.queue.len() == REPLAY_CACHE_CAPACITY
            && let Some((_, oldest)) = self.queue.pop_front()
        {
            self.known.remove(&oldest);
        }
        if self.known.insert(ephemeral) {
            self.queue.push_back((now, ephemeral));
        }
    }

    fn prune(&mut self, now: Instant) {
        while self
            .queue
            .front()
            .is_some_and(|(when, _)| now - *when >= REPLAY_WINDOW)
        {
            if let Some((_, ephemeral)) = self.queue.pop_front() {
                self.known.remove(&ephemeral);
            }
        }
    }
}

struct Initiation {
    index: u32,
    ephemeral: [u8; 32],
}

#[derive(Default)]
struct HeaderHints {
    init: Option<Initiation>,
    receivers: [Option<u32>; 3],
}

const TAG_BYTES: usize = 4;
const INIT_HEADER_BYTES: usize = TAG_BYTES * 2 + 32;
const COOKIE_SLOT: usize = 1;

/// Peek only at type and indices to find candidate tunnel engines. Each
/// selected WireSock engine still parses and authenticates the original frame.
fn header_hints(
    obfuscation: ObfuscationRanges,
    prefixes: [u16; 4],
    trailers: bool,
    key: Option<&[u8; 32]>,
    datagram: &[u8],
) -> HeaderHints {
    let mut hints = HeaderHints::default();
    let mut mask = [0; INIT_HEADER_BYTES];
    if let Some(key) = key {
        let Some(nonce): Option<&[u8; 12]> =
            datagram.get(..12).and_then(|bytes| bytes.try_into().ok())
        else {
            return hints;
        };
        ChaCha20::new(key.into(), nonce.into()).apply_keystream(&mut mask);
    }
    let matches = [
        ObfuscationRanges::matches_h1,
        ObfuscationRanges::matches_h2,
        ObfuscationRanges::matches_h3,
        ObfuscationRanges::matches_h4,
    ];
    for (kind, (prefix, size)) in prefixes.into_iter().zip([148, 92, 64, 32]).enumerate() {
        let Some(wire) = datagram.get(usize::from(prefix)..) else {
            continue;
        };
        if wire.len() < size || (kind != 3 && !trailers && wire.len() != size) {
            continue;
        }
        let word = |offset| {
            let mut bytes = [0; TAG_BYTES];
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = wire[offset + i] ^ mask[offset + i];
            }
            u32::from_le_bytes(bytes)
        };
        if !matches[kind](&obfuscation, word(0)) {
            continue;
        }
        if kind == 0 {
            let mut ephemeral = [0; 32];
            for (i, byte) in ephemeral.iter_mut().enumerate() {
                *byte = wire[i + 8] ^ mask[i + 8];
            }
            hints.init = Some(Initiation {
                index: word(4) >> 8,
                ephemeral,
            });
        } else {
            let receiver_offset = if kind == 1 { 8 } else { 4 };
            hints.receivers[kind - 1] = Some(word(receiver_offset) >> 8);
        }
    }
    hints
}
