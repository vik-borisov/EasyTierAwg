use super::*;
mod persist;
mod relay;
#[cfg(test)]
mod tests;
use crate::{
    config::PeerId,
    connectivity::protocol::{
        normalize_advertised_quic_listener, protocol_uses_udp, requires_verified_tls,
    },
    peers::conn::peer_conn::PeerConnId,
    proto::{
        peer_rpc::{DirectConnectorRpc, DirectConnectorRpcClientFactory, GetIpListRequest},
        rpc_types::controller::BaseController,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

const STAGGER: Duration = Duration::from_secs(1);
const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const MAX_LEARNED_ENDPOINTS: usize = 64;
const MAX_ATTEMPTS: usize = 2;
// Six complete ten-second quality windows, plus time to align to the first boundary.
const COLD_TRIAL: Duration = Duration::from_secs(75);
const LIVE_LINKS: usize = if cfg!(any(
    target_os = "android",
    target_os = "ios",
    target_env = "ohos"
)) {
    1
} else {
    2
};

pub(super) fn is_network_candidate(url: &Url) -> bool {
    url.has_host()
        && (is_manual_endpoint_scheme(url.scheme())
            || url.scheme() == "awg"
            || protocol_transport(url.scheme()).is_some())
}

pub(super) struct PeerGroup {
    pub(super) primary: Url,
    sources: Vec<Url>,
    verified_wss: bool,
    pinned: bool,
    state: Mutex<GroupState>,
    admission: tokio::sync::Mutex<()>,
    pub(super) cancel: CancellationToken,
}

#[derive(Default)]
struct GroupState {
    history: persist::GroupHistory,
    peer_id: Option<PeerId>,
    authenticated: bool,
    remote_key: Vec<u8>,
    discovered: BTreeMap<Url, Vec<Url>>,
    advertised: Vec<Url>,
    public_targets: BTreeSet<Url>,
    confirmed: Vec<Url>,
    live: BTreeMap<Url, PeerConnId>,
    pending: BTreeSet<Url>,
    retries: BTreeMap<Url, RetryBackoff>,
    next_launch: Option<time::Instant>,
    next_refresh: Option<time::Instant>,
    refreshing: bool,
    next_cold_probe: Option<time::Instant>,
    path_needs_probe: bool,
    replacement: Option<Url>,
    trial: Option<(PeerConnId, time::Instant)>,
    path_epoch: u64,
    path_cancel: CancellationToken,
}

impl PeerGroup {
    pub(super) fn new(
        primary: Url,
        alternatives: Vec<Url>,
        options: &ManualConnectorOptions,
    ) -> Self {
        let mut sources = vec![primary.clone()];
        for url in alternatives {
            if !sources.contains(&url) {
                sources.push(url);
            }
        }
        Self {
            pinned: options.peer_pins.contains_key(&primary),
            verified_wss: options.has_transport_tls,
            primary,
            sources,
            state: Mutex::new(GroupState::default()),
            admission: tokio::sync::Mutex::new(()),
            cancel: CancellationToken::new(),
        }
    }

    fn accepts_transport(&self, url: &Url) -> bool {
        let verifies_certificate =
            |uri: &Url| requires_verified_tls(uri) || self.verified_wss && uri.scheme() == "wss";
        !verifies_certificate(&self.primary) || verifies_certificate(url)
    }

    fn legacy_bootstrap(&self, state: &GroupState, url: &Url) -> bool {
        !self.pinned
            && state.remote_key.is_empty()
            && state.history.key.is_empty()
            && state.live.is_empty()
            && (url == &self.primary
                || state
                    .discovered
                    .get(&self.primary)
                    .is_some_and(|urls| urls.contains(url)))
    }

    pub(super) fn confirmed(&self) -> Vec<Url> {
        let state = self.state.lock().unwrap();
        let current = self.candidates(&state);
        let mut urls: Vec<_> = state
            .confirmed
            .iter()
            .filter(|url| current.contains(url))
            .cloned()
            .collect();
        for url in state
            .advertised
            .iter()
            .filter(|url| self.accepts_transport(url))
        {
            if !urls.contains(url) {
                urls.push(url.clone());
            }
        }
        urls
    }

    pub(super) fn owns(&self, peer: PeerId) -> bool {
        self.state.lock().unwrap().peer_id == Some(peer)
    }

    pub(super) fn check_target(&self, url: &Url, addr: SocketAddr) -> anyhow::Result<()> {
        let state = self.state.lock().unwrap();
        let cached_other_host = state.history.ordered.contains(url)
            && !self.sources.contains(url)
            && !self
                .sources
                .iter()
                .any(|source| source.host_str() == url.host_str());
        anyhow::ensure!(
            !(cached_other_host || state.public_targets.contains(url)) || public_ip(addr.ip()),
            "advertised public endpoint resolved to a non-public address"
        );
        Ok(())
    }

    pub(super) fn network_path_changed(&self) -> Option<PeerId> {
        let mut state = self.state.lock().unwrap();
        state.path_cancel.cancel();
        state.path_cancel = CancellationToken::new();
        state.path_epoch = state.path_epoch.wrapping_add(1);
        state.history.path_changed();
        // Cancelled tasks retain their slots until their reservations drop.
        state.replacement = None;
        state.refreshing = false;
        state.retries.clear();
        state.next_launch = None;
        state.next_refresh = None;
        state.next_cold_probe = None;
        state.path_needs_probe = !state.live.is_empty() && state.trial.is_none();
        if let Some((_, deadline)) = &mut state.trial {
            *deadline = time::Instant::now() + COLD_TRIAL;
        }
        state.peer_id
    }

    pub(super) fn snapshot(&self, manager: Option<&PeerManagerCore>) -> ManualConnectorSnapshot {
        let state = self.state.lock().unwrap();
        let connected = manager.is_some_and(|manager| client_url_is_alive(manager, &self.primary));
        let status = if connected {
            ManualConnectorStatus::Connected
        } else if !state.pending.is_empty() || state.refreshing {
            ManualConnectorStatus::Connecting
        } else {
            ManualConnectorStatus::Disconnected
        };
        ManualConnectorSnapshot {
            url: self.primary.clone(),
            status,
        }
    }

    fn candidates(&self, state: &GroupState) -> Vec<Url> {
        let mut result = Vec::new();
        for source in &self.sources {
            if is_manual_endpoint_scheme(source.scheme()) {
                if let Some(urls) = state.discovered.get(source) {
                    result.extend(urls.iter().cloned());
                }
            } else {
                result.push(source.clone());
            }
        }
        result.extend(state.advertised.iter().cloned());
        result.extend(state.history.ordered.iter().cloned());
        if state.live.is_empty()
            && let Some(last) = &state.history.preferred
        {
            result.insert(0, last.clone());
        }
        let mut seen = BTreeSet::new();
        result.retain(|url| self.accepts_transport(url) && seen.insert(url.clone()));
        result
    }

    pub(super) fn staggered_dial_at(&self) -> Option<time::Instant> {
        let state = self.state.lock().unwrap();
        state
            .next_launch
            .filter(|_| state.live.len() < LIVE_LINKS && state.pending.len() < MAX_ATTEMPTS)
    }

    pub(super) fn schedule<H: ManualConnectorHost>(
        self: &Arc<Self>,
        data: &Arc<ManualConnectorData<H>>,
        manager: &Arc<PeerManagerCore>,
        tasks: &mut JoinSet<()>,
    ) {
        let now = time::Instant::now();
        let mut state = self.state.lock().unwrap();
        let local = manager.get_peer_map();
        let foreign = manager.get_foreign_network_client().get_peer_map();
        state.live.retain(|_, conn| {
            local.has_client_connection(&self.primary, conn)
                || foreign.has_client_connection(&self.primary, conn)
        });
        let peer = state.peer_id.and_then(|id| {
            local
                .get_peer_by_id(id)
                .or_else(|| foreign.get_peer_by_id(id))
        });
        let active = peer.as_ref().and_then(|peer| peer.path_status().active);
        if !self.prepare_history(data, &mut state, active, tasks) {
            return;
        }
        if let Some((trial, deadline)) = state.trial {
            let retire = if state.live.len() < 2 {
                state.trial = None;
                None
            } else if let Some(peer) = &peer {
                let active = peer.path_status().active;
                state
                    .live
                    .iter()
                    .find(|(_, conn)| {
                        active.is_some()
                            && active != Some(**conn)
                            && !peer.is_draining(conn)
                            && (active == Some(trial) || now >= deadline)
                    })
                    .map(|(url, id)| (url.clone(), *id))
            } else {
                None
            };
            if let Some((url, conn)) = retire {
                state.live.remove(&url);
                state.trial = None;
                state.next_cold_probe = Some(now + REFRESH_INTERVAL);
                let manager = manager.clone();
                let id = state.peer_id.expect("trial has an authenticated peer");
                tasks.spawn(async move {
                    let _ = manager.close_peer_conn(id, &conn).await;
                });
            }
        }
        if !state.refreshing
            && state.next_refresh.is_none_or(|until| now >= until)
            && (self.pinned
                || state.authenticated
                || !state.history.key.is_empty()
                || self
                    .sources
                    .iter()
                    .any(|url| is_manual_endpoint_scheme(url.scheme())))
        {
            state.refreshing = true;
            let reservation = RefreshReservation(self.clone(), state.path_epoch, state.peer_id);
            let path_cancel = state.path_cancel.clone();
            let data = data.clone();
            tasks.spawn(async move {
                let group = reservation.0.clone();
                tokio::select! {
                    _ = group.cancel.cancelled() => (),
                    _ = path_cancel.cancelled() => (),
                    _ = group.refresh(&data, reservation.1) => (),
                }
                drop(reservation);
            });
        }
        let candidates = self.candidates(&state);
        let degraded = LIVE_LINKS == 1
            && candidates.len() > 1
            && peer.is_some_and(|peer| {
                state
                    .live
                    .values()
                    .any(|id| peer.connection_needs_alternative(id))
            });
        let probe = degraded || state.path_needs_probe;
        let url = state.reserve_candidate(now, candidates, LIVE_LINKS, probe, |url| {
            url.scheme() == "ring"
                || data.host.supports_external_tunnel(url.scheme())
                || data.protocol.supports_scheme(url.scheme())
        });
        let Some(url) = url else {
            return;
        };
        state.path_needs_probe = false;
        let failures = RetryBackoff::failure_count(state.retries.get(&url));
        let mut reservation = DialReservation {
            group: self.clone(),
            url: url.clone(),
            failure: None,
            epoch: state.path_epoch,
        };
        let path_cancel = state.path_cancel.clone();
        let data = data.clone();
        tasks.spawn(async move {
            let group = reservation.group.clone();
            let interval = data.options.reconnect_interval;
            tokio::select! {
                biased;
                _ = group.cancel.cancelled() => (),
                _ = path_cancel.cancelled() => (),
                result = reconnect(data, url, Some((&group, reservation.epoch)), failures) => {
                    if let Err(error) = result {
                        tracing::debug!(primary = %group.primary, endpoint = %reservation.url, %error, "peer endpoint unavailable");
                        reservation.failure = Some(interval);
                    }
                }
            }
            drop(reservation);
        });
    }

    pub(super) async fn admit(
        &self,
        manager: &Arc<PeerManagerCore>,
        tunnel: Box<dyn Tunnel>,
        url: &Url,
        epoch: u64,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        let (expected, key) = {
            let state = self.state.lock().unwrap();
            anyhow::ensure!(
                state.path_epoch == epoch,
                "network path changed during dial"
            );
            // A restarted process can acquire a new PeerId. Its established static
            // identity remains verifiable independently of the ephemeral ID.
            let expected = if state.live.is_empty() && !state.remote_key.is_empty()
                || self.legacy_bootstrap(&state, url)
            {
                None
            } else {
                state.peer_id
            };
            let key = if state.history.ordered.contains(url) {
                Some(&state.history.key)
            } else {
                state.authenticated.then_some(&state.remote_key)
            };
            (expected, key.and_then(|key| key.as_slice().try_into().ok()))
        };
        let admission = manager.client_admission();
        let peer = admission
            .authenticate_client(tunnel, PeerConnectionOrigin::Manual, expected, key)
            .await?;
        let id = peer.get_peer_id();
        let info = peer.get_conn_info();
        let authenticated = matches!(
            info.secure_auth_level(),
            crate::proto::peer_rpc::SecureAuthLevel::NetworkSecretConfirmed
                | crate::proto::peer_rpc::SecureAuthLevel::PeerVerified
        ) || peer.matches_local_network_secret();
        let remote_key = info.noise_remote_static_pubkey;
        // Handshakes race independently. Only the short admission step chooses a winner.
        let _guard = self.admission.lock().await;
        let legacy_previous = {
            let state = self.state.lock().unwrap();
            anyhow::ensure!(!self.cancel.is_cancelled(), "peer endpoint group removed");
            anyhow::ensure!(
                state.path_epoch == epoch,
                "network path changed during handshake"
            );
            anyhow::ensure!(
                self.candidates(&state).contains(url),
                "peer endpoint withdrawn"
            );
            anyhow::ensure!(
                !state.authenticated || authenticated,
                "endpoint lost its overlay authentication"
            );
            if state.history.ordered.contains(url) {
                anyhow::ensure!(
                    state.history.key == remote_key,
                    "cached endpoint belongs to a different overlay key"
                );
            }
            anyhow::ensure!(
                state.remote_key.is_empty() || state.remote_key == remote_key,
                "endpoint belongs to a different overlay key"
            );
            let legacy_previous = state
                .peer_id
                .filter(|old| *old != id && self.legacy_bootstrap(&state, url));
            anyhow::ensure!(
                state.peer_id.is_none_or(|old| old == id)
                    || legacy_previous.is_some()
                    || state.live.is_empty() && !state.remote_key.is_empty(),
                "endpoint belongs to a different overlay peer"
            );
            anyhow::ensure!(
                state.live.len() < LIVE_LINKS || state.replacement.as_ref() == Some(url),
                "peer already has enough live connections"
            );
            legacy_previous
        };
        if let Some(previous) = legacy_previous {
            anyhow::ensure!(
                !manager.has_directly_connected_conn(previous)
                    && !manager.get_foreign_network_client().has_next_hop(previous)
                    && manager.get_route().get_next_hop(previous).await.is_none()
                    && !manager
                        .get_peer_session_store()
                        .snapshot_network(manager.network_name())
                        .contains_key(&previous),
                "original bootstrap peer is still reachable"
            );
        }
        let result = admission.admit_client(peer).await?;
        let retained = {
            let mut state = self.state.lock().unwrap();
            if state.path_epoch != epoch || self.cancel.is_cancelled() {
                false
            } else {
                if legacy_previous.is_some() {
                    state.advertised.clear();
                    state.public_targets.clear();
                    state.confirmed.clear();
                }
                if state.peer_id != Some(id) {
                    state.next_refresh = None;
                }
                state.peer_id = Some(id);
                state.authenticated = authenticated;
                if !state.history.key.is_empty() && state.history.key != remote_key {
                    state.history.ordered.clear();
                    state.history.preferred = None;
                    state.history.key.clear();
                }
                state.remote_key = remote_key;
                if state.replacement.as_ref() == Some(url) {
                    state.replacement = None;
                    state.trial = Some((result.1, time::Instant::now() + COLD_TRIAL));
                }
                state.live.insert(url.clone(), result.1);
                if LIVE_LINKS == 1 && url != &self.primary {
                    state.next_cold_probe = Some(time::Instant::now() + REFRESH_INTERVAL);
                }
                if !state.confirmed.contains(url) {
                    if state.confirmed.len() == MAX_LEARNED_ENDPOINTS {
                        state.confirmed.remove(0);
                    }
                    state.confirmed.push(url.clone());
                }
                state.retries.remove(url);
                state.history.dirty = true;
                true
            }
        };
        if !retained {
            let manager = manager.clone();
            tokio::spawn(async move {
                let _ = manager.close_peer_conn(result.0, &result.1).await;
            });
            anyhow::bail!("network path changed during peer admission");
        }
        Ok(result)
    }

    async fn refresh<H: ManualConnectorHost>(&self, data: &ManualConnectorData<H>, epoch: u64) {
        let Some(manager) = data.peer_manager.upgrade() else {
            return;
        };
        let (peer, relay_key) = {
            let state = self.state.lock().unwrap();
            let peer = state
                .peer_id
                .filter(|_| state.authenticated)
                .zip(state.live.keys().next().cloned());
            let relay_key = data
                .options
                .peer_pins
                .get(&self.primary)
                .and_then(|pin| BASE64.decode(pin).ok())
                .or_else(|| state.authenticated.then(|| state.remote_key.clone()))
                .or_else(|| Some(state.history.key.clone()))
                .and_then(|key| key.try_into().ok());
            (peer, relay_key)
        };
        let discovery = futures::future::join_all(
            self.sources
                .iter()
                .filter(|url| is_manual_endpoint_scheme(url.scheme()))
                .map(|source| async {
                    let result = time::timeout(
                        data.options.endpoint_discovery_timeout,
                        discovery_candidates(data.endpoint_resolver.as_ref(), source.clone()),
                    )
                    .await;
                    if let Ok(Ok(urls)) = result {
                        let mut state = self.state.lock().unwrap();
                        if state.path_epoch == epoch {
                            state.discovered.insert(source.clone(), urls);
                        }
                    }
                }),
        );
        let listeners = async {
            let relay_identity = if peer.is_none() {
                let Some(key) = relay_key else {
                    return;
                };
                let Some(identity) = relay::find_pinned_peer(&manager, key).await else {
                    return;
                };
                Some(identity)
            } else {
                None
            };
            let (id, connected) = match (peer, &relay_identity) {
                (Some((id, url)), _) => (id, Some(url)),
                (_, Some(relay)) => (
                    relay.id,
                    (!is_manual_endpoint_scheme(self.primary.scheme()))
                        .then(|| self.primary.clone()),
                ),
                _ => return,
            };
            let stub = manager
                .get_peer_rpc_mgr()
                .rpc_client()
                .scoped_client::<DirectConnectorRpcClientFactory<BaseController>>(
                    manager.my_peer_id(),
                    id,
                    manager.network_name().to_owned(),
                );
            let response = time::timeout(
                Duration::from_secs(5),
                stub.get_ip_list(BaseController::default(), GetIpListRequest {}),
            )
            .await;
            if let Ok(Ok(list)) = response {
                let listeners = list
                    .listeners
                    .iter()
                    .filter_map(|url| Url::try_from(url).ok());
                let (mut urls, public_targets) = advertised_candidates(
                    connected.as_ref(),
                    list.public_ipv4.map(Into::into),
                    list.public_ipv6.map(Into::into),
                    listeners,
                    data.dns.as_ref(),
                    data.options.udp_bind.context.clone(),
                )
                .await;
                urls.retain(|url| self.accepts_transport(url));
                let mut state = self.state.lock().unwrap();
                if let Some(relay) = relay_identity {
                    if state.path_epoch != epoch
                        || !state.live.is_empty()
                        || !relay.still_authenticated(&manager)
                        || !state.remote_key.is_empty() && state.remote_key != relay.key
                    {
                        return;
                    }
                    state.peer_id = Some(id);
                    state.authenticated = true;
                    state.remote_key = relay.key.to_vec();
                } else if !connected
                    .as_ref()
                    .and_then(|url| state.live.get(url))
                    .is_some_and(|conn| {
                        manager
                            .get_peer_map()
                            .has_client_connection(&self.primary, conn)
                            || manager
                                .get_foreign_network_client()
                                .get_peer_map()
                                .has_client_connection(&self.primary, conn)
                    })
                {
                    return;
                }
                if state.path_epoch == epoch && state.peer_id == Some(id) {
                    if state.advertised != urls {
                        state.history.dirty = true;
                    }
                    // An authenticated, current listener list supersedes saved advertisements.
                    let live = state.live.keys().cloned().collect::<BTreeSet<_>>();
                    state.history.ordered.retain(|url| {
                        self.sources.contains(url) || urls.contains(url) || live.contains(url)
                    });
                    if state
                        .history
                        .preferred
                        .as_ref()
                        .is_some_and(|url| !state.history.ordered.contains(url))
                    {
                        state.history.preferred = None;
                    }
                    state.advertised = urls;
                    state.public_targets = public_targets;
                }
            }
        };
        futures::join!(discovery, listeners);
    }
}

impl GroupState {
    fn reserve_candidate(
        &mut self,
        now: time::Instant,
        mut urls: Vec<Url>,
        target_links: usize,
        degraded: bool,
        supported: impl Fn(&Url) -> bool,
    ) -> Option<Url> {
        if self.pending.len() >= MAX_ATTEMPTS || self.next_launch.is_some_and(|until| now < until) {
            return None;
        }
        self.next_launch = None;
        self.retries.retain(|url, _| urls.contains(url));
        urls.retain(supported);
        let replacing = target_links == 1 && self.live.len() == 1;
        if replacing {
            if !self.pending.is_empty() || self.next_cold_probe.is_some_and(|until| now < until) {
                return None;
            }
            if !degraded {
                urls.truncate(1);
            }
        } else if self.live.len() >= target_links {
            return None;
        }
        let url = urls
            .into_iter()
            .filter(|url| {
                !self.live.contains_key(url)
                    && !self.pending.contains(url)
                    && self
                        .retries
                        .get(url)
                        .is_none_or(|retry| now >= retry.retry_at)
            })
            .min_by_key(|url| {
                let other_paths = self.live.keys().chain(self.pending.iter());
                let same_family = other_paths.clone().any(|other| {
                    protocol_uses_udp(other.scheme()) == protocol_uses_udp(url.scheme())
                });
                let same_scheme = other_paths
                    .into_iter()
                    .any(|other| other.scheme() == url.scheme());
                let delay = self
                    .retries
                    .get(url)
                    .map(|retry| retry.delay)
                    .unwrap_or_default();
                (same_family, same_scheme, delay)
            })?;
        if replacing {
            self.replacement = Some(url.clone());
            self.next_cold_probe = Some(now + REFRESH_INTERVAL);
        }
        self.pending.insert(url.clone());
        self.next_launch = Some(now + STAGGER);
        Some(url)
    }
}

async fn discovery_candidates(
    resolver: &dyn ManualEndpointResolver,
    source: Url,
) -> anyhow::Result<Vec<Url>> {
    let mut queue = std::collections::VecDeque::from([(source, 0usize)]);
    let mut seen = BTreeSet::new();
    let mut urls = Vec::new();
    let mut last_error = None;
    while let Some((mut url, depth)) = queue.pop_front() {
        if let Err(error) = normalize_discovered_quic_peer(&mut url) {
            last_error = Some(error);
            continue;
        }
        if !seen.insert(url.clone()) {
            continue;
        }
        if seen.len() > MAX_LEARNED_ENDPOINTS {
            break;
        }
        if !is_manual_endpoint_scheme(url.scheme()) {
            if is_network_candidate(&url) && validate_manual_url(&url).is_ok() {
                urls.push(url);
            }
        } else if depth < MAX_MANUAL_ENDPOINT_HOPS {
            match resolver.resolve_candidates(&url).await {
                Ok(candidates) => queue.extend(
                    candidates
                        .into_iter()
                        .take(MAX_LEARNED_ENDPOINTS)
                        .map(|url| (url, depth + 1)),
                ),
                Err(error) => last_error = Some(error),
            }
        }
    }
    if urls.is_empty()
        && let Some(error) = last_error
    {
        return Err(error);
    }
    Ok(urls)
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_documentation()
                && a != 0
                && a < 240
                && !(a == 100 && (64..128).contains(&b))
                && !(a == 198 && (b == 18 || b == 19))
        }
        IpAddr::V6(ip) => {
            ip.to_ipv4_mapped().is_none()
                && (ip.segments()[0] & 0xe000 == 0x2000)
                && ip.segments()[..2] != [0x2001, 0x0db8]
        }
    }
}

async fn advertised_candidates(
    connected: Option<&Url>,
    public_v4: Option<Ipv4Addr>,
    public_v6: Option<Ipv6Addr>,
    listeners: impl Iterator<Item = Url>,
    dns: &dyn DnsResolver,
    context: SocketContext,
) -> (Vec<Url>, BTreeSet<Url>) {
    let host = connected.and_then(Url::host_str);
    let mut urls = Vec::new();
    let mut public_targets = BTreeSet::new();
    // Bound DNS work for learned hostnames separately from attempts to connect.
    let deadline = time::Instant::now() + Duration::from_secs(3);
    for mut url in listeners.take(MAX_LEARNED_ENDPOINTS) {
        if !is_network_candidate(&url)
            || is_manual_endpoint_scheme(url.scheme())
            || normalize_advertised_quic_listener(&mut url).is_err()
            || validate_manual_url(&url).is_err()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some_and(|fragment| {
                fragment != crate::connectivity::protocol::VERIFIED_WSS_FRAGMENT
                    || url.scheme() != "wss"
            })
        {
            continue;
        }
        let literal = url
            .host_str()
            .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok());
        if literal.is_some_and(|ip| ip.is_unspecified()) {
            let ipv4 = literal.unwrap().is_ipv4();
            let mut observed = url.clone();
            if let Some(host) = host.filter(|host| {
                host.trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .map_or(true, |ip| ipv4 == ip.is_ipv4())
            }) && url.set_host(Some(host)).is_ok()
                && !urls.contains(&url)
            {
                urls.push(url);
            }
            let addr = if ipv4 {
                public_v4.map(IpAddr::V4)
            } else {
                public_v6.map(IpAddr::V6)
            };
            if urls.len() < MAX_LEARNED_ENDPOINTS
                && let Some(addr) = addr.filter(|ip| public_ip(*ip))
                && observed.set_ip_host(addr).is_ok()
                && !urls.contains(&observed)
            {
                public_targets.insert(observed.clone());
                urls.push(observed);
            }
            if urls.len() == MAX_LEARNED_ENDPOINTS {
                break;
            }
            continue;
        } else if url.host_str() != host {
            let safe = if let Some(ip) = literal {
                public_ip(ip)
            } else {
                time::timeout(
                    deadline.saturating_duration_since(time::Instant::now()),
                    resolve_url_addrs(&url, manual_default_port(&url), context.clone(), dns),
                )
                .await
                .is_ok_and(|result| {
                    result.is_ok_and(|ips| {
                        !ips.is_empty() && ips.iter().all(|addr| public_ip(addr.ip()))
                    })
                })
            };
            if !safe {
                continue;
            }
            public_targets.insert(url.clone());
        }
        if !urls.contains(&url) {
            urls.push(url);
        }
        if urls.len() == MAX_LEARNED_ENDPOINTS {
            break;
        }
    }
    (urls, public_targets)
}

pub(super) fn associate(inner: Box<dyn Tunnel>, primary: Url) -> Box<dyn Tunnel> {
    let mut info = inner.info().unwrap_or_default();
    if info.resolved_remote_addr.is_none() {
        info.resolved_remote_addr = info.remote_addr.take();
    }
    // The configured URL carries the pin, including when discovery yielded the dial address.
    info.remote_addr = Some(primary.into());
    Box::new(ResolvedManualTunnel { inner, info })
}

struct DialReservation {
    group: Arc<PeerGroup>,
    url: Url,
    failure: Option<Duration>,
    epoch: u64,
}

impl Drop for DialReservation {
    fn drop(&mut self) {
        let mut state = self.group.state.lock().unwrap();
        state.pending.remove(&self.url);
        if state.path_epoch != self.epoch {
            return;
        }
        if state.replacement.as_ref() == Some(&self.url) {
            state.replacement = None;
        }
        if let Some(interval) = self.failure {
            if state.pending.is_empty() && state.live.is_empty() {
                state.next_launch = None;
            }
            let next = RetryBackoff::after_failure(state.retries.get(&self.url), interval);
            state.retries.insert(self.url.clone(), next);
        }
    }
}

struct RefreshReservation(Arc<PeerGroup>, u64, Option<PeerId>);

impl Drop for RefreshReservation {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        if state.path_epoch != self.1 {
            return;
        }
        state.refreshing = false;
        state.next_refresh = (state.peer_id == self.2).then(|| {
            let delay = if state.peer_id.is_none() && state.discovered.values().all(Vec::is_empty) {
                Duration::from_secs(5)
            } else {
                REFRESH_INTERVAL
            };
            time::Instant::now() + delay
        });
    }
}
