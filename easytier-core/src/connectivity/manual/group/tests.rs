use super::*;
use crate::{
    config::peers::PeerRuntimeSnapshot,
    host::{packet::host_packet_channel, testkit::TestDns},
    peers::peer_manager::PortablePeerManagerConfig,
    tunnel::ring::create_ring_tunnel_pair,
};

fn url(value: &str) -> Url {
    value.parse().unwrap()
}

#[test]
fn caps_pending_dials_and_prefers_distinct_transports() {
    let urls = vec![url("tcp://a:1"), url("tcp://a:2"), url("udp://a:3")];
    let now = time::Instant::now();
    let mut state = GroupState::default();
    assert_eq!(
        state.reserve_candidate(now, urls.clone(), 2, false, |_| true),
        Some(urls[0].clone())
    );
    assert!(
        state
            .reserve_candidate(now + STAGGER / 2, urls.clone(), 2, false, |_| true)
            .is_none()
    );
    assert_eq!(
        state.reserve_candidate(now + STAGGER, urls.clone(), 2, false, |_| true),
        Some(urls[2].clone())
    );
    assert!(
        state
            .reserve_candidate(now + STAGGER * 2, urls.clone(), 2, false, |_| true)
            .is_none()
    );
    state.pending.remove(&urls[0]);
    state.retries.insert(
        urls[0].clone(),
        RetryBackoff {
            retry_at: now + MAX_RECONNECT_DELAY,
            delay: MAX_RECONNECT_DELAY,
            consecutive_failures: 1,
        },
    );
    assert_eq!(
        state.reserve_candidate(now + STAGGER * 2, urls.clone(), 2, false, |_| true),
        Some(urls[1].clone())
    );
}

#[test]
fn network_change_keeps_slots_reserved_until_old_dials_stop() {
    let endpoints = [url("awg://a:100"), url("wss://a:101/"), url("quic://a:102")];
    let group = Arc::new(PeerGroup::new(
        endpoints[0].clone(),
        endpoints[1..].to_vec(),
        &Default::default(),
    ));
    group
        .state
        .lock()
        .unwrap()
        .pending
        .extend(endpoints[..2].iter().cloned());
    let cancelled = DialReservation {
        group: group.clone(),
        url: endpoints[0].clone(),
        failure: Some(STAGGER),
        epoch: 0,
    };
    group.network_path_changed();
    {
        let mut state = group.state.lock().unwrap();
        assert_eq!(state.pending.len(), MAX_ATTEMPTS);
        assert!(
            state
                .reserve_candidate(
                    time::Instant::now(),
                    endpoints.to_vec(),
                    LIVE_LINKS,
                    false,
                    |_| true
                )
                .is_none()
        );
    }
    drop(cancelled);
    let state = group.state.lock().unwrap();
    assert_eq!(state.pending.len(), 1);
    assert!(state.retries.is_empty());
}

#[test]
fn address_retry_counts_follow_group_endpoint_backoff() {
    let primary = url("wss://primary.test:443/peer");
    let other = url("wss://other.test:443/peer");
    let group = Arc::new(PeerGroup::new(
        primary.clone(),
        vec![other.clone()],
        &Default::default(),
    ));
    let failures = |url| RetryBackoff::failure_count(group.state.lock().unwrap().retries.get(url));
    let first = "192.0.2.1:443".parse().unwrap();
    let second = "192.0.2.2:443".parse().unwrap();
    let targets = || {
        super::super::wss_dial::select_targets(vec![first, second], failures(&primary), |_| Ok(()))
            .unwrap()
    };
    assert_eq!(targets(), (first, vec![second]));
    for expected in 1..=4 {
        drop(DialReservation {
            group: group.clone(),
            url: primary.clone(),
            failure: Some(MAX_RECONNECT_DELAY),
            epoch: 0,
        });
        assert_eq!(failures(&primary), expected);
        assert_eq!(failures(&other), 0);
        assert_eq!(targets(), ([first, second][expected % 2], Vec::new()));
    }

    group.network_path_changed();
    assert_eq!(failures(&primary), 0);
    assert_eq!(targets(), (first, vec![second]));
}

#[test]
fn consumes_expired_dial_deadline_without_busy_polling() {
    let primary = url("awg://a:100");
    let group = PeerGroup::new(primary.clone(), vec![], &Default::default());
    let now = time::Instant::now();
    let deadline = now - STAGGER;
    {
        let mut state = group.state.lock().unwrap();
        state.pending.insert(primary.clone());
        state.next_launch = Some(deadline);
    }
    assert_eq!(group.staggered_dial_at(), Some(deadline));
    assert!(
        group
            .state
            .lock()
            .unwrap()
            .reserve_candidate(now, vec![primary], LIVE_LINKS, false, |_| true)
            .is_none()
    );
    assert_eq!(group.staggered_dial_at(), None);
}

#[test]
fn races_tcp_before_a_different_udp_transport() {
    let urls = vec![url("awg://a:100"), url("quic://a:101"), url("wss://a:102/")];
    let started = time::Instant::now();
    let mut state = GroupState::default();
    assert_eq!(
        state.reserve_candidate(started, urls.clone(), 2, false, |_| true),
        Some(urls[0].clone())
    );
    assert_eq!(
        state.reserve_candidate(started + STAGGER, urls.clone(), 2, false, |_| true),
        Some(urls[2].clone())
    );
}

#[test]
fn cold_probe_waits_for_degradation_or_path_recovery() {
    let urls = vec![url("tcp://a:1"), url("udp://a:2")];
    let group = PeerGroup::new(urls[0].clone(), vec![urls[1].clone()], &Default::default());
    let now = time::Instant::now();
    {
        let mut state = group.state.lock().unwrap();
        state.live.insert(urls[0].clone(), uuid::Uuid::new_v4());
        assert!(
            state
                .reserve_candidate(now, urls.clone(), 1, false, |_| true)
                .is_none()
        );
        assert_eq!(
            state.reserve_candidate(now, urls.clone(), 1, true, |_| true),
            Some(urls[1].clone())
        );
        state.pending.clear();
        state.live.clear();
        state.live.insert(urls[1].clone(), uuid::Uuid::new_v4());
        assert!(
            state
                .reserve_candidate(now + STAGGER, urls.clone(), 1, false, |_| true)
                .is_none()
        );
    }
    group.network_path_changed();
    assert_eq!(
        group
            .state
            .lock()
            .unwrap()
            .reserve_candidate(now, urls.clone(), 1, false, |_| true),
        Some(urls[0].clone())
    );
}

#[tokio::test]
async fn export_uses_advertised_ports_and_rejects_unrelated_private_hosts() {
    let primary = url("udp://127.0.0.1:10");
    let (advertised, public) = advertised_candidates(
        Some(&primary),
        Some("1.0.0.1".parse().unwrap()),
        None,
        [
            url("ws://0.0.0.0:41"),
            url("ws://127.0.0.2:43"),
            url("quic://1.1.1.1:515?allow_v2=true"),
            url("quic://1.1.1.1:516?version=2"),
            url("quic://1.1.1.1:517?allow_v2=true&version=2"),
            url("tcp://[::]:7"),
            url("udp://203.0.113.8:19"),
        ]
        .into_iter(),
        &TestDns,
        SocketContext::default(),
    )
    .await;
    assert_eq!(
        advertised,
        [
            url("ws://127.0.0.1:41"),
            url("ws://1.0.0.1:41"),
            url("quic://1.1.1.1:515")
        ]
    );
    assert!(public.contains(&url("quic://1.1.1.1:515")));
    let group = PeerGroup::new(primary.clone(), vec![], &Default::default());
    group.state.lock().unwrap().advertised = advertised.clone();
    assert_eq!(group.confirmed(), advertised);
}

fn manager() -> Arc<PeerManagerCore> {
    let mut runtime = PeerRuntimeSnapshot::default().runtime;
    runtime.core.peer_policy.encryption_required = false;
    let (sender, _) = host_packet_channel();
    Arc::new(
        PeerManagerCore::new_portable_for_test(PortablePeerManagerConfig::new(runtime), sender)
            .unwrap(),
    )
}

#[test]
fn certificate_required_bootstrap_filters_all_candidate_sources() {
    let tls = url("tcp+tls://edge:443");
    let quic = url("udp+quic://edge:443");
    let wss = url("wss://edge:443");
    let tcp = url("tcp://edge:123");
    let source = url("txt://example.net");
    let options = ManualConnectorOptions {
        has_transport_tls: true,
        ..Default::default()
    };
    let group = PeerGroup::new(tls.clone(), vec![tcp.clone(), source.clone()], &options);
    let mut state = group.state.lock().unwrap();
    state
        .discovered
        .insert(source, vec![tcp.clone(), quic.clone()]);
    state.advertised = vec![tcp.clone(), wss.clone()];
    state.history.ordered = vec![tcp.clone()];
    assert_eq!(
        group.candidates(&state),
        vec![tls.clone(), quic, wss.clone()]
    );
    let no_tls_settings = PeerGroup::new(tls, vec![wss.clone()], &Default::default());
    assert!(!no_tls_settings.accepts_transport(&wss));
    assert!(!PeerGroup::new(wss, vec![], &options).accepts_transport(&tcp));
}

#[test]
fn endpoint_verified_wss_is_strict_without_global_policy() {
    let strict_wss = url("wss://edge:443/#easytier-tls=verify");
    let legacy_wss = url("wss://edge:443/");
    let tcp = url("tcp://edge:123");
    let group = PeerGroup::new(
        strict_wss.clone(),
        vec![legacy_wss.clone(), tcp.clone()],
        &Default::default(),
    );
    assert!(group.accepts_transport(&strict_wss));
    assert!(!group.accepts_transport(&legacy_wss));
    assert!(!group.accepts_transport(&tcp));
    assert_eq!(group.candidates(&GroupState::default()), vec![strict_wss]);
}

#[tokio::test]
async fn relay_bootstrap_requires_a_session_matching_the_advertised_pin() {
    use crate::{
        peers::{
            conn::peer_session::SessionKey,
            route::{Route, RouteInterfaceBox},
        },
        proto::{core_peer::peer::Route as CoreRoute, peer_rpc::RoutePeerInfo},
    };
    struct Advertised(PeerId, [u8; 32]);
    #[async_trait]
    impl Route for Advertised {
        async fn open(&self, _: RouteInterfaceBox) -> Result<u8, ()> {
            Ok(0)
        }
        async fn close(&self) {}
        async fn get_next_hop(&self, id: PeerId) -> Option<PeerId> {
            (id == self.0).then_some(11)
        }
        async fn list_routes(&self) -> Vec<CoreRoute> {
            vec![CoreRoute {
                peer_id: self.0,
                next_hop_peer_id: 11,
                ..Default::default()
            }]
        }
        async fn list_proxy_cidrs(&self) -> BTreeSet<cidr::Ipv4Cidr> {
            Default::default()
        }
        async fn list_proxy_cidrs_v6(&self) -> BTreeSet<cidr::Ipv6Cidr> {
            Default::default()
        }
        async fn get_peer_info(&self, id: PeerId) -> Option<RoutePeerInfo> {
            (id == self.0).then(|| RoutePeerInfo {
                peer_id: id,
                noise_static_pubkey: self.1.to_vec(),
                ..Default::default()
            })
        }
        async fn get_peer_info_last_update_time(&self) -> quanta::Instant {
            quanta::Instant::now()
        }
        fn get_peer_groups(&self, _: PeerId) -> Arc<Vec<String>> {
            Default::default()
        }
    }
    let mut runtime = PeerRuntimeSnapshot::default().runtime;
    let local_key = x25519_dalek::StaticSecret::from([3; 32]);
    runtime.secure_mode = Some(crate::proto::common::SecureModeConfig {
        enabled: true,
        local_private_key: Some(BASE64.encode(local_key.to_bytes())),
        local_public_key: Some(BASE64.encode(x25519_dalek::PublicKey::from(&local_key).as_bytes())),
    });
    let (sender, _) = host_packet_channel();
    let client =
        PeerManagerCore::new_portable_for_test(PortablePeerManagerConfig::new(runtime), sender)
            .unwrap();
    let id = 121;
    let pin = [9; 32];
    client
        .get_peer_map()
        .add_route(Arc::new(Advertised(id, pin)))
        .await;
    assert!(!client.has_directly_connected_conn(id));
    let store = client.get_peer_session_store();
    let session_key = SessionKey::new(client.network_name().to_owned(), id);
    store
        .upsert_responder_session(
            &session_key,
            None,
            "aes-gcm".into(),
            "aes-gcm".into(),
            Some([1; 32]),
        )
        .unwrap();
    assert!(relay::find_pinned_peer(&client, pin).await.is_none());
    store.remove(&session_key);
    store
        .upsert_responder_session(
            &session_key,
            None,
            "aes-gcm".into(),
            "aes-gcm".into(),
            Some(pin),
        )
        .unwrap();
    let identity = relay::find_pinned_peer(&client, pin)
        .await
        .expect("matching end-to-end key should authorize the listener request");
    assert_eq!(identity.id, id);
    assert!(identity.still_authenticated(&client));
    store.remove(&session_key);
    assert!(!identity.still_authenticated(&client));
    client.clear_resources().await;
}

#[tokio::test]
async fn cached_endpoint_cannot_attach_a_peer_without_the_saved_key() {
    let client = manager();
    let remote = manager();
    let primary = url("tcp://a:10");
    let cached = url("udp://b:20");
    let group = PeerGroup::new(primary.clone(), vec![], &Default::default());
    {
        let mut state = group.state.lock().unwrap();
        state.history.key = vec![7; 32];
        state.history.ordered = vec![cached.clone()];
    }
    let (incoming, outgoing) = create_ring_tunnel_pair();
    let (_, result) = tokio::join!(
        remote.add_tunnel_as_server(incoming),
        group.admit(&client, associate(outgoing, primary), &cached, 0)
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("pinned peer requires secure mode")
    );
    assert!(!client.get_peer_map().has_peer(remote.my_peer_id()));
    assert!(group.confirmed().is_empty());
    client.clear_resources().await;
    remote.clear_resources().await;
}

#[tokio::test]
async fn connector_manager_uses_an_available_alternative_after_bootstrap_fails() {
    use crate::{
        connectivity::protocol::CoreClientProtocolUpgrader,
        host::testkit::{TestHost, TestTcpSocket},
    };
    struct Resolver;
    #[async_trait]
    impl ManualEndpointResolver for Resolver {
        async fn resolve_endpoint(&self, _: &Url) -> anyhow::Result<Url> {
            anyhow::bail!("unused by static endpoints")
        }
    }
    let client = manager();
    let remote = manager();
    let primary = url(&format!("ring://{}", uuid::Uuid::new_v4()));
    let id = uuid::Uuid::new_v4();
    let fallback = url(&format!("ring://{id}"));
    let registry = Arc::new(RingTunnelRegistry::default());
    let mut listener = registry.bind(id).unwrap();
    let options = ManualConnectorOptions {
        reconnect_interval: Duration::from_millis(50),
        peer_alternatives: BTreeMap::from([(
            primary.clone(),
            vec![url("future://edge/"), fallback.clone()],
        )]),
        ..Default::default()
    };
    let connector = ManualConnectorManager::new(
        client.clone(),
        Arc::new(TestHost::default()),
        Arc::new(TestDns),
        Arc::new(Resolver),
        Arc::new(CoreClientProtocolUpgrader::<TestTcpSocket>::new(
            Default::default(),
        )),
        registry,
        options,
        Arc::new(()),
    );
    connector.add_connector(primary.clone()).unwrap();
    connector.start();
    time::timeout(Duration::from_secs(5), async {
        remote
            .add_tunnel_as_server(listener.accept().await.unwrap().into_tunnel())
            .await
            .unwrap();
        while connector.confirmed_peer_endpoints(&primary).is_empty() {
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("configured fallback should be selected");
    assert_eq!(connector.confirmed_peer_endpoints(&primary), vec![fallback]);
    assert_eq!(
        connector.list_connectors()[0].status,
        ManualConnectorStatus::Connected
    );
    connector.stop().await;
    client.clear_resources().await;
    remote.clear_resources().await;
}

#[tokio::test]
async fn simultaneous_bootstraps_admit_only_one_overlay_identity() {
    let client = manager();
    let remotes = [manager(), manager()];
    let urls = [url("udp://a:10"), url("tcp://a:20")];
    let group = PeerGroup::new(urls[0].clone(), vec![urls[1].clone()], &Default::default());
    let dial = |i: usize| {
        let remote = remotes[i].clone();
        let (incoming, outgoing) = create_ring_tunnel_pair();
        let addr = &urls[i];
        let dial_group = &group;
        let client = client.clone();
        async move {
            let (_, result) = tokio::join!(
                remote.add_tunnel_as_server(incoming),
                dial_group.admit(&client, associate(outgoing, addr.clone()), addr, 0)
            );
            result
        }
    };
    let (first, second) = tokio::join!(dial(0), dial(1));
    assert_ne!(first.is_ok(), second.is_ok());
    assert_eq!(group.confirmed().len(), 1);
    for remote in &remotes {
        assert_eq!(
            client.get_peer_map().has_peer(remote.my_peer_id()),
            group.owns(remote.my_peer_id())
        );
    }
    client.clear_resources().await;
    for remote in remotes {
        remote.clear_resources().await;
    }
}

#[tokio::test]
async fn unreachable_unpinned_legacy_seed_can_restart_with_a_new_peer_id() {
    let client = manager();
    let previous = manager();
    let restarted = manager();
    let primary = url("udp://a:10");
    let withdrawn = url("tcp://old:20");
    let group = PeerGroup::new(primary.clone(), vec![], &Default::default());
    {
        let mut state = group.state.lock().unwrap();
        state.peer_id = Some(previous.my_peer_id());
        state.advertised = vec![withdrawn.clone()];
        state.confirmed = vec![withdrawn];
        state
            .retries
            .insert(primary.clone(), RetryBackoff::after_failure(None, STAGGER));
    }
    let (incoming, outgoing) = create_ring_tunnel_pair();
    let (_, result) = tokio::join!(
        restarted.add_tunnel_as_server(incoming),
        group.admit(&client, associate(outgoing, primary.clone()), &primary, 0)
    );
    assert_eq!(result.unwrap().0, restarted.my_peer_id());
    assert!(group.state.lock().unwrap().retries.is_empty());
    assert_eq!(group.confirmed(), vec![primary]);
    client.clear_resources().await;
    previous.clear_resources().await;
    restarted.clear_resources().await;
}
