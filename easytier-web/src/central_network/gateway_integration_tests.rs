use super::*;
use easytier_core::{
    config::toml::PeerConfig,
    socket::SocketListener,
    tunnel::{ring::create_ring_tunnel_pair, wrapper::TunnelWrapper},
};
use easytier_proto::common::{SecureModeConfig, TunnelInfo};
use tokio::time::{Duration, timeout};
use tokio_util::task::AbortOnDropHandle;

#[derive(Debug)]
struct MemoryListener(tokio::sync::mpsc::UnboundedReceiver<Box<dyn Tunnel>>);

#[async_trait]
impl SocketListener for MemoryListener {
    type Accepted = Box<dyn Tunnel>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        self.0
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("test listener closed"))
    }

    fn local_url(&self) -> url::Url {
        "ring://secure-gateway".parse().unwrap()
    }
}

fn client_instance(
    intent: &CentralNetworkIntent,
    private_key: u8,
    pinned_key: Option<[u8; 32]>,
    secret: &str,
) -> Arc<NativeCoreInstance> {
    let config = TomlConfigLoader::default();
    config.set_network_identity(NetworkIdentity::new(
        intent.network_name.clone(),
        secret.to_owned(),
    ));
    config.set_listeners(vec![]);
    config.set_dhcp(false);
    let mut flags = config.get_flags();
    flags.no_tun = true;
    flags.bind_device = false;
    config.set_flags(flags);
    let private = x25519_dalek::StaticSecret::from([private_key; 32]);
    let public = x25519_dalek::PublicKey::from(&private);
    config.set_secure_mode(Some(SecureModeConfig {
        enabled: true,
        local_private_key: Some(
            base64::engine::general_purpose::STANDARD.encode(private.as_bytes()),
        ),
        local_public_key: Some(base64::engine::general_purpose::STANDARD.encode(public.as_bytes())),
    }));
    if let Some(key) = pinned_key {
        config.set_peers(vec![PeerConfig {
            uri: "ring://secure-gateway".parse().unwrap(),
            peer_public_key: Some(base64::engine::general_purpose::STANDARD.encode(key)),
            alternatives: Vec::new(),
        }]);
    }
    create_native_instance(config).unwrap()
}

async fn connect_through_shared_listener(
    instance: &NativeCoreInstance,
    incoming: &tokio::sync::mpsc::UnboundedSender<Box<dyn Tunnel>>,
) -> Result<(u32, uuid::Uuid), PeerError> {
    let (client, server) = create_ring_tunnel_pair();
    incoming.send(server).unwrap();
    let (reader, writer) = client.split();
    let tunnel = TunnelWrapper::new(
        reader,
        writer,
        Some(TunnelInfo {
            tunnel_type: "ring".to_owned(),
            remote_addr: Some(url::Url::parse("ring://secure-gateway").unwrap().into()),
            ..Default::default()
        }),
    );
    timeout(
        Duration::from_secs(8),
        instance.peer_manager().add_client_tunnel(Box::new(tunnel)),
    )
    .await
    .expect("memory Gateway admission must terminate")
}

#[tokio::test]
async fn shared_listener_routes_pinned_and_unpinned_secure_tenants_and_enforces_secrets() {
    let manager = Arc::new(NetworkInstanceManager::new(GatewayConfig {
        peer_url: "tcp://localhost:22020".to_owned(),
        relay_data: false,
    }));
    let mut first = super::tests::gateway_intent(Uuid::from_u128(101), "gateway-tenant-one");
    first.secure_mode = true;
    first.network_secret = "tenant-one-test-secret".to_owned();
    let mut second = super::tests::gateway_intent(Uuid::from_u128(102), "gateway-tenant-two");
    second.user_id = first.user_id + 1;
    second.secure_mode = true;
    second.network_secret = "tenant-two-test-secret".to_owned();
    manager.reconcile(&first).await;
    manager.reconcile(&second).await;
    let first_key = manager
        .state
        .read()
        .await
        .by_key
        .get(&GatewayRuntimeKey::from_intent(&first))
        .unwrap()
        .runtime
        .routing_public_key()
        .unwrap();

    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let mut listener = listener::GatewayListener::new(MemoryListener(receiver), manager.clone());
    listener.listen().await.unwrap();
    let listener_task = AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            let _web_tunnel = listener.accept().await.unwrap();
        }
    }));

    let pinned = client_instance(&first, 31, Some(first_key), &first.network_secret);
    let unpinned = client_instance(&second, 32, None, &second.network_secret);
    let rejected = client_instance(&second, 33, None, "incorrect-test-secret");
    pinned.start().await.unwrap();
    unpinned.start().await.unwrap();
    rejected.start().await.unwrap();

    let first_connection = connect_through_shared_listener(&pinned, &sender)
        .await
        .unwrap();
    let second_connection = connect_through_shared_listener(&unpinned, &sender)
        .await
        .unwrap();
    assert_ne!(first_connection.0, second_connection.0);
    assert!(
        connect_through_shared_listener(&rejected, &sender)
            .await
            .is_err()
    );

    timeout(Duration::from_secs(2), async {
        loop {
            let first_peers = manager
                .observe_network(first.user_id, first.id)
                .await
                .unwrap();
            let second_peers = manager
                .observe_network(second.user_id, second.id)
                .await
                .unwrap();
            let first_ids = first_peers
                .connections
                .iter()
                .map(|connection| connection.peer_id)
                .collect::<Vec<_>>();
            let second_ids = second_peers
                .connections
                .iter()
                .map(|connection| connection.peer_id)
                .collect::<Vec<_>>();
            if first_ids.contains(&pinned.peer_manager().my_peer_id())
                && second_ids.contains(&unpinned.peer_manager().my_peer_id())
            {
                assert!(!first_ids.contains(&unpinned.peer_manager().my_peer_id()));
                assert!(!second_ids.contains(&pinned.peer_manager().my_peer_id()));
                assert!(!second_ids.contains(&rejected.peer_manager().my_peer_id()));
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("each authenticated peer must appear only in its selected tenant");

    drop(listener_task);
    pinned.stop().await;
    unpinned.stop().await;
    rejected.stop().await;
    manager.remove(first.user_id, first.id).await;
    manager.remove(second.user_id, second.id).await;
}
