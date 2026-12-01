use std::{net::Ipv4Addr, path::Path, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun_amneziawg::x25519::{PublicKey, StaticSecret};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};
use tokio::sync::mpsc;

use super::*;

const IP_A: Ipv4Addr = Ipv4Addr::new(10, 250, 3, 1);
const IP_B: Ipv4Addr = Ipv4Addr::new(10, 250, 3, 2);

fn write_profile(directory: &Path, name: &str, key: [u8; 32], peer: [u8; 32]) -> String {
    let path = directory.join(format!("{name}.toml"));
    let key = STANDARD.encode(key);
    let peer = STANDARD.encode(PublicKey::from(&StaticSecret::from(peer)).as_bytes());
    std::fs::write(
        &path,
        format!(
            r#"
private_key = "{key}"
peer_public_key = "{peer}"
h1 = [1000, 1004]
h2 = [2000, 2004]
h3 = [3000, 3004]
h4 = [4000, 4004]
s1 = 16
s2 = 20
s3 = 16
s4 = 24
jc = 2
jmin = 30
jmax = 70
random_trailers = true
"#
        ),
    )
    .unwrap();
    let path = toml::Value::String(path.to_str().unwrap().to_owned());
    format!("amneziawg_profile = {path}")
}

fn instance_config(
    awg_settings: &str,
    ip: Ipv4Addr,
    listener_or_peer: &str,
    secret: &str,
) -> TomlConfig {
    TomlConfig::new_from_str(&format!(
        r#"
{awg_settings}
ipv4 = "{ip}/24"
stun_servers = []
stun_servers_v6 = []
{listener_or_peer}
[network_identity]
network_name = "native-awg-overlay-test"
network_secret = "{secret}"
[flags]
no_tun = true
mtu = 1080
disable_upnp = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true
disable_sym_hole_punching = true
"#
    ))
    .unwrap()
}

fn new_instance(config: TomlConfig) -> Arc<NativeCoreInstance> {
    compose_native_core_instance(
        config,
        CoreProcessRuntime::new(),
        #[cfg(feature = "tun")]
        crate::instance::test_instance::TestInstance::new_shared_virtual_nic_registry(),
        false,
        None,
    )
    .unwrap()
}

fn new_instance_with_packet_sink(
    config: TomlConfig,
    sink: mpsc::Sender<Vec<u8>>,
) -> Arc<NativeCoreInstance> {
    use easytier_core::config::toml::ConfigLoader;

    // The injected sink stands in for TUN and must receive local datagrams
    // before the no-TUN user-space proxy can consume them.
    let mut flags = config.get_flags();
    flags.no_tun = false;
    config.set_flags(flags);
    let awg = RuntimeAwgConfig::load(&config).unwrap();
    let host_config = runtime_core_host_config();
    let normalized = CoreInstanceConfig::from_toml_with_host(&config, &host_config).unwrap();
    let global_ctx = Arc::new(GlobalCtx::new_with_runtime_config(
        config.clone(),
        &normalized,
        &host_config,
    ));
    let host = native_instance_host_with_awg(global_ctx.clone(), &awg);
    let adapters = CoreHostAdapters::new(
        host,
        native_host_runtime(),
        Arc::new(sink),
        CoreProcessRuntime::new(),
    );
    let adapters = configure_runtime_core_host_adapters(global_ctx, adapters, host_config, &awg);
    NativeCoreInstance::from_toml(config, adapters).unwrap()
}

async fn listener_url(instance: &Arc<NativeCoreInstance>) -> url::Url {
    instance.start().await.unwrap();
    let listeners = instance
        .running_listeners()
        .into_iter()
        .filter(|url| url.scheme() == "awg")
        .collect::<Vec<_>>();
    assert_eq!(listeners.len(), 1);
    assert!(listeners[0].port().is_some_and(|port| port != 0));
    listeners.into_iter().next().unwrap()
}

async fn has_direct_route(instance: &NativeCoreInstance, peer_id: u32) -> bool {
    instance
        .route_snapshots()
        .await
        .into_iter()
        .any(|route| route.peer_id == peer_id && route.next_hop_peer_id == peer_id)
}

fn ipv4_udp_packet(source: Ipv4Addr, destination: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (28 + payload.len()) as u16;
    let mut bytes = vec![0; total_len as usize];
    let mut ip = Ipv4Packet::new_unchecked(&mut bytes);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(total_len);
    ip.set_hop_limit(64);
    ip.set_next_header(IpProtocol::Udp);
    ip.set_src_addr(source);
    ip.set_dst_addr(destination);
    ip.fill_checksum();
    let mut udp = UdpPacket::new_unchecked(&mut bytes[20..]);
    udp.set_src_port(33000);
    udp.set_dst_port(33001);
    udp.set_len(total_len - 20);
    udp.payload_mut().copy_from_slice(payload);
    udp.fill_checksum(&IpAddress::Ipv4(source), &IpAddress::Ipv4(destination));
    bytes
}

#[tokio::test]
async fn native_amneziawg_links_two_overlay_nodes() {
    let profiles = tempfile::tempdir().unwrap();
    let profile_a = write_profile(profiles.path(), "alice", [17; 32], [29; 32]);
    let profile_b = write_profile(profiles.path(), "bob", [29; 32], [17; 32]);
    assert_overlay_link(&profile_a, &profile_b).await;
}

#[tokio::test]
async fn native_amneziawg_quic_links_two_overlay_nodes() {
    let profile = r#"amneziawg_protocol_imitation = "quic""#;
    assert_overlay_link(profile, profile).await;
}

async fn assert_overlay_link(profile_a: &str, profile_b: &str) {
    let (sink_a, mut packets_a) = mpsc::channel(4);
    let (sink_b, mut packets_b) = mpsc::channel(4);
    let config_a = instance_config(
        profile_a,
        IP_A,
        r#"listeners = ["awg://127.0.0.1:0"]"#,
        "shared-secret",
    );
    let instance_a = new_instance_with_packet_sink(config_a, sink_a);
    let endpoint = listener_url(&instance_a).await;
    let config_b = instance_config(
        profile_b,
        IP_B,
        &format!("listeners = []\n[[peer]]\nuri = \"{endpoint}\""),
        "shared-secret",
    );
    let instance_b = new_instance_with_packet_sink(config_b, sink_b);
    instance_b.start().await.unwrap();

    let packet_a = ipv4_udp_packet(IP_A, IP_B, b"EasyTier AWG from A to B");
    let packet_b = ipv4_udp_packet(IP_B, IP_A, b"EasyTier AWG from B to A");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let a_uses_awg = instance_a.peer_snapshots().await.into_iter().any(|peer| {
                peer.peer_id == instance_b.peer_id()
                    && peer.conns.into_iter().any(|conn| {
                        conn.tunnel
                            .is_some_and(|tunnel| tunnel.tunnel_type == "awg")
                    })
            });
            if a_uses_awg
                && has_direct_route(&instance_a, instance_b.peer_id()).await
                && has_direct_route(&instance_b, instance_a.peer_id()).await
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("AmneziaWG peer handshake or direct overlay routes timed out");

    let received = tokio::time::timeout(Duration::from_secs(5), async {
        instance_a
            .packet_plane()
            .send_ip_packet(HostPacket::copy_from_payload(&packet_a))
            .await
            .unwrap();
        instance_b
            .packet_plane()
            .send_ip_packet(HostPacket::copy_from_payload(&packet_b))
            .await
            .unwrap();
        tokio::join!(packets_a.recv(), packets_b.recv())
    })
    .await;
    instance_b.stop().await;
    instance_a.stop().await;
    let (received_a, received_b) = received.expect("AmneziaWG IPv4 overlay delivery timed out");
    assert_eq!(received_a.as_deref(), Some(packet_b.as_slice()));
    assert_eq!(received_b.as_deref(), Some(packet_a.as_slice()));
}

#[tokio::test]
async fn native_amneziawg_still_checks_the_overlay_secret() {
    let profiles = tempfile::tempdir().unwrap();
    let profile_a = write_profile(profiles.path(), "alice", [17; 32], [29; 32]);
    let profile_b = write_profile(profiles.path(), "bob", [29; 32], [17; 32]);
    let instance_a = new_instance(instance_config(
        &profile_a,
        IP_A,
        r#"listeners = ["awg://127.0.0.1:0"]"#,
        "shared-secret",
    ));
    let endpoint = listener_url(&instance_a).await;
    let mut events = instance_a
        .runtime_host::<NativeInstanceRuntimeHost>()
        .unwrap()
        .subscribe_event();
    let instance_b = new_instance(instance_config(
        &profile_b,
        IP_B,
        &format!("listeners = []\n[[peer]]\nuri = \"{endpoint}\""),
        "wrong-secret",
    ));
    instance_b.start().await.unwrap();
    let rejection = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let GlobalCtxEvent::ConnectionError(local, remote, error) =
                events.recv().await.unwrap()
            {
                assert_eq!(local, endpoint.as_str());
                assert!(remote.starts_with("awg://"));
                assert!(error.contains("network identity not match"), "{error}");
                break;
            }
        }
    })
    .await;
    let connected_peers = instance_a.connected_peers().await;
    instance_b.stop().await;
    instance_a.stop().await;
    rejection.expect("expected overlay admission rejection after the AmneziaWG handshake");
    assert!(connected_peers.is_empty());
}
