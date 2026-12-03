use std::io::ErrorKind;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, ensure};
use quinn::crypto::rustls::HandshakeData;
use quinn::{
    ClientConfig, ConnectError, Connection, Endpoint, EndpointConfig, ServerConfig, TokioRuntime,
    TransportConfig, congestion::BbrConfig,
};

mod tls {
    include!(env!("EASYTIER_TLS_SOURCE"));
}

mod native {
    use super::*;

    include!(env!("EASYTIER_QUIC_SOURCE"));

    pub(super) fn client() -> anyhow::Result<ClientConfig> {
        tunnel_client_config(false)
    }

    pub(super) fn server() -> anyhow::Result<ServerConfig> {
        tunnel_server_config()
    }

    pub(super) fn endpoint() -> EndpointConfig {
        tunnel_endpoint_config()
    }
}

const V2: u32 = 0x6b33_43cf;
const LOOPBACK: &str = "127.0.0.1:0";
const PEER_NAME: &str = "quic.lab.test";
const PAYLOAD: &[u8] = b"gsd 018 loopback";

fn endpoint(config: EndpointConfig, server: Option<ServerConfig>) -> anyhow::Result<Endpoint> {
    Ok(Endpoint::new(
        config,
        server,
        UdpSocket::bind(LOOPBACK)?,
        Arc::new(TokioRuntime),
    )?)
}

fn has_no_alpn(connection: &Connection) -> bool {
    connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .is_some_and(|data| data.protocol.is_none())
}

async fn v1() -> anyhow::Result<()> {
    let server = endpoint(native::endpoint(), Some(native::server()?))?;
    let client = endpoint(native::endpoint(), None)?;
    let dial = client.connect_with(native::client()?, server.local_addr()?, PEER_NAME)?;
    let accept = async {
        let incoming = server
            .accept()
            .await
            .context("expected an inbound connection")?;
        Ok::<_, anyhow::Error>(incoming.await?)
    };
    let (left, right) = tokio::try_join!(async { Ok::<_, anyhow::Error>(dial.await?) }, accept)?;
    ensure!(has_no_alpn(&left) && has_no_alpn(&right), "unexpected ALPN");
    let (mut client_send, mut client_recv) = left.open_bi().await?;
    client_send.write_all(PAYLOAD).await?;
    client_send.finish()?;
    let (mut server_send, mut server_recv) = right.accept_bi().await?;
    ensure!(
        server_recv.read_to_end(4096).await? == PAYLOAD,
        "request mismatch"
    );
    server_send.write_all(PAYLOAD).await?;
    server_send.finish()?;
    ensure!(
        client_recv.read_to_end(4096).await? == PAYLOAD,
        "response mismatch"
    );
    println!("native-v1: handshake and bidirectional QUIC stream verified; ALPN absent");
    Ok(())
}

async fn reject_v2(label: &str, config: EndpointConfig) -> anyhow::Result<()> {
    let receiver = UdpSocket::bind(LOOPBACK)?;
    receiver.set_nonblocking(true)?;
    let endpoint = endpoint(config, None)?;
    let mut client = native::client()?;
    client.version(V2);
    ensure!(
        matches!(
            endpoint.connect_with(client, receiver.local_addr()?, PEER_NAME),
            Err(ConnectError::UnsupportedVersion)
        ),
        "expected synchronous UnsupportedVersion for {label}",
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    ensure!(
        matches!(receiver.recv(&mut [0; 2048]), Err(error) if error.kind() == ErrorKind::WouldBlock),
        "unexpected UDP datagram for {label}",
    );
    println!("{label}: UnsupportedVersion; UDP datagrams=0");
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(8), v1()).await??;
    reject_v2("native-v2", native::endpoint()).await?;
    reject_v2(
        "forced-v2-endpoint",
        native::endpoint_config_with_versions(vec![V2]),
    )
    .await?;
    Ok(())
}
