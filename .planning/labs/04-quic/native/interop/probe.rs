use std::{env, fs, net::UdpSocket, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, ensure};
use quinn::{ClientConfig, Endpoint, EndpointConfig, ServerConfig, TokioRuntime, TransportConfig};
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn_proto::{ConnectionId, QUIC_VERSION_2};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

// Exact endpoint version selection and transport settings from the prepared EasyTier source.
include!(env!("NATIVE_QUIC_SETTINGS"));

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    s.as_bytes().chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn tls_server(dir: &Path) -> anyhow::Result<ServerConfig> {
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(fs::read(dir.join("cert.der"))?)],
            PrivatePkcs8KeyDer::from(fs::read(dir.join("key.der"))?).into())?;
    let mut cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    cfg.transport_config(transport_config());
    Ok(cfg)
}

fn tls_client(dir: &Path) -> anyhow::Result<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(fs::read(dir.join("ca.der"))?))?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    cfg.version(NATIVE_TUNNEL_VERSION);
    cfg.transport_config(transport_config());
    Ok(cfg)
}

fn vectors(dir: &Path) -> anyhow::Result<()> {
    let crypto = tls_server(dir)?.crypto;
    let cid = ConnectionId::new(&hex("8394c8f03e515708"));
    let keys = crypto.initial_keys(QUIC_VERSION_2, &cid)
        .map_err(|_| anyhow::anyhow!("backend rejected the RFC 9369 wire version"))?;
    let header = hex("d36b3343cf088394c8f03e5157080000449e00000002");
    let payload = hex("
        060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
        04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
        616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
        04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
        baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
        0d0010000e0403050306030203080408 050806002d00020101001c0002400100
        3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
        75300901100f088394c8f03e51570806 048000ffff");
    let mut packet = header.clone();
    packet.extend_from_slice(&payload);
    packet.resize(header.len() + 1162 + keys.packet.remote.tag_len(), 0);
    keys.packet.remote.encrypt(2, &mut packet, header.len());
    keys.header.remote.encrypt(header.len() - 4, &mut packet);
    ensure!(packet == hex(include_str!("rfc9369-client-initial.hex")), "RFC 9369 A.2");

    let header = hex("d16b3343cf0008f067a5502a4262b50040750001");
    let mut packet = header.clone();
    packet.extend(hex("
        02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
        88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
        0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
        020304"));
    packet.resize(packet.len() + keys.packet.local.tag_len(), 0);
    keys.packet.local.encrypt(1, &mut packet, header.len());
    keys.header.local.encrypt(header.len() - 2, &mut packet);
    ensure!(packet == hex("
        dc6b3343cf0008f067a5502a4262b500 4075d92faaf16f05d8a4398c47089698
        baeea26b91eb761d9b89237bbf872630 17915358230035f7fd3945d88965cf17
        f9af6e16886c61bfc703106fbaf3cb4c fa52382dd16a393e42757507698075b2
        c984c707f0a0812d8cd5a6881eaf21ce da98f4bd23f6fe1a3e2c43edd9ce7ca8
        4bed8521e2e140"), "RFC 9369 A.3");
    let retry = hex("cf6b3343cf0008f067a5502a4262b5746f6b656e");
    ensure!(crypto.retry_tag(QUIC_VERSION_2, &cid, &retry)
        == hex("c8646ce8bfe33952d955543665dcc7b6").as_slice(), "RFC 9369 A.4");
    println!("RFC9369 A.2 client Initial, A.3 server Initial, A.4 Retry: passed");
    Ok(())
}

async fn run(role: &str, dir: &Path, port: Option<u16>) -> anyhow::Result<()> {
    if role == "vectors" { return vectors(dir); }
    let server = role == "server";
    let endpoint = Endpoint::new(tunnel_endpoint_config(),
        if server { Some(tls_server(dir)?) } else { None },
        UdpSocket::bind("127.0.0.1:0")?, Arc::new(TokioRuntime))?;
    let conn = if server {
        println!("READY {}", endpoint.local_addr()?.port());
        let first = endpoint.accept().await.context("expected inbound connection")?;
        first.retry().context("send standard Retry")?;
        endpoint.accept().await.context("expected retry response")?.await?
    } else {
        endpoint.connect_with(tls_client(dir)?, ([127,0,0,1],port.context("missing port")?).into(),
                              "dpi008.lab.test")?.await?
    };
    let info = conn.handshake_data().and_then(|v| v.downcast::<HandshakeData>().ok()).context("TLS data")?;
    ensure!(info.protocol.is_none(), "unexpected ALPN");
    let (mut send, mut recv) = if server {conn.accept_bi().await?} else {conn.open_bi().await?};
    let request = b"RFC9369 interoperability request";
    let response = b"RFC9369 interoperability response";
    if server {
        ensure!(recv.read_to_end(256).await? == request, "request differs");
        send.write_all(response).await?;
        send.finish()?;
        ensure!(send.stopped().await?.is_none(), "response stream reset");
    } else {
        send.write_all(request).await?;
        send.finish()?;
        ensure!(recv.read_to_end(256).await? == response, "response differs");
    }
    println!("OK bidirectional stream; ALPN absent; role={role}");
    conn.close(0u32.into(), b"complete");
    endpoint.wait_idle().await;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    tokio::time::timeout(Duration::from_secs(8),
        run(&args[0], Path::new(&args[1]), args.get(2).map(|p| p.parse()).transpose()?)).await?
}
