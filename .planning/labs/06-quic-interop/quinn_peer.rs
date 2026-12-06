use std::{error::Error, fs, net::UdpSocket, path::Path, sync::Arc, time::Duration};

use quinn::{Endpoint, EndpointConfig, QUIC_VERSION_2, TokioRuntime, crypto::rustls};
use ::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

const ALPN: &[u8] = b"quinn-phase06";
const SIZE: usize = 65536;
const KEY_UPDATE_MARKER: [u8; 1] = [0xff];

fn payload(mask: u8) -> Vec<u8> {
    (0..SIZE).map(|offset| offset as u8 ^ mask).collect()
}

fn version(number: &str) -> u32 {
    match number {
        "1" => 1,
        "2" => QUIC_VERSION_2,
        _ => panic!("unsupported test version {number}"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(10), run()).await?
}

async fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [role, supported, initial, retry, relay_port, cert_dir, key_update] = args.as_slice()
    else {
        return Err("expected role, supported, initial, retry, relay port, cert dir, key update".into());
    };
    let key_update = key_update == "yes";

    let cert_dir = Path::new(cert_dir);
    let cert = CertificateDer::from(fs::read(cert_dir.join("cert.der"))?);
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let mut endpoint_config = EndpointConfig::default();
    endpoint_config.supported_versions(supported.split(',').map(version).collect());

    if role == "server" {
        let key = PrivatePkcs8KeyDer::from(fs::read(cert_dir.join("key.der"))?);
        let mut tls = ::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let server = quinn::ServerConfig::with_crypto(Arc::new(
            rustls::QuicServerConfig::try_from(tls)?,
        ));
        let endpoint = Endpoint::new(endpoint_config, Some(server), socket, Arc::new(TokioRuntime))?;
        println!("READY {}", endpoint.local_addr()?.port());
        let mut incoming = endpoint.accept().await.ok_or("server endpoint closed")?;
        if retry == "yes" {
            incoming.retry()?;
            incoming = endpoint.accept().await.ok_or("server endpoint closed after Retry")?;
        }
        let connection = incoming.await?;
        let (mut send, mut receive) = connection.accept_bi().await?;
        if key_update {
            let mut marker = [0];
            receive.read_exact(&mut marker).await?;
            assert_eq!(marker, KEY_UPDATE_MARKER);
            send.write_all(&KEY_UPDATE_MARKER).await?;
        }
        let mut request = vec![0; SIZE];
        receive.read_exact(&mut request).await?;
        assert_eq!(request, payload(0));
        if key_update {
            connection.force_key_update();
        }
        send.write_all(&payload(0xff)).await?;
        send.finish()?;
        let mut receipt = [0];
        receive.read_exact(&mut receipt).await?;
        assert_eq!(receipt, [1]);
        println!("PASS {SIZE} {SIZE}");
        connection.close(0u32.into(), b"phase 06 complete");
        endpoint.wait_idle().await;
    } else {
        let mut roots = ::rustls::RootCertStore::empty();
        roots.add(cert)?;
        let mut tls = ::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut client = quinn::ClientConfig::new(Arc::new(rustls::QuicClientConfig::try_from(tls)?));
        if initial != "default" {
            client.version(version(initial));
        }
        let endpoint = Endpoint::new(endpoint_config, None, socket, Arc::new(TokioRuntime))?;
        endpoint.set_default_client_config(client);
        let remote = format!("127.0.0.1:{relay_port}").parse()?;
        let connection = endpoint.connect(remote, "localhost")?.await?;
        let (mut send, mut receive) = connection.open_bi().await?;
        if key_update {
            send.write_all(&KEY_UPDATE_MARKER).await?;
            let mut marker = [0];
            receive.read_exact(&mut marker).await?;
            assert_eq!(marker, KEY_UPDATE_MARKER);
            connection.force_key_update();
        }
        send.write_all(&payload(0)).await?;
        let mut response = vec![0; SIZE];
        receive.read_exact(&mut response).await?;
        assert_eq!(response, payload(0xff));
        send.write_all(&[1]).await?;
        send.finish()?;
        println!("PASS {SIZE} {SIZE}");
        connection.closed().await;
        endpoint.wait_idle().await;
    }
    Ok(())
}
