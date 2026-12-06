use std::{env, error::Error, fs, io, net::UdpSocket, path::Path, sync::Arc, time::Duration};

use ::rustls::{
    CipherSuite, NamedGroup,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use quinn::{Endpoint, EndpointConfig, QUIC_VERSION_2, TokioRuntime, crypto::rustls};

const ALPN: &[u8] = b"quinn-phase06";
const SIZE: usize = 65536;
const MARKER: [u8; 1] = [0xff];

fn payload(mask: u8) -> Vec<u8> {
    (0..SIZE).map(|offset| offset as u8 ^ mask).collect()
}

fn version(number: &str) -> u32 {
    match number {
        "default" | "1" => 1,
        "2" => QUIC_VERSION_2,
        _ => panic!("unsupported test version {number}"),
    }
}

fn provider(client: bool) -> Arc<::rustls::crypto::CryptoProvider> {
    #[cfg(feature = "rustls-aws-lc-rs")]
    let mut provider = ::rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(feature = "rustls-ring")]
    #[allow(deprecated)]
    let mut provider = ::rustls::crypto::ring::default_provider();
    provider.cipher_suites.retain(|suite| suite.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256);
    let force_hrr = client && env::var("QUINN_FORCE_HRR").as_deref() == Ok("yes");
    provider.kx_groups.retain(|group| {
        group.name() == NamedGroup::X25519 || force_hrr && group.name() == NamedGroup::secp256r1
    });
    if force_hrr {
        provider.kx_groups.sort_by_key(|group| group.name() != NamedGroup::secp256r1);
    }
    Arc::new(provider)
}

fn endpoint(
    supported: Vec<u32>,
    server: Option<quinn::ServerConfig>,
) -> Result<Endpoint, Box<dyn Error>> {
    let mut config = EndpointConfig::default();
    config.supported_versions(supported);
    config.compatible_version_negotiation(env::var("QUINN_CVN").as_deref() != Ok("no"));
    Ok(Endpoint::new(
        config,
        server,
        UdpSocket::bind("127.0.0.1:0")?,
        Arc::new(TokioRuntime),
    )?)
}

async fn serve(
    supported: Vec<u32>,
    config: quinn::ServerConfig,
    retry: bool,
    key_update: bool,
) -> Result<(), Box<dyn Error>> {
    let endpoint = endpoint(supported, Some(config))?;
    println!("READY {}", endpoint.local_addr()?.port());
    let mut incoming = endpoint.accept().await.ok_or("server endpoint closed")?;
    if retry {
        incoming.retry()?;
        incoming = endpoint.accept().await.ok_or("server endpoint closed after Retry")?;
    }

    let connection = incoming.await?;
    let (mut send, mut receive) = connection.accept_bi().await?;
    if key_update {
        let mut marker = [0];
        receive.read_exact(&mut marker).await?;
        assert_eq!(marker, MARKER);
        send.write_all(&MARKER).await?;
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
    connection.close(0u32.into(), b"06-05 complete");
    endpoint.wait_idle().await;
    Ok(())
}

async fn connect(
    supported: Vec<u32>,
    config: quinn::ClientConfig,
    relay_port: u16,
    key_update: bool,
    early: bool,
) -> Result<(), Box<dyn Error>> {
    let endpoint = endpoint(supported, None)?;
    endpoint.set_default_client_config(config);
    let connecting = endpoint.connect(([127, 0, 0, 1], relay_port).into(), "localhost")?;
    let (connection, mut send, mut receive, sent_request) = if early {
        let connection = connecting.into_0rtt().map_err(|_| "no 0-RTT ticket")?;
        let (mut send, receive) = connection.open_bi().await?;
        // A short prefix fits in the Initial flight even when the flow controller gates more data.
        let request = payload(0);
        let prefix = send.write_all(&request[..32]).await;
        connection.authenticated().await?;
        let suffix = match prefix {
            Ok(()) => send.write_all(&request[32..]).await,
            Err(error) => Err(error),
        };
        match suffix {
            Ok(()) => {
                println!("EARLY 1");
                (connection, send, receive, true)
            }
            Err(quinn::WriteError::ZeroRttRejected) => {
                println!("EARLY 0");
                let (send, receive) = connection.open_bi().await?;
                (connection, send, receive, false)
            }
            Err(error) => return Err(error.into()),
        }
    } else {
        let connection = connecting.await?;
        let (send, receive) = connection.open_bi().await?;
        (connection, send, receive, false)
    };
    if key_update {
        send.write_all(&MARKER).await?;
        let mut marker = [0];
        receive.read_exact(&mut marker).await?;
        assert_eq!(marker, MARKER);
        connection.force_key_update();
    }
    if !sent_request {
        send.write_all(&payload(0)).await?;
    }
    let mut response = vec![0; SIZE];
    receive.read_exact(&mut response).await?;
    assert_eq!(response, payload(0xff));
    send.write_all(&[1]).await?;
    send.finish()?;
    println!("PASS {SIZE} {SIZE}");
    connection.closed().await;
    endpoint.wait_idle().await;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(30), run()).await?
}

async fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [role, supported, initial, retry, relay_port, cert_dir, key_update] = args.as_slice() else {
        return Err("expected role, supported, initial, retry, relay port, cert dir, key update".into());
    };
    let supported: Vec<_> = supported.split(',').map(version).collect();
    let initial = version(initial);
    let retry = retry == "yes";
    let key_update = key_update == "yes";
    let resumption = env::var("QUINN_SEED_AND_RESUME").as_deref() == Ok("yes");
    let cert_dir = Path::new(cert_dir);
    let cert = CertificateDer::from(fs::read(cert_dir.join("cert.der"))?);
    if role == "server" {
        let key = PrivatePkcs8KeyDer::from(fs::read(cert_dir.join("key.der"))?);
        let mut tls = ::rustls::ServerConfig::builder_with_provider(provider(false))
            .with_protocol_versions(&[&::rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.key_log = Arc::new(::rustls::KeyLogFile::new());
        if resumption {
            tls.max_early_data_size = u32::MAX;
        }
        let config = quinn::ServerConfig::with_crypto(Arc::new(
            rustls::QuicServerConfig::try_from(tls)?,
        ));
        if resumption {
            let mut seed_order = supported.clone();
            seed_order.sort_by_key(|value| *value != initial);
            serve(seed_order, config.clone(), false, false).await?;
        }
        serve(supported, config, retry, key_update).await?;
    } else if role == "client" {
        let mut roots = ::rustls::RootCertStore::empty();
        roots.add(cert)?;
        let mut tls = ::rustls::ClientConfig::builder_with_provider(provider(true))
            .with_protocol_versions(&[&::rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.key_log = Arc::new(::rustls::KeyLogFile::new());
        tls.enable_early_data = resumption;
        let mut config = quinn::ClientConfig::new(Arc::new(rustls::QuicClientConfig::try_from(tls)?));
        if initial != 1 || args[2] != "default" {
            config.version(initial);
        }
        let port = relay_port.parse()?;
        if resumption {
            connect(supported.clone(), config.clone(), port, false, false).await?;
            let mut next = String::new();
            io::stdin().read_line(&mut next)?;
            connect(supported, config, next.trim().parse()?, key_update, true).await?;
        } else {
            connect(supported, config, port, key_update, false).await?;
        }
    } else {
        return Err("expected client or server role".into());
    }
    Ok(())
}
