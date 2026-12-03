//! A single-resource HTTP/3 control for two isolated lab endpoints.
//!
//! The paired client and server use only empty SETTINGS and a predetermined
//! static-table QPACK field section. No dynamic QPACK or HTTP proxying is used.

use std::io::{BufReader, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const BODY_SIZE: usize = 256 * 1024;
const DATA_SIZE: usize = 16 * 1024;
const H3_NO_ERROR: u32 = 0x100;

fn payload() -> Vec<u8> {
    let mut body = Vec::with_capacity(BODY_SIZE);
    for counter in 0..(BODY_SIZE / 32) as u32 {
        body.extend_from_slice(&Sha256::digest(counter.to_be_bytes()));
    }
    body
}

fn read_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut BufReader::new(std::fs::File::open(path)?))
        .collect::<Result<_, _>>()
        .context("reading certificate chain")
}

fn selected_alpn(connection: &Connection) -> Result<()> {
    let info = connection
        .handshake_data()
        .context("missing TLS handshake data")?;
    let info = info
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(|_| anyhow::anyhow!("unknown TLS implementation"))?;
    ensure!(info.protocol.as_deref() == Some(b"h3"), "unexpected ALPN");
    Ok(())
}

async fn exchange_settings(connection: &Connection) -> Result<(SendStream, RecvStream)> {
    let mut send = connection.open_uni().await?;
    send.write_all(&[0x00, 0x04, 0x00]).await?;
    let mut recv = connection.accept_uni().await?;
    let mut settings = [0; 3];
    recv.read_exact(&mut settings).await?;
    ensure!(
        settings == [0x00, 0x04, 0x00],
        "expected HTTP/3 control stream and empty SETTINGS"
    );
    // Both sides retain the critical control streams until connection close.
    Ok((send, recv))
}

fn request_headers(address: SocketAddr) -> Vec<u8> {
    let authority = address.to_string();
    // Header prefix, GET (17), https (23), / (1), and literal :authority (0).
    let mut fields = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, authority.len() as u8];
    fields.extend_from_slice(authority.as_bytes());
    fields
}

const RESPONSE_HEADERS: &[u8] = &[0x00, 0x00, 0xd9]; // Indexed :status 200 (25).

fn encode_varint(value: usize) -> Vec<u8> {
    if value < 64 {
        vec![value as u8]
    } else if value < 16384 {
        ((value as u16) | 0x4000).to_be_bytes().to_vec()
    } else {
        ((value as u32) | 0x8000_0000).to_be_bytes().to_vec()
    }
}

async fn read_varint(stream: &mut RecvStream) -> Result<Option<usize>> {
    let mut first = [0];
    if stream.read(&mut first).await?.is_none() {
        return Ok(None);
    }
    let size = 1 << (first[0] >> 6);
    let mut remainder = [0; 7];
    stream.read_exact(&mut remainder[..size - 1]).await?;
    let mut value = usize::from(first[0] & 0x3f);
    for byte in &remainder[..size - 1] {
        value = (value << 8) | usize::from(*byte);
    }
    Ok(Some(value))
}

async fn write_frame(stream: &mut SendStream, kind: u8, body: &[u8]) -> Result<()> {
    stream.write_all(&[kind]).await?;
    stream.write_all(&encode_varint(body.len())).await?;
    stream.write_all(body).await?;
    Ok(())
}

async fn read_frame(stream: &mut RecvStream, limit: usize) -> Result<Option<(usize, Vec<u8>)>> {
    let Some(kind) = read_varint(stream).await? else {
        return Ok(None);
    };
    let length = read_varint(stream)
        .await?
        .context("missing H3 frame length")?;
    ensure!(length <= limit, "H3 frame exceeds the test limit");
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    Ok(Some((kind, body)))
}

async fn serve_request(connection: Connection, address: SocketAddr, body: &[u8]) -> Result<()> {
    selected_alpn(&connection)?;
    let _control = exchange_settings(&connection).await?;
    let (mut send, mut recv) = connection.accept_bi().await?;
    let (kind, fields) = read_frame(&mut recv, 256)
        .await?
        .context("missing request HEADERS")?;
    ensure!(
        kind == 1 && fields == request_headers(address),
        "unexpected request"
    );
    ensure!(
        read_frame(&mut recv, 0).await?.is_none(),
        "unexpected GET body"
    );

    write_frame(&mut send, 1, RESPONSE_HEADERS).await?;
    for chunk in body.chunks(DATA_SIZE) {
        write_frame(&mut send, 0, chunk).await?;
    }
    send.finish()?;
    connection.closed().await;
    Ok(())
}

async fn serve(address: SocketAddr, cert: &str, key: &str) -> Result<()> {
    let key = rustls_pemfile::private_key(&mut BufReader::new(std::fs::File::open(key)?))?
        .context("missing PEM private key")?;
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(read_certs(cert)?, key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let endpoint = Endpoint::server(config, address)?;
    let body = Arc::new(payload());
    println!("ready");
    std::io::stdout().flush()?;
    while let Some(incoming) = endpoint.accept().await {
        let body = Arc::clone(&body);
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(8), async {
                let connection = incoming.await?;
                serve_request(connection, address, &body).await
            })
            .await;
        });
    }
    Ok(())
}

async fn fetch(
    address: SocketAddr,
    cert: &str,
    result: &mut Value,
    digest: &mut Sha256,
) -> Result<()> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in read_certs(cert)? {
        roots.add(cert)?;
    }
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let mut endpoint = Endpoint::client(bind.parse()?)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls)?,
    )));
    let connection = endpoint
        .connect(address, &address.ip().to_string())?
        .await?;
    selected_alpn(&connection)?;
    result["alpn"] = json!("h3");
    let _control = exchange_settings(&connection).await?;

    let (mut send, mut recv) = connection.open_bi().await?;
    write_frame(&mut send, 1, &request_headers(address)).await?;
    send.finish()?;
    let (kind, fields) = read_frame(&mut recv, 256)
        .await?
        .context("missing response HEADERS")?;
    ensure!(
        kind == 1 && fields == RESPONSE_HEADERS,
        "unexpected response headers"
    );
    result["http_version"] = json!("HTTP/3");
    result["status"] = json!(200);

    let mut length = 0;
    while let Some((kind, frame)) = read_frame(&mut recv, BODY_SIZE).await? {
        ensure!(kind == 0, "expected HTTP/3 DATA");
        length += frame.len();
        ensure!(length <= BODY_SIZE, "response exceeds the control size");
        digest.update(&frame);
        result["bytes"] = json!(length);
    }
    connection.close(H3_NO_ERROR.into(), b"");
    ensure!(length == BODY_SIZE, "unexpected response length");
    Ok(())
}

fn parse_address(ip: &str, port: &str) -> Result<SocketAddr> {
    Ok(SocketAddr::new(
        ip.parse().context("invalid lab IP")?,
        port.parse().context("invalid port")?,
    ))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, ip, port, cert, key] if command == "serve" => {
            serve(parse_address(ip, port)?, cert, key).await
        }
        [command, ip, port, cert, timeout] if command == "probe" => {
            let address = parse_address(ip, port)?;
            let timeout = Duration::from_millis(timeout.parse().context("invalid timeout")?);
            let mut result = json!({
                "protocol": "h3", "alpn": null, "http_version": null,
                "status": null, "bytes": 0, "sha256": null, "ok": false,
            });
            let mut digest = Sha256::new();
            let expected = Sha256::digest(payload());
            let start = Instant::now();
            let outcome =
                tokio::time::timeout(timeout, fetch(address, cert, &mut result, &mut digest)).await;
            let actual = digest.finalize();
            if result["bytes"] != 0 {
                result["sha256"] = json!(format!("{actual:x}"));
            }
            match outcome {
                Ok(Ok(())) if actual == expected => result["ok"] = json!(true),
                Ok(Ok(())) => result["error"] = json!("unexpected_response"),
                Ok(Err(error)) => {
                    result["error"] = json!("h3_error");
                    result["detail"] = json!(format!("{error:#}"));
                }
                Err(_) => result["error"] = json!("timeout"),
            }
            result["elapsed_ms"] = json!(start.elapsed().as_secs_f64() * 1000.0);
            println!("{result}");
            if result["ok"] != true {
                std::process::exit(1);
            }
            Ok(())
        }
        _ => bail!("expected `serve IP PORT CERT KEY` or `probe IP PORT CERT TIMEOUT_MS`"),
    }
}
