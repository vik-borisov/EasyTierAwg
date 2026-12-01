use std::{fs::File, io::BufReader, path::Path, sync::Arc};

use easytier_core::{
    socket::tcp::VirtualTcpSocket,
    tunnel::{
        Tunnel,
        framed::{FramedReader, FramedWriter},
        wrapper::TunnelWrapper,
    },
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::{
    common::global_ctx::ArcGlobalCtx, proto::common::TunnelInfo, socket::tcp::RuntimeTcpSocket,
};

const MAX_TLS_TUNNEL_PACKET_SIZE: usize = 65_535;

fn tls_roots(ca_certificate: Option<&Path>) -> anyhow::Result<rustls::RootCertStore> {
    let mut roots =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_certificate {
        let file = File::open(path)?;
        for certificate in rustls_pemfile::certs(&mut BufReader::new(file)) {
            roots.add(certificate?)?;
        }
    }
    Ok(roots)
}

pub(crate) fn client_config(global_ctx: &ArcGlobalCtx) -> anyhow::Result<rustls::ClientConfig> {
    let tls = global_ctx.config.transport_tls();
    let roots = tls_roots(
        tls.as_ref()
            .and_then(|config| config.ca_certificate.as_deref()),
    )?;
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth())
}

pub(crate) fn server_config(global_ctx: &ArcGlobalCtx) -> anyhow::Result<rustls::ServerConfig> {
    let tls = global_ctx.config.transport_tls().ok_or_else(|| {
        anyhow::anyhow!("tcp+tls listener requires [transport_tls] certificate and private_key")
    })?;
    let certificate_path = tls
        .certificate
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("tcp+tls listener requires transport_tls.certificate"))?;
    let private_key_path = tls
        .private_key
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("tcp+tls listener requires transport_tls.private_key"))?;

    let certificates = rustls_pemfile::certs(&mut BufReader::new(File::open(certificate_path)?))
        .collect::<Result<Vec<_>, _>>()?;
    anyhow::ensure!(
        !certificates.is_empty(),
        "transport TLS certificate file is empty"
    );
    let private_key =
        rustls_pemfile::private_key(&mut BufReader::new(File::open(private_key_path)?))?
            .ok_or_else(|| anyhow::anyhow!("transport TLS private key file is empty"))?;

    Ok(rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certificates, private_key)?)
}

pub(crate) async fn connect(
    socket: RuntimeTcpSocket,
    remote_url: url::Url,
    global_ctx: &ArcGlobalCtx,
) -> anyhow::Result<Box<dyn Tunnel>> {
    let peer_addr = socket.peer_addr()?;
    let local_addr = socket.local_addr()?;
    let server_name = super::tls::server_name(&remote_url)?;
    let stream = TlsConnector::from(Arc::new(client_config(global_ctx)?))
        .connect(server_name, socket)
        .await?;
    let (read, write) = tokio::io::split(stream);
    let resolved = super::build_url_from_socket_addr(&peer_addr.to_string(), "tcp+tls");
    let info = TunnelInfo {
        tunnel_type: "tcp+tls".to_owned(),
        local_addr: Some(
            super::build_url_from_socket_addr(&local_addr.to_string(), "tcp+tls").into(),
        ),
        remote_addr: Some(remote_url.into()),
        resolved_remote_addr: Some(resolved.into()),
    };
    Ok(Box::new(TunnelWrapper::new(
        FramedReader::new(read, MAX_TLS_TUNNEL_PACKET_SIZE),
        FramedWriter::new(write),
        Some(info),
    )))
}
pub(crate) async fn accept(
    socket: RuntimeTcpSocket,
    local_url: url::Url,
    global_ctx: &ArcGlobalCtx,
) -> anyhow::Result<Box<dyn Tunnel>> {
    let peer_addr = socket.peer_addr()?;
    let _ = socket.local_addr()?;
    let stream = TlsAcceptor::from(Arc::new(server_config(global_ctx)?))
        .accept(socket)
        .await?;
    let (read, write) = tokio::io::split(stream);
    let remote_url = super::build_url_from_socket_addr(&peer_addr.to_string(), "tcp+tls");
    let info = TunnelInfo {
        tunnel_type: "tcp+tls".to_owned(),
        local_addr: Some(local_url.into()),
        remote_addr: Some(remote_url.clone().into()),
        resolved_remote_addr: Some(remote_url.into()),
    };
    Ok(Box::new(TunnelWrapper::new(
        FramedReader::new(read, MAX_TLS_TUNNEL_PACKET_SIZE),
        FramedWriter::new(write),
        Some(info),
    )))
}
