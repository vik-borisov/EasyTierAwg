use std::{sync::Arc, time::Duration};

use anyhow::{Context as _, ensure};
use bytes::Bytes;
use http_body_util::Empty;
use hyper::{Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, mpsc},
};
use tokio_util::task::AbortOnDropHandle;
use url::Url;

use crate::{
    config::PeerId,
    connectivity::manual::resolve_url_addrs,
    foundation::time,
    host::dns::DnsResolver,
    socket::{
        IpVersion,
        tcp::{VirtualTcpListenerFactory, VirtualTcpSocketFactory},
        tls::{tls_client_connector, tls_server_name},
        udp::VirtualUdpSocketFactory,
    },
};

use super::{
    DataPlaneDeadline, DataPlaneRuntime, FlowData, FlowKey, FlowLease, SmoltcpEgress, SmoltcpPlane,
    TCP_ENTRY,
};

impl<H> DataPlaneRuntime<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    #[cfg(test)]
    pub(crate) fn set_exit_probe_tls(&self, connector: tokio_rustls::TlsConnector) {
        assert!(self.exit_probe_tls.set(connector).is_ok());
    }

    pub(crate) async fn exit_node_probe(
        &self,
        peer_id: PeerId,
        url: &Url,
        dns: &dyn DnsResolver,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let deadline = DataPlaneDeadline::from_timeout(timeout);
        time::timeout(timeout, async {
            let _lease = self.acquire_data_plane_ref()?;
            let (ipv4, _, generation) = self.wait_data_plane_net(deadline).await?;
            tokio::select! {
                biased;
                _ = generation.closed() => Err(generation.closed_error().into()),
                result = self.probe_exit_addresses(peer_id, url, dns, ipv4, deadline) => result,
            }
        })
        .await
        .context("exit-node HTTPS probe timed out")?
    }

    async fn probe_exit_addresses(
        &self,
        peer_id: PeerId,
        url: &Url,
        dns: &dyn DnsResolver,
        ipv4: cidr::Ipv4Inet,
        deadline: DataPlaneDeadline,
    ) -> anyhow::Result<()> {
        let addresses = resolve_url_addrs(
            url,
            443,
            self.socket_context.clone().with_ip_version(IpVersion::V4),
            dns,
        )
        .await?;
        let server_name = tls_server_name(url)?;
        #[cfg(not(test))]
        let tls = tls_client_connector()?;
        #[cfg(test)]
        let tls = match self.exit_probe_tls.get() {
            Some(connector) => connector.clone(),
            None => tls_client_connector()?,
        };
        let mut last_error = None;
        for address in addresses {
            let (local_addr, reservation) = self
                .reserve_smoltcp_tcp_source(ipv4.address(), deadline)
                .await?;
            let (sender, receiver) = mpsc::channel(32);
            let _flow = FlowLease::try_register(
                self.entries.clone(),
                FlowKey {
                    src: local_addr,
                    dst: address,
                    kind: TCP_ENTRY,
                },
                FlowData::ExitProbe {
                    peer_id,
                    inbound: sender,
                    _reservation: reservation,
                },
            )
            .context("reserving exit-node HTTPS probe flow")?;
            // Every packet from this private stack is bound to the peer,
            // including packets still queued when the flow is released.
            let plane = SmoltcpPlane::new(
                ipv4,
                self.peer_manager.clone(),
                Arc::new(Mutex::new(receiver)),
                SmoltcpEgress::ExitProbe(peer_id),
            );
            let stream = match plane.net.tcp_connect(address, local_addr.port()).await {
                Ok(stream) => stream,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            let stream = tls
                .connect(server_name.clone(), stream)
                .await
                .context("exit-node probe TLS handshake failed")?;
            return check_http_status(stream, url).await;
        }
        Err(anyhow::anyhow!(
            "exit-node probe could not connect to any IPv4 endpoint: {}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "no addresses".to_owned())
        ))
    }
}

async fn check_http_status(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    url: &Url,
) -> anyhow::Result<()> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .context("starting exit-node HTTP connection")?;
    let connection = AbortOnDropHandle::new(tokio::spawn(connection));
    let request = Request::get(&url[url::Position::BeforePath..url::Position::AfterQuery])
        .header(
            header::HOST,
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        )
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())?;
    let response = sender
        .send_request(request)
        .await
        .context("sending exit-node HTTP request")?;
    drop(sender);
    let status = response.status();
    drop(response);
    // Let HTTP close TCP when possible without extending the probe deadline.
    let _ = time::timeout(Duration::from_millis(100), connection).await;
    ensure!(
        status == StatusCode::NO_CONTENT,
        "exit-node probe expected HTTP 204, got {status}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn response_status(status: u16) -> anyhow::Result<()> {
        let (client, mut server) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(server.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /health?check=gateway HTTP/1.1\r\n"));
            let host = b"host: example.test:8443";
            assert!(request.windows(host.len()).any(|part| part == host));
            let response = format!(
                "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\nLocation: https://other.example.test/health\r\n\r\n"
            );
            server.write_all(response.as_bytes()).await.unwrap();
        });
        let url = Url::parse("https://example.test:8443/health?check=gateway").unwrap();
        let result = check_http_status(client, &url).await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn exit_probe_accepts_only_http_204() {
        response_status(204).await.unwrap();
        for status in [200, 302] {
            assert!(
                response_status(status)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains(&status.to_string())
            );
        }
    }
}
