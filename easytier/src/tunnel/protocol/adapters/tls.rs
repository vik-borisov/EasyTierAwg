use std::{num::NonZeroUsize, sync::Arc, time::Duration};

use async_trait::async_trait;
use easytier_core::{
    connectivity::{
        protocol::{
            ClientProtocolUpgrader, ServerProtocolAdmission, ServerProtocolUpgrade,
            ServerProtocolUpgrader,
        },
        transport::ConnectedTransport,
    },
    socket::udp::UdpSession,
    tunnel::Tunnel,
};

use crate::{
    common::global_ctx::ArcGlobalCtx,
    socket::tcp::RuntimeTcpSocket,
    tunnel::tls_transport,
};

use super::{ClientAdapter, ServerAdapter};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SERVER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn supports_tls_scheme(scheme: &str) -> bool {
    scheme == "tcp+tls"
}

struct TlsAdapter {
    global_ctx: ArcGlobalCtx,
}

pub(super) fn client_adapter(global_ctx: &ArcGlobalCtx) -> ClientAdapter {
    Arc::new(TlsAdapter {
        global_ctx: global_ctx.clone(),
    })
}

pub(super) fn server_adapter(global_ctx: &ArcGlobalCtx) -> ServerAdapter {
    Arc::new(TlsAdapter {
        global_ctx: global_ctx.clone(),
    })
}

#[async_trait]
impl ClientProtocolUpgrader<RuntimeTcpSocket> for TlsAdapter {
    fn supports_scheme(&self, scheme: &str) -> bool {
        supports_tls_scheme(scheme)
    }

    fn connect_timeout(&self, scheme: &str) -> Option<Duration> {
        supports_tls_scheme(scheme).then_some(CONNECT_TIMEOUT)
    }

    async fn upgrade_client(
        &self,
        connected: ConnectedTransport<RuntimeTcpSocket>,
        requested_url: url::Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        let ConnectedTransport::Tcp(socket) = connected else {
            anyhow::bail!("tcp+tls protocol requires a TCP transport");
        };
        let tunnel = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tls_transport::connect(socket, requested_url, &self.global_ctx),
        )
        .await??;
        Ok(tunnel)
    }
}

#[async_trait]
impl ServerProtocolUpgrader<RuntimeTcpSocket> for TlsAdapter {
    fn supports_scheme(&self, scheme: &str) -> bool {
        supports_tls_scheme(scheme)
    }

    fn max_pending_tcp_upgrades(&self, scheme: &str) -> Option<NonZeroUsize> {
        supports_tls_scheme(scheme).then_some(NonZeroUsize::MIN)
    }

    async fn upgrade_tcp(
        &self,
        socket: RuntimeTcpSocket,
        local_url: url::Url,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        Ok(ServerProtocolUpgrade::Tunnel(
            tokio::time::timeout(
                SERVER_HANDSHAKE_TIMEOUT,
                tls_transport::accept(socket, local_url, &self.global_ctx),
            )
            .await??,
        ))
    }

    async fn upgrade_udp(
        &self,
        _session: UdpSession,
        _local_url: url::Url,
        _admission: Option<ServerProtocolAdmission>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        anyhow::bail!("tcp+tls protocol requires a TCP transport")
    }

    async fn upgrade_byte_stream(
        &self,
        _socket: RuntimeTcpSocket,
        _local_url: url::Url,
        _remote_url: Option<url::Url>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        anyhow::bail!("tcp+tls protocol requires a TCP transport")
    }
}
