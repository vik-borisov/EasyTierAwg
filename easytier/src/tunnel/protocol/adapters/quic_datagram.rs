use std::sync::Arc;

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
    tunnel::quic_datagram::{self, QuicDatagramAcceptedSession},
};

use super::{ClientAdapter, ServerAdapter};

struct QuicDatagramAdapter {
    global_ctx: ArcGlobalCtx,
}

pub(super) fn client_adapter(global_ctx: &ArcGlobalCtx) -> ClientAdapter {
    Arc::new(QuicDatagramAdapter {
        global_ctx: global_ctx.clone(),
    })
}

pub(super) fn server_adapter(global_ctx: &ArcGlobalCtx) -> ServerAdapter {
    Arc::new(QuicDatagramAdapter {
        global_ctx: global_ctx.clone(),
    })
}

#[async_trait]
impl ClientProtocolUpgrader<RuntimeTcpSocket> for QuicDatagramAdapter {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == "udp+quic"
    }

    async fn upgrade_client(
        &self,
        connected: ConnectedTransport<RuntimeTcpSocket>,
        requested_url: url::Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        let ConnectedTransport::Udp(session) = connected else {
            anyhow::bail!("udp+quic protocol requires a UDP session");
        };
        Ok(quic_datagram::connect(session, requested_url, &self.global_ctx).await?)
    }
}

#[async_trait]
impl ServerProtocolUpgrader<RuntimeTcpSocket> for QuicDatagramAdapter {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == "udp+quic"
    }

    async fn upgrade_tcp(
        &self,
        _socket: RuntimeTcpSocket,
        _local_url: url::Url,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        anyhow::bail!("udp+quic protocol requires a UDP session")
    }

    async fn upgrade_udp(
        &self,
        session: UdpSession,
        local_url: url::Url,
        admission: Option<ServerProtocolAdmission>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        let admission = admission
            .ok_or_else(|| anyhow::anyhow!("udp+quic server admission permit is missing"))?;
        Ok(ServerProtocolUpgrade::Acceptor(Box::new(
            QuicDatagramAcceptedSession::new(session, local_url, admission, &self.global_ctx)?,
        )))
    }

    async fn upgrade_byte_stream(
        &self,
        _socket: RuntimeTcpSocket,
        _local_url: url::Url,
        _remote_url: Option<url::Url>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        anyhow::bail!("udp+quic protocol requires a UDP session")
    }
}
