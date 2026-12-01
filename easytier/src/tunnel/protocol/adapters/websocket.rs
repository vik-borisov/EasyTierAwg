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
    tunnel::{
        tls_transport,
        websocket::{
            CONNECT_TIMEOUT, SERVER_HANDSHAKE_TIMEOUT, upgrade_accepted_with_tls_config,
            upgrade_connected_with_tls_config,
        },
    },
};

use super::{ClientAdapter, ServerAdapter};

struct WebSocketAdapter {
    verify_tls: bool,
    global_ctx: ArcGlobalCtx,
}

fn supports_scheme(scheme: &str) -> bool {
    matches!(scheme, "ws" | "wss")
}

pub(super) fn client_adapter(global_ctx: &ArcGlobalCtx, verify_tls: bool) -> ClientAdapter {
    Arc::new(WebSocketAdapter {
        verify_tls,
        global_ctx: global_ctx.clone(),
    })
}

pub(super) fn server_adapter(global_ctx: &ArcGlobalCtx) -> ServerAdapter {
    Arc::new(WebSocketAdapter {
        verify_tls: false,
        global_ctx: global_ctx.clone(),
    })
}

#[async_trait]
impl ClientProtocolUpgrader<RuntimeTcpSocket> for WebSocketAdapter {
    fn supports_scheme(&self, scheme: &str) -> bool {
        supports_scheme(scheme)
    }

    fn connect_timeout(&self, scheme: &str) -> Option<Duration> {
        supports_scheme(scheme).then_some(CONNECT_TIMEOUT)
    }

    async fn upgrade_client(
        &self,
        connected: ConnectedTransport<RuntimeTcpSocket>,
        requested_url: url::Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        let ConnectedTransport::Tcp(socket) = connected else {
            anyhow::bail!("WebSocket protocol requires a TCP transport");
        };
        // `#easytier-tls=verify` opts this endpoint into the strict Rustls
        // profile when a network also contains legacy WSS candidates.
        let endpoint_strict =
            easytier_core::connectivity::protocol::is_verified_wss_url(&requested_url);
        let strict_wss = requested_url.scheme() == "wss"
            && (endpoint_strict || self.global_ctx.config.transport_tls_configured());
        let configured_tls = if strict_wss {
            Some(tls_transport::client_config(&self.global_ctx)?)
        } else {
            None
        };
        let mut requested_url = requested_url;
        if endpoint_strict {
            requested_url.set_fragment(None);
        }
        let private_ca_hint = strict_wss
            && self
                .global_ctx
                .config
                .transport_tls()
                .is_none_or(|config| config.ca_certificate.is_none());
        Ok(upgrade_connected_with_tls_config(
            socket,
            requested_url,
            self.verify_tls,
            configured_tls,
        )
        .await
        .map_err(|error| {
            if private_ca_hint {
                anyhow::anyhow!(
                    "{error:#}; if this strict WSS peer uses a private CA, configure it locally with [transport_tls].ca_certificate"
                )
            } else {
                error.into()
            }
        })?)
    }
}

#[async_trait]
impl ServerProtocolUpgrader<RuntimeTcpSocket> for WebSocketAdapter {
    fn supports_scheme(&self, scheme: &str) -> bool {
        supports_scheme(scheme)
    }

    fn max_pending_tcp_upgrades(&self, scheme: &str) -> Option<NonZeroUsize> {
        supports_scheme(scheme).then_some(NonZeroUsize::MIN)
    }

    async fn upgrade_tcp(
        &self,
        socket: RuntimeTcpSocket,
        local_url: url::Url,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        Ok(ServerProtocolUpgrade::Tunnel(
            tokio::time::timeout(
                SERVER_HANDSHAKE_TIMEOUT,
                async {
                    let configured_tls = match local_url.scheme() {
                        "wss" => match self.global_ctx.config.transport_tls() {
                        Some(config)
                            if config.certificate.is_some() || config.private_key.is_some() =>
                        {
                            Some(tls_transport::server_config(&self.global_ctx)?)
                        }
                        _ => None,
                        },
                        _ => None,
                    };
                    Ok::<_, anyhow::Error>(
                        upgrade_accepted_with_tls_config(socket, local_url, configured_tls).await?,
                    )
                },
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
        anyhow::bail!("WebSocket protocol requires a TCP transport")
    }

    async fn upgrade_byte_stream(
        &self,
        _socket: RuntimeTcpSocket,
        _local_url: url::Url,
        _remote_url: Option<url::Url>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        anyhow::bail!("WebSocket protocol requires a TCP transport")
    }
}
