use std::{net::IpAddr, sync::Arc};

use easytier_core::{
    connectivity::composite::{ConnectorEnvironment, ConnectorHostAdapter},
    socket::{NetNamespace, SocketContext},
};

use super::config::RuntimeAwgConfig;
use crate::{
    common::global_ctx::ArcGlobalCtx,
    host_runtime::{NativeHostRuntime, native_host_runtime},
};

#[cfg(feature = "amneziawg")]
use {
    crate::tunnel::amneziawg::{self, config::AwgConfig},
    easytier_core::{connectivity::manual::ExternalTunnelConnector, tunnel::Tunnel},
};

pub type NativeInstanceHost = ConnectorHostAdapter<NativeHostRuntime, NativeInstanceEnvironment>;

/// Instance facts queried by portable connector policy.
///
/// This Adapter never creates or operates sockets. Mechanical network I/O is
/// owned by the process-wide [`NativeHostRuntime`] composed beside it.
pub struct NativeInstanceEnvironment {
    global_ctx: ArcGlobalCtx,
    runtime: Arc<NativeHostRuntime>,
    socket_context: SocketContext,
}

impl NativeInstanceEnvironment {
    fn new(global_ctx: ArcGlobalCtx, runtime: Arc<NativeHostRuntime>) -> Self {
        let socket_context = SocketContext::default()
            .with_socket_mark(global_ctx.get_flags().socket_mark)
            .with_netns(global_ctx.net_ns.name().map(NetNamespace::new));
        Self {
            global_ctx,
            runtime,
            socket_context,
        }
    }
}

#[cfg(any(test, feature = "web-client"))]
pub(crate) fn native_instance_host(global_ctx: ArcGlobalCtx) -> Arc<NativeInstanceHost> {
    native_instance_host_with_awg(global_ctx, &RuntimeAwgConfig::default())
}

pub(crate) fn native_instance_host_with_awg(
    global_ctx: ArcGlobalCtx,
    awg: &RuntimeAwgConfig,
) -> Arc<NativeInstanceHost> {
    let runtime = native_host_runtime();
    let environment = Arc::new(NativeInstanceEnvironment::new(global_ctx, runtime.clone()));
    let host = ConnectorHostAdapter::new(runtime, environment.clone());
    #[cfg(not(feature = "amneziawg"))]
    let _ = awg;
    #[cfg(feature = "amneziawg")]
    let host = if let (Some(endpoint), Some(profile)) = (&awg.endpoint, &awg.profile) {
        host.with_external_tunnel_connector(Arc::new(AwgConnector {
            endpoint: endpoint.clone(),
            profile: profile.clone(),
            socket_context: environment.socket_context(),
        }))
    } else {
        host
    };
    Arc::new(host)
}

#[cfg(feature = "amneziawg")]
struct AwgConnector {
    endpoint: url::Url,
    profile: Arc<AwgConfig>,
    socket_context: SocketContext,
}

#[cfg(feature = "amneziawg")]
#[async_trait::async_trait]
impl ExternalTunnelConnector for AwgConnector {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == "awg"
    }

    async fn connect(&self, url: &url::Url) -> anyhow::Result<Box<dyn Tunnel>> {
        anyhow::ensure!(
            *url == self.endpoint,
            "AmneziaWG peer URL differs from the instance's configured static endpoint"
        );
        amneziawg::connect(url, self.socket_context.clone(), self.profile.clone()).await
    }
}

impl ConnectorEnvironment for NativeInstanceEnvironment {
    fn socket_context(&self) -> SocketContext {
        self.socket_context.clone()
    }

    fn mapped_listeners(&self) -> Vec<url::Url> {
        self.global_ctx.runtime_mapped_listeners()
    }

    fn is_local_ip(&self, ip: &IpAddr) -> bool {
        self.global_ctx.is_ip_local_virtual_ip(ip)
            || self.runtime.is_local_ip(ip, &self.socket_context)
    }
}
