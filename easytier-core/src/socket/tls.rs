use std::sync::Arc;

use anyhow::Context as _;
use rustls::pki_types::ServerName;
#[cfg(feature = "system-certificates")]
use rustls_platform_verifier::BuilderVerifierExt as _;
use tokio_rustls::TlsConnector;
use url::Url;

pub(crate) fn tls_client_connector() -> anyhow::Result<TlsConnector> {
    // Feature unification can enable several rustls providers. Select ring
    // explicitly so library callers need no process-wide provider (#2607).
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("selecting HTTPS protocol versions failed")?;
    #[cfg(feature = "system-certificates")]
    let config = config
        .with_platform_verifier()
        .context("loading platform TLS verifier failed")?;
    #[cfg(not(feature = "system-certificates"))]
    let config = config.with_root_certificates(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    Ok(TlsConnector::from(Arc::new(config.with_no_client_auth())))
}

pub(crate) fn tls_server_name(url: &Url) -> anyhow::Result<ServerName<'static>> {
    match url.host() {
        Some(url::Host::Domain(host)) => {
            ServerName::try_from(host.to_owned()).context("invalid HTTPS server name")
        }
        Some(url::Host::Ipv4(ip)) => Ok(ServerName::IpAddress(ip.into())),
        Some(url::Host::Ipv6(ip)) => Ok(ServerName::IpAddress(ip.into())),
        None => anyhow::bail!("HTTPS URL has no host"),
    }
}
