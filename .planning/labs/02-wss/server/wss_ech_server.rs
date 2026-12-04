use std::{env, fs, net::SocketAddr, path::Path};

use anyhow::{Context, Result, ensure};
use boring::{
    hpke::HpkeKey,
    ssl::{NameType, SslAcceptor, SslEchKeys, SslFiletype, SslMethod, SslVersion},
};
use tokio::io::{AsyncRead, AsyncWrite};

const ECH_CONFIG: &str = "EASYTIER_WSS_ECH_SERVER_CONFIG";
const ECH_KEY: &str = "EASYTIER_WSS_ECH_SERVER_KEY";

pub(crate) struct EchServer(SslAcceptor);

impl EchServer {
    pub(crate) fn from_env(
        certificate: Option<&Path>,
        private_key: Option<&Path>,
    ) -> Result<Option<Self>> {
        match (env::var_os(ECH_CONFIG), env::var_os(ECH_KEY)) {
            (None, None) => Ok(None),
            (Some(config), Some(key)) => Ok(Some(Self::from_files(
                certificate.context("WSS ECH requires transport_tls.certificate")?,
                private_key.context("WSS ECH requires transport_tls.private_key")?,
                Path::new(&config),
                Path::new(&key),
            )?)),
            _ => anyhow::bail!("both {ECH_CONFIG} and {ECH_KEY} are required"),
        }
    }

    fn from_files(
        certificate: &Path,
        private_key: &Path,
        config: &Path,
        key: &Path,
    ) -> Result<Self> {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        acceptor.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        acceptor
            .set_certificate_chain_file(certificate)
            .context("load WSS certificate chain")?;
        acceptor
            .set_private_key_file(private_key, SslFiletype::PEM)
            .context("load WSS private key")?;
        acceptor
            .check_private_key()
            .context("check WSS certificate key pair")?;
        let config = fs::read(config).context("read server ECHConfig")?;
        let bytes = fs::read(key).context("read server ECH key")?;
        // In boring 5.6.1 this historical API calls EVP_hpke_x25519_hkdf_sha256.
        let key = HpkeKey::dhkem_p256_sha256(&bytes).context("load X25519 ECH private key")?;
        let mut keys = SslEchKeys::builder()?;
        keys.add_key(true, &config, key)
            .context("load server ECHConfig and key")?;
        acceptor.set_ech_keys(&keys.build())?;
        Ok(Self(acceptor.build()))
    }

    pub(crate) async fn accept<S>(
        &self,
        socket: S,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
    ) -> Result<tokio_boring::SslStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let stream = tokio_boring::accept(&self.0, socket)
            .await
            .map_err(|error| anyhow::anyhow!("WSS ECH server handshake: {error}"))?;
        ensure!(stream.ssl().ech_accepted(), "WSS ECH required by listener");
        let inner_name = stream
            .ssl()
            .servername(NameType::HOST_NAME)
            .context("accepted WSS ECH handshake has no inner server name")?;
        tracing::info!(
            "wss_ech=accepted role=server local_addr={local_addr} peer_addr={peer_addr} inner_name={inner_name}"
        );
        Ok(stream)
    }
}
