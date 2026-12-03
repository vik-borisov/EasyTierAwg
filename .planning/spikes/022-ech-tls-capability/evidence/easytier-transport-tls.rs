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
