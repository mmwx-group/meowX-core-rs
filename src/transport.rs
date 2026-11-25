use std::{
    io::{self, Cursor},
    sync::Arc,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    rustls::{self, pki_types::ServerName},
    TlsConnector,
};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

pub struct Tls {
    connector: TlsConnector,
    roots: Arc<rustls::RootCertStore>,
    verify_override: Option<Arc<crate::cert::Verify>>,
    pub ech: Option<Arc<crate::ech::Plan>>,
    name: ServerName<'static>,
    pub reality: Option<crate::reality::Reality>,
}
impl Tls {
    pub fn new(name: String, extra_roots: &[String], alpn: &[String]) -> io::Result<Self> {
        Self::with_trust(name, extra_roots, alpn, None, false)
    }
    pub fn with_trust(
        name: String,
        extra_roots: &[String],
        alpn: &[String],
        pin: Option<[u8; 32]>,
        insecure: bool,
    ) -> io::Result<Self> {
        let mut roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for pem in extra_roots {
            let mut count = 0;
            for cert in rustls_pemfile::certs(&mut Cursor::new(pem.as_bytes())) {
                roots.add(cert?).map_err(io::Error::other)?;
                count += 1;
            }
            if count == 0 {
                return Err(io::Error::other("missing trusted certificate"));
            }
        }
        let roots = Arc::new(roots);
        let verify_override =
            (pin.is_some() || insecure).then(|| Arc::new(crate::cert::Verify(pin)));
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        if let Some(verifier) = &verify_override {
            cfg.dangerous().set_certificate_verifier(verifier.clone());
        }
        if alpn.iter().any(|s| s.is_empty() || s.len() > 255) {
            return Err(io::Error::other("invalid ALPN"));
        }
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
        Ok(Self {
            roots,
            verify_override,
            ech: None,
            reality: None,
            connector: TlsConnector::from(Arc::new(cfg)),
            name: ServerName::try_from(name).map_err(io::Error::other)?,
        })
    }
    pub(crate) fn encrypted(&self, mode: rustls::client::EchConfig) -> io::Result<Self> {
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_ech(mode.into())
        .map_err(io::Error::other)?
        .with_root_certificates(self.roots.clone())
        .with_no_client_auth();
        if let Some(v) = &self.verify_override {
            cfg.dangerous().set_certificate_verifier(v.clone());
        }
        cfg.alpn_protocols = self.config().alpn_protocols.clone();
        Ok(Self {
            roots: self.roots.clone(),
            verify_override: self.verify_override.clone(),
            ech: None,
            reality: None,
            connector: TlsConnector::from(Arc::new(cfg)),
            name: self.name.clone(),
        })
    }
    pub fn config(&self) -> &rustls::ClientConfig {
        self.connector.config()
    }
    pub fn server_name(&self) -> String {
        self.name.to_str().into_owned()
    }
    pub async fn connect(&self, raw: BoxStream) -> io::Result<BoxStream> {
        Ok(Box::new(self.handshake(raw).await?))
    }
    pub async fn handshake(
        &self,
        raw: BoxStream,
    ) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
        if let Some(reality) = &self.reality {
            return reality
                .connect(raw, self.name.clone(), &self.config().alpn_protocols)
                .await;
        }
        if self.ech.is_some() {
            return Err(crate::config::invalid(
                "ECH was not configured for this handshake",
            ));
        }
        self.connector.connect(self.name.clone(), raw).await
    }
}
