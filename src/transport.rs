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
    pub(crate) browser: Option<crate::browser_tls::Browser>,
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
        Self::with_provider(name, extra_roots, alpn, pin, insecure, Self::default_provider())
    }

    fn default_provider() -> Arc<rustls::crypto::CryptoProvider> {
        // rustls cannot infer the default once both record backends are compiled.
        static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> = std::sync::OnceLock::new();
        PROVIDER.get_or_init(|| {
            if rustls::crypto::CryptoProvider::get_default().is_none() {
                let _ = rustls::crypto::ring::default_provider().install_default();
            }
            rustls::crypto::CryptoProvider::get_default().unwrap().clone()
        }).clone()
    }

    pub(crate) fn for_tcp_trojan(
        name: String,
        extra_roots: &[String],
        alpn: &[String],
        pin: Option<[u8; 32]>,
        insecure: bool,
    ) -> io::Result<Self> {
        // Preserve the offered suite IDs, preference order and key exchange groups.
        static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> = std::sync::OnceLock::new();
        let provider = PROVIDER.get_or_init(|| {
            let mut provider = (*Self::default_provider()).clone();
            for suite in &mut provider.cipher_suites {
                if let Some(candidate) = rustls::crypto::aws_lc_rs::ALL_CIPHER_SUITES
                    .iter().find(|s| s.suite() == suite.suite())
                {
                    *suite = *candidate;
                }
            }
            Arc::new(provider)
        });
        Self::with_provider(name, extra_roots, alpn, pin, insecure, provider.clone())
    }

    fn with_provider(
        name: String,
        extra_roots: &[String],
        alpn: &[String],
        pin: Option<[u8; 32]>,
        insecure: bool,
        provider: Arc<rustls::crypto::CryptoProvider>,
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
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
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
            browser: None,
            roots,
            verify_override,
            ech: None,
            reality: None,
            connector: TlsConnector::from(Arc::new(cfg)),
            name: ServerName::try_from(name).map_err(io::Error::other)?,
        })
    }
    pub fn set_profile(&mut self, profile: Option<&str>, roots: &[String]) -> io::Result<()> {
        let Some(name) = profile
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        else {
            return Ok(());
        };
        let name = name.to_ascii_lowercase();
        if !meow_transport::tls::is_supported_fingerprint(&name) {
            return Err(crate::config::invalid("unsupported TLS client fingerprint"));
        }
        let mut c = meow_transport::tls::TlsConfig::new(self.server_name());
        c.fingerprint = Some(name);
        c.skip_cert_verify = self.verify_override.is_some();
        c.cert_pin = self.verify_override.as_ref().and_then(|v| v.0);
        c.alpn = self
            .config()
            .alpn_protocols
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect();
        c.reality = self.reality.as_ref().map(|v| v.browser_config());
        for pem in roots {
            for cert in rustls_pemfile::certs(&mut Cursor::new(pem.as_bytes())) {
                c.additional_roots.push(cert?.to_vec());
            }
        }
        self.browser = Some(crate::browser_tls::Browser::new(c)?);
        Ok(())
    }
    pub(crate) fn encrypted(&self, mode: crate::ech::Selected) -> io::Result<Self> {
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_ech(mode.mode.into())
        .map_err(io::Error::other)?
        .with_root_certificates(self.roots.clone())
        .with_no_client_auth();
        if let Some(v) = &self.verify_override {
            cfg.dangerous().set_certificate_verifier(v.clone());
        }
        cfg.alpn_protocols = self.config().alpn_protocols.clone();
        let browser = self
            .browser
            .as_ref()
            .map(|b| {
                let mut config = b.config.clone();
                config.ech = Some(meow_transport::tls::EchOpts::Config(mode.bytes));
                crate::browser_tls::Browser::new(config)
            })
            .transpose()?;
        Ok(Self {
            browser,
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
        if let Some(browser) = &self.browser {
            if self.ech.is_some() {
                return Err(crate::config::invalid("missing ECH configuration"));
            }
            return browser.connect(raw, None).await;
        }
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
