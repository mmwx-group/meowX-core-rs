use std::{
    io,
    sync::Arc,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    rustls::{self, pki_types::{pem::PemObject, ServerName}},
    TlsConnector,
};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

#[cfg(target_os = "linux")]
pub(crate) fn plain_tcp(stream: &dyn Stream) -> Option<&tokio::net::TcpStream> {
    (stream as &dyn std::any::Any).downcast_ref()
}

pub struct Tls {
    pub(crate) browser: Option<crate::browser_tls::Browser>,
    config: Arc<rustls::ClientConfig>,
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
        // 显式装上 ring：tokio-rustls 与 quinn 都用它，进程里只有这一套 rustls 后端
        static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> = std::sync::OnceLock::new();
        PROVIDER.get_or_init(|| {
            if rustls::crypto::CryptoProvider::get_default().is_none() {
                let _ = rustls::crypto::ring::default_provider().install_default();
            }
            rustls::crypto::CryptoProvider::get_default().unwrap().clone()
        }).clone()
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
            for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots.add(cert.map_err(io::Error::other)?).map_err(io::Error::other)?;
                count += 1;
            }
            if count == 0 {
                return Err(io::Error::other("missing trusted certificate"));
            }
        }
        let roots = Arc::new(roots);
        let verify_override =
            (pin.is_some() || insecure).then(|| Arc::new(crate::cert::Verify(pin)));
        let mut cfg = rustls::ClientConfig::builder_with_details(provider, Arc::new(crate::clock::Clock))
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
        cfg.enable_secret_extraction = true;
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
        Ok(Self {
            browser: None,
            roots,
            verify_override,
            ech: None,
            reality: None,
            config: Arc::new(cfg),
            name: ServerName::try_from(name).map_err(io::Error::other)?,
        })
    }
    /// 节点设了 `client-fingerprint`：改用自己的 TLS 1.3 发 Chrome 指纹（`chrome_tls`）。证书校验与 rustls 这条路相同：
    /// 同一份根证书（含节点额外信任的），证书固定 / 跳过校验用同一个校验器。在设好 `reality` 之后调用
    pub fn set_profile(&mut self, profile: Option<&str>) -> io::Result<()> {
        let Some(name) = profile
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        else {
            return Ok(());
        };
        if !crate::browser_tls::is_known(&name.to_ascii_lowercase()) {
            return Err(crate::config::invalid("unsupported TLS client fingerprint"));
        }
        let peer = match &self.reality {
            Some(reality) => crate::chrome_tls::Peer::Reality(reality.clone()),
            None => crate::chrome_tls::Peer::Standard(match &self.verify_override {
                Some(v) => v.clone(),
                None => rustls::client::WebPkiServerVerifier::builder_with_provider(
                    self.roots.clone(),
                    Self::default_provider(),
                )
                .build()
                .map_err(io::Error::other)?,
            }),
        };
        self.browser = Some(crate::browser_tls::Browser::new(crate::chrome_tls::Config {
            server_name: self.server_name(),
            alpn: self.config().alpn_protocols.clone(),
            peer,
            ech: None,
        }));
        Ok(())
    }
    pub(crate) fn encrypted(&self, mode: crate::ech::Selected) -> io::Result<Self> {
        let mut cfg = rustls::ClientConfig::builder_with_details(
            Arc::new(rustls::crypto::ring::default_provider()),
            Arc::new(crate::clock::Clock),
        )
        .with_ech(mode.mode.into())
        .map_err(io::Error::other)?
        .with_root_certificates(self.roots.clone())
        .with_no_client_auth();
        if let Some(v) = &self.verify_override {
            cfg.dangerous().set_certificate_verifier(v.clone());
        }
        cfg.enable_secret_extraction = true;
        cfg.alpn_protocols = self.config().alpn_protocols.clone();
        // 浏览器指纹：自己的 TLS 发 ECH（外层 ClientHello 也是 Chrome 的样子）
        let browser = match &self.browser {
            Some(b) => Some(b.with_ech(Arc::new(crate::ech::ClientConfig::select(&mode.bytes)?))),
            None => None,
        };
        Ok(Self {
            browser,
            roots: self.roots.clone(),
            verify_override: self.verify_override.clone(),
            ech: None,
            reality: None,
            config: Arc::new(cfg),
            name: self.name.clone(),
        })
    }
    /// 阻塞式下载（ureq）用的配置：与 ureq 自带的相同，只是证书有效期按内核的时钟判断
    pub(crate) fn plain() -> Arc<rustls::ClientConfig> {
        static CONFIG: std::sync::LazyLock<Arc<rustls::ClientConfig>> = std::sync::LazyLock::new(|| {
            let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(
                rustls::ClientConfig::builder_with_details(
                    Arc::new(rustls::crypto::ring::default_provider()),
                    Arc::new(crate::clock::Clock),
                )
                .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
                .expect("TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
            )
        });
        CONFIG.clone()
    }
    pub fn config(&self) -> &rustls::ClientConfig {
        &self.config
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
        if self.reality.is_some() || self.ech.is_some() {
            return Ok(Box::new(self.handshake(raw).await?));
        }
        crate::tls_stream::connect(self.config.clone(), self.name.clone(), raw).await
    }
    pub async fn handshake(
        &self,
        raw: BoxStream,
    ) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
        self.record_handshake(raw, None).await
    }

    pub(crate) async fn record_handshake(
        &self,
        raw: BoxStream,
        traffic: Option<Arc<dyn rustls::KeyLog>>,
    ) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
        if let Some(reality) = &self.reality {
            return reality
                .connect(raw, self.name.clone(), &self.config().alpn_protocols, traffic)
                .await;
        }
        if self.ech.is_some() {
            return Err(crate::config::invalid(
                "ECH was not configured for this handshake",
            ));
        }
        let mut config = self.config.clone();
        if let Some(traffic) = traffic {
            Arc::make_mut(&mut config).key_log = traffic;
        }
        TlsConnector::from(config)
            .connect(self.name.clone(), raw)
            .await
    }
}
