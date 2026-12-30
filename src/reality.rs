use crate::{config::invalid, transport::BoxStream};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ml_kem::{Decapsulate, Kem, KeyExport, MlKem768};
use ring::{
    aead, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use std::{
    fmt, io,
    sync::{Arc, Mutex},
    time::UNIX_EPOCH,
};
use tokio_rustls::{
    rustls::{
        self,
        client::{
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            ClientConnection,
        },
        crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup},
        pki_types::{CertificateDer, ServerName, UnixTime},
        DigitallySignedStruct, Error, NamedGroup, SignatureScheme,
    },
    TlsConnector,
};
use x25519_dalek::{PublicKey, StaticSecret};
use x509_parser::prelude::{FromDer, X509Certificate};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    #[serde(rename = "public-key")]
    key: String,
    #[serde(default, rename = "short-id")]
    id: String,
    #[serde(default, rename = "support-x25519mlkem768")]
    hybrid: bool,
}
#[derive(Clone)]
pub struct Reality {
    server: [u8; 32],
    id: [u8; 8],
    hybrid: bool,
}
impl Options {
    pub fn parse(&self) -> io::Result<Reality> {
        let server: [u8; 32] = URL_SAFE_NO_PAD
            .decode(self.key.trim_end_matches('='))
            .map_err(|_| invalid("invalid REALITY public key"))?
            .try_into()
            .map_err(|_| invalid("invalid REALITY public key length"))?;
        if self.id.len() > 16
            || self.id.len() % 2 != 0
            || !self.id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid("invalid REALITY short ID"));
        }
        let mut id = [0; 8];
        for (i, slot) in id.iter_mut().take(self.id.len() / 2).enumerate() {
            *slot = u8::from_str_radix(&self.id[i * 2..i * 2 + 2], 16)
                .map_err(|_| invalid("invalid REALITY short ID"))?;
        }
        Ok(Reality {
            server,
            id,
            hybrid: self.hybrid,
        })
    }
}
type Proof = Arc<Mutex<Option<hmac::Key>>>;
struct Hooks {
    peer: Reality,
    shared: Option<x25519_dalek::SharedSecret>,
    proof: Proof,
}
struct Verify(Proof);
macro_rules! opaque_debug {
    ($name:ty) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name))
            }
        }
    };
}
opaque_debug!(Hooks);
opaque_debug!(Verify);
struct Exchange {
    secret: StaticSecret,
    public: PublicKey,
}
fn authentication_error() -> Error {
    Error::General("REALITY peer authentication failed".into())
}
impl ActiveKeyExchange for Exchange {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
    fn pub_key(&self) -> &[u8] {
        self.public.as_bytes()
    }
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let key: [u8; 32] = peer.try_into().map_err(|_| authentication_error())?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(key));
        if !shared.was_contributory() {
            return Err(authentication_error());
        }
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }
}
// The hybrid and the separately advertised X25519 share must use the same
// ephemeral X25519 key: REALITY authenticates the ClientHello with that key.
struct HybridExchange {
    x25519: Exchange,
    decapsulation_key: <MlKem768 as Kem>::DecapsulationKey,
    public: Vec<u8>,
}

impl HybridExchange {
    fn new(x25519: Exchange) -> Self {
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let mut public = encapsulation_key.to_bytes().to_vec();
        public.extend_from_slice(x25519.pub_key());
        Self {
            x25519,
            decapsulation_key,
            public,
        }
    }
}

impl ActiveKeyExchange for HybridExchange {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, self.x25519.pub_key()))
    }
    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        Box::new(self.x25519).complete(peer)
    }
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, x25519_share) = peer
            .split_at_checked(1088)
            .ok_or_else(authentication_error)?;
        let x25519 = Box::new(self.x25519).complete(x25519_share)?;
        let mut ml = self
            .decapsulation_key
            .decapsulate_slice(ciphertext)
            .map_err(|_| authentication_error())?;
        let combined = [ml.as_slice(), x25519.secret_bytes()].concat();
        zeroize::Zeroize::zeroize(ml.as_mut_slice());
        Ok(SharedSecret::from(combined))
    }
}

#[derive(Debug)]
struct HybridGroup;
impl SupportedKxGroup for HybridGroup {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(HybridExchange::new(Exchange::generate()?)))
    }
}

impl Exchange {
    fn generate() -> Result<Self, Error> {
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(&mut *seed)
            .map_err(|_| authentication_error())?;
        let secret = StaticSecret::from(*seed);
        let public = PublicKey::from(&secret);
        Ok(Self { secret, public })
    }
}
impl rustls::reality::ClientHooks for Hooks {
    fn start_key_exchange(
        &mut self,
        group: &'static dyn SupportedKxGroup,
    ) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let exchange = Exchange::generate()?;
        let shared = exchange
            .secret
            .diffie_hellman(&PublicKey::from(self.peer.server));
        if !shared.was_contributory() {
            return Err(authentication_error());
        }
        self.shared = Some(shared);
        match group.name() {
            NamedGroup::X25519 => Ok(Box::new(exchange)),
            NamedGroup::X25519MLKEM768 if self.peer.hybrid => {
                Ok(Box::new(HybridExchange::new(exchange)))
            }
            _ => Err(authentication_error()),
        }
    }
    fn session_id(&mut self, hello: &[u8]) -> Result<[u8; 32], Error> {
        let shared = self.shared.take().ok_or_else(authentication_error)?;
        let (id, proof) = seal_id(&self.peer, shared.as_bytes(), hello)?;
        *self.proof.lock().unwrap() = Some(proof);
        Ok(id)
    }
    fn server_hello(&mut self, _: &[u8], _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
}
/// 加密的 session_id（按 Xray-core REALITY UClient）：明文 `1.8.4 ‖ 0 ‖ unix 时间(4B) ‖ short-id(8B)`，
/// 用 HKDF-SHA256(ECDH 结果, salt = random[0..20], info = "REALITY") 派生的密钥做 AES-256-GCM，nonce = random[20..32]，
/// aad = session_id 置 0 的整个 ClientHello。同时返回核对服务端证书用的 HMAC 密钥
fn seal_id(peer: &Reality, shared: &[u8], hello: &[u8]) -> Result<([u8; 32], hmac::Key), Error> {
    if hello.len() < 71 || hello[38] != 32 {
        return Err(authentication_error());
    }
    let random = &hello[6..38];
    let mut key = [0; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20])
        .extract(shared)
        .expand(&[b"REALITY"], &aead::AES_256_GCM)
        .and_then(|k| k.fill(&mut key))
        .map_err(|_| authentication_error())?;
    let now = crate::clock::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| authentication_error())?
        .as_secs() as u32;
    let mut id = [0; 32];
    id[..3].copy_from_slice(&[1, 8, 4]);
    id[4..8].copy_from_slice(&now.to_be_bytes());
    id[8..16].copy_from_slice(&peer.id);
    let mut aad = hello.to_vec();
    aad[39..71].fill(0);
    let cipher = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &key).map_err(|_| authentication_error())?,
    );
    let tag = cipher
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(random[20..].try_into().unwrap()),
            aead::Aad::from(&aad),
            &mut id[..16],
        )
        .map_err(|_| authentication_error())?;
    id[16..].copy_from_slice(tag.as_ref());
    Ok((id, hmac::Key::new(hmac::HMAC_SHA512, &key)))
}

/// REALITY 服务端的叶证书：ed25519 自签，签名字段 = HMAC-SHA512(认证密钥, 证书公钥)
pub fn verify_leaf(proof: &hmac::Key, leaf: &CertificateDer<'_>) -> bool {
    let Ok((rest, cert)) = X509Certificate::from_der(leaf.as_ref()) else {
        return false;
    };
    let spki = cert.public_key();
    let key = &spki.subject_public_key;
    rest.is_empty()
        && spki.algorithm.algorithm.to_id_string() == "1.3.101.112"
        && key.unused_bits == 0
        && key.data.len() == 32
        && cert.signature_value.unused_bits == 0
        && hmac::verify(proof, &key.data, &cert.signature_value.data).is_ok()
}

impl ServerCertVerifier for Verify {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let guard = self.0.lock().unwrap();
        if !verify_leaf(guard.as_ref().ok_or_else(authentication_error)?, leaf) {
            return Err(authentication_error());
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(authentication_error())
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signed,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}
impl Reality {
    /// 自己的 TLS（`chrome_tls`）用：`hello` 是 session_id 置 0 的 ClientHello，用 key share 里单独那份 X25519 的私钥算出
    /// 加密的 session_id 写回去，返回核对服务端证书用的 HMAC 密钥
    pub fn seal(&self, x25519: &StaticSecret, hello: &mut [u8]) -> io::Result<hmac::Key> {
        let shared = x25519.diffie_hellman(&PublicKey::from(self.server));
        if !shared.was_contributory() {
            return Err(io::Error::other(authentication_error()));
        }
        let (id, proof) = seal_id(self, shared.as_bytes(), hello).map_err(io::Error::other)?;
        hello[39..71].copy_from_slice(&id);
        Ok(proof)
    }
    pub async fn connect(
        &self,
        raw: BoxStream,
        name: ServerName<'static>,
        alpn: &[Vec<u8>],
        traffic: Option<Arc<dyn rustls::KeyLog>>,
    ) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
        let proof = Arc::new(Mutex::new(None));
        let mut provider = rustls::crypto::ring::default_provider();
        provider
            .kx_groups
            .retain(|g| g.name() == NamedGroup::X25519);
        if self.hybrid {
            provider.kx_groups.insert(0, &HybridGroup);
        }
        let mut cfg = rustls::ClientConfig::builder_with_details(Arc::new(provider), Arc::new(crate::clock::Clock))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Verify(proof.clone())))
            .with_no_client_auth();
        cfg.enable_secret_extraction = true;
        if let Some(traffic) = traffic {
            cfg.key_log = traffic;
        }
        cfg.alpn_protocols = alpn.to_vec();
        let cfg = Arc::new(cfg);
        let hooks = Hooks {
            peer: self.clone(),
            shared: None,
            proof,
        };
        let connection = ClientConnection::new_reality(cfg.clone(), name.clone(), Box::new(hooks))
            .map_err(io::Error::other)?;
        TlsConnector::from(cfg)
            .connect_with(name, raw, move |c| *c = connection)
            .await
    }
}
