// Rust translation of naiveproxy-go internal/net/ssl/reference_test.go (e610e492).
//
// Go runs a C++ server built from the pinned BoringSSL, and skips these tests
// without it. That server is not available here. rustls (on ring) takes its
// place in this process and reports the same state of the connection, so the
// peer is still independent of this crate. rustls lacks ECH, ALPS, RSA key
// exchange, CBC, and (on ring) X25519MLKEM768. Those cases need another peer.

use std::cell::{Cell, RefCell};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use ring::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair};
use rustls::compress::{CertCompressor, CompressionCache, CompressionFailed, CompressionLevel};
use rustls::crypto::ring as provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CipherSuite, HandshakeKind, ServerConfig, ServerConnection, SupportedCipherSuite};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::ssl_client_socket_impl_native_test::*;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl::{self as bssl, ErrWantCertificateVerify};
use crate::internal::net::base::*;
use crate::internal::net::cert;
use crate::internal::testutil::on_sequence;

pub(super) const HOST: &str = "proxy.example";

pub(super) fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

pub(super) fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

pub(super) const DIGITAL_SIGNATURE: u8 = 0x80;
pub(super) const KEY_ENCIPHERMENT: u8 = 0x20;
const KEY_CERT_SIGN: u8 = 0x04;

pub(super) struct ServerCertificate {
    pub(super) cert: Vec<u8>,
    key: Vec<u8>,
}

pub(super) fn generate_certificate(rsa: bool) -> ServerCertificate {
    generate_certificate_with_key_usage(rsa, DIGITAL_SIGNATURE | KEY_ENCIPHERMENT)
}

/// The self-signed certificate that Go asks the openssl command for.
fn generate_certificate_with_key_usage(rsa: bool, usage: u8) -> ServerCertificate {
    let rng = ring::rand::SystemRandom::new();
    let null = tlv(5, &[]);
    let oid = |s: &str| tlv(6, &[&from_hex(s)]);
    let (key, spki, sig_alg);
    let sign: Box<dyn Fn(&[u8]) -> Vec<u8>>;
    if rsa {
        key = include_bytes!("../../boringssl/crypto/rsa/testdata/sign_key.pk8").to_vec();
        let pair = RsaKeyPair::from_pkcs8(&key).unwrap();
        let spki_alg = tlv(0x30, &[&oid("2a864886f70d010101"), &null]);
        spki = tlv(0x30, &[&spki_alg, &tlv(3, &[&[0], pair.public_key().as_ref()])]);
        sig_alg = tlv(0x30, &[&oid("2a864886f70d01010b"), &null]);
        sign = Box::new(move |msg| {
            let mut sig = vec![0; pair.public().modulus_len()];
            let rng = ring::rand::SystemRandom::new();
            pair.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig).unwrap();
            sig
        });
    } else {
        let alg = &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        key = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap().as_ref().to_vec();
        let pair = EcdsaKeyPair::from_pkcs8(alg, &key, &rng).unwrap();
        let spki_alg = tlv(0x30, &[&oid("2a8648ce3d0201"), &oid("2a8648ce3d030107")]);
        spki = tlv(0x30, &[&spki_alg, &tlv(3, &[&[0], pair.public_key().as_ref()])]);
        sig_alg = tlv(0x30, &[&oid("2a8648ce3d040302")]);
        sign = Box::new(move |msg| pair.sign(&ring::rand::SystemRandom::new(), msg).unwrap().as_ref().to_vec());
    }
    let name = tlv(0x30, &[&tlv(0x31, &[&tlv(0x30, &[&oid("550403"), &tlv(12, &[HOST.as_bytes()])])])]);
    let validity = tlv(0x30, &[&tlv(0x17, &[b"250101000000Z"]), &tlv(0x17, &[b"491231000000Z"])]);
    let extension = |id: &str, critical: bool, value: Vec<u8>| {
        let critical = if critical { tlv(1, &[&[0xff]]) } else { Vec::new() };
        tlv(0x30, &[&oid(id), &critical, &tlv(4, &[&value])])
    };
    let usage = usage | KEY_CERT_SIGN;
    let extensions = [
        extension("551d13", true, tlv(0x30, &[&tlv(1, &[&[0xff]])])),
        extension("551d11", false, tlv(0x30, &[&tlv(0x82, &[HOST.as_bytes()]), &tlv(0x87, &[&[127, 0, 0, 1]])])),
        extension("551d0f", false, tlv(3, &[&[usage.trailing_zeros() as u8, usage]])),
        extension("551d25", false, tlv(0x30, &[&oid("2b06010505070301")])),
    ]
    .concat();
    let extensions = tlv(0xa3, &[&tlv(0x30, &[&extensions])]);
    let version = tlv(0xa0, &[&tlv(2, &[&[2]])]);
    let tbs = tlv(0x30, &[&version, &tlv(2, &[&[1]]), &sig_alg, &name, &validity, &name, &spki, &extensions]);
    let cert = tlv(0x30, &[&tbs, &sig_alg, &tlv(3, &[&[0], &sign(&tbs)])]);
    ServerCertificate { cert, key }
}

/// Emits an uncompressed meta-block, which every decoder has to accept.
#[derive(Debug)]
struct StoredBrotli;

impl CertCompressor for StoredBrotli {
    fn compress(&self, input: Vec<u8>, _: CompressionLevel) -> Result<Vec<u8>, CompressionFailed> {
        // WBITS = 16, then ISLAST = 0, MNIBBLES = 4, MLEN - 1, ISUNCOMPRESSED = 1.
        let head = ((input.len() as u32 - 1) << 4) | 1 << 20;
        let mut out = head.to_le_bytes()[..3].to_vec();
        out.extend(input);
        out.push(3); // An empty last meta-block.
        Ok(out)
    }

    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Brotli
    }
}

/// The arguments of Go's `serverSetup`.
#[derive(Clone)]
pub(super) struct ServerSetup {
    pub(super) version: u16,
    pub(super) group: u16,
    pub(super) cipher: CipherSuite,
    pub(super) alpn: &'static str,
    /// `brotli`, `coalesce`, `certreq`, `status`, `no-tickets`, `sid`, `update`,
    /// `alert-source`.
    pub(super) features: &'static str,
}

impl ServerSetup {
    pub(super) fn tls13(alpn: &'static str, features: &'static str) -> ServerSetup {
        ServerSetup { version: 13, group: bssl::GROUP_X25519, cipher: CipherSuite::TLS13_AES_128_GCM_SHA256, alpn, features }
    }

    pub(super) fn tls12(alpn: &'static str, features: &'static str) -> ServerSetup {
        let cipher = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
        ServerSetup { version: 12, group: bssl::GROUP_X25519, cipher, alpn, features }
    }
}

const OCSP_RESPONSE: &[u8] = &[0x30, 3, 10, 1, 3];

pub(super) struct TestServer {
    config: Arc<ServerConfig>,
    features: &'static str,
    /// Go writes it to the standard input of its `alert-source` server.
    pub(super) alert: Rc<Cell<u8>>,
    /// The outcome of each connection.
    pub(super) results: Rc<RefCell<Vec<Result<(), rustls::Error>>>>,
}

#[allow(deprecated)] // It lacks post-quantum algorithms, which these tests leave to Go's server.
fn default_provider() -> rustls::crypto::CryptoProvider {
    provider::default_provider()
}

/// Requests a client certificate and fails the handshake without one.
fn client_verifier(cert: &ServerCertificate) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(cert.cert.clone())).unwrap();
    rustls::server::WebPkiClientVerifier::builder_with_provider(roots.into(), Arc::new(default_provider()))
        .build()
        .unwrap()
}

fn has_feature(features: &str, feature: &str) -> bool {
    features.split('+').any(|f| f == feature)
}

pub(super) fn launch_server(certificate: &ServerCertificate, setup: &ServerSetup) -> TestServer {
    let has = |feature: &str| has_feature(setup.features, feature);
    let mut crypto = default_provider();
    crypto.kx_groups.retain(|group| u16::from(group.name()) == setup.group);
    crypto.cipher_suites.retain(|suite: &SupportedCipherSuite| suite.suite() == setup.cipher);
    let version = if setup.version == 13 { &rustls::version::TLS13 } else { &rustls::version::TLS12 };
    let builder =
        ServerConfig::builder_with_provider(Arc::new(crypto)).with_protocol_versions(&[version]).unwrap();
    let builder = if has("certreq") {
        builder.with_client_cert_verifier(client_verifier(certificate))
    } else {
        builder.with_no_client_auth()
    };
    let chain = vec![CertificateDer::from(certificate.cert.clone())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certificate.key.clone()));
    let ocsp = if has("status") { OCSP_RESPONSE.to_vec() } else { Vec::new() };
    let mut config = builder.with_single_cert_with_ocsp(chain, key, ocsp).unwrap();
    if !setup.alpn.is_empty() {
        config.alpn_protocols = vec![setup.alpn.as_bytes().to_vec()];
    }
    if has("brotli") {
        config.cert_compressors = vec![&StoredBrotli];
        config.cert_compression_cache = Arc::new(CompressionCache::Disabled);
    }
    if has("no-tickets") {
        config.send_tls13_tickets = 0;
    } else if !has("sid") {
        config.ticketer = provider::Ticketer::new().unwrap();
    }
    config.enable_secret_extraction = has("alert-source");
    TestServer { config: Arc::new(config), features: setup.features, alert: Rc::default(), results: Rc::default() }
}

impl TestServer {
    /// Starts a connection and returns the client's end of it.
    pub(super) fn dial(&self) -> HostConn {
        self.dial_with_buffer(1 << 20)
    }

    pub(super) fn dial_with_buffer(&self, size: usize) -> HostConn {
        let (client, server) = tokio::io::duplex(size);
        let (config, features, results) = (self.config.clone(), self.features, self.results.clone());
        let alert = self.alert.clone();
        tokio::task::spawn_local(async move {
            let result = serve(server, config, features, alert).await;
            results.borrow_mut().push(result);
        });
        HostConn::new(client)
    }
}

/// Sends `metadata`, then echoes until the peer shuts its side down.
async fn serve(
    mut io: DuplexStream,
    config: Arc<ServerConfig>,
    features: &str,
    alert: Rc<Cell<u8>>,
) -> Result<(), rustls::Error> {
    let mut tls = ServerConnection::new(config).unwrap();
    tls.set_buffer_limit(None);
    let mut greeted = false;
    let mut data = vec![0; 1 << 16];
    loop {
        if !tls.is_handshaking() && !greeted {
            greeted = true;
            let metadata = metadata(&tls);
            tls.writer().write_all(&metadata).unwrap();
            if has_feature(features, "alert-source") && alert.get() != 0 {
                let mut out = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut out).unwrap();
                }
                out.extend(seal_alert(tls, alert.get()));
                let _ = io.write_all(&out).await;
                let _ = io.read_to_end(&mut data).await;
                return Ok(());
            }
            if has_feature(features, "coalesce") {
                tls.writer().write_all(b"next").unwrap();
            }
            if has_feature(features, "update") {
                // Asks the client to update its keys as well.
                tls.refresh_traffic_keys().unwrap();
            }
        }
        let mut out = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut out).unwrap();
        }
        if !out.is_empty() && io.write_all(&out).await.is_err() {
            return Ok(());
        }
        let n = io.read(&mut data).await.unwrap_or(0);
        if n == 0 {
            return Ok(());
        }
        let mut input = &data[..n];
        while !input.is_empty() {
            tls.read_tls(&mut input).unwrap();
            let state = match tls.process_new_packets() {
                Ok(state) => state,
                Err(err) => {
                    let mut out = Vec::new();
                    while tls.wants_write() {
                        tls.write_tls(&mut out).unwrap();
                    }
                    let _ = io.write_all(&out).await;
                    return Err(err);
                }
            };
            let mut echo = vec![0; state.plaintext_bytes_to_read()];
            tls.reader().read_exact(&mut echo).unwrap();
            tls.writer().write_all(&echo).unwrap();
            if state.peer_has_closed() {
                tls.send_close_notify();
            }
        }
    }
}

/// rustls only sends the alerts it means.
fn seal_alert(tls: ServerConnection, alert: u8) -> Vec<u8> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
    let (seq, secrets) = tls.dangerous_extract_secrets().unwrap().tx;
    let rustls::ConnectionTrafficSecrets::Aes128Gcm { key, iv } = secrets else { panic!("wrong suite") };
    let mut nonce: [u8; 12] = iv.as_ref().try_into().unwrap();
    nonce[4..].iter_mut().zip(seq.to_be_bytes()).for_each(|(n, s)| *n ^= s);
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key.as_ref()).unwrap());
    let header = [23, 3, 3, 0, 3 + 16];
    let mut data = vec![2, alert, 21];
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(header), &mut data).unwrap();
    [&header[..], &data].concat()
}

/// version, suite, group, resumed, compressed, ALPS, early data. The last
/// three stay zero with this server.
fn metadata(tls: &ServerConnection) -> [u8; 10] {
    let mut out = [0; 10];
    out[..2].copy_from_slice(&u16::from(tls.protocol_version().unwrap()).to_be_bytes());
    out[2..4].copy_from_slice(&u16::from(tls.negotiated_cipher_suite().unwrap().suite()).to_be_bytes());
    let group = tls.negotiated_key_exchange_group().map_or(0, |group| u16::from(group.name()));
    out[4..6].copy_from_slice(&group.to_be_bytes());
    out[6] = (tls.handshake_kind() == Some(HandshakeKind::Resumed)) as u8;
    out
}

pub(super) fn check_metadata(metadata: &[u8], version: u16, suite: u16, group: u16, resumed: bool) {
    let mut want = [0; 10];
    want[..2].copy_from_slice(&version.to_be_bytes());
    want[2..4].copy_from_slice(&suite.to_be_bytes());
    want[4..6].copy_from_slice(&group.to_be_bytes());
    want[6] = resumed as u8;
    assert_eq!(metadata, want, "server metadata");
}

pub(super) fn test_client_context(runner: &Rc<SingleThreadTaskRunner>, roots: &[u8]) -> Rc<NativeClientContext> {
    let verifier = cert::Verifier::new(Some(roots)).unwrap();
    NativeClientContext::new(runner, Some(new_naive_config_service()), Some(verifier))
}

pub(super) async fn read_and_close_server_state(c: &Rc<SslClientSocketImpl>) {
    let metadata = read_full(c, 10).await;
    assert_eq!(c.with_tls(|tls| tls.did_resume()), metadata[6] != 0);
    assert!(c.with_tls(|tls| tls.handshake_complete()));
    assert_eq!(close_write(c).await, OK);
    assert_eq!(read_all(c).await, Ok(Vec::new()), "shutdown");
    c.close();
}

#[tokio::test]
async fn test_tcp_reference() {
    let (ecdsa, rsa) = (generate_certificate(false), generate_certificate(true));
    use CipherSuite as S;
    let cases = [
        ("TLS13_X25519_Brotli", 13, bssl::GROUP_X25519, S::TLS13_AES_128_GCM_SHA256, "h2", "brotli", &ecdsa, false),
        ("TLS13_hrr_P256_SHA384", 13, bssl::GROUP_P256, S::TLS13_AES_256_GCM_SHA384, "h2", "", &rsa, false),
        ("TLS13_hrr_P384_no_ALPN", 13, bssl::GROUP_P384, S::TLS13_CHACHA20_POLY1305_SHA256, "", "brotli", &ecdsa, false),
        ("TLS13_X25519_ChaCha", 13, bssl::GROUP_X25519, S::TLS13_CHACHA20_POLY1305_SHA256, "http/1.1", "", &rsa, false),
        ("TLS12_ECDHE_RSA_GCM", 12, bssl::GROUP_X25519, S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "h2", "", &rsa, true),
        ("TLS12_ECDHE_ECDSA_GCM", 12, bssl::GROUP_P256, S::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, "h2", "sid", &ecdsa, true),
        ("TLS12_ECDHE_ECDSA_ChaCha", 12, bssl::GROUP_P384, S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, "http/1.1", "", &ecdsa, true),
        ("TLS12_ECDHE_ECDSA_AES128_GCM", 12, bssl::GROUP_X25519, S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "h2", "", &ecdsa, true),
        ("TLS12_ECDHE_RSA_AES256_GCM", 12, bssl::GROUP_P256, S::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, "", "", &rsa, false),
        ("TLS12_ECDHE_RSA_ChaCha", 12, bssl::GROUP_X25519, S::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, "h2", "", &rsa, true),
    ];
    on_sequence(|runner| async move {
        for (name, version, group, cipher, alpn, features, key, false_start) in cases {
            let setup = ServerSetup { version, group, cipher, alpn, features };
            let server = launch_server(key, &setup);
            let client = test_client_context(&runner, &key.cert);
            for i in 0..2 {
                let conn = client.create_ssl_client_socket(server.dial(), server_name(HOST), test_socket_config(&client, false));
                assert_eq!(connect_for_test(&conn).await, OK, "{name}: handshake {i}: {:?}", conn.handshake_error());
                let (suite, resumed) = (u16::from(cipher), i > 0);
                check_connection(&conn, name, version, suite, alpn, resumed, !resumed && false_start);
                let data = format!("proxy data {i}\n").repeat(3300).into_bytes();
                assert!(!conn.was_ever_used(), "handshake and peek counted as socket use");
                assert_eq!(write(&conn, &data[..21]).await, 21);
                assert!(conn.was_ever_used(), "application write was not recorded");
                let metadata = read_full(&conn, 10).await;
                assert!(conn.with_tls(|tls| tls.handshake_complete()), "unfinished handshake");
                // rustls does not report a group for a resumed TLS 1.2 session.
                let group = if resumed && version == 12 { 0 } else { group };
                check_metadata(&metadata, 0x300 + version - 9, suite, group, resumed);
                assert_eq!(write(&conn, &data[21..]).await, data.len() as i32 - 21);
                assert_eq!(close_write(&conn).await, OK);
                assert_eq!(read_all(&conn).await.as_deref(), Ok(&data[..]), "{name}: echo");
                conn.close();
            }
            settle().await;
            assert_eq!(*server.results.borrow(), [Ok(()), Ok(())], "{name}");
        }
    })
    .await;
}

/// What the client knows about a finished handshake.
fn check_connection(
    conn: &Rc<SslClientSocketImpl>,
    name: &str,
    version: u16,
    suite: u16,
    alpn: &str,
    resumed: bool,
    false_start: bool,
) {
    assert_eq!(conn.with_tls(|tls| (tls.cipher_suite(), tls.did_resume())), (suite, resumed), "{name}");
    assert_eq!(conn.negotiated_protocol(), alpn, "{name}");
    assert_eq!(conn.false_start.get(), false_start, "{name}: false start");
    let mut info = Info::default();
    assert!(conn.get_ssl_info(&mut info));
    assert_eq!(info.connection_status, (version as i32 - 7) << 20 | suite as i32, "{name}");
    let want_h2_security = version == 13 || [0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9].contains(&suite);
    let suite = connection_status_to_cipher_suite(info.connection_status);
    assert_eq!(is_tls_cipher_suite_allowed_by_http2(suite), want_h2_security, "{name}");
    assert_eq!(conn.peer_application_settings(), None);
}

/// rustls refuses a ClientHello without its protocol, so one server offers
/// both. Go's server falls back instead. ALPS is not covered.
#[tokio::test]
async fn test_http11_required_reference() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        for setup in [ServerSetup::tls12("h2", ""), ServerSetup::tls13("h2", "")] {
            let mut server = launch_server(&keys, &setup);
            Arc::get_mut(&mut server.config).unwrap().alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let client = test_client_context(&runner, &keys.cert);
            for (i, want) in ["h2", "http/1.1", "h2"].into_iter().enumerate() {
                let config = test_socket_config(&client, i == 1);
                let conn = client.create_ssl_client_socket(server.dial(), server_name(HOST), config);
                assert_eq!(connect_for_test(&conn).await, OK);
                assert_eq!(conn.negotiated_protocol(), want);
                assert_eq!(conn.with_tls(|tls| tls.did_resume()), i != 0);
                read_and_close_server_state(&conn).await;
            }
        }
    })
    .await;
}

/// Go's TLS12_RSA needs RSA key exchange, which rustls does not have.
#[tokio::test]
async fn test_tcp_key_usage_reference() {
    let encrypt_only = generate_certificate_with_key_usage(true, KEY_ENCIPHERMENT);
    on_sequence(|runner| async move {
        let tls12 = ServerSetup { cipher: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ..ServerSetup::tls12("h2", "") };
        for (setup, want_alert) in [(tls12, false), (ServerSetup::tls13("h2", ""), true)] {
            let server = launch_server(&encrypt_only, &setup);
            let client = test_client_context(&runner, &encrypt_only.cert);
            let conn = client.create_ssl_client_socket(server.dial(), server_name(HOST), test_socket_config(&client, false));
            assert_eq!(connect_for_test(&conn).await, ERR_SSL_KEY_USAGE_INCOMPATIBLE);
            let err = conn.connect_err.borrow().clone().unwrap();
            assert!(err.is(bssl::SSL_R_KEY_USAGE_BIT_INCORRECT));
            let alert = err.as_alert().map(|alert| (alert.remote, alert.alert));
            assert_eq!(alert, want_alert.then_some((false, bssl::SSL_AD_ILLEGAL_PARAMETER)));
            conn.close();
        }
    })
    .await;
}

#[tokio::test]
async fn test_tcp_reject_reference() {
    let credentials = generate_certificate(false);
    on_sequence(|runner| async move {
        // Go passes no roots at all for an untrusted certificate.
        let (roots, other) = (&credentials.cert[..], &generate_certificate(false).cert[..]);
        for (name, host, setup, roots, want) in [
            ("host", "wrong.example", ServerSetup::tls13("h2", ""), roots, ERR_CERT_COMMON_NAME_INVALID),
            ("untrusted", HOST, ServerSetup::tls13("h2", "brotli"), other, ERR_CERT_AUTHORITY_INVALID),
            ("certreq", HOST, ServerSetup::tls13("h2", "certreq"), roots, ERR_CLIENT_AUTH_CERT_NEEDED),
            ("certreq12", HOST, ServerSetup::tls12("h2", "certreq"), roots, ERR_CLIENT_AUTH_CERT_NEEDED),
        ] {
            let server = launch_server(&credentials, &setup);
            let client = test_client_context(&runner, roots);
            let conn = client.create_ssl_client_socket(server.dial(), server_name(host), test_socket_config(&client, false));
            assert_eq!(connect_for_test(&conn).await, want, "{name}: {:?}", conn.handshake_error());
            assert!(!conn.is_connected());
            conn.close();
            settle().await;
            if is_certificate_error(want) {
                let alert = rustls::Error::AlertReceived(rustls::AlertDescription::CertificateUnknown);
                assert_eq!(*server.results.borrow(), [Err(alert)], "{name}");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn test_tcp_reference_session_isolation() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        for setup in [ServerSetup::tls12("h2", ""), ServerSetup::tls13("h2", "")] {
            let server = launch_server(&keys, &setup);
            check_session_isolation(&runner, &keys.cert, false, || std::future::ready(server.dial())).await;
        }
    })
    .await;
}

/// Go's RSA case, whose sessions are bound to the address of the peer.
/// TLS_GOSERVER is a build of boringssl/ssl/testdata/goserver.
#[tokio::test]
#[ignore]
async fn test_tcp_reference_session_isolation_rsa() {
    let cert = std::env::temp_dir().join(format!("goserver-{}.pem", std::process::id()));
    let mut server = std::process::Command::new(std::env::var_os("TLS_GOSERVER").expect("TLS_GOSERVER is not set"))
        .args(["-max", "12", "-key", "rsa", "-suites", "TLS_RSA_WITH_AES_128_GCM_SHA256", "-cert"])
        .arg(&cert)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    let mut output = std::io::BufReader::new(server.stdout.take().unwrap());
    std::io::BufRead::read_line(&mut output, &mut port).unwrap();
    let port: u16 = port.trim().strip_prefix("PORT ").unwrap().parse().unwrap();
    let roots = std::fs::read(&cert).unwrap();
    std::fs::remove_file(&cert).unwrap();
    on_sequence(|runner| async move {
        let dial = || async { HostConn::new(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap()) };
        check_session_isolation(&runner, &roots, true, dial).await;
    })
    .await;
    server.kill().unwrap();
    server.wait().unwrap();
}

async fn check_session_isolation<F: std::future::Future<Output = HostConn>>(
    runner: &Rc<SingleThreadTaskRunner>,
    roots: &[u8],
    rsa: bool,
    dial: impl Fn() -> F,
) {
    let (client, other) = (test_client_context(runner, roots), test_client_context(runner, roots));
    let (key, different_key) = (create_transient(), create_transient());
    let (first, second) = ("192.0.2.1:443", "192.0.2.2:443");
    for (i, (c, key, port, addr, resume)) in [
        (&client, &key, 443, first, false),
        (&client, &different_key, 443, first, false),
        (&client, &key, 443, first, true),
        (&client, &different_key, 443, first, true),
        (&client, &key, 443, first, true),
        (&client, &key, 443, second, !rsa),
        (&other, &key, 443, first, false),
        (&client, &key, 8443, first, false),
        (&client, &key, 443, "", !rsa),
        (&client, &key, 443, first, true),
    ]
    .into_iter()
    .enumerate()
    {
        let remote_addr: Option<SocketAddr> = addr.parse().ok();
        let raw = HostConn { remote_addr, ..dial().await };
        let mut config = test_socket_config(c, false);
        config.network_anonymization_key = key.clone();
        let server = HostPortPair { host: "127.0.0.1".to_string(), port };
        let conn = c.create_ssl_client_socket(raw, server, config);
        assert_eq!(connect_for_test(&conn).await, OK, "handshake {i}: {:?}", conn.handshake_error());
        assert_eq!(conn.with_tls(|tls| tls.did_resume()), resume, "handshake {i}");
        // The tickets of TLS 1.3 follow the handshake.
        assert_eq!(write(&conn, b"x").await, 1);
        assert!(read(&conn, 64).await > 0);
        conn.close();
    }
}

#[tokio::test]
async fn test_tcp_reverify_reference() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        for setup in [ServerSetup::tls13("h2", ""), ServerSetup::tls12("h2", "")] {
            let server = launch_server(&keys, &setup);
            let client = test_client_context(&runner, &keys.cert);
            let conn = tls_config(&client, Some(server.dial()), HOST, 443, false);
            let received = Rc::new(Cell::new(0));
            let (c, count) = (conn.clone(), received.clone());
            conn.with_tls(|tls| {
                tls.new_session = Some(Box::new(move |session| {
                    c.new_session_callback(session);
                    count.set(count.get() + 1);
                }))
            });
            assert_eq!(connect_and_wait(&conn).await, OK);
            settle().await;
            // The post-handshake peek receives the session before the first application read.
            assert_eq!(received.get(), if setup.version == 13 { 2 } else { 1 });
            read_and_close_server_state(&conn).await;

            let key = conn.get_session_cache_key(String::new());
            let session = client.cache.as_ref().unwrap().borrow_mut().lookup(&key).expect("missing resumption session");
            if setup.version == 13 {
                let selected = |c: &Rc<SslClientSocketImpl>| c.with_tls(|tls| tls.get_session().map(std::ptr::from_ref));
                let second = tls_config(&client, None, HOST, 443, false);
                let third = tls_config(&client, None, HOST, 443, false);
                assert!(selected(&second).is_some_and(|second| second != Rc::as_ptr(&session)));
                assert_eq!(selected(&third), None, "tickets were not single use");
            }
            // Go changes the verification name after selecting the session,
            // and keeps the original SNI. The name is fixed here, so this
            // gives a socket of the other name the same SNI and session.
            let socket = tls_config(&client, Some(server.dial()), "different.example", 443, false);
            socket.with_tls(|tls| {
                assert!(tls.get_session().is_none());
                assert!(tls.set_tls_ext_host_name(HOST));
                tls.set_session(Some(session));
            });
            assert_eq!(connect_and_wait(&socket).await, ERR_CERT_COMMON_NAME_INVALID, "resumed without re-verification");
            assert!(socket.with_tls(|tls| tls.did_resume()));
            socket.close();
        }
    })
    .await;
}

/// The server has no SCT list to send.
#[tokio::test]
async fn test_tcp_status_reference() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        let tls12 = ServerSetup { group: bssl::GROUP_P256, ..ServerSetup::tls12("h2", "status") };
        for setup in [tls12, ServerSetup::tls13("h2", "status+brotli")] {
            let server = launch_server(&keys, &setup);
            let client = test_client_context(&runner, &keys.cert);
            for i in 0..2 {
                let conn = tls_config(&client, Some(server.dial()), HOST, 443, false);
                let verification = Rc::new(RefCell::new(Vec::new()));
                let (c, results) = (conn.clone(), verification.clone());
                conn.with_tls(|tls| {
                    tls.config_mut().unwrap().verify_peer = Some(Rc::new(move |chain, ocsp, scts, name| {
                        assert_eq!((ocsp, scts), (OCSP_RESPONSE, &[][..]), "connection {i}");
                        let result = c.verify_cert(chain, ocsp, scts, name);
                        results.borrow_mut().push(result.clone());
                        result
                    }));
                });
                assert_eq!(connect_and_wait(&conn).await, OK);
                // A miss suspends and then resumes BoringSSL. The same chain and
                // stapled response on resumption should hit the cache.
                if i == 0 {
                    assert_eq!(*verification.borrow(), [Err(ErrWantCertificateVerify.into()), Ok(())]);
                } else {
                    assert_eq!(*verification.borrow(), [Ok(())]);
                }
                assert_eq!(conn.with_tls(|tls| tls.did_resume()), i > 0);
                read_and_close_server_state(&conn).await;
            }
        }
    })
    .await;
}
