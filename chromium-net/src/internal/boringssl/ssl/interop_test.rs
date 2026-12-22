// Rust-only file: naiveproxy-go has no in-process server to run whole handshakes against.
//
// The client is configured like Chromium's SSLClientSocketImpl::Init and talks to rustls
// (on ring) over an in-memory pipe, so nothing here is checked against our own code.
// `test_external_server` at the end does the same over TCP, see its comment.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::rc::Rc;
use std::sync::Arc;

use ring::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair};
use rustls::compress::{CertCompressor, CompressionCache, CompressionFailed, CompressionLevel};
use rustls::crypto::ring as provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CipherSuite as RustlsSuite, HandshakeKind, ServerConfig, ServerConnection};

use super::*;

const HOST: &str = "interop.test";

/// Deprecated for its lack of post-quantum groups, which `test_external_server` can cover.
#[allow(deprecated)]
fn default_provider() -> rustls::crypto::CryptoProvider {
    provider::default_provider()
}

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Key {
    P256,
    P384,
    Rsa,
}

/// A self-signed certificate for HOST and its key, in PKCS#8.
fn certificate(key: Key) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let rng = ring::rand::SystemRandom::new();
    let null = tlv(5, &[]);
    let oid = |s: &str| tlv(6, &[&from_hex(s)]);
    let (pkcs8, spki, sig_alg);
    let sign: Box<dyn Fn(&[u8]) -> Vec<u8>>;
    match key {
        Key::P256 | Key::P384 => {
            let (alg, curve, sig) = if key == Key::P256 {
                (&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, "2a8648ce3d030107", "2a8648ce3d040302")
            } else {
                (&ring::signature::ECDSA_P384_SHA384_ASN1_SIGNING, "2b81040022", "2a8648ce3d040303")
            };
            pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap().as_ref().to_vec();
            let pair = EcdsaKeyPair::from_pkcs8(alg, &pkcs8, &rng).unwrap();
            let spki_alg = tlv(0x30, &[&oid("2a8648ce3d0201"), &oid(curve)]);
            spki = tlv(0x30, &[&spki_alg, &tlv(3, &[&[0], pair.public_key().as_ref()])]);
            sig_alg = tlv(0x30, &[&oid(sig)]);
            sign = Box::new(move |msg| pair.sign(&ring::rand::SystemRandom::new(), msg).unwrap().as_ref().to_vec());
        }
        Key::Rsa => {
            pkcs8 = include_bytes!("../crypto/rsa/testdata/sign_key.pk8").to_vec();
            let pair = RsaKeyPair::from_pkcs8(&pkcs8).unwrap();
            let spki_alg = tlv(0x30, &[&oid("2a864886f70d010101"), &null]);
            spki = tlv(0x30, &[&spki_alg, &tlv(3, &[&[0], pair.public_key().as_ref()])]);
            sig_alg = tlv(0x30, &[&oid("2a864886f70d01010b"), &null]);
            sign = Box::new(move |msg| {
                let mut sig = vec![0; pair.public().modulus_len()];
                let rng = ring::rand::SystemRandom::new();
                pair.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig).unwrap();
                sig
            });
        }
    }
    let name = tlv(0x30, &[&tlv(0x31, &[&tlv(0x30, &[&oid("550403"), &tlv(12, &[HOST.as_bytes()])])])]);
    let validity = tlv(0x30, &[&tlv(0x17, &[b"200101000000Z"]), &tlv(0x18, &[b"21000101000000Z"])]);
    // Enough names for the compressed certificate to span several reads.
    let mut names = vec![tlv(0x82, &[HOST.as_bytes()])];
    names.extend((0..40).map(|i| tlv(0x82, &[format!("padding-name-{i}.{HOST}").as_bytes()])));
    let san = tlv(0x30, &[&names.concat()]);
    // digitalSignature and keyEncipherment.
    let key_usage = tlv(0x30, &[&oid("551d0f"), &tlv(4, &[&tlv(3, &[&[5, 0xa0]])])]);
    let extensions = tlv(0xa3, &[&tlv(0x30, &[&key_usage, &tlv(0x30, &[&oid("551d11"), &tlv(4, &[&san])])])]);
    let version = tlv(0xa0, &[&tlv(2, &[&[2]])]);
    let tbs = tlv(0x30, &[&version, &tlv(2, &[&[1]]), &sig_alg, &name, &validity, &name, &spki, &extensions]);
    let cert = tlv(0x30, &[&tbs, &sig_alg, &tlv(3, &[&[0], &sign(&tbs)])]);
    (CertificateDer::from(cert), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Emits an uncompressed meta-block, which every decoder has to accept.
#[derive(Debug)]
struct StoredBrotli;

impl CertCompressor for StoredBrotli {
    fn compress(&self, input: Vec<u8>, _: CompressionLevel) -> Result<Vec<u8>, CompressionFailed> {
        if input.is_empty() || input.len() > 1 << 16 {
            return Err(CompressionFailed);
        }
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

struct Server {
    key: Key,
    versions: Vec<&'static rustls::SupportedProtocolVersion>,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    suites: Vec<rustls::SupportedCipherSuite>,
    alpn: Vec<&'static str>,
    compress: bool,
    tickets: bool,
}

impl Default for Server {
    fn default() -> Server {
        Server {
            key: Key::P256,
            versions: vec![&rustls::version::TLS13, &rustls::version::TLS12],
            groups: default_provider().kx_groups,
            suites: default_provider().cipher_suites,
            alpn: vec!["h2", "http/1.1"],
            compress: false,
            tickets: true,
        }
    }
}

impl Server {
    fn build(self) -> Arc<ServerConfig> {
        let mut crypto = default_provider();
        crypto.kx_groups = self.groups;
        crypto.cipher_suites = self.suites;
        let (cert, key) = certificate(self.key);
        let mut config = ServerConfig::builder_with_provider(Arc::new(crypto))
            .with_protocol_versions(&self.versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        config.alpn_protocols = self.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        if self.compress {
            config.cert_compressors = vec![&StoredBrotli];
            config.cert_compression_cache = Arc::new(CompressionCache::Disabled);
        }
        if self.tickets {
            config.ticketer = provider::Ticketer::new().unwrap();
        }
        Arc::new(config)
    }
}

/// The two directions of the connection. The client reads at most `chunk` bytes at a time.
struct Pipe {
    to_client: VecDeque<u8>,
    to_server: Vec<u8>,
    chunk: usize,
}

impl Transport for Rc<RefCell<Pipe>> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        let mut pipe = self.borrow_mut();
        let n = pipe.chunk.min(buf.len()).min(pipe.to_client.len());
        if n == 0 {
            return Err(ErrWantRead.into());
        }
        for (dst, src) in buf.iter_mut().zip(pipe.to_client.drain(..n)) {
            *dst = src;
        }
        Ok(n)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        self.borrow_mut().to_server.extend(buf);
        Ok(buf.len())
    }
}

fn brotli(len: usize, input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    brotli_decompressor::BrotliDecompress(&mut &input[..], &mut out).ok()?;
    (out.len() == len).then_some(out)
}

/// The client's share of a test: its context and what its callbacks have seen.
struct Client {
    ctx: Rc<Context>,
    chain: Rc<RefCell<Vec<Vec<u8>>>>,
    /// What the certificate verifier answers. It is asked again after `ErrWantCertificateVerify`.
    verdicts: Rc<RefCell<VecDeque<Result<(), Error>>>>,
    verified: Rc<Cell<usize>>,
    decompressed: Rc<Cell<usize>>,
    sessions: Rc<RefCell<Vec<Rc<Session>>>>,
}

impl Client {
    /// The context of SSLClientSocketImpl::SSLContext.
    fn new() -> Client {
        let mut ctx = new_context(false).unwrap();
        ctx.reverify_on_resume = true;
        ctx.set_timeout(60 * 60);
        ctx.grease_enabled = true;
        ctx.grease_sig_algs = true;
        let decompressed = Rc::new(Cell::new(0));
        let count = decompressed.clone();
        let decompress: Rc<DecompressFn> = Rc::new(move |len, input| {
            count.set(count.get() + 1);
            brotli(len, input)
        });
        assert!(ctx.add_cert_compression_alg(CertCompression { id: CERT_COMPRESSION_BROTLI, decompress: Some(decompress) }));
        Client {
            ctx: Rc::new(ctx),
            chain: Rc::default(),
            verdicts: Rc::default(),
            verified: Rc::default(),
            decompressed,
            sessions: Rc::default(),
        }
    }

    /// SSLClientSocketImpl::Init.
    fn connect(&self, transport: Box<dyn Transport>, host: &str, configure: impl FnOnce(&mut Config)) -> Conn {
        let mut c = new_ssl(self.ctx.clone()).unwrap();
        let sessions = self.sessions.clone();
        c.new_session = Some(Box::new(move |session| sessions.borrow_mut().push(session)));
        assert!(c.set_tls_ext_host_name(host));
        c.legacy_server_connect = true;
        c.enable_false_start = true;
        let config = c.config_mut().unwrap();
        let (chain, verdicts, verified) = (self.chain.clone(), self.verdicts.clone(), self.verified.clone());
        config.verify_peer = Some(Rc::new(move |certs, _, _, _| {
            verified.set(verified.get() + 1);
            *chain.borrow_mut() = certs.to_vec();
            verdicts.borrow_mut().pop_front().unwrap_or(Ok(()))
        }));
        assert!(config.set_group_ids(&[GROUP_X25519_MLKEM768, GROUP_X25519, GROUP_P256, GROUP_P384]));
        config.set_min_proto_version(TLS12).unwrap();
        config.set_max_proto_version(TLS13).unwrap();
        assert!(config.set_strict_cipher_list("ALL:!aPSK:!ECDSA+SHA1:!3DES"));
        config
            .set_verify_algorithm_prefs(&[
                SIGN_MLDSA44,
                SIGN_MLDSA65,
                SIGN_MLDSA87,
                SIGN_ECDSA_P256_SHA256,
                SIGN_RSA_PSS_RSAE_SHA256,
                SIGN_RSA_PKCS1_SHA256,
                SIGN_ECDSA_P384_SHA384,
                SIGN_RSA_PSS_RSAE_SHA384,
                SIGN_RSA_PKCS1_SHA384,
                SIGN_RSA_PSS_RSAE_SHA512,
                SIGN_RSA_PKCS1_SHA512,
            ])
            .unwrap();
        config.use_new_alps_codepoint = true;
        assert_eq!(config.set_alpn_protos(b"\x02h2\x08http/1.1"), 0);
        assert!(config.add_application_settings("h2", &[]));
        config.enable_sct = true;
        config.enable_ocsp = true;
        config.enable_ech_grease = true;
        config.permute_extensions = true;
        configure(config);
        c.set_renegotiate_mode(RenegotiateExplicit);
        c.set_shed_handshake_config(true);
        // The latest session, as from the session cache.
        if let Some(session) = self.sessions.borrow_mut().pop() {
            c.set_session(Some(session));
        }
        c.set_bio(transport);
        c.set_connect_state();
        c
    }
}

struct Peers {
    client: Conn,
    server: ServerConnection,
    pipe: Rc<RefCell<Pipe>>,
    /// The application data which the server has received.
    received: Vec<u8>,
}

impl Peers {
    fn new(client: &Client, server: &Arc<ServerConfig>, chunk: usize) -> Peers {
        Peers::with_config(client, server, chunk, |_| {})
    }

    fn with_config(client: &Client, server: &Arc<ServerConfig>, chunk: usize, configure: impl FnOnce(&mut Config)) -> Peers {
        let pipe = Rc::new(RefCell::new(Pipe { to_client: VecDeque::new(), to_server: Vec::new(), chunk }));
        Peers {
            client: client.connect(Box::new(pipe.clone()), HOST, configure),
            server: ServerConnection::new(server.clone()).unwrap(),
            pipe,
            received: Vec::new(),
        }
    }

    /// Hands the server what the client has sent, and the other way round.
    fn exchange(&mut self) -> Result<(), rustls::Error> {
        let input = std::mem::take(&mut self.pipe.borrow_mut().to_server);
        let mut input = &input[..];
        let mut result = Ok(());
        while !input.is_empty() && result.is_ok() {
            self.server.read_tls(&mut input).unwrap();
            result = self.server.process_new_packets().map(|_| ());
            // rustls limits what it buffers. This ends with WouldBlock unless the client has closed.
            let _ = self.server.reader().read_to_end(&mut self.received);
        }
        let mut output = Vec::new();
        while self.server.wants_write() {
            self.server.write_tls(&mut output).unwrap();
        }
        self.pipe.borrow_mut().to_client.extend(output);
        result
    }

    fn handshake(&mut self) -> Result<(), Error> {
        for _ in 0..100_000 {
            match self.client.handshake() {
                Ok(()) => return Ok(()),
                Err(err) if err == ErrWantCertificateVerify => {}
                Err(err) if wants_io(&err) => {}
                Err(err) => return Err(err),
            }
            // An alert of the server is still in its output if this fails.
            let _ = self.exchange();
        }
        panic!("stuck handshake");
    }

    /// Sends `data` to the server, which echoes it.
    fn echo(&mut self, data: &[u8]) {
        assert_eq!(self.client.write(data), (data.len(), Ok(())));
        self.exchange().unwrap();
        assert!(self.received == data, "the server received other data");
        self.received.clear();
        self.server.writer().write_all(data).unwrap();
        self.receive(data);
    }

    fn receive(&mut self, want: &[u8]) {
        let (mut got, mut buf) = (Vec::<u8>::new(), [0; 4096]);
        while got.len() < want.len() {
            match self.client.read(&mut buf) {
                Ok(n) => got.extend(&buf[..n]),
                Err(err) if err == ErrWantRead => self.exchange().unwrap(),
                Err(err) => panic!("read: {err:?}"),
            }
        }
        assert!(got == want, "the client received other data");
    }

    /// Handshakes, exchanges data in both directions and closes.
    fn run(&mut self) {
        self.handshake().unwrap();
        self.exchange().unwrap();
        assert!(!self.server.is_handshaking());
        let data: Vec<u8> = (0..50_000u32).map(|i| (i * 7 >> 3) as u8).collect();
        self.server.set_buffer_limit(None);
        for len in [1, 1000, data.len()] {
            self.echo(&data[..len]);
        }
        assert_eq!(self.client.version(), if self.tls13() { TLS13 } else { TLS12 });
        self.client.close_write().unwrap();
        self.exchange().unwrap();
        assert_eq!(self.server.reader().read(&mut [0; 1]).unwrap(), 0, "no close_notify from the client");
        self.server.send_close_notify();
        self.exchange().unwrap();
        assert_eq!(self.client.read(&mut [0; 1]), Err(Error::Eof));
    }

    fn tls13(&self) -> bool {
        self.server.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
    }

    fn suite(&self) -> RustlsSuite {
        self.server.negotiated_cipher_suite().unwrap().suite()
    }
}

/// Every cipher suite, certificate type and group which rustls shares with the client.
#[test]
fn test_rustls_parameters() {
    let all = default_provider();
    for suite in &all.cipher_suites {
        for key in [Key::P256, Key::P384, Key::Rsa] {
            let id = suite.suite();
            let rsa = format!("{id:?}").contains("_RSA_");
            if suite.tls13().is_none() && rsa != (key == Key::Rsa) {
                continue;
            }
            let client = Client::new();
            let server = Server { key, suites: vec![*suite], ..Default::default() }.build();
            let mut peers = Peers::new(&client, &server, usize::MAX);
            peers.run();
            assert_eq!((peers.suite(), peers.tls13()), (id, suite.tls13().is_some()), "{key:?}");
            assert_eq!(peers.client.cipher_suite(), u16::from(id));
            assert_eq!(client.verified.get(), 1);
            assert_eq!(peers.server.server_name(), Some(HOST));
        }
    }
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for group in &all.kx_groups {
            let client = Client::new();
            let server = Server { versions: vec![version], groups: vec![*group], ..Default::default() }.build();
            let mut peers = Peers::new(&client, &server, usize::MAX);
            peers.run();
            assert_eq!(peers.client.group_id(), u16::from(group.name()));
            // The client has shares for X25519MLKEM768 and X25519 only.
            let retry = peers.tls13() && group.name() != rustls::NamedGroup::X25519;
            let want = if retry { HandshakeKind::FullWithHelloRetryRequest } else { HandshakeKind::Full };
            assert_eq!(peers.server.handshake_kind(), Some(want), "{version:?} {:?}", group.name());
            assert_eq!(peers.client.used_hello_retry_request, retry);
        }
    }
}

/// The transport may deliver the records in pieces of any size.
#[test]
fn test_rustls_partial_reads() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for chunk in [1, 5, 1399] {
            let server = Server { versions: vec![version], compress: true, ..Default::default() }.build();
            Peers::new(&Client::new(), &server, chunk).run();
        }
    }
}

#[test]
fn test_rustls_resumption() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for tickets in [true, false] {
            // With P-256, TLS 1.3 also has to retry with a PSK.
            for group in [provider::kx_group::X25519, provider::kx_group::SECP256R1] {
                let retry = group.name() == rustls::NamedGroup::secp256r1
                    && version.version == rustls::ProtocolVersion::TLSv1_3;
                let client = Client::new();
                let server = Server { versions: vec![version], tickets, groups: vec![group], ..Default::default() }.build();
                let mut peers = Peers::new(&client, &server, usize::MAX);
                peers.run();
                assert!(!peers.client.did_resume());
                assert_eq!(peers.client.used_hello_retry_request, retry, "{version:?} tickets {tickets}");
                assert!(!client.sessions.borrow().is_empty(), "no session: {version:?} tickets {tickets}");
                for i in 0..2 {
                    let mut peers = Peers::new(&client, &server, usize::MAX);
                    peers.run();
                    assert!(peers.client.did_resume(), "{version:?} tickets {tickets} retry {retry} #{i}");
                    assert_eq!(peers.server.handshake_kind(), Some(HandshakeKind::Resumed));
                    assert_eq!(peers.client.used_hello_retry_request, retry, "{version:?} tickets {tickets} #{i}");
                    // reverify_on_resume: the verifier sees the chain of the first handshake.
                    assert_eq!((client.verified.get(), client.chain.borrow().len()), (2 + i, 1));
                    if client.sessions.borrow().is_empty() {
                        break; // TLS 1.2 does not renew a session without tickets.
                    }
                }
            }
        }
    }
}

#[test]
fn test_rustls_alpn() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for (alpn, want) in [(vec!["h2", "http/1.1"], "h2"), (vec!["http/1.1"], "http/1.1"), (vec![], "")] {
            let server = Server { versions: vec![version], alpn, ..Default::default() }.build();
            let mut peers = Peers::new(&Client::new(), &server, usize::MAX);
            peers.run();
            assert_eq!(peers.client.negotiated_protocol(), want);
        }
        // rustls refuses the connection if there is no overlap.
        let server = Server { versions: vec![version], alpn: vec!["spdy/1"], ..Default::default() }.build();
        let err = Peers::new(&Client::new(), &server, usize::MAX).handshake().unwrap_err();
        let alert = err.as_alert().expect("no alert");
        assert_eq!((alert.remote, alert.alert), (true, SSL_AD_NO_APPLICATION_PROTOCOL), "{err:?}");
    }
}

#[test]
fn test_rustls_compressed_certificate() {
    for key in [Key::P256, Key::Rsa] {
        for compress in [false, true] {
            let client = Client::new();
            let server = Server { key, compress, ..Default::default() }.build();
            Peers::new(&client, &server, usize::MAX).run();
            assert_eq!(client.decompressed.get(), compress as usize);
            assert_eq!(client.chain.borrow().len(), 1);
        }
    }
}

#[test]
fn test_rustls_key_update() {
    let server = Server::default().build();
    let mut peers = Peers::new(&Client::new(), &server, usize::MAX);
    peers.handshake().unwrap();
    peers.exchange().unwrap();
    for i in 0..5u8 {
        // Asks the client to update its keys as well.
        peers.server.refresh_traffic_keys().unwrap();
        peers.server.writer().write_all(&[i; 100]).unwrap();
        peers.exchange().unwrap();
        peers.receive(&[i; 100]);
        peers.echo(&[i; 3000]);
    }
}

#[test]
fn test_rustls_certificate_verdicts() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let server = Server { versions: vec![version], ..Default::default() }.build();
        // The verification completes after the handshake has been suspended twice.
        let client = Client::new();
        client.verdicts.borrow_mut().extend([Err(ErrWantCertificateVerify.into()), Err(ErrWantCertificateVerify.into())]);
        Peers::new(&client, &server, usize::MAX).run();
        assert_eq!(client.verified.get(), 3);

        // A rejected certificate ends the handshake, and the server is told.
        client.sessions.borrow_mut().clear();
        client.verdicts.borrow_mut().push_back(Err(Error::new("untrusted")));
        let mut peers = Peers::new(&client, &server, usize::MAX);
        assert!(peers.handshake().is_err());
        assert!(!peers.client.handshake_complete());
        let err = peers.exchange().unwrap_err();
        assert!(matches!(err, rustls::Error::AlertReceived(_)), "{err:?}");
        assert_eq!(peers.client.write(b"data").0, 0);
    }
}

#[test]
fn test_rustls_corrupt_records() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let server = Server { versions: vec![version], ..Default::default() }.build();
        let mut peers = Peers::new(&Client::new(), &server, usize::MAX);
        peers.handshake().unwrap();
        peers.exchange().unwrap();
        peers.echo(b"data");
        peers.server.writer().write_all(b"more data").unwrap();
        peers.exchange().unwrap();
        *peers.pipe.borrow_mut().to_client.back_mut().unwrap() ^= 1;
        let err = peers.client.read(&mut [0; 16]).unwrap_err();
        assert!(err.is(SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC), "{err:?}");
        assert!(matches!(peers.exchange(), Err(rustls::Error::AlertReceived(rustls::AlertDescription::BadRecordMac))));
    }
}

/// Whatever the server sends in the clear, the client either completes the handshake or fails.
/// It neither panics nor waits forever for a flight which it has received.
#[test]
fn test_rustls_mutated_flights() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 16) as usize % n
    };
    let mut outcomes = [0; 2];
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for group in [provider::kx_group::X25519, provider::kx_group::SECP256R1] {
            let server = Server { versions: vec![version], groups: vec![group], ..Default::default() }.build();
            for _ in 0..400 {
                let client = Client::new();
                let mut peers = Peers::new(&client, &server, usize::MAX);
                let mut result = Err(ErrWantRead.into());
                for _ in 0..4 {
                    result = peers.client.handshake();
                    if !result.as_ref().is_err_and(wants_io) {
                        break;
                    }
                    let _ = peers.exchange();
                    let mut pipe = peers.pipe.borrow_mut();
                    let len = pipe.to_client.len();
                    if len == 0 {
                        break;
                    }
                    match random(4) {
                        0 => {}
                        1 => pipe.to_client.truncate(random(len)),
                        // Mostly in the hello and its extensions, which are short.
                        2 => pipe.to_client[random(len.min(160))] = random(256) as u8,
                        _ => {
                            for _ in 0..=random(3) {
                                let i = random(len);
                                pipe.to_client[i] ^= 1 << random(8);
                            }
                        }
                    }
                }
                outcomes[result.is_ok() as usize] += 1;
            }
        }
    }
    assert!(outcomes[0] > 400 && outcomes[1] > 10, "{outcomes:?}");
}

/// A blocking socket, which never has to ask for a retry.
struct Tcp(std::net::TcpStream);

impl Tcp {
    fn dial(addr: &str) -> Tcp {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
        stream.set_nodelay(true).unwrap();
        Tcp(stream)
    }
}

impl Transport for Tcp {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        match self.0.read(buf) {
            Ok(0) => Err(Error::Eof),
            Ok(n) => Ok(n),
            Err(err) => Err(Error::new(err.to_string())),
        }
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        self.0.write(buf).map_err(|err| Error::new(err.to_string()))
    }
}

/// Whole connections to servers in other processes, two to each so that the second can resume.
/// The certificates are not verified.
///
/// TLS_INTEROP is a list of `echo|http host port server-name`, separated by commas. An echo
/// server returns what it receives (`testdata/goserver`), an http one is asked for `/`.
/// TLS_INTEROP_ALPN replaces the protocols which are offered to it.
#[test]
#[ignore]
fn test_external_server() {
    let targets = std::env::var("TLS_INTEROP").expect("TLS_INTEROP is not set");
    let mut failures = 0;
    for target in targets.split(',') {
        let fields: Vec<&str> = target.split_whitespace().collect();
        let [mode, host, port, name] = fields[..] else { panic!("bad target {target:?}") };
        let client = Client::new();
        for i in 0..2 {
            let result = external_connection(&client, mode, &format!("{host}:{port}"), name);
            failures += result.is_err() as usize;
            println!("{name}:{port} #{i} {}", result.unwrap_or_else(|err| format!("FAILED {err:?}")));
        }
    }
    assert_eq!(failures, 0);
}

fn external_connection(client: &Client, mode: &str, addr: &str, name: &str) -> Result<String, Error> {
    let alpn = std::env::var("TLS_INTEROP_ALPN").unwrap_or_else(|_| "http/1.1".to_string());
    let mut protos = Vec::new();
    for proto in alpn.split_whitespace() {
        protos.push(proto.len() as u8);
        protos.extend(proto.as_bytes());
    }
    let mut c = client.connect(Box::new(Tcp::dial(addr)), name, |config| {
        assert_eq!(config.set_alpn_protos(&protos), 0);
    });
    c.handshake()?;
    let data: Vec<u8> = if mode == "echo" {
        (0..100_000u32).map(|i| (i * 7 >> 3) as u8).collect()
    } else {
        format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").into_bytes()
    };
    let mut got = Vec::new();
    let mut buf = vec![0; 16384];
    // The server cannot be sent more than it echoes without a second thread.
    for part in data.chunks(8192) {
        c.write(part).1?;
        while mode == "echo" && got.len() < part.len() {
            let n = c.read(&mut buf)?;
            got.extend(&buf[..n]);
        }
        if mode == "echo" {
            assert!(got == part, "the server echoed other data");
            got.clear();
        }
    }
    if mode == "http" {
        loop {
            match c.read(&mut buf) {
                Ok(n) => got.extend(&buf[..n]),
                Err(Error::Eof) => break,
                Err(err) if got.is_empty() => return Err(err),
                Err(_) => break,
            }
        }
        assert!(got.starts_with(b"HTTP/1."), "not an HTTP response");
    }
    let session = c.get_session().expect("no session");
    let summary = format!(
        "ok version={:04x} suite={:04x} group={:04x} sig={:04x} alpn={:?} resumed={} hrr={} chain={} compressed={} received={}",
        c.version(),
        session.get0_cipher().map_or(0, CipherSuite::protocol_id),
        c.group_id(),
        c.peer_signature_algorithm(),
        c.negotiated_protocol(),
        c.did_resume(),
        c.used_hello_retry_request,
        client.chain.borrow().len(),
        client.decompressed.get(),
        if mode == "echo" { data.len() } else { got.len() },
    );
    c.close_write()?;
    Ok(summary)
}

/// Records what the TLS stack hands to QUIC.
#[derive(Default)]
struct QuicRecorder {
    read_secrets: RefCell<Vec<(EncryptionLevel, u16, Vec<u8>)>>,
    write_secrets: RefCell<Vec<(EncryptionLevel, u16, Vec<u8>)>>,
    data: RefCell<Vec<(EncryptionLevel, Vec<u8>)>>,
}

impl QUICMethod for QuicRecorder {
    fn set_read_secret(&self, level: EncryptionLevel, suite: u16, secret: &[u8]) -> Result<(), Error> {
        self.read_secrets.borrow_mut().push((level, suite, secret.to_vec()));
        Ok(())
    }

    fn set_write_secret(&self, level: EncryptionLevel, suite: u16, secret: &[u8]) -> Result<(), Error> {
        self.write_secrets.borrow_mut().push((level, suite, secret.to_vec()));
        Ok(())
    }

    fn add_handshake_data(&self, level: EncryptionLevel, data: &[u8]) -> Result<(), Error> {
        self.data.borrow_mut().push((level, data.to_vec()));
        Ok(())
    }

    fn flush_flight(&self) -> Result<(), Error> {
        Ok(())
    }

    fn send_alert(&self, level: EncryptionLevel, alert: u8) -> Result<(), Error> {
        panic!("alert {alert} at {level:?}");
    }
}

/// RFC 9001 packet protection with ring. The keys come from a secret of the client.
struct QuicPacketKey(ring::aead::LessSafeKey, [u8; 12]);

impl QuicPacketKey {
    fn new(secrets: &RefCell<Vec<(EncryptionLevel, u16, Vec<u8>)>>, level: EncryptionLevel) -> QuicPacketKey {
        struct Len(usize);
        impl ring::hkdf::KeyType for Len {
            fn len(&self) -> usize {
                self.0
            }
        }
        let secrets = secrets.borrow();
        let mut found = secrets.iter().filter(|secret| secret.0 == level);
        let (_, suite, secret) = found.next().unwrap_or_else(|| panic!("no secret for {level:?}"));
        assert!(found.next().is_none(), "two secrets for {level:?}");
        let (hash, aead) = match suite {
            0x1301 => (ring::hkdf::HKDF_SHA256, &ring::aead::AES_128_GCM),
            0x1302 => (ring::hkdf::HKDF_SHA384, &ring::aead::AES_256_GCM),
            _ => (ring::hkdf::HKDF_SHA256, &ring::aead::CHACHA20_POLY1305),
        };
        let expand = |label: &str, len: usize| {
            let label = format!("tls13 {label}");
            let info = [&[0, len as u8, label.len() as u8], label.as_bytes(), &[0]].concat();
            let mut out = vec![0; len];
            let prk = ring::hkdf::Prk::new_less_safe(hash, secret);
            prk.expand(&[&info], Len(len)).unwrap().fill(&mut out).unwrap();
            out
        };
        let key = ring::aead::UnboundKey::new(aead, &expand("quic key", aead.key_len())).unwrap();
        QuicPacketKey(ring::aead::LessSafeKey::new(key), expand("quic iv", 12).try_into().unwrap())
    }

    fn nonce(&self, packet: u64) -> ring::aead::Nonce {
        let mut nonce = self.1;
        nonce[4..].iter_mut().zip(packet.to_be_bytes()).for_each(|(a, b)| *a ^= b);
        ring::aead::Nonce::assume_unique_for_key(nonce)
    }

    /// The client can open what the server seals.
    fn check_open(&self, server: &dyn rustls::quic::PacketKey) {
        let mut packet = b"from the server".to_vec();
        let tag = server.encrypt_in_place(7, b"header", &mut packet).unwrap();
        packet.extend(tag.as_ref());
        let aad = ring::aead::Aad::from(b"header");
        assert_eq!(self.0.open_in_place(self.nonce(7), aad, &mut packet).unwrap(), b"from the server");
    }

    /// The server can open what the client seals.
    fn check_seal(&self, server: &dyn rustls::quic::PacketKey) {
        let mut packet = b"from the client".to_vec();
        let aad = ring::aead::Aad::from(b"header");
        self.0.seal_in_place_append_tag(self.nonce(9), aad, &mut packet).unwrap();
        assert_eq!(server.decrypt_in_place(9, b"header", &mut packet).unwrap(), b"from the client");
    }
}

struct QuicPeers {
    client: QUICConn,
    recorder: Rc<QuicRecorder>,
    server: rustls::quic::ServerConnection,
    server_level: EncryptionLevel,
    reject_early_data: bool,
}

impl QuicPeers {
    /// TlsClientHandshaker::Init, as far as the TLS stack is concerned.
    fn new(ctx: &Rc<Context>, server: &Arc<ServerConfig>, session: Option<Rc<Session>>, sessions: &Rc<RefCell<Vec<Rc<Session>>>>) -> QuicPeers {
        let recorder = Rc::new(QuicRecorder::default());
        let mut client = new_quic_client(ctx.clone(), recorder.clone()).unwrap();
        let sessions = sessions.clone();
        client.new_session = Some(Box::new(move |session| sessions.borrow_mut().push(session)));
        client.enable_early_data = true;
        assert!(client.set_tls_ext_host_name(HOST));
        let config = client.config_mut().unwrap();
        config.verify_peer = Some(Rc::new(|_, _, _, _| Ok(())));
        config.set_min_proto_version(TLS13).unwrap();
        config.set_max_proto_version(TLS13).unwrap();
        assert!(config.set_group_ids(&[GROUP_X25519, GROUP_P256, GROUP_P384]));
        assert_eq!(config.set_alpn_protos(b"\x02h3"), 0);
        assert!(config.set_quic_transport_params(b"client params"));
        config.permute_extensions = true;
        client.set_session(session);
        client.set_connect_state();
        let version = rustls::quic::Version::V1;
        let server = rustls::quic::ServerConnection::new(server.clone(), version, b"server params".to_vec());
        QuicPeers {
            client,
            recorder,
            server: server.unwrap(),
            server_level: EncryptionInitial,
            reject_early_data: false,
        }
    }

    /// Hands the server what the client has sent.
    fn to_server(&mut self) {
        for (level, data) in self.recorder.data.take() {
            let space = match level {
                EncryptionInitial => rustls::quic::Space::Initial,
                EncryptionHandshake => rustls::quic::Space::Handshake,
                _ => panic!("client data at {level:?}"),
            };
            self.server.read_hs_in_space(&data, space).unwrap();
        }
    }

    /// Hands the client what the server has sent, `chunk` bytes at a time, and compares the keys.
    fn to_client(&mut self, chunk: usize) {
        loop {
            let mut data = Vec::new();
            let change = self.server.write_hs(&mut data);
            for data in data.chunks(chunk) {
                self.client.provide_quic_data(self.server_level, data).unwrap();
                self.advance();
            }
            let keys = match change {
                Some(rustls::quic::KeyChange::Handshake { keys }) => {
                    self.server_level = EncryptionHandshake;
                    keys
                }
                Some(rustls::quic::KeyChange::OneRtt { keys, .. }) => {
                    self.server_level = EncryptionApplication;
                    // The client has these secrets once it has seen the server's Finished.
                    self.to_client(chunk);
                    keys
                }
                None if data.is_empty() => return,
                None => continue,
            };
            let level = self.server_level;
            QuicPacketKey::new(&self.recorder.read_secrets, level).check_open(&*keys.local.packet);
            QuicPacketKey::new(&self.recorder.write_secrets, level).check_seal(&*keys.remote.packet);
        }
    }

    fn advance(&mut self) {
        if !self.client.in_init() {
            return self.client.process_quic_post_handshake().unwrap();
        }
        match self.client.do_handshake() {
            Ok(()) => {}
            Err(err) if err == ErrWantRead => {}
            Err(err) if err == ErrEarlyDataRejected && self.reject_early_data => {
                self.reject_early_data = false;
                self.client.reset_early_data_reject();
                self.advance();
            }
            Err(err) => panic!("{err:?}"),
        }
    }

    fn run(&mut self, chunk: usize, early: bool) {
        self.client.init().unwrap();
        self.advance();
        assert_eq!(self.client.in_early_data(), early);
        let reject = self.reject_early_data;
        self.to_server();
        assert_eq!(self.server.zero_rtt_keys().is_some(), early && !reject);
        if let Some(keys) = self.server.zero_rtt_keys() {
            QuicPacketKey::new(&self.recorder.write_secrets, EncryptionEarlyData).check_seal(&*keys.packet);
        }
        while self.client.in_init() || self.server.is_handshaking() {
            self.to_client(chunk);
            self.to_server();
        }
        // NewSessionTicket.
        self.to_client(chunk);
        assert!(!self.reject_early_data, "the rejection was not reported");
        assert_eq!(self.client.early_data_accepted(), early && !reject);
        assert_eq!(self.client.peer_transport_parameters(), b"server params");
        assert_eq!(self.server.quic_transport_parameters(), Some(&b"client params"[..]));
        assert_eq!(self.client.negotiated_protocol(), "h3");
        assert_eq!(self.server.alpn_protocol(), Some(&b"h3"[..]));
    }
}

/// The TLS interface for QUIC: every suite, a HelloRetryRequest, tickets and 0-RTT. ring
/// checks that the exported secrets give the packet keys of rustls.
#[test]
fn test_rustls_quic() {
    let tls13 = |id| *default_provider().cipher_suites.iter().find(|s| s.suite() == RustlsSuite::from(id)).unwrap();
    for (suite, retry, chunk) in [(0x1301, false, usize::MAX), (0x1302, true, 100), (0x1303, false, 1)] {
        // The client offers a key share for X25519 only.
        let group = if retry { provider::kx_group::SECP384R1 } else { provider::kx_group::X25519 };
        let config = Server {
            versions: vec![&rustls::version::TLS13],
            groups: vec![group],
            // rustls needs the second one in any case, for the Initial packets.
            suites: vec![tls13(suite), tls13(0x1301)],
            alpn: vec!["h3"],
            tickets: false, // 0-RTT takes stateful resumption.
            ..Default::default()
        };
        let mut config = Arc::into_inner(config.build()).unwrap();
        config.ignore_client_order = true;
        config.max_early_data_size = u32::MAX;
        let config = Arc::new(config);
        let ctx = Rc::new(new_context(false).unwrap());
        let sessions = Rc::default();

        let mut first = QuicPeers::new(&ctx, &config, None, &sessions);
        first.run(chunk, false);
        assert_eq!(first.client.cipher_suite(), suite);
        assert_eq!(first.client.used_hello_retry_request, retry);
        assert!(!first.client.did_resume());

        // rustls does not take 0-RTT together with a HelloRetryRequest.
        let session = sessions.borrow_mut().pop().expect("no session ticket");
        let mut second = QuicPeers::new(&ctx, &config, Some(session), &sessions);
        second.reject_early_data = retry;
        second.run(chunk, true);
        assert!(second.client.did_resume());
    }
}

/// Encrypted ClientHello against `testdata/goserver -ech`: accepted, then resumed, and rejected
/// with retry configs which the next connection uses.
///
/// TLS_INTEROP_ECH is a list of `host port good-list stale-list`, with the lists as printed.
#[test]
#[ignore]
fn test_external_ech() {
    const PUBLIC_NAME: &str = "public.interop.test";
    let targets = std::env::var("TLS_INTEROP_ECH").expect("TLS_INTEROP_ECH is not set");
    for target in targets.split(',') {
        let fields: Vec<&str> = target.split_whitespace().collect();
        let [host, port, good, stale] = fields[..] else { panic!("bad target {target:?}") };
        let addr = format!("{host}:{port}");
        let client = Client::new();
        let names: Rc<RefCell<Vec<Option<String>>>> = Rc::default();
        let connect = |list: &[u8]| {
            let mut c = client.connect(Box::new(Tcp::dial(&addr)), HOST, |config| {
                assert!(config.set_ech_config_list(list));
                let names = names.clone();
                config.verify_peer = Some(Rc::new(move |_, _, _, name| {
                    names.borrow_mut().push(name.map(str::to_string));
                    Ok(())
                }));
            });
            let result = c.handshake();
            (c, result)
        };
        let echo = |c: &mut Conn| {
            assert_eq!(c.write(b"data"), (4, Ok(())));
            let mut buf = [0; 4];
            assert_eq!((c.read(&mut buf), &buf), (Ok(4), b"data"));
        };
        for resumed in [false, true] {
            let (mut c, result) = connect(&from_hex(good));
            assert_eq!(result, Ok(()));
            assert!(c.ech_accepted() && c.did_resume() == resumed);
            echo(&mut c);
        }
        assert_eq!(names.take(), [None, None]);

        client.sessions.borrow_mut().clear();
        let (mut c, result) = connect(&from_hex(stale));
        let err = result.unwrap_err();
        assert!(err.is(SSL_R_ECH_REJECTED), "{err:?}");
        assert!(!c.ech_accepted());
        assert_eq!(c.get_ech_name_override(), Some(PUBLIC_NAME));
        assert_eq!(names.take(), [Some(PUBLIC_NAME.to_string())]);
        assert_eq!(c.write(b"data").0, 0, "a rejected connection carries data");
        assert!(client.sessions.borrow().is_empty(), "a rejected connection left a session");
        let retry_configs = c.get_ech_retry_configs();
        assert_eq!(retry_configs, from_hex(good));

        let (mut c, result) = connect(&retry_configs);
        assert_eq!(result, Ok(()));
        assert!(c.ech_accepted());
        echo(&mut c);
        println!("{addr} ok hrr={}", c.used_hello_retry_request);
    }
}
