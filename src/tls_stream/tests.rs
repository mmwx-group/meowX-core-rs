use super::*;
use rustls::{
    pki_types::PrivatePkcs8KeyDer, version, CipherSuite, HandshakeKind, RootCertStore,
    ServerConfig, SupportedProtocolVersion,
};
use tokio::io::{duplex, AsyncReadExt, DuplexStream};
use tokio_rustls::{server::TlsStream as ServerStream, TlsAcceptor};

const NAME: &str = "tls-record.test";

fn configs(
    version: &'static SupportedProtocolVersion,
    cipher: CipherSuite,
    fragment: Option<usize>,
) -> (Arc<ClientConfig>, TlsAcceptor) {
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == cipher);
    let provider = Arc::new(provider);
    let fixture = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(fixture.cert.der().clone()).unwrap();
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.enable_secret_extraction = true;

    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![fixture.cert.der().clone()],
            PrivatePkcs8KeyDer::from(fixture.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.enable_secret_extraction = true;
    server.max_fragment_size = fragment;
    (client.into(), TlsAcceptor::from(Arc::new(server)))
}

async fn pair(
    config: Arc<ClientConfig>,
    acceptor: &TlsAcceptor,
) -> (BoxStream, ServerStream<DuplexStream>) {
    let (client, server) = duplex(32 * 1024);
    tokio::try_join!(
        connect(
            config,
            ServerName::try_from(NAME).unwrap(),
            Box::new(client)
        ),
        acceptor.accept(server)
    )
    .unwrap()
}

#[tokio::test]
async fn fragmented_handshake_and_bulk_transfer_with_half_close() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for (version, cipher, fragment) in [
            (&version::TLS13, CipherSuite::TLS13_AES_128_GCM_SHA256, None),
            (&version::TLS13, CipherSuite::TLS13_AES_256_GCM_SHA384, None),
            (
                &version::TLS13,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                Some(128),
            ),
            (
                &version::TLS12,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                Some(128),
            ),
            (
                &version::TLS12,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                None,
            ),
        ] {
            let (config, acceptor) = configs(version, cipher, fragment);
            let (mut client, mut server) = pair(config, &acceptor).await;
            let payload: Vec<_> = (0..192_201).map(|i| (i % 251) as u8).collect();
            let mut received = vec![0; payload.len()];
            let download = async {
                client.write_all(b"start download").await?;
                client.shutdown().await?;
                for chunk in received.chunks_mut(997) {
                    client.read_exact(chunk).await?;
                }
                assert_eq!(client.read(&mut [0]).await?, 0);
                Ok::<(), io::Error>(())
            };
            let serve = async {
                let mut request = Vec::new();
                server.read_to_end(&mut request).await?;
                assert_eq!(request, b"start download");
                server.write_all(&payload).await?;
                server.shutdown().await
            };
            tokio::try_join!(download, serve).unwrap();
            assert_eq!(received, payload);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn updates_both_traffic_keys_and_saves_session_tickets() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (config, acceptor) =
            configs(&version::TLS13, CipherSuite::TLS13_AES_128_GCM_SHA256, None);
        let (mut client, mut server) = pair(config.clone(), &acceptor).await;
        assert_eq!(
            server.get_ref().1.handshake_kind(),
            Some(HandshakeKind::Full)
        );
        client.write_all(b"before").await.unwrap();
        let mut before = [0; 6];
        server.read_exact(&mut before).await.unwrap();
        assert_eq!(&before, b"before");

        for round in 0..3u8 {
            server.get_mut().1.refresh_traffic_keys().unwrap();
            server.write_all(&[round; 713]).await.unwrap();
            server.flush().await.unwrap();
            let mut sent = [0xff; 713];
            client.read_exact(&mut sent).await.unwrap();
            assert_eq!(sent, [round; 713]);

            client.write_all(&[round + 10; 517]).await.unwrap();
            client.flush().await.unwrap();
            let mut reply = [0xff; 517];
            server.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [round + 10; 517]);
        }

        let (_, session) = server.into_inner();
        assert_eq!(session.dangerous_extract_secrets().unwrap().rx.0, 1);
        let (_, resumed) = pair(config, &acceptor).await;
        assert_eq!(
            resumed.get_ref().1.handshake_kind(),
            Some(HandshakeKind::Resumed)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_bad_record_never_discards_plaintext_already_received() {
    let (config, acceptor) = configs(&version::TLS13, CipherSuite::TLS13_AES_128_GCM_SHA256, None);
    let (mut client, mut server) = pair(config, &acceptor).await;
    server.write_all(b"authenticated prefix").await.unwrap();
    server.flush().await.unwrap();
    let mut corrupt = vec![23, 3, 3, 0, 32];
    corrupt.extend([0; 32]);
    server.get_mut().0.write_all(&corrupt).await.unwrap();
    let mut received = Vec::new();
    let error = client.read_to_end(&mut received).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(received, b"authenticated prefix");
}

#[tokio::test]
async fn socket_eof_without_an_authenticated_close_is_an_error() {
    let (config, acceptor) = configs(&version::TLS13, CipherSuite::TLS13_AES_128_GCM_SHA256, None);
    let (mut client, mut server) = pair(config, &acceptor).await;
    server.write_all(b"received before EOF").await.unwrap();
    server.flush().await.unwrap();
    drop(server);
    let mut received = Vec::new();
    let error = client.read_to_end(&mut received).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(received, b"received before EOF");
}
