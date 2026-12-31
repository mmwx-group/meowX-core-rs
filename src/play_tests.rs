//! A local HTTPS transfer with the same SNI and rule shape as a Play CDN request.
//! No public address is dialed, and only the ephemeral fixture CA is trusted.
use crate::{
    config::{Config, Target},
    ingress::SystemNet,
    nat::Flow,
    relay::relay,
};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::{
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
    TlsAcceptor, TlsConnector,
};

#[tokio::test]
async fn play_cdn_tls_routes_without_a_dns_mapping_and_preserves_download() -> io::Result<()> {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    const NAME: &str = "redirector.gvt1.com";
    let proxy = TcpListener::bind("127.0.0.1:0").await?;
    let flow = Flow {
        src: "198.51.100.77:51235".parse().unwrap(),
        dst: "192.0.2.224:443".parse().unwrap(),
    };
    let mut profile = serde_json::json!({
        "android-dns-port":10053,
        "proxies":[{"type":"http","name":"front","server":"127.0.0.1","port":proxy.local_addr()?.port()}],
        "rules":["DOMAIN-SUFFIX,gvt1.com,front","MATCH,REJECT"]
    });
    let before = Config::parse(&serde_json::to_vec(&profile)?)?;
    assert!(matches!(
        before.select_host(flow.src, flow.dst, false, ""),
        Target::Reject
    ));
    profile["sniffer"] = serde_json::json!({
        "enable":true, "parse-pure-ip":true,
        "sniff":{"TLS":{"ports":["443"],"override-destination":true}}
    });
    let cfg = Arc::new(Config::parse(&serde_json::to_vec(&profile)?)?);
    let pair = rcgen::generate_simple_self_signed(vec![NAME.to_string()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pair.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pair.cert.der().clone()],
            PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let (app, tun) = tokio::io::duplex(65536);
    let body: Vec<_> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let request = format!("GET /fixture HTTP/1.1\r\nHost: {NAME}\r\nRange: bytes=0-2097151\r\nConnection: close\r\n\r\n");
    let response = "HTTP/1.1 206 Partial Content\r\nContent-Length: 2097152\r\nContent-Range: bytes 0-2097151/4194304\r\nConnection: close\r\n\r\n";
    let serve = async {
        let mut s = BufReader::new(proxy.accept().await?.0);
        let mut line = String::new();
        s.read_line(&mut line).await?;
        assert_eq!(line, format!("CONNECT {NAME}:443 HTTP/1.1\r\n"));
        loop {
            line.clear();
            if s.read_line(&mut line).await? == 0 || line == "\r\n" {
                break;
            }
        }
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
        let mut https = TlsAcceptor::from(Arc::new(server)).accept(s).await?;
        assert_eq!(https.get_ref().1.server_name(), Some(NAME));
        let mut received = vec![0; request.len()];
        https.read_exact(&mut received).await?;
        assert_eq!(received, request.as_bytes());
        https.write_all(response.as_bytes()).await?;
        https.write_all(&body).await?;
        https.shutdown().await
    };
    let fetch = async {
        let mut s = TlsConnector::from(Arc::new(client))
            .connect(NAME.try_into().unwrap(), app)
            .await?;
        s.write_all(request.as_bytes()).await?;
        let mut downloaded = Vec::new();
        s.read_to_end(&mut downloaded).await?;
        assert_eq!(&downloaded[..response.len()], response.as_bytes());
        assert_eq!(&downloaded[response.len()..], body);
        Ok::<_, io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::try_join!(serve, fetch, relay(tun, flow, &cfg, &SystemNet))
    })
    .await??;
    Ok(())
}
