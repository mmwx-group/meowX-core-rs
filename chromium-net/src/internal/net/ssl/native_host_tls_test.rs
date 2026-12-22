// Rust-only file: the translated client behind the HostTls of the first phase.

use std::rc::Rc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::client_hello_test::{digest, normalized_hello};
use super::native_host_tls::ThreadBound;
use super::reference_test::*;
use super::ssl_client_socket_impl_native_test::*;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl as bssl;
use crate::internal::net::base::*;
use crate::internal::testutil::on_sequence;

/// What SSLConnectJob passes on in the first phase: no trust anchor IDs.
fn connect_job_config(native: &Rc<NativeClientContext>) -> SocketConfig {
    let config = test_socket_config(native, false);
    SocketConfig { trust_anchor_ids: ClientContext::new(&native.runner, native.clone()).select_all_trust_anchor_ids(), ..config }
}

async fn connect(
    native: &Rc<NativeClientContext>,
    conn: HostConn,
    host: &str,
) -> (Rc<dyn ClientSocket>, i32) {
    let client = ClientContext::new(&native.runner, native.clone());
    let socket = client.create_ssl_client_socket(conn, server_name(host), connect_job_config(native));
    let rv = await_rv(|callback| socket.connect(callback)).await;
    (socket, rv)
}

/// The ClientHello is the one of the reference client, which offers its trust
/// anchor IDs.
#[tokio::test]
async fn test_host_tls_client_hello() {
    on_sequence(|runner| async move {
        let native = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        assert!(connect_job_config(&native).trust_anchor_ids.is_empty());
        let (client, mut server) = tokio::io::duplex(1 << 14);
        let peer = tokio::task::spawn_local(async move {
            let mut hello = vec![0; 5];
            server.read_exact(&mut hello).await.unwrap();
            hello.resize(5 + u16::from_be_bytes([hello[3], hello[4]]) as usize, 0);
            server.read_exact(&mut hello[5..]).await.unwrap();
            hello
        });
        let (_, rv) = connect(&native, HostConn::new(client), HOST).await;
        assert_eq!(rv, ERR_CONNECTION_CLOSED);
        let hello = normalized_hello(&peer.await.unwrap(), false, true, false);
        let ids = native.select_all_trust_anchor_ids();
        let mut extension = 0xca34u16.to_be_bytes().to_vec();
        extension.extend((ids.len() as u16 + 2).to_be_bytes());
        extension.extend((ids.len() as u16).to_be_bytes());
        extension.extend(ids);
        assert!(hello.windows(extension.len()).any(|w| w == extension), "missing trust anchor IDs");
        if default_aes_hardware() {
            assert_eq!(digest(&hello), "5f655454ce2596622853c01cc5367914f461123f8b2cac7ce5fc5d397fd4e6f7");
        }
    })
    .await;
}

#[tokio::test]
async fn test_host_tls_echo() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        for (setup, version, suite) in
            [(ServerSetup::tls13("h2", "brotli"), 0x304, 0x1301), (ServerSetup::tls12("http/1.1", ""), 0x303, 0xc02b)]
        {
            let server = launch_server(&keys, &setup);
            let native = test_client_context(&runner, &keys.cert);
            for i in 0..2 {
                let raw = HostConn { remote_addr: "192.0.2.1:443".parse().ok(), ..server.dial_with_buffer(4096) };
                let (socket, rv) = connect(&native, raw, HOST).await;
                assert_eq!(rv, OK);
                assert_eq!(socket.negotiated_protocol(), setup.alpn);
                assert_eq!(socket.remote_addr(), "192.0.2.1:443".parse().ok());
                let mut info = Info::default();
                assert!(socket.get_ssl_info(&mut info));
                assert_eq!(info.connection_status, (version - 0x2fe) << 20 | suite);
                let data: Vec<u8> = (0..200_000u32).map(|n| (n * 7 >> 3) as u8).collect();
                let (s, sent) = (socket.clone(), IOBuffer::from_slice(&data));
                let writer = tokio::task::spawn_local(async move {
                    let mut offset = 0;
                    while offset < sent.len() {
                        let rv = await_rv(|callback| s.write_async(sent.slice(offset..), callback)).await;
                        assert!(rv > 0, "write: {rv}");
                        offset += rv as usize;
                    }
                    await_rv(|callback| s.close_write_async(callback)).await
                });
                let (buf, mut got) = (IOBuffer::new(1 << 14), Vec::new());
                loop {
                    let rv = await_rv(|callback| socket.read_async(buf.clone(), callback)).await;
                    assert!(rv >= 0, "read: {rv}");
                    if rv == 0 {
                        break;
                    }
                    got.extend(buf.slice(..rv as usize).to_vec());
                }
                assert_eq!(writer.await.unwrap(), OK);
                assert_eq!(got[6], i, "resumption in the server's metadata");
                assert!(got[10..] == data, "echo {} of {}", got.len() - 10, data.len());
                socket.close();
            }
        }
    })
    .await;
}

#[tokio::test]
async fn test_host_tls_errors() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        let server = launch_server(&keys, &ServerSetup::tls13("h2", ""));
        let native = test_client_context(&runner, &keys.cert);
        let (_, rv) = connect(&native, server.dial(), "wrong.example").await;
        assert_eq!(rv, ERR_CERT_COMMON_NAME_INVALID);
        let unverified = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        let (_, rv) = connect(&unverified, server.dial(), HOST).await;
        assert_eq!(rv, ERR_UNEXPECTED, "missing verifier should fail closed");
    })
    .await;
}

/// The adapter by itself: HostStream never has two calls of a kind pending.
#[tokio::test]
async fn test_host_tls_stream() {
    let keys = generate_certificate(false);
    on_sequence(|runner: Rc<SingleThreadTaskRunner>| async move {
        let server = launch_server(&keys, &ServerSetup::tls13("h2", ""));
        let native = test_client_context(&runner, &keys.cert);
        let config = connect_job_config(&native);
        let raw = server.dial_with_buffer(64);
        let Ok(mut tls) = HostTls::connect(&*native, raw, &server_name(HOST), &config).await else {
            panic!("handshake failed");
        };
        assert_eq!((tls.version, tls.cipher_suite, tls.negotiated_protocol.as_str()), (bssl::TLS13, 0x1301, "h2"));
        let mut metadata = [0; 10];
        tls.conn.io.read_exact(&mut metadata).await.unwrap();
        // A write is accepted at once and drained by the flush.
        tls.conn.io.write_all(&[7; 40_000]).await.unwrap();
        let mut echo = vec![0; 40_000];
        let (mut r, mut w) = tokio::io::split(tls.conn.io);
        let (flushed, read) = tokio::join!(w.flush(), r.read_exact(&mut echo));
        flushed.unwrap();
        read.unwrap();
        assert!(echo.iter().all(|&b| b == 7));
        w.shutdown().await.unwrap();
        w.shutdown().await.unwrap();
        assert_eq!(r.read(&mut echo).await.unwrap(), 0);
        assert!(w.write(b"late").await.is_err());
    })
    .await;
}

/// Its reference counts are not atomic, so another thread must not free it.
#[test]
fn test_host_tls_stream_leaks_on_another_thread() {
    let value = Rc::new(());
    let weak = Rc::downgrade(&value);
    let bound = ThreadBound::new(value);
    std::thread::spawn(move || drop(bound)).join().unwrap();
    assert!(weak.upgrade().is_some());
    let mut bound = ThreadBound::new(weak.upgrade().unwrap());
    let used = std::thread::spawn(move || {
        bound.get();
    });
    assert!(used.join().is_err(), "used off the network sequence");
}
