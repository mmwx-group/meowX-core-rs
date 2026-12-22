// Rust translation of naiveproxy-go internal/net/ssl/socket_bio_adapter_test.go (e610e492).
//
// TestSocketBIOReadReference is a part of test_chromium_socket_reference,
// which splits the second record at every byte. TestObserveIdleTransport is
// not here: it covers transports without IsConnectedAndIdle, which do not
// exist in this port.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;

use rustls::CipherSuite;

use super::reference_test::*;
use super::ssl_client_socket_impl_native_test::*;
use super::*;
use crate::internal::boringssl::ssl::{self as bssl, Error};
use crate::internal::net::base::*;
use crate::internal::testutil::on_sequence;

/// Reads back what has been written, and then fails.
#[derive(Default)]
struct SocketBIOTestTransport {
    buf: RefCell<Vec<u8>>,
    read_calls: Cell<usize>,
    sizes: RefCell<Vec<usize>>,
}

impl AsyncStream for SocketBIOTestTransport {
    fn read_async(&self, _: IOBuffer, _: CompletionOnceCallback) -> i32 {
        unreachable!()
    }

    fn write_async(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        self.sizes.borrow_mut().push(buf.len());
        self.buf.borrow_mut().extend(buf.to_vec());
        buf.len() as i32
    }

    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        unreachable!()
    }
}

impl StreamSocket for SocketBIOTestTransport {
    fn close(&self) {}

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
}

impl TransportSocket for SocketBIOTestTransport {
    fn read_if_ready(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        self.read_calls.set(self.read_calls.get() + 1);
        assert_eq!(buf.to_vec(), [0; DEFAULT_OPEN_SSL_BUFFER_SIZE], "read into a used buffer");
        let mut data = self.buf.borrow_mut();
        if data.is_empty() {
            return ERR_TIMED_OUT;
        }
        let n = buf.copy_from(&data);
        data.drain(..n);
        n as i32
    }
}

#[tokio::test]
async fn test_socket_bio_adapter() {
    const SIZE: usize = DEFAULT_OPEN_SSL_BUFFER_SIZE;
    on_sequence(|runner| async move {
        let raw = Rc::new(SocketBIOTestTransport::default());
        let c = new_socket(&runner, Some(raw.clone()));
        let bio = &c.bio;
        let data = vec![0x77; 2 * SIZE + 3];
        let mut p = &data[..];
        while !p.is_empty() {
            let n = bio.write(p).unwrap();
            assert!(n > 0 && n <= SIZE);
            p = &p[n..];
        }
        assert_eq!(*raw.sizes.borrow(), [SIZE, SIZE, 3], "write chunks");
        let mut got = vec![0; data.len()];
        assert!(bio.read(&mut got[..5]) == Ok(5) && bio.has_pending_read_data());
        assert!(bio.read(&mut got[5..]) == Ok(SIZE - 5) && !bio.has_pending_read_data());
        assert!(bio.read_buffer.borrow().is_none() && raw.read_calls.get() == 1, "crossed BIO buffer boundary");
        assert_eq!(bio.read(&mut got[SIZE..]), Ok(SIZE));
        assert_eq!(bio.read(&mut got[2 * SIZE..]), Ok(3));
        assert_eq!(got, data);
        for _ in 0..2 {
            assert_eq!(bio.read(&mut got), Err(Error::Net(ERR_TIMED_OUT)), "lost transport error");
            assert_eq!(raw.read_calls.get(), 4, "read again after an error");
        }
        c.close();
    })
    .await;
}

// Rust only: the BIO takes over the storage of a sealed record instead of copying it.
#[tokio::test]
async fn test_socket_bio_write_storage() {
    const SIZE: usize = DEFAULT_OPEN_SSL_BUFFER_SIZE;
    on_sequence(|runner| async move {
        let raw = Rc::new(SocketBIOTestTransport::default());
        let c = new_socket(&runner, Some(raw.clone()));
        let mut storage: Vec<u8> = (0..SIZE).map(|i| i as u8).collect();
        let want = storage[5..905].to_vec();
        assert_eq!(c.bio.write_storage(&mut storage, 5..905), Some(900));
        assert!(*raw.buf.borrow() == want && c.bio.write_buffer.borrow().is_none());
        assert_eq!(storage.len(), SIZE, "no storage for the next record");
        assert_eq!(c.bio.write_storage(&mut vec![0; 100], 0..100), None);
        c.bio.write_err.set(Some(ERR_CONNECTION_RESET));
        assert_eq!(c.bio.write_storage(&mut storage, 0..1), None);
        assert_eq!(*raw.sizes.borrow(), [900], "declined storage was written");
        c.close();
    })
    .await;
}

// The network sequence permits a read and a write in flight
// together, including a peer KeyUpdate during the echo.
#[tokio::test]
async fn test_socket_bio_concurrent_reference() {
    let credentials = generate_certificate(false);
    on_sequence(|runner| async move {
        for setup in [ServerSetup::tls12("h2", ""), ServerSetup::tls13("h2", "update")] {
            let server = launch_server(&credentials, &setup);
            let client = test_client_context(&runner, &credentials.cert);
            // Both directions fill the pipe before the peer gets to run.
            let conn = client.create_ssl_client_socket(
                server.dial_with_buffer(4096),
                server_name(HOST),
                test_socket_config(&client, false),
            );
            assert_eq!(connect_for_test(&conn).await, OK);
            read_full(&conn, 10).await;
            let payload: Vec<u8> = (0..65535u32).map(|i| (i * 31 >> 3) as u8).collect();
            const ROUNDS: usize = 4;
            let c = conn.clone();
            let read = tokio::task::spawn_local(async move { read_all(&c).await });
            for _ in 0..ROUNDS {
                assert_eq!(write(&conn, &payload).await, payload.len() as i32);
            }
            assert_eq!(close_write(&conn).await, OK);
            assert!(read.await.unwrap() == Ok(payload.repeat(ROUNDS)), "echo");
            conn.close();
            settle().await;
            assert_eq!(*server.results.borrow(), [Ok(())]);
        }
    })
    .await;
}

/// The same for a suite of each record format: an implicit nonce as well as
/// an explicit one.
#[tokio::test]
async fn test_socket_bio_small_reads_reference() {
    let credentials = generate_certificate(false);
    on_sequence(|runner| async move {
        let chacha = CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256;
        for setup in [ServerSetup::tls12("h2", ""), ServerSetup { cipher: chacha, ..ServerSetup::tls12("h2", "") }] {
            let server = launch_server(&credentials, &setup);
            let client = test_client_context(&runner, &credentials.cert);
            // Every record arrives in pieces of at most seven bytes.
            let conn = client.create_ssl_client_socket(
                server.dial_with_buffer(7),
                server_name(HOST),
                test_socket_config(&client, false),
            );
            assert_eq!(connect_for_test(&conn).await, OK);
            assert_eq!(conn.with_tls(|tls| tls.version()), bssl::TLS12);
            read_and_close_server_state(&conn).await;
        }
    })
    .await;
}
