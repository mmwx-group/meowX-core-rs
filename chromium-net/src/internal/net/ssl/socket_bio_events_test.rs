// Rust translation of naiveproxy-go internal/net/ssl/socket_bio_events_test.go (e610e492).
//
// TestSocketBIOBufferedRead is not here. It covers a transport that exposes
// its bufio.Reader, which HostConn cannot do: HostStream reads ahead itself.
// TestSocketBIOHandshakeCancellation has no context.Context to cancel. Its
// four cases come down to closing the socket, which
// test_socket_bio_close_during_connect does.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::Instant;

use super::ssl_client_socket_impl_native_test::*;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl::{self as bssl, ErrWantRead, ErrWantWrite, Error};
use crate::internal::net::base::*;
use crate::internal::testutil::{on_sequence, result_cell};

fn scripted_socket(runner: &Rc<SingleThreadTaskRunner>) -> (Raw, Rc<SslClientSocketImpl>) {
    let raw = ReadyTransport::scripted();
    let c = new_socket(runner, Some(raw.clone()));
    (raw, c)
}

/// The BIO's ReadIfReady finds a transport at EOF once it is ready.
#[tokio::test]
async fn test_socket_bio_read_if_ready_eof() {
    on_sequence(|runner| async move {
        let (raw, c) = scripted_socket(&runner);
        let mut buf = [0; 1];
        assert!(c.bio.read(&mut buf) == Err(ErrWantRead.into()) && c.bio.reading.get());
        raw.finish(&[]);
        raw.waiting().await(OK);
        assert!(c.bio.read(&mut buf) == Err(Error::Eof) && !c.bio.reading.get());
    })
    .await;
}

// Check both the caller's accepted prefix and the actual host slices while
// completing a pending socket write a few bytes at a time. Appends must
// never alter the already submitted view, even after the ring wraps around.
#[tokio::test]
async fn test_socket_bio_write_ring() {
    const SIZE: usize = DEFAULT_OPEN_SSL_BUFFER_SIZE;
    on_sequence(|runner| async move {
        let (raw, c) = scripted_socket(&runner);
        let a = &c.bio;
        let mut seed = 178u64;
        let mut random = move |n: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        let mut input = vec![0u8; SIZE + 1];
        let mut queued: Vec<u8> = Vec::new();
        let mut current: Option<PendingSocketWrite> = None;
        let (mut wraps, mut full, mut partial) = (0, 0, 0);
        let mut step = 0;
        while step < 4096 || !queued.is_empty() {
            if step < 4096 && (queued.is_empty() || random(3) != 0) {
                let n = 1 + random(input.len());
                input[..n].iter_mut().for_each(|b| *b = random(256) as u8);
                let want = n.min(SIZE - queued.len());
                let got = a.write(&input[..n]);
                if want == 0 {
                    assert_eq!(got, Err(ErrWantWrite.into()), "step {step}");
                    full += 1;
                } else {
                    assert_eq!(got, Ok(want), "step {step}");
                }
                queued.extend(&input[..want]);
                input[..want].iter_mut().for_each(|b| *b ^= 0xff);
            } else {
                let write = current.take().unwrap();
                let mut n = write.data.len();
                if step < 4096 && n > 1 && random(2) == 0 {
                    n = 1 + random(n - 1);
                    partial += 1;
                }
                queued.drain(..n);
                (write.complete)(n as i32);
            }
            assert_eq!((a.write_used.get(), a.writing.get()), (queued.len(), !queued.is_empty()), "step {step}");
            step += 1;
            if queued.is_empty() {
                assert!(a.write_buffer.borrow().is_none() && a.write_offset.get() == 0, "empty ring retained storage");
                continue;
            }
            if current.is_none() {
                let write = raw.write().await;
                let span = SIZE - a.write_offset.get();
                wraps += (queued.len() > span) as usize;
                assert_eq!(write.data.len(), queued.len().min(span), "step {step}: wrong host slice");
                current = Some(write);
            }
            let data = &current.as_ref().unwrap().data;
            assert!(data.with(|data| queued.starts_with(data)), "step {step}: socket bytes changed");
        }
        assert!(wraps > 0 && full > 0 && partial > 0, "no coverage wraps={wraps} full={full} partial={partial}");
        c.close();
    })
    .await;
}

/// Starts the one read that every one of these tests leaves pending.
fn start_read(c: &Rc<SslClientSocketImpl>) -> Rc<std::cell::Cell<Option<i32>>> {
    let (notified, callback) = result_cell();
    *c.user_read_callback.borrow_mut() = Some(callback);
    assert_eq!(c.bio.read(&mut [0]), Err(ErrWantRead.into()));
    // ReadIfReady must not retain the read buffer.
    assert!(c.bio.read_buffer.borrow().is_none() && c.bio.reading.get());
    notified
}

#[tokio::test]
async fn test_socket_bio_late_write_failure() {
    const FAIL: NetError = ERR_ADDRESS_UNREACHABLE;
    on_sequence(|runner| async move {
        for synchronous in [true, false] {
            let (raw, c) = scripted_socket(&runner);
            let a = &c.bio;
            let notified = start_read(&c);
            if synchronous {
                raw.write_err.set(Some(FAIL));
            }
            assert_eq!(a.write(b"last bytes"), Ok(10));
            assert_eq!(notified.get(), None);
            if synchronous {
                settle().await;
            } else {
                (raw.write().await.complete)(FAIL);
            }
            assert_eq!(notified.get(), Some(OK));
            assert_eq!(a.read(&mut [0]), Err(Error::Net(FAIL)), "read missed write error");
            assert_eq!(a.write(&[0]), Err(Error::Net(FAIL)), "write missed previous error");
            assert!(a.write_buffer.borrow().is_none(), "failed write retained ring");
            raw.waiting().await(ERR_CONNECTION_RESET);
            assert_eq!(a.read(&mut [0]), Err(Error::Net(ERR_CONNECTION_RESET)), "socket read error should win");
            c.close();
        }
    })
    .await;
}

// OnSocketWriteComplete only wakes a pending read for its own failure.
// A subsequent synchronous failure in SocketWrite is stored in the BIO.
// If the ring was full, OnWriteReady still retries all pending operations.
#[tokio::test]
async fn test_socket_bio_failure_in_next_write() {
    on_sequence(|runner| async move {
        for size in [2, DEFAULT_OPEN_SSL_BUFFER_SIZE] {
            let (raw, c) = scripted_socket(&runner);
            let a = &c.bio;
            let notified = start_read(&c);
            assert_eq!(a.write(&vec![0; size]), Ok(size));
            let write = raw.write().await;
            raw.write_err.set(Some(ERR_SOCKET_NOT_CONNECTED));
            (write.complete)(1);
            settle().await;
            assert_eq!(notified.get().is_some(), size == DEFAULT_OPEN_SSL_BUFFER_SIZE, "ring usage {size}");
            assert_eq!(a.write_err.get(), Some(ERR_SOCKET_NOT_CONNECTED));
            assert!(a.write_buffer.borrow().is_none() && a.reading.get(), "missing outstanding read");
            raw.waiting().await(ERR_CONNECTION_RESET);
            assert_eq!(notified.get(), Some(OK));
            assert_eq!(a.read(&mut [0]), Err(Error::Net(ERR_CONNECTION_RESET)), "pending read did not win");
            c.close();
        }
    })
    .await;
}

/// Go stores the host's EOF and translates it on each read. HostStream has
/// already done so here.
#[tokio::test]
async fn test_socket_bio_write_eof_during_read() {
    on_sequence(|runner| async move {
        let a = SocketBIOAdapter::new(None, &runner, std::rc::Weak::new());
        a.reading.set(true);
        a.write_err.set(Some(ERR_CONNECTION_CLOSED));
        let mut data = [0; 1];
        assert_eq!(a.read(&mut data), Err(Error::Net(ERR_CONNECTION_CLOSED)), "write-side EOF reached TLS input");
        assert_eq!(a.write(&data), Err(Error::Net(ERR_CONNECTION_CLOSED)));
        a.handle_socket_read_result(vec![42], 1, 1);
        assert_eq!((a.read(&mut data), data), (Ok(1), [42]), "lost pending input");
        a.handle_socket_read_result(vec![0], 1, 0);
        assert_eq!(a.read(&mut data), Err(Error::Eof), "lost read EOF");
    })
    .await;
}

#[tokio::test]
async fn test_socket_bio_read_before_write_error() {
    on_sequence(|runner| async move {
        let (raw, c) = scripted_socket(&runner);
        let a = &c.bio;
        let mut buf = vec![0; DEFAULT_OPEN_SSL_BUFFER_SIZE];
        buf[..5].copy_from_slice(b"input");
        a.handle_socket_read_result(buf, DEFAULT_OPEN_SSL_BUFFER_SIZE, 5);
        assert_eq!(a.write(b"out"), Ok(3));
        (raw.write().await.complete)(ERR_CONNECTION_RESET);
        let mut b = [0; 8];
        assert_eq!(a.read(&mut b), Ok(5));
        assert_eq!(&b[..5], b"input");
        assert_eq!(a.read(&mut b), Err(Error::Net(ERR_CONNECTION_RESET)));
        c.close();
    })
    .await;
}

#[tokio::test]
async fn test_socket_bio_write_error_discards_ring() {
    on_sequence(|runner| async move {
        let (raw, c) = scripted_socket(&runner);
        let a = &c.bio;
        assert_eq!(a.write(b"abcdef"), Ok(6));
        // Go: TestSocketBIOPartialWriteError. A transport cannot report the
        // two bytes along with its error here.
        (raw.write().await.complete)(ERR_TIMED_OUT);
        assert_eq!(a.write(b"unsent"), Err(Error::Net(ERR_TIMED_OUT)));
        assert!(a.write_used.get() == 0 && a.write_buffer.borrow().is_none() && raw.writes.borrow().is_empty());
        c.close();
    })
    .await;
}

#[tokio::test]
async fn test_socket_bio_close_in_flight() {
    on_sequence(|runner| async move {
        let (raw, c) = scripted_socket(&runner);
        let a = &c.bio;
        assert_eq!(a.write(b"still owned"), Ok(11));
        let pending = raw.write().await;
        assert_eq!(a.read(&mut [0]), Err(ErrWantRead.into()));
        let wake = raw.waiting().await;
        c.close();
        assert_eq!(pending.data.to_vec(), b"still owned", "closed socket released an in-flight host buffer");
        wake(ERR_CONNECTION_CLOSED);
        (pending.complete)(pending.data.len() as i32);
        assert!(a.write_buffer.borrow().is_none() && a.read_buffer.borrow().is_none());
    })
    .await;
}

fn unverified_client(runner: &Rc<SingleThreadTaskRunner>) -> Rc<NativeClientContext> {
    NativeClientContext::new(runner, Some(new_naive_config_service()), None)
}

const HANDSHAKE_FAILURE: [u8; 7] = [21, 3, 3, 0, 2, 2, bssl::SSL_AD_HANDSHAKE_FAILURE];

// A peer can reply while ClientHello is still queued. Both directions
// must progress independently, even on an unbuffered transport.
#[tokio::test]
async fn test_socket_bio_handshake_full_duplex() {
    on_sequence(|runner| async move {
        for mode in ["alert", "write_timeout", "read_timeout", "cancel"] {
            let raw = ReadyTransport::scripted();
            let client = unverified_client(&runner);
            let config = test_socket_config(&client, false);
            let c = SslClientSocketImpl::new(&client, Some(raw.clone()), server_name("proxy.example"), config);
            let (done, callback) = result_cell();
            assert_eq!(c.connect(callback), ERR_IO_PENDING);
            let write = raw.write().await;
            let ready = raw.waiting().await;
            assert_eq!(write.data.with(|hello| hello[0]), 22);
            match mode {
                "alert" => {
                    raw.set(true, &HANDSHAKE_FAILURE);
                    ready(OK);
                }
                "write_timeout" => (write.complete)(ERR_TIMED_OUT),
                "read_timeout" => ready(ERR_TIMED_OUT),
                _ => c.close(),
            }
            let want = match mode {
                "alert" => Some(ERR_SSL_VERSION_OR_CIPHER_MISMATCH),
                "cancel" => None,
                _ => Some(ERR_TIMED_OUT),
            };
            assert_eq!(done.get(), want, "{mode}");
            if mode == "alert" {
                let reason = bssl::SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO;
                assert!(c.connect_err.borrow().as_ref().unwrap().is(reason));
            }
            assert!(!c.alert_pending.get(), "{mode}: waited for a local alert");
            c.close();
            assert_eq!(raw.closes.get(), 1, "{mode}");
        }
    })
    .await;
}

/// The host's end of an unbuffered pipe, and a handshake over the other end.
struct Pipe {
    peer: DuplexStream,
    conn: Rc<SslClientSocketImpl>,
    done: Rc<std::cell::Cell<Option<i32>>>,
}

impl Pipe {
    fn connect(runner: &Rc<SingleThreadTaskRunner>) -> Pipe {
        let (a, peer) = tokio::io::duplex(1);
        let client = unverified_client(runner);
        let config = test_socket_config(&client, false);
        let conn = client.create_ssl_client_socket(HostConn::new(a), server_name("proxy.example"), config);
        let (done, callback) = result_cell();
        assert_eq!(conn.connect(callback), ERR_IO_PENDING);
        Pipe { peer, conn, done }
    }

    async fn read_client_hello(&mut self) {
        let mut header = [0; 5];
        self.peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header[..3], [22, 3, 1]);
        let mut hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
        self.peer.read_exact(&mut hello).await.unwrap();
    }

    /// An application data record, which the client answers with an alert.
    async fn provoke_alert(&mut self) {
        self.read_client_hello().await;
        self.peer.write_all(&[23, 3, 3, 0, 0]).await.unwrap();
        for _ in 0..200 {
            if self.conn.alert_pending.get() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("missing fatal alert");
    }

    fn check_error(&self) {
        let err = self.conn.connect_err.borrow().clone().expect("missing handshake error");
        assert!(err.is(bssl::SSL_R_UNEXPECTED_RECORD), "unexpected handshake error {err}");
    }
}

/// Go checks that no write deadline is set. There is none in HostConn.
#[tokio::test(start_paused = true)]
async fn test_socket_bio_fatal_alert_without_write_deadline() {
    on_sequence(|runner| async move {
        let start = Instant::now();
        let mut pipe = Pipe::connect(&runner);
        pipe.provoke_alert().await;
        let mut alert = [0; 7];
        pipe.peer.read_exact(&mut alert[..6]).await.unwrap();
        settle().await;
        // The last byte still sits in the pipe, which has accepted it.
        assert_eq!(pipe.done.get(), Some(ERR_SSL_PROTOCOL_ERROR));
        pipe.check_error();
        pipe.conn.close();
        pipe.peer.read_exact(&mut alert[6..]).await.unwrap();
        assert_eq!(alert, [21, 3, 1, 0, 2, 2, bssl::SSL_AD_UNEXPECTED_MESSAGE]);
        assert!(start.elapsed() < Duration::from_secs(1));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_socket_bio_fatal_alert_blocked() {
    on_sequence(|runner| async move {
        for cancel_now in [false, true] {
            let mut pipe = Pipe::connect(&runner);
            pipe.provoke_alert().await;
            let start = Instant::now();
            assert_eq!(pipe.done.get(), None, "did not wait for the alert");
            if cancel_now {
                pipe.conn.close();
            }
            tokio::time::sleep(Duration::from_millis(990)).await;
            assert_eq!(pipe.done.get(), None, "gave up after {:?}", start.elapsed());
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(pipe.done.get(), (!cancel_now).then_some(ERR_SSL_PROTOCOL_ERROR));
            assert!(!pipe.conn.alert_pending.get());
            pipe.check_error();
            pipe.conn.close();
        }
    })
    .await;
}

/// A transport that finishes accepted writes after Close needs no wait.
#[tokio::test(start_paused = true)]
async fn test_socket_bio_fatal_alert_async_completion() {
    on_sequence(|runner| async move {
        let raw = ReadyTransport::scripted();
        raw.async_write_socket.set(true);
        let client = unverified_client(&runner);
        let config = test_socket_config(&client, false);
        let c = SslClientSocketImpl::new(&client, Some(raw.clone()), server_name("proxy.example"), config);
        let (done, callback) = result_cell();
        assert_eq!(c.connect(callback), ERR_IO_PENDING);
        let hello = raw.write().await;
        (hello.complete)(hello.data.len() as i32);
        raw.set(true, &[23, 3, 3, 0, 0]);
        raw.waiting().await(OK);
        assert_eq!((done.get(), c.alert_pending.get()), (Some(ERR_SSL_PROTOCOL_ERROR), false));
        assert!(c.connect_err.borrow().as_ref().unwrap().is(bssl::SSL_R_UNEXPECTED_RECORD));
        c.close();
        let queued = raw.write().await;
        assert_eq!(queued.data.to_vec(), [21, 3, 1, 0, 2, 2, bssl::SSL_AD_UNEXPECTED_MESSAGE]);
        (queued.complete)(queued.data.len() as i32);
    })
    .await;
}

#[tokio::test]
async fn test_socket_bio_close_during_connect() {
    on_sequence(|runner| async move {
        for during_read in [false, true] {
            let mut pipe = Pipe::connect(&runner);
            if during_read {
                pipe.read_client_hello().await;
                settle().await;
            }
            assert!(pipe.conn.bio.reading.get() && pipe.conn.bio.writing.get() != during_read);
            pipe.conn.close();
            assert!(pipe.conn.connect_callback.borrow().is_none(), "read={during_read}: retained Connect callback");
            settle().await;
            assert_eq!(pipe.done.get(), None, "read={during_read}: Disconnect ran the Connect callback");
            // The transport is closed as well.
            let mut rest = Vec::new();
            pipe.peer.read_to_end(&mut rest).await.unwrap();
            assert!(rest.len() <= 1);
        }
    })
    .await;
}

#[tokio::test]
async fn test_socket_bio_disconnect_drops_readiness() {
    on_sequence(|runner| async move {
        for before in [true, false] {
            let (raw, c) = scripted_socket(&runner);
            let calls = Rc::new(RefCell::new(Vec::new()));
            let (socket, results) = (c.clone(), calls.clone());
            *c.user_read_callback.borrow_mut() = Some(Box::new(move |rv| {
                let cleared = socket.user_read_callback.borrow().is_none();
                results.borrow_mut().push((rv, cleared));
                socket.close();
            }));
            assert_eq!(c.bio.read(&mut [0]), Err(ErrWantRead.into()));
            let wake = raw.waiting().await;
            let full = [0; DEFAULT_OPEN_SSL_BUFFER_SIZE];
            assert_eq!(c.bio.write(&full), Ok(full.len()));
            let write = raw.write().await;
            if before {
                c.close();
            }
            // A full ring wakes OnWriteReady. Its read callback can close the
            // socket before OnSocketWriteComplete checks the read side again.
            (write.complete)(ERR_CONNECTION_RESET);
            wake(ERR_CONNECTION_CLOSED);
            settle().await;
            assert!(c.closed.get() && c.user_read_callback.borrow().is_none());
            // Readiness clears its one-shot callback before dispatch.
            let want: &[(i32, bool)] = if before { &[] } else { &[(OK, true)] };
            assert_eq!(*calls.borrow(), want, "disconnect before event {before}");
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_socket_bio_close_during_fatal_alert() {
    on_sequence(|runner| async move {
        let mut pipe = Pipe::connect(&runner);
        pipe.provoke_alert().await;
        pipe.conn.close();
        assert!(!pipe.conn.alert_pending.get() && pipe.done.get().is_none());
        pipe.check_error();
        // Neither the late write nor the timer delivers a canceled callback.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(pipe.done.get(), None);
    })
    .await;
}

/// Go lets the write deadline of the transport expire. A peer that goes away
/// fails the write here.
#[tokio::test(start_paused = true)]
async fn test_socket_bio_timed_out_fatal_alert() {
    on_sequence(|runner| async move {
        let mut pipe = Pipe::connect(&runner);
        pipe.provoke_alert().await;
        let start = Instant::now();
        // Leave all but the first bytes of the fatal alert blocked in Write.
        let mut prefix = [0; 1];
        pipe.peer.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, [21]);
        assert_eq!(pipe.done.get(), None);
        let (_, gone) = tokio::io::duplex(1);
        drop(std::mem::replace(&mut pipe.peer, gone));
        settle().await;
        assert!(pipe.conn.bio.write_err.get().is_some());
        assert_eq!(pipe.done.get(), Some(ERR_SSL_PROTOCOL_ERROR), "lost handshake error");
        assert!(start.elapsed() < Duration::from_secs(1));
        pipe.check_error();
        pipe.conn.close();
    })
    .await;
}
