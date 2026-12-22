// Rust translation of naiveproxy-go e610e492 internal/net/tools/naive/naive_connection_test.go.
//
// The relays run on a dialed tunnel of the scripted proxy in
// naive_proxy_test.rs, which completes its I/O when the test says so. A
// TunnelStream has no deadlines: a pending operation is polled once instead.
// A NUL block of a Go read is the end of the scripted body, and a negative
// byte count does not exist (-1 is ERR_IO_PENDING).

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::naive_proxy_test::{
    advance, dial, poll_once, read_now, with_origin, write_now, ScriptedStream, TestOrigin,
    MICROSECOND,
};
use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};
use crate::internal::net::base::{
    self, AsyncStream, CompletionOnceCallback, IOBuffer, StreamSocket,
};
use crate::internal::net::http2;
use crate::internal::testutil::settle;

#[tokio::test(start_paused = true)]
async fn test_on_both_disconnected() {
    with_origin(|o| async move {
        let p = o.proxy(1);
        for (client, server, want) in [
            (EOF, base::ERR_CONNECTION_CLOSED, base::OK),
            (base::ERR_FAILED, EOF, base::ERR_FAILED),
            (
                base::ERR_FAILED,
                base::ERR_CONNECTION_RESET,
                base::ERR_CONNECTION_RESET,
            ),
        ] {
            let c = Connection::new(0, &p.context, base::create_transient());
            c.errors[CLIENT_SIDE].set(Some(client));
            c.errors[SERVER_SIDE].set(Some(server));
            let results = Rc::new(RefCell::new(Vec::new()));
            let (r, id) = (results.clone(), Rc::as_ptr(&c));
            c.run_callback.replace(Some(Box::new(move |c, result| {
                assert!(std::ptr::eq(Rc::as_ptr(c), id) && c.run_callback.borrow().is_none());
                r.borrow_mut().push(result);
            })));
            c.disconnect(ERR_CLOSED);
            c.disconnect(ERR_CLOSED);
            assert_eq!(
                *results.borrow(),
                [want],
                "client {client}, server {server}"
            );
        }
    })
    .await;
}

/// Go: runRelay. Writes wait for release_write.
async fn run_relay(
    o: &Rc<TestOrigin>,
    padding_type: PaddingType,
) -> (Rc<Proxy>, TunnelStream, Rc<ScriptedStream>) {
    o.set_respond(move |r, st| {
        if r.is_connect() {
            st.hold_writes.set(true);
            if padding_type == PaddingType::Variant1 {
                st.set_header("padding-type-reply", "1");
            }
        }
    });
    let p = o.proxy(1);
    let c = dial(&p).await;
    let st = o.last_stream();
    assert_eq!(*st.reads.borrow(), [MAX_BUFFER_SIZE]);
    (p, c, st)
}

fn shutdown_now(c: &mut TunnelStream) -> Option<Result<(), i32>> {
    Some(poll_once(c.shutdown())?.map_err(|err| base::map_system_error(&err)))
}

#[tokio::test(start_paused = true)]
async fn test_relay_pull_push() {
    with_origin(|o| async move {
        let (p, mut c, st) = run_relay(&o, PaddingType::Variant1).await;
        let frame = |want: &[u8]| {
            let data = st.written.take();
            assert!(data.len() >= 3, "{} wire bytes", data.len());
            assert_eq!(
                usize::from(u16::from_be_bytes([data[0], data[1]])),
                want.len()
            );
            assert_eq!(data.len(), want.len() + 3 + usize::from(data[2]));
            assert_eq!(data[3..3 + want.len()], *want);
        };
        assert_eq!(write_now(&mut c, b"start"), Ok(5));
        settle().await;
        frame(b"start");
        // Writes during a Push form one block.
        assert_eq!(write_now(&mut c, &[b'a'; 100]), Ok(100));
        assert_eq!(write_now(&mut c, &[b'b'; 100]), Ok(100));
        settle().await;
        assert!(st.written.borrow().is_empty());
        st.release_write();
        settle().await;
        frame(&[[b'a'; 100], [b'b'; 100]].concat());
        assert_eq!(shutdown_now(&mut c), None);
        settle().await;
        assert_eq!(st.fins.get(), 0, "early FIN");
        st.release_write();
        settle().await;
        assert_eq!(shutdown_now(&mut c), Some(Ok(())));
        assert_eq!(st.fins.get(), 1);
        assert_eq!(write_now(&mut c, b"after FIN"), Err(ERR_CLOSED));
        // The other direction remains open.
        st.feed([0, 2, 1, b'o', b'k', 0]);
        settle().await;
        assert_eq!(read_now(&mut c, 2), Some(Ok(b"ok".to_vec())));
        settle().await;
        assert!(st.is_live() && read_now(&mut c, 2).is_none());
        st.finish(base::OK);
        settle().await;
        assert_eq!(read_now(&mut c, 2), Some(Ok(Vec::new())));
        assert_eq!((st.closes.get(), st.fins.get()), (1, 1));
        assert!(!p.has_connection(0));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_relay_read_budget() {
    with_origin(|o| async move {
        let (p, mut c, st) = run_relay(&o, PaddingType::None).await;
        assert!(read_now(&mut c, 1).is_none());
        advance(TimeDelta::from_seconds(1)).await;
        st.feed("ab");
        assert_eq!(read_now(&mut c, 1), Some(Ok(b"a".to_vec())));
        let stamp = TimeTicks::now();
        assert!(p.connection(0).get_last_write_time() == stamp);
        advance(TimeDelta::from_seconds(10)).await;
        settle().await;
        assert_eq!(st.reads.borrow().len(), 1, "read ahead of the application");
        assert_eq!(read_now(&mut c, 1), Some(Ok(b"b".to_vec())));
        settle().await;
        assert_eq!(*st.reads.borrow(), [MAX_BUFFER_SIZE; 2]);
        assert!(
            p.connection(0).get_last_write_time() == stamp,
            "application read changed Push timestamp"
        );
        let idle_timeout = TimeDelta::from_seconds(i64::from(Config::new().idle_timeout));
        p.clean_up_idle_connections(stamp + idle_timeout);
        assert!(st.is_live(), "idle expired at equality");
        p.clean_up_idle_connections(stamp + idle_timeout + MICROSECOND);
        assert!(!st.is_live());
        assert_eq!(read_now(&mut c, 1), Some(Err(base::ERR_TIMED_OUT)));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_relay_write_backpressure() {
    with_origin(|o| async move {
        let (p, mut c, st) = run_relay(&o, PaddingType::None).await;
        assert_eq!(write_now(&mut c, b"blocked"), Ok(7));
        settle().await;
        assert_eq!(st.written.take(), b"blocked");
        let full = vec![17; MAX_BUFFER_SIZE];
        assert_eq!(write_now(&mut c, &full), Ok(full.len()));
        assert!(poll_once(c.write(&[1])).is_none());
        st.release_write();
        settle().await;
        assert!(st.written.take() == full, "queue changed");
        assert_eq!(write_now(&mut c, &[2]), Ok(1));
        // Closing leaves the accepted bytes to the relay.
        drop(c);
        settle().await;
        assert!(st.is_live() && st.written.borrow().is_empty());
        // Not in Go: a response that nobody reads does not stop the upload.
        st.feed("late reply");
        st.release_write();
        settle().await;
        assert_eq!(st.written.take(), [2]);
        assert!(st.is_live() && p.has_connection(0));
        st.release_write();
        settle().await;
        assert!(!st.is_live() && !p.has_connection(0));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_relay_close_with_pending_writes() {
    // Closing the proxy also ends the sequence.
    for shutdown in [false, true] {
        with_origin(|o| async move {
            let (p, mut c, st) = run_relay(&o, PaddingType::None).await;
            assert_eq!(write_now(&mut c, &[1]), Ok(1));
            settle().await;
            assert_eq!(
                write_now(&mut c, &[0; MAX_BUFFER_SIZE]),
                Ok(MAX_BUFFER_SIZE)
            );
            let (mut reader, mut writer) = tokio::io::split(c);
            let mut b = [0];
            let (read, write, ()) = tokio::join!(
                reader.read(&mut b),
                async {
                    if shutdown {
                        writer.shutdown().await
                    } else {
                        writer.write(&[2]).await.map(|_| ())
                    }
                },
                async {
                    settle().await;
                    assert!(st.is_live());
                    p.close();
                }
            );
            assert_eq!(base::map_system_error(&read.unwrap_err()), ERR_CLOSED);
            assert_eq!(base::map_system_error(&write.unwrap_err()), ERR_CLOSED);
            assert!(!st.is_live() && !st.has_pending_write() && st.fins.get() == 0);
        })
        .await;
    }
}

/// Go: relayEndpoint. Counts writes above the padding layer.
pub(super) struct RelayEndpoint {
    write: Box<dyn Fn(i32, &[u8]) -> i32>,
    pub(super) pushes: Cell<i32>,
    pub(super) accepted: Cell<i32>,
}

impl AsyncStream for RelayEndpoint {
    fn read_async(&self, _: IOBuffer, _: CompletionOnceCallback) -> i32 {
        base::ERR_IO_PENDING
    }
    fn write_async(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        self.pushes.set(self.pushes.get() + 1);
        let n = buf.with(|b| (self.write)(self.pushes.get(), b));
        if n > 0 && n <= buf.len() as i32 {
            self.accepted.set(self.accepted.get() + n);
        }
        n
    }
    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        base::ERR_NOT_IMPLEMENTED
    }
}

impl StreamSocket for RelayEndpoint {
    fn close(&self) {}
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
}

/// Go: relayEndpoint.connection
pub(super) fn endpoint_connection(
    o: &Rc<TestOrigin>,
    write: impl Fn(i32, &[u8]) -> i32 + 'static,
) -> (Rc<Connection>, Rc<RelayEndpoint>) {
    let e = Rc::new(RelayEndpoint {
        write: Box::new(write),
        pushes: Cell::new(0),
        accepted: Cell::new(0),
    });
    let c = Connection::new(0, &o.proxy(1).context, base::create_transient());
    c.server.replace(Some(PaddingSocket::new(
        e.clone(),
        PaddingType::None,
        SERVER_SIDE,
    )));
    (c, e)
}

#[tokio::test(start_paused = true)]
async fn test_relay_short_write_completion() {
    with_origin(|o| async move {
        for (last, want) in [
            (0, (2, base::ERR_FAILED)),
            (4, (2, base::ERR_FAILED)),
            // Go returns the error along with the last byte.
            (1, (3, base::ERR_CONNECTION_RESET)),
        ] {
            let (c, e) = endpoint_connection(&o, move |calls, p| match calls {
                1 => 2,
                2 => {
                    assert_eq!(p, b"cde");
                    last
                }
                _ => {
                    assert_eq!(p, b"de");
                    base::ERR_CONNECTION_RESET
                }
            });
            assert!(!c.push(
                CLIENT_SIDE,
                SERVER_SIDE,
                IOBuffer::from_vec(b"abcde".to_vec())
            ));
            assert_eq!(
                (e.accepted.get(), c.errors[SERVER_SIDE].get()),
                (want.0, Some(want.1)),
                "last {last}"
            );
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_relay_drains_response_after_upload_stops() {
    // Not in Go: the application may also close without reading the rest.
    for read_rest in [true, false] {
        with_origin(|o| async move {
            let (p, mut c, st) = run_relay(&o, PaddingType::None).await;
            assert_eq!(write_now(&mut c, b"request"), Ok(7));
            settle().await;
            assert_eq!(write_now(&mut c, b"queued"), Ok(6));
            st.feed("reply");
            assert_eq!(read_now(&mut c, 1), Some(Ok(b"r".to_vec())));
            // The write callback runs before the application consumes the rest.
            st.fail_write(http2::with_response_complete(base::ERR_CONNECTION_CLOSED));
            settle().await;
            assert_eq!(write_now(&mut c, b"more"), Err(ERR_CLOSED));
            assert_eq!(shutdown_now(&mut c), Some(Err(base::ERR_CONNECTION_CLOSED)));
            assert!(st.is_live() && p.has_connection(0));
            if read_rest {
                st.finish(base::OK);
                let mut rest = Vec::new();
                c.read_to_end(&mut rest).await.unwrap();
                assert_eq!(rest, b"eply");
            } else {
                drop(c);
                settle().await;
            }
            assert!(!st.is_live() && !p.has_connection(0));
            assert_eq!((st.written.take(), st.fins.get()), (b"request".to_vec(), 0));
        })
        .await;
    }
}

// Not in the Go file. The end of the response closes the tunnel, whatever
// the application still has to send.
#[tokio::test(start_paused = true)]
async fn test_relay_server_eof_ends_upload() {
    with_origin(|o| async move {
        let (p, mut c, st) = run_relay(&o, PaddingType::None).await;
        assert_eq!(write_now(&mut c, b"request"), Ok(7));
        settle().await;
        assert_eq!(write_now(&mut c, b"queued"), Ok(6));
        st.finish(base::OK);
        settle().await;
        assert_eq!(read_now(&mut c, 1), Some(Ok(Vec::new())));
        assert_eq!(write_now(&mut c, b"more"), Err(ERR_CLOSED));
        assert_eq!(shutdown_now(&mut c), Some(Err(ERR_CLOSED)));
        assert_eq!((st.closes.get(), st.has_pending_write()), (1, false));
        assert!(!p.has_connection(0));
    })
    .await;
}

// Not in the Go file. A peer can answer FIN with EOF before the FIN completes.
#[tokio::test(start_paused = true)]
async fn test_relay_eof_during_fin() {
    with_origin(|o| async move {
        for result in [base::OK, base::ERR_CONNECTION_RESET] {
            let (p, mut c, st) = run_relay(&o, PaddingType::None).await;
            st.hold_fin.set(true);
            assert_eq!(shutdown_now(&mut c), None);
            settle().await;
            assert_eq!(st.fins.get(), 1);
            st.finish(base::OK);
            settle().await;
            assert!(st.is_live() && p.has_connection(0) && shutdown_now(&mut c).is_none());
            st.release_fin(result);
            let want = if result == base::OK {
                Ok(())
            } else {
                Err(result)
            };
            assert_eq!(
                shutdown_now(&mut c),
                Some(want),
                "EOF replaced the result of the FIN"
            );
            assert_eq!(read_now(&mut c, 1), Some(Ok(Vec::new())));
            assert!(!st.is_live() && !p.has_connection(0));
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_relay_padding_write_error_closes_transport_once() {
    with_origin(|o| async move {
        let (p, mut c, st) = run_relay(&o, PaddingType::Variant1).await;
        assert_eq!(write_now(&mut c, b"payload"), Ok(7));
        settle().await;
        st.fail_write(base::ERR_CONNECTION_RESET);
        settle().await;
        assert_eq!(read_now(&mut c, 1), Some(Err(base::ERR_CONNECTION_RESET)));
        assert!(!p.has_connection(0));
        p.close();
        drop(c);
        settle().await;
        assert_eq!(st.closes.get(), 1);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_relay_yield_after_tick() {
    with_origin(|o| async move {
        let (c, e) = endpoint_connection(&o, |_, b| b.len() as i32);
        c.run(Box::new(|_, _| {}));
        // True if the next Pull follows without a task in between.
        let push = |n: usize| c.push(CLIENT_SIDE, SERVER_SIDE, IOBuffer::from_vec(vec![b'x'; n]));
        advance(http2::YIELD_AFTER_DURATION).await;
        assert!(push(1), "yielded at the deadline");
        assert!(push(1));
        // Go has a tick of its own for a nanosecond clock. TimeTicks counts
        // microseconds.
        advance(MICROSECOND).await;
        assert!(!push(1), "no yield after the deadline");
        // Both the time and the byte count start over.
        advance(http2::YIELD_AFTER_DURATION).await;
        assert!(
            push(http2::YIELD_AFTER_BYTES_READ as usize),
            "yielded at the byte limit"
        );
        assert!(!push(1), "no yield after the byte limit");
        assert!(push(1));
        assert_eq!(
            (e.accepted.get(), c.errors[SERVER_SIDE].get()),
            (4 + 32 * 1024 + 1, None)
        );
        c.disconnect(ERR_CLOSED);
        settle().await;
    })
    .await;
}
