// Tests for the Rust host binding in stream_socket_io.rs. The Go binding
// (blocking net.Conn on goroutines) has no unit tests of its own.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::internal::base::{SingleThreadTaskExecutor, SingleThreadTaskRunner};

async fn on_sequence<F, Fut>(f: F)
where
    F: FnOnce(Rc<SingleThreadTaskRunner>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let executor = SingleThreadTaskExecutor::new();
            let runner = executor.task_runner();
            let join = tokio::task::spawn_local(async move { executor.run().await });
            f(runner.clone()).await;
            runner.stop();
            join.await.unwrap();
        })
        .await;
}

fn result_cell() -> (Rc<Cell<Option<i32>>>, CompletionOnceCallback) {
    let cell = Rc::new(Cell::new(None));
    let c = cell.clone();
    (cell, Box::new(move |rv| c.set(Some(rv))))
}

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn test_host_stream_read_sync_then_pending() {
    on_sequence(|runner| async move {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let s = HostStream::new(HostConn::new(ours), &runner);
        theirs.write_all(b"hello").await.unwrap();
        // Data that is already there is returned inline.
        let buf = IOBuffer::new(16);
        let (got, cb) = result_cell();
        assert_eq!(s.read_async(buf.clone(), cb), 5);
        assert_eq!(got.get(), None);
        assert_eq!(buf.slice(..5).to_vec(), b"hello");
        // Otherwise the callback completes the read.
        let (got, cb) = result_cell();
        assert_eq!(s.read_async(buf.clone(), cb), ERR_IO_PENDING);
        let (_unused, cb2) = result_cell();
        assert_eq!(s.read_async(buf.clone(), cb2), ERR_UNEXPECTED);
        settle().await;
        assert_eq!(got.get(), None);
        theirs.write_all(b"abc").await.unwrap();
        settle().await;
        assert_eq!(got.get(), Some(3));
        assert_eq!(buf.slice(..3).to_vec(), b"abc");
        // EOF is a read of zero bytes, and it sticks.
        drop(theirs);
        let (got, cb) = result_cell();
        let rv = s.read_async(buf.clone(), cb);
        if rv == ERR_IO_PENDING {
            settle().await;
            assert_eq!(got.get(), Some(0));
        } else {
            assert_eq!(rv, 0);
        }
        let (_g, cb) = result_cell();
        assert_eq!(s.read_async(buf, cb), 0);
        assert!(!s.is_connected());
    })
    .await;
}

#[tokio::test]
async fn test_host_stream_write_completes_whole_buffer() {
    on_sequence(|runner| async move {
        // The pipe holds 8 bytes: the write has to wait for the reader.
        let (ours, mut theirs) = tokio::io::duplex(8);
        let s = HostStream::new(HostConn::new(ours), &runner);
        let (got, cb) = result_cell();
        assert_eq!(s.write_async(IOBuffer::from_slice(b"0123456789abcdefghij"), cb), ERR_IO_PENDING);
        let (_g, cb2) = result_cell();
        assert_eq!(s.write_async(IOBuffer::from_slice(b"x"), cb2), ERR_UNEXPECTED);
        let mut received = vec![0u8; 20];
        theirs.read_exact(&mut received).await.unwrap();
        settle().await;
        assert_eq!(got.get(), Some(20));
        assert_eq!(received, b"0123456789abcdefghij");
        // A write that fits completes inline.
        let (got, cb) = result_cell();
        assert_eq!(s.write_async(IOBuffer::from_slice(b"ok"), cb), 2);
        assert_eq!(got.get(), None);
        // Half-close reaches the peer as EOF.
        let (_g, cb) = result_cell();
        assert_eq!(s.close_write_async(cb), OK);
        let mut rest = Vec::new();
        theirs.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"ok");
    })
    .await;
}

#[tokio::test]
async fn test_host_stream_close_drops_callbacks() {
    on_sequence(|runner| async move {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let s = HostStream::new(HostConn::new(ours), &runner);
        let (got, cb) = result_cell();
        assert_eq!(s.read_async(IOBuffer::new(4), cb), ERR_IO_PENDING);
        s.close();
        let _ = theirs.write_all(b"late").await;
        settle().await;
        assert_eq!(got.get(), None, "a closed socket ran its read callback");
        let (_g, cb) = result_cell();
        assert_eq!(s.read_async(IOBuffer::new(4), cb), ERR_SOCKET_NOT_CONNECTED);
        let (_g, cb) = result_cell();
        assert_eq!(s.write_async(IOBuffer::from_slice(b"x"), cb), ERR_SOCKET_NOT_CONNECTED);
        assert!(!s.is_connected() && !s.is_connected_and_idle());
    })
    .await;
}

#[tokio::test]
async fn test_host_stream_idle_probe_keeps_data() {
    on_sequence(|runner| async move {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let s = HostStream::new(HostConn::new(ours), &runner);
        assert!(s.is_connected() && s.is_connected_and_idle());
        theirs.write_all(b"xyz").await.unwrap();
        assert!(s.is_connected() && !s.is_connected_and_idle());
        assert!(!s.is_connected_and_idle());
        // The probed byte comes back first.
        let buf = IOBuffer::new(8);
        let mut all = Vec::new();
        while all.len() < 3 {
            let (_g, cb) = result_cell();
            let n = s.read_async(buf.clone(), cb);
            assert!(n > 0, "{n}");
            all.extend_from_slice(&buf.slice(..n as usize).to_vec());
        }
        assert_eq!(all, b"xyz");
        assert!(s.is_connected_and_idle());
        drop(theirs);
        assert!(!s.is_connected() && !s.is_connected_and_idle());
    })
    .await;
}

#[tokio::test]
async fn test_host_stream_read_if_ready() {
    on_sequence(|runner| async move {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let s = HostStream::new(HostConn::new(ours), &runner);
        let buf = IOBuffer::new(8);
        let ready = Rc::new(RefCell::new(Vec::new()));
        let r = ready.clone();
        assert_eq!(s.read_if_ready(buf.clone(), Box::new(move |rv| r.borrow_mut().push(rv))), ERR_IO_PENDING);
        // A pending ReadIfReady counts as connected and idle.
        assert!(s.is_connected_and_idle());
        theirs.write_all(b"12").await.unwrap();
        settle().await;
        assert_eq!(*ready.borrow(), vec![OK]);
        let (_g, cb) = result_cell();
        assert_eq!(s.read_if_ready(buf.clone(), cb), 2);
        assert_eq!(buf.slice(..2).to_vec(), b"12");
        // A canceled ReadIfReady never reports readiness.
        let r = ready.clone();
        assert_eq!(s.read_if_ready(buf.clone(), Box::new(move |rv| r.borrow_mut().push(rv))), ERR_IO_PENDING);
        assert_eq!(s.cancel_read_if_ready(), OK);
        theirs.write_all(b"3").await.unwrap();
        settle().await;
        assert_eq!(*ready.borrow(), vec![OK]);
        let (_g, cb) = result_cell();
        assert_eq!(s.read_if_ready(buf.clone(), cb), 1);
    })
    .await;
}

#[tokio::test]
async fn test_close_host_posts_continuation() {
    on_sequence(|runner| async move {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let done = Rc::new(Cell::new(false));
        let d = done.clone();
        assert_eq!(close_host(Some(&runner), HostConn::new(ours), Some(Box::new(move || d.set(true)))), ERR_IO_PENDING);
        assert!(!done.get(), "the continuation ran inside CloseHost");
        settle().await;
        assert!(done.get());
        let mut rest = Vec::new();
        theirs.read_to_end(&mut rest).await.unwrap();
        let (other, _peer) = tokio::io::duplex(8);
        assert_eq!(close_host(None, HostConn::new(other), None), OK);
    })
    .await;
}
