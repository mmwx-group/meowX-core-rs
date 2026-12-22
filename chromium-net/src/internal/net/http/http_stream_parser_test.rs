// Rust translation of naiveproxy-go e610e492 internal/net/http/http_stream_parser_test.go.
//
// An AsyncStream reports either bytes or an error, never both, and a read of 0
// is EOF. A Go read that returns its last bytes together with an error is two
// reads here, so the parser has no pending error to keep. A Go read without
// progress is a host stream that is not ready yet.

use std::cell::{Cell, RefCell};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::http_headers_test::{
    new_test_stream_parser, new_test_stream_parser_with, unexpected_callback, InlineReadWriter,
};
use super::*;
use crate::internal::net::base;
use crate::internal::testutil::{await_rv, on_sequence, result_cell, settle};
use crate::internal::url;

struct FinalReadSocket {
    data: RefCell<Vec<u8>>,
    /// 0 is EOF.
    final_result: i32,
    reads: Cell<i32>,
}

impl FinalReadSocket {
    fn new(data: impl AsRef<[u8]>, final_result: i32) -> Rc<FinalReadSocket> {
        Rc::new(FinalReadSocket {
            data: RefCell::new(data.as_ref().to_vec()),
            final_result,
            reads: Cell::new(0),
        })
    }
}

impl InlineReadWriter for FinalReadSocket {
    fn read(&self, buf: &mut [u8]) -> i32 {
        self.reads.set(self.reads.get() + 1);
        let mut data = self.data.borrow_mut();
        if data.is_empty() {
            return self.final_result;
        }
        let n = buf.len().min(data.len());
        buf[..n].copy_from_slice(&data[..n]);
        data.drain(..n);
        n as i32
    }
}

#[test]
fn test_interim_header_and_deferred_read_error() {
    const EARLY: &str = "HTTP/1.1 103 Early Hints\r\n\r\n";
    const FINAL: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    // Go: io.ErrUnexpectedEOF, an error without a meaning for the parser.
    const FINAL_ERR: i32 = base::ERR_CONNECTION_RESET;
    for tail in ["", &FINAL[..10], FINAL] {
        let socket = FinalReadSocket::new([EARLY, tail].concat(), FINAL_ERR);
        let parser = new_test_stream_parser(&socket, 443);
        let first = parser.read_test_headers().unwrap();
        assert_eq!(first.status_code, 103);
        {
            let response = parser.response.borrow();
            let response = response
                .as_ref()
                .expect("the response is retained")
                .borrow();
            assert!(Rc::ptr_eq(&first, response.headers.as_ref().unwrap()));
        }
        assert_eq!(socket.reads.get(), 1);
        let last = parser.read_test_headers();
        let mut want_reads = 1;
        if tail == FINAL {
            assert_eq!(last.unwrap().status_code, 200, "buffered final header");
        } else {
            assert_eq!(last.unwrap_err(), FINAL_ERR, "tail {tail:?}");
            want_reads += 1;
        }
        assert!(parser.response.borrow().is_none(), "retained response");
        assert_eq!(socket.reads.get(), want_reads);
    }
}

#[test]
fn test_final_header_read_with_eof() {
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const EARLY: &str = "HTTP/1.1 103 Early Hints\r\n\r\n";
    for (data, want) in [
        (String::new(), Err(base::ERR_EMPTY_RESPONSE)),
        (
            OK[..OK.len() - 1].to_string(),
            Err(base::ERR_RESPONSE_HEADERS_TRUNCATED),
        ),
        (OK.to_string(), Ok(200)),
        ([EARLY, OK].concat(), Ok(200)),
    ] {
        let socket = FinalReadSocket::new(&data, 0);
        let parser = new_test_stream_parser(&socket, 443);
        let mut headers = parser.read_test_headers();
        if data.starts_with(EARLY) {
            assert_eq!(headers.unwrap().status_code, 103);
            assert_eq!(parser.response_header_start_offset.get(), None);
            assert_eq!(parser.response_body_length.get(), -1);
            assert!(parser.is_more_data_buffered());
            headers = parser.read_test_headers();
        }
        assert_eq!(headers.map(|h| h.status_code), want, "wire {data:?}");
        if want.is_ok() {
            assert!(!parser.is_more_data_buffered(), "wire {data:?}");
        }
        assert_eq!(
            parser.read_test_headers().unwrap_err(),
            base::ERR_CONNECTION_CLOSED,
            "parser was not done"
        );
    }
}

struct PartialHeaderWriter {
    buffer: RefCell<Vec<u8>>,
    limit: usize,
}

impl InlineReadWriter for PartialHeaderWriter {
    fn read(&self, _: &mut [u8]) -> i32 {
        0
    }
    fn write(&self, p: &[u8]) -> i32 {
        let p = &p[..p.len().min(self.limit)];
        self.buffer.borrow_mut().extend_from_slice(p);
        p.len() as i32
    }
}

#[test]
fn test_partial_request_header_write() {
    const LINE: &str = "CONNECT target.example:443 HTTP/1.1\r\n";
    let h = RequestHeaders(vec![Header::new("Host", "target.example:443")]);
    for limit in [0, 1, 5, 1024] {
        let w = Rc::new(PartialHeaderWriter {
            buffer: RefCell::new(Vec::new()),
            limit,
        });
        let p = new_test_stream_parser(&w, 443);
        let rv = p.send_request(LINE, &h, &Rc::default(), unexpected_callback());
        assert!(p.request_headers.borrow().is_none());
        assert_eq!(p.io_state.get(), ParserState::ParserNone);
        if limit == 0 {
            // Go: io.ErrShortWrite.
            assert_eq!(rv, base::ERR_FAILED, "zero write");
            continue;
        }
        assert_eq!(rv, base::OK, "write limit {limit}");
        assert_eq!(
            *w.buffer.borrow(),
            [LINE.as_bytes(), &h.to_string()].concat(),
            "write limit {limit}"
        );
    }
}

/// A host stream that has nothing at the first read.
struct NoProgressHeaders {
    data: Vec<u8>,
    reads: Arc<AtomicI32>,
}

impl AsyncRead for NoProgressHeaders {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.reads.fetch_add(1, Ordering::Relaxed) == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        buf.put_slice(&std::mem::take(&mut self.data));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NoProgressHeaders {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn new_host_stream_parser(socket: Rc<base::HostStream>) -> Rc<StreamParser> {
    StreamParser::new(
        socket,
        false,
        url::GURL::new(b"https://target.example:443"),
        "CONNECT",
        Rc::new(RefCell::new(base::GrowableIOBuffer::new())),
    )
}

#[tokio::test]
async fn test_connect_empty_read_is_not_eof() {
    on_sequence(|runner| async move {
        let reads = Arc::new(AtomicI32::new(0));
        let socket = NoProgressHeaders {
            data: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            reads: reads.clone(),
        };
        let p = new_host_stream_parser(base::HostStream::new(base::HostConn::new(socket), &runner));
        let response: Rc<RefCell<ResponseInfo>> = Rc::default();
        *p.response.borrow_mut() = Some(response.clone());
        let mut first_rv = None;
        let rv = await_rv(|cb| {
            let rv = p.read_response_headers(cb);
            first_rv = Some(rv);
            rv
        })
        .await;
        assert_eq!(first_rv, Some(base::ERR_IO_PENDING));
        assert_eq!(rv, base::OK, "read reply after zero progress");
        assert_eq!(response.borrow().headers.as_ref().unwrap().status_code, 200);
        assert_eq!(reads.load(Ordering::Relaxed), 2);
    })
    .await;
}

#[test]
fn test_stream_parser_response_ownership() {
    const EARLY: &str = "HTTP/1.1 103 Early Hints\r\n\r\n";
    const FINAL: &str = "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n";
    let socket = FinalReadSocket::new([EARLY, FINAL].concat(), 0);
    let p = new_test_stream_parser(&socket, 443);
    let response: Rc<RefCell<ResponseInfo>> = Rc::default();
    let is_attached = || match p.response.borrow().as_ref() {
        Some(attached) => Rc::ptr_eq(attached, &response),
        None => false,
    };
    let rv = p.send_request(
        "CONNECT target.example:443 HTTP/1.1\r\n",
        &RequestHeaders::new(),
        &response,
        unexpected_callback(),
    );
    assert_eq!(rv, base::OK);
    assert!(
        is_attached(),
        "SendRequest did not attach the caller's response"
    );
    assert!(response.borrow().headers.is_none());
    assert_eq!(
        response.borrow().connection_info,
        ConnectionInfo::ConnectionUnknown
    );
    assert_eq!(p.read_response_headers(unexpected_callback()), base::OK);
    assert!(is_attached());
    assert_eq!(
        response.borrow().connection_info,
        ConnectionInfo::ConnectionHTTP11
    );
    let interim = response.borrow().headers.clone().unwrap();
    assert_eq!(interim.status_code, 103);
    assert_eq!(p.read_response_headers(unexpected_callback()), base::OK);
    assert!(p.response.borrow().is_none());
    assert_eq!(
        response.borrow().connection_info,
        ConnectionInfo::ConnectionHTTP10
    );
    assert!(p.response_is_keep_alive.get());
    assert_eq!(response.borrow().headers.as_ref().unwrap().status_code, 200);
    assert!(!response.borrow().was_fetched_via_spdy);
    assert_eq!(interim.status_code, 103);
    assert_eq!(socket.reads.get(), 1, "read past buffered headers");
}

#[test]
fn test_stream_parser_connection_state() {
    let p = new_test_stream_parser_with(&FinalReadSocket::new("", 0), 443, "CONNECT", true);
    assert_eq!(
        p.read_response_headers(unexpected_callback()),
        base::ERR_CONNECTION_CLOSED,
        "reused connection EOF"
    );
    assert!(p.response.borrow().is_none());

    let p = new_test_stream_parser(&FinalReadSocket::new("abcdefgh", 0), 443);
    let info = p.response.borrow().clone().unwrap();
    assert_eq!(p.read_response_headers(unexpected_callback()), base::OK);
    assert!(p.response.borrow().is_none());
    assert_eq!(
        info.borrow().connection_info,
        ConnectionInfo::ConnectionHTTP09
    );
    assert!(!p.response_is_keep_alive.get());

    let socket = FinalReadSocket::new(
        "HTTP/1.1 200 OK\r\nContent-Length: 54\r\nConnection: close\r\n\r\n",
        0,
    );
    let p = new_test_stream_parser_with(&socket, 443, "HEAD", false);
    assert_eq!(p.read_response_headers(unexpected_callback()), base::OK);
    assert_eq!(p.response_body_length.get(), 0);
    assert!(!p.response_is_keep_alive.get());
    assert_eq!(p.io_state.get(), ParserState::ParserDone);
}

// Not in the Go test file, which only has inline sockets: both operations
// complete through the callback, and the callback may drop the parser.
#[tokio::test]
async fn test_stream_parser_asynchronous_completion() {
    on_sequence(|runner| async move {
        const LINE: &str = "CONNECT target.example:443 HTTP/1.1\r\n";
        let (ours, mut theirs) = tokio::io::duplex(16);
        let p = new_host_stream_parser(base::HostStream::new(base::HostConn::new(ours), &runner));
        let h = RequestHeaders(vec![Header::new("Host", "target.example:443")]);
        let want = [LINE.as_bytes(), &h.to_string()].concat();
        let response: Rc<RefCell<ResponseInfo>> = Rc::default();
        let (got, cb) = result_cell();
        assert_eq!(
            p.send_request(LINE, &h, &response, cb),
            base::ERR_IO_PENDING
        );
        let mut request = vec![0; want.len()];
        theirs.read_exact(&mut request).await.unwrap();
        settle().await;
        assert_eq!(got.get(), Some(base::OK));
        assert_eq!(request, want);

        let slot = Rc::new(RefCell::new(Some(p.clone())));
        let result = Rc::new(Cell::new(None));
        let (s, r) = (slot.clone(), result.clone());
        let rv = p.read_response_headers(Box::new(move |rv| {
            let parser = s.borrow_mut().take();
            drop(parser);
            r.set(Some(rv));
        }));
        assert_eq!(rv, base::ERR_IO_PENDING);
        let weak = Rc::downgrade(&p);
        drop(p);
        for part in ["HTTP/1.1 4", "07 Auth\r\n", "\r\n"] {
            assert_eq!(result.get(), None);
            theirs.write_all(part.as_bytes()).await.unwrap();
            settle().await;
        }
        assert_eq!(result.get(), Some(base::OK));
        assert_eq!(response.borrow().headers.as_ref().unwrap().status_code, 407);
        assert!(weak.upgrade().is_none(), "the callback released the parser");
    })
    .await;
}

// Go cancels a CONNECT by clearing the parser's callback. Here the owner drops
// the parser, and a late completion of the socket finds nobody.
#[tokio::test]
async fn test_stream_parser_dropped_while_reading() {
    on_sequence(|runner| async move {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let socket = base::HostStream::new(base::HostConn::new(ours), &runner);
        let p = new_host_stream_parser(socket.clone());
        *p.response.borrow_mut() = Some(Rc::default());
        let (got, cb) = result_cell();
        assert_eq!(p.read_response_headers(cb), base::ERR_IO_PENDING);
        drop(p);
        theirs.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        settle().await;
        assert_eq!(got.get(), None);
        drop(socket);
    })
    .await;
}
