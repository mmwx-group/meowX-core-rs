// Rust translation of naiveproxy-go e610e492 internal/net/http/http_headers_test.go.
//
// The stream parser helpers are shared with the other tests of the package.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::http_auth_cache_test::{
    connect_request, handle_proxy_auth_challenge, response_info, test_auth_cache,
    test_auth_controller, test_auth_origin,
};
use super::*;
use crate::internal::net::base;
use crate::internal::url;

impl ResponseHeaders {
    pub(super) fn header_values_for_test(&self, name: impl AsRef<[u8]>) -> Vec<&[u8]> {
        let name = name.as_ref();
        let mut iter = 0;
        let mut values = Vec::new();
        while let Some(value) = self.enumerate_header(Some(&mut iter), name) {
            values.push(value);
        }
        values
    }
}

#[test]
fn test_request_headers() {
    let mut h = RequestHeaders::new();
    h.add_headers_from_string(
        " X-One:\t hello \r\nempty:\r\nBad Key: b\r\nmissing\r\nhost: example\r\nX-onE: changed\r\nX-Invalid: foo\nbar\r\n\x0bm:\x0bff\x0c\r\nX-Null:\x00bad",
    );
    h.set_header("HOST", "target");
    h.merge_from(&RequestHeaders(vec![
        Header::new("x-one", "updated"),
        Header::new("X-Test", "1:2"),
    ]));
    assert_eq!(
        h.to_string().escape_ascii().to_string(),
        b"X-One: updated\r\nempty: \r\nhost: target\r\nm: \x0bff\r\nX-Test: 1:2\r\n\r\n"
            .escape_ascii()
            .to_string()
    );
    h.remove_header("EMPTY");
    assert_eq!(h.get_header("empty"), None, "{h:?}");
    let mut dup = h.clone();
    dup.set_header("host", "other");
    assert_eq!(h.get_header("Host"), Some(&b"target"[..]));
}

#[test]
fn test_response_headers() {
    let h = try_to_create("001HtTp/1.1  200Reason   \r\nX   : a,\"x,y\", ,b,\r\n\t c\r\nX:d\r\nProxy-Authenticate: Basic realm=\"a,b\",charset=UTF-8\nContent-Length: -0\n\n").unwrap();
    assert_eq!(h.status_line(), b"HTTP/1.1 200 Reason");
    assert_eq!(h.status_code, 200);
    assert_eq!(h.version, Version::HTTP11);
    assert!(h.is_keep_alive());
    assert_eq!(
        h.header_values_for_test("x").join(&b'|'),
        b"a|\"x,y\"||b|c|d"
    );
    assert_eq!(
        h.get_normalized_header("x").unwrap(),
        b"a,\"x,y\", ,b, c, d"
    );
    assert_eq!(h.header_values_for_test("proxy-authenticate").len(), 1);
    assert_eq!(h.get_content_length(), Some(0));
    let h = try_to_create(
        "HTTP/1.0 407\r\nConnection: proxy, close, keep-alive\r\nContent-Length: +1\r\n\r\n",
    )
    .unwrap();
    assert!(!h.is_keep_alive(), "{h:?}");
    assert_eq!(h.get_content_length(), None);
}

/// Go's io.ReadWriter below inlineStream. The results are those of an
/// AsyncStream: a byte count or a NetError.
pub(super) trait InlineReadWriter {
    fn read(&self, buf: &mut [u8]) -> i32;
    fn write(&self, buf: &[u8]) -> i32 {
        buf.len() as i32
    }
}

/// A source of wire bytes, handed out at most `limit` at a time.
pub(super) struct LimitedReader {
    data: RefCell<Vec<u8>>,
    pos: Cell<usize>,
    limit: usize,
}

impl LimitedReader {
    pub(super) fn new(data: impl AsRef<[u8]>, limit: usize) -> Rc<LimitedReader> {
        Rc::new(LimitedReader {
            data: RefCell::new(data.as_ref().to_vec()),
            pos: Cell::new(0),
            limit,
        })
    }
}

impl InlineReadWriter for LimitedReader {
    fn read(&self, buf: &mut [u8]) -> i32 {
        let data = self.data.borrow();
        let rest = &data[self.pos.get()..];
        let n = buf.len().min(self.limit).min(rest.len());
        buf[..n].copy_from_slice(&rest[..n]);
        self.pos.set(self.pos.get() + n);
        n as i32
    }
}

struct InlineStream<T>(Rc<T>);

impl<T: InlineReadWriter> base::AsyncStream for InlineStream<T> {
    fn read_async(&self, buf: base::IOBuffer, _: base::CompletionOnceCallback) -> i32 {
        buf.with_mut(|buf| self.0.read(buf))
    }
    fn write_async(&self, buf: base::IOBuffer, _: base::CompletionOnceCallback) -> i32 {
        buf.with(|buf| self.0.write(buf))
    }
    fn close_write_async(&self, _: base::CompletionOnceCallback) -> i32 {
        base::ERR_NOT_IMPLEMENTED
    }
}

pub(super) fn new_test_stream_parser<T: InlineReadWriter + 'static>(
    socket: &Rc<T>,
    port: u16,
) -> Rc<StreamParser> {
    new_test_stream_parser_with(socket, port, "CONNECT", false)
}

pub(super) fn new_test_stream_parser_with<T: InlineReadWriter + 'static>(
    socket: &Rc<T>,
    port: u16,
    method: &str,
    connection_is_reused: bool,
) -> Rc<StreamParser> {
    let p = StreamParser::new(
        Rc::new(InlineStream(socket.clone())),
        connection_is_reused,
        url::GURL::new(format!("https://target.example:{port}").as_bytes()),
        method,
        Rc::new(RefCell::new(base::GrowableIOBuffer::new())),
    );
    // The reference harness enters after SendRequest attached its response.
    *p.response.borrow_mut() = Some(Rc::new(RefCell::new(ResponseInfo::default())));
    p
}

/// The callback of an operation on an inline socket.
pub(super) fn unexpected_callback() -> base::CompletionOnceCallback {
    Box::new(|rv| panic!("an inline operation completed with a callback: {rv}"))
}

impl StreamParser {
    pub(super) fn read_test_headers(self: &Rc<Self>) -> Result<Rc<ResponseHeaders>, i32> {
        let response = self.response.borrow().clone();
        let rv = self.read_response_headers(unexpected_callback());
        if rv != base::OK {
            return Err(rv);
        }
        let headers = response.unwrap().borrow().headers.clone();
        Ok(headers.unwrap())
    }
}

#[test]
fn test_read_headers() {
    let long = format!(
        "HTTP/1.1 500\nX-Long:{}",
        "a".repeat(MAX_HEADER_BUF_SIZE as usize)
    );
    let tests: [(&str, Result<i32, i32>); 12] = [
        ("", Err(base::ERR_EMPTY_RESPONSE)),
        (
            "HTTP/1.1 200\r\n",
            Err(base::ERR_RESPONSE_HEADERS_TRUNCATED),
        ),
        (
            "HTTP/1.1 200\r\nX:\x00test\r\n\r\n",
            Err(base::ERR_INVALID_HTTP_RESPONSE),
        ),
        (
            "01234HTTP/1.1 403\r\n\r\n",
            Err(base::ERR_INVALID_HTTP_RESPONSE),
        ),
        ("abcdHTTP/1.1 403\r\n\r\n", Ok(403)),
        (
            "HTTP/1.1 207\nContent-Length: 7, 8\n\n",
            Err(base::ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH),
        ),
        ("HTTP/1.1 201\nContent-Length: 7, 7\r\n\r\n", Ok(201)),
        (
            "HTTP/1.1 201\nTransfer-Encoding: Chunked\nContent-Length: 7, 8\n\n",
            Ok(201),
        ),
        (
            "HTTP/1.1 202\nLocation: a,b\nLocation: b\n\n",
            Err(base::ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION),
        ),
        (
            "HTTP/1.1 202\nContent-Disposition: a,b\n\n",
            Err(base::ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_DISPOSITION),
        ),
        ("HTTP/1.1\t404\n\n", Ok(200)),
        (&long, Err(base::ERR_RESPONSE_HEADERS_TOO_BIG)),
    ];
    for (wire, want) in tests {
        for size in [1, 2, 3, 4, 7, 8, 16, 256, 8192] {
            let socket = LimitedReader::new(wire, size);
            let p = new_test_stream_parser(&socket, 80);
            let got = p.read_test_headers().map(|h| h.status_code);
            assert_eq!(got, want, "{:?} size {size}", &wire[..wire.len().min(100)]);
        }
    }
    let socket = LimitedReader::new("HTTP/1.1 200 OK\r\n\r\nextra", usize::MAX);
    let p = new_test_stream_parser(&socket, 443);
    assert!(p.read_test_headers().is_ok());
    assert!(p.is_more_data_buffered());
}

#[test]
fn test_auth_challenge() {
    for (challenge, want) in [
        ("Basic", base::ERR_PROXY_AUTH_REQUESTED),
        (
            "Basic realm=\"restricted\"",
            base::ERR_PROXY_AUTH_UNSUPPORTED,
        ),
        ("Basic xxx=1, x=\"yz,xxx\"", base::ERR_PROXY_AUTH_REQUESTED),
        (
            "digest nonce=\"a\",algorithm=SHA-256",
            base::ERR_PROXY_AUTH_REQUESTED,
        ),
        (
            "digest nonce=a,algorithm=blake",
            base::ERR_PROXY_AUTH_UNSUPPORTED,
        ),
        ("ntlm", base::ERR_PROXY_AUTH_REQUESTED),
        ("ntlm YQ==", base::ERR_PROXY_AUTH_UNSUPPORTED),
        ("", base::ERR_PROXY_AUTH_UNSUPPORTED),
    ] {
        let c = test_auth_cache(&test_auth_origin(), "user", "pass");
        let a = test_auth_controller(&c);
        a.maybe_generate_auth_token(&connect_request());
        let mut headers = RequestHeaders::new();
        a.add_authorization_header(&mut headers);
        assert_eq!(
            headers.get_header("proxy-authorization"),
            Some(&b"Basic dXNlcjpwYXNz"[..])
        );
        let mut response = response_info(
            format!(
                "HTTP/1.1 407 Proxy Authentication Required\nProxy-Authenticate: {challenge}\n\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            handle_proxy_auth_challenge(&a, &mut response),
            want,
            "{challenge:?}"
        );
        let b = test_auth_controller(&c);
        b.maybe_generate_auth_token(&connect_request());
        assert!(
            b.identity.borrow().invalid && b.auth_token.borrow().is_empty(),
            "rejected proxy credentials remained cached"
        );
    }
}

#[test]
fn test_response_header_cursor() {
    let h = try_to_create("HTTP/1.1 200 OK\nX: a, , b\nY: c\nX: d\n\n").unwrap();
    assert_eq!(h.enumerate_header(None, "x"), Some(&b"a"[..]), "nil cursor");
    let mut iter = 0;
    let want: [&[u8]; 4] = [b"a", b"", b"b", b"d"];
    for want in want {
        assert_eq!(h.enumerate_header(Some(&mut iter), "x"), Some(want));
    }
    let saved = iter;
    assert_eq!(h.enumerate_header(Some(&mut iter), "X"), None);
    assert_eq!(iter, saved, "cursor changed after final item");
}

#[test]
fn test_status_line_and_keep_alive_order() {
    for (raw, line, code, keep) in [
        ("HTTP/0.9", "HTTP/0.9 200 OK", 200, false),
        ("HTTP/0.9 200\x00X: 1", "HTTP/1.0 200", 200, false),
        (
            "HTTP/2.0 4294967296  Reason  \x00",
            "HTTP/2.0 4294967296 Reason",
            2147483647,
            true,
        ),
        (
            "HTTP/1.1  BAD\x00Proxy-Connection: keep-alive\x00Connection: close",
            "HTTP/1.1 200",
            200,
            false,
        ),
        (
            "HTTP/1.0 200\x00Connection: other, keep-alive, close",
            "HTTP/1.0 200",
            200,
            true,
        ),
    ] {
        let h = parse_raw_headers(raw);
        assert_eq!(h.status_line(), line.as_bytes(), "raw {raw:?}");
        assert_eq!(h.status_code, code, "raw {raw:?}");
        assert_eq!(h.is_keep_alive(), keep, "raw {raw:?}");
        assert!(h.raw_headers().ends_with(b"\x00\x00"), "raw {raw:?}");
    }
}

#[test]
fn test_request_header_pieces() {
    for n in [0, 31, 32, 65] {
        let headers = RequestHeaders(vec![Header::new("X", "a"); n]);
        let want = "X: a\r\n".repeat(n) + "\r\n";
        assert_eq!(headers.to_string(), want.as_bytes(), "headers {n}");
    }
}
