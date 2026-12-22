// Rust translation of naiveproxy-go e610e492 internal/net/http/connect_fuzz_test.go.
//
// Go's native fuzz test. Without a fuzzing engine only the seed corpus runs,
// as in `go test` without -fuzz.

use std::collections::BTreeSet;
use std::rc::Rc;

use super::http_auth_cache_test::test_auth_origin;
use super::http_headers_test::{new_test_stream_parser, LimitedReader};
use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;

// A copy of sanitizeProxyAuth. That function is in proxy_client_socket.rs,
// which needs the feature p_net, while this test runs with p_net_http_core.
fn sanitize_proxy_auth(response: &mut ResponseInfo) {
    let headers = Rc::make_mut(response.headers.as_mut().unwrap());
    let mut iter = 0;
    let mut headers_to_remove = Vec::new();
    while let Some((name, _)) = headers.enumerate_header_lines(&mut iter) {
        let keep = [
            "connection",
            "proxy-connection",
            "keep-alive",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "content-length",
            "proxy-authenticate",
        ]
        .iter()
        .any(|header| base::equals_case_insensitive_ascii(header.as_bytes(), name));
        if !keep {
            headers_to_remove.push(name.to_vec());
        }
    }
    headers.remove_headers(&headers_to_remove);
}

fn connect_headers(s: &[u8]) {
    if s.len() > 32 << 10 {
        return;
    }
    let p = new_test_stream_parser(&LimitedReader::new(s, usize::MAX), 443);
    if let Ok(h) = p.read_test_headers() {
        if h.status_code == 407 {
            let mut response = ResponseInfo {
                headers: Some(h.clone()),
                ..Default::default()
            };
            sanitize_proxy_auth(&mut response);
            let _ = choose_best_challenge(
                &create_default_auth_handler_factory(),
                response.headers.as_ref().unwrap(),
                &netbase::NetworkAnonymizationKey::default(),
                AuthTarget::AuthProxy,
                &test_auth_origin(),
                &BTreeSet::new(),
            );
        }
        let _ = h.get_normalized_header("Padding-Type-Reply");
        let _ = h.header_values_for_test("Content-Encoding");
    }
}

#[test]
fn fuzz_connect_headers() {
    for input in [
        "HTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n",
        "HTTP/1.0 200 OK\nPadding-Type-Reply: 1\n\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
    ] {
        connect_headers(input.as_bytes());
    }
}

// Not in the Go file: what RemoveHeaders leaves behind.
#[test]
fn test_remove_headers() {
    let headers = try_to_create("HTTP/1.1 407 Auth\r\nX: a, b\r\nVia: v\r\nProxy-Authenticate: Basic a=b, c=d\r\nx: c\r\nConnection: a,close\r\n\r\n").unwrap();
    let shared = Rc::new(headers);
    let mut response = ResponseInfo {
        headers: Some(shared.clone()),
        ..Default::default()
    };
    sanitize_proxy_auth(&mut response);
    let headers = response.headers.unwrap();
    assert_eq!(
        headers.raw_headers().escape_ascii().to_string(),
        b"HTTP/1.1 407 Auth\x00Proxy-Authenticate: Basic a=b, c=d\x00Connection: a,close\x00\x00"
            .escape_ascii()
            .to_string()
    );
    assert_eq!(headers.status_line(), b"HTTP/1.1 407 Auth");
    assert_eq!(headers.status_code, 407);
    assert!(!headers.has_header("X") && !headers.is_keep_alive());
    assert!(shared.has_header("X"), "make_mut must copy shared headers");
}
