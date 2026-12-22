// Rust translation of naiveproxy-go e610e492 internal/net/http/spdy_http_utils_test.go.

use std::rc::Rc;

use super::*;
use crate::internal::net::base;
use crate::internal::quiche::common;
use crate::internal::testutil::headerblock;

#[test]
fn test_spdy_headers_to_http_response() {
    let mut block = common::HttpHeaderBlock::new();
    let mut response = ResponseInfo::default();
    // Go's nil block and an empty one.
    for headers in [None, Some(&block)] {
        assert_eq!(
            spdy_headers_to_http_response(headers, &mut response),
            base::ERR_INCOMPLETE_HTTP2_HEADERS,
            "missing :status"
        );
        assert!(response.headers.is_none() && !response.was_fetched_via_spdy);
    }
    block.insert(b":status", b"201 Created");
    block.insert(b":version", b"invalid");
    for value in ["", "first", "", "", "last", ""] {
        block.append_value_or_add_header(b"x-repeated", value.as_bytes());
    }
    block.insert(b"cookie", b"a");
    block.append_value_or_add_header(b"cookie", b"b");
    assert_eq!(
        spdy_headers_to_http_response(Some(&block), &mut response),
        base::OK
    );
    assert!(response.was_fetched_via_spdy);
    let original = response.headers.clone().unwrap();
    assert_eq!(original.status_line(), b"HTTP/1.1 201 Created");
    assert!(!original.has_header(":version"));
    let want: [&[u8]; 6] = [b"", b"first", b"", b"", b"last", b""];
    assert_eq!(
        original.header_values_for_test("x-repeated"),
        want,
        "split field values"
    );
    assert_eq!(original.header_values_for_test("cookie"), [b"a; b"]);

    block.insert(b"content-disposition", b"a\x00b");
    block.insert(b"location", b"a\x00b");
    assert_eq!(
        spdy_headers_to_http_response(Some(&block), &mut response),
        base::ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION
    );
    block.insert(b"location", b"a\x00a");
    assert_eq!(
        spdy_headers_to_http_response(Some(&block), &mut response),
        base::ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_DISPOSITION
    );
    assert!(
        Rc::ptr_eq(response.headers.as_ref().unwrap(), &original) && response.was_fetched_via_spdy,
        "converting invalid headers changed the previous response"
    );
    block.insert(b"content-disposition", b"b\x00b");
    assert_eq!(
        spdy_headers_to_http_response(Some(&block), &mut response),
        base::OK
    );
}

#[test]
fn test_create_spdy_headers_from_http_request() {
    let mut headers = common::HttpHeaderBlock::new();
    let info = RequestInfo {
        method: "CONNECT".into(),
        ..Default::default()
    };
    create_spdy_headers_from_http_request(
        &info,
        &RequestHeaders(vec![
            Header::new("Host", "ignored"),
            Header::new("", "ignored"),
            Header::new(":path", "ignored"),
            Header::new("Connection", "ignored"),
            Header::new("Proxy-Connection", "ignored"),
            Header::new("Transfer-Encoding", "chunked"),
            Header::new("X-Test", "one"),
            Header::new("TE", "trailers"),
        ]),
        &mut headers,
    );
    let got = headerblock::consolidated(&headers);
    assert_eq!(got.len(), 4, "{got:?}");
    assert_eq!(got[0], common::Header::new(":method", "CONNECT"));
    assert_eq!(got[1].name, b":authority");
    assert_eq!(got[2], common::Header::new("x-test", "one"));
    assert_eq!(got[3], common::Header::new("te", "trailers"));
}

// The deferred recover of the Go test above.
#[test]
#[should_panic(expected = "duplicate SPDY request header")]
fn test_create_spdy_headers_from_http_request_duplicate_name() {
    let info = RequestInfo {
        method: "CONNECT".into(),
        ..Default::default()
    };
    create_spdy_headers_from_http_request(
        &info,
        &RequestHeaders(vec![
            Header::new("X-Test", "one"),
            Header::new("x-test", "two"),
        ]),
        &mut common::HttpHeaderBlock::new(),
    );
}
