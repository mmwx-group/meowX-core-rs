// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_http_utils.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;
use crate::internal::quiche::common;
use crate::internal::quiche::http2 as wire;

// The number of bytes to reserve for the raw headers string to avoid having to
// do reallocations most of the time.
const EXPECTED_RAW_HEADER_SIZE: usize = 4035;

fn add_unique_spdy_header(name: &[u8], value: &[u8], headers: &mut common::HttpHeaderBlock) {
    if !headers.insert(name, value) {
        panic!("duplicate SPDY request header");
    }
}

fn spdy_headers_to_http_response_headers_using_features(
    headers: Option<&common::HttpHeaderBlock>,
) -> Result<ResponseHeaders, netbase::NetError> {
    // kSpdyHeadersToHttpResponseUseBuilder is disabled in this build.
    spdy_headers_to_http_response_headers_using_raw_string(headers)
}

/// Convert an HttpHeaderBlock into an HttpResponseInfo with some checks. Returns
/// OK if successful, an error if the headers are invalid, in which case
/// `response` is unchanged. None is a missing header block.
pub(super) fn spdy_headers_to_http_response(
    headers: Option<&common::HttpHeaderBlock>,
    response: &mut ResponseInfo,
) -> i32 {
    let h = match spdy_headers_to_http_response_headers_using_features(headers) {
        Ok(h) => h,
        Err(err) => return err,
    };
    response.headers = Some(Rc::new(h));
    response.was_fetched_via_spdy = true;
    netbase::OK
}

fn spdy_headers_to_http_response_headers_using_raw_string(
    headers: Option<&common::HttpHeaderBlock>,
) -> Result<ResponseHeaders, netbase::NetError> {
    let Some(headers) = headers else {
        return Err(netbase::ERR_INCOMPLETE_HTTP2_HEADERS);
    };
    // The ":status" header is required.
    let Some(it) = headers.find(wire::HTTP2_STATUS_HEADER) else {
        return Err(netbase::ERR_INCOMPLETE_HTTP2_HEADERS);
    };
    let status = it.value();
    let mut raw_headers = Vec::with_capacity(EXPECTED_RAW_HEADER_SIZE);
    base::str_append(&mut raw_headers, &[b"HTTP/1.1 ", status, b"\x00"]);
    for field in headers.iter() {
        let (name, value) = (&field.name[..], &field.value[..]);
        if name[0] == b':' {
            // https://tools.ietf.org/html/rfc7540#section-8.1.2.4
            // Skip pseudo headers.
            continue;
        }
        // For each value, if the server sends a NUL-separated
        // list of values, we separate that back out into
        // individual headers for each value in the list.
        // e.g.
        //    Set-Cookie "foo\0bar"
        // becomes
        //    Set-Cookie: foo\0
        //    Set-Cookie: bar\0
        let mut start = 0;
        loop {
            let end = index_byte(&value[start..], 0).map(|end| end + start);
            let tval = match end {
                Some(end) => &value[start..end],
                None => &value[start..],
            };
            base::str_append(&mut raw_headers, &[name, b":", tval, b"\x00"]);
            let Some(end) = end else {
                break;
            };
            start = end + 1;
        }
    }

    let response_headers = parse_raw_headers(raw_headers);
    // When there are multiple location headers the response is a potential
    // response smuggling attack.
    if headers_contain_multiple_copies_of_field(&response_headers, "location") {
        return Err(netbase::ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION);
    }
    if headers_contain_multiple_copies_of_field(&response_headers, "content-disposition") {
        return Err(netbase::ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_DISPOSITION);
    }
    Ok(response_headers)
}

/// Neither SpdyProxyClientSocket nor QuicProxyClientSocket supplies a
/// priority here. The priority field in a preamble is supplied explicitly.
pub(super) fn create_spdy_headers_from_http_request(
    info: &RequestInfo,
    request_headers: &RequestHeaders,
    headers: &mut common::HttpHeaderBlock,
) {
    headers.insert(wire::HTTP2_METHOD_HEADER, info.method.as_bytes());
    if info.method == "CONNECT" {
        headers.insert(
            wire::HTTP2_AUTHORITY_HEADER,
            netbase::get_host_and_port(&info.url).as_bytes(),
        );
    } else {
        headers.insert(
            wire::HTTP2_AUTHORITY_HEADER,
            netbase::get_host_and_optional_port(&info.url).as_bytes(),
        );
        headers.insert(wire::HTTP2_SCHEME_HEADER, info.url.scheme().as_bytes());
        headers.insert(
            wire::HTTP2_PATH_HEADER,
            info.url.path_for_request_piece().as_bytes(),
        );
    }

    let mut it = RequestHeadersIterator::new(request_headers);
    while it.get_next() {
        let name = base::lower_ascii(it.name());
        if name.is_empty()
            || name[0] == b':'
            || name == b"connection"
            || name == b"proxy-connection"
            || name == b"transfer-encoding"
            || name == b"host"
        {
            continue;
        }
        add_unique_spdy_header(&name, it.value(), headers);
    }
}
