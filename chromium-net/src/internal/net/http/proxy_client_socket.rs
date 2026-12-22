// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;

/// ProxyDelegate receives the chain and the index of the proxy handling the
/// request. Each returned header vector is owned by the caller.
///
/// The pool holds the proxy sockets as `netbase::StreamSocket`, whose
/// is_connected and is_connected_and_idle cover Go's proxyClientSocket.
pub trait ProxyDelegate {
    /// Err carries a negative net error.
    fn on_before_tunnel_request(
        &self,
        chain: &netbase::ProxyChain,
        chain_index: usize,
    ) -> Result<RequestHeaders, i32>;
    fn on_tunnel_headers_received(&self, chain: &netbase::ProxyChain, chain_index: usize, h: &ResponseHeaders) -> i32;
    fn on_before_preamble_request(
        &self,
        chain: &netbase::ProxyChain,
        proxy_index: usize,
        preamble_index: i32,
        header: &mut RequestHeaders,
    );
    fn on_preamble_headers_received(
        &self,
        chain: &netbase::ProxyChain,
        proxy_index: usize,
        preamble_index: i32,
        h: &Rc<ResponseHeaders>,
    );
}

pub(super) fn build_tunnel_request(
    endpoint: &netbase::HostPortPair,
    extra_headers: &RequestHeaders,
    user_agent: &str,
    request_line: &mut String,
    request_headers: &mut RequestHeaders,
) {
    let host_and_port = endpoint.to_string();
    *request_line = format!("CONNECT {host_and_port} HTTP/1.1\r\n");
    request_headers.set_header("Host", &host_and_port);
    request_headers.set_header("Proxy-Connection", "keep-alive");
    if !user_agent.is_empty() {
        request_headers.set_header("User-Agent", user_agent);
    }
    request_headers.merge_from(extra_headers);
}

pub(super) fn handle_proxy_auth_challenge(auth: &AuthController, response: &mut ResponseInfo) -> i32 {
    let headers = response.headers.clone().expect("no response headers");
    let rv = auth.handle_auth_challenge(&headers, false, true);
    auth.take_auth_info(&mut response.auth_challenge);
    if rv == netbase::OK {
        return netbase::ERR_PROXY_AUTH_REQUESTED;
    }
    rv
}

pub(super) fn sanitize_proxy_auth(response: &mut ResponseInfo) {
    const HEADERS_TO_KEEP: [&[u8]; 8] = [
        b"connection",
        b"proxy-connection",
        b"keep-alive",
        b"trailer",
        b"transfer-encoding",
        b"upgrade",
        b"content-length",
        b"proxy-authenticate",
    ];
    let headers = response.headers.as_mut().expect("no response headers");
    let mut iter = 0;
    let mut headers_to_remove: Vec<Vec<u8>> = Vec::new();
    while let Some((name, _)) = headers.enumerate_header_lines(&mut iter) {
        if !HEADERS_TO_KEEP
            .iter()
            .any(|header| base::equals_case_insensitive_ascii(header, name))
        {
            headers_to_remove.push(name.to_vec());
        }
    }
    Rc::make_mut(headers).remove_headers(&headers_to_remove);
}
