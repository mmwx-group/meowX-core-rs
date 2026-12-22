// Copyright 2021 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/proxy_string_util.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;
use crate::internal::net::http::httputil;
use crate::internal::url;

pub fn proxy_uri_to_proxy_server(uri: &[u8], default_scheme: ProxyScheme) -> ProxyServer {
    let mut scheme = default_scheme;
    let mut uri = httputil::trim_lws(uri);
    if let Some(colon) = uri.iter().position(|&c| c == b':') {
        if uri.len() - colon >= 3 && uri[colon + 1] == b'/' && uri[colon + 2] == b'/' {
            scheme = get_scheme_from_uri_scheme(&uri[..colon]);
            uri = &uri[colon + 3..];
        }
    }
    proxy_scheme_host_and_port_to_proxy_server(scheme, uri)
}

pub fn proxy_scheme_host_and_port_to_proxy_server(
    scheme: ProxyScheme,
    host_and_port: &[u8],
) -> ProxyServer {
    let host_and_port = httputil::trim_lws(host_and_port);
    if scheme == ProxyScheme::SchemeInvalid {
        return ProxyServer::default();
    }
    let mut username_component = url::Component::default();
    let mut password_component = url::Component::default();
    let mut hostname_component = url::Component::default();
    let mut port_component = url::Component::default();
    url::parse_authority(
        host_and_port,
        url::Component::new(0, host_and_port.len() as i32),
        url::ParserMode::SpecialURL,
        &mut username_component,
        &mut password_component,
        &mut hostname_component,
        &mut port_component,
    );
    if username_component.is_valid()
        || password_component.is_valid()
        || hostname_component.is_empty()
    {
        return ProxyServer::default();
    }
    let hostname = hostname_component.as_view_on(host_and_port);
    if port_component.is_valid() && port_component.is_empty() {
        return ProxyServer::default();
    }
    let mut port: &[u8] = b"";
    if port_component.is_nonempty() {
        port = port_component.as_view_on(host_and_port);
    }
    proxy_server_from_scheme_host_and_port_string(scheme, hostname, port)
}

// Naive's MyProxyUriToProxyServer handles QUIC before Chromium's
// ENABLE_QUIC_PROXY_SUPPORT check. SOCKS is outside this outbound.
pub(super) fn get_scheme_from_uri_scheme(scheme: &[u8]) -> ProxyScheme {
    if base::equals_case_insensitive_ascii(scheme, b"http") {
        return ProxyScheme::SchemeHTTP;
    }
    if base::equals_case_insensitive_ascii(scheme, b"https") {
        return ProxyScheme::SchemeHTTPS;
    }
    ProxyScheme::SchemeInvalid
}
