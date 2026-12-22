// Copyright 2010 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/proxy_server.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;
use crate::internal::url;

/// ProxyScheme keeps Chromium's bit values. The outbound accepts only HTTP,
/// HTTPS and QUIC proxies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ProxyScheme {
    #[default]
    SchemeInvalid = 1 << 0,
    SchemeHTTP = 1 << 2,
    SchemeHTTPS = 1 << 5,
    SchemeQUIC = 1 << 6,
}

/// The default value is the invalid server (C++: `ProxyServer()`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProxyServer {
    scheme: ProxyScheme,
    host_port_pair: HostPortPair,
}

impl ProxyServer {
    pub fn new(scheme: ProxyScheme, pair: HostPortPair) -> ProxyServer {
        let mut server = ProxyServer {
            scheme,
            host_port_pair: pair,
        };
        if server.scheme == ProxyScheme::SchemeInvalid {
            server.host_port_pair = HostPortPair::default();
        }
        server
    }
}

pub(super) fn proxy_server_from_scheme_host_and_port_string(
    scheme: ProxyScheme,
    host: &[u8],
    port_str: &[u8],
) -> ProxyServer {
    let port_number = url::parse_port(port_str, url::Component::new(0, port_str.len() as i32));
    if port_number == url::PORT_UNSPECIFIED {
        return proxy_server_from_scheme_host_and_port(scheme, host, None);
    }
    if port_number == url::PORT_INVALID {
        return ProxyServer::default();
    }
    let port = port_number as u16;
    proxy_server_from_scheme_host_and_port(scheme, host, Some(port))
}

pub(super) fn proxy_server_from_scheme_host_and_port(
    scheme: ProxyScheme,
    host: &[u8],
    port: Option<u16>,
) -> ProxyServer {
    let mut host: &[u8] = host;
    if !host.is_empty() {
        host = base::trim_whitespace_ascii(host, base::TrimPositions::TrimAll);
    }
    let bracketed_host;
    if !host.is_empty() && host[0] != b'[' && host.contains(&b':') {
        let mut bracketed = Vec::with_capacity(host.len() + 2);
        bracketed.push(b'[');
        bracketed.extend_from_slice(host);
        bracketed.push(b']');
        bracketed_host = bracketed;
        host = &bracketed_host;
    }
    let mut canonicalized_output = url::CanonOutput::new();
    let mut component_output = url::Component::default();
    if !url::canonicalize_special_host(
        host,
        url::Component::new(0, host.len() as i32),
        &mut canonicalized_output,
        &mut component_output,
    ) {
        return ProxyServer::default();
    }
    if component_output.is_empty() {
        return ProxyServer::default();
    }
    let canonicalized_host: &[u8] = &canonicalized_output;
    let mut unbracketed_host = canonicalized_host;
    if canonicalized_host[0] == b'[' && canonicalized_host[canonicalized_host.len() - 1] == b']' {
        unbracketed_host = &canonicalized_host[1..canonicalized_host.len() - 1];
    }
    let mut fixed_port = get_default_port_for_scheme(scheme) as u16;
    if let Some(port) = port {
        fixed_port = port;
    }
    ProxyServer::new(
        scheme,
        HostPortPair {
            host: bytes_to_string(unbracketed_host),
            port: fixed_port,
        },
    )
}

impl ProxyServer {
    pub fn get_host(&self) -> String {
        self.host_port_pair.host_for_url()
    }

    pub fn get_port(&self) -> u16 {
        self.host_port_pair.port
    }

    pub fn is_valid(&self) -> bool {
        self.scheme() != ProxyScheme::SchemeInvalid
    }

    // Go maps its zero value to SchemeInvalid here. The Rust default already
    // is the invalid server.
    pub fn scheme(&self) -> ProxyScheme {
        self.scheme
    }

    pub fn is_http(&self) -> bool {
        self.scheme == ProxyScheme::SchemeHTTP
    }

    pub fn is_https(&self) -> bool {
        self.scheme == ProxyScheme::SchemeHTTPS
    }

    pub fn is_quic(&self) -> bool {
        self.scheme == ProxyScheme::SchemeQUIC
    }

    pub fn is_secure_http_like(&self) -> bool {
        self.is_https() || self.is_quic()
    }

    pub fn host_port_pair(&self) -> &HostPortPair {
        &self.host_port_pair
    }
}

pub(super) fn get_default_port_for_scheme(scheme: ProxyScheme) -> i32 {
    match scheme {
        ProxyScheme::SchemeHTTP => 80,
        ProxyScheme::SchemeHTTPS | ProxyScheme::SchemeQUIC => 443,
        _ => -1,
    }
}
