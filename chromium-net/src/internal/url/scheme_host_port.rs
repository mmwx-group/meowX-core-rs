// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/scheme_host_port.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;

/// SchemeHostPort.host is canonical, with brackets around IPv6 addresses.
///
/// The default value is the invalid tuple. The derived order is that of
/// `less`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemeHostPort {
    pub port: u16,
    pub scheme: String,
    pub host: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstructPolicy {
    CheckCanonicalization,
    AlreadyCanonicalized,
}

pub(super) fn is_canonical_host(host: &str) -> bool {
    let canon_host: &[u8];
    let raw_host_component = Component::new(0, host.len() as i32);
    let mut canon_host_output = CanonOutput::new();
    let mut host_info = CanonHostInfo::default();
    canonicalize_special_host_verbose(
        host.as_bytes(),
        raw_host_component,
        &mut canon_host_output,
        &mut host_info,
    );
    if host_info.out_host.is_nonempty() && host_info.family != HostFamily::Broken {
        canon_host = &canon_host_output;
    } else {
        canon_host = b"";
    }
    host.as_bytes() == canon_host
}

// Only network origins are usable by ALPS and HTTP/3 ORIGIN. Local files,
// no-access schemes and Android WebView custom schemes are excluded.
pub(super) fn is_valid_input(scheme: &str, host: &str, policy: ConstructPolicy) -> bool {
    if scheme.is_empty() {
        return false;
    }
    let Some(scheme_type) = get_standard_scheme_type(Some(scheme.as_bytes())) else {
        return false;
    };
    match scheme_type {
        SchemeType::SchemeWithHostAndPort | SchemeType::SchemeWithHostPortAndUserInformation => {
            if host.is_empty() {
                return false;
            }
            if policy == ConstructPolicy::CheckCanonicalization && !is_canonical_host(host) {
                return false;
            }
            true
        }
        SchemeType::SchemeWithHost | SchemeType::SchemeWithoutAuthority => false,
    }
}

impl SchemeHostPort {
    /// Returns the invalid tuple if the scheme is not a network scheme or
    /// the host is not valid for it.
    pub fn new(scheme: &str, host: &str, port: u16, policy: ConstructPolicy) -> SchemeHostPort {
        if !is_valid_input(scheme, host, policy) {
            return SchemeHostPort::default();
        }
        SchemeHostPort {
            scheme: scheme.to_string(),
            host: host.to_string(),
            port,
        }
    }
}

/// The three-argument constructor is used with https by the QUIC proxy job.
pub fn checked_https_origin(host: &str, port: u16) -> SchemeHostPort {
    SchemeHostPort::new("https", host, port, ConstructPolicy::CheckCanonicalization)
}

pub fn scheme_host_port_from_url(url: &GURL) -> SchemeHostPort {
    if !url.is_valid() {
        return SchemeHostPort::default();
    }
    let (scheme, host) = (url.scheme(), url.host());
    let mut port = url.effective_int_port();
    if port == PORT_UNSPECIFIED {
        port = 0;
    }
    if !is_valid_input(scheme, host, ConstructPolicy::AlreadyCanonicalized) {
        return SchemeHostPort::default();
    }
    SchemeHostPort {
        scheme: scheme.to_string(),
        host: host.to_string(),
        port: port as u16,
    }
}

impl SchemeHostPort {
    pub fn is_valid(&self) -> bool {
        !self.scheme.is_empty()
    }

    /// The default comparison in url/scheme_host_port.h follows field order.
    pub fn less(&self, other: &SchemeHostPort) -> bool {
        if self.port != other.port {
            return self.port < other.port;
        }
        if self.scheme != other.scheme {
            return self.scheme < other.scheme;
        }
        self.host < other.host
    }

    pub fn serialize(&self) -> String {
        let mut parsed = Parsed::new();
        self.serialize_internal(&mut parsed)
    }

    pub(super) fn serialize_internal(&self, parsed: &mut Parsed) -> String {
        if !self.is_valid() {
            return String::new();
        }
        let mut result = String::with_capacity(self.scheme.len() + self.host.len() + 4);
        if !self.scheme.is_empty() {
            parsed.scheme = Component::new(0, self.scheme.len() as i32);
            result.push_str(&self.scheme);
        }
        result.push_str("://");
        if !self.host.is_empty() {
            parsed.host = Component::new(result.len() as i32, self.host.len() as i32);
            result.push_str(&self.host);
        }
        let default_port = default_port_for_scheme(self.scheme.as_bytes());
        if default_port == PORT_UNSPECIFIED {
            return result;
        }
        if self.port as i32 != default_port {
            result.push(':');
            let port = base::number_to_string(self.port);
            parsed.port = Component::new(result.len() as i32, port.len() as i32);
            result.push_str(&port);
        }
        result
    }
}
