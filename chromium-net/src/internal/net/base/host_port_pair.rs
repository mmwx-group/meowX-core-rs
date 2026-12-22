// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/host_port_pair.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::base;
use crate::internal::url;

/// Host is the unbracketed name supplied by the application.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HostPortPair {
    pub port: u16,
    pub host: String,
}

// Rust helper (not in Go): turn canonical URL output into a `String`. The
// canonicalizer only writes ASCII, for which this is the identity; it never
// panics on other bytes.
pub(super) fn bytes_to_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

pub fn host_port_pair_from_url(input_url: &url::GURL) -> HostPortPair {
    HostPortPair {
        host: input_url.host_no_brackets_piece().to_string(),
        port: input_url.effective_int_port() as u16,
    }
}

pub fn host_port_pair_from_scheme_host_port(
    scheme_host_port: &url::SchemeHostPort,
) -> HostPortPair {
    let mut host: &str = &scheme_host_port.host;
    if host.len() >= 2 && host.as_bytes()[0] == b'[' && host.as_bytes()[host.len() - 1] == b']' {
        host = &host[1..host.len() - 1];
    }
    HostPortPair {
        host: host.to_string(),
        port: scheme_host_port.port,
    }
}

impl HostPortPair {
    pub fn to_string(&self) -> String {
        let mut ret = self.host_for_url();
        ret.push(':');
        ret.push_str(&base::number_to_string(self.port as i32));
        ret
    }

    pub fn host_for_url(&self) -> String {
        // CanonicalizeHost handles invalid bytes. No diagnostic logging here.
        if self.host.as_bytes().contains(&b':') {
            let mut ret = String::with_capacity(self.host.len() + 2);
            ret.push('[');
            ret.push_str(&self.host);
            ret.push(']');
            return ret;
        }
        self.host.clone()
    }
}
