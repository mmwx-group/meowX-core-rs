// Copyright (c) 2017 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/platform/api/quiche_hostname_utils.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::url;

/// QUICHE starts with an empty StdStringCanonOutput. The string overload
/// of url::CanonicalizeHostVerbose delegates to CanonicalizeSpecialHostVerbose.
///
/// The length of the component is the `static_cast<int>` of the C++ source.
pub(super) fn canonicalize_host(host: &[u8], host_info: &mut url::CanonHostInfo) -> Vec<u8> {
    let raw_host_component = url::Component::new(0, host.len() as i32);
    let mut canon_host_output = url::CanonOutput::new();
    url::canonicalize_special_host_verbose(
        host,
        raw_host_component,
        &mut canon_host_output,
        host_info,
    );
    if host_info.out_host.is_nonempty() && host_info.family != url::HostFamily::Broken {
        return canon_host_output.0;
    }
    Vec::new()
}

pub(super) fn is_host_char_alphanumeric(c: u8) -> bool {
    c >= b'a' && c <= b'z' || c >= b'0' && c <= b'9'
}

/// QUICHE's copy of this check predates Chromium's per-label length checks.
pub(super) fn is_canonicalized_host_compliant(host: &[u8]) -> bool {
    if host.is_empty() {
        return false;
    }
    let mut in_component = false;
    let mut most_recent_component_started_alphanumeric = false;
    for i in 0..host.len() {
        let c = host[i];
        if !in_component {
            most_recent_component_started_alphanumeric = is_host_char_alphanumeric(c);
            if !most_recent_component_started_alphanumeric && c != b'-' && c != b'_' {
                return false;
            }
            in_component = true;
        } else if c == b'.' {
            in_component = false;
        } else if !is_host_char_alphanumeric(c) && c != b'-' && c != b'_' {
            return false;
        }
    }
    most_recent_component_started_alphanumeric
}

/// IsValidSNI applies QuicheHostnameUtils to the original server name.
pub fn is_valid_sni(sni: &[u8]) -> bool {
    let mut host_info = url::CanonHostInfo::default();
    let canonicalized_host = canonicalize_host(sni, &mut host_info);
    !host_info.is_ip_address() && is_canonicalized_host_compliant(&canonicalized_host)
}
