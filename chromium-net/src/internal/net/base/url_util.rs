// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/url_util.cc (ASCII hosts used by the outbound) in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;
use crate::internal::url;

pub(super) fn is_host_char_alphanumeric(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn unescape_identity_string(escaped_text: &[u8]) -> Vec<u16> {
    if let Some(unescaped_text) = base::unescape_binary_url_component_safe(escaped_text) {
        let mut result = Vec::new();
        if base::utf8_to_utf16_into(&unescaped_text, &mut result) {
            return result;
        }
    }
    base::utf8_to_utf16(escaped_text)
}

pub fn get_host_and_port(u: &url::GURL) -> String {
    let mut ret = u.host().to_string();
    ret.push(':');
    ret.push_str(&u.effective_int_port().to_string());
    ret
}

pub fn get_host_and_optional_port(u: &url::GURL) -> String {
    if u.has_port() {
        let mut ret = u.host().to_string();
        ret.push(':');
        ret.push_str(u.port());
        return ret;
    }
    u.host().to_string()
}

// Go: canonicalizeHost (the unexported one; snake_case would collide with
// the exported CanonicalizeHost). Returns "" for an empty or broken host.
fn do_canonicalize_host(host: &[u8], host_info: &mut url::CanonHostInfo) -> String {
    let raw_host_component = url::Component::new(0, host.len() as i32);
    // libc++ holds up to 22 bytes inline; upstream starts with that size to
    // avoid a malloc for short hosts.
    const CXX_MAX_STRING_BUFFER_SIZE_WITHOUT_MALLOC: usize = 22;
    let mut canon_host_output =
        url::CanonOutput::with_capacity(CXX_MAX_STRING_BUFFER_SIZE_WITHOUT_MALLOC);
    url::canonicalize_special_host_verbose(
        host,
        raw_host_component,
        &mut canon_host_output,
        host_info,
    );
    if host_info.out_host.is_nonempty() && host_info.family != url::HostFamily::Broken {
        return bytes_to_string(&canon_host_output);
    }
    String::new()
}

/// CanonicalizeHostSupportsBareIPV6 accepts an unbracketed IP literal.
pub fn canonicalize_host_supports_bare_ipv6(host: &[u8]) -> (String, url::CanonHostInfo) {
    if host.contains(&b':') {
        let mut host_or_ip = Vec::with_capacity(host.len() + 2);
        host_or_ip.push(b'[');
        host_or_ip.extend_from_slice(host);
        host_or_ip.push(b']');
        return canonicalize_host(&host_or_ip);
    }
    canonicalize_host(host)
}

/// Returns the canonical host, or "" if the host is empty or invalid.
pub fn canonicalize_host(host: &[u8]) -> (String, url::CanonHostInfo) {
    let mut host_info = url::CanonHostInfo::default();
    let canon_host = do_canonicalize_host(host, &mut host_info);
    (canon_host, host_info)
}

pub fn is_canonicalized_host_compliant(host: &[u8]) -> bool {
    if host.is_empty() || host.len() > 254 || host.len() == 254 && host[253] != b'.' {
        return false;
    }
    let mut in_component = false;
    let mut most_recent_component_started_alphanumeric = false;
    let mut label_size = 0;
    for &c in host {
        label_size += 1;
        if !in_component {
            most_recent_component_started_alphanumeric = is_host_char_alphanumeric(c);
            if !most_recent_component_started_alphanumeric && c != b'-' && c != b'_' {
                return false;
            }
            in_component = true;
        } else if c == b'.' {
            in_component = false;
            if label_size > 64 || label_size == 1 {
                return false;
            }
            label_size = 0;
        } else if !is_host_char_alphanumeric(c) && c != b'-' && c != b'_' {
            return false;
        }
    }
    if label_size > 63 {
        return false;
    }
    most_recent_component_started_alphanumeric
}

pub fn is_hostname_non_unique(hostname: &[u8]) -> bool {
    let bracketed;
    let mut host_or_ip = hostname;
    if hostname.contains(&b':') {
        let mut b = Vec::with_capacity(hostname.len() + 2);
        b.push(b'[');
        b.extend_from_slice(hostname);
        b.push(b']');
        bracketed = b;
        host_or_ip = &bracketed;
    }
    let (canonical_name, host_info) = canonicalize_host(host_or_ip);
    if canonical_name.is_empty() {
        return false;
    }
    if host_info.is_ip_address() {
        // AssignFromIPLiteral takes the original bytes, bounded by out_host.len.
        let mut end = host_info.out_host.end() as usize;
        if end > hostname.len() {
            end = hostname.len();
        }
        let Some(host_addr) =
            assign_from_ip_literal(&hostname[host_info.out_host.begin as usize..end])
        else {
            return false;
        };
        match host_info.family {
            url::HostFamily::IPv4 | url::HostFamily::IPv6 => {
                return !is_publicly_routable(&host_addr)
            }
            url::HostFamily::Neutral | url::HostFamily::Broken => return false,
        }
    }
    !host_has_registry_controlled_domain(canonical_name.as_bytes(), false, false)
        && !host_is_registry_identifier(&canonical_name, false)
}

/// Returns (username, password) as UTF-16.
pub fn get_identity_from_url(input_url: &url::GURL) -> (Vec<u16>, Vec<u16>) {
    let username = unescape_identity_string(input_url.username().as_bytes());
    let password = unescape_identity_string(input_url.password().as_bytes());
    (username, password)
}
