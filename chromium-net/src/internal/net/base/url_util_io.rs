// Rust translation of naiveproxy-go e610e492 internal/net/base/url_util_io.go (no upstream C++ file).
// Adapt raw proxy credentials to the URL accepted by NaiveConfig.

use super::*;
use crate::internal::url;

/// ProxyURI joins the single proxy's authority and raw credentials before
/// NaiveConfig tokenizes its comma-separated proxy list.
pub fn proxy_uri(scheme: &str, address: &HostPortPair, username: &[u8], password: &[u8]) -> String {
    let mut uri = String::from(scheme);
    uri.push_str("://");
    if !username.is_empty() || !password.is_empty() {
        uri.push_str(&escape_proxy_user_info(username));
        uri.push(':');
        uri.push_str(&escape_proxy_user_info(password));
        uri.push('@');
    }
    uri.push_str(&address.to_string());
    uri
}

/// EscapeProxyUserInfo adapts the separate raw Config fields to URL user info for
/// GetIdentityFromURL, including commas escaped by the proxy list.
/// The result is ASCII.
pub fn escape_proxy_user_info(s: &[u8]) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    for &c in s {
        if is_host_char_alphanumeric(c) || c.is_ascii_uppercase() || b"$&+-._~".contains(&c) {
            out.push(c);
        } else {
            url::append_escaped_char(&mut out, c);
        }
    }
    bytes_to_string(&out)
}
