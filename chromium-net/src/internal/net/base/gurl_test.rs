// Rust translation of naiveproxy-go e610e492 internal/net/base/gurl_test.go.
//
// TestURLReference is not translated: it compares 50,000+ inputs against an
// external C++ reference program named by CHROMIUM_URL_REFERENCE (and is
// skipped in Go without it).

use super::*;
use crate::internal::base;
use crate::internal::url;

#[test]
fn test_host_and_identity() {
    for (host, want) in [
        ("%6E%41ME.test", "name.test"),
        ("*A. b", "%2Aa.%20b"),
        ("bad%2fhost", ""),
        ("%25", ""),
        ("a\nb", ""),
        ("%0a", ""),
        ("%FF", ""),
        ("例子.测试", ""),
        ("%31%32%37.1", "127.0.0.1"),
    ] {
        let (got, _) = canonicalize_host(host.as_bytes());
        assert!(got == want, "{host:?} = {got:?}, want {want:?}");
    }
    let cases: [(&[u8], &[u8]); 6] = [
        (b"\n;,\":\"", b"%0A%3B%2C%22%3A%22"),
        ("foo+%2C/,=、".as_bytes(), "foo+%2C/,=、".as_bytes()),
        (b"a\xff;", b"a%FF%3B"),
        (b"%00", b"%00"),
        (b"a\x00%", b"a%00%25"),
        (b"a\x7f", b"a\x7f"),
    ];
    for (s, want) in cases {
        let escaped = escape_proxy_user_info(s);
        let spec = format!("https://{escaped}:{escaped}@proxy.test:8443/");
        let (a, b) = get_identity_from_url(&url::GURL::new(spec.as_bytes()));
        assert!(
            base::utf16_to_utf8(&a) == want && equal_utf16(&b, &a),
            "{:?}: {:?} {:?}",
            String::from_utf8_lossy(s),
            String::from_utf16_lossy(&a),
            String::from_utf16_lossy(&b)
        );
    }
}
