// Rust translation of naiveproxy-go e610e492 internal/net/base/url_util_test.go.

use super::*;

#[test]
fn test_canonicalize_ip() {
    for (input, want) in [
        ("00100.0.0.1", "64.0.0.1"),
        ("192.0.2.1.", "192.0.2.1"),
        ("x.12", ""),
        ("1.2.3.4.5", ""),
        ("0xffffffff", "255.255.255.255"),
        ("0x100000000", ""),
        ("0009", ""),
        ("0x", "0.0.0.0"),
        ("::1", "[::1]"),
        ("::", "[::]"),
        ("0:0:2:0:0:0:0:4", "[0:0:2::4]"),
        ("::ffff:192.0.2.1", "[::ffff:c000:201]"),
        ("1:2:3:4:5:6:7:8", "[1:2:3:4:5:6:7:8]"),
        ("1:2:3:4:5:6:7:8::", ""),
        ("::::", ""),
        ("::abcde", ""),
        ("::ffff:1.2", ""),
        ("name.TEST", "name.test"),
    ] {
        let (got, _) = canonicalize_host_supports_bare_ipv6(input.as_bytes());
        assert!(got == want, "{input:?} = {got:?}, want {want:?}");
    }
}

#[test]
fn test_registry() {
    for (name, want) in [
        ("host.co.uk", "co.uk"),
        ("host.unknown", "unknown"),
        ("city.kawasaki.jp", "kawasaki.jp"),
        ("proxy.a.kawasaki.jp", "a.kawasaki.jp"),
        ("co.uk", ""),
        ("example.org.", "org."),
        ("..example.com", "com"),
        ("a.blogspot.com", "com"),
        ("www.ck", "ck"),
        ("name", ""),
        ("...", ""),
    ] {
        let got = get_canonical_host_registry(name, true, false);
        assert!(got == Some(want), "{name:?} = {got:?} want {want:?}, true");
    }
    let got = get_canonical_host_registry("a.blogspot.com", false, true);
    assert!(got == Some("blogspot.com"), "{got:?}");
    assert!(
        get_canonical_host_registry("", false, true).is_none(),
        "the empty host should have no registry result"
    );
}
