// Rust translation of naiveproxy-go e610e492 internal/net/base/registry_controlled_domain_test.go.

use super::*;

#[test]
fn test_permissive_registry() {
    // (host, unknown, private, registry, present, has_domain)
    for tc in [
        ("", false, false, "", false, false),
        ("....", false, false, "", true, false),
        ("bad%zz.COM", false, false, "COM", true, true),
        (
            "bad%zz.city.kawasaki.jp",
            false,
            false,
            "kawasaki.jp",
            true,
            true,
        ),
        (
            "bad%zz.a.kawasaki.jp",
            false,
            false,
            "a.kawasaki.jp",
            true,
            true,
        ),
        ("bad%zz.a.blogspot.com", false, false, "com", true, true),
        (
            "bad%zz.a.blogspot.com",
            false,
            true,
            "blogspot.com",
            true,
            true,
        ),
        ("bad%zz.a.unknown", true, false, "unknown", true, true),
        ("bad%zz.a.unknown", false, false, "", true, false),
        ("bad%zz.%2eORG", false, false, "ORG", true, true),
        ("%EF%2E%FF%FE.er", false, false, "", true, false),
        ("%EF%2E%FF%FE.test.er", false, false, "test.er", true, true),
        ("host%2ECoM", false, false, "CoM", true, true),
        // The Naive build does not convert Unicode labels to Punycode.
        ("host。CoM", false, false, "", true, false),
        ("bad%zz.a.公司.cn", false, false, "cn", true, true),
        (
            "bad%zz.a.xn--55qx5d.cn",
            false,
            false,
            "xn--55qx5d.cn",
            true,
            true,
        ),
        ("%ff.test.co.uk.", false, false, "co.uk.", true, true),
        ("127.0.0.1", true, false, "1", true, false),
        ("[::1]", true, false, "", true, false),
    ] {
        let (host, unknown, private, want_registry, want_present, has_domain) = tc;
        let result = do_permissive_get_host_registry(host.as_bytes(), unknown, private);
        let present = result.is_some();
        let registry = result.unwrap_or_default();
        assert!(
            registry == want_registry.as_bytes() && present == want_present,
            "permissive registry for {host:?} = {:?}, {present}",
            String::from_utf8_lossy(registry)
        );
        assert!(
            host_has_registry_controlled_domain(host.as_bytes(), unknown, private) == has_domain,
            "wrong domain status for {tc:?}"
        );
    }
}
