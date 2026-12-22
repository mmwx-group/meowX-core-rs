// Rust translation of naiveproxy-go e610e492 internal/net/base/ip_address_test.go.

use super::*;

#[test]
fn test_mapped_ipv4_routing() {
    for (literal, mapped, public) in [
        ("::ffff:8.8.8.8", true, true),
        ("::ffff:100.63.255.255", true, true),
        ("::ffff:100.64.0.0", true, false),
        ("::ffff:100.127.255.255", true, false),
        ("::ffff:100.128.0.0", true, true),
        ("::ffff:127.0.0.1", true, false),
        ("::ffff:192.0.2.1", true, false),
        ("::8.8.8.8", false, false),
        ("::ffff:0:8.8.8.8", false, false),
        ("2001:db8::1", false, true),
        ("8.8.8.8", false, true),
    ] {
        let ip = assign_from_ip_literal(literal.as_bytes());
        let ok = ip.is_some();
        let ip = ip.unwrap_or_default();
        assert!(
            ok && is_ipv4_mapped_ipv6(&ip) == mapped && is_publicly_routable(&ip) == public,
            "{literal}: {ip:x?}"
        );
        if ok && mapped {
            let want = assign_from_ip_literal(
                literal
                    .strip_prefix("::ffff:")
                    .unwrap_or(literal)
                    .as_bytes(),
            );
            assert!(
                want.as_deref() == Some(convert_ipv4_mapped_ipv6_to_ipv4(&ip)),
                "wrong IPv4 portion for {literal}"
            );
        }
    }
}
