// Rust translation of internal/quiche/http2/spdy_alt_svc_wire_format_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_alt_svc_integer_limits() {
    for input in [
        "h2=\":65536\"",
        "h2=\":0\"",
        "h2=\":4\"; ma=4294967296",
        "h2=\":4\"; v=\"0\"",
        "h2=\":4\"; v=\"65536\"",
        "hq=\":4\"; quic=100000000",
        "hq=\":4\"; quic=01",
        "h2%=\":4\"",
        "h2%2=\":4\"",
        "h2%xx=\":4\"",
    ] {
        let (_, ok) = parse_alt_svc_header_field_value(input.as_bytes());
        assert!(!ok, "accepted {:?}", input);
    }
    const VALID: &str = "h2=\":65535\"; ma=4294967295; v=\"65535\",hq=\":443\"; quic=ffffffff";
    let (list, ok) = parse_alt_svc_header_field_value(VALID.as_bytes());
    assert!(
        ok && serialize_alt_svc_header_field_value(&list) == VALID.as_bytes(),
        "did not round trip {:?}",
        VALID
    );
}

#[test]
fn test_alt_svc_output_on_parse_error() {
    const PREFIX: &str = "h2=\":443\",hq=\":8443\"; quic=ff";
    for bad in [
        "=\"a:1\"",
        "h%",
        "h2=\"[::1\"",
        "h2=\":65536\"",
        "hq=\":8\"; quic=ffx",
        "h2=\":9\"; v=\"3,\"",
    ] {
        let (out, ok) = parse_alt_svc_header_field_value(format!("{},{}", PREFIX, bad).as_bytes());
        assert!(
            !ok && serialize_alt_svc_header_field_value(&out) == PREFIX.as_bytes(),
            "bad entry {:?}: got {:?}, {}",
            bad,
            out,
            ok
        );
    }
    let (got, ok) = parse_positive_integer16(b"65536");
    assert!(!ok && got == 65530, "addition overflow: {}, {}", got, ok);
    let (got, ok) = parse_positive_integer32(b"42949672960");
    assert!(
        !ok && got == 4294967290,
        "addition overflow: {}, {}",
        got,
        ok
    );
    let (got, ok) = parse_positive_integer16(b"99999");
    assert!(
        !ok && got == 9999,
        "multiplication overflow: {}, {}",
        got,
        ok
    );
    let (got, ok) = percent_decode(b"h%32%");
    assert!(!ok && got == b"h2", "percent escape: {:?}, {}", got, ok);
    let (got, _, ok) = parse_alt_authority(b"[::1");
    assert!(!ok && got == b"[::1", "missing bracket: {:?}, {}", got, ok);
    let (got, ok) = hex_decode_to_uint32(b"AF!");
    assert!(!ok && got == 0xaf, "bad hex: {}, {}", got, ok);
}
