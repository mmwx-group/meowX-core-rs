// Rust translation of internal/quiche/http2/decoder/http2_constants_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_invalid_http2_header_set() {
    let headers = get_invalid_http2_header_set();
    for name in [
        "Connection",
        "HOST",
        "keep-alive",
        "pROxy-connection",
        "Transfer-Encoding",
        "",
    ] {
        assert!(
            headers.contains(name.as_bytes()),
            "missing invalid header {:?}",
            name
        );
    }
    for name in [
        "upgrade",
        ":status",
        "te",
        "transfer-encoding ",
        "\u{212A}eep-alive",
    ] {
        assert!(
            !headers.contains(name.as_bytes()),
            "unexpected invalid header {:?}",
            name
        );
    }
}
