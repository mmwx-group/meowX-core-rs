// Rust-only file: the decoder is a crate in this port, so its contract with
// CertDecompressFunc is checked here.

use std::rc::Rc;

use super::*;
use crate::internal::boringssl::ssl as bssl;

/// One uncompressed meta-block and an empty last one.
fn stored(input: &[u8]) -> Vec<u8> {
    // WBITS = 16, then ISLAST = 0, MNIBBLES = 4, MLEN - 1, ISUNCOMPRESSED = 1.
    let head = ((input.len() as u32 - 1) << 4) | 1 << 20;
    let mut out = head.to_le_bytes()[..3].to_vec();
    out.extend(input);
    out.push(3);
    out
}

#[test]
fn test_decompress_brotli_cert() {
    let data: Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
    let compressed = stored(&data);
    assert_eq!(decompress_brotli_cert(data.len(), &compressed).as_deref(), Some(&data[..]));
    // Neither too short nor too long.
    assert_eq!(decompress_brotli_cert(data.len() - 1, &compressed), None);
    assert_eq!(decompress_brotli_cert(data.len() + 1, &compressed), None);
    for cut in [0, 1, 3, 4, compressed.len() - 1] {
        assert_eq!(decompress_brotli_cert(data.len(), &compressed[..cut]), None, "cut {cut}");
    }
    // BrotliDecoderDecompress does not look at what follows the stream.
    let trailing = [&compressed[..], &[0xff; 9]].concat();
    assert_eq!(decompress_brotli_cert(data.len(), &trailing).as_deref(), Some(&data[..]));
}

/// Go: ssl_client_session_cache_test.go.
#[test]
fn test_configure_certificate_compression_preserves_other_algorithms() {
    let other = bssl::CertCompression { id: 99, decompress: None };
    let mut cfg = bssl::Context::default();
    cfg.cert_compression.push(other);
    configure_certificate_compression(&mut cfg);
    configure_certificate_compression(&mut cfg);
    let ids: Vec<u16> = cfg.cert_compression.iter().map(|alg| alg.id).collect();
    assert_eq!(ids, [99, bssl::CERT_COMPRESSION_BROTLI], "certificate compression algorithm replaced or duplicated");
    assert!(cfg.cert_compression[1].decompress.as_ref().is_some_and(|f| Rc::strong_count(f) == 1));
}
