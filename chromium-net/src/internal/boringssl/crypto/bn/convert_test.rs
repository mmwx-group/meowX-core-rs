// Rust translation of internal/boringssl/crypto/bn/convert_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;

// new_int is Go's big.NewInt.
fn new_int(value: i64) -> BigNum {
    let mut n = BigNum::new();
    assert!(bn_set_u64(&mut n, value.unsigned_abs()));
    bn_set_negative(&mut n, value < 0);
    n
}

#[test]
fn test_to_bin_padded() {
    for (value, size, want) in [
        (0, 0, &[][..]),
        (0, 0, &[0, 0]),
        (128, 1, &[0x80]),
        (-257, 2, &[0, 1, 1]),
        (0x12345678, 4, &[0, 0x12, 0x34, 0x56, 0x78]),
    ] {
        let n = new_int(value);
        let mut buf = vec![0xff; want.len()];
        assert!(
            num_bytes(&n) == size && to_bin_padded(&mut buf, &n) && buf == want,
            "value {value}: width {}, output {buf:x?}",
            num_bytes(&n)
        );
    }
    let mut buf = vec![0xa5, 0xa5];
    assert!(
        !to_bin_padded(&mut buf, &new_int(65536)) && buf == [0xa5, 0xa5],
        "undersized output was modified"
    );
    let mut b = bs::CBB::default();
    assert!(
        b.init_fixed(buf)
            && !to_cbb_padded(&mut b, 2, &new_int(65536))
            && b.len() == 2
            && *b.data() == [0xa5, 0xa5],
        "CBB must claim space before checking the integer width"
    );
}

#[test]
fn test_marshal_asn1() {
    for (value, want) in [
        (0, &[2, 1, 0][..]),
        (127, &[2, 1, 127]),
        (128, &[2, 2, 0, 128]),
        (256, &[2, 2, 1, 0]),
        (65535, &[2, 3, 0, 255, 255]),
    ] {
        let mut b = bs::CBB::default();
        assert!(
            b.init(0) && marshal_asn1(&mut b, &new_int(value)) && *b.data() == *want,
            "encoding {value}"
        );
        let data = b.data();
        let mut c = bs::CBS::new(&data);
        let mut n = BigNum::new();
        let mut got = 0;
        assert!(
            parse_asn1_unsigned(&mut c, &mut n)
                && c.len() == 0
                && bn_get_u64(&n, &mut got)
                && got == value as u64,
            "decoding {value}"
        );
    }
    let mut b = bs::CBB::default();
    assert!(
        b.init(0) && !marshal_asn1(&mut b, &new_int(-1)) && b.len() == 0,
        "negative ASN.1 integer"
    );
}
