// Rust translation of internal/boringssl/crypto/bytestring/reference_test.go (naiveproxy-go e610e492).
//
// The Go test can also run the C++ side (testdata/reference.cc, built separately) and compare
// line by line. Here only the pinned SHA-256 of its output is checked.

use std::fmt::Write;

use sha2::{Digest, Sha256};

use super::*;
use crate::internal::boringssl::crypto::asn1;

// Go's math/rand, bit for bit. The file belongs to another package's tests, which are behind
// a different feature.
#[path = "../../../quiche/http2/decoder/go_math_rand.rs"]
mod go_math_rand;

struct Example {
    data: Vec<u8>,
    v: u64,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    let mut s = String::new();
    for b in data {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

fn cases() -> Vec<Example> {
    let mut all = Vec::new();
    let mut add = |data: Vec<u8>, v: u64| all.push(Example { data, v });
    #[rustfmt::skip]
    let hex_cases = [
        "", "00", "010100", "0101ff", "010101", "020100", "020180", "0201ff", "02020080", "0202007f", "0202ffff",
        "0202ff7f", "020900ffffffffffffffff", "020901ffffffffffffffff", "0209ffffffffffffffffff",
        "0400", "0500", "1f1e00", "1f1f00", "1f80810000", "bf81ffffff7f00", "bf828080800000", "9f00", "3000",
        "3003ff", "3003020100", "3004010100",
        "30800201010000", "308024800401aa0401bb00000000", "24800403aabbcc0401dd0000", "24800201000000",
        "24800401aa", "300524030401aa", "308100", "30820000", "3081ff", "3084ffffffff",
        "80021122", "a003020103", "a0030101ff", "a0050403112233", "a006040111040122", "020102020101020103",
        "0200010100", "0001aa", "000201", "000003010203", "80", "c080", "e08080", "eda080", "efb790", "efbfbe",
        "f09f9880", "f48fbfbf", "f4908080", "ffffffffffffffffff7f", "8180808080808080808000",
    ];
    for (i, s) in hex_cases.iter().enumerate() {
        add(unhex(s), i as u64);
    }
    #[rustfmt::skip]
    let text_cases = [
        "0", "09", "0.0", "1.39", "1.40", "2.999.0", "2.18446744073709551535", "2.18446744073709551536",
        "2.5.29.17", "3.0", "1.2.840.113549.1.1.1", "1.2.", "1.2.03", "18446744073709551615",
        "18446744073709551616", "000101000000Z", "491231235959Z", "500101000000Z", "991231235959-2359",
        "991231235959+2400", "00000101000000+0001", "99991231235959-0001", "20000229000000Z", "19000229000000Z",
        "20241231235960Z", "20240229235959-0230", "20231231235959Zx",
    ];
    for s in text_cases {
        add(s.as_bytes().to_vec(), 42);
    }
    #[rustfmt::skip]
    let values = [
        0, 1, 30, 31, 32, 127, 128, 255, 256, 2047, 2048, 0xd800, 0xdfff, 0xfdd0, 0xfffe, 0xffff, 65536, 0x10fffd,
        0x10ffff, 0x110000, i64::MAX as u64, 1 << 63, u64::MAX,
    ];
    for v in values {
        add(vec![0, 0, 0, 127], v);
    }
    for n in [126, 127, 128, 129, 254, 255, 256, 257, 65535, 65536] {
        add(vec![0x31; n], 31);
    }
    for d in [127, 128, 129] {
        let mut b = [0x30, 0x80].repeat(d);
        b.resize(d * 4, 0);
        add(b, 42);
    }
    for n in 0..=255u8 {
        add(vec![n], u64::from(n));
        add(vec![n, 1, n], u64::from(n));
    }
    let mut rng = go_math_rand::Rand::new(154);
    for i in 0..4096 {
        let mut b = vec![0u8; rng.intn(64)];
        rng.read(&mut b);
        match i % 4 {
            1 => b = [&[2, b.len() as u8], &b[..]].concat(),
            2 => b = [&[rng.intn(256) as u8, 0x81, b.len() as u8], &b[..]].concat(),
            3 => b = [&[b.len() as u8], &b[..]].concat(),
            _ => {}
        }
        add(b, rng.uint64());
    }
    all
}

fn trace(x: &Example) -> String {
    let (data, v) = (&x.data[..], x.v);
    let mut w = String::new();
    let input = CBS::new(data);

    // `41` is what the output holds if the function does not write it.
    macro_rules! scalar {
        ($t:ty, $f:ident) => {{
            let mut c = input;
            let mut u: $t = 41;
            let ok = c.$f(&mut u);
            write!(w, "{},{},{};", ok as i32, c.len(), u as u64).unwrap();
        }};
    }
    scalar!(u8, get_u8);
    scalar!(u16, get_u16);
    scalar!(u16, get_u16_le);
    scalar!(u32, get_u24);
    scalar!(u32, get_u32);
    scalar!(u32, get_u32_le);
    scalar!(u64, get_u48);
    scalar!(u64, get_u64);
    scalar!(u64, get_u64_le);
    scalar!(u8, get_last_u8);
    scalar!(u64, get_u64_decimal);
    scalar!(u64, get_asn1_oid_component);
    scalar!(u64, get_asn1_uint64);
    scalar!(i64, get_asn1_int64);
    scalar!(u32, get_utf8);
    scalar!(u32, get_latin1);
    scalar!(u32, get_ucs2_be);
    scalar!(u32, get_utf32_be);

    macro_rules! block {
        (|$c:ident, $out:ident| $f:expr) => {{
            let mut $c = input;
            let mut $out = CBS::default();
            let r = $f;
            write!(w, "{},{},{};", r as i32, $c.len(), hex($out.data())).unwrap();
        }};
    }
    block!(|c, out| c.get_u8_length_prefixed(&mut out));
    block!(|c, out| c.get_u16_length_prefixed(&mut out));
    block!(|c, out| c.get_u24_length_prefixed(&mut out));
    block!(|c, out| c.get_until_first(&mut out, 0));
    block!(|c, out| c.get_until_first_of(&mut out, "09.a"));
    block!(|c, out| c.get_until_first_not_of(&mut out, "09.a"));
    block!(|c, out| c.get_asn1(&mut out, Tag::INTEGER));
    block!(|c, out| c.get_asn1_element(&mut out, Tag::SEQUENCE));
    for ber in [false, true] {
        let mut tag = Tag(0);
        let mut hdr = 0usize;
        let (mut found, mut indefinite) = (false, false);
        block!(|c, out| if ber {
            c.get_any_ber_asn1_element(
                Some(&mut out),
                Some(&mut tag),
                Some(&mut hdr),
                Some(&mut found),
                &mut indefinite,
            )
        } else {
            c.get_any_asn1_element(Some(&mut out), Some(&mut tag), Some(&mut hdr))
        });
        write!(w, "{},{},{},{};", tag.0, hdr, found as i32, indefinite as i32).unwrap();
    }
    let mut storage = Vec::new();
    block!(|c, out| c.asn1_ber_to_der(&mut out, &mut storage));
    block!(|c, out| c.get_asn1_implicit_string(
        &mut out,
        &mut storage,
        Tag::CONTEXT_SPECIFIC,
        Tag::OCTET_STRING
    ));
    let mut present = false;
    block!(|c, out| c.get_optional_asn1_octet_string(
        &mut out,
        Some(&mut present),
        Tag::CONTEXT_SPECIFIC | Tag::CONSTRUCTED
    ));
    write!(w, "{};", present as i32).unwrap();
    let mut c = input;
    let mut val = false;
    let ok = c.get_asn1_bool(&mut val);
    write!(w, "{},{},{};", ok as i32, c.len(), val as i32).unwrap();
    let mut c = input;
    let mut u = 0u64;
    let ok = c.get_optional_asn1_uint64(&mut u, Tag::CONTEXT_SPECIFIC | Tag::CONSTRUCTED, 42);
    write!(w, "{},{},{};", ok as i32, c.len(), u).unwrap();
    let mut c = input;
    let mut val = false;
    let ok = c.get_optional_asn1_bool(&mut val, Tag::CONTEXT_SPECIFIC | Tag::CONSTRUCTED, true);
    write!(w, "{},{},{};", ok as i32, c.len(), val as i32).unwrap();
    write!(
        w,
        "{},{}{}{}{}{}{};",
        input.peek_any_asn1_tag().0,
        input.contains_zero_byte() as i32,
        input.is_valid_asn1_integer(None) as i32,
        input.is_unsigned_asn1_integer() as i32,
        input.is_valid_asn1_oid() as i32,
        input.is_valid_asn1_bit_string() as i32,
        input.asn1_bit_string_has_bit((v % 32) as u32) as i32,
    )
    .unwrap();
    for s in [input.asn1_oid_to_text(), input.asn1_relative_oid_to_text()] {
        write!(w, "{};", s.as_deref().unwrap_or("-")).unwrap();
    }
    for flags in 0..4 {
        let mut tm = asn1::TM::default();
        let mut epoch = 0i64;
        let ok = if flags & 2 != 0 {
            input.parse_generalized_time(Some(&mut tm), flags & 1 != 0)
        } else {
            input.parse_utc_time(Some(&mut tm), flags & 1 != 0)
        };
        if ok {
            asn1::tm_to_posix(&tm, &mut epoch);
        }
        write!(w, "{},{};", ok as i32, epoch).unwrap();
    }
    for mode in 0..10 {
        let (mut b, mut child, mut nested) = (CBB::default(), CBB::default(), CBB::default());
        if mode == 1 {
            b.init_fixed(vec![0; (v % 320) as usize]);
        } else {
            b.init(1);
        }
        let ok = match mode {
            0 | 1 => {
                let tag_number = Tag(v as u32) & Tag::TAG_NUMBER_MASK;
                b.add_u24_length_prefixed(&mut child)
                    && child.add_asn1(&mut nested, Tag::CONTEXT_SPECIFIC | tag_number)
                    && nested.add_bytes(data)
                    && child.add_asn1_int64(v as i64)
                    && child.add_asn1_uint64(v)
                    && b.add_asn1_bool(v & 1 != 0)
            }
            2 => b.add_asn1_oid_from_text(data),
            3 => b.add_asn1_relative_oid_from_text(data),
            4 => b.add_u8_length_prefixed(&mut child) && child.add_bytes(data),
            5 => b.add_bytes(data) && b.flush_asn1_set_of(),
            6 => b.add_utf8(v as u32) && b.add_ucs2_be(v as u32) && b.add_utf32_be(v as u32),
            7 => {
                b.add_asn1_oid_component(v)
                    && b.add_u16_le(v as u16)
                    && b.add_u32_le(v as u32)
                    && b.add_u64_le(v)
                    && b.add_u48(v & 0xffffffffffff)
                    && b.add_u24(v as u32 & 0xffffff)
            }
            8 => b.add_u24(v as u32),
            _ => b.add_utf8(v as u32),
        };
        let mut buf = Vec::new();
        let finished = b.finish(&mut buf);
        write!(w, "{},{},{};", ok as i32, finished as i32, hex(&buf)).unwrap();
    }
    let (mut b, mut child) = (CBB::default(), CBB::default());
    b.init(0);
    b.add_u16_length_prefixed(&mut child);
    child.add_bytes(data);
    b.discard_child();
    b.add_u16_length_prefixed(&mut child);
    let mut reserved = child.reserve(8).unwrap();
    for i in 0..8 {
        reserved[i] = (v >> (8 * i)) as u8;
    }
    drop(reserved);
    child.did_write(8);
    child.discard(3);
    child.add_zeros(3);
    child.add_latin1(v as u32);
    child.add_asn1_octet_string(data);
    let mut der = I2DOutput::Null;
    let n = b.finish_i2d(Some(&mut der));
    let der = match der {
        I2DOutput::Allocated(der) => der,
        _ => Vec::new(),
    };
    write!(w, "{},{};", n, hex(&der)).unwrap();
    w
}

#[test]
fn test_boringssl() {
    let examples = cases();
    let mut digest = Sha256::new();
    for x in &examples {
        digest.update(trace(x));
        digest.update(b"\n");
    }
    assert_eq!(
        hex(&digest.finalize()),
        "f55f9b30582edd9a501f4cbd5d2f3edd02bace2c43a2576d70202ef6dabb2149",
        "different from pinned BoringSSL trace ({} inputs)",
        examples.len()
    );
}
