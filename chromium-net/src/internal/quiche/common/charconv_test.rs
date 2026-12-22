// Rust translation of internal/quiche/common/charconv_test.go (naiveproxy-go e610e492).

use sha2::{Digest, Sha256};

use super::*;
use crate::internal::quiche::internal::reference::hex;

#[test]
fn test_structured_decimal_abseil() {
    // SHA-256 over the little-endian double bit patterns from
    // absl::SimpleAtod in v154.0.8037.49-5 for the inputs below.
    const DIGEST: &str = "576a0e81cfbf691f47090df63c1f7e988e105bc42bd4f3b969fc1434706ba99c";
    let mut hash = Sha256::new();
    let (mut zeros, mut fast, mut slow) = (0, 0, 0);
    for i in 0u64..8192 {
        let mut whole = i * 761605181 % 1000000000000;
        if i < 1024 {
            whole = 0;
        } else if i < 2048 {
            whole = 999999999999;
        }
        for (digits, power) in [1u64, 10, 100, 1000].into_iter().enumerate() {
            let mut text = format!("{}.", whole);
            if digits != 0 {
                text += &format!("{:0width$}", i % power, width = digits);
            }
            let text = text.as_bytes();
            let mut p = StructuredHeaderParser::new(text);
            let number = p.read_number();
            let want = (whole * power + i % power) as f64 / power as f64;
            let (got, ok) = match number {
                Some(Item::Decimal(got)) => (got, true),
                _ => (0.0, false),
            };
            if !ok || !p.finish_parsing() || got.to_bits() != want.to_bits() {
                panic!(
                    "input {:?} got {},{} want {}",
                    String::from_utf8_lossy(text),
                    got,
                    ok,
                    want
                );
            }
            let encoded = got.to_bits().to_le_bytes();
            hash.update(encoded);
            let decimal = parse_float(text);
            let (mantissa, mut exponent) = (whole * power + i % power, -(digits as i32));
            if mantissa == 0 {
                exponent = 0;
            }
            if decimal
                != (ParsedFloat {
                    mantissa,
                    exponent,
                    end: text.len(),
                })
            {
                panic!(
                    "ParseFloat({:?}) = {:?}",
                    String::from_utf8_lossy(text),
                    decimal
                );
            }
            let mut v = 1.0;
            if handle_edge_case(decimal, &mut v) {
                if mantissa != 0 || v.to_bits() != 0 {
                    panic!(
                        "HandleEdgeCase({:?}) = {}",
                        String::from_utf8_lossy(text),
                        v
                    );
                }
                zeros += 1;
                continue;
            }
            if eisel_lemire(decimal, &mut v) {
                if v != want {
                    panic!(
                        "EiselLemire({:?}) = {}, want {}",
                        String::from_utf8_lossy(text),
                        v,
                        want
                    );
                }
                fast += 1;
            } else {
                slow += 1;
            }
            let v = encode_result(calculate_from_parsed_decimal(decimal));
            if v != want {
                panic!(
                    "fallback input {:?} got {} want {}",
                    String::from_utf8_lossy(text),
                    v,
                    want
                );
            }
        }
    }
    // Branch counts from HandleEdgeCase<double> and EiselLemire<double>
    // on the same corpus in the pinned Abseil charconv.cc.
    if zeros != 1140 || fast != 29711 || slow != 1917 {
        panic!("zero={} fast={} fallback={}", zeros, fast, slow);
    }
    let got = hex(&hash.finalize());
    if got != DIGEST {
        panic!("absl::SimpleAtod digest: {}, want {}", got, DIGEST);
    }
}

#[test]
fn test_structured_decimal_limits() {
    let invalid_cases: &[&[u8]] = &[
        b"n=.1",
        b"n=0.0001",
        b"n=1000000000000.0",
        b"n=1.2.3",
        b"n=2.e3",
    ];
    for &invalid in invalid_cases {
        if parse_dictionary(invalid).is_some() {
            panic!("accepted {:?}", String::from_utf8_lossy(invalid));
        }
    }
    let mut p = StructuredHeaderParser::new(b"-000.000");
    match p.read_number() {
        Some(Item::Decimal(v)) if v == 0.0 && v.is_sign_negative() => {}
        other => panic!("negative zero {:?}", other),
    }
}

#[test]
fn test_simple_atod_outside_structured_range() {
    let cases: &[&[u8]] = &[
        b"0.0001",
        b"0.0000000001",
        b"1.0000",
        b"1000000000000.000",
        b"9999999999999999999",
    ];
    for &text in cases {
        let mut v = 1.0;
        if simple_atod(text, &mut v) || v != 0.0 {
            panic!(
                "out-of-range {:?} yielded {}",
                String::from_utf8_lossy(text),
                v
            );
        }
    }
}
