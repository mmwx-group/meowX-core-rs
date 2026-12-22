// Rust translation of internal/quiche/common/structured_headers_test.go (naiveproxy-go e610e492).

use super::*;

fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn test_structured_field_byte_sequences() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"x=::", b"x=::"),
        (b"x=:aA:", b"x=:aA==:"),
        (b"x=:aA=:", b"x=:aA==:"),
        (b"x=:aA..:", b"x=:aA==:"),
        (b"x=:a  A:", b"x=:aA==:"),
        (b"x=:/+8=:", b"x=:/+8=:"),
        (b"x=:YWJjZA==:", b"x=:YWJjZA==:"),
        (b"x=:Y W J j ZA==:", b"x=:YWJjZA==:"),
        (b"x=:YWJjZGU=:", b"x=:YWJjZGU=:"),
        (b"x=:YWJjZGVm:", b"x=:YWJjZGVm:"),
    ];
    for &(input, want) in cases {
        let Some(dictionary) = parse_dictionary(input) else {
            panic!("failed to parse {:?}", show(input));
        };
        let got = serialize_dictionary(&dictionary);
        if got.as_deref() != Some(want) {
            panic!(
                "{:?}: got {:?}, want {:?}",
                show(input),
                got.as_deref().map(show),
                show(want)
            );
        }
    }
    let invalid_cases: &[&[u8]] = &[
        b"x=:a:",
        b"x=:aA===:",
        b"x=:aA=a:",
        b"x=:aA\x00=:",
        b"x=:YWJjZ:",
        b"x=:YWJj=AAA:",
    ];
    for &invalid in invalid_cases {
        if parse_dictionary(invalid).is_some() {
            panic!("accepted {:?}", show(invalid));
        }
    }
}

#[test]
fn test_base64_invalid_input_does_not_publish_length() {
    let mut dest = [0u8; 16];
    let inputs: &[&[u8]] = &[
        b"YWJj\x00GVm",
        b"YWJjZ\x00Vm",
        b"YWJjZG\x00m",
        b"YWJjZGV\x00",
        b"YWJjZA=",
        b"YWJjZGU..",
        b"YWJjZGVm=",
    ];
    for &input in inputs {
        // A failed decode reports no length at all (Go: n == 0 && !ok).
        if let Some(n) = base64_unescape_internal(input, &mut dest, &UN_BASE64) {
            panic!("{:?} returned n={}, ok=true", show(input), n);
        }
    }
}

#[test]
fn test_structured_field_byte_sequence_tail() {
    let mut bytes = [0u8; 256];
    for i in 0..bytes.len() {
        bytes[i] = i as u8;
    }
    for i in 0..=bytes.len() {
        let binary = ByteSequence(bytes[..i].to_vec());
        let encoded = base64_escape(&binary);
        if strict_base64_decode(&encoded).as_ref() != Some(&binary) {
            panic!("round trip of length {} failed", i);
        }
        let mut j = 0;
        while j < 5 && j <= encoded.len() {
            let mut input = encoded[..j].to_vec();
            input.extend_from_slice(b" \r\n\t ");
            input.extend_from_slice(&encoded[j..]);
            if strict_base64_decode(&input).is_some() {
                panic!("strict decoder accepted whitespace");
            }
            if base64_unescape(&input).as_ref() != Some(&binary) {
                panic!("length {} whitespace offset {}", i, j);
            }
            j += 1;
        }
    }
}

#[test]
fn test_structured_header_client_hints() {
    let mut members: List = vec![
        new_item_member("Chromium", vec![Parameter::new("v", "154")]),
        new_item_member("A\"B\\", vec![Parameter::new("v", "1")]),
    ];
    let want: &[u8] = b"\"Chromium\";v=\"154\", \"A\\\"B\\\\\";v=\"1\"";
    let got = serialize_list(&members);
    if got.as_deref() != Some(want) {
        panic!(
            "SerializeList = {:?}; want {:?}",
            got.as_deref().map(show),
            show(want)
        );
    }
    let got = serialize_item(&Item::from(false));
    if got.as_deref() != Some(&b"?0"[..]) {
        panic!("SerializeItem = {:?}", got.as_deref().map(show));
    }
    members[1].params[0].name = b"V".to_vec();
    if serialize_list(&members).is_some() {
        panic!("accepted uppercase parameter");
    }
    if serialize_item(&Item::from("X\n")).is_some() {
        panic!("accepted newline");
    }
}

#[test]
fn test_serialize_structured_decimal() {
    let cases: &[(f64, &[u8])] = &[
        (-0.0, b"0.0"),
        (0.0005, b"0.0"),
        (0.0015, b"0.002"),
        (-1.230, b"-1.23"),
        (999999999999.999, b"999999999999.999"),
    ];
    for &(value, want) in cases {
        let got = serialize_item(&Item::from(value));
        if got.as_deref() != Some(want) {
            panic!(
                "SerializeItem({}) = {:?}, want {:?}",
                value,
                got.as_deref().map(show),
                show(want)
            );
        }
    }
    for value in [
        f64::INFINITY,
        f64::NAN,
        TOO_LARGE_DECIMAL,
        -TOO_LARGE_DECIMAL,
    ] {
        if serialize_item(&Item::from(value)).is_some() {
            panic!("accepted {}", value);
        }
    }
}

#[test]
fn test_structured_header_dictionary_duplicate_keys() {
    let Some(members) = parse_dictionary(b"u=1, i;v=1;w;v=2, u=7") else {
        panic!("parse dictionary");
    };
    let got = serialize_dictionary(&members);
    if got.as_deref() != Some(&b"u=7, i;v=2;w"[..]) {
        panic!("SerializeDictionary = {:?}", got.as_deref().map(show));
    }
}
