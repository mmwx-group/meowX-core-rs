// Rust translation of naiveproxy-go internal/boringssl/pki/der/parser_test.go at e610e492.

use std::fmt::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};

use sha2::{Digest, Sha256};

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

fn test_inputs() -> Vec<Input> {
    let mut data: Vec<Input> = Vec::new();
    let literals: [&'static [u8]; 26] = [
        b"", b"491231235959Z", b"500101000000Z", b"000229235960Z", b"010229000000Z", b"19000229000000Z",
        b"20000229000000Z", b"20000101000000+0000", b"20500101000000Z", b"20240229235960Z", b"20240229235961Z",
        b"99991231235959Z", b"00000101000000Z", b"20240431000000Z", b"20231301000000Z", b"20230800000000Z",
        b"20241231240000Z", b"20241231236000Z", b"20240101000000ZX", b"2024010Z100000Z", b"\x00\x41\x00\xff",
        b"\x00\x01\xf6\x00", b"\x00\x00\xff\xff", b"\xd8\x00", b"\xff\xff", b"\x00\xff\xff\xff\xff\xff\xff\xff\xff",
    ];
    data.extend(literals.map(Input::from));
    for i in 0..=255u8 {
        data.push(vec![i].into());
        data.push(vec![i, 1, 0x80, 2, 1, 0xff].into());
        data.push(vec![3, 2, i, 0x80].into());
    }
    let mut rng = Rand::new(8037);
    for i in 0..2048 {
        let mut b = vec![0; rng.intn(48)];
        rng.read(&mut b);
        if i % 2 == 0 {
            b.splice(0..0, [2, b.len() as u8]);
        }
        data.push(b.into());
    }
    data
}

fn hex(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn parse_trace(data: &Input) -> String {
    let mut w = String::new();
    let mut b = false;
    let ok = parse_bool(data, &mut b);
    write!(w, "{}{}", ok as u8, b as u8).unwrap();
    let ok = parse_bool_relaxed(data, &mut b);
    write!(w, "{}{}", ok as u8, b as u8).unwrap();
    let ok = is_valid_integer(data, &mut b);
    write!(w, "{}{};", ok as u8, b as u8).unwrap();
    let (mut u, mut v) = (37u64, 39u8);
    let ok = parse_uint64(data, &mut u);
    write!(w, "{},{u};", ok as u8).unwrap();
    let ok = parse_uint8(data, &mut v);
    write!(w, "{},{v};", ok as u8).unwrap();
    let bits = parse_bit_string(data);
    write!(w, "{}", bits.is_some() as u8).unwrap();
    if let Some(bits) = bits {
        write!(w, "{}", bits.unused_bits()).unwrap();
        for i in 0..17 {
            write!(w, "{}", bits.asserts_bit(i) as u8).unwrap();
        }
    }
    w.push(';');
    for parse in [parse_utc_time, parse_generalized_time] {
        let mut t = GeneralizedTime::default();
        let ok = parse(data, &mut t);
        write!(
            w,
            "{},{},{},{},{},{},{},{};",
            ok as u8, t.year, t.month, t.day, t.hours, t.minutes, t.seconds, t.in_utc_time_range() as u8
        )
        .unwrap();
    }
    for parse in [
        parse_ia5_string,
        parse_visible_string,
        parse_printable_string,
        parse_teletex_string_as_latin1,
        parse_universal_string,
        parse_bmp_string,
    ] {
        let mut s = b"?".to_vec();
        let ok = parse(data, &mut s);
        write!(w, "{}{};", ok as u8, hex(&s)).unwrap();
    }
    for i in 0..5 {
        let mut p = Parser::new(data);
        let mut out = Input::default();
        let mut tag = bs::Tag::default();
        let mut present = false;
        let ok = match i {
            0 => p.peek_tag_and_value(&mut tag, &mut out),
            1 => p.read_tag(bs::Tag::INTEGER, &mut out),
            2 => p.read_optional_tag(bs::Tag::INTEGER, &mut out, &mut present),
            3 => p.read_raw_tlv(&mut out),
            _ => p.read_tag_and_value(&mut tag, &mut out),
        };
        write!(w, "{}{},{},{},{};", ok as u8, present as u8, tag.0, p.remaining_bytes().len(), hex(&out)).unwrap();
        let advanced = p.advance();
        write!(w, "{},{};", advanced as u8, p.remaining_bytes().len()).unwrap();
    }
    w
}

// The BORINGSSL_DER_REFERENCE branch of the Go test (an external C++ program) is not translated;
// the pinned digest below is the one that program agreed with.
#[test]
fn test_der_reference() {
    let mut hash = Sha256::new();
    for b in test_inputs() {
        hash.update(parse_trace(&b));
        hash.update(b"\n");
    }
    assert_eq!(
        hex(&hash.finalize()),
        "ab4517675fcc2659b48344043a640ccef6ab36bc43d8d981d007d05072e270f4",
        "different from pinned BoringSSL DER trace"
    );
}

#[test]
fn test_parser_sequence() {
    let (mut b, mut c) = (bs::CBB::default(), bs::CBB::default());
    b.init(16);
    b.add_asn1(&mut c, bs::Tag::SEQUENCE);
    c.add_asn1_uint64(128);
    c.add_asn1_uint64(300);
    c.add_asn1_element(bs::Tag::BIT_STRING, &[7, 128]);
    c.add_asn1_element(bs::Tag::GENERALIZED_TIME, b"20241231235960Z");
    c.add_asn1_element(bs::Tag::NULL, &[]);
    assert!(b.flush(), "sequence");
    let mut parser = Parser::new(&Input::copy_from_slice(&b.data()));
    let mut seq = Parser::default();
    assert!(
        !parser.read_constructed(bs::Tag::BOOLEAN, &mut seq) && parser.read_sequence(&mut seq) && !parser.has_more(),
        "bad sequence"
    );
    let (mut small, mut num, mut present) = (0u8, 0u64, false);
    assert!(
        seq.skip_optional_tag(bs::Tag::BOOLEAN, &mut present)
            && !present
            && seq.read_uint8(&mut small)
            && small == 128
            && seq.read_uint64(&mut num)
            && num == 300,
        "wrong integer"
    );
    let v = seq.read_bit_string().expect("bits");
    assert!(v.bytes().front() == 128 && v.asserts_bit(0) && !v.asserts_bit(1), "bits");
    let mut g = GeneralizedTime::default();
    assert!(
        seq.read_generalized_time(&mut g) && g.seconds == 60 && seq.skip_tag(bs::Tag::NULL) && !seq.has_more(),
        "date or end"
    );
}

#[test]
fn test_order() {
    let (a, b) = (Input::from(vec![1, 2, 3]), Input::from(vec![1, 2, 4]));
    assert!(
        a.less(&b)
            && !b.less(&a)
            && a.not_equal(&b.first(2))
            && a.subspan(1, 2).equal(&a.last(2))
            && a.first(2).less(&a),
        "input order"
    );
    let time = |year, month, day, hours, minutes, seconds| GeneralizedTime { year, month, day, hours, minutes, seconds };
    let mut prev = time(2024, 1, 1, 0, 0, 0);
    for next in [
        time(2024, 1, 1, 0, 0, 1),
        time(2024, 1, 1, 0, 1, 0),
        time(2024, 1, 1, 1, 0, 0),
        time(2024, 1, 2, 0, 0, 0),
        time(2024, 2, 1, 0, 0, 0),
        time(2025, 1, 1, 0, 0, 0),
    ] {
        assert!(prev.less_equal(&next) && next.greater(&prev) && next.greater_equal(&next), "date order");
        prev = next;
    }
}

#[test]
fn test_input_bounds() {
    // Span::first and Span::subspan check the input length even when the
    // backing allocation also contains the following element. (The Go test's
    // spare-capacity check has no Rust counterpart.)
    let input = Input::from(vec![1, 2, 3, 4]).first(2);
    let cases: [(&str, fn(&Input) -> Input); 4] = [
        ("first", |i| i.first(3)),
        ("offset", |i| i.subspan(3, 0)),
        ("length", |i| i.subspan(1, 2)),
        ("last", |i| i.last(3)),
    ];
    assert!(input.subspan(2, 0).empty());
    for (name, view) in cases {
        assert!(catch_unwind(AssertUnwindSafe(|| view(&input))).is_err(), "{name}: out-of-range view accepted");
    }
}
