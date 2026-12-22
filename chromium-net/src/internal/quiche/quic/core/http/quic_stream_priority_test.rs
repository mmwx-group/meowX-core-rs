// Rust translation of internal/quiche/quic/core/http/quic_stream_priority_test.go (naiveproxy-go e610e492).

use super::super::{parse_priority_field_value, serialize_priority_field_value};
use crate::internal::quiche::common::{parse_dictionary, serialize_dictionary};
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::internal::reference::Comparison;

fn check(c: &mut Comparison, input: &[u8]) {
    c.op(b'P');
    c.input.string_field(input);
    let priority = parse_priority_field_value(input);
    c.output.bool(priority.is_some());
    if let Some(priority) = priority {
        c.output.string_field(&serialize_priority_field_value(priority));
        let serialized = serialize_dictionary(&parse_dictionary(input).unwrap());
        c.output.bool(serialized.is_some());
        if let Some(serialized) = serialized {
            c.output.string_field(&serialized);
        }
    }
}

#[test]
fn test_priority_reference() {
    let mut c = Comparison::default();
    let keys = ["u", "i", "*", "unused", "k_*.-", "v9", "*v", "i"];
    let values = [
        "",
        "=?1",
        "=?0",
        "=0",
        "=7",
        "=8",
        "=100",
        "=-3",
        "=3",
        "=-999999999999999",
        "=999999999999999.0",
        "=0.",
        "=00.01",
        "=-0.042",
        "=3.05",
        "=1.2222",
        "=1.234",
        "=:aA==:",
        "=:aA..:",
        "=:aA:",
        "=:aA=:",
        "=:aA. :",
        "=::",
        "=:a  A:",
        "=\"a\\\"\\\\b\"",
        "=()",
        "=(?1 1.2;foo=\"2\"   3;bar)",
        "=(1;abc;abc=3 );i",
        "=*",
        "=token/+./:9",
    ];
    let params = ["", "; i=1;u=2", ";  i;i=?0;u=1;i", ";abc=4", ";a=4;a=2", ";p=?0"];
    let cases: [&[u8]; 18] = [
        b"",
        b"   ",
        b"\t ",
        b"i\t",
        b" u=1\t, i=?0",
        b"u=3,i",
        b"u=6;foo=2,i;test",
        b"i(3)",
        b"i=?1;u;i=?0",
        b"u=5,u=?1",
        b"u=6,u=1",
        b"u=(7)",
        b"i=\"raw\x80\"",
        b"u=3,",
        b"u=0,i,i=(3)",
        b"i=\"",
        b"u=9;",
        b"u=2, i=0",
    ];
    for s in cases {
        check(&mut c, s);
    }
    let mut rng = Rand::new(89195);
    for i in 0..4000 {
        let mut members = Vec::new();
        for _ in 0..1 + rng.intn(5) {
            let key = keys[rng.intn(keys.len())];
            let mut value = values[rng.intn(values.len())].to_string();
            let param = params[rng.intn(params.len())];
            if i % 9 == 0 {
                const ALPHABET: &[u8] = b"aAZb012+/.= \t\n";
                let n = rng.intn(25);
                let seq: String = (0..n).map(|_| ALPHABET[rng.intn(ALPHABET.len())] as char).collect();
                value = format!("=:{seq}:");
            }
            members.push(format!("{key}{value}{param}"));
        }
        let mut b = members.join(", ").into_bytes();
        check(&mut c, &b);
        let index = rng.intn(b.len());
        b[index] = rng.intn(256) as u8;
        check(&mut c, &b);
    }
    c.check("QUICHE_HTTP3_REFERENCE", "3d440ff9c96596c925c7e7396025a2e85dbc51e5a78268128b0f41617b196b56");
}
