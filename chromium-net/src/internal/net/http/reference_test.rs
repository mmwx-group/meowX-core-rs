// Rust translation of naiveproxy-go e610e492 internal/net/http/reference_test.go.
//
// Go feeds the inputs to a C++ reference program named by
// CHROMIUM_HTTP_REFERENCE and skips the test without it. The external program
// is not run here. Instead the inputs and their projection are compared with
// the SHA-256 of what the Go baseline produces for them, so the test always
// runs.

use sha2::{Digest, Sha256};

use super::*;
use crate::internal::base;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

/// The number of strings and the SHA-256 of a list of strings, each with the
/// length prefix with which Go exchanges them with the reference program.
pub(super) struct FieldHash {
    fields: usize,
    hash: Sha256,
}

impl FieldHash {
    pub(super) fn new() -> FieldHash {
        FieldHash {
            fields: 0,
            hash: Sha256::new(),
        }
    }

    pub(super) fn write(&mut self, field: impl AsRef<[u8]>) {
        let field = field.as_ref();
        self.fields += 1;
        self.hash.update((field.len() as u32).to_le_bytes());
        self.hash.update(field);
    }

    pub(super) fn sum(self) -> (usize, String) {
        let digest = self.hash.finalize();
        let hex = digest.iter().map(|b| format!("{b:02x}")).collect();
        (self.fields, hex)
    }
}

/// Go: peer.Compare. The wanted values are those of the Go baseline.
pub(super) fn compare(
    inputs: &[Vec<u8>],
    project: impl Fn(&[u8]) -> Vec<Vec<u8>>,
    want_inputs: (usize, &str),
    want_outputs: (usize, &str),
) {
    let mut input_hash = FieldHash::new();
    let mut output_hash = FieldHash::new();
    for input in inputs {
        input_hash.write(input);
        for field in project(input) {
            output_hash.write(field);
        }
    }
    let (n, sum) = input_hash.sum();
    assert_eq!(
        (n, sum.as_str()),
        want_inputs,
        "the inputs differ from the Go test"
    );
    let (n, sum) = output_hash.sum();
    assert_eq!(
        (n, sum.as_str()),
        want_outputs,
        "the results differ from the Go baseline"
    );
}

pub(super) fn bit(v: bool) -> Vec<u8> {
    if v {
        b"1".to_vec()
    } else {
        b"0".to_vec()
    }
}

pub(super) fn itoa(v: impl ToString) -> Vec<u8> {
    v.to_string().into_bytes()
}

// Go's functions return -1 where these return None.
fn offset(v: Option<usize>) -> Vec<u8> {
    match v {
        Some(v) => itoa(v),
        None => b"-1".to_vec(),
    }
}

fn project_headers(s: &[u8]) -> Vec<Vec<u8>> {
    let mut req = RequestHeaders::new();
    req.add_headers_from_string(s);
    let a = tokenize_challenge(s);
    let raw = assemble_raw_headers(s);
    let h = parse_raw_headers(&raw);
    let mut length = b"-".to_vec();
    if let Some(n) = h.get_content_length() {
        length = itoa(n);
    }
    let mut lines = Vec::new();
    let mut iter = 0;
    while let Some((name, value)) = h.enumerate_header_lines(&mut iter) {
        base::str_append(&mut lines, &[name, b":", value, b"\x00"]);
    }
    let mut realm = String::new();
    let mut result = vec![
        base::base64_encode(s).into_bytes(),
        req.to_string(),
        a.scheme.clone(),
        a.base64_param().to_vec(),
        bit(parse_realm(&a, &mut realm)),
        offset(locate_start_of_status_line(s)),
        offset(locate_end_of_headers(s, 0)),
        raw,
        h.status_line().to_vec(),
        itoa(h.status_code),
        length,
        bit(h.is_keep_alive()),
        bit(h.is_chunk_encoded()),
        lines,
    ];
    for k in [
        "content-length",
        "content-disposition",
        "location",
        "proxy-authenticate",
        "x",
        "content-encoding",
        "padding-type-reply",
    ] {
        let mut values = Vec::new();
        for v in h.header_values_for_test(k) {
            base::str_append(&mut values, &[v, b"\x00"]);
        }
        result.push(values);
        result.push(bit(headers_contain_multiple_copies_of_field(&h, k)));
    }
    result.push(
        h.get_normalized_header("padding-type-reply")
            .unwrap_or_else(|| b"MISSING".to_vec()),
    );
    result
}

fn picks<'a>(r: &mut Rand, list: &[&'a [u8]]) -> &'a [u8] {
    list[r.intn(list.len())]
}

fn noise(r: &mut Rand) -> Vec<u8> {
    let chars = b"a9A:+'/,\"=\x00\r\n\\\\ \t \x0b\xfc\x7f\t\t";
    let mut b = vec![0; r.intn(19)];
    for b in &mut b {
        *b = chars[r.intn(chars.len())];
    }
    b
}

#[test]
fn test_http_reference() {
    let first: [&[u8]; 8] = [
        b"",
        b"HTTP/0.9",
        b"HTTP/9.12 123456789012345678901234567890",
        b"basic",
        b"Basic realm=\"x\"",
        b" ntlm =",
        b"HTTP/2.0 200\r\nx:\n b\nx: d,e\r\n\r\n",
        b"HTtp/1.0 200\tOK\nContent-Length: -0\r\n\n",
    ];
    let mut cases: Vec<Vec<u8>> = first.iter().map(|case| case.to_vec()).collect();
    for i in 0..=255u8 {
        let b = &[i][..];
        cases.push([b"X", b, b"a: a\r\n"].concat());
        cases.push([b"HTTP/1.1 200\r\nX:", b, b"d , \"a,b\"\r\n\r\n"].concat());
        cases.push([b"Basic x=", b, b", z=y"].concat());
    }
    let r = &mut Rand::new(123);
    for i in 0..25000 {
        let mut b = Vec::new();
        if i % 4 == 0 {
            let x = noise(r);
            b.extend_from_slice(picks(r, &[b"Basic ", b"NTLM\t", b"  ", &x]));
            for _ in 0..r.intn(6) {
                let x = noise(r);
                b.extend_from_slice(picks(r, &[b"realm=", &x, b"", b"a="]));
                b.extend_from_slice(&noise(r));
                b.push(b',');
            }
        } else {
            let x = noise(r);
            b.extend_from_slice(picks(
                r,
                &[
                    b"HTtp/1.1",
                    b"http/2.0",
                    b"XxXHTTP/1.1",
                    b"HTTP/0.9",
                    b"HTTP/1.0",
                    &x,
                    b"HTTP/1.4",
                    b"HTTP/8.8",
                ],
            ));
            let x = noise(r);
            b.extend_from_slice(picks(
                r,
                &[
                    b" 200 foo",
                    &x,
                    b" 400",
                    b"  407invalid",
                    b"\t 100",
                    b" 03 \t ",
                    b"  123456789101112",
                ],
            ));
            for _ in 0..r.intn(9) {
                b.extend_from_slice(picks(r, &[b"\r\n", b"\n", b"\r", b"\n\t", b"\r\n\r\n"]));
                let x = noise(r);
                b.extend_from_slice(picks(
                    r,
                    &[
                        b"X",
                        b"x ",
                        b"Location",
                        b"Proxy-Connection",
                        b"content-Disposition",
                        b"content-encoding",
                        b"Content-Length",
                        b" connection",
                        b"Conversion",
                        b"Connection",
                        b"Transfer-Encoding",
                        b"proxy-authenticate",
                        b"padding-type-reply",
                        &x,
                    ],
                ));
                b.extend_from_slice(picks(r, &[b": ", b":", b":\t", b":  ", b":", b" "]));
                let (x, y, z) = (noise(r), noise(r), noise(r));
                b.extend_from_slice(picks(
                    r,
                    &[
                        b"Basic realm=test",
                        b"1",
                        b"Keep-Alive",
                        b"close",
                        b"0, \t1",
                        b"-1",
                        b"gzip, br",
                        b"",
                        &x,
                        &y,
                        &z,
                        b"1,1",
                        b"chunked",
                        b"a,\"b,c\"",
                    ],
                ));
            }
        }
        cases.push(b);
    }
    compare(
        &cases,
        project_headers,
        (
            25776,
            "7a0043b8af1530bf81ce01792f6808673a87cad784214a6000f3afbc4ccd55bd",
        ),
        (
            747504,
            "5d495e82fedcb6782ddf1f25815aff2aff0402a0be94a2bed0a653da25b8a05d",
        ),
    );
}
