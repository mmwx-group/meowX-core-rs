use super::*;

#[test]
fn test_join_string_and_str_cat() {
    struct Case {
        parts: &'static [&'static [u8]],
        sep: &'static [u8],
        joined: &'static [u8],
        flat: &'static [u8],
    }
    let cases = [
        Case {
            parts: &[],
            sep: b", ",
            joined: b"",
            flat: b"",
        },
        Case {
            parts: &[b"", b"", b""],
            sep: b".",
            joined: b"..",
            flat: b"",
        },
        Case {
            parts: &[b"x"],
            sep: b" / ",
            joined: b"x",
            flat: b"x",
        },
        Case {
            parts: &[b"", b"variant-1", b"none"],
            sep: b", ",
            joined: b", variant-1, none",
            flat: b"variant-1none",
        },
        Case {
            parts: &[b"A\x00B", b"\x80", b""],
            sep: b"\x00",
            joined: b"A\x00B\x00\x80\x00",
            flat: b"A\x00B\x80",
        },
        Case {
            parts: &[b"X", b": ", b"v", b"\r\n", b"\r\n"],
            sep: b"",
            joined: b"X: v\r\n\r\n",
            flat: b"X: v\r\n\r\n",
        },
    ];
    for tc in cases {
        let got = join_string(tc.parts, tc.sep);
        if got != tc.joined {
            panic!("JoinString({:?},{:?}) = {:?}", tc.parts, tc.sep, got);
        }
        let got = str_cat(tc.parts);
        if got != tc.flat {
            panic!("StrCat({:?}) = {:?}", tc.parts, got);
        }
        let mut b: Vec<u8> = Vec::new();
        b.extend_from_slice(b"prefix: ");
        str_append_t(&mut b, tc.parts);
        if b != [b"prefix: ", tc.flat].concat() {
            panic!("strAppendT({:?}) = {:?}", tc.parts, b);
        }
    }
}
