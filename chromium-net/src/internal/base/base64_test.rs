use super::*;

#[test]
fn test_base64_encode_append() {
    let cases: [(&[u8], &str); 8] = [
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
        (b"\xfb\xff\xff\xfd\xff", "+////f8="),
    ];
    for (raw, expected) in cases {
        let mut buf: Vec<u8> = Vec::with_capacity(32);
        buf.extend_from_slice(b"Basic ");
        base64_encode_append(raw, &mut buf);
        if buf != [b"Basic ", expected.as_bytes()].concat() {
            panic!("encoding {:x?}: {:?}", raw, String::from_utf8_lossy(&buf));
        }
        let got = base64_encode(raw);
        if got != expected {
            panic!("encoding {:x?}: {:?}", raw, got);
        }
    }
}
