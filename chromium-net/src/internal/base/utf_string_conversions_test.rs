use super::*;

#[test]
fn test_utf_conversion() {
    let mut output16: Vec<u16> = Vec::new();
    let mut output8: Vec<u8> = Vec::new();
    let cases: [(&[u8], &str, bool); 6] = [
        (
            "A\u{0080}\u{07ff}\u{0800}\u{10000}\u{10ffff}".as_bytes(),
            "A\u{0080}\u{07ff}\u{0800}\u{10000}\u{10ffff}",
            true,
        ),
        (b"x\xf0\x90\x80y", "x\u{fffd}y", false),
        (b"\xf4\x90\x80\x80", "\u{fffd}\u{fffd}\u{fffd}\u{fffd}", false),
        (b"\xed\xa0\x80", "\u{fffd}\u{fffd}\u{fffd}", false),
        (b"ok", "ok", true),
        (b"", "", true),
    ];
    for (input, want, success) in cases {
        let ok = utf8_to_utf16_into(input, &mut output16);
        assert!(
            ok == success,
            "UTF8ToUTF16Into({:?}) = {}, want {}",
            String::from_utf8_lossy(input),
            ok,
            success
        );
        assert!(
            utf16_to_utf8_into(&output16, &mut output8) && output8 == want.as_bytes(),
            "round trip of {:?} = {:?}, want {:?}",
            String::from_utf8_lossy(input),
            String::from_utf8_lossy(&output8),
            want
        );
        // The allocating variants give the same output.
        assert_eq!(utf8_to_utf16(input), output16);
        assert_eq!(utf16_to_utf8(&output16), output8);
    }
    assert!(
        !utf16_to_utf8_into(&[0xd800, b'A' as u16, 0xdc00], &mut output8)
            && output8 == "\u{fffd}A\u{fffd}".as_bytes(),
        "unpaired surrogates = {:?}",
        String::from_utf8_lossy(&output8)
    );
}
