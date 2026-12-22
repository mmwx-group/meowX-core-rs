use super::*;

#[test]
fn test_version() {
    let inputs: [&[u8]; 14] = [
        b"",
        b".",
        b".1",
        b"1.",
        b"1..2",
        b"00",
        b"01.0",
        b"+1",
        b"1.+2",
        b"-0",
        b"1. 2",
        b"1.2 ",
        b"4294967296",
        b"1.4294967296",
    ];
    for input in inputs {
        let v = Version::new(input);
        assert!(
            !v.is_valid(),
            "NewVersion({:?}) = {:?}",
            String::from_utf8_lossy(input),
            v
        );
    }
    let v = Version::new(b"0.01.4294967295");
    if !v.is_valid() || v.components() != [0, 1, 4294967295] {
        panic!("{:?}", v);
    }
}

#[test]
fn test_version_compare_to() {
    let cases: [(&[u8], &[u8], i32); 5] = [
        (b"154.0.8037.49", b"154.0.8037.49", 0),
        (b"154.0.0.0", b"154", 0),
        (b"154.0.8037.49", b"154", 1),
        (b"154.0.8037.49", b"154.0.8037.50", -1),
        (b"154.1", b"154.0.4294967295", 1),
    ];
    for (left, right, want) in cases {
        let (a, b) = (Version::new(left), Version::new(right));
        assert!(
            a.compare_to(&b) == want && b.compare_to(&a) == -want,
            "CompareTo({}, {}) = {}, want {}",
            String::from_utf8_lossy(left),
            String::from_utf8_lossy(right),
            a.compare_to(&b),
            want
        );
    }
}
