// Rust translation of internal/boringssl/crypto/buf/buf_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_reserve_and_append() {
    let mut b: Vec<u8> = Vec::new();
    assert!(append(&mut b, &[]) && b.capacity() == 0, "empty append allocated");
    for n in [1usize, 3, 4, 5, 17, 2048, 65535] {
        let mut prev = b.clone();
        let old_cap = b.capacity();
        assert!(reserve(&mut b, n) && b == prev, "lost bytes in reserve {n}");
        let mut want = old_cap;
        if n > old_cap {
            want = (n + 3) / 3 * 4;
        }
        assert_eq!(b.capacity(), want, "reserve {n}");
        let block = vec![n as u8; n];
        prev.extend_from_slice(&block);
        assert!(append(&mut b, &block) && b == prev, "append {n}");
    }
    let prev = b.clone();
    // Go passes a signed capacity; -1 there is usize::MAX here. usize::MAX - 3 takes the
    // multiplication-overflow branch that math.MaxInt - 3 takes in Go.
    for n in [usize::MAX, usize::MAX - 3, isize::MAX as usize, isize::MAX as usize - 3] {
        assert!(!reserve(&mut b, n) && prev == b, "invalid capacity {n}");
    }
}
