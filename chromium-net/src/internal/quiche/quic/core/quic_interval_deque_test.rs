// Rust translation of internal/quiche/quic/core/quic_interval_deque_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_interval_deque_cached_iterator() {
    // Reproduce the ascending, skipped and missing lookups in the
    // QuicIntervalDeque example, then force the container to wrap.
    let mut d = QuicIntervalDeque::default();
    d.pop_front();
    d.push_back(BufferedSliceInlining::new(Vec::new(), 0));
    assert!(d.empty() && !d.cache_valid, "empty slice queued");
    for span in [Interval::new(0, 10), Interval::new(20, 25), Interval::new(25, 30)] {
        d.push_back(BufferedSliceInlining::new(vec![0; span.length() as usize], span.lo));
    }
    let mut it = d.data_at(0);
    assert!(it == d.data_begin() && d.value(it).offset == 0 && d.cached_index == 0 && d.cache_valid, "begin");
    d.advance(&mut it);
    assert!(d.data_at(20) == it && d.data_at(15) == d.data_end() && d.cached_index == 1, "hole lookup moved hint");
    it = d.data_at(25);
    assert!(
        it.index == 2 && d.cached_index == 2 && d.data_at(0).index == 0 && d.cached_index == 2,
        "off-by-one lookup"
    );
    d.advance(&mut it);
    d.advance(&mut it);
    assert!(
        !d.cache_valid && it == d.data_end() && d.data_at(0) == d.data_begin() && !d.cache_valid,
        "lookup after end populated hint"
    );
    d.pop_front();
    d.pop_front();
    d.push_back(BufferedSliceInlining::new(b"foo".to_vec(), 35));
    d.push_back(BufferedSliceInlining::new(b"bar".to_vec(), 38));
    assert!(
        d.cached_index == 1
            && d.cache_valid
            && d.data_at(30) == d.data_end()
            && d.data_at(41) == d.data_end()
            && d.data_at(38).index == 2,
        "wrapped lookup"
    );
    d.pop_front();
    let at = d.data_at(35);
    assert!(d.cached_index == 1 && d.value(at).slice.view() == b"foo", "hint after pop");
}

#[test]
fn test_inlined_string_view_tag_and_relocation() {
    for n in [0usize, 1, 14, 15, 16, 255, 1024] {
        let source = vec![0xabu8; n];
        let source_address = source.as_ptr();
        let mut v = QuicInlinedStringView::new(source);
        assert!(v.is_inlined() == (n <= 15) && v.size() == n && v.view() == vec![0xab; n], "size {n}");
        // An inline value is copied into the view; an external one is moved in.
        if n != 0 {
            if n <= 15 {
                assert!(v.view().as_ptr() != source_address && v.last_byte() == n as u8, "inline {n}");
            } else {
                assert!(v.view().as_ptr() == source_address && v.last_byte() == 0xff, "external {n}");
            }
        }
        let copy_of_view = v.clone();
        v.clear();
        assert!(v.empty() && v.view().is_empty() && copy_of_view.size() == n, "clear {n}");
    }
}
