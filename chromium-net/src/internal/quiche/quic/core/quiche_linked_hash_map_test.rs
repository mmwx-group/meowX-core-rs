// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of internal/quiche/quic/core/quiche_linked_hash_map_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_linked_hash_map_insertion_order() {
    let mut m: QuicheLinkedHashMap<i32, i32> = QuicheLinkedHashMap::default();
    let (first, _) = m.insert(6, 60);
    for i in 1..=512 {
        if i != 6 {
            m.insert(i, 10 * i);
        }
    }
    let (x, inserted) = m.insert(6, 1);
    assert!(
        !inserted && x == first && *m.value(x) == 60 && m.begin() == Some(first) && m.size() == 512,
        "iterator invalidated or overwritten"
    );
    assert!(!m.erase(&0) && m.erase(&512) && m.erase(&1) && m.erase(&6) && !m.contains(&6), "erase");
    m.insert(1, 1);
    for i in 2..512 {
        if i == 6 {
            continue;
        }
        let e = m.begin().unwrap();
        assert!(m.key(e) == i && *m.value(e) == 10 * i && m.erase(&i), "{i}");
    }
    assert!(
        m.size() == 1 && *m.value(m.begin().unwrap()) == 1 && m.erase(&1) && m.empty() && m.last().is_none(),
        "reinsert or drain"
    );
}
