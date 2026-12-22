// Rust translation of internal/quiche/quic/core/qpack/qpack_static_table_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_qpack_static_table() {
    let tab = obtain_qpack_static_table();
    assert!(tab.get_static_entries().len() == 99 && tab.get_static_index().len() == 99, "QPACK table bounds");
    for (i, entry) in qpack_static_table_vector().iter().enumerate() {
        let key = QpackLookupEntry { name: entry.name.to_vec(), value: entry.value.to_vec() };
        assert_eq!(tab.get_static_index().get(&key), Some(&(i as u64)));
    }
    assert_eq!(tab.get_static_name_index()[&b":method"[..]], 15, "must index first method");
}
