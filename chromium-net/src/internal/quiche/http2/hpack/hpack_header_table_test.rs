// Rust translation of internal/quiche/http2/hpack/hpack_header_table_test.go (naiveproxy-go e610e492).

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use super::*;
// math/rand of the Go standard library, for the operation sequence of the Go test.
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::internal::reference::hex;

fn operate(
    tab: &mut HpackHeaderTable,
    results: &mut String,
    mode: i32,
    limit: u64,
    name: &[u8],
    value: &[u8],
) {
    match mode {
        0 => tab.set_settings_header_table_size(limit),
        1 => tab.set_max_size(limit),
        2 => tab.try_add_entry(name, value),
        _ => {}
    }
    write!(
        results,
        "{},{},{},{},{}",
        tab.settings_size_bound(),
        tab.max_size(),
        tab.size(),
        tab.get_by_name(name),
        tab.get_by_name_and_value(name, value)
    )
    .unwrap();
    let (mut it, end) = tab.eviction_set(name, value);
    while it != end {
        write!(results, ",{}", it.entry(&tab.dynamic_entries).added_index()).unwrap();
        it.incr(&tab.dynamic_entries);
    }
    results.push('\n');
}

// The Go test also records the operations as text and, when
// QUICHE_TABLE_REFERENCE names a pinned C++ executable, feeds them to it and
// compares the output line by line. That part is not translated; the digest
// below is the one the Go baseline pins for the same trace.
#[test]
fn test_original_table() {
    let mut tab = HpackHeaderTable::new();
    let mut results = String::new();
    results.push_str("61,99\n");
    operate(&mut tab, &mut results, 0, 68, b"a", b"b");
    for v in ["1", "1", "2", "2", "1"] {
        operate(&mut tab, &mut results, 2, 0, b"a", v.as_bytes());
    }
    operate(&mut tab, &mut results, 1, 33, b"a", b"b");
    operate(&mut tab, &mut results, 2, 0, b"a", b"b");
    operate(&mut tab, &mut results, 0, 4096, b"a", b"b");
    let mut rng = Rand::new(154);
    let mut steps = 9;
    for _ in 0..8192 {
        let names = [
            ":method",
            "x-test",
            "padding",
            "padding-type-request",
            ":authority",
            "a",
            "x",
            "user-agent",
            "accept",
        ];
        let long_value = "X".repeat(255);
        let values = [
            "CONNECT",
            "GET",
            "POST",
            "x",
            "1",
            "2",
            "3",
            "4",
            long_value.as_str(),
        ];
        let name = names[rng.intn(names.len())];
        let value = values[rng.intn(values.len())];
        let mut limit: u64 = 0;
        let mut mode = 2;
        match rng.intn(24) {
            0 => {
                limit = rng.intn(4097) as u64;
                mode = 0;
            }
            1 => {
                limit = rng.intn(tab.settings_size_bound() as usize + 1) as u64;
                mode = 1;
            }
            2 | 3 | 4 => mode = 3,
            _ => {}
        }
        operate(
            &mut tab,
            &mut results,
            mode,
            limit,
            name.as_bytes(),
            value.as_bytes(),
        );
        steps += 1;
    }
    let digest = hex(&Sha256::digest(results.as_bytes()));
    println!("{} steps {}", steps, digest);
    if digest != "4912098b3faaf1d8a536053b2ad32a5268f27f4ec782c362fbb16988b2d8154f" {
        panic!("trace differed from QUICHE");
    }
}

#[test]
fn test_static() {
    let tab = obtain_hpack_static_table();
    if tab.get_static_entries().len() != 61 || tab.get_static_index().len() != 61 {
        panic!("HPACK table bounds");
    }
    for (i, f) in hpack_static_table_vector().iter().enumerate() {
        let e = &tab.get_static_entries()[i];
        if e.name() != f.name
            || e.value() != f.value
            || e.size() != (32 + f.name.len() + f.value.len()) as u64
            || e.get_debug_string().is_empty()
        {
            panic!("{}", i);
        }
        let key = HpackLookupEntry {
            name: f.name.to_vec(),
            value: f.value.to_vec(),
        };
        if tab.get_static_index().get(&key) != Some(&(i as u64)) {
            panic!("{}", i);
        }
    }
    for (i, s) in hpack_huffman_code_vector().iter().enumerate() {
        // Go shifts a uint32 here, which yields 0 for a shift of 32 or more.
        if s.id as usize != i || s.code.checked_shl(s.length as u32).unwrap_or(0) != 0 {
            panic!("{}", i);
        }
    }
}

// Entry addresses are used directly by both HPACK indexes in C++ and Go. The
// Rust queue names an entry by (block sequence number, position), so that is
// what must stay put here. Exercise each block boundary and reuse of the final
// block after draining the queue.
#[test]
fn test_dynamic_entry_table_blocks() {
    let mut q = ChunkedQueue::default();
    // The position of each entry when it was pushed (q.back() in Go).
    let mut entries: Vec<EntryIterator> = Vec::new();
    for size in [4usize, 8, 16, 32, 64, 64] {
        for _ in 0..size {
            q.push_back(HpackEntry::new(
                b"name".to_vec(),
                b"value".to_vec(),
                entries.len() as u64,
            ));
            entries.push(EntryIterator {
                block: q.tail.block,
                ptr: q.tail.ptr - 1,
            });
        }
        if q.block(q.tail.block).entries.len() != size || q.tail.ptr != size {
            panic!(
                "size {}, tail at {}/{}",
                q.size,
                q.tail.ptr,
                q.block(q.tail.block).entries.len()
            );
        }
    }
    let mut it = q.begin();
    for (i, entry) in entries.iter().enumerate() {
        if it == q.end() || it != *entry || it.entry(&q).added_index() != i as u64 {
            panic!("entry {} moved", i);
        }
        it.incr(&q);
    }
    if it != q.end() {
        panic!("iterator did not reach the end");
    }
    let last = q.tail.block;
    for (i, entry) in entries.iter().enumerate() {
        if q.head != *entry || q.front().added_index() != i as u64 {
            panic!("front {} moved", i);
        }
        q.pop_front();
        // A block is dropped, strings and all, once its last entry is popped;
        // until then the retired slot must have been cleared.
        if entry.block >= q.first_block && *entry.entry(&q) != HpackEntry::default() {
            panic!("retired entry {} retained strings", i);
        }
    }
    if !q.empty() || q.begin() != q.end() {
        panic!("queue did not drain");
    }
    q.push_back(HpackEntry::new(b"another".to_vec(), b"entry".to_vec(), 200));
    if q.head
        != (EntryIterator {
            block: last,
            ptr: 0,
        })
        || q.tail
            != (EntryIterator {
                block: last,
                ptr: 1,
            })
        || q.blocks.len() != 1
        || q.front().added_index() != 200
        || q.back() != q.front()
    {
        panic!("empty queue did not reuse its last block");
    }
}
