// Rust translation of internal/quiche/common/quiche_data_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::internal::reference::hex;

#[test]
fn test_short_data_reader_input() {
    for v in [1u64, 64, 1 << 14, 1 << 30, VAR_INT62_MAX_VALUE] {
        let mut buffer = [0u8; 8];
        let mut w = DataWriter::new(&mut buffer);
        if !w.write_var_int62(v) {
            panic!("encode {}", v);
        }
        for length in 0..w.length() {
            let mut r = DataReader::new(&w.data()[..length]);
            let mut value: u64 = 42;
            if r.read_var_int62(&mut value) || value != 42 || r.pos() != 0 {
                panic!(
                    "truncated varint {} changed result or position, got {} at {}",
                    hex(r.full_payload()),
                    value,
                    r.pos()
                );
            }
            if r.read_uint64(&mut value) || value != 42 || !r.is_done_reading() {
                panic!(
                    "truncated uint64 {} did not exhaust input, got {} at {}",
                    hex(r.full_payload()),
                    value,
                    r.pos()
                );
            }
        }
    }
    let mut r = DataReader::new(&[0x40]);
    let mut result: &[u8] = b"untouched";
    if r.read_string_piece_var_int62(&mut result) || r.pos() != 0 || result != b"untouched" {
        panic!("incomplete length");
    }
    r = DataReader::new(&[2, b'a']);
    if r.read_string_piece_var_int62(&mut result) || !r.is_done_reading() || result != b"untouched"
    {
        panic!("incomplete string");
    }
}

#[test]
fn test_data_reader_length_bounds() {
    // A valid VarInt62 length may exceed a 32-bit slice index.
    let mut buffer = [0u8; 9];
    let mut w = DataWriter::new(&mut buffer);
    if !w.write_var_int62((1 << 32) + 1) || !w.write_uint8(b'a') {
        panic!("invalid test data");
    }
    let mut r = DataReader::new(w.data());
    let mut out: &[u8] = b"unchanged";
    if r.read_string_piece_var_int62(&mut out) || !r.is_done_reading() || out != b"unchanged" {
        panic!("overlong string length was truncated");
    }
    r = DataReader::new(w.data());
    // Go passes -1; as a size_t that is the largest size.
    if r.seek((-1isize) as usize) || !r.is_done_reading() {
        panic!("negative seek");
    }
}

#[test]
fn test_data_reader_views() {
    let data = [1u8, 2, 3, 4, 5];
    let mut r = DataReader::new(&data);
    if !r.seek(1) || r.truncate_remaining(5) || !r.truncate_remaining(3) {
        panic!("truncate");
    }
    if r.full_payload() != &data[..4]
        || r.previously_read_payload() != &data[..1]
        || r.peek_remaining_payload() != &data[1..4]
        || r.pos() != 1
    {
        panic!("payload views");
    }
    let mut b: &[u8] = &[];
    if !r.read_string_piece(&mut b, 2) || b != &data[1..3] {
        panic!("borrowed slice");
    }
    // The Go test appends to the borrowed slice to show that its capacity is
    // capped. A borrowed Rust slice is immutable, so growing it means copying.
    let mut b = b.to_vec();
    b.push(0);
    if r.read_remaining_payload() != [4] || !r.is_done_reading() {
        panic!("remaining input was overwritten");
    }
}

#[test]
fn test_data_writer_length_and_forced_var_int() {
    let mut buffer = [0u8; 2];
    let mut w = DataWriter::new(&mut buffer);
    if w.write_string_piece16(b"a") || w.data() != [0, 1] {
        panic!("failed string body should leave its 16-bit prefix");
    }
    let mut buffer = [0u8; 1];
    let mut w = DataWriter::new(&mut buffer);
    if w.write_string_piece_var_int62(b"a") || w.data() != [1] {
        panic!("failed string body should leave its varint prefix");
    }
    let mut buffer = [0u8; 8];
    let mut w = DataWriter::new(&mut buffer);
    if w.write_var_int62(1 << 62) || w.length() != 0 {
        panic!("overflowing varint");
    }
    // GetVarInt62Len returns 0 on overflow. QUICHE's forced-length path
    // still emits the low bits when padding to a longer representation.
    if !w.write_var_int62_with_forced_length(1 << 62, 2)
        || !w.write_var_int62_with_forced_length(!0u64, 4)
        || w.data() != [0x40, 0, 0x80, 0, 0xff, 0xff]
    {
        panic!("forced encodings {}", hex(w.data()));
    }
    if w.write_var_int62_with_forced_length(1, 4)
        || w.write_var_int62_with_forced_length(1 << 14, 2)
        || w.length() != 6
    {
        panic!("short destination or invalid width");
    }
}
