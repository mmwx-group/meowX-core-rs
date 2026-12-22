use super::*;
use std::io::{self, Read};

// iotest.OneByteReader: each read returns at most one byte.
struct OneByteReader<R: Read>(R);

impl<R: Read> Read for OneByteReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0.read(&mut buf[..1])
    }
}

// io.EOF and io.ErrUnexpectedEOF of the Go version. See rand_bytes.
fn is_eof(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::UnexpectedEof && err.to_string() == "EOF"
}

fn is_unexpected_eof(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::UnexpectedEof && err.to_string() == "unexpected EOF"
}

#[test]
fn test_rand_uint64() {
    let raw = 0x0123456789abcdefu64.to_le_bytes();
    let got = rand_uint64(Some(&mut OneByteReader(&raw[..])));
    match got {
        Ok(0x0123456789abcdef) => {}
        _ => panic!("got {:x?}", got),
    }
    match rand_uint64(Some(&mut &raw[..7])) {
        Err(err) if is_unexpected_eof(&err) => {}
        other => panic!("partial random word returned {:?}", other),
    }
}

#[test]
fn test_rand_int_inclusive() {
    let mut raw = [0u8; 16];
    // The largest word is outside RandGenerator's acceptable range.
    raw[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    raw[8..].copy_from_slice(&(u32::MAX as u64).to_le_bytes());
    let got = rand_int_inclusive(Some(&mut &raw[..]), i32::MIN, i32::MAX);
    match got {
        Ok(i32::MAX) => {}
        _ => panic!("full range returned {:?}", got),
    }
    match rand_int_inclusive(Some(&mut &raw[..8]), -2, 2) {
        Err(err) if is_eof(&err) => {}
        other => panic!("retry returned {:?}", other),
    }
}

// Not in the Go baseline: the host random source is used without a reader.
#[test]
fn test_rand_host_source() {
    for _ in 0..64 {
        let n = rand_int_inclusive(None, -3, 5).expect("host random source");
        if !(-3..=5).contains(&n) {
            panic!("out of range: {}", n);
        }
    }
    let token = create_random_token().expect("host random source");
    if token.is_zero() {
        panic!("empty token");
    }
}
