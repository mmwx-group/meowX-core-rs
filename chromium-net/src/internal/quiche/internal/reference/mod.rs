// Rust translation of internal/quiche/internal/reference/reference.go (naiveproxy-go e610e492).
//! Compares QUICHE test operations with pinned C++ implementations: a test
//! records a fixed sequence of operations and the bytes they produce, and
//! checks the SHA-256 of the output against the digest the Go baseline
//! obtained from the upstream implementation. The optional external
//! reference executable of the Go helper is not run here.

use sha2::{Digest, Sha256};

#[derive(Default)]
pub struct Buffer {
    bytes: Vec<u8>,
}

impl Buffer {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn write(&mut self, s: &[u8]) {
        self.bytes.extend_from_slice(s);
    }
    pub fn write_byte(&mut self, v: u8) {
        self.bytes.push(v);
    }
    pub fn write_string(&mut self, s: &[u8]) {
        self.bytes.extend_from_slice(s);
    }
    pub fn u8(&mut self, v: u8) {
        self.bytes.push(v);
    }
    pub fn u32(&mut self, v: u32) {
        self.bytes.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.bytes.extend_from_slice(&v.to_le_bytes());
    }
    pub fn string_field(&mut self, s: &[u8]) {
        self.u32(s.len() as u32);
        self.bytes.extend_from_slice(s);
    }
    pub fn data(&mut self, s: &[u8]) {
        self.u32(s.len() as u32);
        self.bytes.extend_from_slice(s);
    }
    pub fn bool(&mut self, v: bool) {
        self.u8(if v { 1 } else { 0 });
    }
}

struct Operation {
    #[allow(dead_code)]
    tag: u8,
    #[allow(dead_code)]
    r#in: usize,
    #[allow(dead_code)]
    out: usize,
}

#[derive(Default)]
pub struct Comparison {
    pub input: Buffer,
    pub output: Buffer,
    ops: Vec<Operation>,
}

impl Comparison {
    pub fn new() -> Comparison {
        Comparison::default()
    }

    pub fn op(&mut self, tag: u8) {
        self.ops.push(Operation { tag, r#in: self.input.len(), out: self.output.len() });
        self.input.u8(tag);
    }

    /// `env` names the variable that points the Go helper at a pinned C++
    /// executable; it is kept for correspondence and not consulted.
    #[track_caller]
    pub fn check(&self, _env: &str, expected: &str) {
        let got = self.output.bytes();
        let sum = hex(&Sha256::digest(got));
        assert_eq!(sum, expected, "{} operations ({} output bytes) digest mismatch", self.ops.len(), got.len());
    }
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for v in b {
        s.push_str(&format!("{:02x}", v));
    }
    s
}
