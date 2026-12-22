// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/input.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::Arc;

#[derive(Clone)]
enum Storage {
    Static(&'static [u8]),
    Shared(Arc<[u8]>),
}

/// Input is a read-only span of encoded data.
///
/// The Go and C++ types borrow: a Go slice keeps its backing array alive
/// through the collector, a C++ der::Input relies on the caller keeping the
/// CRYPTO_BUFFER around. Here the span holds its storage itself (a shared
/// buffer, or static data for constants), so parsed structures can keep
/// spans of a certificate without a lifetime parameter. Cloning and
/// sub-slicing never copy bytes.
#[derive(Clone)]
pub struct Input {
    storage: Storage,
    start: usize,
    end: usize,
}

impl Input {
    /// A span of static data, for constants.
    pub const fn from_static(data: &'static [u8]) -> Input {
        Input { storage: Storage::Static(data), start: 0, end: data.len() }
    }

    /// A span of the whole of a shared buffer.
    pub fn from_arc(data: Arc<[u8]>) -> Input {
        let end = data.len();
        Input { storage: Storage::Shared(data), start: 0, end }
    }

    /// Copies `data` into a new shared buffer. This is the one place bytes
    /// are copied: when data enters from a caller that does not hand over
    /// ownership.
    pub fn copy_from_slice(data: &[u8]) -> Input {
        Input::from_arc(Arc::from(data))
    }

    pub fn as_bytes(&self) -> &[u8] {
        match &self.storage {
            Storage::Static(data) => &data[self.start..self.end],
            Storage::Shared(data) => &data[self.start..self.end],
        }
    }

    /// The span of this Input's storage that `sub` occupies. `sub` must have
    /// been obtained by slicing `self.as_bytes()` (for instance through a
    /// CBS reading this Input); anything else panics. This turns a borrowed
    /// slice back into a span that owns its storage, without copying.
    pub fn slice_ref(&self, sub: &[u8]) -> Input {
        let base = self.as_bytes().as_ptr() as usize;
        let ptr = sub.as_ptr() as usize;
        assert!(ptr >= base && ptr - base <= self.size() && sub.len() <= self.size() - (ptr - base), "slice is not part of this Input");
        self.subspan(ptr - base, sub.len())
    }

    pub fn size(&self) -> usize {
        self.end - self.start
    }

    pub fn empty(&self) -> bool {
        self.end == self.start
    }

    pub fn front(&self) -> u8 {
        self.as_bytes()[0]
    }

    pub fn back(&self) -> u8 {
        self.as_bytes()[self.size() - 1]
    }

    pub fn subspan(&self, pos: usize, n: usize) -> Input {
        assert!(pos <= self.size() && n <= self.size() - pos, "subspan out of range");
        Input { storage: self.storage.clone(), start: self.start + pos, end: self.start + pos + n }
    }

    pub fn first(&self, n: usize) -> Input {
        self.subspan(0, n)
    }

    pub fn last(&self, n: usize) -> Input {
        assert!(n <= self.size(), "last out of range");
        self.subspan(self.size() - n, n)
    }

    pub fn equal(&self, rhs: &Input) -> bool {
        self.as_bytes() == rhs.as_bytes()
    }

    pub fn not_equal(&self, rhs: &Input) -> bool {
        !self.equal(rhs)
    }

    pub fn less(&self, rhs: &Input) -> bool {
        let (lhs, rhs) = (self.as_bytes(), rhs.as_bytes());
        let mut i = 0;
        while i < lhs.len() && i < rhs.len() {
            if lhs[i] < rhs[i] {
                return true;
            } else if rhs[i] < lhs[i] {
                return false;
            }
            i += 1;
        }
        i != rhs.len()
    }
}

impl Default for Input {
    fn default() -> Input {
        Input::from_static(&[])
    }
}

impl Deref for Input {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for Input {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Vec<u8>> for Input {
    fn from(data: Vec<u8>) -> Input {
        Input::from_arc(Arc::from(data))
    }
}

impl From<Arc<[u8]>> for Input {
    fn from(data: Arc<[u8]>) -> Input {
        Input::from_arc(data)
    }
}

impl From<&'static [u8]> for Input {
    fn from(data: &'static [u8]) -> Input {
        Input::from_static(data)
    }
}

impl PartialEq for Input {
    fn eq(&self, rhs: &Input) -> bool {
        self.equal(rhs)
    }
}

impl Eq for Input {}

impl PartialEq<[u8]> for Input {
    fn eq(&self, rhs: &[u8]) -> bool {
        self.as_bytes() == rhs
    }
}

impl PartialEq<&[u8]> for Input {
    fn eq(&self, rhs: &&[u8]) -> bool {
        self.as_bytes() == *rhs
    }
}

impl<const N: usize> PartialEq<[u8; N]> for Input {
    fn eq(&self, rhs: &[u8; N]) -> bool {
        self.as_bytes() == rhs
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for Input {
    fn eq(&self, rhs: &&[u8; N]) -> bool {
        self.as_bytes() == *rhs
    }
}

impl PartialOrd for Input {
    fn partial_cmp(&self, rhs: &Input) -> Option<Ordering> {
        Some(self.cmp(rhs))
    }
}

/// The order of Input::less: bytewise, a proper prefix sorts first.
impl Ord for Input {
    fn cmp(&self, rhs: &Input) -> Ordering {
        self.as_bytes().cmp(rhs.as_bytes())
    }
}

impl Hash for Input {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state)
    }
}

impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Input(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

#[derive(Clone, Default)]
pub struct ByteReader {
    data: Input,
}

impl ByteReader {
    pub fn new(input: &Input) -> ByteReader {
        ByteReader { data: input.clone() }
    }

    pub fn read_octet(&mut self, out: &mut u8) -> bool {
        if !self.has_more() {
            return false;
        }
        *out = self.data[0];
        self.advance(1);
        true
    }

    pub fn read_bytes(&mut self, n: usize, out: &mut Input) -> bool {
        if n > self.data.size() {
            return false;
        }
        *out = self.data.first(n);
        self.advance(n);
        true
    }

    pub fn bytes_left(&self) -> usize {
        self.data.size()
    }

    pub fn has_more(&self) -> bool {
        !self.data.empty()
    }

    fn advance(&mut self, n: usize) {
        self.data = self.data.subspan(n, self.data.size() - n);
    }
}
