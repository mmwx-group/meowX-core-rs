// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/io_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::ops::{Bound, RangeBounds};
use std::rc::Rc;

/// IOBuffer is what the Go baseline passes to asynchronous reads and writes
/// as a `[]byte`: a view of storage that the caller and the socket share
/// until the operation completes. Cloning or slicing it yields another view
/// of the same bytes. The default value is Go's nil slice.
///
/// The storage is borrowed only inside `with` / `with_mut`; do not call back
/// into code that touches the same buffer from those closures.
#[derive(Clone, Default)]
pub struct IOBuffer {
    storage: Option<Rc<RefCell<Vec<u8>>>>,
    start: usize,
    end: usize,
}

impl IOBuffer {
    /// Go: `make([]byte, size)`.
    pub fn new(size: usize) -> IOBuffer {
        IOBuffer::from_vec(vec![0; size])
    }

    pub fn from_vec(data: Vec<u8>) -> IOBuffer {
        let end = data.len();
        IOBuffer { storage: Some(Rc::new(RefCell::new(data))), start: 0, end }
    }

    /// Copies `data` into new storage.
    pub fn from_slice(data: &[u8]) -> IOBuffer {
        IOBuffer::from_vec(data.to_vec())
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.end == self.start
    }

    /// True for the default value (Go: `buf == nil`).
    pub fn is_null(&self) -> bool {
        self.storage.is_none()
    }

    /// Go: `buf[a:b]`. Panics when the range leaves this view.
    pub fn slice(&self, range: impl RangeBounds<usize>) -> IOBuffer {
        let len = self.len();
        let a = match range.start_bound() {
            Bound::Included(&a) => a,
            Bound::Excluded(&a) => a + 1,
            Bound::Unbounded => 0,
        };
        let b = match range.end_bound() {
            Bound::Included(&b) => b + 1,
            Bound::Excluded(&b) => b,
            Bound::Unbounded => len,
        };
        assert!(a <= b && b <= len, "IOBuffer slice [{a}:{b}] out of range for length {len}");
        IOBuffer { storage: self.storage.clone(), start: self.start + a, end: self.start + b }
    }

    pub fn with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        match &self.storage {
            Some(storage) => f(&storage.borrow()[self.start..self.end]),
            None => f(&[]),
        }
    }

    pub fn with_mut<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        match &self.storage {
            Some(storage) => f(&mut storage.borrow_mut()[self.start..self.end]),
            None => f(&mut []),
        }
    }

    /// Takes the storage out if this is the only view of it left.
    pub fn take_storage(&mut self) -> Option<Vec<u8>> {
        let storage = Rc::get_mut(self.storage.as_mut()?)?;
        (self.start, self.end) = (0, 0);
        Some(std::mem::take(storage.get_mut()))
    }

    /// `from_vec` which reuses the allocation behind `self` if no other view needs it.
    pub fn refill(mut self, data: Vec<u8>) -> IOBuffer {
        match self.storage.as_mut().and_then(Rc::get_mut) {
            Some(storage) => {
                (self.start, self.end) = (0, data.len());
                *storage.get_mut() = data;
                self
            }
            None => IOBuffer::from_vec(data),
        }
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.with(|data| data.to_vec())
    }

    /// Go: `copy(buf, src)`. Returns the number of bytes copied.
    pub fn copy_from(&self, src: &[u8]) -> usize {
        self.with_mut(|dst| {
            let n = dst.len().min(src.len());
            dst[..n].copy_from_slice(&src[..n]);
            n
        })
    }

    /// Go: `copy(dst, buf)`. Returns the number of bytes copied.
    pub fn copy_to(&self, dst: &mut [u8]) -> usize {
        self.with(|src| {
            let n = dst.len().min(src.len());
            dst[..n].copy_from_slice(&src[..n]);
            n
        })
    }
}

impl From<Vec<u8>> for IOBuffer {
    fn from(data: Vec<u8>) -> IOBuffer {
        IOBuffer::from_vec(data)
    }
}

impl std::fmt::Debug for IOBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IOBuffer(len {})", self.len())
    }
}

fn to_index(n: i32) -> usize {
    usize::try_from(n).expect("negative IOBuffer size")
}

fn to_int(n: usize) -> i32 {
    i32::try_from(n).expect("IOBuffer size exceeds int")
}

/// DrainableIOBuffer borrows a prefix of an IOBuffer for a sequence of
/// partial writes. The length of the view is the constructor's size
/// argument. Keeping the original view lets SetOffset rewind the buffer as
/// well.
#[derive(Clone, Default)]
pub struct DrainableIOBuffer {
    base: IOBuffer,
    used: i32,
}

impl DrainableIOBuffer {
    pub fn new(data: IOBuffer) -> DrainableIOBuffer {
        DrainableIOBuffer { base: data, used: 0 }
    }

    /// Data is the current IOBuffer::data() and size() view.
    pub fn data(&self) -> IOBuffer {
        self.base.slice(to_index(self.used)..)
    }

    pub fn did_consume(&mut self, bytes: i32) {
        self.set_offset(self.used + bytes);
    }

    pub fn bytes_remaining(&self) -> i32 {
        to_int(self.base.len()) - self.used
    }

    pub fn bytes_consumed(&self) -> i32 {
        self.used
    }

    pub fn set_offset(&mut self, bytes: i32) {
        if bytes < 0 {
            panic!("negative DrainableIOBuffer offset");
        }
        let length = self.bytes_remaining() + self.used;
        if bytes > length {
            panic!("DrainableIOBuffer offset exceeds length");
        }
        self.used = bytes;
        // Data forms the new subspan from base and used on access.
    }
}

/// GrowableIOBuffer keeps the logical capacity (the vector's size) separate
/// from the backing allocation. Changing the offset only moves the I/O view.
///
/// Views handed out before a growing SetCapacity keep the old storage, as a
/// Go slice does after append reallocates; C++ invalidates them.
#[derive(Default)]
pub struct GrowableIOBuffer {
    /// The allocation. Only `[..capacity]` is the vector.
    real_data: Rc<RefCell<Vec<u8>>>,
    capacity: usize,
    offset: usize,
}

impl GrowableIOBuffer {
    pub fn new() -> GrowableIOBuffer {
        GrowableIOBuffer::default()
    }

    pub fn capacity(&self) -> i32 {
        to_int(self.capacity)
    }

    pub fn offset(&self) -> i32 {
        to_int(self.offset)
    }

    pub fn set_capacity(&mut self, capacity: i32) {
        if capacity < 0 {
            panic!("negative GrowableIOBuffer capacity");
        }
        let capacity = capacity as usize;
        // Like vector::resize, preserve the prefix and zero any new bytes,
        // including when a previous shrink left room in the allocation.
        if capacity > self.capacity {
            let allocated = self.real_data.borrow().len();
            if capacity > allocated {
                let mut grown = vec![0; capacity];
                grown[..self.capacity].copy_from_slice(&self.real_data.borrow()[..self.capacity]);
                self.real_data = Rc::new(RefCell::new(grown));
            } else {
                self.real_data.borrow_mut()[self.capacity..capacity].fill(0);
            }
        }
        self.capacity = capacity;
        if self.offset > capacity {
            self.set_offset(capacity as i32);
        }
        // Data forms the new subspan on access, even after a reallocation.
    }

    pub fn set_offset(&mut self, offset: i32) {
        if offset < 0 || offset > self.capacity() {
            panic!("invalid GrowableIOBuffer offset");
        }
        self.offset = offset as usize;
    }

    pub fn data(&self) -> IOBuffer {
        self.everything().slice(self.offset..)
    }

    pub fn remaining_capacity(&self) -> i32 {
        to_int(self.capacity - self.offset)
    }

    pub fn everything(&self) -> IOBuffer {
        IOBuffer { storage: Some(self.real_data.clone()), start: 0, end: self.capacity }
    }

    pub fn span_before_offset(&self) -> IOBuffer {
        self.everything().slice(..self.offset)
    }
}
