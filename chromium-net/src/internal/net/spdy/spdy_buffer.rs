// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate::internal::net::base::IOBuffer;

pub(super) const MAX_SPDY_FRAME_SIZE: usize = 0x00ffffff;

pub(super) fn make_spdy_serialized_frame(data: &[u8]) -> IOBuffer {
    if data.is_empty() || data.len() > MAX_SPDY_FRAME_SIZE {
        panic!("invalid SPDY buffer length");
    }
    IOBuffer::from_slice(data)
}

/// Buffer owns a frame and keeps its unread range alive while another layer
/// holds the view returned by get_remaining.
///
/// It is shared as `Rc<Buffer>`: consume and discard run the consume
/// callbacks, which can reach whatever holds the buffer (the session's
/// in-flight write, a ReadQueue). Clone the `Rc` out of its cell and release
/// that borrow before calling either. The callbacks run with no borrow of
/// the buffer itself held.
///
/// As in the Go baseline there is no destructor: discard has to be called on
/// every path that gives up a buffer, which keeps the point where the
/// callbacks run explicit. Dropping the last `Rc` runs nothing.
pub struct Buffer {
    pub(super) shared_frame: IOBuffer,
    pub(super) consume_callbacks: RefCell<Vec<ConsumeCallback>>,
    pub(super) offset: Cell<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ConsumeSource {
    Consume = 0,
    Discard = 1,
}

/// `(consume_size, consume_source)`. A RepeatingCallback in C++. Capture
/// `Weak` references, as C++ binds weak pointers: a queued buffer is owned by
/// the object its callbacks point back to.
pub type ConsumeCallback = Rc<dyn Fn(usize, ConsumeSource)>;

impl Buffer {
    /// Transfers an already owned frame to the buffer.
    pub fn from_frame(frame: Vec<u8>) -> Rc<Buffer> {
        Buffer::with_shared_frame(IOBuffer::from_vec(frame))
    }

    /// Copies the borrowed span before the next socket read. Panics when
    /// `data` is empty or longer than any SPDY frame.
    pub fn new(data: &[u8]) -> Rc<Buffer> {
        Buffer::with_shared_frame(make_spdy_serialized_frame(data))
    }

    fn with_shared_frame(shared_frame: IOBuffer) -> Rc<Buffer> {
        Rc::new(Buffer {
            shared_frame,
            consume_callbacks: RefCell::new(Vec::new()),
            offset: Cell::new(0),
        })
    }

    /// Discard is the SpdyBuffer destructor. Every path that drops a partially
    /// consumed frame has to release its remaining flow-control credit.
    pub fn discard(&self) {
        if self.get_remaining_size() > 0 {
            self.consume_helper(self.get_remaining_size(), ConsumeSource::Discard);
        }
    }

    pub fn get_remaining(&self) -> IOBuffer {
        self.shared_frame.slice(self.offset.get()..)
    }

    pub fn get_remaining_size(&self) -> usize {
        self.shared_frame.len() - self.offset.get()
    }

    pub fn add_consume_callback(&self, consume_callback: ConsumeCallback) {
        self.consume_callbacks.borrow_mut().push(consume_callback);
    }

    pub fn consume(&self, consume_size: usize) {
        self.consume_helper(consume_size, ConsumeSource::Consume);
    }

    /// The returned view keeps the frame alive for a socket write, serving
    /// the same purpose as the ref-counted SharedFrameIOBuffer.
    pub fn get_io_buffer_for_remaining_data(&self) -> IOBuffer {
        self.shared_frame.slice(self.offset.get()..)
    }

    pub(super) fn consume_helper(&self, consume_size: usize, consume_source: ConsumeSource) {
        self.offset.set(self.offset.get() + consume_size);
        // Snapshot the callbacks before invoking them. Callbacks added during
        // this pass wait for the next one.
        let callbacks = self.consume_callbacks.borrow().clone();
        for callback in &callbacks {
            callback(consume_size, consume_source);
        }
    }
}
