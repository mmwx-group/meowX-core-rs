// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_read_queue.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;
use crate::internal::base::CircularDeque;
use crate::internal::net::base::IOBuffer;

/// A FIFO of received DATA. Dequeue and Clear run the buffers' consume
/// callbacks, which may re-enter the queue: every method takes `&self` and
/// holds no borrow while a callback runs.
///
/// There is no destructor: call clear before dropping a queue that may still
/// hold data.
#[derive(Default)]
pub struct ReadQueue {
    pub(super) queue: RefCell<CircularDeque<Rc<Buffer>>>,
    pub(super) total_size: Cell<usize>,
}

impl ReadQueue {
    pub fn new() -> ReadQueue {
        ReadQueue::default()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.borrow().empty()
    }

    pub fn total_size(&self) -> usize {
        self.total_size.get()
    }

    pub fn enqueue(&self, buffer: Rc<Buffer>) {
        self.total_size
            .set(self.total_size.get() + buffer.get_remaining_size());
        self.queue.borrow_mut().push_back(buffer);
    }

    /// `out` is the reader's buffer. It is not borrowed while the callbacks
    /// run.
    pub fn dequeue(&self, out: &IOBuffer) -> usize {
        let mut out = out.clone();
        let mut bytes_copied = 0;
        let mut to_discard: Vec<Rc<Buffer>> = Vec::with_capacity(4);
        let mut to_consume = 0;
        while !self.queue.borrow().empty() && !out.is_empty() {
            let buffer = self.queue.borrow().front().clone();
            let mut bytes_to_copy = out.len();
            if bytes_to_copy > buffer.get_remaining_size() {
                bytes_to_copy = buffer.get_remaining_size();
            }
            buffer
                .get_remaining()
                .with(|remaining| out.copy_from(&remaining[..bytes_to_copy]));
            out = out.slice(bytes_to_copy..);
            bytes_copied += bytes_to_copy;
            if bytes_to_copy == buffer.get_remaining_size() {
                to_discard.push(buffer);
                self.queue.borrow_mut().pop_front();
            } else {
                to_consume = bytes_to_copy;
                break;
            }
        }
        self.total_size.set(self.total_size.get() - bytes_copied);
        if to_consume != 0 {
            let buffer = self.queue.borrow().front().clone();
            buffer.consume(to_consume);
        }
        // libc++ destroys the local vector in reverse order, after Consume on
        // the partial buffer. The callbacks can synchronously close the stream.
        for buffer in to_discard.iter().rev() {
            buffer.discard();
        }
        bytes_copied
    }

    pub fn clear(&self) {
        // circular_deque::clear destroys its elements in queue order.
        let mut i = 0;
        while i < self.queue.borrow().size() {
            let buffer = self.queue.borrow().at(i).clone();
            buffer.discard();
            i += 1;
        }
        // The deque is dropped after its cell has been released.
        drop(self.queue.take());
        self.total_size.set(0);
    }
}
