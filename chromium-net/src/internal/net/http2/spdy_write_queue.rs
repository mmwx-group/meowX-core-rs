// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_write_queue.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;
use crate::internal::base::CircularDeque;
use crate::internal::net::spdy::{BufferProducer, Priority, NUM_PRIORITIES};
use crate::internal::quiche::http2::decoder::FrameType;

fn is_spdy_frame_type_write_capped(frame_type: FrameType) -> bool {
    frame_type == FrameType::RST_STREAM
        || frame_type == FrameType::SETTINGS
        || frame_type == FrameType::WINDOW_UPDATE
        || frame_type == FrameType::PING
        || frame_type == FrameType::GO_AWAY
}

pub(super) struct PendingWrite {
    pub(super) frame_type: FrameType,
    pub(super) frame_producer: Box<dyn BufferProducer>,
    pub(super) stream: Option<Rc<Stream>>,
}

/// Discarding a producer can return flow control credit and synchronously
/// enqueue a write, so the methods take `&self` and discard only after the
/// queues have been released.
#[derive(Default)]
pub(super) struct WriteQueue {
    pub(super) num_queued_capped_frames: Cell<usize>,
    pub(super) queues: RefCell<[CircularDeque<PendingWrite>; NUM_PRIORITIES]>,
}

impl WriteQueue {
    pub(super) fn is_empty(&self) -> bool {
        self.queues.borrow().iter().all(|queue| queue.empty())
    }

    pub(super) fn enqueue(
        &self,
        priority: Priority,
        frame_type: FrameType,
        frame_producer: Box<dyn BufferProducer>,
        stream: Option<Rc<Stream>>,
    ) {
        self.queues.borrow_mut()[priority as usize].push_back(PendingWrite {
            frame_type,
            frame_producer,
            stream,
        });
        if is_spdy_frame_type_write_capped(frame_type) {
            self.num_queued_capped_frames
                .set(self.num_queued_capped_frames.get() + 1);
        }
    }

    pub(super) fn dequeue(&self) -> Option<PendingWrite> {
        for queue in self.queues.borrow_mut().iter_mut().rev() {
            if !queue.empty() {
                let pending_write = queue.pop_front();
                self.uncount(&pending_write);
                return Some(pending_write);
            }
        }
        None
    }

    pub(super) fn remove_pending_writes_for_stream(&self, stream: &Rc<Stream>) {
        let mut erased = Vec::new();
        self.erase_if(stream.priority.get() as usize, &mut erased, |w| {
            w.stream.as_ref().is_some_and(|s| Rc::ptr_eq(s, stream))
        });
        discard_erased_buffer_producers(erased);
    }

    pub(super) fn remove_pending_writes_for_streams_after(&self, last_good_stream_id: u32) {
        let mut erased = Vec::new();
        for i in 0..NUM_PRIORITIES {
            self.erase_if(i, &mut erased, |w| {
                w.stream.as_ref().is_some_and(|s| {
                    s.stream_id.get() > last_good_stream_id || s.stream_id.get() == 0
                })
            });
        }
        discard_erased_buffer_producers(erased);
    }

    fn erase_if(
        &self,
        priority: usize,
        erased: &mut Vec<PendingWrite>,
        matches: impl Fn(&PendingWrite) -> bool,
    ) {
        let queue = &mut self.queues.borrow_mut()[priority];
        let mut i = 0;
        while i < queue.size() {
            if matches(queue.at(i)) {
                let w = queue.erase(i);
                self.uncount(&w);
                erased.push(w);
            } else {
                i += 1;
            }
        }
    }

    fn uncount(&self, w: &PendingWrite) {
        if is_spdy_frame_type_write_capped(w.frame_type) {
            self.num_queued_capped_frames
                .set(self.num_queued_capped_frames.get() - 1);
        }
    }

    pub(super) fn change_priority_of_writes_for_stream(
        &self,
        stream: &Rc<Stream>,
        old_priority: Priority,
        new_priority: Priority,
    ) {
        let mut queues = self.queues.borrow_mut();
        let mut i = 0;
        while i < queues[old_priority as usize].size() {
            let w = queues[old_priority as usize].at(i);
            if w.stream.as_ref().is_some_and(|s| Rc::ptr_eq(s, stream)) {
                let w = queues[old_priority as usize].erase(i);
                queues[new_priority as usize].push_back(w);
            } else {
                i += 1;
            }
        }
    }

    pub(super) fn clear(&self) {
        let mut erased = Vec::new();
        for queue in self.queues.borrow_mut().iter_mut() {
            while !queue.empty() {
                erased.push(queue.pop_front());
            }
            queue.clear();
        }
        self.num_queued_capped_frames.set(0);
        discard_erased_buffer_producers(erased);
    }
}

/// Destroy the local vector in libc++ order after all queues are stable.
/// Discard can return flow control credit and synchronously enqueue a write.
fn discard_erased_buffer_producers(erased: Vec<PendingWrite>) {
    for w in erased.into_iter().rev() {
        w.frame_producer.discard();
    }
}
