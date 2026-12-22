// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_buffer_producer.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;

/// BufferProducer supplies a frame once, at the point the session starts
/// writing. Discard models C++ destruction before ProduceBuffer was called.
///
/// Both methods consume the producer, so it can neither supply a second frame
/// nor be discarded after supplying one. Dropping it runs nothing.
pub trait BufferProducer {
    fn produce_buffer(self: Box<Self>) -> Rc<Buffer>;
    fn discard(self: Box<Self>);
}

pub struct SimpleBufferProducer {
    pub(super) buffer: Rc<Buffer>,
}

impl SimpleBufferProducer {
    pub fn new(buffer: Rc<Buffer>) -> Box<SimpleBufferProducer> {
        Box::new(SimpleBufferProducer { buffer })
    }
}

impl BufferProducer for SimpleBufferProducer {
    fn produce_buffer(self: Box<Self>) -> Rc<Buffer> {
        self.buffer
    }

    fn discard(self: Box<Self>) {
        let buffer = self.produce_buffer();
        buffer.discard();
    }
}
