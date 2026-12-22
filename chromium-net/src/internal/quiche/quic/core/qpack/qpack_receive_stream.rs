// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_receive_stream.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

/// StreamSequencer provides QUICHE's readable span and receive-window update.
/// core::Stream::get_readable_region includes the reading_stopped() check.
/// A FIN inherited from PendingStream still permits decoding buffered bytes.
///
/// The span is copied out because decoding it can close the stream.
pub trait StreamSequencer {
    fn get_readable_region(&self) -> Vec<u8>;
    fn mark_consumed(&self, bytes: u64);
}

pub trait ReceiveSession {
    fn is_connected(&self) -> bool;
}

pub trait StreamReceiver {
    fn decode(&self, data: &[u8]);
}

pub struct ReceiveStream {
    sequencer: Rc<dyn StreamSequencer>,
    session: Rc<dyn ReceiveSession>,
    receiver: Rc<dyn StreamReceiver>,
}

impl ReceiveStream {
    pub fn new(
        pending: Rc<dyn StreamSequencer>,
        session: Rc<dyn ReceiveSession>,
        receiver: Rc<dyn StreamReceiver>,
    ) -> ReceiveStream {
        ReceiveStream { sequencer: pending, session, receiver }
    }

    pub fn on_data_available(&self) {
        while self.session.is_connected() {
            let iov = self.sequencer.get_readable_region();
            if iov.is_empty() {
                return;
            }
            self.receiver.decode(&iov);
            self.sequencer.mark_consumed(iov.len() as u64);
        }
    }
}
