// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection.cc, quic_session.cc and quic_packet_creator.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use super::*;

/// In QUICHE WriteOrBufferData calls WriteBufferedData synchronously.
/// Here the protocol loop owns packet creation. Queue the end offset of
/// each call, preserving its scoped flush and its ConsumeData fast path
/// across consecutive datagrams. No caller-owned buffers are retained.
pub(super) struct StreamWrite {
    pub(super) stream: Rc<Stream>,
    pub(super) end: u64,
    pub(super) fin: bool,
    pub(super) flush: Cell<bool>,
    pub(super) fast: Cell<bool>,
}

impl StreamWrite {
    pub(super) fn new(stream: Rc<Stream>, end: u64, fin: bool) -> Rc<StreamWrite> {
        Rc::new(StreamWrite { stream, end, fin, flush: Cell::new(false), fast: Cell::new(false) })
    }
}

#[derive(Default)]
pub(super) struct PacketFlusher {
    pub(super) depth: Cell<i32>,
    pub(super) continuing: Cell<bool>,
    pub(super) loss_fast: Cell<bool>,
    pub(super) direct: RefCell<VecDeque<Rc<StreamWrite>>>,
    /// writes from nested MaybeBundleOpportunistically
    pub(super) before_control: Cell<usize>,
    /// a resumed write from the blocked list
    pub(super) active: RefCell<Option<Rc<StreamWrite>>>,
}

/// ScopedPacketFlusher groups nonblocking stream writes such as a QPACK
/// instruction and HEADERS. Drop it once before waiting for progress.
/// Nested scopes flush only on leaving the outermost scope.
pub struct SessionPacketFlusher(Rc<Session>);

impl Drop for SessionPacketFlusher {
    fn drop(&mut self) {
        self.0.end_packet_flusher();
    }
}

impl Stream {
    /// ScopedPacketFlusher shares the connection's flush scope across
    /// control, QPACK and request streams.
    pub fn scoped_packet_flusher(&self) -> SessionPacketFlusher {
        self.session.scoped_stream_flusher()
    }
}

impl Session {
    /// ScopedPacketFlusher in Go, which differs from the connection's
    /// method only by the case of its first letter.
    pub fn scoped_stream_flusher(&self) -> SessionPacketFlusher {
        self.flusher.depth.add(1);
        SessionPacketFlusher(self.strong())
    }

    pub(super) fn end_packet_flusher(&self) {
        self.flusher.depth.sub(1);
        if self.flusher.depth.get() == 0 {
            self.flusher.finish_batch();
            self.signal();
        }
    }
}

impl PacketFlusher {
    /// The caller can continue before the direct WriteBufferedData call
    /// finishes. Preserve each fragment's end and FIN for the packet loop.
    pub(super) fn push(&self, st: &Rc<Stream>) {
        st.direct_write.set(true);
        let end = st.send_buffer.borrow().stream_offset;
        self.direct.borrow_mut().push_back(StreamWrite::new(st.clone(), end, st.fin_buffered.get()));
        if self.depth.get() == 0 {
            self.finish_batch();
            st.session.signal();
        }
    }

    pub(super) fn finish_batch(&self) {
        if let Some(last) = self.direct.borrow().back() {
            last.flush.set(true);
        }
    }

    pub(super) fn pop(&self) {
        if self.before_control.get() > 0 {
            self.before_control.sub(1);
        }
        let write = self.direct.borrow_mut().pop_front();
        drop(write);
    }

    fn first(&self) -> Option<Rc<StreamWrite>> {
        self.direct.borrow().front().cloned()
    }

    /// Keeps only the depth, which open scopes still count down.
    pub(super) fn discard(&self) {
        self.continuing.set(false);
        self.loss_fast.set(false);
        self.before_control.set(0);
        let writes = (self.direct.take(), self.active.take());
        drop(writes);
    }

    /// Resume synchronous WriteOrBufferData calls in their original order.
    /// Only a blocked write enters the priority list.
    pub(super) fn flush_direct_writes(&self, p: &CurrentPacket) -> bool {
        while let Some(w) = self.first() {
            let st = &w.stream;
            if st.direct_write.get() && !st.write_side_closed.get() {
                if !st.write_buffered_data(p, &w) {
                    return false;
                }
                if st.write_side_closed.get() || (!st.has_buffered_data() && !st.fin_buffered.get()) {
                    st.direct_write.set(false);
                }
            }
            let flush = w.flush.get() || w.fast.get();
            let bundle_complete = self.before_control.get() == 1;
            self.pop();
            // A handle callback can enqueue another write on this stream.
            // Retire the completed entry before handing back control.
            st.on_handle_can_write();
            // OnStreamReset can flush this packet from the callback. Leave
            // the next entry queued for a fresh application packet.
            if p.is_empty() || p.error().is_some() {
                return false;
            }
            if bundle_complete {
                // Return to ConsumeRetransmittableControlFrame at this boundary.
                return true;
            }
            if flush && !p.borrow().frames.is_empty() {
                return false;
            }
        }
        true
    }
}

impl Session {
    /// When ShouldGeneratePacket stops ConsumeData, QuicStream returns to the
    /// blocked list. OnCanWrite will select priorities again and may combine
    /// all bytes buffered in the meantime.
    pub(super) fn pause_stream_writes(&self) {
        let f = &self.flusher;
        f.continuing.set(false);
        f.loss_fast.set(false);
        if f.depth.get() != 0 {
            return;
        }
        let active = f.active.borrow_mut().take();
        if let Some(active) = active {
            self.mark_connection_level_write_blocked(active.stream.id);
        }
        while let Some(w) = f.first() {
            w.stream.direct_write.set(false);
            self.mark_connection_level_write_blocked(w.stream.id);
            f.pop();
        }
    }

    /// Finish a suspended ConsumeData and the direct writes queued by
    /// WriteOrBufferData before resuming the blocked stream list.
    pub(super) fn resume_stream_writes(&self, p: &CurrentPacket) -> bool {
        let f = &self.flusher;
        if f.depth.get() != 0 {
            return false;
        }
        if f.active.borrow().is_some() && !self.resume_blocked_stream(p) {
            return false;
        }
        f.flush_direct_writes(p)
    }

    pub(super) fn resume_blocked_stream(&self, p: &CurrentPacket) -> bool {
        let Some(w) = self.flusher.active.borrow().clone() else {
            return true;
        };
        let st = &w.stream;
        if !st.on_can_write(p) {
            return false;
        }
        if !st.write_side_closed.get() && st.has_buffered_data() && !st.flow_controller.is_blocked() {
            self.mark_connection_level_write_blocked(st.id);
        }
        let flush = w.fast.get();
        self.flusher.active.take();
        st.on_handle_can_write();
        !flush && !p.is_empty() && p.error().is_none()
    }
}
