// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_control_frame_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::quiche::common::QuicheCircularDeque;

pub(super) const MAX_NUM_CONTROL_FRAMES: usize = 1000;

/// Writing a frame reenters the session, so the methods take a shared
/// reference and no borrow is held across the delegate.
pub(super) struct ControlFrameManager {
    pub(super) control_frames: RefCell<QuicheCircularDeque<QuicFrame<'static>>>,
    pub(super) last_control_frame_id: Cell<u32>,
    pub(super) least_unacked: Cell<u32>,
    pub(super) least_unsent: Cell<u32>,
    pub(super) pending_retransmissions: RefCell<QuicheLinkedHashMap<u32, bool>>,
    pub(super) delegate: RefCell<Weak<Session>>,
    pub(super) window_update_frames: RefCell<HashMap<u32, u32>>,
    pub(super) num_buffered_max_stream_frames: Cell<i32>,
}

impl ControlFrameManager {
    pub(super) fn new(session: Weak<Session>) -> ControlFrameManager {
        ControlFrameManager {
            control_frames: RefCell::default(),
            last_control_frame_id: Cell::default(),
            least_unacked: Cell::new(1),
            least_unsent: Cell::new(1),
            pending_retransmissions: RefCell::default(),
            delegate: RefCell::new(session),
            window_update_frames: RefCell::default(),
            num_buffered_max_stream_frames: Cell::default(),
        }
    }

    /// The zero value that replaces the manager when the connection closes.
    pub(super) fn release(&self) {
        *self.delegate.borrow_mut() = Weak::new();
        self.control_frames.take();
        self.pending_retransmissions.take();
        self.window_update_frames.take();
        self.last_control_frame_id.set(0);
        self.least_unacked.set(0);
        self.least_unsent.set(0);
        self.num_buffered_max_stream_frames.set(0);
    }

    fn delegate(&self) -> Option<Rc<Session>> {
        self.delegate.borrow().upgrade()
    }

    fn next_control_frame_id(&self) -> u32 {
        self.last_control_frame_id.add(1);
        self.last_control_frame_id.get()
    }

    fn on_error(&self, code: QuicErrorCode, details: String) {
        if let Some(delegate) = self.delegate() {
            delegate.on_control_frame_manager_error(code, details);
        }
    }

    /// m.delegate.err != nil
    fn has_delegate_error(&self) -> bool {
        self.delegate().map_or(true, |delegate| delegate.has_error())
    }

    pub(super) fn write_or_buffer_quic_frame(&self, f: QuicFrame<'static>) {
        // The delegate is released when the session is torn down.
        if self.has_delegate_error() {
            return;
        }
        let had_buffered_frames = self.has_buffered_frames();
        self.control_frames.borrow_mut().push_back(f);
        if self.control_frames.borrow().size() > MAX_NUM_CONTROL_FRAMES {
            self.on_error(
                Q_TOO_MANY_BUFFERED_CONTROL_FRAMES,
                format!(
                    "More than {}buffered control frames, least_unacked: {}, least_unsent_: {}",
                    MAX_NUM_CONTROL_FRAMES,
                    self.least_unacked.get(),
                    self.least_unsent.get()
                ),
            );
            return;
        }
        if had_buffered_frames {
            return;
        }
        self.write_buffered_frames(None);
    }

    pub(super) fn write_or_buffer_rst_stream(&self, id: u32, code: ResetStreamError, bytes_written: u64) {
        self.write_or_buffer_quic_frame(QuicFrame {
            control_id: self.next_control_frame_id(),
            typ: F_RST_STREAM,
            id,
            reset_code: code.internal,
            value: code.ietf_application_code,
            offset: bytes_written,
            ..Default::default()
        });
    }

    pub(super) fn write_or_buffer_window_update(&self, id: u32, byte_offset: u64) {
        let typ = if id == INVALID_STREAM_ID { F_MAX_DATA } else { F_MAX_STREAM_DATA };
        self.write_or_buffer_quic_frame(QuicFrame {
            control_id: self.next_control_frame_id(),
            typ,
            id,
            offset: byte_offset,
            ..Default::default()
        });
    }

    pub(super) fn write_or_buffer_blocked(&self, id: u32, byte_offset: u64) {
        let typ = if id == INVALID_STREAM_ID { F_DATA_BLOCKED } else { F_STREAM_DATA_BLOCKED };
        self.write_or_buffer_quic_frame(QuicFrame {
            control_id: self.next_control_frame_id(),
            typ,
            id,
            offset: byte_offset,
            ..Default::default()
        });
    }

    pub(super) fn write_or_buffer_streams_blocked(&self, stream_count: u32, unidirectional: bool) {
        let typ = if unidirectional { F_STREAMS_BLOCKED_UNIDIRECTIONAL } else { F_STREAMS_BLOCKED_BIDIRECTIONAL };
        self.write_or_buffer_quic_frame(QuicFrame {
            control_id: self.next_control_frame_id(),
            typ,
            stream_count,
            ..Default::default()
        });
    }

    pub(super) fn write_or_buffer_max_streams(&self, stream_count: u32, unidirectional: bool) {
        let typ = if unidirectional { F_MAX_STREAMS_UNIDIRECTIONAL } else { F_MAX_STREAMS_BIDIRECTIONAL };
        self.write_or_buffer_quic_frame(QuicFrame {
            control_id: self.next_control_frame_id(),
            typ,
            stream_count,
            ..Default::default()
        });
        self.num_buffered_max_stream_frames.add(1);
    }

    pub(super) fn write_or_buffer_stop_sending(&self, code: ResetStreamError, stream_id: u32) {
        self.write_or_buffer_quic_frame(QuicFrame {
            control_id: self.next_control_frame_id(),
            typ: F_STOP_SENDING,
            id: stream_id,
            reset_code: code.internal,
            value: code.ietf_application_code,
            ..Default::default()
        });
    }

    pub(super) fn write_or_buffer_retire_connection_id(&self, sequence_number: u64) {
        self.write_or_buffer_quic_frame(QuicFrame {
            control_id: self.next_control_frame_id(),
            typ: F_RETIRE_CONNECTION_ID,
            value: sequence_number,
            ..Default::default()
        });
    }

    pub(super) fn on_control_frame_sent(&self, f: &QuicFrame<'_>) {
        let id = f.control_id;
        if id == 0 {
            return;
        }
        if f.typ == F_MAX_DATA || f.typ == F_MAX_STREAM_DATA {
            let stream = f.id;
            let previous = self.window_update_frames.borrow().get(&stream).copied().unwrap_or(0);
            if previous != 0 && id > previous {
                self.on_control_frame_id_acked(previous);
            }
            self.window_update_frames.borrow_mut().insert(stream, id);
        }
        if self.pending_retransmissions.borrow_mut().erase(&id) {
            return;
        }
        if id > self.least_unsent.get() {
            self.on_error(Q_INTERNAL_ERROR, "Try to send control frames out of order".into());
            return;
        }
        self.least_unsent.add(1);
    }

    pub(super) fn on_control_frame_acked(&self, f: &FrameRecord) -> bool {
        if !self.on_control_frame_id_acked(f.control_id) {
            return false;
        }
        if f.typ == F_MAX_DATA || f.typ == F_MAX_STREAM_DATA {
            let mut frames = self.window_update_frames.borrow_mut();
            if frames.get(&f.id) == Some(&f.control_id) {
                frames.remove(&f.id);
            }
        }
        if (f.typ == F_MAX_STREAMS_BIDIRECTIONAL || f.typ == F_MAX_STREAMS_UNIDIRECTIONAL)
            && self.num_buffered_max_stream_frames.get() > 0
        {
            self.num_buffered_max_stream_frames.sub(1);
        }
        true
    }

    pub(super) fn on_control_frame_lost(&self, id: u32) {
        if id == 0 {
            return;
        }
        if id >= self.least_unsent.get() {
            self.on_error(Q_INTERNAL_ERROR, "Try to mark unsent control frame as lost".into());
            return;
        }
        if !self.is_control_frame_outstanding(id) {
            return;
        }
        let mut pending = self.pending_retransmissions.borrow_mut();
        if !pending.contains(&id) {
            pending.insert(id, true);
        }
    }

    pub(super) fn is_control_frame_outstanding(&self, id: u32) -> bool {
        if id == 0 {
            return false;
        }
        let least_unacked = self.least_unacked.get();
        let frames = self.control_frames.borrow();
        (id as u64) < least_unacked as u64 + frames.size() as u64
            && id >= least_unacked
            && frames.at((id - least_unacked) as usize).control_id != 0
    }

    pub(super) fn has_pending_retransmission(&self) -> bool {
        !self.pending_retransmissions.borrow().empty()
    }

    pub(super) fn willing_to_write(&self) -> bool {
        self.has_pending_retransmission() || self.has_buffered_frames()
    }

    pub(super) fn num_buffered_max_streams(&self) -> i32 {
        self.num_buffered_max_stream_frames.get()
    }

    pub(super) fn control_frame(&self, id: u32) -> QuicFrame<'static> {
        self.control_frames.borrow().at((id - self.least_unacked.get()) as usize).clone()
    }

    pub(super) fn next_pending_retransmission(&self) -> Option<QuicFrame<'static>> {
        let id = {
            let pending = self.pending_retransmissions.borrow();
            pending.key(pending.begin()?)
        };
        Some(self.control_frame(id))
    }

    pub(super) fn on_can_write(&self, p: &CurrentPacket) -> bool {
        if self.has_pending_retransmission() {
            return self.write_pending_retransmission(p);
        }
        self.write_buffered_frames(Some(p))
    }

    /// RetransmitControlFrame does not consume the head of the loss queue or
    /// advance leastUnsent. This control frame was already sent.
    pub(super) fn retransmit_control_frame(
        &self,
        flusher: &ScopedPacketFlusher,
        id: u32,
        typ: TransmissionType,
    ) -> bool {
        if id == 0 {
            return true;
        }
        if id >= self.least_unsent.get() {
            self.on_error(Q_INTERNAL_ERROR, "Try to retransmit unsent control frame".into());
            return false;
        }
        if !self.is_control_frame_outstanding(id) {
            return true;
        }
        let frame = self.control_frame(id);
        let Some(p) = flusher.application_packet(typ) else {
            return false;
        };
        self.delegate().is_some_and(|delegate| delegate.write_control_frame(Some(p), &frame, typ))
    }

    pub(super) fn write_buffered_frames(&self, p: Option<&CurrentPacket>) -> bool {
        while self.has_buffered_frames() {
            let frame_to_send = self.control_frame(self.least_unsent.get());
            let Some(delegate) = self.delegate() else {
                return false;
            };
            if !delegate.write_control_frame(p, &frame_to_send, TransmissionType::NotRetransmission) {
                return false;
            }
            self.on_control_frame_sent(&frame_to_send);
            if delegate.has_error() {
                return false;
            }
        }
        true
    }

    fn write_pending_retransmission(&self, p: &CurrentPacket) -> bool {
        while let Some(pending) = self.next_pending_retransmission() {
            let Some(delegate) = self.delegate() else {
                return false;
            };
            if !delegate.write_control_frame(Some(p), &pending, TransmissionType::LossRetransmission) {
                return false;
            }
            self.on_control_frame_sent(&pending);
            if delegate.has_error() {
                return false;
            }
        }
        true
    }

    fn on_control_frame_id_acked(&self, id: u32) -> bool {
        if id == 0 {
            return false;
        }
        if id >= self.least_unsent.get() {
            self.on_error(Q_INTERNAL_ERROR, "Try to ack unsent control frame".into());
            return false;
        }
        if !self.is_control_frame_outstanding(id) {
            return false;
        }
        let mut frames = self.control_frames.borrow_mut();
        frames.at_mut((id - self.least_unacked.get()) as usize).control_id = 0;
        self.pending_retransmissions.borrow_mut().erase(&id);
        while !frames.empty() && frames.front().control_id == 0 {
            frames.pop_front();
            self.least_unacked.add(1);
        }
        true
    }

    pub(super) fn has_buffered_frames(&self) -> bool {
        (self.least_unsent.get() as u64)
            < self.least_unacked.get() as u64 + self.control_frames.borrow().size() as u64
    }
}
