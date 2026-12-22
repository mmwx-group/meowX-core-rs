// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_stream_id_manager.cc and uber_quic_stream_id_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Weak;

use super::*;

pub(super) const STREAM_ID_DELTA: u32 = 4;
pub(super) const INVALID_STREAM_ID: u32 = MAX_QUIC_STREAM_ID;

/// QuicStreamIdManager::DelegateInterface. The session implements it.
pub(super) trait StreamIDManagerDelegate {
    fn can_send_max_streams(&self) -> bool;
    fn send_max_streams(&self, stream_count: u32, unidirectional: bool);
}

/// Sending MAX_STREAMS can reenter the session, so the methods take a shared
/// reference.
pub(super) struct StreamIDManager {
    pub(super) delegate: Weak<dyn StreamIDManagerDelegate>,
    pub(super) unidirectional: bool,

    pub(super) outgoing_max_streams: Cell<u32>,
    pub(super) next_outgoing_stream_id: Cell<u32>,
    pub(super) outgoing_stream_count: Cell<u32>,

    pub(super) incoming_actual_max_streams: Cell<u32>,
    pub(super) incoming_advertised_max_streams: Cell<u32>,
    pub(super) incoming_initial_max_open_streams: Cell<u32>,
    pub(super) incoming_stream_count: Cell<u32>,
    pub(super) available_streams: RefCell<HashSet<u32>>,
    pub(super) largest_peer_created_stream_id: Cell<u32>,
}

impl StreamIDManager {
    pub(super) fn new(
        delegate: Weak<dyn StreamIDManagerDelegate>,
        unidirectional: bool,
        max_allowed_outgoing_streams: u32,
        max_allowed_incoming_streams: u32,
    ) -> StreamIDManager {
        let m = StreamIDManager {
            delegate,
            unidirectional,
            outgoing_max_streams: Cell::new(max_allowed_outgoing_streams),
            next_outgoing_stream_id: Cell::default(),
            outgoing_stream_count: Cell::default(),
            incoming_actual_max_streams: Cell::new(max_allowed_incoming_streams),
            incoming_advertised_max_streams: Cell::new(max_allowed_incoming_streams),
            incoming_initial_max_open_streams: Cell::new(max_allowed_incoming_streams),
            incoming_stream_count: Cell::default(),
            available_streams: RefCell::default(),
            largest_peer_created_stream_id: Cell::new(INVALID_STREAM_ID),
        };
        m.next_outgoing_stream_id.set(m.get_first_outgoing_stream_id());
        m
    }

    fn delegate_can_send_max_streams(&self) -> bool {
        self.delegate.upgrade().is_some_and(|delegate| delegate.can_send_max_streams())
    }

    pub(super) fn on_streams_blocked_frame(&self, f: &QuicFrame<'_>) -> Result<(), String> {
        if f.stream_count > self.incoming_advertised_max_streams.get() {
            return Err(format!(
                "StreamsBlockedFrame's stream count {} exceeds incoming max stream {}",
                f.stream_count,
                self.incoming_advertised_max_streams.get()
            ));
        }
        if self.incoming_advertised_max_streams.get() == self.incoming_actual_max_streams.get() {
            return Ok(());
        }
        if f.stream_count < self.incoming_actual_max_streams.get() && self.delegate_can_send_max_streams() {
            self.send_max_streams_frame();
        }
        Ok(())
    }

    pub(super) fn maybe_allow_new_outgoing_streams(&self, mut max_open_streams: u32) -> bool {
        if max_open_streams <= self.outgoing_max_streams.get() {
            return false;
        }
        if max_open_streams > MAX_STREAM_COUNT {
            max_open_streams = MAX_STREAM_COUNT;
        }
        self.outgoing_max_streams.set(max_open_streams);
        true
    }

    pub(super) fn set_max_open_incoming_streams(&self, max_open_streams: u32) {
        self.incoming_actual_max_streams.set(max_open_streams);
        self.incoming_advertised_max_streams.set(max_open_streams);
        self.incoming_initial_max_open_streams.set(max_open_streams);
    }

    pub(super) fn maybe_send_max_streams_frame(&self) {
        if self.incoming_advertised_max_streams.get().wrapping_sub(self.incoming_stream_count.get())
            > self.incoming_initial_max_open_streams.get() / 2
        {
            return;
        }
        if self.delegate_can_send_max_streams()
            && self.incoming_advertised_max_streams.get() < self.incoming_actual_max_streams.get()
        {
            self.send_max_streams_frame();
        }
    }

    pub(super) fn send_max_streams_frame(&self) {
        self.incoming_advertised_max_streams.set(self.incoming_actual_max_streams.get());
        if let Some(delegate) = self.delegate.upgrade() {
            delegate.send_max_streams(self.incoming_advertised_max_streams.get(), self.unidirectional);
        }
    }

    pub(super) fn on_stream_closed(&self, id: u32) {
        if is_outgoing_stream_id(id) {
            return;
        }
        if self.incoming_actual_max_streams.get() == MAX_STREAM_COUNT {
            return;
        }
        self.incoming_actual_max_streams.add(1);
        self.maybe_send_max_streams_frame();
    }

    pub(super) fn get_next_outgoing_stream_id(&self) -> u32 {
        let id = self.next_outgoing_stream_id.get();
        self.next_outgoing_stream_id.set(id.wrapping_add(STREAM_ID_DELTA));
        self.outgoing_stream_count.add(1);
        id
    }

    pub(super) fn can_open_next_outgoing_stream(&self) -> bool {
        self.outgoing_stream_count.get() < self.outgoing_max_streams.get()
    }

    pub(super) fn maybe_increase_largest_peer_stream_id(&self, stream_id: u32) -> Result<(), String> {
        // QUICHE uses 32-bit QuicStreamId and QuicStreamCount. The framer has
        // checked the wire value before delivering the frame.
        if self.available_streams.borrow_mut().remove(&stream_id) {
            return Ok(());
        }
        let mut least_new_stream_id = self.get_first_incoming_stream_id();
        if self.largest_peer_created_stream_id.get() != INVALID_STREAM_ID {
            least_new_stream_id = self.largest_peer_created_stream_id.get().wrapping_add(STREAM_ID_DELTA);
        }
        let stream_count_increment = stream_id.wrapping_sub(least_new_stream_id) / STREAM_ID_DELTA + 1;
        if self.incoming_stream_count.get().wrapping_add(stream_count_increment)
            > self.incoming_advertised_max_streams.get()
        {
            return Err(format!(
                "Stream id {} would exceed stream count limit {}",
                stream_id,
                self.incoming_advertised_max_streams.get()
            ));
        }
        let mut available_streams = self.available_streams.borrow_mut();
        let mut id = least_new_stream_id;
        while id < stream_id {
            available_streams.insert(id);
            id = id.wrapping_add(STREAM_ID_DELTA);
        }
        self.incoming_stream_count.add(stream_count_increment);
        self.largest_peer_created_stream_id.set(stream_id);
        Ok(())
    }

    pub(super) fn is_available_stream(&self, id: u32) -> bool {
        if is_outgoing_stream_id(id) {
            return id >= self.next_outgoing_stream_id.get();
        }
        let largest = self.largest_peer_created_stream_id.get();
        if largest == INVALID_STREAM_ID || id > largest {
            return true;
        }
        self.available_streams.borrow().contains(&id)
    }

    pub(super) fn get_first_outgoing_stream_id(&self) -> u32 {
        if self.unidirectional {
            return 2;
        }
        0
    }

    pub(super) fn get_first_incoming_stream_id(&self) -> u32 {
        if self.unidirectional {
            return 3;
        }
        1
    }
}
