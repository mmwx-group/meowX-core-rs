// Copyright 2025 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_inlined_string_view.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// QuicInlinedStringView<16>. Retain the last byte tag, but keep ViewRep as an
/// owned allocation: the send buffer is the only owner of its slices.
#[derive(Clone, Debug, Default)]
pub(super) struct QuicInlinedStringView {
    inline: [u8; SEND_BUFFER_MAX_INLINED_SIZE + 1],
    external: Vec<u8>,
}

const NOT_INLINED_MARKER: u8 = 0xff;

impl QuicInlinedStringView {
    pub(super) fn new(source: Vec<u8>) -> QuicInlinedStringView {
        let mut s = QuicInlinedStringView::default();
        if source.is_empty() {
            s.clear();
            return s;
        }
        if source.len() > SEND_BUFFER_MAX_INLINED_SIZE {
            s.external = source;
            s.set_last_byte(NOT_INLINED_MARKER);
            return s;
        }
        s.inline[..source.len()].copy_from_slice(&source);
        s.set_last_byte(source.len() as u8);
        s
    }

    pub(super) fn is_inlined(&self) -> bool {
        self.last_byte() != NOT_INLINED_MARKER
    }

    pub(super) fn size(&self) -> usize {
        if self.is_inlined() {
            return self.last_byte() as usize;
        }
        self.external.len()
    }

    pub(super) fn empty(&self) -> bool {
        self.size() == 0
    }

    pub(super) fn view(&self) -> &[u8] {
        if !self.is_inlined() {
            return &self.external;
        }
        &self.inline[..self.size()]
    }

    pub(super) fn clear(&mut self) {
        self.set_last_byte(0);
        self.external = Vec::new();
    }

    pub(super) fn last_byte(&self) -> u8 {
        self.inline[SEND_BUFFER_MAX_INLINED_SIZE]
    }

    fn set_last_byte(&mut self, b: u8) {
        self.inline[SEND_BUFFER_MAX_INLINED_SIZE] = b;
    }
}
