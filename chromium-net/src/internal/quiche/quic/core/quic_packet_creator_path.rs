// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_packet_creator.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

impl PacketCreator {
    /// `capacity` is the length of the datagram buffer.
    pub(super) fn serialize_path_response_connectivity_probing_packet(
        &self,
        capacity: usize,
        payloads: &[Vec<u8>],
        padded: bool,
    ) -> Option<SerializedPacket> {
        self.packet.borrow_mut().remove_soft_max_packet_length();
        let mut h = self.fill_packet_header(EncryptionLevel::Application, self.packet_number_length.get());
        self.assign_packet_number(&mut h);
        let mut dst = vec![0; capacity];
        let max_plaintext_size = self.framer.get_max_plaintext_size(capacity);
        let length = self.build_path_response_packet(&h, &mut dst[..max_plaintext_size], payloads, padded);
        self.encrypt_probing_packet(&h, length, dst)
    }

    pub(super) fn build_path_response_packet(
        &self,
        h: &PacketHeader,
        dst: &mut [u8],
        payloads: &[Vec<u8>],
        padded: bool,
    ) -> usize {
        if payloads.is_empty() {
            return 0;
        }
        let mut frames = Vec::with_capacity(payloads.len() + 1);
        for payload in payloads {
            frames.push(QuicFrame { typ: F_PATH_RESPONSE, data: payload.as_slice().into(), ..Default::default() });
        }
        if padded {
            frames.push(QuicFrame { typ: F_PADDING, value: u64::MAX, ..Default::default() });
        }
        self.framer.build_data_packet(h, &frames, dst, EncryptionLevel::Application)
    }
}
