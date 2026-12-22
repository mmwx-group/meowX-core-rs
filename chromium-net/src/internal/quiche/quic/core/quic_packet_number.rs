// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_packet_number.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// QuicPacketNumber arithmetic uses u64. The sentinel is the same as
/// QuicPacketNumber::UninitializedPacketNumber.
pub(super) const NO_PACKET_NUMBER: u64 = u64::MAX;

pub(super) fn update_max_packet_number(number: &mut u64, new_value: u64) {
    if new_value == NO_PACKET_NUMBER {
        return;
    }
    if *number == NO_PACKET_NUMBER {
        *number = new_value;
    } else if new_value > *number {
        *number = new_value;
    }
}

pub(super) fn packet_number_to_string(number: u64) -> String {
    if number == NO_PACKET_NUMBER {
        return "uninitialized".to_string();
    }
    number.to_string()
}
