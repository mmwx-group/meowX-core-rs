// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/quic_spdy_client_session_base.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

impl SpdySession {
    /// OnSettingsFrame checks settings remembered from the previous connection
    /// before applying peer values. Store the serialized bytes for a new ticket
    /// only if all checks and the underlying OnSettingsFrame succeeded.
    pub fn on_settings_frame(&self, frame: &SettingsFrame) -> bool {
        if !self.was_zero_rtt_rejected.get() {
            let encoder = self.encoder();
            if self.max_outbound_header_list_size.get() != u64::MAX
                && !frame.contains_key(&SETTINGS_MAX_FIELD_SECTION_SIZE)
            {
                self.close_connection_with_details(
                    HTTP_ZERO_RTT_RESUMPTION_SETTINGS_MISMATCH,
                    "Server accepted 0-RTT but omitted non-default SETTINGS_MAX_FIELD_SECTION_SIZE",
                );
                return false;
            }
            if encoder.maximum_blocked_streams() != 0 && !frame.contains_key(&SETTINGS_QPACK_BLOCKED_STREAMS) {
                self.close_connection_with_details(
                    HTTP_ZERO_RTT_RESUMPTION_SETTINGS_MISMATCH,
                    "Server accepted 0-RTT but omitted non-default SETTINGS_QPACK_BLOCKED_STREAMS",
                );
                return false;
            }
            if encoder.maximum_dynamic_table_capacity() != 0 && !frame.contains_key(&SETTINGS_QPACK_MAX_TABLE_CAPACITY)
            {
                self.close_connection_with_details(
                    HTTP_ZERO_RTT_RESUMPTION_SETTINGS_MISMATCH,
                    "Server accepted 0-RTT but omitted non-default SETTINGS_QPACK_MAX_TABLE_CAPACITY",
                );
                return false;
            }
        }

        if !self.apply_settings_frame(frame) {
            return false;
        }

        if let Some(visitor) = self.control_stream_visitor() {
            visitor.on_application_state(&serialize_settings_frame(frame));
        }
        true
    }
}
