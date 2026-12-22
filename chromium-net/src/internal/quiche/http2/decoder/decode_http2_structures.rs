// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/decode_http2_structures.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

impl FrameHeader {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        self.payload_length = b.decode_uint24();
        self.r#type = FrameType(b.decode_uint8());
        self.flags = b.decode_uint8();
        self.stream_id = b.decode_uint31();
    }
}

impl PriorityFields {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        let stream_id_and_flag = b.decode_uint32();
        self.stream_dependency = stream_id_and_flag & STREAM_ID_MASK;
        if self.stream_dependency == stream_id_and_flag {
            self.is_exclusive = false;
        } else {
            self.is_exclusive = true;
        }
        self.weight = b.decode_uint8() as u32 + 1;
    }
}

impl RstStreamFields {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        self.error_code = ErrorCode(b.decode_uint32());
    }
}

impl SettingFields {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        self.parameter = SettingsParameter(b.decode_uint16());
        self.value = b.decode_uint32();
    }
}

impl PushPromiseFields {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        self.promised_stream_id = b.decode_uint31();
    }
}

impl PingFields {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        let n = self.0.len();
        self.0.copy_from_slice(&b.cursor()[..n]);
        b.advance_cursor(n);
    }
}

impl GoAwayFields {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        self.last_stream_id = b.decode_uint31();
        self.error_code = ErrorCode(b.decode_uint32());
    }
}

impl WindowUpdateFields {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        self.window_size_increment = b.decode_uint31();
    }
}

impl PriorityUpdateFields {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        self.prioritized_stream_id = b.decode_uint31();
    }
}

impl AltSvcFields {
    pub(super) fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
        self.origin_length = b.decode_uint16();
    }
}
