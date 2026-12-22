// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/quic_receive_control_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::{Rc, Weak};

use super::super::{parse_priority_field_value, qpack};
use super::*;

pub trait ControlStreamVisitor {
    fn on_http3_go_away(&self, id: u64);
    fn on_application_state(&self, data: &[u8]);
    fn on_origin_frame(&self, frame: OriginFrame);
    fn on_accept_ch_frame(&self, frame: AcceptCHFrame);
    fn on_accept_ch_frame_received_via_alps(&self, frame: AcceptCHFrame);
}

pub struct ReceiveControlStream {
    sequencer: Rc<dyn qpack::StreamSequencer>,
    settings_frame_received: Cell<bool>,
    pub(super) decoder: Decoder,
    spdy_session: Weak<SpdySession>,
}

impl ReceiveControlStream {
    pub fn new(pending: Rc<dyn qpack::StreamSequencer>, spdy_session: &Rc<SpdySession>) -> ReceiveControlStream {
        ReceiveControlStream {
            sequencer: pending,
            settings_frame_received: Cell::new(false),
            decoder: Decoder::new(),
            spdy_session: Rc::downgrade(spdy_session),
        }
    }

    /// on_data_available holds the session for as long as the decoder runs.
    fn session(&self) -> Rc<SpdySession> {
        self.spdy_session.upgrade().expect("HTTP/3 session released while decoding its control stream")
    }

    fn validate_frame_type(&self, frame_type: FrameType) -> bool {
        let session = self.session();
        if frame_type == FrameType::DATA || frame_type == FrameType::HEADERS || frame_type == FrameType::MAX_PUSH_ID {
            session.on_stream_error(
                HTTP_FRAME_UNEXPECTED_ON_CONTROL_STREAM,
                &format!("Invalid frame type {} received on control stream.", frame_type.0 as i32),
            );
            return false;
        }

        if self.settings_frame_received.get() {
            if frame_type == FrameType::SETTINGS {
                session.on_stream_error(
                    HTTP_INVALID_FRAME_SEQUENCE_ON_CONTROL_STREAM,
                    "SETTINGS frame can only be received once.",
                );
                return false;
            }
            return true;
        }

        if frame_type == FrameType::SETTINGS {
            self.settings_frame_received.set(true);
            return true;
        }
        session.on_stream_error(
            HTTP_MISSING_SETTINGS_FRAME,
            &format!(
                "First frame received on control stream is type {}, but it must be SETTINGS.",
                frame_type.0 as i32
            ),
        );
        false
    }
}

impl ReceiveStream for ReceiveControlStream {
    fn on_data_available(&self) {
        let Some(session) = self.spdy_session.upgrade() else {
            return;
        };
        while session.is_connected() && self.decoder.error_code() == NO_ERROR {
            let iov = self.sequencer.get_readable_region();
            if iov.is_empty() {
                return;
            }
            let processed_bytes = self.decoder.process_input(&iov, self);
            self.sequencer.mark_consumed(processed_bytes as u64);
            if !session.is_connected() {
                return;
            }
        }
    }
}

impl Visitor for ReceiveControlStream {
    fn on_error(&self, decoder: &Decoder) {
        self.session().on_stream_error(decoder.error_code(), &decoder.error_detail());
    }
    fn on_max_push_id_frame(&self) -> bool {
        self.validate_frame_type(FrameType::MAX_PUSH_ID)
    }
    fn on_go_away_frame(&self, frame: GoAwayFrame) -> bool {
        if !self.validate_frame_type(FrameType::GO_AWAY) {
            return false;
        }
        self.session().on_http3_go_away(frame.id);
        true
    }
    fn on_settings_frame_start(&self, _: u64) -> bool {
        self.validate_frame_type(FrameType::SETTINGS)
    }
    fn on_settings_frame(&self, frame: SettingsFrame) -> bool {
        self.session().on_settings_frame(&frame)
    }
    fn on_data_frame_start(&self, _: u64, _: u64) -> bool {
        self.validate_frame_type(FrameType::DATA)
    }
    fn on_data_frame_payload(&self, _: &[u8]) -> bool {
        false
    }
    fn on_data_frame_end(&self) -> bool {
        false
    }
    fn on_headers_frame_start(&self, _: u64, _: u64) -> bool {
        self.validate_frame_type(FrameType::HEADERS)
    }
    fn on_headers_frame_payload(&self, _: &[u8]) -> bool {
        false
    }
    fn on_headers_frame_end(&self) -> bool {
        false
    }
    fn on_priority_update_frame_start(&self, _: u64) -> bool {
        self.validate_frame_type(FrameType::PRIORITY_UPDATE_REQUEST_STREAM)
    }
    fn on_priority_update_frame(&self, frame: PriorityUpdateFrame) -> bool {
        let session = self.session();
        let Some(priority) = parse_priority_field_value(&frame.priority_field_value) else {
            session.on_stream_error(INVALID_PRIORITY_UPDATE, "Invalid PRIORITY_UPDATE frame payload.");
            return false;
        };
        let stream_id = frame.prioritized_element_id as u32;
        session.on_priority_update_for_request_stream(stream_id, priority)
    }
    fn on_origin_frame_start(&self, _: u64) -> bool {
        self.validate_frame_type(FrameType::ORIGIN)
    }
    fn on_origin_frame(&self, frame: OriginFrame) -> bool {
        self.session().on_origin_frame(frame);
        false
    }
    fn on_accept_ch_frame_start(&self, _: u64) -> bool {
        self.validate_frame_type(FrameType::ACCEPT_CH)
    }
    fn on_accept_ch_frame(&self, frame: AcceptCHFrame) -> bool {
        self.session().on_accept_ch_frame(frame);
        true
    }
    fn on_web_transport_stream_frame_type(&self, _: u64, _: u64) {}
    fn on_metadata_frame_start(&self, _: u64, _: u64) -> bool {
        self.validate_frame_type(FrameType::METADATA)
    }
    fn on_metadata_frame_payload(&self, _: &[u8]) -> bool {
        true
    }
    fn on_metadata_frame_end(&self) -> bool {
        true
    }
    fn on_unknown_frame_start(&self, frame_type: FrameType, _: u64, _: u64) -> bool {
        // HttpDecoder keeps all 62 bits. ValidateFrameType receives the result
        // of static_cast<HttpFrameType>, whose underlying type is a 32-bit int.
        self.validate_frame_type(FrameType(frame_type.0 as u32 as u64))
    }
    fn on_unknown_frame_payload(&self, _: &[u8]) -> bool {
        true
    }
    fn on_unknown_frame_end(&self) -> bool {
        true
    }
}
