// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/http2_frame_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DecoderState {
    StartDecodingHeader,
    ResumeDecodingHeader,
    ResumeDecodingPayload,
    DiscardPayload,
}

/// Http2FrameDecoder. The listener is not stored (set_listener in QUICHE):
/// `decode_frame` takes the listener for the duration of the call.
pub struct FrameDecoder {
    pub(super) frame_decoder_state: FrameDecoderState,

    // QUICHE stores these in a union. A connection only has one frame
    // decoder, so keep its typed payload states inline without unsafe.
    pub(super) alt_svc_payload_decoder: AltSvcPayloadDecoder,
    pub(super) continuation_payload_decoder: ContinuationPayloadDecoder,
    pub(super) data_payload_decoder: DataPayloadDecoder,
    pub(super) go_away_payload_decoder: GoAwayPayloadDecoder,
    pub(super) headers_payload_decoder: HeadersPayloadDecoder,
    pub(super) ping_payload_decoder: PingPayloadDecoder,
    pub(super) priority_payload_decoder: PriorityPayloadDecoder,
    pub(super) priority_update_payload_decoder: PriorityUpdatePayloadDecoder,
    pub(super) push_promise_payload_decoder: PushPromisePayloadDecoder,
    pub(super) rst_stream_payload_decoder: RstStreamPayloadDecoder,
    pub(super) settings_payload_decoder: SettingsPayloadDecoder,
    pub(super) unknown_payload_decoder: UnknownPayloadDecoder,
    pub(super) window_update_payload_decoder: WindowUpdatePayloadDecoder,

    pub(super) state: DecoderState,
    pub(super) maximum_payload_size: usize,
}

impl Default for FrameDecoder {
    fn default() -> FrameDecoder {
        FrameDecoder::new()
    }
}

impl FrameDecoder {
    pub fn new() -> FrameDecoder {
        FrameDecoder {
            frame_decoder_state: FrameDecoderState::default(),
            alt_svc_payload_decoder: AltSvcPayloadDecoder::default(),
            continuation_payload_decoder: ContinuationPayloadDecoder,
            data_payload_decoder: DataPayloadDecoder::default(),
            go_away_payload_decoder: GoAwayPayloadDecoder::default(),
            headers_payload_decoder: HeadersPayloadDecoder::default(),
            ping_payload_decoder: PingPayloadDecoder::default(),
            priority_payload_decoder: PriorityPayloadDecoder::default(),
            priority_update_payload_decoder: PriorityUpdatePayloadDecoder::default(),
            push_promise_payload_decoder: PushPromisePayloadDecoder::default(),
            rst_stream_payload_decoder: RstStreamPayloadDecoder::default(),
            settings_payload_decoder: SettingsPayloadDecoder::default(),
            unknown_payload_decoder: UnknownPayloadDecoder,
            window_update_payload_decoder: WindowUpdatePayloadDecoder::default(),
            state: DecoderState::StartDecodingHeader,
            maximum_payload_size: DEFAULT_MAX_FRAME_SIZE as usize,
        }
    }

    pub fn set_maximum_payload_size(&mut self, n: usize) {
        self.maximum_payload_size = n;
    }
    pub fn is_discarding_payload(&self) -> bool {
        self.state == DecoderState::DiscardPayload
    }

    pub fn decode_frame(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        match self.state {
            DecoderState::StartDecodingHeader => {
                if self.frame_decoder_state.start_decoding_frame_header(db) {
                    return self.start_decoding_payload(db, listener);
                }
                self.state = DecoderState::ResumeDecodingHeader;
                DecodeStatus::DecodeInProgress
            }

            DecoderState::ResumeDecodingHeader => {
                if self.frame_decoder_state.resume_decoding_frame_header(db) {
                    return self.start_decoding_payload(db, listener);
                }
                DecodeStatus::DecodeInProgress
            }

            DecoderState::ResumeDecodingPayload => self.resume_decoding_payload(db, listener),

            DecoderState::DiscardPayload => self.discard_payload(db),
        }
    }

    pub fn remaining_payload(&self) -> usize {
        self.frame_decoder_state.remaining_payload
    }
    pub fn remaining_padding(&self) -> usize {
        self.frame_decoder_state.remaining_padding
    }

    pub(super) fn start_decoding_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let header = self.frame_decoder_state.frame_header;
        if !listener.on_frame_header(header) {
            self.state = DecoderState::DiscardPayload;
            self.frame_decoder_state.initialize_remainders();
            return DecodeStatus::DecodeError;
        }
        if header.payload_length as usize > self.maximum_payload_size {
            self.state = DecoderState::DiscardPayload;
            self.frame_decoder_state.initialize_remainders();
            listener.on_frame_size_error(header);
            return DecodeStatus::DecodeError;
        }

        // The listener sees the original flags. Each StartDecoding...Payload
        // applies its frame-specific mask only after that callback.
        //
        // The subset commits the bytes read from it to `db` when it goes out
        // of scope at the end of this function (DecodeBufferSubset's destructor).
        let mut subset = db.subset(header.payload_length as usize);
        let status = match header.r#type {
            FrameType::DATA => self.start_decoding_data_payload(&mut subset, listener),
            FrameType::HEADERS => self.start_decoding_headers_payload(&mut subset, listener),
            FrameType::PRIORITY => self.start_decoding_priority_payload(&mut subset, listener),
            FrameType::RST_STREAM => self.start_decoding_rst_stream_payload(&mut subset, listener),
            FrameType::SETTINGS => self.start_decoding_settings_payload(&mut subset, listener),
            FrameType::PUSH_PROMISE => {
                self.start_decoding_push_promise_payload(&mut subset, listener)
            }
            FrameType::PING => self.start_decoding_ping_payload(&mut subset, listener),
            FrameType::GO_AWAY => self.start_decoding_go_away_payload(&mut subset, listener),
            FrameType::WINDOW_UPDATE => {
                self.start_decoding_window_update_payload(&mut subset, listener)
            }
            FrameType::CONTINUATION => {
                self.start_decoding_continuation_payload(&mut subset, listener)
            }
            FrameType::ALT_SVC => self.start_decoding_alt_svc_payload(&mut subset, listener),
            FrameType::PRIORITY_UPDATE => {
                self.start_decoding_priority_update_payload(&mut subset, listener)
            }
            _ => self.start_decoding_unknown_payload(&mut subset, listener),
        };
        if status == DecodeStatus::DecodeDone {
            self.state = DecoderState::StartDecodingHeader;
            status
        } else if status == DecodeStatus::DecodeInProgress {
            self.state = DecoderState::ResumeDecodingPayload;
            status
        } else {
            self.state = DecoderState::DiscardPayload;
            status
        }
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let remaining = self.frame_decoder_state.remaining_total_payload();
        let mut subset = db.subset(remaining);
        let status = match self.frame_decoder_state.frame_header.r#type {
            FrameType::DATA => self.resume_decoding_data_payload(&mut subset, listener),
            FrameType::HEADERS => self.resume_decoding_headers_payload(&mut subset, listener),
            FrameType::PRIORITY => self.resume_decoding_priority_payload(&mut subset, listener),
            FrameType::RST_STREAM => self.resume_decoding_rst_stream_payload(&mut subset, listener),
            FrameType::SETTINGS => self.resume_decoding_settings_payload(&mut subset, listener),
            FrameType::PUSH_PROMISE => {
                self.resume_decoding_push_promise_payload(&mut subset, listener)
            }
            FrameType::PING => self.resume_decoding_ping_payload(&mut subset, listener),
            FrameType::GO_AWAY => self.resume_decoding_go_away_payload(&mut subset, listener),
            FrameType::WINDOW_UPDATE => {
                self.resume_decoding_window_update_payload(&mut subset, listener)
            }
            FrameType::CONTINUATION => {
                self.resume_decoding_continuation_payload(&mut subset, listener)
            }
            FrameType::ALT_SVC => self.resume_decoding_alt_svc_payload(&mut subset, listener),
            FrameType::PRIORITY_UPDATE => {
                self.resume_decoding_priority_update_payload(&mut subset, listener)
            }
            _ => self.resume_decoding_unknown_payload(&mut subset, listener),
        };
        if status == DecodeStatus::DecodeDone {
            self.state = DecoderState::StartDecodingHeader;
            status
        } else if status == DecodeStatus::DecodeInProgress {
            status
        } else {
            self.state = DecoderState::DiscardPayload;
            status
        }
    }

    pub(super) fn retain_flags(&mut self, valid_flags: u8) {
        self.frame_decoder_state.retain_flags(valid_flags);
    }

    pub(super) fn clear_flags(&mut self) {
        self.frame_decoder_state.clear_flags();
    }

    pub(super) fn start_decoding_alt_svc_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.clear_flags();
        self.alt_svc_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_alt_svc_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.alt_svc_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_continuation_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.retain_flags(FLAG_END_HEADERS);
        self.continuation_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_continuation_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.continuation_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_data_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.retain_flags(FLAG_END_STREAM | FLAG_PADDED);
        self.data_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_data_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.data_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_go_away_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.clear_flags();
        self.go_away_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_go_away_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.go_away_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_headers_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.retain_flags(FLAG_END_STREAM | FLAG_END_HEADERS | FLAG_PADDED | FLAG_PRIORITY);
        self.headers_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_headers_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.headers_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_ping_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.retain_flags(FLAG_ACK);
        self.ping_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_ping_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.ping_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_priority_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.clear_flags();
        self.priority_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_priority_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.priority_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_priority_update_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.clear_flags();
        self.priority_update_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_priority_update_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.priority_update_payload_decoder
            .resume_decoding_payload(&mut self.frame_decoder_state, db, listener)
    }

    pub(super) fn start_decoding_push_promise_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.retain_flags(FLAG_END_HEADERS | FLAG_PADDED);
        self.push_promise_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_push_promise_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.push_promise_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_rst_stream_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.clear_flags();
        self.rst_stream_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_rst_stream_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.rst_stream_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_settings_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.retain_flags(FLAG_ACK);
        self.settings_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_settings_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.settings_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_unknown_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.unknown_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_unknown_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.unknown_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn start_decoding_window_update_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.clear_flags();
        self.window_update_payload_decoder.start_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn resume_decoding_window_update_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        self.window_update_payload_decoder.resume_decoding_payload(
            &mut self.frame_decoder_state,
            db,
            listener,
        )
    }

    pub(super) fn discard_payload(&mut self, db: &mut DecodeBuffer<'_>) -> DecodeStatus {
        let state = &mut self.frame_decoder_state;
        state.remaining_payload += state.remaining_padding;
        state.remaining_padding = 0;
        let avail = state.available_payload(db);
        if avail > 0 {
            state.consume_payload(avail);
            db.advance_cursor(avail);
        }
        if state.remaining_payload == 0 {
            self.state = DecoderState::StartDecodingHeader;
            return DecodeStatus::DecodeDone;
        }
        DecodeStatus::DecodeInProgress
    }
}
