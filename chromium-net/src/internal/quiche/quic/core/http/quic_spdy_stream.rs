// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/quic_spdy_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::ops::Range;
use std::rc::{Rc, Weak};

use super::super::qpack::{self, DecodedHeadersAccumulator, DecodedHeadersVisitor, QuicHeaderList};
use super::super::{HttpStreamPriority, QuicError, StreamReadState, DEFAULT_INCREMENTAL, DEFAULT_URGENCY};
use super::*;
use crate::internal::quiche::common::{simple_atoi, DataReader, HttpHeaderBlock};
use crate::internal::quiche::http2;

/// HttpDecoderVisitor forwards request frames to its stream. Only the
/// IETF QUIC path is reachable on this connection.
struct HttpDecoderVisitor<'a> {
    stream: &'a SpdyStream,
    /// The input of this process_input call and its stream offset.
    region: &'a [u8],
    offset: u64,
}

impl HttpDecoderVisitor<'_> {
    /// The stream offsets of a payload view into the region.
    fn offsets(&self, payload: &[u8]) -> Range<u64> {
        let start = self.offset + (payload.as_ptr() as usize - self.region.as_ptr() as usize) as u64;
        start..start + payload.len() as u64
    }

    fn close_connection_on_wrong_frame(&self, frame_type: &str) -> bool {
        self.stream.on_unrecoverable_error(
            HTTP_FRAME_UNEXPECTED_ON_SPDY_STREAM,
            &format!("{frame_type} frame received on data stream"),
        );
        false
    }
}

impl Visitor for HttpDecoderVisitor<'_> {
    fn on_error(&self, decoder: &Decoder) {
        self.stream.on_unrecoverable_error(decoder.error_code(), &decoder.error_detail());
    }
    fn on_max_push_id_frame(&self) -> bool {
        self.close_connection_on_wrong_frame("Max Push Id")
    }
    fn on_go_away_frame(&self, _: GoAwayFrame) -> bool {
        self.close_connection_on_wrong_frame("Goaway")
    }
    fn on_settings_frame_start(&self, _: u64) -> bool {
        self.close_connection_on_wrong_frame("Settings")
    }
    fn on_settings_frame(&self, _: SettingsFrame) -> bool {
        self.close_connection_on_wrong_frame("Settings")
    }
    fn on_data_frame_start(&self, header_length: u64, payload_length: u64) -> bool {
        self.stream.on_data_frame_start(header_length, payload_length)
    }
    fn on_data_frame_payload(&self, payload: &[u8]) -> bool {
        self.stream.on_data_frame_payload(self.offsets(payload))
    }
    fn on_data_frame_end(&self) -> bool {
        self.stream.on_data_frame_end()
    }
    fn on_headers_frame_start(&self, header_length: u64, payload_length: u64) -> bool {
        self.stream.on_headers_frame_start(header_length, payload_length)
    }
    fn on_headers_frame_payload(&self, payload: &[u8]) -> bool {
        self.stream.on_headers_frame_payload(payload)
    }
    fn on_headers_frame_end(&self) -> bool {
        self.stream.on_headers_frame_end()
    }
    fn on_priority_update_frame_start(&self, _: u64) -> bool {
        self.close_connection_on_wrong_frame("Priority update")
    }
    fn on_priority_update_frame(&self, _: PriorityUpdateFrame) -> bool {
        self.close_connection_on_wrong_frame("Priority update")
    }
    fn on_origin_frame_start(&self, _: u64) -> bool {
        self.close_connection_on_wrong_frame("ORIGIN")
    }
    fn on_origin_frame(&self, _: OriginFrame) -> bool {
        self.close_connection_on_wrong_frame("ORIGIN")
    }
    fn on_accept_ch_frame_start(&self, _: u64) -> bool {
        self.close_connection_on_wrong_frame("ACCEPT_CH")
    }
    fn on_accept_ch_frame(&self, _: AcceptCHFrame) -> bool {
        self.close_connection_on_wrong_frame("ACCEPT_CH")
    }
    fn on_web_transport_stream_frame_type(&self, _: u64, _: u64) {
        // This session never enables WebTransport stream parsing.
    }
    fn on_metadata_frame_start(&self, header_length: u64, payload_length: u64) -> bool {
        self.stream.on_metadata_frame_start(header_length, payload_length)
    }
    fn on_metadata_frame_payload(&self, payload: &[u8]) -> bool {
        self.stream.on_metadata_frame_payload(payload)
    }
    fn on_metadata_frame_end(&self) -> bool {
        self.stream.on_metadata_frame_end()
    }
    fn on_unknown_frame_start(&self, frame_type: FrameType, header_length: u64, payload_length: u64) -> bool {
        self.stream.on_unknown_frame_start(frame_type, header_length, payload_length)
    }
    fn on_unknown_frame_payload(&self, payload: &[u8]) -> bool {
        self.stream.on_unknown_frame_payload(payload)
    }
    fn on_unknown_frame_end(&self) -> bool {
        self.stream.on_unknown_frame_end()
    }
}

/// The stream sequencer keeps received bytes until mark_consumed. Its
/// read cursor can lag behind the decoder by the length of unread DATA.
pub trait RequestSequencer {
    /// Replaces `region` with the bytes readable at `offset`. It is empty
    /// when none have arrived. A copy, since decoding it can close the stream.
    fn peek_region(&self, offset: u64, region: &mut Vec<u8>) -> Result<(), QuicError>;
    /// Copies unread body bytes. False if the sequencer released them.
    fn copy_body(&self, offset: u64, dst: &mut [u8]) -> bool;
    fn mark_consumed(&self, n: u64);
    fn read_state(&self) -> StreamReadState;
    fn reset_with_error(&self, code: u64);
}

/// `Flusher` ends the packet flush scope when dropped.
pub trait HeadersWriter {
    type Flusher;
    fn write_headers_frame(&self, header: &[u8], encoded_headers: &[u8], fin: bool) -> Result<(), QuicError>;
    fn scoped_packet_flusher(&self) -> Self::Flusher;
}

pub trait BodyWriter {
    fn write_or_buffer_body(&self, header: &[u8], body: &[u8], fin: bool) -> Result<usize, QuicError>;
}

/// StreamVisitor is implemented by QuicChromiumClientStream. The owning
/// session serializes every callback, including QPACK unblocking.
pub trait StreamVisitor {
    fn on_initial_headers_complete(&self, headers: QuicHeaderList, frame_len: u64);
    fn on_trailing_headers_complete(&self, trailers: HttpHeaderBlock, frame_len: u64);
    fn on_headers_unblocked(&self, result: Result<(), QuicError>);
    fn on_body_available(&self);
}

pub struct SpdyStream {
    weak_self: Weak<SpdyStream>,
    sequencer: Rc<dyn RequestSequencer>,
    /// The first local reset code, or zero.
    pub reset_code: Cell<u64>,
    pub(super) id: u64,
    read_side_closed: Cell<bool>,
    spdy_session: Rc<SpdySession>,
    on_body_available_called_because_sequencer_is_closed: Cell<bool>,
    visitor: Weak<dyn StreamVisitor>,
    blocked_on_decoding_headers: Cell<bool>,
    pub(super) headers_decompressed: Cell<bool>,
    header_list_size_limit_exceeded: Cell<bool>,
    pub(super) header_list: RefCell<QuicHeaderList>,
    headers_payload_length: Cell<u64>,
    trailers_decompressed: Cell<bool>,
    trailers_consumed: Cell<bool>,
    pub(super) qpack_decoded_headers_accumulator: RefCell<Option<Rc<DecodedHeadersAccumulator>>>,
    decoder: Decoder,
    body_manager: RefCell<StreamBodyManager>,
    sequencer_offset: Cell<u64>,
    is_decoder_processing_input: Cell<bool>,
    last_sent_priority: Cell<HttpStreamPriority>,
    pub(super) datagram_visitor: RefCell<Option<Rc<dyn Http3DatagramVisitor>>>,
    invalid_request_details: RefCell<String>,
}

impl SpdyStream {
    pub fn new(
        session: &Rc<SpdySession>,
        id: u64,
        sequencer: Rc<dyn RequestSequencer>,
        visitor: Weak<dyn StreamVisitor>,
    ) -> Rc<SpdyStream> {
        Rc::new_cyclic(|weak_self| SpdyStream {
            weak_self: weak_self.clone(),
            sequencer,
            reset_code: Cell::new(0),
            id,
            read_side_closed: Cell::new(false),
            spdy_session: session.clone(),
            on_body_available_called_because_sequencer_is_closed: Cell::new(false),
            visitor,
            blocked_on_decoding_headers: Cell::new(false),
            headers_decompressed: Cell::new(false),
            header_list_size_limit_exceeded: Cell::new(false),
            header_list: RefCell::default(),
            headers_payload_length: Cell::new(0),
            trailers_decompressed: Cell::new(false),
            trailers_consumed: Cell::new(false),
            qpack_decoded_headers_accumulator: RefCell::new(None),
            decoder: Decoder::new(),
            body_manager: RefCell::default(),
            sequencer_offset: Cell::new(0),
            is_decoder_processing_input: Cell::new(false),
            last_sent_priority: Cell::new(HttpStreamPriority {
                urgency: DEFAULT_URGENCY,
                incremental: DEFAULT_INCREMENTAL,
            }),
            datagram_visitor: RefCell::new(None),
            invalid_request_details: RefCell::default(),
        })
    }

    pub fn write_headers<W: HeadersWriter>(
        &self,
        writer: &W,
        header_block: &HttpHeaderBlock,
        fin: bool,
    ) -> Result<usize, QuicError> {
        // QPACK instructions and request-stream HEADERS share a packet flusher.
        let _flush = writer.scoped_packet_flusher();
        self.write_headers_impl(writer, header_block, fin)
    }

    /// The transport holds one packet flusher over WriteDataFrameHeader and
    /// WriteOrBufferData.
    pub fn write_or_buffer_body(&self, writer: &impl BodyWriter, data: &[u8], fin: bool) -> Result<usize, QuicError> {
        if data.is_empty() {
            return writer.write_or_buffer_body(&[], data, fin);
        }
        let header = serialize_data_frame_header(data.len() as u64);
        writer.write_or_buffer_body(&header, data, fin)
    }

    pub fn readv(&self, iov: &mut [&mut [u8]]) -> usize {
        let mut bytes_read = 0;
        let copy = |offset, dst: &mut [u8]| self.sequencer.copy_body(offset, dst);
        let consumed = self.body_manager.borrow_mut().read_body(copy, iov, &mut bytes_read);
        self.sequencer.mark_consumed(consumed);
        bytes_read
    }

    pub fn is_done_reading(&self) -> bool {
        let state = self.sequencer.read_state();
        let done_reading_headers = self.finished_reading_headers();
        let done_reading_body = state.sequencer_closed;
        let done_reading_trailers = self.finished_reading_trailers(state.fin_received);
        done_reading_headers && done_reading_body && done_reading_trailers
    }

    pub fn has_bytes_to_read(&self) -> bool {
        self.body_manager.borrow().has_bytes_to_read()
    }
    pub fn trailers_decompressed(&self) -> bool {
        self.trailers_decompressed.get()
    }
    pub fn mark_trailers_consumed(&self) {
        self.trailers_consumed.set(true);
    }

    pub fn consume_header_list(&self) {
        self.header_list.borrow_mut().clear();
        if !self.finished_reading_headers() {
            return;
        }
        self.maybe_notify_body_available(self.sequencer.read_state().sequencer_closed);
    }

    /// The common tail of ConsumeHeaderList and OnDataAvailable.
    fn maybe_notify_body_available(&self, sequencer_closed: bool) {
        if self.has_bytes_to_read() {
            self.handle_body_available();
            return;
        }
        if sequencer_closed && !self.on_body_available_called_because_sequencer_is_closed.replace(true) {
            self.handle_body_available();
        }
    }

    fn next_header_is_trailer(&self) -> bool {
        self.headers_decompressed.get()
    }

    fn on_stream_header_list(&self, frame_len: u64, header_list: QuicHeaderList) {
        // The upstream User-Agent notification is only used to start an
        // optional loss detection tuner. Chromium does not install one.
        if self.header_list_size_limit_exceeded.get() {
            self.on_headers_too_large();
            if self.is_done_reading() {
                return;
            }
        }
        if !self.next_header_is_trailer() {
            if let Some(visitor) = self.visitor.upgrade() {
                visitor.on_initial_headers_complete(header_list, frame_len);
            }
        } else {
            self.on_trailing_headers_complete(frame_len, &header_list);
        }
    }

    /// QuicStream::OnUnrecoverableError (quic/core/quic_stream.cc).
    /// The stream delegate is always the owning HTTP/3 session.
    fn on_unrecoverable_error(&self, code: ErrorCode, details: &str) {
        self.spdy_session.on_stream_error(code, details);
    }

    pub fn maybe_send_priority_update_frame(&self, priority: HttpStreamPriority) -> Result<(), QuicError> {
        if self.last_sent_priority.get() == priority {
            return Ok(());
        }
        self.last_sent_priority.set(priority);
        self.spdy_session.write_http3_priority_update(self.id as u32, priority)
    }

    fn on_headers_too_large(&self) {
        self.reset_with_error(HEADERS_TOO_LARGE);
    }

    pub fn on_initial_headers_complete(&self, header_list: &QuicHeaderList, _frame_len: u64) {
        self.headers_decompressed.set(true);
        // QuicHeaderList copy assignment retains a private sequence.
        self.header_list.replace(header_list.clone());
        let header_too_large = self.header_list_size_limit_exceeded.get();
        if !are_header_field_values_valid(header_list) {
            self.on_invalid_headers();
            return;
        }
        if !header_too_large && !self.validate_received_headers(header_list) {
            // quic_act_upon_invalid_header is enabled for this client.
            self.on_invalid_headers();
        }
        // No WebTransport or server-side priority handling. QPACK delivers
        // the header list with fin=false before returning to the derived stream.
    }

    pub fn set_headers_decompressed(&self, value: bool) {
        self.headers_decompressed.set(value);
    }

    fn on_trailing_headers_complete(&self, frame_len: u64, header_list: &QuicHeaderList) {
        let mut received_trailers = HttpHeaderBlock::new();
        if !copy_and_validate_trailers(header_list, &mut received_trailers) {
            self.spdy_session.on_stream_error(INVALID_HEADERS_STREAM_DATA, "Trailers are malformed");
            return;
        }
        self.trailers_decompressed.set(true);
        if let Some(visitor) = self.visitor.upgrade() {
            visitor.on_trailing_headers_complete(received_trailers, frame_len);
        }
    }

    /// QuicSpdyStream::OnStreamReset. The packet loop resumes the base
    /// QuicStream handler after this callback, even for repeated resets.
    pub fn on_stream_reset(&self) {
        if self.sequencer.read_state().fin_received {
            return;
        }
        if let Some(decoder) = self.spdy_session.decoder() {
            decoder.on_stream_reset(self.id);
            self.reset_decoded_headers_accumulator();
        }
    }

    /// ResetWithError runs before the local transport reset. This cancellation
    /// is independent of a peer RESET_STREAM that closed only our read side.
    pub fn reset_with_error(&self, code: u64) {
        self.on_stream_reset();
        // The base stream suppresses duplicate transport resets. The QPACK
        // cancellation above must still run for each call. Remember the
        // first code until the decoder returns to the Chromium handle.
        if self.reset_code.get() == 0 {
            self.reset_code.set(code);
        }
        // ConsumeRetransmittableControlFrame can flush queued QPACK
        // instructions here while the HTTP/3 callback is still running.
        self.sequencer.reset_with_error(code);
        // QuicStream::MaybeSendStopSending calls the virtual CloseReadSide.
        // The transport released the sequencer, so drop borrowed DATA now.
        self.close_read_side();
    }

    pub fn blocked_on_decoding_headers(&self) -> bool {
        self.blocked_on_decoding_headers.get()
    }
    pub fn sequencer_offset(&self) -> u64 {
        self.sequencer_offset.get()
    }

    /// `Err(QuicError::Eof)` once the final offset has been decoded.
    pub fn on_data_available(&self) -> Result<(), QuicError> {
        if self.is_decoder_processing_input.get() {
            return Ok(());
        }
        if self.blocked_on_decoding_headers.get() {
            return Ok(());
        }
        let mut iov = Vec::new();
        let mut result = Ok(());
        while self.spdy_session.is_connected() && !self.is_reading_stopped() && self.decoder.error_code() == NO_ERROR {
            let offset = self.sequencer_offset.get();
            iov.clear();
            result = self.sequencer.peek_region(offset, &mut iov);
            if iov.is_empty() {
                break;
            }
            self.is_decoder_processing_input.set(true);
            let visitor = HttpDecoderVisitor { stream: self, region: &iov, offset };
            let processed_bytes = self.decoder.process_input(&iov, &visitor);
            self.is_decoder_processing_input.set(false);
            if !self.spdy_session.is_connected() {
                return Ok(());
            }
            self.sequencer_offset.set(offset + processed_bytes as u64);
            if self.blocked_on_decoding_headers.get() {
                return Ok(());
            }
        }
        if !matches!(result, Ok(()) | Err(QuicError::Eof)) {
            return result;
        }
        // A reset during ProcessInput can stop the loop before another peek.
        let sequencer_closed = self.sequencer.read_state().sequencer_closed;
        // quic_fin_before_completed_http_headers is enabled.
        if sequencer_closed && !self.headers_decompressed.get() {
            self.on_unrecoverable_error(
                HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM,
                "Received FIN before finishing receiving HTTP headers.",
            );
            return Ok(());
        }
        if self.finished_reading_headers() {
            self.maybe_notify_body_available(sequencer_closed);
        }
        result
    }

    /// OnClose releases a blocked QPACK observer even when a FIN suppressed
    /// the Stream Cancellation instruction during a reset.
    pub fn on_close(&self) {
        self.reset_decoded_headers_accumulator();
        self.blocked_on_decoding_headers.set(false);
        self.header_list.borrow_mut().clear();
    }

    fn reset_decoded_headers_accumulator(&self) {
        let accumulator = self.qpack_decoded_headers_accumulator.take();
        if let Some(accumulator) = accumulator {
            accumulator.close();
        }
    }

    fn accumulator(&self) -> Option<Rc<DecodedHeadersAccumulator>> {
        self.qpack_decoded_headers_accumulator.borrow().clone()
    }

    pub fn finished_reading_headers(&self) -> bool {
        self.headers_decompressed.get() && self.header_list.borrow().headers.is_empty()
    }

    pub fn finished_reading_trailers(&self, fin_received: bool) -> bool {
        if !fin_received {
            return false;
        }
        if !self.trailers_decompressed.get() {
            return true;
        }
        self.trailers_consumed.get()
    }

    /// Returns the bytes to the sequencer now, or with the preceding body.
    fn consume_non_body(&self, length: u64) {
        let consumed = self.body_manager.borrow_mut().on_non_body(length);
        self.sequencer.mark_consumed(consumed);
    }

    fn on_data_frame_start(&self, header_length: u64, _payload_length: u64) -> bool {
        if !self.headers_decompressed.get() || self.trailers_decompressed.get() {
            self.spdy_session
                .on_stream_error(HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM, "Unexpected DATA frame received.");
            return false;
        }
        self.consume_non_body(header_length);
        !self.is_reading_stopped()
    }

    pub fn on_data_frame_payload(&self, payload: Range<u64>) -> bool {
        self.body_manager.borrow_mut().on_body(payload);
        true
    }

    fn on_data_frame_end(&self) -> bool {
        true
    }

    fn on_headers_frame_start(&self, header_length: u64, payload_length: u64) -> bool {
        self.headers_payload_length.set(payload_length);
        if self.trailers_decompressed.get() {
            self.spdy_session.on_stream_error(
                HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM,
                "HEADERS frame received after trailing HEADERS.",
            );
            return false;
        }
        self.consume_non_body(header_length);
        let accumulator = self.spdy_session.decoder().map(|decoder| {
            DecodedHeadersAccumulator::new(
                self.id,
                &decoder,
                self.weak_self.clone(),
                self.spdy_session.max_inbound_header_list_size.get(),
            )
        });
        self.qpack_decoded_headers_accumulator.replace(accumulator);
        !self.is_reading_stopped()
    }

    pub(super) fn on_headers_frame_payload(&self, payload: &[u8]) -> bool {
        let Some(accumulator) = self.accumulator() else {
            self.on_header_decoding_error(qpack::INTERNAL_ERROR, "qpack_decoded_headers_accumulator_ is nullptr");
            return false;
        };
        accumulator.decode(payload);
        if self.qpack_decoded_headers_accumulator.borrow().is_none() {
            return false;
        }
        self.consume_non_body(payload.len() as u64);
        !self.is_reading_stopped()
    }

    pub(super) fn on_headers_frame_end(&self) -> bool {
        let Some(accumulator) = self.accumulator() else {
            self.on_header_decoding_error(qpack::INTERNAL_ERROR, "qpack_decoded_headers_accumulator_ is nullptr");
            return false;
        };
        accumulator.end_header_block();
        if self.qpack_decoded_headers_accumulator.borrow().is_some() {
            self.blocked_on_decoding_headers.set(true);
            return false;
        }
        !self.sequencer.read_state().sequencer_closed && !self.is_reading_stopped()
    }

    // The proxy has no metadata visitor. METADATA follows the unknown-frame path.
    fn on_metadata_frame_start(&self, header_length: u64, payload_length: u64) -> bool {
        self.on_unknown_frame_start(FrameType::METADATA, header_length, payload_length)
    }
    fn on_metadata_frame_payload(&self, payload: &[u8]) -> bool {
        self.on_unknown_frame_payload(payload)
    }
    fn on_metadata_frame_end(&self) -> bool {
        self.on_unknown_frame_end()
    }

    fn on_unknown_frame_start(&self, _: FrameType, header_length: u64, _payload_length: u64) -> bool {
        self.consume_non_body(header_length);
        !self.is_reading_stopped()
    }
    fn on_unknown_frame_payload(&self, payload: &[u8]) -> bool {
        self.consume_non_body(payload.len() as u64);
        !self.is_reading_stopped()
    }
    fn on_unknown_frame_end(&self) -> bool {
        true
    }

    fn write_headers_impl(
        &self,
        writer: &impl HeadersWriter,
        header_block: &HttpHeaderBlock,
        fin: bool,
    ) -> Result<usize, QuicError> {
        let encoded_headers = self.spdy_session.encoder().encode_header_list(self.id, header_block, None);
        let encoder_stream = self.spdy_session.qpack_encoder_send_stream.borrow().clone();
        if let Some(err) = encoder_stream.and_then(|stream| stream.err.borrow().clone()) {
            return Err(err);
        }
        let headers_frame_header = serialize_headers_frame_header(encoded_headers.len() as u64);
        // The stream owns send_buffer(). It records the unacknowledged prefix
        // interval together with WriteOrBufferData.
        writer.write_headers_frame(&headers_frame_header, &encoded_headers, fin)?;
        Ok(encoded_headers.len())
    }

    fn handle_body_available(&self) {
        // CONNECT uses the regular byte stream, without a capsule parser.
        if let Some(visitor) = self.visitor.upgrade() {
            visitor.on_body_available();
        }
    }

    fn validate_received_headers(&self, header_list: &QuicHeaderList) -> bool {
        for pair in &header_list.headers {
            let name = &pair.name;
            if !is_valid_header_name(name) {
                let details = format!("Invalid character in header name {}", String::from_utf8_lossy(name));
                self.invalid_request_details.replace(details);
                return false;
            }
            if name == b"host" {
                continue;
            }
            if http2::decoder::get_invalid_http2_header_set().contains(name) {
                let details = format!("{} header is not allowed", String::from_utf8_lossy(name));
                self.invalid_request_details.replace(details);
                return false;
            }
        }
        true
    }

    fn is_reading_stopped(&self) -> bool {
        self.read_side_closed.get() || !self.spdy_session.is_connected()
    }

    pub fn on_invalid_headers(&self) {
        self.reset_with_error(BAD_APPLICATION_PAYLOAD);
    }

    pub fn close_read_side(&self) {
        self.read_side_closed.set(true);
        self.body_manager.borrow_mut().clear();
    }

    fn handle_received_datagram(&self, payload: &[u8]) {
        let visitor = self.datagram_visitor.borrow().clone();
        if let Some(visitor) = visitor {
            visitor.on_http3_datagram(self.id, payload);
        }
    }

    pub(super) fn on_datagram_received(&self, reader: &mut DataReader<'_>) {
        if !self.headers_decompressed.get() {
            return;
        }
        self.handle_received_datagram(reader.read_remaining_payload());
    }
}

impl DecodedHeadersVisitor for SpdyStream {
    fn on_headers_decoded(&self, headers: QuicHeaderList, header_list_size_limit_exceeded: bool) {
        self.header_list_size_limit_exceeded.set(header_list_size_limit_exceeded);
        self.reset_decoded_headers_accumulator();
        self.on_stream_header_list(self.headers_payload_length.get(), headers);
        if self.blocked_on_decoding_headers.get() {
            self.blocked_on_decoding_headers.set(false);
            // Resume synchronously before the QPACK stream returns its credit.
            let result = self.on_data_available();
            if let Some(visitor) = self.visitor.upgrade() {
                visitor.on_headers_unblocked(result);
            }
        }
    }

    fn on_header_decoding_error(&self, error_code: ErrorCode, error_message: &str) {
        self.reset_decoded_headers_accumulator();
        let kind = if self.headers_decompressed.get() { "trailers" } else { "headers" };
        let connection_close_error_message =
            format!("Error decoding {kind} on stream {}: {error_message}", self.id);
        self.on_unrecoverable_error(error_code, &connection_close_error_message);
    }
}

/// A TCP CONNECT stream has no registered HTTP/3 datagram visitor.
pub(super) trait Http3DatagramVisitor {
    fn on_http3_datagram(&self, stream_id: u64, payload: &[u8]);
}

pub fn parse_header_status_code(header: &HttpHeaderBlock) -> Option<i32> {
    parse_status_code(header.find(http2::HTTP2_STATUS_HEADER)?.value())
}

fn parse_status_code(status: &[u8]) -> Option<i32> {
    if status.len() != 3 {
        return None;
    }
    if status[0] < b'1' || status[0] > b'5' {
        return None;
    }
    if !status[1].is_ascii_digit() || !status[2].is_ascii_digit() {
        return None;
    }
    let mut status_code = 0i32;
    simple_atoi(status, &mut status_code).then_some(status_code)
}

fn is_valid_header_name(name: &[u8]) -> bool {
    if name.is_empty() {
        return true;
    }
    http2::is_valid_header_name(name.strip_prefix(b":").unwrap_or(name))
}

fn are_header_field_values_valid(header_list: &QuicHeaderList) -> bool {
    !header_list.headers.iter().any(|pair| pair.value.iter().any(|&c| c == b'\0' || c == b'\n' || c == b'\r'))
}
