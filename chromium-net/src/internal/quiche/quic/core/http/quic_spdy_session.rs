// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/quic_spdy_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::super::{qpack, HttpStreamPriority, QuicError};
use super::*;
use crate::internal::quiche::common::DataReader;
use crate::internal::quiche::http2::decoder::SettingsParameter;

/// The write half of a control or QPACK stream. Dropping the flusher ends the
/// packet flush scope.
pub type CriticalStreamWriter = dyn qpack::StreamWriter<Error = QuicError, Flusher = Box<dyn Any>>;

pub type QpackSendStream = qpack::SendStream<CriticalStreamWriter>;

/// Opens the next unidirectional stream for a stream type.
pub type OpenStream<'a> = &'a dyn Fn(u64) -> Option<Rc<CriticalStreamWriter>>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum HTTPDatagramSupport {
    #[default]
    None = 0,
    Draft04 = 1,
    Rfc = 2,
    RfcAndDraft04 = 3,
}

/// ALPS uses a separate HttpDecoder. Its SETTINGS do not satisfy the control
/// stream's initial SETTINGS requirement.
struct AlpsFrameDecoder<'a> {
    session: &'a SpdySession,
    error_detail: RefCell<String>,
    settings_frame_received_via_alps: Cell<bool>,
}

impl<'a> AlpsFrameDecoder<'a> {
    fn new(session: &'a SpdySession) -> AlpsFrameDecoder<'a> {
        AlpsFrameDecoder {
            session,
            error_detail: RefCell::default(),
            settings_frame_received_via_alps: Cell::new(false),
        }
    }
    fn forbidden(&self, detail: &str) -> bool {
        self.error_detail.replace(detail.to_string());
        false
    }
}

impl Visitor for AlpsFrameDecoder<'_> {
    fn on_error(&self, _: &Decoder) {}
    fn on_max_push_id_frame(&self) -> bool {
        self.forbidden("MAX_PUSH_ID frame forbidden")
    }
    fn on_go_away_frame(&self, _: GoAwayFrame) -> bool {
        self.forbidden("GOAWAY frame forbidden")
    }
    fn on_settings_frame_start(&self, _: u64) -> bool {
        true
    }
    fn on_settings_frame(&self, frame: SettingsFrame) -> bool {
        if self.settings_frame_received_via_alps.get() {
            return self.forbidden("multiple SETTINGS frames");
        }
        self.settings_frame_received_via_alps.set(true);
        let error_detail = self.session.on_settings_frame_via_alps(&frame);
        let ok = error_detail.is_empty();
        self.error_detail.replace(error_detail);
        ok
    }
    fn on_data_frame_start(&self, _: u64, _: u64) -> bool {
        self.forbidden("DATA frame forbidden")
    }
    fn on_data_frame_payload(&self, _: &[u8]) -> bool {
        false
    }
    fn on_data_frame_end(&self) -> bool {
        false
    }
    fn on_headers_frame_start(&self, _: u64, _: u64) -> bool {
        self.forbidden("HEADERS frame forbidden")
    }
    fn on_headers_frame_payload(&self, _: &[u8]) -> bool {
        false
    }
    fn on_headers_frame_end(&self) -> bool {
        false
    }
    fn on_priority_update_frame_start(&self, _: u64) -> bool {
        self.forbidden("PRIORITY_UPDATE frame forbidden")
    }
    fn on_priority_update_frame(&self, _: PriorityUpdateFrame) -> bool {
        false
    }
    fn on_accept_ch_frame_start(&self, _: u64) -> bool {
        true
    }
    fn on_accept_ch_frame(&self, frame: AcceptCHFrame) -> bool {
        self.session.on_accept_ch_frame_received_via_alps(frame);
        true
    }

    // ORIGIN is peer input. Keep the visitor's continuation result without
    // promoting QUICHE_NOTREACHED in the ALPS visitor to a process failure.
    fn on_origin_frame_start(&self, _: u64) -> bool {
        true
    }
    fn on_origin_frame(&self, _: OriginFrame) -> bool {
        true
    }
    fn on_web_transport_stream_frame_type(&self, _: u64, _: u64) {}
    fn on_metadata_frame_start(&self, _: u64, _: u64) -> bool {
        self.forbidden("METADATA frame forbidden")
    }
    fn on_metadata_frame_payload(&self, _: &[u8]) -> bool {
        false
    }
    fn on_metadata_frame_end(&self) -> bool {
        false
    }
    fn on_unknown_frame_start(&self, _: FrameType, _: u64, _: u64) -> bool {
        true
    }
    fn on_unknown_frame_payload(&self, _: &[u8]) -> bool {
        true
    }
    fn on_unknown_frame_end(&self) -> bool {
        true
    }
}

/// SpdySession is the IETF client part of QuicSpdySession. The caller
/// runs all stream callbacks and QPACK operations on the network sequence.
pub struct SpdySession {
    weak_self: Weak<SpdySession>,
    pub was_zero_rtt_rejected: Cell<bool>,

    pub(super) decoder: RefCell<Option<Rc<qpack::QpackDecoder>>>,
    pub settings_received: Cell<bool>,
    pub(super) http_datagram_support: Cell<HTTPDatagramSupport>,
    pub(super) allow_extended_connect: Cell<bool>,
    qpack_maximum_dynamic_table_capacity: u64,
    qpack_maximum_blocked_streams: u64,
    pub(super) receive_control_stream: RefCell<Option<Rc<ReceiveControlStream>>>,
    pub max_inbound_header_list_size: Cell<u64>,
    pub send_control_stream: RefCell<Option<Rc<SendControlStream>>>,
    encoder: RefCell<Option<Rc<qpack::QpackEncoder>>>,
    pub(super) qpack_decoder_receive_stream: RefCell<Option<Rc<qpack::ReceiveStream>>>,
    pub(super) qpack_encoder_receive_stream: RefCell<Option<Rc<qpack::ReceiveStream>>>,
    pub qpack_encoder_send_stream: RefCell<Option<Rc<QpackSendStream>>>,
    pub(super) max_outbound_header_list_size: Cell<u64>,
    pub qpack_decoder_send_stream: RefCell<Option<Rc<QpackSendStream>>>,
    pub go_away_received: Cell<bool>,
    pub(super) last_received_go_away_id: Cell<u64>,
    pub(super) settings: RefCell<SettingsFrame>,

    control_stream_visitor: RefCell<Option<Weak<dyn ControlStreamVisitor>>>,
    err: RefCell<Option<Rc<ProtocolError>>>,
}

impl SpdySession {
    pub fn new() -> Rc<SpdySession> {
        Rc::new_cyclic(|weak_self| SpdySession {
            weak_self: weak_self.clone(),
            was_zero_rtt_rejected: Cell::new(false),
            decoder: RefCell::new(None),
            settings_received: Cell::new(false),
            http_datagram_support: Cell::default(),
            allow_extended_connect: Cell::new(false),
            qpack_maximum_dynamic_table_capacity: DEFAULT_QPACK_MAX_DYNAMIC_TABLE_CAPACITY,
            qpack_maximum_blocked_streams: DEFAULT_MAXIMUM_BLOCKED_STREAMS,
            receive_control_stream: RefCell::new(None),
            max_inbound_header_list_size: Cell::new(DEFAULT_MAX_UNCOMPRESSED_HEADER_SIZE),
            send_control_stream: RefCell::new(None),
            encoder: RefCell::new(None),
            qpack_decoder_receive_stream: RefCell::new(None),
            qpack_encoder_receive_stream: RefCell::new(None),
            qpack_encoder_send_stream: RefCell::new(None),
            max_outbound_header_list_size: Cell::new(u64::MAX),
            qpack_decoder_send_stream: RefCell::new(None),
            go_away_received: Cell::new(false),
            last_received_go_away_id: Cell::new(0),
            settings: RefCell::default(),
            control_stream_visitor: RefCell::new(None),
            err: RefCell::new(None),
        })
    }

    pub fn err(&self) -> Option<Rc<ProtocolError>> {
        self.err.borrow().clone()
    }

    pub fn decoder(&self) -> Option<Rc<qpack::QpackDecoder>> {
        self.decoder.borrow().clone()
    }

    pub fn encoder(&self) -> Rc<qpack::QpackEncoder> {
        self.encoder.borrow().clone().expect("HTTP/3 session is not initialized")
    }

    pub(super) fn control_stream_visitor(&self) -> Option<Rc<dyn ControlStreamVisitor>> {
        self.control_stream_visitor.borrow().as_ref().and_then(Weak::upgrade)
    }

    pub fn set_control_stream_visitor(&self, visitor: Weak<dyn ControlStreamVisitor>) {
        self.control_stream_visitor.replace(Some(visitor));
    }

    /// SetMaxInboundHeaderListSize is called before Initialize fills SETTINGS.
    pub fn set_max_inbound_header_list_size(&self, max_inbound_header_list_size: u64) {
        self.max_inbound_header_list_size.set(max_inbound_header_list_size);
    }

    /// Initialize is the IETF QUIC branch. No HTTP/2 headers stream is used.
    pub fn initialize(&self, open: Option<OpenStream<'_>>, random: Option<RandomSource>) {
        self.fill_settings_frame();
        self.encoder.replace(Some(qpack::QpackEncoder::new(
            self.weak_self.clone(),
            qpack::HuffmanEncoding::Enabled,
            qpack::CookieCrumbling::Enabled,
        )));
        self.decoder.replace(Some(qpack::QpackDecoder::new(
            self.qpack_maximum_dynamic_table_capacity,
            self.qpack_maximum_blocked_streams,
            self.weak_self.clone(),
        )));
        if let Some(open) = open {
            self.maybe_initialize_http3_unidirectional_streams(open, random);
        }
    }

    pub fn fill_settings_frame(&self) {
        let mut settings = self.settings.borrow_mut();
        settings.insert(SETTINGS_QPACK_MAX_TABLE_CAPACITY, self.qpack_maximum_dynamic_table_capacity);
        settings.insert(SETTINGS_QPACK_BLOCKED_STREAMS, self.qpack_maximum_blocked_streams);
        settings.insert(SETTINGS_MAX_FIELD_SECTION_SIZE, self.max_inbound_header_list_size.get());
        // This client uses IETF QUIC.
        match self.local_http_datagram_support() {
            HTTPDatagramSupport::None => {}
            HTTPDatagramSupport::Draft04 => {
                settings.insert(SETTINGS_H3_DATAGRAM_DRAFT04, 1);
            }
            HTTPDatagramSupport::Rfc => {
                settings.insert(SETTINGS_H3_DATAGRAM, 1);
            }
            HTTPDatagramSupport::RfcAndDraft04 => {
                settings.insert(SETTINGS_H3_DATAGRAM, 1);
                settings.insert(SETTINGS_H3_DATAGRAM_DRAFT04, 1);
            }
        }
        // LocallySupportedWebTransportVersions() is empty in a proxy session.
        if self.allow_extended_connect.get() {
            settings.insert(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1);
        }
    }

    pub fn on_priority_update_for_request_stream(&self, _stream_id: u32, _priority: HttpStreamPriority) -> bool {
        // The IS_CLIENT branch returns before the server's stream checks.
        true
    }

    pub fn on_origin_frame(&self, frame: OriginFrame) {
        if let Some(visitor) = self.control_stream_visitor() {
            visitor.on_origin_frame(frame);
        }
    }

    pub fn on_accept_ch_frame(&self, frame: AcceptCHFrame) {
        if let Some(visitor) = self.control_stream_visitor() {
            visitor.on_accept_ch_frame(frame);
        }
    }

    fn send_control_stream(&self) -> Rc<SendControlStream> {
        self.send_control_stream.borrow().clone().expect("HTTP/3 control stream is not open")
    }

    pub fn write_http3_priority_update(&self, stream_id: u32, priority: HttpStreamPriority) -> Result<(), QuicError> {
        self.send_control_stream().write_priority_update(stream_id, priority)
    }

    pub fn on_http3_go_away(&self, id: u64) -> bool {
        let last_received_go_away_id = self.last_received_go_away_id.get();
        if self.go_away_received.get() && id > last_received_go_away_id {
            self.close_connection_with_details(
                HTTP_GO_AWAY_ID_LARGER_THAN_PREVIOUS,
                &format!(
                    "GOAWAY received with ID {id} greater than previously received ID {last_received_go_away_id}"
                ),
            );
            return false;
        }
        self.last_received_go_away_id.set(id);
        self.go_away_received.set(true);
        let stream_id = id as u32;
        // The last accepted stream must be client-initiated and bidirectional.
        if stream_id & 2 != 0 || stream_id & 1 != 0 {
            self.close_connection_with_details(HTTP_GO_AWAY_INVALID_STREAM_ID, "GOAWAY with invalid stream ID");
            return false;
        }
        if let Some(visitor) = self.control_stream_visitor() {
            visitor.on_http3_go_away(id);
        }
        true
    }

    pub fn send_initial_data(&self) -> Result<(), QuicError> {
        // All three static streams have IDs before CryptoConnect. As on the
        // connection, nested flushers defer delivery until the outer scope ends.
        let send_control_stream = self.send_control_stream();
        let _flush = send_control_stream.writer.scoped_packet_flusher();
        // SendInitialDataAfterSettings is empty on the proxy client.
        send_control_stream.maybe_send_settings_frame()
    }

    pub fn resume_application_state(&self, cached_state: &[u8]) -> bool {
        let mut out = SettingsFrame::new();
        if !decode_settings(cached_state, &mut out) {
            return false;
        }
        for (&id, &value) in &out {
            self.on_setting(id, value);
        }
        true
    }

    pub fn on_alps_data(&self, alps_data: &[u8]) -> String {
        let alps_decoder = AlpsFrameDecoder::new(self);
        let decoder = Decoder::new();
        decoder.process_input(alps_data, &alps_decoder);
        let error_detail = alps_decoder.error_detail.take();
        if !error_detail.is_empty() {
            return error_detail;
        }
        if decoder.error_code() != NO_ERROR {
            return decoder.error_detail();
        }
        if !decoder.at_frame_boundary() {
            return "incomplete HTTP/3 frame".to_string();
        }
        String::new()
    }

    pub fn on_accept_ch_frame_received_via_alps(&self, frame: AcceptCHFrame) {
        if let Some(visitor) = self.control_stream_visitor() {
            visitor.on_accept_ch_frame_received_via_alps(frame);
        }
    }

    /// QuicSpdySession::OnSettingsFrame (onSettingsFrame in Go). QUICHE
    /// iterates a hash table here. This order is by identifier.
    pub(super) fn apply_settings_frame(&self, frame: &SettingsFrame) -> bool {
        for (&id, &value) in frame {
            if !self.on_setting(id, value) {
                return false;
            }
        }
        self.settings_received.set(true);
        true
    }

    fn on_settings_frame_via_alps(&self, frame: &SettingsFrame) -> String {
        for (&id, &value) in frame {
            if !self.on_setting(id, value) {
                return "error parsing setting".to_string();
            }
        }
        String::new()
    }

    fn verify_setting_is_zero_or_one(&self, id: u64, value: u64) -> bool {
        if value == 0 || value == 1 {
            return true;
        }
        let error_details = format!("Received {} with invalid value {value}", h3_settings_to_string(id));
        self.close_connection_with_details(HTTP_INVALID_SETTING_VALUE, &error_details);
        false
    }

    fn close_on_zero_rtt_setting_mismatch(&self, details: &str) -> bool {
        if self.was_zero_rtt_rejected.get() {
            self.close_connection_with_details(
                HTTP_ZERO_RTT_REJECTION_SETTINGS_MISMATCH,
                &format!("Server rejected 0-RTT, aborting because {details}"),
            );
        } else {
            self.close_connection_with_details(HTTP_ZERO_RTT_RESUMPTION_SETTINGS_MISMATCH, details);
        }
        false
    }

    fn on_setting(&self, id: u64, value: u64) -> bool {
        const ENABLE_PUSH: u64 = SettingsParameter::ENABLE_PUSH.0 as u64;
        const MAX_CONCURRENT_STREAMS: u64 = SettingsParameter::MAX_CONCURRENT_STREAMS.0 as u64;
        const INITIAL_WINDOW_SIZE: u64 = SettingsParameter::INITIAL_WINDOW_SIZE.0 as u64;
        const MAX_FRAME_SIZE: u64 = SettingsParameter::MAX_FRAME_SIZE.0 as u64;
        match id {
            SETTINGS_QPACK_MAX_TABLE_CAPACITY => {
                let encoder = self.encoder();
                if !encoder.set_maximum_dynamic_table_capacity(value) {
                    return self.close_on_zero_rtt_setting_mismatch(&format!(
                        "Server sent an SETTINGS_QPACK_MAX_TABLE_CAPACITY: {value} while current value is: {}",
                        encoder.maximum_dynamic_table_capacity()
                    ));
                }
                encoder.set_dynamic_table_capacity(value.min(self.qpack_maximum_dynamic_table_capacity));
            }
            SETTINGS_MAX_FIELD_SECTION_SIZE => {
                let current = self.max_outbound_header_list_size.get();
                if current != u64::MAX && current > value {
                    return self.close_on_zero_rtt_setting_mismatch(&format!(
                        "Server sent an SETTINGS_MAX_FIELD_SECTION_SIZE: {value} which reduces current value: {current}"
                    ));
                }
                self.max_outbound_header_list_size.set(value);
            }
            SETTINGS_QPACK_BLOCKED_STREAMS => {
                let encoder = self.encoder();
                if !encoder.set_maximum_blocked_streams(value) {
                    return self.close_on_zero_rtt_setting_mismatch(&format!(
                        "Server sent an SETTINGS_QPACK_BLOCKED_STREAMS: {value} which reduces current value: {}",
                        encoder.maximum_blocked_streams()
                    ));
                }
            }
            SETTINGS_ENABLE_CONNECT_PROTOCOL => {
                if !self.verify_setting_is_zero_or_one(id, value) {
                    return false;
                }
                self.allow_extended_connect.set(value != 0);
            }
            ENABLE_PUSH | MAX_CONCURRENT_STREAMS | INITIAL_WINDOW_SIZE | MAX_FRAME_SIZE => {
                self.close_connection_with_details(
                    HTTP_RECEIVE_SPDY_SETTING,
                    &format!("received HTTP/2 specific setting in HTTP/3 session: {id}"),
                );
                return false;
            }
            SETTINGS_H3_DATAGRAM_DRAFT04 => {
                let local = self.local_http_datagram_support();
                if local != HTTPDatagramSupport::Draft04 && local != HTTPDatagramSupport::RfcAndDraft04 {
                    return true;
                }
                if !self.verify_setting_is_zero_or_one(id, value) {
                    return false;
                }
                // RFC 9297 wins regardless of SETTINGS iteration order.
                if value != 0 && self.http_datagram_support.get() != HTTPDatagramSupport::Rfc {
                    self.http_datagram_support.set(HTTPDatagramSupport::Draft04);
                }
            }
            SETTINGS_H3_DATAGRAM => {
                let local = self.local_http_datagram_support();
                if local != HTTPDatagramSupport::Rfc && local != HTTPDatagramSupport::RfcAndDraft04 {
                    return true;
                }
                if !self.verify_setting_is_zero_or_one(id, value) {
                    return false;
                }
                if value != 0 {
                    self.http_datagram_support.set(HTTPDatagramSupport::Rfc);
                }
            }
            // SETTINGS_WEBTRANS_*: WillNegotiateWebTransport() is false on this client.
            _ => {}
        }
        true
    }

    /// QuicSession::OnStreamError (quic/core/quic_session.cc) uses the
    /// same SEND_CONNECTION_CLOSE_PACKET behavior as CloseConnectionWithDetails.
    /// The transport closes after returning from the decoder callback.
    pub(super) fn on_stream_error(&self, code: ErrorCode, details: &str) {
        self.close_connection_with_details(code, details);
    }

    pub fn close_connection_with_details(&self, code: ErrorCode, detail: &str) {
        if !self.is_connected() {
            return;
        }
        self.err.replace(Some(Rc::new(ProtocolError { code, detail: detail.to_string() })));
        self.cancel_stream_callbacks();
    }

    pub fn is_connected(&self) -> bool {
        self.err.borrow().is_none()
    }

    /// This is the stream-type switch in ProcessReadUnidirectionalPendingStream.
    /// core/quic_spdy_session.rs owns the prefix read, ActivateStream and the
    /// STOP_SENDING fallback for a None result without a connection error.
    pub fn process_read_unidirectional_pending_stream(
        &self,
        stream_type: u64,
        pending: Rc<dyn qpack::StreamSequencer>,
    ) -> Option<Rc<dyn ReceiveStream>> {
        let this = self.weak_self.upgrade()?;
        match stream_type {
            CONTROL_STREAM => {
                if self.receive_control_stream.borrow().is_some() {
                    self.close_connection_on_duplicate_http3_unidirectional_streams("Control");
                    return None;
                }
                let stream = Rc::new(ReceiveControlStream::new(pending, &this));
                self.receive_control_stream.replace(Some(stream.clone()));
                Some(stream)
            }
            SERVER_PUSH_STREAM => {
                self.close_connection_with_details(HTTP_RECEIVE_SERVER_PUSH, "Received server push stream");
                None
            }
            QPACK_ENCODER_STREAM => {
                if self.qpack_encoder_receive_stream.borrow().is_some() {
                    self.close_connection_on_duplicate_http3_unidirectional_streams("QPACK encoder");
                    return None;
                }
                let receiver = self.decoder()?.encoder_stream_receiver().clone();
                let session = Rc::new(ReceiveSession(self.weak_self.clone()));
                let stream = Rc::new(qpack::ReceiveStream::new(pending, session, receiver));
                self.qpack_encoder_receive_stream.replace(Some(stream.clone()));
                Some(stream)
            }
            QPACK_DECODER_STREAM => {
                if self.qpack_decoder_receive_stream.borrow().is_some() {
                    self.close_connection_on_duplicate_http3_unidirectional_streams("QPACK decoder");
                    return None;
                }
                let receiver = self.encoder().decoder_stream_receiver().clone();
                let session = Rc::new(ReceiveSession(self.weak_self.clone()));
                let stream = Rc::new(qpack::ReceiveStream::new(pending, session, receiver));
                self.qpack_decoder_receive_stream.replace(Some(stream.clone()));
                Some(stream)
            }
            _ => None,
        }
    }

    /// open checks CanOpenNextOutgoingUnidirectionalStream and activates
    /// the next stream ID. No writer leaves that stream uninitialized.
    pub fn maybe_initialize_http3_unidirectional_streams(&self, open: OpenStream<'_>, random: Option<RandomSource>) {
        if self.send_control_stream.borrow().is_none() {
            if let Some(send_control) = open(CONTROL_STREAM) {
                let stream = SendControlStream::new(send_control, &self.settings.borrow(), random);
                self.send_control_stream.replace(Some(Rc::new(stream)));
            }
        }
        if self.qpack_maximum_dynamic_table_capacity == 0 {
            return;
        }
        if self.qpack_decoder_send_stream.borrow().is_none() {
            if let Some(decoder_send) = open(QPACK_DECODER_STREAM) {
                let stream = Rc::new(QpackSendStream::new(decoder_send, QPACK_DECODER_STREAM));
                self.qpack_decoder_send_stream.replace(Some(stream.clone()));
                if let Some(decoder) = self.decoder() {
                    decoder.set_stream_sender_delegate(stream);
                }
            }
        }
        if self.qpack_encoder_send_stream.borrow().is_none() {
            if let Some(encoder_send) = open(QPACK_ENCODER_STREAM) {
                let stream = Rc::new(QpackSendStream::new(encoder_send, QPACK_ENCODER_STREAM));
                self.qpack_encoder_send_stream.replace(Some(stream.clone()));
                self.encoder().set_stream_sender_delegate(stream);
            }
        }
    }

    pub fn maybe_bundle_opportunistically(&self) {
        if let Some(decoder) = self.decoder() {
            decoder.flush_decoder_stream();
        }
    }

    fn close_connection_on_duplicate_http3_unidirectional_streams(&self, stream_type: &str) {
        self.close_connection_with_details(
            HTTP_DUPLICATE_UNIDIRECTIONAL_STREAM,
            &format!("{stream_type} stream is received twice."),
        );
    }

    pub(super) fn local_http_datagram_support(&self) -> HTTPDatagramSupport {
        HTTPDatagramSupport::Rfc
    }

    pub fn on_datagram_received(&self, datagram: &[u8], get_active_stream: &dyn Fn(u64) -> Option<Rc<SpdyStream>>) {
        if !self.supports_h3_datagram() {
            return;
        }
        let mut reader = DataReader::new(datagram);
        let mut stream_id = 0;
        if !reader.read_var_int62(&mut stream_id) {
            return;
        }
        const HTTP_DATAGRAM_STREAM_ID_DIVISOR: u64 = 4;
        if stream_id > u32::MAX as u64 / HTTP_DATAGRAM_STREAM_ID_DIVISOR {
            self.close_connection_with_details(
                HTTP_FRAME_ERROR,
                &format!("Received HTTP Datagram with invalid quarter stream ID {stream_id}"),
            );
            return;
        }
        stream_id *= HTTP_DATAGRAM_STREAM_ID_DIVISOR;
        let Some(stream) = get_active_stream(stream_id) else {
            return;
        };
        stream.on_datagram_received(&mut reader);
    }

    pub fn supports_h3_datagram(&self) -> bool {
        self.http_datagram_support.get() != HTTPDatagramSupport::None
    }

    /// QuicConnection::TearDownLocalConnectionState closes streams synchronously.
    /// The packet loop closes them after the decoder returns. Detach the
    /// control visitor and blocked QPACK observers before it reads another frame
    /// or instruction from the same input.
    fn cancel_stream_callbacks(&self) {
        self.control_stream_visitor.replace(None);
        if let Some(decoder) = self.decoder() {
            decoder.close();
        }
    }

    /// Close releases stream references after all requests close.
    pub fn close(&self) {
        self.cancel_stream_callbacks();
        let coders = (self.decoder.take(), self.encoder.take());
        let control_streams = (self.receive_control_stream.take(), self.send_control_stream.take());
        let receive_streams = (self.qpack_decoder_receive_stream.take(), self.qpack_encoder_receive_stream.take());
        let send_streams = (self.qpack_decoder_send_stream.take(), self.qpack_encoder_send_stream.take());
        drop((coders, control_streams, receive_streams, send_streams));
    }
}

impl qpack::DecoderStreamErrorDelegate for SpdySession {
    fn on_decoder_stream_error(&self, error_code: ErrorCode, error_message: &str) {
        self.close_connection_with_details(error_code, &format!("Decoder stream error: {error_message}"));
    }
}

impl qpack::EncoderStreamErrorDelegate for SpdySession {
    fn on_encoder_stream_error(&self, error_code: ErrorCode, error_message: &str) {
        self.close_connection_with_details(error_code, &format!("Encoder stream error: {error_message}"));
    }
}

/// The session owns its receive streams, so they refer back weakly.
struct ReceiveSession(Weak<SpdySession>);

impl qpack::ReceiveSession for ReceiveSession {
    fn is_connected(&self) -> bool {
        self.0.upgrade().is_some_and(|session| session.is_connected())
    }
}

/// ReceiveStream processes contiguous regions when its QUIC sequencer
/// reports that data is available.
pub trait ReceiveStream {
    fn on_data_available(&self);
}

impl ReceiveStream for qpack::ReceiveStream {
    fn on_data_available(&self) {
        qpack::ReceiveStream::on_data_available(self);
    }
}
