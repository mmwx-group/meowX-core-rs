// Rust translation of internal/quiche/quic/core/http/quic_receive_control_stream_test.go (naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::super::qpack;
use super::quic_spdy_session_test::{new_test_spdy_session, unhex, HeaderObserver};
use super::*;

#[derive(Default)]
pub(super) struct ControlInput {
    pub(super) region: RefCell<Vec<u8>>,
    pub(super) mark_consumed: RefCell<Option<Box<dyn Fn(u64)>>>,
}

impl ControlInput {
    pub(super) fn new() -> Rc<ControlInput> {
        Rc::new(ControlInput::default())
    }
    pub(super) fn deliver(&self, stream: &dyn ReceiveStream, region: &[u8]) {
        self.region.replace(region.to_vec());
        stream.on_data_available();
    }
}

impl qpack::StreamSequencer for ControlInput {
    fn get_readable_region(&self) -> Vec<u8> {
        self.region.borrow().clone()
    }
    fn mark_consumed(&self, n: u64) {
        self.region.borrow_mut().drain(..n as usize);
        if let Some(mark_consumed) = &*self.mark_consumed.borrow() {
            mark_consumed(n);
        }
    }
}

#[derive(Default)]
struct ControlObserver {
    state: RefCell<Option<Vec<u8>>>,
    goaways: RefCell<Vec<u64>>,
    origins: RefCell<Vec<OriginFrame>>,
    hints: RefCell<Vec<AcceptCHFrame>>,
    alps_hints: RefCell<Vec<AcceptCHFrame>>,
}

impl ControlObserver {
    fn install(s: &SpdySession) -> Rc<ControlObserver> {
        let o = Rc::new(ControlObserver::default());
        let visitor: Rc<dyn ControlStreamVisitor> = o.clone();
        s.set_control_stream_visitor(Rc::downgrade(&visitor));
        o
    }
}

impl ControlStreamVisitor for ControlObserver {
    fn on_application_state(&self, b: &[u8]) {
        self.state.replace(Some(b.to_vec()));
    }
    fn on_http3_go_away(&self, id: u64) {
        self.goaways.borrow_mut().push(id);
    }
    fn on_origin_frame(&self, frame: OriginFrame) {
        self.origins.borrow_mut().push(frame);
    }
    fn on_accept_ch_frame(&self, frame: AcceptCHFrame) {
        self.hints.borrow_mut().push(frame);
    }
    fn on_accept_ch_frame_received_via_alps(&self, frame: AcceptCHFrame) {
        self.alps_hints.borrow_mut().push(frame);
    }
}

#[track_caller]
pub(super) fn require_session_error(s: &SpdySession, code: ErrorCode, detail: &str) {
    let err = s.err().map(|err| (err.code, err.detail.clone()));
    assert_eq!(err, Some((code, detail.to_string())));
}

pub(super) fn accept_ch(entries: &[(&str, &str)]) -> AcceptCHFrame {
    AcceptCHFrame {
        entries: entries
            .iter()
            .map(|(origin, value)| AcceptCHPair { origin: origin.as_bytes().to_vec(), value: value.as_bytes().to_vec() })
            .collect(),
    }
}

pub(super) fn origins(origins: &[&str]) -> OriginFrame {
    OriginFrame { origins: origins.iter().map(|origin| origin.as_bytes().to_vec()).collect() }
}

pub(super) fn priority_update(id: u64, value: &str) -> Vec<u8> {
    serialize_priority_update_frame(&PriorityUpdateFrame {
        prioritized_element_id: id,
        priority_field_value: value.as_bytes().to_vec(),
    })
}

pub(super) fn go_away(id: u64) -> Vec<u8> {
    serialize_go_away_frame(GoAwayFrame { id })
}

#[test]
fn test_h3_control_stream() {
    let origin = origins(&["https://a.example", "https://b.example:8443"]);
    let accept = accept_ch(&[("https://a.example", "sec-ch-ua")]);
    let settings = serialize_settings_frame(&SettingsFrame::from([
        (SETTINGS_QPACK_MAX_TABLE_CAPACITY, 4096),
        (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
        (SETTINGS_H3_DATAGRAM, 1),
        (SETTINGS_QPACK_BLOCKED_STREAMS, 16),
        (SETTINGS_MAX_FIELD_SECTION_SIZE, 65535),
        (0x42, 77),
    ]));
    let wire = [
        settings.clone(),
        serialize_origin_frame(&origin),
        serialize_origin_frame(&origin),
        serialize_accept_ch_frame(&accept),
        serialize_metadata_frame_header(0),
        unhex("210165"),
        priority_update(0, "u=1, i"),
        go_away(12),
        go_away(12),
        go_away(4),
    ]
    .concat();
    // ORIGIN yields out of HttpDecoder first. ReceiveControlStream must
    // continue decoding the tail of the very same readable region.
    for fragment in [1, 9, wire.len()] {
        let s = new_test_spdy_session(1 << 18);
        let o = ControlObserver::install(&s);
        let input = ControlInput::new();
        let stream = s.process_read_unidirectional_pending_stream(CONTROL_STREAM, input.clone()).unwrap();
        for chunk in wire.chunks(fragment) {
            input.deliver(&*stream, chunk);
        }
        assert_eq!(s.err(), None, "fragment {fragment}");
        assert!(s.settings_received.get() && s.go_away_received.get() && s.last_received_go_away_id.get() == 4);
        assert!(s.allow_extended_connect.get() && s.http_datagram_support.get() == HTTPDatagramSupport::Rfc);
        assert_eq!(s.max_outbound_header_list_size.get(), 65535);
        assert_eq!(s.encoder().maximum_blocked_streams(), 16);
        assert_eq!(s.encoder().maximum_dynamic_table_capacity(), 4096);
        assert_eq!(o.state.borrow().as_ref(), Some(&settings), "fragment {fragment}");
        assert_eq!(*o.goaways.borrow(), [12, 12, 4]);
        assert_eq!(*o.origins.borrow(), [origin.clone(), origin.clone()]);
        assert_eq!(*o.hints.borrow(), [accept.clone()]);
        // GOAWAY(8) closes the session. GOAWAY(0) must not trigger a retry.
        input.deliver(&*stream, &[go_away(8), go_away(0)].concat());
        require_session_error(
            &s,
            HTTP_GO_AWAY_ID_LARGER_THAN_PREVIOUS,
            "GOAWAY received with ID 8 greater than previously received ID 4",
        );
        assert!(input.region.borrow().is_empty() && o.goaways.borrow().len() == 3);
    }
}

#[test]
fn test_h3_qpack_unblock_after_connection_close() {
    for (name, instructions, code, detail) in [
        (
            "encoder",
            "ff2400",
            qpack::ENCODER_STREAM_INVALID_STATIC_ENTRY,
            "Encoder stream error: Invalid static table entry.",
        ),
        (
            "other request",
            "",
            QPACK_DECOMPRESSION_FAILED,
            "Error decoding headers on stream 0: Invalid relative index.",
        ),
    ] {
        let s = new_test_spdy_session(1 << 18);
        let (first, second) = (HeaderObserver::new(), HeaderObserver::new());
        // Both requests wait for the first insert. The first request
        // uses an invalid index. The second would deliver :status 103.
        first.new_stream(&s, 0);
        second.new_stream(&s, 4);
        first.deliver(&unhex("0103020081"));
        second.deliver(&unhex("0103020080"));
        assert!(
            first.stream().blocked_on_decoding_headers() && second.stream().blocked_on_decoding_headers(),
            "{name}: both requests must be blocked before the insert"
        );
        let input = ControlInput::new();
        let stream = s.process_read_unidirectional_pending_stream(QPACK_ENCODER_STREAM, input.clone()).unwrap();
        // Set capacity, optionally reference a missing name, then insert.
        input.deliver(&*stream, &unhex(&format!("3fe101{instructions}d903313033")));
        require_session_error(&s, code, detail);
        assert!(
            input.region.borrow().is_empty() && second.block.borrow().is_none() && second.unblocked.get() == 0,
            "{name}: late headers or resumes {}",
            second.unblocked.get()
        );
        first.stream().on_close();
        second.stream().on_close();
        s.close();
    }
}

#[test]
fn test_h3_control_stream_errors() {
    for (wire, code, detail) in [
        ("0000", HTTP_FRAME_UNEXPECTED_ON_CONTROL_STREAM, "Invalid frame type 0 received on control stream."),
        ("04000100", HTTP_FRAME_UNEXPECTED_ON_CONTROL_STREAM, "Invalid frame type 1 received on control stream."),
        ("04000d0100", HTTP_FRAME_UNEXPECTED_ON_CONTROL_STREAM, "Invalid frame type 13 received on control stream."),
        (
            "2100",
            HTTP_MISSING_SETTINGS_FRAME,
            "First frame received on control stream is type 33, but it must be SETTINGS.",
        ),
        ("04000400", HTTP_INVALID_FRAME_SEQUENCE_ON_CONTROL_STREAM, "SETTINGS frame can only be received once."),
        ("040207", NO_ERROR, ""),
        // The original ValidateFrameType narrows unknown frame types to int.
        (
            "c00000010000000000",
            HTTP_FRAME_UNEXPECTED_ON_CONTROL_STREAM,
            "Invalid frame type 0 received on control stream.",
        ),
        (
            "0400c00000010000000100",
            HTTP_FRAME_UNEXPECTED_ON_CONTROL_STREAM,
            "Invalid frame type 1 received on control stream.",
        ),
        ("c00000010000000400", NO_ERROR, ""),
        (
            "0400c00000010000000400",
            HTTP_INVALID_FRAME_SEQUENCE_ON_CONTROL_STREAM,
            "SETTINGS frame can only be received once.",
        ),
        (
            "c0000001ffffffff00",
            HTTP_MISSING_SETTINGS_FRAME,
            "First frame received on control stream is type -1, but it must be SETTINGS.",
        ),
        ("04020403", HTTP_RECEIVE_SPDY_SETTING, "received HTTP/2 specific setting in HTTP/3 session: 4"),
        ("04023302", HTTP_INVALID_SETTING_VALUE, "Received SETTINGS_H3_DATAGRAM with invalid value 2"),
        ("04020802", HTTP_INVALID_SETTING_VALUE, "Received SETTINGS_ENABLE_CONNECT_PROTOCOL with invalid value 2"),
        ("0400070102", HTTP_GO_AWAY_INVALID_STREAM_ID, "GOAWAY with invalid stream ID"),
        ("0400800f070002002c", INVALID_PRIORITY_UPDATE, "Invalid PRIORITY_UPDATE frame payload."),
    ] {
        let s = new_test_spdy_session(1 << 18);
        let input = ControlInput::new();
        let st = s.process_read_unidirectional_pending_stream(CONTROL_STREAM, input.clone()).unwrap();
        input.deliver(&*st, &unhex(wire));
        if code == NO_ERROR {
            assert!(s.err().is_none() && !s.settings_received.get(), "{wire}: unexpected session state {:?}", s.err());
            continue;
        }
        require_session_error(&s, code, detail);
        input.deliver(&*st, &unhex("0400"));
        require_session_error(&s, code, detail);
    }
}

#[test]
fn test_h3_unidirectional_stream_type() {
    let s = new_test_spdy_session(1 << 18);
    for typ in [4, 0x21, WEB_TRANSPORT_UNIDIRECTIONAL_STREAM, 1 << 61] {
        assert!(
            s.process_read_unidirectional_pending_stream(typ, ControlInput::new()).is_none() && s.err().is_none(),
            "unrecognized type {typ} closed session {:?}",
            s.err()
        );
    }
    assert!(s.process_read_unidirectional_pending_stream(SERVER_PUSH_STREAM, ControlInput::new()).is_none());
    require_session_error(&s, HTTP_RECEIVE_SERVER_PUSH, "Received server push stream");
    for (typ, name) in
        [(CONTROL_STREAM, "Control"), (QPACK_ENCODER_STREAM, "QPACK encoder"), (QPACK_DECODER_STREAM, "QPACK decoder")]
    {
        let s = new_test_spdy_session(1 << 18);
        assert!(s.process_read_unidirectional_pending_stream(typ, ControlInput::new()).is_some(), "{name}");
        assert!(s.process_read_unidirectional_pending_stream(typ, ControlInput::new()).is_none(), "{name}");
        require_session_error(&s, HTTP_DUPLICATE_UNIDIRECTIONAL_STREAM, &format!("{name} stream is received twice."));
    }
}

#[test]
fn test_h3_resumed_settings() {
    for (id, name, change) in [
        (
            SETTINGS_MAX_FIELD_SECTION_SIZE,
            "SETTINGS_MAX_FIELD_SECTION_SIZE",
            "Server sent an SETTINGS_MAX_FIELD_SECTION_SIZE: 31 which reduces current value: 32",
        ),
        (
            SETTINGS_QPACK_BLOCKED_STREAMS,
            "SETTINGS_QPACK_BLOCKED_STREAMS",
            "Server sent an SETTINGS_QPACK_BLOCKED_STREAMS: 31 which reduces current value: 32",
        ),
        (
            SETTINGS_QPACK_MAX_TABLE_CAPACITY,
            "SETTINGS_QPACK_MAX_TABLE_CAPACITY",
            "Server sent an SETTINGS_QPACK_MAX_TABLE_CAPACITY: 31 while current value is: 32",
        ),
    ] {
        for rejected in [false, true] {
            for new_settings in
                [SettingsFrame::from([(id, 32)]), SettingsFrame::from([(id, 31)]), SettingsFrame::new()]
            {
                let s = new_test_spdy_session(1 << 18);
                assert!(
                    s.resume_application_state(&serialize_settings_frame(&SettingsFrame::from([(id, 32)])))
                        && s.err().is_none()
                        && !s.settings_received.get(),
                    "resume {name}"
                );
                s.was_zero_rtt_rejected.set(rejected);
                let ok = s.on_settings_frame(&new_settings);
                if new_settings.get(&id) == Some(&32) || rejected && new_settings.is_empty() {
                    assert!(ok && s.err().is_none() && s.settings_received.get(), "{name} {:?}", s.err());
                    continue;
                }
                assert!(!ok && !s.settings_received.get(), "accepted {new_settings:?}");
                if rejected {
                    require_session_error(
                        &s,
                        HTTP_ZERO_RTT_REJECTION_SETTINGS_MISMATCH,
                        &format!("Server rejected 0-RTT, aborting because {change}"),
                    );
                } else if new_settings.is_empty() {
                    require_session_error(
                        &s,
                        HTTP_ZERO_RTT_RESUMPTION_SETTINGS_MISMATCH,
                        &format!("Server accepted 0-RTT but omitted non-default {name}"),
                    );
                } else {
                    require_session_error(&s, HTTP_ZERO_RTT_RESUMPTION_SETTINGS_MISMATCH, change);
                }
            }
        }
    }
    let s = new_test_spdy_session(1 << 18);
    assert!(!s.resume_application_state(&unhex("040201")), "resumed truncated SETTINGS");
}

#[test]
fn test_h3_resumed_settings_increase() {
    // A nonzero QPACK table maximum fixes the modulus used to encode the
    // Required Insert Count. It cannot increase, even after 0-RTT rejection.
    for rejected in [false, true] {
        for remembered in [0, 32] {
            for id in
                [SETTINGS_QPACK_MAX_TABLE_CAPACITY, SETTINGS_QPACK_BLOCKED_STREAMS, SETTINGS_MAX_FIELD_SECTION_SIZE]
            {
                let s = new_test_spdy_session(1 << 18);
                let observer = ControlObserver::install(&s);
                let cached = serialize_settings_frame(&SettingsFrame::from([(id, remembered)]));
                assert!(s.resume_application_state(&cached) && s.err().is_none(), "could not restore SETTINGS");
                s.was_zero_rtt_rejected.set(rejected);
                let settings = SettingsFrame::from([(id, 33)]);
                let ok = s.on_settings_frame(&settings);
                if id == SETTINGS_QPACK_MAX_TABLE_CAPACITY && remembered != 0 {
                    assert!(
                        !ok && !s.settings_received.get()
                            && observer.state.borrow().is_none()
                            && s.encoder().maximum_dynamic_table_capacity() == remembered,
                        "accepted a changed QPACK maximum"
                    );
                    let detail = "Server sent an SETTINGS_QPACK_MAX_TABLE_CAPACITY: 33 while current value is: 32";
                    if rejected {
                        require_session_error(
                            &s,
                            HTTP_ZERO_RTT_REJECTION_SETTINGS_MISMATCH,
                            &format!("Server rejected 0-RTT, aborting because {detail}"),
                        );
                    } else {
                        require_session_error(&s, HTTP_ZERO_RTT_RESUMPTION_SETTINGS_MISMATCH, detail);
                    }
                    continue;
                }
                assert!(
                    ok && s.err().is_none() && s.settings_received.get(),
                    "setting {id:#x} from {remembered} to 33: {:?}",
                    s.err()
                );
                assert_eq!(observer.state.borrow().as_ref(), Some(&serialize_settings_frame(&settings)));
            }
        }
    }
}

#[test]
fn test_h3_alps() {
    for (wire, detail) in [
        ("0000", "DATA frame forbidden"),
        ("0100", "HEADERS frame forbidden"),
        ("070100", "GOAWAY frame forbidden"),
        ("0d0100", "MAX_PUSH_ID frame forbidden"),
        ("800f0700020069", "PRIORITY_UPDATE frame forbidden"),
        ("404d00", "METADATA frame forbidden"),
        ("0c00", ""),
        ("0c0100", "Unable to read ORIGIN origin."),
        ("04000400", "multiple SETTINGS frames"),
        ("040201", "incomplete HTTP/3 frame"),
        ("04020501", "error parsing setting"),
    ] {
        let s = new_test_spdy_session(1 << 18);
        assert_eq!(s.on_alps_data(&unhex(wire)), detail, "{wire}");
    }
    let s = new_test_spdy_session(1 << 18);
    let frame = accept_ch(&[("https://a.example", "sec-ch-ua"), ("https://b.example", "sec-ch-ua-platform")]);
    let settings =
        SettingsFrame::from([(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 4096), (SETTINGS_MAX_FIELD_SECTION_SIZE, 512)]);
    let wire =
        [unhex("2102aabb"), serialize_settings_frame(&settings), serialize_accept_ch_frame(&frame)].concat();
    let o = ControlObserver::install(&s);
    assert_eq!(s.on_alps_data(&wire), "");
    assert!(!s.settings_received.get() && s.max_outbound_header_list_size.get() == 512);
    assert!(o.hints.borrow().is_empty());
    assert_eq!(*o.alps_hints.borrow(), [frame]);
    assert!(s.on_settings_frame(&settings) && s.settings_received.get(), "SETTINGS after ALPS {:?}", s.err());
}

#[test]
fn test_h3_settings_for_unnegotiated_protocols() {
    for id in [SETTINGS_H3_DATAGRAM_DRAFT04, SETTINGS_WEB_TRANS_DRAFT00, SETTINGS_WEB_TRANS_MAX_SESSIONS_DRAFT07] {
        for value in [0, 1, 2, (1 << 62) - 1] {
            let s = new_test_spdy_session(1 << 18);
            assert!(
                s.on_settings_frame(&SettingsFrame::from([(id, value)]))
                    && s.err().is_none()
                    && s.settings_received.get()
                    && !s.allow_extended_connect.get()
                    && s.http_datagram_support.get() == HTTPDatagramSupport::None,
                "setting {id:#x}={value} unexpectedly changed session"
            );
        }
    }
}

#[test]
fn test_h3_datagram_settings_across_handshake() {
    let s = new_test_spdy_session(1 << 18);
    assert_eq!(
        [
            HTTPDatagramSupport::None as u8,
            HTTPDatagramSupport::Draft04 as u8,
            HTTPDatagramSupport::Rfc as u8,
            HTTPDatagramSupport::RfcAndDraft04 as u8
        ],
        [0, 1, 2, 3],
        "unexpected HTTP datagram enum"
    );
    assert!(
        s.local_http_datagram_support() == HTTPDatagramSupport::Rfc
            && s.settings.borrow()[&SETTINGS_H3_DATAGRAM] == 1
            && s.http_datagram_support.get() == HTTPDatagramSupport::None,
        "initial state"
    );
    assert!(!s.settings.borrow().contains_key(&SETTINGS_H3_DATAGRAM_DRAFT04), "sent draft datagram setting");
    let alps = serialize_settings_frame(&SettingsFrame::from([(SETTINGS_H3_DATAGRAM, 1)]));
    assert_eq!(s.on_alps_data(&alps), "");
    assert_eq!(s.http_datagram_support.get(), HTTPDatagramSupport::Rfc);
    // A zero only leaves the negotiated state unchanged. Unsupported draft
    // values are ignored before the bool validation.
    assert!(
        s.on_settings_frame(&SettingsFrame::from([(SETTINGS_H3_DATAGRAM, 0), (SETTINGS_H3_DATAGRAM_DRAFT04, 2)]))
            && s.http_datagram_support.get() == HTTPDatagramSupport::Rfc
            && s.err().is_none(),
        "final state {:?}",
        s.err()
    );
}
