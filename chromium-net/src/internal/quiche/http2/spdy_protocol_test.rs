// Rust translation of internal/quiche/http2/spdy_protocol_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::common::Header;
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, SettingsParameter, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED,
    FLAG_PRIORITY, FRAME_HEADER_SIZE,
};
use crate::internal::testutil::headerblock;

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[test]
fn test_parse_settings_id() {
    for id in [
        SettingsParameter(0),
        SettingsParameter(1),
        SettingsParameter(6),
        SettingsParameter(7),
        SettingsParameter(8),
        SettingsParameter(9),
        SettingsParameter(10),
        EXPERIMENT_SCHEDULER,
        SettingsParameter(65535),
    ] {
        let mut known = KnownSettingsID(0xcccc);
        let valid = parse_settings_id(id, &mut known);
        let expected = id >= SettingsParameter::HEADER_TABLE_SIZE
            && id <= DEPRECATE_HTTP2_PRIORITIES
            && id != SettingsParameter(7)
            || id == EXPERIMENT_SCHEDULER;
        assert!(valid == expected, "setting {}: parsed={}", id.0, valid);
        // ID 7 is in the numeric range and is assigned before the switch.
        let mut want = KnownSettingsID(0xcccc);
        if expected || id == SettingsParameter(7) {
            want = KnownSettingsID(id.0);
        }
        assert!(
            known == want,
            "setting {}: assigned {}, want {}",
            id.0,
            known.0,
            want.0
        );
    }
}

#[test]
fn test_frame_payload_ownership() {
    let mut payload = b"a\x00b".to_vec();
    let data = DataIR::new(1, &payload);
    let unknown = UnknownIR::new(1, FrameType(0x8a), 0, &payload);
    payload[0] = b'X';
    let mut framer = Framer::new(CompressionOption::EnableCompression);
    let irs: [(&str, &dyn FrameIR); 2] = [("DataIR", &data), ("UnknownIR", &unknown)];
    for (name, ir) in irs {
        let frame = framer.serialize_frame(ir);
        let got = &frame[FRAME_HEADER_SIZE..];
        assert!(
            got == b"a\x00b",
            "{} retained the caller's payload, got {:?}",
            name,
            got
        );
    }
}

#[test]
fn test_frame_serialization_visitor() {
    let mut settings = SettingsIR::new();
    settings.add_setting(SettingsParameter::ENABLE_PUSH, 1);
    settings.add_setting(SettingsParameter::HEADER_TABLE_SIZE, -1);
    let mut data = DataIR::new(1, b"test");
    data.set_padding_len(1);
    let headers = HeadersIR::new(
        3,
        headerblock::new(&headerblock::headers(&[(":status", "200")])),
    );
    assert!(
        !(headers.weight != 16 || headers.has_priority || headers.fin),
        "unexpected HEADERS defaults"
    );
    let mut visitor_framer = Framer::default();
    let mut direct_framer = Framer::default();
    #[track_caller]
    fn check(visitor_framer: &mut Framer, name: &str, ir: &dyn FrameIR, want: Vec<u8>) {
        let got = visitor_framer.serialize_frame(ir);
        assert!(got == want, "{}: got {:x?}, want {:x?}", name, got, want);
    }
    check(
        &mut visitor_framer,
        "DataIR",
        &data,
        direct_framer.serialize_data(&data),
    );
    let rst = RstStreamIR::new(1, ErrorCode::CANCEL);
    check(
        &mut visitor_framer,
        "RstStreamIR",
        &rst,
        direct_framer.serialize_rst_stream(&rst),
    );
    check(
        &mut visitor_framer,
        "SettingsIR",
        &settings,
        direct_framer.serialize_settings(&settings),
    );
    let ping = PingIR::new(0x0123456789abcdef);
    check(
        &mut visitor_framer,
        "PingIR",
        &ping,
        direct_framer.serialize_ping(&ping),
    );
    let goaway = GoAwayIR::new(1, ErrorCode::PROTOCOL_ERROR, b"bad frame");
    check(
        &mut visitor_framer,
        "GoAwayIR",
        &goaway,
        direct_framer.serialize_go_away(&goaway),
    );
    check(
        &mut visitor_framer,
        "HeadersIR",
        &headers,
        direct_framer.serialize_headers(&headers),
    );
    let window = WindowUpdateIR::new(1, 4321);
    check(
        &mut visitor_framer,
        "WindowUpdateIR",
        &window,
        direct_framer.serialize_window_update(&window),
    );
    let priority = PriorityIR::new(3, 1, 256, true);
    check(
        &mut visitor_framer,
        "PriorityIR",
        &priority,
        direct_framer.serialize_priority(&priority),
    );
    let update = PriorityUpdateIR::new(7, 3, b"u=7");
    check(
        &mut visitor_framer,
        "PriorityUpdateIR",
        &update,
        direct_framer.serialize_priority_update(&update),
    );
    let frame = visitor_framer.serialize_frame(&update);
    assert!(
        !(be_u32(&frame[5..9]) != 7 || be_u32(&frame[9..13]) != 3),
        "PRIORITY_UPDATE IDs: {:x?}",
        frame
    );
    let unknown = UnknownIR::new(7, FrameType(0x8a), 1, b"opaque");
    check(
        &mut visitor_framer,
        "UnknownIR",
        &unknown,
        direct_framer.serialize_unknown(&unknown),
    );
}

#[test]
fn test_continuation_carries_end_headers_after_padding() {
    let mut framer = Framer::new(CompressionOption::DisableCompression);
    let mut headers = HeadersIR::new(
        3,
        headerblock::new(&[Header::new(b"x", &vec![b'v'; MAX_CONTROL_FRAME_SEND_SIZE])]),
    );
    headers.has_priority = true;
    headers.fin = true;
    headers.set_padding_len(256);
    let frame = framer.serialize_frame(&headers);
    assert!(
        frame.len() > MAX_CONTROL_FRAME_SEND_SIZE + FRAME_HEADER_SIZE,
        "missing continuation, size {}",
        frame.len()
    );
    let (first, second) = (
        &frame[..MAX_CONTROL_FRAME_SEND_SIZE],
        &frame[MAX_CONTROL_FRAME_SEND_SIZE..],
    );
    assert!(
        !(first[4] != FLAG_PRIORITY | FLAG_PADDED | FLAG_END_STREAM
            || first[9] != 255
            || first[first.len() - 255..] != [0u8; 255]),
        "invalid first fragment or padding"
    );
    assert!(
        !(second[3] != FrameType::CONTINUATION.0
            || second[4] != FLAG_END_HEADERS
            || be_u32(&second[5..9]) != headers.stream_id),
        "continuation header {:x?}",
        &second[..9]
    );
}
