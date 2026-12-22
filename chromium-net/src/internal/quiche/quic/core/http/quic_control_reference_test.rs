// Rust translation of internal/quiche/quic/core/http/quic_control_reference_test.go (naiveproxy-go e610e492).

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::super::qpack::{self, StreamSenderDelegate, StreamWriter};
use super::super::{HttpStreamPriority, QuicError};
use super::http_codec_test::test_frame_header;
use super::quic_receive_control_stream_test::{accept_ch, go_away, origins, priority_update, ControlInput};
use super::quic_spdy_session_test::new_test_spdy_session;
use super::*;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::internal::reference::Comparison;

type SharedComparison = Rc<RefCell<Comparison>>;

/// Compare boundaries of individual WriteOrBufferData calls and outer
/// QuicConnection::ScopedPacketFlusher lifetimes, in addition to wire bytes.
struct SendTrace {
    out: SharedComparison,
    id: u8,
    depth: Rc<Cell<usize>>,
}

struct SendTraceFlusher(SharedComparison, Rc<Cell<usize>>);

impl Drop for SendTraceFlusher {
    fn drop(&mut self) {
        self.1.set(self.1.get() - 1);
        if self.1.get() == 0 {
            self.0.borrow_mut().output.u8(b'F');
        }
    }
}

impl SendTrace {
    fn new(out: &SharedComparison, id: u8) -> Rc<SendTrace> {
        Rc::new(SendTrace { out: out.clone(), id, depth: Rc::default() })
    }
}

impl StreamWriter for SendTrace {
    type Error = QuicError;
    type Flusher = Box<dyn Any>;
    fn scoped_packet_flusher(&self) -> Box<dyn Any> {
        self.depth.set(self.depth.get() + 1);
        Box::new(SendTraceFlusher(self.out.clone(), self.depth.clone()))
    }
    fn write_or_buffer_data(&self, data: &[u8], fin: bool) -> Result<(), QuicError> {
        assert!(!fin && self.depth.get() != 0, "unexpected unscoped or final critical stream write");
        let out = &mut self.out.borrow_mut().output;
        out.u8(b'W');
        out.u8(self.id);
        out.data(data);
        Ok(())
    }
    fn buffered_data_bytes(&self) -> u64 {
        0
    }
}

#[test]
fn test_h3_send_control_reference() {
    let c = SharedComparison::default();
    let mut random = Rand::new(237627);
    for i in 0..400 {
        c.borrow_mut().op(b'S');
        let mut entropy = vec![0u8; 15];
        random.read(&mut entropy);
        if i == 0 {
            entropy.fill(0);
        }
        c.borrow_mut().input.data(&entropy);
        let mut settings = SettingsFrame::new();
        settings.insert(SETTINGS_QPACK_MAX_TABLE_CAPACITY, random.intn(1 << 19) as u64);
        settings.insert(SETTINGS_QPACK_BLOCKED_STREAMS, random.intn(128) as u64);
        settings.insert(SETTINGS_MAX_FIELD_SECTION_SIZE, random.intn(1 << 24) as u64);
        settings.insert(SETTINGS_H3_DATAGRAM, 1);
        if i % 5 == 0 {
            settings.clear();
        }
        {
            let input = &mut c.borrow_mut().input;
            input.u8(settings.len() as u8);
            for id in [
                SETTINGS_QPACK_MAX_TABLE_CAPACITY,
                SETTINGS_MAX_FIELD_SECTION_SIZE,
                SETTINGS_QPACK_BLOCKED_STREAMS,
                SETTINGS_H3_DATAGRAM,
            ] {
                if let Some(&value) = settings.get(&id) {
                    input.u64(id);
                    input.u64(value);
                }
            }
        }
        let entropy = Box::new(std::io::Cursor::new(entropy));
        let ctrl = SendControlStream::new(SendTrace::new(&c, 2), &settings, Some(entropy));
        let enc = qpack::SendStream::new(SendTrace::new(&c, 10), QPACK_ENCODER_STREAM);
        let dec = qpack::SendStream::new(SendTrace::new(&c, 6), QPACK_DECODER_STREAM);
        const STEPS: usize = 14;
        c.borrow_mut().input.u32(STEPS as u32);
        for _ in 0..STEPS {
            let op = b"PSPGED"[random.intn(6)];
            c.borrow_mut().input.u8(op);
            match op {
                b'S' => ctrl.maybe_send_settings_frame().unwrap(),
                b'P' => {
                    let id = random.uint32() & !3;
                    let urgency = random.intn(8) as i32;
                    let p = HttpStreamPriority { urgency, incremental: random.intn(2) == 1 };
                    ctrl.write_priority_update(id, p).unwrap();
                }
                b'G' => {
                    let id = random.uint32() & !3;
                    ctrl.send_go_away(id).unwrap();
                }
                _ => {
                    let mut data = vec![0u8; random.intn(128) + 1];
                    random.read(&mut data);
                    let w = if op == b'D' { &dec } else { &enc };
                    w.write_stream_data(&data);
                    assert!(w.err.borrow().is_none());
                }
            }
        }
    }
    c.borrow().check("QUICHE_HTTP3_REFERENCE", "dbe27aa14bbc1fccf1c6ee65a00d6a42f8c661022a2b2dc522c550394a17f89b");
}

struct ReceiveTrace(SharedComparison);

impl ReceiveTrace {
    fn data(&self, tag: u8, data: &[u8]) {
        let out = &mut self.0.borrow_mut().output;
        out.u8(tag);
        out.data(data);
    }
    fn number(&self, tag: u8, n: u64) {
        let out = &mut self.0.borrow_mut().output;
        out.u8(tag);
        out.u64(n);
    }
}

impl ControlStreamVisitor for ReceiveTrace {
    fn on_application_state(&self, data: &[u8]) {
        self.data(b'S', data);
    }
    fn on_http3_go_away(&self, id: u64) {
        self.number(b'G', id);
    }
    fn on_origin_frame(&self, f: OriginFrame) {
        self.data(b'O', &serialize_origin_frame(&f));
    }
    fn on_accept_ch_frame_received_via_alps(&self, _: AcceptCHFrame) {
        panic!("ALPS callback on control stream");
    }
    fn on_accept_ch_frame(&self, f: AcceptCHFrame) {
        self.data(b'A', &serialize_accept_ch_frame(&f));
    }
}

fn check(c: &SharedComparison, parts: &[&[u8]]) {
    c.borrow_mut().op(b'R');
    let s = new_test_spdy_session(1 << 18);
    let trace = Rc::new(ReceiveTrace(c.clone()));
    let visitor: Rc<dyn ControlStreamVisitor> = trace.clone();
    s.set_control_stream_visitor(Rc::downgrade(&visitor));
    let input = ControlInput::new();
    input.mark_consumed.replace(Some(Box::new(move |n| trace.number(b'M', n))));
    let ctrl = s.process_read_unidirectional_pending_stream(CONTROL_STREAM, input.clone()).unwrap();
    for data in parts {
        input.deliver(&*ctrl, data);
        let out = &mut c.borrow_mut().output;
        out.u8(0);
        match s.err() {
            Some(err) => {
                out.u32(err.code.0);
                out.string_field(err.detail.as_bytes());
            }
            None => {
                out.u32(0);
                out.string_field(b"");
            }
        }
    }
}

#[test]
fn test_h3_receive_control_reference() {
    let c = SharedComparison::default();
    // Vary delivery boundaries around the original control-stream visitor.
    // Use valid session-level SETTINGS and GOAWAY values here. Their policy
    // is tested separately in the resumed settings and control stream tests.
    let settings = serialize_settings_frame(&SettingsFrame::from([(1, 4096), (7, 16), (6, 65536), (0x33, 1)]));
    let origin = serialize_origin_frame(&origins(&["https://proxy.example", "https://p.test:8811"]));
    let hints = serialize_accept_ch_frame(&accept_ch(&[("https://proxy.example", "sec-ch-ua")]));
    let priority = priority_update(8, "u=7, i");
    let goaway = go_away(4);
    let unknown = [&test_frame_header(2, FrameType(0x40))[..], &[1, 2]].concat();
    let metadata = [&serialize_metadata_frame_header(1)[..], b"x"].concat();
    let valid =
        [&settings[..], &origin, &origin, &hints, &priority, &unknown, &metadata, &goaway].concat();
    let suffixes: [&[u8]; 15] = [
        &[],
        &settings,
        &priority_update(12, "u="),
        &[0, 3, 1, 2, 3],
        &[1, 1, 5],
        &[2, 0],
        &[3, 1, 0],
        &[5, 0],
        &[6, 0],
        &[8, 0],
        &[9, 0],
        &[13, 1, 1],
        &[7, 0],
        &[12, 2, 0, 2],
        &[0x40, 0x89, 1, 4],
    ];
    for suffix in suffixes {
        let wire = [&valid[..], suffix].concat();
        for i in 0..=wire.len() {
            check(&c, &[&wire[..i], &wire[i..]]);
        }
    }
    let frames: [&[u8]; 10] = [
        &origin,
        &hints,
        &priority,
        &goaway,
        &unknown,
        &metadata,
        &[0, 1, b'a'],
        &[1, 0],
        &[13, 0],
        &[4, 4, 1, 1, 1, 2],
    ];
    for frame in frames {
        for i in 0..=frame.len() {
            check(&c, &[&frame[..i], &frame[i..], &settings]);
        }
    }
    c.borrow().check("QUICHE_HTTP3_REFERENCE", "7b0daa0b2f8022b1f30d8f7b8a9c9f6b72ff7d76d07a120b946118bee6d45897");
}
