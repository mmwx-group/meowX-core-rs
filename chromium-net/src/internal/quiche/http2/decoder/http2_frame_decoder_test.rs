// Rust translation of internal/quiche/http2/decoder/http2_frame_decoder_test.go (naiveproxy-go e610e492).

use super::go_math_rand::Rand;
use super::*;
use crate::internal::quiche::internal::reference::{Buffer, Comparison};

struct Trace<'a> {
    t: &'a mut Buffer,
    accept: bool,
}

impl Trace<'_> {
    fn header(&mut self, h: FrameHeader) {
        self.t.u32(h.payload_length);
        self.t.u8(h.r#type.0);
        self.t.u8(h.flags);
        self.t.u32(h.stream_id);
    }
}

impl FrameDecoderListener for Trace<'_> {
    fn on_frame_header(&mut self, h: FrameHeader) -> bool {
        self.t.u8(1);
        self.header(h);
        self.accept
    }
    fn on_data_start(&mut self, h: FrameHeader) {
        self.t.u8(2);
        self.header(h);
    }
    fn on_data_payload(&mut self, d: &[u8]) {
        self.t.u8(3);
        self.t.data(d);
    }
    fn on_data_end(&mut self) {
        self.t.u8(4);
    }
    fn on_headers_start(&mut self, h: FrameHeader) {
        self.t.u8(5);
        self.header(h);
    }
    fn on_headers_priority(&mut self, p: PriorityFields) {
        self.t.u8(6);
        self.t.u32(p.stream_dependency);
        self.t.bool(p.is_exclusive);
        self.t.u32(p.weight);
    }
    fn on_hpack_fragment(&mut self, d: &[u8]) {
        self.t.u8(7);
        self.t.data(d);
    }
    fn on_headers_end(&mut self) {
        self.t.u8(8);
    }
    fn on_priority_frame(&mut self, h: FrameHeader, p: PriorityFields) {
        self.t.u8(9);
        self.header(h);
        self.t.u32(p.stream_dependency);
        self.t.bool(p.is_exclusive);
        self.t.u32(p.weight);
    }
    fn on_continuation_start(&mut self, h: FrameHeader) {
        self.t.u8(10);
        self.header(h);
    }
    fn on_continuation_end(&mut self) {
        self.t.u8(11);
    }
    fn on_pad_length(&mut self, n: usize) {
        self.t.u8(12);
        self.t.u32(n as u32);
    }
    fn on_padding(&mut self, d: &[u8]) {
        self.t.u8(13);
        self.t.data(d);
    }
    fn on_rst_stream(&mut self, h: FrameHeader, e: ErrorCode) {
        self.t.u8(14);
        self.header(h);
        self.t.u32(e.0);
    }
    fn on_settings_start(&mut self, h: FrameHeader) {
        self.t.u8(15);
        self.header(h);
    }
    fn on_setting(&mut self, s: SettingFields) {
        self.t.u8(16);
        self.t.u32(s.parameter.0 as u32);
        self.t.u32(s.value);
    }
    fn on_settings_end(&mut self) {
        self.t.u8(17);
    }
    fn on_settings_ack(&mut self, h: FrameHeader) {
        self.t.u8(18);
        self.header(h);
    }
    fn on_push_promise_start(&mut self, h: FrameHeader, r: PushPromiseFields, n: usize) {
        self.t.u8(19);
        self.header(h);
        self.t.u32(r.promised_stream_id);
        self.t.u32(n as u32);
    }
    fn on_push_promise_end(&mut self) {
        self.t.u8(20);
    }
    fn on_ping(&mut self, h: FrameHeader, g: PingFields) {
        self.t.u8(21);
        self.header(h);
        self.t.data(&g.0);
    }
    fn on_ping_ack(&mut self, h: FrameHeader, g: PingFields) {
        self.t.u8(22);
        self.header(h);
        self.t.data(&g.0);
    }
    fn on_go_away_start(&mut self, h: FrameHeader, w: GoAwayFields) {
        self.t.u8(23);
        self.header(h);
        self.t.u32(w.last_stream_id);
        self.t.u32(w.error_code.0);
    }
    fn on_go_away_opaque_data(&mut self, d: &[u8]) {
        self.t.u8(24);
        self.t.data(d);
    }
    fn on_go_away_end(&mut self) {
        self.t.u8(25);
    }
    fn on_window_update(&mut self, h: FrameHeader, u: u32) {
        self.t.u8(26);
        self.header(h);
        self.t.u32(u);
    }
    fn on_alt_svc_start(&mut self, h: FrameHeader, n: usize, m: usize) {
        self.t.u8(27);
        self.header(h);
        self.t.u32(n as u32);
        self.t.u32(m as u32);
    }
    fn on_alt_svc_origin_data(&mut self, d: &[u8]) {
        self.t.u8(28);
        self.t.data(d);
    }
    fn on_alt_svc_value_data(&mut self, d: &[u8]) {
        self.t.u8(29);
        self.t.data(d);
    }
    fn on_alt_svc_end(&mut self) {
        self.t.u8(30);
    }
    fn on_priority_update_start(&mut self, h: FrameHeader, a: PriorityUpdateFields) {
        self.t.u8(31);
        self.header(h);
        self.t.u32(a.prioritized_stream_id);
    }
    fn on_priority_update_payload(&mut self, d: &[u8]) {
        self.t.u8(32);
        self.t.data(d);
    }
    fn on_priority_update_end(&mut self) {
        self.t.u8(33);
    }
    fn on_unknown_start(&mut self, h: FrameHeader) {
        self.t.u8(34);
        self.header(h);
    }
    fn on_unknown_payload(&mut self, d: &[u8]) {
        self.t.u8(35);
        self.t.data(d);
    }
    fn on_unknown_end(&mut self) {
        self.t.u8(36);
    }
    fn on_padding_too_long(&mut self, h: FrameHeader, n: usize) {
        self.t.u8(37);
        self.header(h);
        self.t.u32(n as u32);
    }
    fn on_frame_size_error(&mut self, h: FrameHeader) {
        self.t.u8(38);
        self.header(h);
    }
}

#[test]
fn test_decode_frames() {
    let mut c = Comparison::new();
    let mut prng = Rand::new(97531);
    fn compare(c: &mut Comparison, accept: bool, max: usize, parts: &[&[u8]]) {
        c.op(b'D');
        c.input.bool(accept);
        c.input.u32(max as u32);
        c.input.u32(parts.len() as u32);
        let mut d = FrameDecoder::new();
        d.set_maximum_payload_size(max);
        for part in parts {
            c.input.data(part);
            let mut b = DecodeBuffer::new(part);
            loop {
                let status = d.decode_frame(
                    &mut b,
                    &mut Trace {
                        t: &mut c.output,
                        accept,
                    },
                );
                c.output.u8(0);
                c.output.u8(status as u8);
                c.output.u32(b.offset() as u32);
                c.output.bool(d.is_discarding_payload());
                if !b.has_data()
                    && (!d.is_discarding_payload()
                        || d.remaining_payload() + d.remaining_padding() != 0)
                {
                    break;
                }
            }
        }
    }
    const MAX: usize = DEFAULT_MAX_FRAME_SIZE as usize;
    for kind in [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 255] {
        for flags in [0u8, 1, 4, 8, 0x20, 0x28, 0xff] {
            for n in 0..=16usize {
                let mut data = vec![0u8; n + 9];
                prng.read(&mut data);
                data[0] = 0;
                data[1] = 0;
                data[2] = n as u8;
                data[3] = kind;
                data[4] = flags;
                if n > 0 && flags & FLAG_PADDED != 0 && n % 4 != 0 {
                    data[9] = (n % 3) as u8;
                }
                if kind == 10 && n >= 2 && n % 4 != 0 {
                    data[9] = 0;
                    data[10] = (n / 2) as u8;
                }
                compare(&mut c, true, MAX, &[&data]);
                for split in 0..=data.len() {
                    compare(&mut c, true, MAX, &[&data[..split], &[], &data[split..]]);
                }
                compare(&mut c, false, MAX, &[&data[..9], &data[9..]]);
                compare(&mut c, true, 5, &[&data[..9], &data[9..]]);
            }
        }
    }
    for _ in 0..4000 {
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let n = prng.intn(64);
            let mut part = vec![0u8; n + 9];
            prng.read(&mut part);
            let kind = prng.intn(20) as u8;
            part[0] = 0;
            part[1] = 0;
            part[2] = n as u8;
            part[3] = kind;
            if n > 0 && prng.intn(2) == 0 {
                part[9] %= n as u8;
            }
            buf.extend_from_slice(&part);
        }
        let mut chunks: Vec<&[u8]> = Vec::new();
        let mut rest: &[u8] = &buf;
        while !rest.is_empty() {
            let mut size = prng.intn(18) + 1;
            if size > rest.len() {
                size = rest.len();
            }
            chunks.push(&rest[..size]);
            rest = &rest[size..];
        }
        let max = prng.intn(90);
        compare(&mut c, true, max, &chunks);
    }
    c.check(
        "QUICHE_DECODER_REFERENCE",
        "fb34804f9937d260560158544f09dadcc594cafe5b47bcc7fd4536fcef0f4b5e",
    );
}

#[test]
fn test_headers_payload_state_order() {
    for (i, code) in [
        HeadersPayloadState::HeadersReadPadLength,
        HeadersPayloadState::HeadersStartDecodingPriorityFields,
        HeadersPayloadState::HeadersReadPayload,
        HeadersPayloadState::HeadersSkipPadding,
        HeadersPayloadState::HeadersResumeDecodingPriorityFields,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            code as usize, i,
            "HEADERS payload state {} = {}",
            i, code as usize
        );
    }
}
