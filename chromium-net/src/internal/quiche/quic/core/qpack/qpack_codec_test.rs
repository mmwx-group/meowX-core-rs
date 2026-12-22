// Rust translation of internal/quiche/quic/core/qpack/qpack_codec_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::quiche::common::{Header, Headers};
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::internal::reference::Comparison;
use crate::internal::testutil::headerblock;

type SharedComparison = Rc<RefCell<Comparison>>;

struct Sender {
    tag: u8,
    buffered: Cell<u64>,
    data: RefCell<Vec<u8>>,
    c: SharedComparison,
}

impl Sender {
    fn new(tag: u8, c: &SharedComparison) -> Rc<Sender> {
        Rc::new(Sender { tag, buffered: Cell::new(0), data: RefCell::default(), c: c.clone() })
    }
    fn take(&self) -> Vec<u8> {
        self.data.take()
    }
}

impl StreamSenderDelegate for Sender {
    fn write_stream_data(&self, data: &[u8]) {
        let out = &mut self.c.borrow_mut().output;
        out.u8(self.tag);
        out.data(data);
        self.data.borrow_mut().extend_from_slice(data);
    }
    fn num_bytes_buffered(&self) -> u64 {
        self.buffered.get()
    }
}

struct StreamErrors {
    c: SharedComparison,
    errors: Cell<usize>,
}

impl StreamErrors {
    fn record(&self, tag: u8, code: ErrorCode, msg: &str) {
        let out = &mut self.c.borrow_mut().output;
        out.u8(tag);
        out.u32(code.0);
        out.string_field(msg.as_bytes());
        self.errors.set(self.errors.get() + 1);
    }
}

impl DecoderStreamErrorDelegate for StreamErrors {
    fn on_decoder_stream_error(&self, code: ErrorCode, msg: &str) {
        self.record(b'd', code, msg);
    }
}

impl EncoderStreamErrorDelegate for StreamErrors {
    fn on_encoder_stream_error(&self, code: ErrorCode, msg: &str) {
        self.record(b'e', code, msg);
    }
}

struct RecordHeaders {
    id: u32,
    c: SharedComparison,
    acc: Rc<DecodedHeadersAccumulator>,
    done: Cell<bool>,
    err: Cell<ErrorCode>,
    exceeded: Cell<bool>,
    headers: RefCell<Headers>,
}

impl DecodedHeadersVisitor for RecordHeaders {
    fn on_headers_decoded(&self, list: QuicHeaderList, exceeded: bool) {
        let out = &mut self.c.borrow_mut().output;
        out.u8(b'H');
        out.u32(self.id);
        out.bool(exceeded);
        out.u64(list.uncompressed_header_bytes);
        out.u64(list.compressed_header_bytes);
        for e in &list.headers {
            out.u8(1);
            out.string_field(&e.name);
            out.string_field(&e.value);
        }
        out.u8(0);
        self.done.set(true);
        self.exceeded.set(exceeded);
        self.headers.replace(list.headers);
    }

    fn on_header_decoding_error(&self, code: ErrorCode, msg: &str) {
        let out = &mut self.c.borrow_mut().output;
        out.u8(b'!');
        out.u32(self.id);
        out.u32(code.0);
        out.string_field(msg.as_bytes());
        self.err.set(code);
        self.done.set(true);
    }
}

struct PeerPair {
    c: SharedComparison,
    errors: Rc<StreamErrors>,
    send_e: Rc<Sender>,
    send_d: Rc<Sender>,
    e: Rc<QpackEncoder>,
    d: Rc<QpackDecoder>,
    streams: HashMap<u32, Rc<RecordHeaders>>,
}

/// The first operation of a new pair is always a reset.
fn peer_pair(capacity: u64, blocked: u64, huffman: bool, cookie: bool) -> PeerPair {
    peer_pair_with(Rc::default(), capacity, blocked, huffman, cookie)
}

fn peer_pair_with(c: SharedComparison, capacity: u64, blocked: u64, huffman: bool, cookie: bool) -> PeerPair {
    {
        let mut c = c.borrow_mut();
        c.op(b'R');
        c.input.u64(capacity);
        c.input.u64(blocked);
        c.input.bool(huffman);
        c.input.bool(cookie);
    }
    let errors = Rc::new(StreamErrors { c: c.clone(), errors: Cell::new(0) });
    let send_e = Sender::new(b'A', &c);
    let send_d = Sender::new(b'B', &c);
    let encoding = if huffman { HuffmanEncoding::Enabled } else { HuffmanEncoding::Disabled };
    let crumbling = if cookie { CookieCrumbling::Enabled } else { CookieCrumbling::Disabled };
    let decoder_errors: Weak<StreamErrors> = Rc::downgrade(&errors);
    let encoder_errors: Weak<StreamErrors> = Rc::downgrade(&errors);
    let e = QpackEncoder::new(decoder_errors, encoding, crumbling);
    let d = QpackDecoder::new(capacity, blocked, encoder_errors);
    e.set_stream_sender_delegate(send_e.clone());
    d.set_stream_sender_delegate(send_d.clone());
    e.set_maximum_dynamic_table_capacity(capacity);
    e.set_maximum_blocked_streams(blocked);
    PeerPair { c, errors, send_e, send_d, e, d, streams: HashMap::new() }
}

impl PeerPair {
    fn reset(&mut self, capacity: u64, blocked: u64, huffman: bool, cookie: bool) {
        for h in self.streams.values() {
            h.acc.close();
        }
        self.d.close();
        *self = peer_pair_with(self.c.clone(), capacity, blocked, huffman, cookie);
    }

    fn set_capacity(&self, n: u64) {
        {
            let mut c = self.c.borrow_mut();
            c.op(b'T');
            c.input.u64(n);
        }
        self.e.set_dynamic_table_capacity(n);
    }

    fn set_blocked(&self, n: u64) {
        let mut c = self.c.borrow_mut();
        c.op(b'M');
        c.input.u64(n);
        c.output.bool(self.e.set_maximum_blocked_streams(n));
    }

    fn encode(&self, id: u32, buffered: u64, headers: &Headers) -> Vec<u8> {
        {
            let mut c = self.c.borrow_mut();
            c.op(b'E');
            c.input.u32(id);
            c.input.u64(buffered);
            c.input.u32(headers.len() as u32);
            self.send_e.buffered.set(buffered);
            for h in headers {
                c.input.string_field(&h.name);
                c.input.string_field(&h.value);
            }
        }
        let mut sent = 0;
        let block = self.e.encode_header_list(id as u64, &headerblock::new(headers), Some(&mut sent));
        let out = &mut self.c.borrow_mut().output;
        out.u8(b'E');
        out.data(&block);
        out.u64(sent);
        out.bool(self.e.dynamic_table_entry_referenced());
        block
    }

    fn receive(&self, which: u8, chunk: usize, data: &[u8]) {
        {
            let mut c = self.c.borrow_mut();
            c.op(which);
            c.input.u32(chunk as u32);
            c.input.data(data);
        }
        for piece in data.chunks(chunk) {
            if which == b'e' {
                self.d.encoder_stream_receiver().decode(piece);
            } else {
                self.e.decoder_stream_receiver().decode(piece);
            }
        }
    }

    fn flush(&self) {
        self.c.borrow_mut().op(b'F');
        self.d.flush_decoder_stream();
    }

    fn cancel(&mut self, id: u32) {
        {
            let mut c = self.c.borrow_mut();
            c.op(b'C');
            c.input.u32(id);
        }
        if let Some(h) = self.streams.remove(&id) {
            h.acc.close();
        }
        self.d.on_stream_reset(id as u64);
    }

    fn decode(&mut self, id: u32, limit: u64, chunk: usize, data: &[u8]) -> Rc<RecordHeaders> {
        {
            let mut c = self.c.borrow_mut();
            c.op(b'D');
            c.input.u32(id);
            c.input.u64(limit);
            c.input.u32(chunk as u32);
            c.input.data(data);
        }
        if let Some(old) = self.streams.get(&id) {
            old.acc.close();
        }
        let h = Rc::new_cyclic(|h: &Weak<RecordHeaders>| RecordHeaders {
            id,
            c: self.c.clone(),
            acc: DecodedHeadersAccumulator::new(id as u64, &self.d, h.clone(), limit),
            done: Cell::new(false),
            err: Cell::default(),
            exceeded: Cell::new(false),
            headers: RefCell::default(),
        });
        self.streams.insert(id, h.clone());
        for piece in data.chunks(chunk) {
            if h.done.get() {
                break;
            }
            h.acc.decode(piece);
        }
        if !h.done.get() {
            h.acc.end_header_block();
        }
        self.c.borrow_mut().output.bool(self.d.dynamic_table_entry_referenced());
        h
    }
}

const REFERENCE: &str = "QUICHE_QPACK_REFERENCE";

#[test]
fn test_qpack_reference() {
    let shared: SharedComparison = Rc::default();
    let mut pair: Option<PeerPair> = None;
    let mut r = Rand::new(9204);
    for capacity in [0, 32, 128, 300, 1024, 4096, 65536] {
        for blocked in [0, 1, 4, 100] {
            match &mut pair {
                Some(c) => c.reset(capacity, blocked, blocked != 4, blocked != 1),
                None => pair = Some(peer_pair_with(shared.clone(), capacity, blocked, blocked != 4, blocked != 1)),
            }
            let c = pair.as_mut().unwrap();
            if capacity > 0 {
                c.set_capacity(capacity);
            }
            c.set_blocked(0);
            let mut queued: Vec<Rc<RecordHeaders>> = Vec::new();
            for i in 0..88usize {
                let id = 4 * i as u32;
                let mut b = vec![0; r.intn(75)];
                r.read(&mut b);
                let mut headers: Headers = vec![
                    Header::new(":authority", format!("www.{}.example:443", i % 9)),
                    Header::new(":method", "CONNECT"),
                    Header::new("accept", "*/*"),
                    Header::new("cookie", "\ta=b; c=d;  e=;z;\t"),
                    Header::new("foo", "bar"),
                    Header::new("x-3", "v3"),
                    Header::new("foo", "second"),
                    Header::new(format!("x-{}", i % 12), &b),
                ];
                if i % 12 == 0 {
                    headers.push(Header::new("x-long", vec![b'a'; 400]));
                }
                if i % 10 == 3 {
                    headers.push(Header::new("cookie", "5=2; 6=5 "));
                }
                let mut buffered = 0;
                if i % 6 == 5 {
                    buffered = 65537;
                } else if i % 7 == 1 {
                    buffered = 65536;
                }
                let data = c.encode(id, buffered, &headers);
                if i % 3 == 0 {
                    c.receive(b'e', i % 5 + 1, &c.send_e.take());
                }
                queued.push(c.decode(id, 1 << 16, [1, 4, 17, 8192][i % 4], &data));
                if i % 4 == 3 {
                    c.receive(b'e', 1 + i % 7, &c.send_e.take());
                    for x in queued.drain(..) {
                        assert!(
                            x.done.get()
                                && x.err.get() == ErrorCode(0)
                                && !x.exceeded.get()
                                && headerblock::get(&x.headers.borrow(), b":method") == b"CONNECT",
                            "capacity={capacity} blocked={blocked} id={} done={} error={:?} exceeded={}",
                            x.id,
                            x.done.get(),
                            x.err.get(),
                            x.exceeded.get()
                        );
                    }
                    if i % 8 == 7 {
                        c.cancel(id);
                    }
                    c.flush();
                    c.receive(b'd', 1 + i % 3, &c.send_d.take());
                    assert_eq!(c.errors.errors.get(), 0, "codec rejected generated stream");
                }
            }
        }
    }
    shared.borrow().check(REFERENCE, "7cdea7369271a5105b118f1b45c37ad07d6b6fdbb1da08e6a2ccd7d2498b2472");
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn test_qpack_malformed_reference() {
    let shared: SharedComparison = Rc::default();
    let mut pair: Option<PeerPair> = None;
    let mut r = Rand::new(5292);
    for text in [
        "", "01", "0000", "0000d9", "000080", "000010", "00004f", "000000", "00005f8001",
        "000027ffffffffffff7f", "00002f00", "0000ff", "0000ffffffffffffffffffffff", "00005f0184ffffffff",
        "0280", "0200", "020010", "028010", "020080", "0200400141", "0280000141", "03801011", "028180", "0100",
        "0000d9d9d9", "0200d980", "ff81",
    ] {
        let b = unhex(text);
        for chunk in [1, 3, 64] {
            for limit in [1, 40, 32768] {
                reset_pair(&mut pair, &shared);
                let c = pair.as_mut().unwrap();
                c.decode(0, limit, chunk, &b);
                c.decode(4, limit, chunk, &b);
                c.receive(b'e', chunk, &[0x3f, 0xe1, 0x01, 0x41, b'a', 0x01, b'b', 0x41, b'b', 0x01, b'c']);
                c.flush();
            }
        }
    }
    for i in 0..2400usize {
        reset_pair(&mut pair, &shared);
        let c = pair.as_mut().unwrap();
        let mut b = vec![0; 2 + r.intn(70)];
        r.read(&mut b);
        if i % 4 == 0 {
            b[0] = 0;
            b[1] = 0;
        }
        match i % 3 {
            0 => {
                c.decode(0, 1024, 1 + i % 11, &b);
            }
            1 => c.receive(b'e', i % 7 + 1, &b),
            _ => c.receive(b'd', i % 5 + 1, &b),
        }
    }
    shared.borrow().check(REFERENCE, "5d5773d8965c5dff472fcc0581c886a97449149aa3fab7792b7e566fdad8c457");
}

fn reset_pair(pair: &mut Option<PeerPair>, shared: &SharedComparison) {
    match pair {
        Some(c) => c.reset(256, 1, true, true),
        None => *pair = Some(peer_pair_with(shared.clone(), 256, 1, true, true)),
    }
}

#[test]
fn test_qpack_conversions_reference() {
    let mut c = Comparison::new();
    for a in [0, 1, 2, 3, 6, 7, 8, 9, 16, 17, 1024, 1025, u64::MAX - 1, u64::MAX] {
        for b in [0, 1, 2, 3, 8, 512, 1024, 1 << 30, 1 << 56] {
            for total in [0, 1, 2, 3, 5, 6, 10, 27, 512, 1024, 1025, u64::MAX - 1, u64::MAX] {
                c.op(b'X');
                c.input.u64(a);
                c.input.u64(b);
                c.input.u64(total);
                let out = &mut c.output;
                let mut n = 123;
                out.bool(encoder_stream_relative_index_to_absolute_index(a, b, &mut n));
                out.u64(n);
                out.bool(request_stream_relative_index_to_absolute_index(a, b, &mut n));
                out.u64(n);
                out.bool(post_base_index_to_absolute_index(a, b, &mut n));
                out.u64(n);
                out.bool(decode_required_insert_count(a, b, total, &mut n));
                out.u64(n);
                if b != 0 {
                    out.u64(encode_required_insert_count(a, b));
                }
            }
        }
    }
    c.check(REFERENCE, "ee94ecfdb7de15eb109145326c9cffb4ad9b2f141051a83afc94e6b41be92e9e");
}

#[test]
fn test_encoder_table_growth_and_duplicate() {
    const SIZE: u64 = QPACK_ENTRY_SIZE_OVERHEAD + 2;
    let mut table = QpackEncoderHeaderTable::new();
    table.set_maximum_dynamic_table_capacity(8 * SIZE);
    table.set_dynamic_table_capacity(8 * SIZE);
    table.insert_entry(b"x", b"0");
    let first = table.dynamic_entries.front().clone();
    for i in 1..8 {
        table.insert_entry(b"x", i.to_string().as_bytes());
    }
    assert!(Rc::ptr_eq(table.dynamic_entries.front(), &first), "growing the encoder deque moved its first entry");
    table.insert_entry(b"x", b"7");
    table.set_dynamic_table_capacity(SIZE);
    let want = |match_type| MatchResult { match_type, is_static: false, index: 8 };
    assert_eq!(table.find_header_field(b"x", b"7"), want(MatchType::NameAndValue), "duplicate after eviction");
    assert_eq!(table.find_header_name(b"x"), want(MatchType::Name), "name after eviction");
}

#[test]
fn test_decoder_duplicate_evicts_source() {
    const SIZE: u64 = QPACK_ENTRY_SIZE_OVERHEAD + 2;
    let table = QpackDecoderHeaderTable::new();
    table.set_maximum_dynamic_table_capacity(SIZE);
    table.set_dynamic_table_capacity(SIZE);
    table.insert_entry(b"x", b"0");
    for i in 1..20 {
        let entry = table.lookup_entry(false, i - 1).expect("entry");
        assert!(entry.name() == b"x" && entry.value() == b"0", "entry {} = {entry:?}", i - 1);
        assert_eq!(table.insert_entry(entry.name(), entry.value()), i, "duplicate index");
        assert!(
            table.lookup_entry(false, i - 1).is_none()
                && table.lookup_entry(false, i + 1).is_none()
                && table.dropped_entry_count() == i
                && table.inserted_entry_count() == i + 1,
            "incorrect table bounds after duplicate {i}"
        );
    }
}

#[test]
fn test_blocking_manager_header_acknowledgement() {
    let mut b = BlockingManager::new();
    let send = |b: &mut BlockingManager, stream_id, index| {
        let mut indices = IndexSet::new();
        indices.insert(index);
        b.on_header_block_sent(stream_id, indices, indices.required_insert_count());
    };
    send(&mut b, 0, 4);
    send(&mut b, 4, 1);
    send(&mut b, 8, 5);
    send(&mut b, 12, 1);
    assert!(
        b.on_insert_count_increment(2)
            && b.stream_is_blocked(0)
            && !b.stream_is_blocked(4)
            && b.stream_is_blocked(8)
            && !b.stream_is_blocked(12)
            && b.num_blocked_streams == 2,
        "increment did not unlink the middle and last eligible streams"
    );
    // Add a second and third outstanding header block to the unblocked stream.
    send(&mut b, 4, 2);
    send(&mut b, 4, 6);
    assert!(
        !b.blocking_allowed_on_stream(12, 3) && b.blocking_allowed_on_stream(4, 3) && b.num_blocked_streams == 3,
        "blocked stream counted more or less than once"
    );
    assert!(
        b.on_header_acknowledgement(4) && b.known_received_count() == 2 && b.smallest_blocking_index() == 1,
        "first acknowledgement released the other stream's reference"
    );
    b.on_stream_cancellation(12);
    assert!(
        b.smallest_blocking_index() == 2
            && b.on_header_acknowledgement(4)
            && b.known_received_count() == 3
            && b.stream_is_blocked(4)
            && b.smallest_blocking_index() == 4,
        "wrong header block acknowledged after growing the queue"
    );
    b.on_stream_cancellation(8);
    assert!(
        !b.stream_is_blocked(8) && !b.on_header_acknowledgement(8) && b.num_blocked_streams == 2,
        "cancellation left a stream in the blocked list"
    );
    assert!(
        b.on_header_acknowledgement(4)
            && b.known_received_count() == 7
            && b.num_blocked_streams == 0
            && !b.stream_is_blocked(0)
            && b.on_header_acknowledgement(0)
            && b.smallest_blocking_index() == u64::MAX,
        "acknowledgement did not release all references"
    );
}

#[test]
fn test_blocked_decoder_observer_lifetime() {
    for table_first in [false, true] {
        let mut pair = peer_pair(256, 2, true, true);
        pair.decode(0, 1024, 1, &[0x02, 0x00, 0x80]);
        pair.decode(4, 1024, 1, &[0x02, 0x00, 0x80]);
        let observers = |pair: &PeerPair| pair.d.header_table.observers.borrow().len();
        assert_eq!(observers(&pair), 2, "expected both streams to wait for insertion count 1");
        if table_first {
            pair.d.close();
        }
        pair.streams[&4].acc.close();
        pair.streams[&4].acc.close();
        if !table_first {
            pair.receive(b'e', 1, &[0x3f, 0xe1, 0x01, 0x41, b'a', 0x01, b'b']);
            assert!(
                pair.streams[&0].done.get()
                    && pair.streams[&0].err.get() == ErrorCode(0)
                    && !pair.streams[&4].done.get(),
                "wrong observer notified at the common threshold"
            );
            pair.d.close();
        }
        pair.streams[&0].acc.close();
        assert_eq!(observers(&pair), 0, "observer retained after close");
    }
}
