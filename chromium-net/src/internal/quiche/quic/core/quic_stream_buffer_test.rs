// Rust translation of internal/quiche/quic/core/quic_stream_buffer_test.go (naiveproxy-go e610e492).

use super::quiche_data_test::{bit, ReferenceCases, SharedRand};
use super::quic_session_test::{active_test_session, bare_session};
use super::*;
use std::io::Read;
use std::rc::Weak;

fn stream_checksum(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |sum, &c| sum.wrapping_mul(31).wrapping_add(c as u64))
}

#[test]
fn test_sequencer_buffer() {
    let mut rc = ReferenceCases::default();
    let mut b = StreamSequencerBuffer::new(8 * 8192 + 123);
    let mut event = |b: &mut StreamSequencerBuffer, method: i32, off: u64, n: u64, v: u8| {
        let (mut processed, mut checksum) = (0u64, 0u64);
        let mut code = Q_NO_ERROR;
        match method {
            0 => match b.on_stream_data(off, &vec![v; n as usize]) {
                Ok(n) => processed = n,
                Err(err) => code = err.internal,
            },
            1 => {
                let mut dst = vec![0; n as usize];
                match b.readv(&mut [&mut dst]) {
                    Ok(n) => processed = n as u64,
                    Err(err) => code = err.internal,
                }
                checksum = stream_checksum(&dst[..processed as usize]);
            }
            2 => processed = bit(b.mark_consumed(n)) as u64,
            3 => processed = b.flush_buffered_frames(),
            4 => b.release_whole_buffer(),
            5 => {
                let view = b.peek_region(off);
                processed = view.len() as u64;
                checksum = stream_checksum(view);
            }
            _ => unreachable!(),
        }
        rc.check(
            format!("B {method} {off} {n} {v}"),
            format!(
                "{} {} {} {} {} {} {} {}",
                code.0,
                processed,
                checksum,
                b.total_bytes_read,
                b.num_bytes_buffered,
                b.readable_bytes(),
                b.next_expected_byte(),
                b.blocks.len()
            ),
        );
    };
    let rnd = SharedRand::new(890);
    let capacity = b.max_buffer_capacity_bytes;
    event(&mut b, 0, 0, 0, 2);
    event(&mut b, 0, capacity, 1, 1);
    for round in 0..100usize {
        let start = b.total_bytes_read;
        let block = (rnd.intn(2200) + 1000) as u64;
        for idx in rnd.perm(16) {
            let pos = start + idx as u64 * block;
            event(&mut b, 0, pos, block + rnd.intn(1000) as u64, (idx + round) as u8);
            if rnd.intn(3) == 0 {
                event(&mut b, 0, pos, block, 200);
            }
            if b.readable_bytes() > 0 && rnd.intn(2) == 0 {
                event(&mut b, 1, 0, rnd.intn(1400) as u64, 0);
            }
        }
        let n = b.readable_bytes();
        event(&mut b, 2, 0, n + 1, 0);
        let n = b.readable_bytes();
        event(&mut b, 2, 0, n / 5, 0);
        let n = b.readable_bytes();
        event(&mut b, 1, 0, n, 0);
        assert!(b.empty(), "unconsumed");
        let pos = b.total_bytes_read + 5;
        event(&mut b, 0, pos, 560, 3);
        event(&mut b, 3, 0, 0, 0);
        if round % 4 == 0 {
            event(&mut b, 4, 0, 0, 0);
        }
    }
    // Cross both a final short block and the receive window boundary.
    // Just before each refill the live suffix may share a block with
    // the new prefix. Check offsets on each side of holes and consumed data.
    for round in 0..100usize {
        let start = b.total_bytes_read;
        let end = start + capacity;
        let n = 1 + rnd.intn(capacity as usize - 1) as u64;
        event(&mut b, 0, start + n, capacity - n, round as u8);
        event(&mut b, 5, start + n, 0, 0);
        event(&mut b, 0, start, n, (round + 1) as u8);
        for off in [start, start + BLOCK_SIZE_BYTES - 1, start + n, end - 1, end] {
            event(&mut b, 5, off, 0, 0);
        }
        event(&mut b, 2, 0, n, 0);
        for off in [start, start + n, end - 1] {
            event(&mut b, 5, off, 0, 0);
        }
        event(&mut b, 0, end, n, (round + 2) as u8);
        for off in [end - 1, end, end + n - 1, end + n] {
            event(&mut b, 5, off, 0, 0);
        }
        event(&mut b, 2, 0, capacity, 0);
        event(&mut b, 5, start + n, 0, 0);
    }
    rc.run("bf7c0f291c11dde8616637370fffa5d627985edeafca7a6fdbd6fd83ea432131");
}

fn read_send_buffer(b: &mut StreamSendBufferInlining, offset: u64, length: u64) -> (Vec<u8>, bool) {
    let mut buf = vec![0; length as usize];
    let mut writer = QuicDataWriter::new(&mut buf);
    let ok = b.write_stream_data(offset, length, &mut writer);
    (writer.data().to_vec(), ok)
}

#[test]
fn test_stream_send_buffer() {
    let mut rc = ReferenceCases::default();
    let mut b = StreamSendBufferInlining::default();
    let mut event = |b: &mut StreamSendBufferInlining, method: i32, off: u64, n: u64, v: u8| {
        let (mut processed, mut buffered) = (0u64, 0u64);
        let mut ok = true;
        match method {
            0 => b.save_stream_data(&vec![v; n as usize]),
            1 => b.on_stream_data_consumed(n),
            2 => (processed, ok) = b.on_stream_data_acked(off, n),
            3 => b.on_stream_data_lost(off, n),
            4 => b.on_stream_data_retransmitted(off, n),
            5 => {
                let data;
                (data, ok) = read_send_buffer(b, off, n);
                if ok {
                    processed = stream_checksum(&data);
                }
            }
            _ => unreachable!(),
        }
        let mut next = StreamPendingRetransmission::default();
        if b.has_pending_retransmission() {
            next = b.next_pending_retransmission();
        }
        for i in 0..b.size() {
            buffered += b.interval_deque.container.at(i).slice.size() as u64;
        }
        rc.check(
            format!("D {method} {off} {n} {v}"),
            format!(
                "{} {} {} {} {} {} {} {} {}",
                bit(ok),
                processed,
                b.stream_offset,
                b.stream_bytes_written,
                b.stream_bytes_outstanding,
                buffered,
                b.size(),
                next.offset,
                next.length
            ),
        );
    };
    let rnd = SharedRand::new(789);
    for i in 0..75usize {
        let start = b.stream_offset;
        for j in 0..4usize {
            event(&mut b, 0, 0, (rnd.intn(21000) + 100) as u64, (i + j) as u8);
        }
        let end = b.stream_offset;
        event(&mut b, 1, 0, end - start, 0);
        for j in 0..20 {
            let off = start + rnd.intn((end - start) as usize) as u64;
            let n = min_bytes(end - off, (rnd.intn(6400) + 1) as u64);
            if j < 4 {
                event(&mut b, 5, off, n, 0);
            }
            event(&mut b, 3, off, n, 0);
            if rnd.intn(3) == 0 {
                event(&mut b, 4, off, n / 3, 0);
            }
            event(&mut b, 2, off, n / 2, 0);
        }
        event(&mut b, 2, start, end - start, 0);
        assert!(
            b.size() == 0 && !b.has_pending_retransmission() && b.stream_bytes_outstanding == 0,
            "unreleased send buffer"
        );
    }
    rc.run("5e641ba21abe73cc75649593fbd94ed8f7ee9dfd7589182d1f52d43c95e98051");
}

#[test]
fn test_stream_send_buffer_inlining() {
    let mut b = StreamSendBufferInlining::default();
    b.save_stream_data(&[b's'; SEND_BUFFER_MAX_INLINED_SIZE]);
    b.save_stream_data(&[b'l'; SEND_BUFFER_MAX_INLINED_SIZE + 1]);
    let at = |b: &StreamSendBufferInlining, i: usize| b.interval_deque.container.at(i).slice.clone();
    assert!(
        at(&b, 0).is_inlined() && at(&b, 0).last_byte() == 15 && !at(&b, 1).is_inlined(),
        "short and long slice storage"
    );
    b.save_stream_data(&vec![b't'; STREAM_SEND_BUFFER_SLICE_SIZE + 3]);
    assert!(b.size() == 4 && at(&b, 3).last_byte() == 3, "missing inline tail");
    let (view, ok) = read_send_buffer(&mut b, 0, 15);
    assert!(ok && view[0] == b's', "short write");
    assert!(b.interval_deque.cache_valid && b.interval_deque.cached_index == 1, "iterator did not advance");
    assert_eq!(read_send_buffer(&mut b, 15, 3), (b"lll".to_vec(), true), "long write");
    assert!(
        b.interval_deque.data_at(0).index == 0 && b.interval_deque.cached_index == 2,
        "backward lookup moved the cache"
    );
    assert_eq!(read_send_buffer(&mut b, 14, 18), (b"sllllllllllllllllt".to_vec(), true), "cross-slice read");
    let end = b.stream_offset;
    assert!(!read_send_buffer(&mut b, end - 1, 2).1, "read past the send buffer");
    assert!(
        read_send_buffer(&mut b, end - 1, 1).1 && !b.interval_deque.cache_valid,
        "past-the-end iterator did not clear cache"
    );
}

#[test]
fn test_stream_send_buffer_out_of_order_ack() {
    let mut b = StreamSendBufferInlining::default();
    let long = vec![b'b'; 16];
    let data = long.as_ptr();
    let n = b.save_mem_slice_span(vec![b"aa".to_vec(), Vec::new(), long, b"cc".to_vec()]);
    assert!(
        n == 20 && data == b.interval_deque.container.at(1).slice.view().as_ptr(),
        "unexpected span length or copy"
    );
    b.on_stream_data_consumed(20);
    b.on_stream_data_lost(0, 20);
    assert_eq!(b.on_stream_data_acked(2, 16), (16, true));
    assert!(b.interval_deque.container.at(1).slice.empty() && b.size() == 3, "middle slice was not released in place");
    assert!(!read_send_buffer(&mut b, 1, 3).1, "read across acked hole");
    b.on_stream_data_lost(0, 20);
    assert_eq!(b.next_pending_retransmission(), StreamPendingRetransmission { offset: 0, length: 2 });
    b.on_stream_data_retransmitted(0, 2);
    assert_eq!(b.next_pending_retransmission(), StreamPendingRetransmission { offset: 18, length: 2 });
    assert_eq!(b.on_stream_data_acked(0, 18), (2, true), "partially overlapping ack");
    assert!(b.size() == 1 && b.interval_deque.data_at(18).index == 0, "partially overlapping ack");
    assert_eq!(b.on_stream_data_acked(16, 5), (3, false), "over-ack");
    assert_eq!(b.stream_bytes_outstanding, 2, "over-ack changed outstanding byte count");
    assert_eq!(b.on_stream_data_acked(18, 2), (2, true), "final ack");
    assert!(b.interval_deque.empty() && !b.has_pending_retransmission(), "final ack");
}

#[test]
fn test_sequencer_scatter_gather_wrap() {
    const CAPACITY: usize = 8 * BLOCK_SIZE_BYTES as usize + 7;
    const START: usize = BLOCK_SIZE_BYTES as usize - 5;
    let mut b = StreamSequencerBuffer::new(CAPACITY as u64);
    assert_eq!(b.on_stream_data(0, &[0; START]), Ok(START as u64));
    assert!(b.mark_consumed(START as u64));
    let mut input = vec![0u8; CAPACITY];
    SharedRand::new(900).read_exact(&mut input).unwrap();
    assert_eq!(b.on_stream_data(START as u64, &input), Ok(CAPACITY as u64));
    let mut iov: [&[u8]; 10] = [&[]; 10];
    let n = b.get_readable_regions(&mut iov[..2]);
    assert!(n == 2 && iov[0].len() == 5 && iov[1].len() == BLOCK_SIZE_BYTES as usize, "limited iovec");
    let n = b.get_readable_regions(&mut iov);
    assert!(n == 10 && iov[8].len() == 7 && iov[9].len() == START, "wrapped iovec");
    for (i, v) in iov.iter().enumerate() {
        assert!(i == 0 || v.as_ptr() == b.blocks[i % 9].as_ref().unwrap().as_ptr(), "unexpected view {i}");
    }
    assert!(iov[0].as_ptr() == b.blocks[0].as_ref().unwrap()[START..].as_ptr() && iov.concat() == input, "invalid regions");
    let mut output = vec![0u8; CAPACITY];
    let (first, rest) = output.split_at_mut(3);
    let (second, rest) = rest.split_at_mut(7);
    let third = &mut rest[..CAPACITY - 1 - 10];
    assert_eq!(b.readv(&mut [first, &mut [], second, third]), Ok(CAPACITY - 1));
    assert!(b.blocks[0].is_some() && b.blocks[8].is_none(), "premature block retirement");
    assert_eq!(b.readv(&mut [&mut output[CAPACITY - 1..]]), Ok(1));
    assert!(b.blocks[0].is_none() && output == input, "final block");
    let mut iov: [&[u8]; 10] = [&input; 10];
    assert!(b.get_readable_regions(&mut iov) == 0 && iov[0].is_empty(), "empty regions");
}

#[test]
fn test_stream_sequencer_events() {
    for level in [false, true] {
        let mut s = StreamSequencer::new();
        s.level_triggered = level;
        let frame = |s: &mut StreamSequencer, offset: u64, data: &'static str, fin: bool, notify: bool| {
            let got = s.on_stream_frame(&QuicFrame {
                typ: F_STREAM,
                id: 4,
                offset,
                data_length: data.len() as u16,
                data: data.as_bytes().into(),
                fin,
                ..Default::default()
            });
            assert_eq!(got, Ok((0, notify)), "{level} {offset}");
        };
        frame(&mut s, 5, "f", false, false);
        frame(&mut s, 0, "a", false, true);
        frame(&mut s, 0, "a", false, false);
        frame(&mut s, 1, "bcde", false, level);
        frame(&mut s, 6, "", false, false);
        assert!(
            s.num_frames_received == 5 && s.num_duplicate_frames_received == 1 && s.mark_consumed(6),
            "incorrect duplicate accounting"
        );
        frame(&mut s, 6, "", true, true);
        assert!(s.is_closed() && s.is_all_data_available(), "standalone FIN");
    }
    let mut s = StreamSequencer::new();
    let mut crypto = |offset: u64, data: &'static str| {
        s.on_crypto_frame(&QuicFrame { offset, data: data.as_bytes().into(), ..Default::default() })
    };
    assert_eq!(crypto(3, "d"), Ok(false));
    assert_eq!(crypto(0, "abc"), Ok(true));
    assert_eq!(crypto(4, "e"), Ok(false));
    assert_eq!(s.get_readable_region(), b"abcde");
}

#[test]
fn test_stream_sequencer_errors() {
    let mut s = StreamSequencer::new();
    s.on_reliable_reset(9);
    let err = s.on_stream_frame(&QuicFrame { id: 5, offset: 8, fin: true, ..Default::default() }).unwrap_err();
    assert_eq!(err.internal, Q_STREAM_MULTIPLE_OFFSET);
    s.on_stream_frame(&QuicFrame { id: 5, data: b"ab".into(), ..Default::default() }).unwrap();
    s.buffered_frames.blocks[0] = None;
    let err = s.readv(&mut [&mut [0; 2]]).unwrap_err();
    assert_eq!(err.internal, Q_STREAM_SEQUENCER_INVALID_STATE);
    assert_eq!(
        String::from_utf8_lossy(&err.reason),
        "Stream 5: QuicStreamSequencerBuffer error: Readv() dest == nullptr: 0 blocks_[0] == nullptr: 1 Received frames: { [0, 2) } total_bytes_read_ = 0"
    );
    let f = QuicFrame { offset: STREAM_RECEIVE_WINDOW_LIMIT, data: b"x".into(), ..Default::default() };
    let err = s.on_crypto_frame(&f).unwrap_err();
    assert_eq!(err.frame_type, F_CRYPTO);
    assert_eq!(
        String::from_utf8_lossy(&err.reason),
        "Stream 4294967295: QUIC_INTERNAL_ERROR: Received data beyond available range."
    );
}

#[test]
fn test_stream_id_boundaries() {
    let s = bare_session(b"");
    assert!(
        !is_client_initiated_stream_id(INVALID_STREAM_ID)
            && !is_server_initiated_stream_id(INVALID_STREAM_ID)
            && !s.is_incoming_stream(INVALID_STREAM_ID),
        "invalid stream ID is not initiated by either endpoint"
    );
    let types = [
        StreamType::Bidirectional,
        StreamType::Bidirectional,
        StreamType::WriteUnidirectional,
        StreamType::ReadUnidirectional,
    ];
    for (id, want) in (0..).zip(types) {
        for n in [id, MAX_QUIC_STREAM_ID - 7 + id] {
            assert!(
                get_stream_type(n, s.is_incoming_stream(n)) == want
                    && is_client_initiated_stream_id(n) == (id % 2 == 0),
                "stream {n}: unexpected direction"
            );
        }
    }
    let m = StreamIDManager::new(Weak::<Session>::new(), false, 0, 0);
    assert!(
        m.maybe_allow_new_outgoing_streams(MAX_QUIC_STREAM_COUNT) && m.outgoing_max_streams.get() == MAX_STREAM_COUNT,
        "max stream count"
    );
    m.next_outgoing_stream_id.set(MAX_QUIC_STREAM_ID - 3);
    m.outgoing_stream_count.set(MAX_STREAM_COUNT - 1);
    assert!(
        m.can_open_next_outgoing_stream()
            && m.get_next_outgoing_stream_id() == MAX_QUIC_STREAM_ID - 3
            && !m.can_open_next_outgoing_stream()
            && m.next_outgoing_stream_id.get() == 0,
        "32-bit outgoing stream ID boundary"
    );
}

#[test]
fn test_stream_ids() {
    let mut rc = ReferenceCases::default();
    let session = bare_session(b"");
    session.is_configured.set(true);
    let control = &session.control_frame_manager;
    let m = StreamIDManager::new(session.weak_self.clone(), true, 23, 103);
    let mut event = |method: i32, n: u32| {
        let mut v = 0;
        let mut detail = String::new();
        match method {
            0 => match m.maybe_increase_largest_peer_stream_id(n) {
                Ok(()) => v = 1,
                Err(err) => detail = err,
            },
            1 => m.on_stream_closed(n),
            2 => v = bit(m.is_available_stream(n)) as u64,
            3 => v = bit(m.maybe_allow_new_outgoing_streams(n)) as u64,
            4 if m.can_open_next_outgoing_stream() => v = m.get_next_outgoing_stream_id() as u64,
            _ => {}
        }
        rc.check(
            format!("I {method} {n}"),
            format!(
                "{v} {} {} {} {} {} {} {detail}",
                m.outgoing_max_streams.get(),
                m.outgoing_stream_count.get(),
                m.incoming_actual_max_streams.get(),
                m.incoming_advertised_max_streams.get(),
                m.incoming_stream_count.get(),
                m.available_streams.borrow().len()
            ),
        );
        while control.willing_to_write() {
            let f = control.next_frame().unwrap();
            control.on_control_frame_sent(&f);
            control.on_control_frame_acked(&f.record());
        }
    };
    let rnd = SharedRand::new(549);
    for i in 0..50 {
        for v in rnd.perm(21) {
            let id = (i * 21 + v as u32) * 4 + 3;
            event(2, id);
            event(0, id);
            event(2, id);
            event(1, id);
            event(4, 0);
        }
        event(3, i * 20 + 10);
        event(0, i * 21 * 4 + 9999);
    }
    rc.run("4bd39aa8f04fb4f1d16632c28681f6aaced360374488bdab0c5a03832dd8e069");
}

#[test]
fn test_pending_stream_consumes_only_readable_bytes() {
    let s = active_test_session();
    let st = PendingStream::new(3, &s);
    let frame = QuicFrame { typ: F_STREAM, id: 3, data: (&[0x40][..]).into(), data_length: 1, ..Default::default() };
    st.on_pending_stream_frame(&frame).unwrap();
    let consumed = || {
        [
            st.0.sequencer.borrow().num_bytes_consumed(),
            st.0.flow_controller.bytes_consumed.get(),
            s.flow_controller.bytes_consumed.get(),
        ]
    };
    st.pending_mark_consumed(2);
    assert_eq!(consumed(), [0; 3], "credited bytes past a partial stream type");
    st.pending_mark_consumed(1);
    assert_eq!(consumed(), [1; 3], "missing flow-control credit");
}
