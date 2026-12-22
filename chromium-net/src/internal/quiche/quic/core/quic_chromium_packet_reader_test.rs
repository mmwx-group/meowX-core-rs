// Rust translation of internal/quiche/quic/core/quic_chromium_packet_reader_test.go (naiveproxy-go e610e492).

use std::cell::Cell;
use std::io;
use std::rc::Rc;
use std::task::{Context, Poll};

use super::quic_chromium_packet_writer_test::*;
use super::quic_path_validator_test::*;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::net::base::*;
use crate::internal::testutil::{on_sequence, settle};

/// A reader over a pipe. The test acts as StartReadLoop where Go fills the
/// channels of the reader by hand.
fn hook_reader() -> (Rc<ChromiumPacketReader>, HookPeer) {
    let (wire, peer) = hook_datagram(|packet| Poll::Ready(Ok(packet.len())));
    let r = ChromiumPacketReader::new(DatagramSocket::new(wire));
    r.started.set(true);
    r.read_pending.set(true);
    (r, peer)
}

#[tokio::test]
async fn test_posted_tasks_at_reader_yield() {
    on_sequence(|runner| async move {
        let s = active_test_session();
        // Empty datagrams cause the visitor to issue another read immediately.
        // Preload one more than the synchronous burst permits.
        const COUNT: usize = YIELD_AFTER_PACKETS_READ as usize + 1;
        let (r, peer) = hook_reader();
        r.yield_after.set(TimeTicks::now() + sec(3600));
        for _ in 0..COUNT {
            peer.send(&[]);
        }
        *s.reader.borrow_mut() = Some(r.clone());
        let writer = held_writer();
        writer.force_write_blocked.set(true);
        s.set_writer(&writer);
        let events = SessionIO::new(runner.clone(), r.clone());
        let factory = QuicChromiumAlarmFactory { task_runner: Some(runner.clone()) };
        *s.alarms.borrow_mut() = Rc::new(AlarmMultiplexer::new(&factory, Rc::new(|| {})));
        *s.events.borrow_mut() = Some(events.clone());
        // Datagrams that the visitor has seen. The one that made the reader
        // yield has left the socket and waits for the next pump.
        let observed = Rc::new(Cell::new(None));
        s.signal();
        let (seen, reads) = (observed.clone(), peer.clone());
        runner.post_task(Box::new(move || {
            seen.set(Some(reads.reads() - events.pending.borrow().incoming.is_some() as usize));
        }));
        settle().await;
        assert_eq!(observed.get(), Some(YIELD_AFTER_PACKETS_READ as usize), "posted callback ran too early or late");
        assert!(peer.reads() == COUNT && r.num_packets_read.get() == 0, "after yield: reads={}", peer.reads());
        s.events.take();
        let alarms = s.alarms.borrow().clone();
        alarms.cancel_all_alarms();
    })
    .await;
}

#[test]
fn test_reader_yield_budget() {
    let now = TimeTicks::now();
    let (r, peer) = hook_reader();
    let limit = now + YIELD_AFTER_DURATION;
    r.yield_after.set(limit);
    for i in 1..=32 {
        assert!(!r.should_yield(limit), "yielded on exact boundary {i}");
    }
    assert!(r.should_yield(limit) && r.num_packets_read.get() == 0, "33rd synchronous completion");
    assert!(r.should_yield(limit + TimeDelta::from_microseconds(1)), "duration boundary");
    peer.send(&[0]);
    assert!(r.read_if_ready(now) == Some(Ok(1)) && r.num_packets_read.get() == 1, "missing completed read");
    assert!(
        r.read_if_ready(now).is_none() && r.num_packets_read.get() == 0,
        "waiting for data must reset burst"
    );
}

/// packetReadFixture: every read is a truncated datagram.
struct PacketReadFixture(Rc<Cell<usize>>);

// The fixture never leaves the thread of its test.
unsafe impl Send for PacketReadFixture {}

impl HostDatagram for PacketReadFixture {
    fn poll_send(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_recv(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.0.set(self.0.get() + 1);
        buf[0] = self.0.get() as u8;
        Poll::Ready(Err(net_error_to_io_error(ERR_MSG_TOO_BIG)))
    }
}

/// Go reads ahead on a goroutine, by at most one burst. The host socket keeps
/// the datagrams here, so the reader never takes one before it is asked to.
#[test]
fn test_reader_bounded_read_ahead() {
    let s = active_test_session();
    let reads = Rc::new(Cell::new(0));
    let wire = HostDatagramConn { io: Box::new(PacketReadFixture(reads.clone())), local_addr: None, remote_addr: None };
    let r = ChromiumPacketReader::new(DatagramSocket::new(wire));
    r.start_read_loop(None, Rc::new(|| {}));
    const COUNT: usize = 75;
    for i in 1..=COUNT {
        let d = r.read_if_ready(TimeTicks::now());
        assert!(
            d == Some(Err(ERR_MSG_TOO_BIG)) && r.packet.borrow().len() == 1473 && r.packet.borrow()[0] == i as u8,
            "read {i} {d:?}"
        );
        assert!(r.process_read_result(&s, d.unwrap(), TimeTicks::now()), "truncation stopped the reader");
        if i < COUNT {
            r.start_reading(TimeTicks::now());
        }
    }
    r.stop_reading();
    assert_eq!(reads.get(), COUNT, "unexpected read-ahead");
    r.start_reading(TimeTicks::now());
    assert!(r.read_if_ready(TimeTicks::now()).is_none(), "completion after shutdown");
}

impl ChromiumPacketReader {
    /// datagramRead{packet: packet, n: len(packet)}
    fn load(&self, packet: &[u8]) -> DatagramRead {
        *self.packet.borrow_mut() = packet.to_vec();
        Ok(packet.len())
    }
}

fn ping_packet(s: &Session, number: u64) -> Vec<u8> {
    let ping = QuicFrame { typ: F_PING, ..Default::default() };
    s.peer_packet(number, &[ping, QuicFrame { typ: F_PADDING, value: 2, ..Default::default() }])
}

#[test]
fn test_reader_result() {
    let s = active_test_session();
    let (r, _peer) = hook_reader();
    *s.reader.borrow_mut() = Some(r.clone());
    let now = TimeTicks::now();
    for d in [Ok(0), Err(ERR_MSG_TOO_BIG), Ok(1474), Err(map_system_error(&oversized_error()))] {
        assert!(r.process_read_result(&s, d, now), "empty or oversized datagram {d:?}");
        s.assert_no_error();
    }
    let d = r.load(&ping_packet(&s, 1));
    r.process_read_result(&s, d, now);
    s.assert_no_error();
    assert_eq!(s.idle_network_detector.time_of_last_received_packet.get(), now, "visitor dispatch");
    // io.ErrUnexpectedEOF
    r.process_read_result(&s, Err(ERR_CONNECTION_CLOSED), now);
    let err = s.error().unwrap();
    assert!(s.silent.get() && net_cause(&err) == Some(ERR_CONNECTION_CLOSED), "non-truncation error {err:?}");
}

/// EMSGSIZE, or WSAEMSGSIZE, as the host socket reports it.
fn oversized_error() -> io::Error {
    #[cfg(windows)]
    let code = 10040;
    #[cfg(not(windows))]
    let code = libc::EMSGSIZE;
    io::Error::from_raw_os_error(code)
}

/// A Go read can return data together with io.EOF. A Rust socket reports the
/// final datagram first and the error on the next read.
#[test]
fn test_chromium_read_error_on_last_datagram() {
    let s = active_test_session();
    let (r, _peer) = hook_reader();
    r.read_pending.set(false);
    *s.reader.borrow_mut() = Some(r.clone());
    let now = s.start() + sec(1);
    r.start_reading(now);
    r.start_reading(now);
    assert!(r.read_pending.get());
    let d = r.load(&ping_packet(&s, 3));
    assert!(r.process_read_result(&s, d, now) && !r.read_pending.get(), "final packet not delivered");
    r.start_reading(now);
    assert!(
        !r.process_read_result(&s, Err(ERR_CONNECTION_CLOSED), now) && !r.read_pending.get(),
        "read continued after the terminal error"
    );
    let e = s.connection_error();
    assert!(
        s.idle_network_detector.time_of_last_received_packet.get() == now
            && e.reason == b"net::ERR_CONNECTION_CLOSED"
            && e.cause == Some(QuicError::Net(ERR_CONNECTION_CLOSED))
            && s.silent.get(),
        "error not delivered {e:?}"
    );
}

const EOF_READ: DatagramRead = Err(ERR_CONNECTION_CLOSED);

#[test]
fn test_session_dispatch_write_before_read() {
    for failed in [false, true] {
        let s = active_test_session();
        let (r, _peer) = hook_reader();
        *s.reader.borrow_mut() = Some(r.clone());
        let writer = held_writer();
        writer.set_packet(b"pending");
        s.set_writer(&writer);
        let m = test_migration(&s);
        m.send_packet_after_migration.set(true);
        let written = if failed {
            DatagramWrite { err: Some(ERR_FAILED), ..Default::default() }
        } else {
            DatagramWrite { n: 7, ..Default::default() }
        };
        let completed =
            SessionCompletions { written: Some(written), incoming: Some((r.clone(), EOF_READ)), ..Default::default() };
        s.dispatch_completions(completed);
        assert!(
            !r.read_pending.get() && m.receiving.borrow().is_none(),
            "read completion did not release the reader"
        );
        let cause = net_cause(&s.error().unwrap());
        if failed {
            assert!(
                cause == Some(ERR_FAILED) && writer.pending_len() == 0,
                "read error displaced the failed write {cause:?}"
            );
            continue;
        }
        assert!(
            cause == Some(ERR_CONNECTION_CLOSED)
                && !m.send_packet_after_migration.get()
                && writer.pending_len() == 1,
            "first migrated write did not precede the terminal read {cause:?}"
        );
        let mut frames = s.read_application_frames(&writer.take_pending()).1;
        if frames.first().is_some_and(|f| f.typ == F_PADDING) {
            frames.remove(0);
        }
        assert!(frames.len() == 1 && frames[0].typ == F_PING, "first migrated packet contained {frames:?}");
    }
}

#[test]
fn test_session_dispatch_reader_after_migration() {
    let s = active_test_session();
    let ((initial, _a), (current, _b)) = (hook_reader(), hook_reader());
    current.num_packets_read.set(1);
    *s.reader.borrow_mut() = Some(current.clone());
    let m = test_migration(&s);
    s.prepare_stream_for_destruction(&s.create_stream(0));
    let read = |reader: &Rc<ChromiumPacketReader>, d| {
        s.dispatch_completions(SessionCompletions { incoming: Some((reader.clone(), d)), ..Default::default() });
    };
    read(&current, Ok(0));
    assert!(
        s.closed_streams.borrow().len() == 1
            && current.read_pending.get()
            && initial.read_pending.get()
            && m.receiving.borrow().is_none(),
        "cleaned up a stream during the current socket's read burst"
    );
    // The original socket may still return a result via the select case.
    read(&initial, EOF_READ);
    s.assert_no_error();
    assert!(
        !initial.read_pending.get() && current.read_pending.get() && s.closed_streams.borrow().is_empty(),
        "old socket changed the current socket's state"
    );
    read(&current, EOF_READ);
    assert!(
        net_cause(&s.error().unwrap()) == Some(ERR_CONNECTION_CLOSED)
            && !current.read_pending.get()
            && m.receiving.borrow().is_none(),
        "current socket error was lost after migration"
    );
}

#[tokio::test]
async fn test_session_dispatch_write_retry() {
    on_sequence(|runner| async move {
        let s = active_test_session();
        let w = ChromiumPacketWriter::new(DatagramSocket::new(blocked_datagram()), Some(runner), Rc::new(|| {}));
        w.set_packet(b"pending");
        s.set_writer(&w);
        let m = test_migration(&s);
        m.send_packet_after_migration.set(true);
        let written = DatagramWrite { err: Some(map_system_error(&no_buffer_error())), ..Default::default() };
        s.dispatch_completions(SessionCompletions { written: Some(written), ..Default::default() });
        assert!(
            w.retry_timer.is_running() && m.send_packet_after_migration.get() && w.pending_len() == 0,
            "write unblocked while in backoff"
        );
        s.resume_packet_writes(TimeTicks::now() + sec(1), true);
        assert_eq!(w.pending_len(), 0, "packet pump ran the retry outside its timer callback");
        wait_until("writer did not retry", || w.pending_len() == 1).await;
        assert!(
            w.take_pending() == b"pending" && !w.retry_timer.is_running(),
            "missing original datagram at retry deadline"
        );
    })
    .await;
}

#[test]
fn test_session_dispatch_probe_write_error() {
    let (s, c, peer) = path_test_session(true);
    s.finish_start_probing(Some(c), s.start());
    let m = s.migration().unwrap();
    let path = m.validator.path().unwrap();
    assert!(path.writer.take_completed().is_some(), "missing probe");
    let failed = DatagramWrite { err: Some(ERR_FAILED), ..Default::default() };
    s.dispatch_completions(SessionCompletions { probe_written: Some(failed), ..Default::default() });
    s.assert_no_error();
    assert!(
        m.validator.path().is_none()
            && peer.closes() == 1
            && !same_object(s.reader().as_ref(), Some(&path.reader)),
        "probe failure affected the active socket"
    );
}
