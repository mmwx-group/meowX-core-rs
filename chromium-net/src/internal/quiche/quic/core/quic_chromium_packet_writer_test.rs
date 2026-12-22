// Rust translation of internal/quiche/quic/core/quic_chromium_packet_writer_test.go (naiveproxy-go e610e492).

use std::cell::Cell;
use std::io;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use super::quic_connection_alarms_test::*;
use super::quic_interop_test::*;
use super::quic_path_validator_test::test_migration;
use super::quic_session_pool_test::*;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::net::base::*;
use crate::internal::testutil::on_sequence;

/// ENOBUFS, or WSAENOBUFS, as the host socket reports it.
pub(super) fn no_buffer_error() -> io::Error {
    #[cfg(windows)]
    let code = 10055;
    #[cfg(not(windows))]
    let code = libc::ENOBUFS;
    io::Error::from_raw_os_error(code)
}

/// A writer without an event loop, over a socket with a write hook.
fn hook_writer(
    runner: Option<Rc<SingleThreadTaskRunner>>,
    write: impl FnMut(&[u8]) -> Poll<io::Result<usize>> + Send + 'static,
) -> Rc<ChromiumPacketWriter> {
    ChromiumPacketWriter::new(DatagramSocket::new(hook_datagram(write).0), runner, Rc::new(|| {}))
}

impl ChromiumPacketWriter {
    /// w.packet
    pub(super) fn current_packet(&self) -> Vec<u8> {
        let b = self.batch.borrow();
        if self.packet.get() { b.packets[b.next].clone() } else { Vec::new() }
    }

    /// w.packet = packet
    pub(super) fn set_packet(&self, packet: &[u8]) {
        *self.batch.borrow_mut() = WriteBatch { packets: vec![packet.to_vec()], ..Default::default() };
        self.packet.set(true);
    }
}

/// The net error that ended a connection.
pub(super) fn net_cause(err: &QuicError) -> Option<NetError> {
    match err {
        QuicError::Net(code) => Some(*code),
        QuicError::Connection(e) => e.cause.as_ref().and_then(net_cause),
        _ => None,
    }
}

#[tokio::test]
async fn test_blocked_packet_writer_yields_to_timer() {
    on_sequence(|runner| async move {
        // The peer neither supplies data nor drains the writer.
        let entered = Arc::new(AtomicBool::new(false));
        let on_write = entered.clone();
        let (wire, _) = hook_datagram(move |_| {
            on_write.store(true, Ordering::Relaxed);
            Poll::Pending
        });
        let s = active_test_session_over(wire, None, empty_session_key());
        let factory = QuicChromiumAlarmFactory { task_runner: Some(runner.clone()) };
        let weak = Rc::downgrade(&s);
        let alarms = AlarmMultiplexer::new(&factory, Rc::new(move || weak.upgrade().unwrap().on_alarm()));
        *s.alarms.borrow_mut() = Rc::new(alarms);
        *s.alarm_factory.borrow_mut() = factory;
        s.create_stream(0).write_or_buffer_data(&[0; 8 << 10], true).unwrap();
        s.io_running.set(true);
        s.start_io(&SessionIO::new(runner.clone(), s.reader().unwrap()));
        wait_until("no write to the pipe", || entered.load(Ordering::Relaxed)).await;
        let timer = OneShotTimer::new();
        let (session, fired) = (s.clone(), Rc::new(Cell::new(false)));
        let on_timer = fired.clone();
        timer.start(
            &runner,
            ms(1),
            Box::new(move || {
                let writer = session.writer().unwrap();
                assert!(
                    writer.is_write_blocked() && writer.batch.borrow().packets.len() >= 2,
                    "expected a pending multi-packet write"
                );
                on_timer.set(true);
                session.request_close(0, "timer");
            }),
        );
        wait_until("blocked I/O prevented timer or shutdown", || s.is_done()).await;
        assert!(fired.get());
    })
    .await;
}

#[test]
fn test_packet_writer_batch_retry() {
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let log = attempts.clone();
    let w = hook_writer(None, move |p| {
        let mut attempts = log.lock().unwrap();
        attempts.extend_from_slice(p);
        Poll::Ready(match attempts.len() {
            2 | 3 | 5 => Err(net_error_to_io_error(ERR_NO_BUFFER_SPACE)),
            _ => Ok(p.len()),
        })
    });
    for i in 1..=4 {
        assert_eq!(w.submit_packet(vec![i], i < 4), i < 4, "unexpected continuation {i}");
    }
    for (i, want) in [1, 2, 1, 0].into_iter().enumerate() {
        w.on_write_complete(w.take_completed().unwrap()).unwrap();
        assert_eq!(w.retry_count.get(), want, "completion {i}");
        if want != 0 {
            let last = *attempts.lock().unwrap().last().unwrap();
            assert!(w.is_write_blocked() && w.current_packet() == [last], "lost failed datagram");
            w.retry_packet_after_no_buffers();
        }
    }
    assert_eq!(*attempts.lock().unwrap(), [1, 2, 2, 2, 3, 3, 4], "incorrect datagram sequence");
    assert!(!w.is_write_blocked() && w.batch.borrow().packets.is_empty());
}

#[test]
fn test_packet_writer_batch_stops_on_short_write() {
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let log = attempts.clone();
    let w = hook_writer(None, move |p| {
        let mut attempts = log.lock().unwrap();
        attempts.extend_from_slice(p);
        Poll::Ready(Ok(if attempts.len() == 2 { 0 } else { p.len() }))
    });
    for i in 0..MAX_PACKETS_PER_BATCH {
        assert_eq!(
            w.submit_packet(vec![i as u8], true),
            i + 1 < MAX_PACKETS_PER_BATCH,
            "unexpected batch boundary {i}"
        );
    }
    // io.ErrShortWrite
    assert_eq!(w.on_write_complete(w.take_completed().unwrap()), Err(ERR_FAILED));
    assert_eq!(*attempts.lock().unwrap(), [0, 1], "wrote past a permanent error");
    // Pacing can prevent the next packet after a continuation. An empty
    // result must still submit the preceding datagram without delay.
    assert!(
        w.submit_packet(vec![42], true) && !w.submit_packet(Vec::new(), false),
        "incomplete write did not flush"
    );
    w.on_write_complete(w.take_completed().unwrap()).unwrap();
    assert_eq!(*attempts.lock().unwrap(), [0, 1, 42], "incorrect tail");
}

#[tokio::test]
async fn test_packet_writer_no_buffers() {
    // The sequence of this test does not run, so that no retry fires by itself.
    let executor = SingleThreadTaskExecutor::new();
    type Outcome = fn(usize) -> io::Result<usize>;
    let outcome: Arc<Mutex<Outcome>> = Arc::new(Mutex::new(|_| Err(no_buffer_error())));
    let hook = outcome.clone();
    let writer = hook_writer(Some(executor.task_runner()), move |p| Poll::Ready(hook.lock().unwrap()(p.len())));
    let packet = b"datagram";
    let no_buffers = map_system_error(&no_buffer_error());
    assert_eq!(no_buffers, ERR_NO_BUFFER_SPACE);
    writer.set_packet(packet);
    let mut budget = TimeDelta::ZERO;
    for i in 0..12 {
        assert!(writer.maybe_retry_after_write_error(no_buffers), "failed to buffer retry {i}");
        assert!(
            writer.is_write_blocked()
                && writer.current_packet() == packet
                && writer.retry_timer.is_running()
                && writer.retry_timer.get_current_delay() == ms(1 << i),
            "invalid retry {i}"
        );
        budget = budget + writer.retry_timer.get_current_delay();
    }
    assert_eq!(budget, ms(4095), "incorrect retry budget");
    // Drive the final unsuccessful retry through OnWriteComplete.
    assert_eq!(writer.write_packet_to_socket(packet.to_vec()).await, Err(ERR_NO_BUFFER_SPACE));
    assert!(!writer.is_write_blocked(), "retry limit not enforced");
    writer.write_packet_to_socket(packet.to_vec()).await.unwrap();
    assert_eq!(writer.retry_count.get(), 1, "did not buffer first error");
    *outcome.lock().unwrap() = Ok;
    writer.write_packet_to_socket(writer.current_packet()).await.unwrap();
    assert!(
        !writer.is_write_blocked() && writer.retry_count.get() == 0 && !writer.retry_timer.is_running(),
        "did not clear retry state"
    );
    let cases: [(Outcome, NetError); 3] = [
        (|_| Err(net_error_to_io_error(ERR_MSG_TOO_BIG)), ERR_MSG_TOO_BIG),
        (|_| Err(net_error_to_io_error(ERR_ABORTED)), ERR_ABORTED),
        (|_| Ok(1), ERR_FAILED),
    ];
    for (result, want) in cases {
        *outcome.lock().unwrap() = result;
        assert_eq!(writer.write_packet_to_socket(packet.to_vec()).await, Err(want));
        assert!(!writer.is_write_blocked(), "{want}");
    }
    // A partial write that also reports ENOBUFS is never retried. A Rust
    // socket reports one of the two, so only the completion can show it.
    writer.set_packet(packet);
    let partial = DatagramWrite { n: 1, err: Some(ERR_NO_BUFFER_SPACE), sent: 0 };
    assert_eq!(writer.on_write_complete(partial), Err(ERR_NO_BUFFER_SPACE));
    assert!(!writer.is_write_blocked());
}

#[test]
fn test_packet_writer_alarms() {
    let s = active_test_session();
    let now = s.start();
    let retry = now + ms(100);
    s.send_alarm.set(now);
    s.received.borrow_mut().received_packet_managers[PacketNumberSpace::ApplicationData.idx()].ack_timeout = now;
    assert_eq!(s.next_alarm(retry), retry, "write-only alarm during backoff");
    s.retransmission_alarm.set(now + ms(50));
    assert_eq!(s.next_alarm(retry), now + ms(50), "PTO masked during backoff");
    assert_eq!(s.next_alarm(TimeTicks::default()), now, "overdue ACK not released after backoff");
}

/// Exercise the real dial loop, including the read pump and cancellation,
/// without requiring an external QUIC server. No packet is accepted by the
/// socket, and packet number 1 must remain in its serialization buffer.
#[tokio::test]
async fn test_packet_writer_dial_backoff() {
    for op in ["cancel", "read error", "write error"] {
        on_sequence(|runner| async move {
            let writes = Arc::new(AtomicUsize::new(0));
            let count = writes.clone();
            let mut first: Vec<u8> = Vec::new();
            let mut previous = Instant::now();
            let (wire, peer) = hook_datagram(move |packet| {
                let now = Instant::now();
                let writes = count.load(Ordering::Relaxed);
                if writes == 0 {
                    first = packet.to_vec();
                } else if first != packet {
                    return Poll::Ready(Err(io::Error::other("replaced pending packet")));
                } else if now - previous < Duration::from_millis(1 << (writes - 1)) {
                    return Poll::Ready(Err(io::Error::other("premature retransmission")));
                }
                previous = now;
                count.store(writes + 1, Ordering::Relaxed);
                if writes + 1 == 4 && op == "write error" {
                    return Poll::Ready(Err(net_error_to_io_error(ERR_MSG_TOO_BIG)));
                }
                Poll::Ready(Err(no_buffer_error()))
            });
            let s = new_running_session_pool(&runner)
                .new_test_transport(wire, test_proxy_key(443), false, &test_client_config())
                .unwrap();
            s.start_reading();
            let result = s.start_crypto_connect();
            wait_until("four attempts", || writes.load(Ordering::Relaxed) >= 4).await;
            match op {
                "cancel" => s.cancel_crypto_connect(QuicError::Canceled),
                "read error" => peer.close(),
                _ => {}
            }
            let result = tokio::time::timeout(Duration::from_secs(3), result).await.expect("hung dial");
            let err = result.unwrap().unwrap_err();
            match op {
                "cancel" => assert_eq!(err, QuicError::Canceled),
                // io.EOF
                "read error" => assert_eq!(net_cause(&err), Some(ERR_CONNECTION_CLOSED), "{err:?}"),
                _ => assert_eq!(net_cause(&err), Some(ERR_MSG_TOO_BIG), "{err:?}"),
            }
        })
        .await;
    }
}

/// End a local session just as the buffered packet is retried. A fresh
/// CONNECTION_CLOSE must not overwrite the packet or restart the retry timer.
#[tokio::test]
async fn test_packet_writer_close() {
    on_sequence(|runner| async move {
        let writes = Arc::new(AtomicUsize::new(0));
        let proceed = Arc::new(AtomicBool::new(false));
        let (count, released) = (writes.clone(), proceed.clone());
        let mut waiting = false;
        let (wire, _) = hook_datagram(move |_| {
            if !waiting {
                waiting = count.fetch_add(1, Ordering::Relaxed) + 1 == 2;
            }
            if waiting && !released.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            waiting = false;
            Poll::Ready(Err(no_buffer_error()))
        });
        let pool = new_running_session_pool(&runner);
        let s = new_session(wire, Some(&pool), test_proxy_key(443), false, &test_client_config()).unwrap();
        let _result = s.start_crypto_connect();
        wait_until("missing scheduled write", || writes.load(Ordering::Relaxed) == 2).await;
        s.fail(new_connection_close_frame(Q_NO_ERROR, 0, "local shutdown", 0).into(), false);
        proceed.store(true, Ordering::Relaxed);
        let done = tokio::time::timeout(Duration::from_secs(1), s.done()).await;
        done.expect("backoff delayed shutdown");
        assert_eq!(writes.load(Ordering::Relaxed), 2, "unexpected write after shutdown");
    })
    .await;
}

#[test]
fn test_migration_write_unblocked() {
    for (mode, mut want) in [("idle", F_PING), ("ack", F_PING), ("stream", F_PING)] {
        let s = active_test_session();
        let w = held_writer();
        s.set_writer(&w);
        let m = test_migration(&s);
        m.send_packet_after_migration.set(true);
        // A PATH_RESPONSE can still own the newly promoted writer. Its
        // completion must reach OnWriteUnblocked outside frame parsing.
        w.set_packet(b"pending");
        w.completed.set(Some(DatagramWrite { n: 7, ..Default::default() }));
        s.take_write_completion();
        let result = w.take_completed();
        assert!(w.is_write_blocked() && result.is_some(), "nested callback consumed the migration write");
        w.on_write_complete(result.unwrap()).unwrap();
        let now = s.start() + ms(1);
        match mode {
            "ack" => {
                s.record_test_packet(PacketNumberSpace::ApplicationData, 8, now);
                s.ack_alarm.set(now);
                want = F_ACK;
            }
            "stream" => {
                s.create_stream(0).write_or_buffer_data(b"pending", false).unwrap();
                want = F_STREAM;
            }
            _ => {}
        }
        s.on_write_unblocked(now);
        s.assert_no_error();
        assert!(
            !m.send_packet_after_migration.get() && w.pending_len() == 1,
            "missing first write on migrated path ({mode})"
        );
        let mut frames = s.read_application_frames(&w.take_pending()).1;
        if frames.first().is_some_and(|f| f.typ == F_PADDING) {
            frames.remove(0);
        }
        assert!(frames.len() == 1 && frames[0].typ == want, "first write got {frames:?}, want frame {want}");
        w.on_write_complete(DatagramWrite { n: 1, ..Default::default() }).unwrap();
        s.on_write_unblocked(now);
        s.assert_no_error();
        assert_eq!(w.pending_len(), 0, "sent an extra packet after unblocking");
    }
}

#[tokio::test]
async fn test_closing_packets_stop_on_backpressure() {
    let writes = Arc::new(AtomicUsize::new(0));
    let count = writes.clone();
    let writer = hook_writer(None, move |_| {
        count.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(Err(no_buffer_error()))
    });
    writer.write_closing_packets(vec![vec![1], vec![2]]).await;
    assert!(
        writes.load(Ordering::Relaxed) == 1 && writer.is_write_blocked() && writer.current_packet() == [1],
        "submitted another close datagram after ENOBUFS"
    );
}

/// A blocking transport must not postpone processing reads, idle alarms
/// or context cancellation until its current Write completes.
#[tokio::test]
async fn test_packet_writer_pending_completion() {
    for cause in ["read", "timeout", "cancel", "watchdog"] {
        on_sequence(|runner| async move {
            let entered = Arc::new(AtomicBool::new(false));
            let on_write = entered.clone();
            let (wire, peer) = hook_datagram(move |_| {
                on_write.store(true, Ordering::Relaxed);
                Poll::Pending
            });
            let pool = new_running_session_pool(&runner);
            let s = new_session(wire, Some(&pool), test_proxy_key(443), false, &test_client_config()).unwrap();
            let _result = s.start_crypto_connect();
            wait_until("Initial never reached the socket", || entered.load(Ordering::Relaxed)).await;
            match cause {
                "read" => peer.close(),
                "timeout" => {
                    let handshake = s.config().max_time_before_crypto_handshake;
                    s.set_network_timeouts(handshake, ms(10));
                    s.signal();
                }
                "cancel" => s.cancel_crypto_connect(QuicError::Canceled),
                _ => {
                    // The watchdog wins while the event loop cannot yet tear
                    // down the connection. Its Close releases the blocked write.
                    s.fail(QuicError::Closed, true);
                    s.reader().unwrap().close_socket();
                }
            }
            let done = tokio::time::timeout(Duration::from_secs(1), s.done()).await;
            done.expect("pending write blocked the event loop");
            assert_eq!(peer.closes(), 1, "{cause}: socket closes");
            let err = s.error().unwrap();
            match cause {
                "read" => assert_eq!(net_cause(&err), Some(ERR_CONNECTION_CLOSED), "{err:?}"),
                "timeout" => assert_eq!(err.connection().map(|e| e.internal), Some(Q_NETWORK_IDLE_TIMEOUT), "{err:?}"),
                "watchdog" => assert_eq!(err, QuicError::Closed),
                _ => assert_eq!(err, QuicError::Canceled),
            }
        })
        .await;
    }
}

/// The host adapter maps EMSGSIZE, net.ErrClosed and a short write to these
/// codes before the writer sees them.
#[test]
fn test_chromium_write_error_close_policy() {
    for (code, silent) in
        [(ERR_MSG_TOO_BIG, false), (ERR_ABORTED, true), (ERR_FAILED, true), (ERR_CONNECTION_RESET, true)]
    {
        let s = active_test_session();
        s.on_write_error(code);
        let ce = s.connection_error();
        assert!(
            ce.cause == Some(QuicError::Net(code))
                && ce.internal == Q_PACKET_WRITE_ERROR
                && s.silent.get() == silent
                && s.write_error_occurred.get(),
            "{code} became {ce:?}"
        );
        s.on_write_error(ERR_CONNECTION_CLOSED);
        assert!(s.connection_error() == ce && s.silent.get() == silent, "second error replaced the first");
    }
    let writer = hook_writer(Some(stopped_task_runner()), |p| Poll::Ready(Ok(p.len())));
    writer.set_packet(&[1]);
    writer.packet.set(false);
    assert!(
        writer.maybe_retry_after_write_error(ERR_NO_BUFFER_SPACE) && writer.is_write_blocked(),
        "pre-mapped error did not retry"
    );
}

#[test]
fn test_chromium_write_error_musl_close_reason() {
    for (code, reason, silent) in [
        (ERR_MSG_TOO_BIG, "Write failed with error: -142 (No error information)", false),
        (ERR_CONNECTION_RESET, "Write failed with error: -101 (No error information)", true),
        (ERR_ABORTED, "Write failed with error: -3 (No error information)", true),
    ] {
        let s = active_test_session();
        s.received.borrow_mut().received_packet_managers[PacketNumberSpace::ApplicationData.idx()]
            .record_packet_received(&PacketHeader { packet_number: 17, ..Default::default() }, s.start());
        s.on_write_error(code);
        let ce = s.connection_error();
        assert!(ce.reason == reason.as_bytes() && s.silent.get() == silent, "{code} mapped to {ce:?}");
        if silent {
            continue;
        }
        let packets = s.send_connection_close_packet(&Rc::new(ce), s.start());
        assert_eq!(packets.len(), 1, "close datagrams");
        let frames = s.read_application_frames(&packets[0]).1;
        assert!(frames.len() == 1 && frames[0].typ == F_CONNECTION_CLOSE, "unexpected ACK in writer failure close");
        let close = frames[0].close.as_ref().unwrap();
        assert!(
            close.internal == Q_PACKET_WRITE_ERROR && close.code == 1 && close.reason == reason.as_bytes(),
            "wrong reason in writer failure close {close:?}"
        );
    }
}

/// writeHookConn over a real socket.
struct NoBuffers {
    conn: Wire,
    arm: Gate,
    remaining: usize,
    armed: bool,
    buffered: Option<Vec<u8>>,
    recovered: Arc<AtomicUsize>,
}

impl HostDatagram for NoBuffers {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        if self.arm.is_open() && !self.armed {
            self.armed = true;
            self.remaining = 2;
        }
        if self.buffered.as_ref().is_some_and(|buffered| buffered != packet) {
            return Poll::Ready(Err(io::Error::other("packet changed during ENOBUFS retry")));
        }
        if self.remaining > 0 {
            self.buffered.get_or_insert_with(|| packet.to_vec());
            self.remaining -= 1;
            return Poll::Ready(Err(no_buffer_error()));
        }
        if self.buffered.take().is_some() {
            self.recovered.fetch_add(1, Ordering::Relaxed);
        }
        self.conn.poll_send(cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.conn.poll_recv(cx, buf)
    }
}

/// Interrupt the first Initial and then a 1-RTT datagram. Verify that
/// the UDP peer receives exactly the bytes from the original attempt.
#[tokio::test]
async fn test_quic_interop_no_buffer_space() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &[]) else { return };
        let (arm, recovered) = (Gate::default(), Arc::new(AtomicUsize::new(0)));
        let udp = wrap(dial_udp(p.port), |conn| NoBuffers {
            conn,
            arm: arm.clone(),
            remaining: 3,
            armed: false,
            buffered: None,
            recovered: recovered.clone(),
        });
        let s = p.dial_over(udp).await;
        p.echo(&s, b"first").await;
        arm.open();
        p.echo(&s, &b"busy".repeat(16384)).await;
        p.echo(&s, b"still usable").await;
        s.close().await;
        assert_eq!(recovered.load(Ordering::Relaxed), 2, "recovered datagrams");
    })
    .await;
}
