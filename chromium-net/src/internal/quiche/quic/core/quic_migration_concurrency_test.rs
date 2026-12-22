// Rust translation of internal/quiche/quic/core/quic_migration_concurrency_test.go (naiveproxy-go e610e492).

use std::io;
use std::rc::Rc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use super::quic_interop_test::*;
use super::quic_path_validator_test::*;
use super::quic_port_migration_caddy_test::*;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::testutil::on_sequence;

const WAIT_BEFORE_SEND: u8 = 1;
const WAIT_AFTER_SEND: u8 = 2;
const WAIT_READ_PACKET: u8 = 3;
const DROP_WRITES: u8 = 4;

/// The test side of a gated socket. Go blocks inside Read, Write or Close; here
/// a held call stays pending until `release`, and closing is dropping.
#[derive(Clone, Default)]
struct MigrationGate {
    action: Arc<AtomicU8>,
    entered: Gate,
    received: Gate,
    release: Gate,
    closed: Gate,
    /// SetReadDeadline(time.Now())
    read_deadline: Gate,
}

struct MigrationConn {
    conn: Wire,
    gate: MigrationGate,
    /// A held Write: what it returns once it is released, None before sending.
    held_write: Option<Option<usize>>,
    held_read: Option<Vec<u8>>,
    _closed: OpenOnDrop,
}

impl MigrationGate {
    fn new(action: u8) -> MigrationGate {
        let gate = MigrationGate::default();
        gate.action.store(action, Ordering::Relaxed);
        gate
    }

    fn wrap(&self, c: HostDatagramConn) -> HostDatagramConn {
        let gate = self.clone();
        let _closed = OpenOnDrop(gate.closed.clone());
        wrap(c, |conn| MigrationConn { conn, gate, held_write: None, held_read: None, _closed })
    }

    /// action.CompareAndSwap(action, 0), then the start of pause.
    fn pause(&self, action: u8) -> bool {
        let paused = self.action.compare_exchange(action, 0, Ordering::Relaxed, Ordering::Relaxed).is_ok();
        if paused {
            self.entered.open();
        }
        paused
    }
}

impl HostDatagram for MigrationConn {
    fn poll_send(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.gate.action.load(Ordering::Relaxed) == DROP_WRITES {
            return Poll::Ready(Ok(data.len()));
        }
        if self.held_write.is_none() && self.gate.pause(WAIT_BEFORE_SEND) {
            self.held_write = Some(None);
        }
        if let Some(held) = self.held_write {
            ready!(self.gate.release.poll(cx));
            self.held_write = None;
            if let Some(n) = held {
                return Poll::Ready(Ok(n));
            }
        }
        let n = ready!(self.conn.poll_send(cx, data))?;
        if self.gate.pause(WAIT_AFTER_SEND) {
            self.held_write = Some(Some(n));
            ready!(self.gate.release.poll(cx));
            self.held_write = None;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if self.held_read.is_none() {
            if self.gate.read_deadline.poll(cx).is_ready() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            let n = ready!(self.conn.poll_recv(cx, buf))?;
            self.gate.received.open();
            if !self.gate.pause(WAIT_READ_PACKET) {
                return Poll::Ready(Ok(n));
            }
            self.held_read = Some(buf[..n].to_vec());
        }
        ready!(self.gate.release.poll(cx));
        let data = self.held_read.take().unwrap();
        buf[..data.len()].copy_from_slice(&data);
        Poll::Ready(Ok(data.len()))
    }
}

async fn wait_migration_event(event: &Gate, what: &str) {
    within(2 * SECOND, what, event.wait()).await;
}

fn loopback_redial(p: &InteropServer) -> Redial {
    let port = p.port;
    Rc::new(move || Box::pin(async move { Ok(dial_udp(port)) }))
}

fn gated_redial(p: &InteropServer, g: &MigrationGate) -> Redial {
    let (port, g) = (p.port, g.clone());
    Rc::new(move || {
        let udp = g.wrap(dial_udp(port));
        Box::pin(async move { Ok(udp) })
    })
}

/// Reports whether the probe dial was already canceled when the socket closed.
struct CloseOrder {
    conn: Wire,
    canceled: Gate,
    ordered: Gate,
}

impl HostDatagram for CloseOrder {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.conn.poll_send(cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.conn.poll_recv(cx, buf)
    }
}

impl Drop for CloseOrder {
    fn drop(&mut self) {
        if self.canceled.is_open() {
            self.ordered.open();
        }
    }
}

/// Go's host may ignore the cancellation and deliver a socket after Close. A
/// canceled Rust dial is dropped with everything it holds, so the cases are a
/// dial that is still pending at Close and one whose result races with it.
#[tokio::test]
async fn test_quic_interop_port_migration_late_dial_result() {
    for mode in ["success", "canceled"] {
        on_sequence(|runner| async move {
            let Some(p) = echo_server(&runner, &[]) else { return };
            let g = MigrationGate::default();
            let (canceled, ordered) = (Gate::default(), Gate::default());
            let (port, gate, dialing) = (p.port, g.clone(), canceled.clone());
            let redial: Redial = Rc::new(move || {
                let (udp, gate) = (gate.wrap(dial_udp(port)), gate.clone());
                let dialing = OpenOnDrop(dialing.clone());
                Box::pin(async move {
                    let _dialing = dialing;
                    gate.entered.open();
                    gate.release.wait().await;
                    Ok(udp)
                })
            });
            let order = |c| wrap(c, |conn| CloseOrder { conn, canceled: canceled.clone(), ordered: ordered.clone() });
            let s = dial_wrapped_migration_session(&p, order, redial).await;
            p.echo(&s, b"before late dial completion").await;
            trigger_path_degrading(&s);
            wait_migration_event(&g.entered, "dial not started").await;
            if mode == "success" {
                g.release.open();
            }
            within(2 * SECOND, "Close waited on canceled dial", s.close()).await;
            within(2 * SECOND, "session not done", s.done()).await;
            wait_migration_event(&g.closed, "late socket leaked after close").await;
            wait_migration_event(&ordered, "active socket began closing before probe cancellation").await;
        })
        .await;
    }
}

#[tokio::test]
async fn test_quic_interop_port_migration_delayed_write() {
    for mode in ["timeout", "close", "delayed-result"] {
        on_sequence(|runner| async move {
            let Some(p) = migration_peer(&runner) else { return };
            let g = MigrationGate::new(if mode == "delayed-result" { WAIT_AFTER_SEND } else { WAIT_BEFORE_SEND });
            let s = dial_migration_session(&p, gated_redial(&p, &g)).await;
            let original = s.local_addr().unwrap();
            expect_source_port(&s, None, original.port()).await;
            let st = s.open_stream().await.unwrap();
            trigger_path_degrading(&s);
            wait_migration_event(&g.entered, "probe did not write").await;
            match mode {
                "timeout" => {
                    expect_source_port(&s, None, original.port()).await;
                    await_probe(&s, 1).await;
                    wait_migration_event(&g.closed, "expired probe still open").await;
                    expect_source_port(&s, Some(st), original.port()).await;
                    s.close().await;
                }
                "close" => {
                    within(2 * SECOND, "blocked probing Write survived close", s.close()).await;
                    wait_migration_event(&g.closed, "probe remained open after close").await;
                }
                _ => {
                    wait_migration_event(&g.received, "probe reply not received").await;
                    expect_source_port(&s, None, original.port()).await;
                    g.release.open();
                    await_probe(&s, 1).await;
                    let current = s.local_addr().unwrap();
                    assert_ne!(current, original, "reply failed to validate path after write completion");
                    expect_source_port(&s, Some(st), current.port()).await;
                    expect_source_port(&s, None, current.port()).await;
                    s.close().await;
                }
            }
        })
        .await;
    }
}

#[tokio::test]
async fn test_quic_interop_port_migration_original_socket() {
    for mode in ["late-read", "late-write", "blackhole"] {
        on_sequence(|runner| async move {
            let Some(p) = migration_peer(&runner) else { return };
            let g = MigrationGate::default();
            let s = dial_wrapped_migration_session(&p, |c| g.wrap(c), loopback_redial(&p)).await;
            let original = s.local_addr().unwrap();
            expect_source_port(&s, None, original.port()).await;
            let st = s.open_stream().await.unwrap();
            let action = match mode {
                "late-read" => WAIT_READ_PACKET,
                "late-write" => WAIT_AFTER_SEND,
                _ => DROP_WRITES,
            };
            g.action.store(action, Ordering::Relaxed);
            let st = send_source_request(&s, Some(st)).await;
            if mode != "blackhole" {
                wait_migration_event(&g.entered, "original socket was not held").await;
                trigger_path_degrading(&s);
            }
            await_probe(&s, 1).await;
            let current = s.local_addr().unwrap();
            assert_ne!(current, original, "path did not migrate ({mode})");
            if mode == "blackhole" {
                expect_source_reply(&st, &[current.port()]).await;
            } else {
                g.release.open();
                // The preceding request can be delivered before the switch or
                // retransmitted on the new path. The next must use the new port.
                expect_source_reply(&st, &[original.port(), current.port()]).await;
            }
            g.read_deadline.open();
            expect_source_port(&s, None, current.port()).await;
            s.close().await;
            wait_migration_event(&g.closed, "original socket leaked after migration").await;
        })
        .await;
    }
}

#[test]
fn test_port_migration_probe_reader_delivery_order() {
    for mode in ["challenge-first", "response-first", "timeout"] {
        let (s, c, peer) = path_test_session(true);
        s.create_stream(0);
        s.finish_start_probing(Some(c), s.start());
        let m = s.migration().unwrap();
        let path = m.validator.path().unwrap();
        peer.send(b"1234567");
        let (r, packet) = m.read_if_ready(s.start(), &s.reader().unwrap()).expect("no reply");
        assert!(
            Rc::ptr_eq(&r, &path.reader) && packet == Ok(7),
            "a pending write held the reply behind newer packets"
        );
        *m.receiving.borrow_mut() = Some(r);
        // The reader can reuse the buffer of the nonce immediately.
        let challenge = || {
            let nonce = b"12345678".to_vec();
            let frame = QuicFrame { typ: F_PATH_CHALLENGE, data: (&nonce[..]).into(), ..Default::default() };
            QuicFramerVisitor::on_path_challenge_frame(&*s.connection, &frame).unwrap();
        };
        if mode == "challenge-first" {
            challenge();
        }
        let first = m.validator.probing_data.get()[0];
        let response = QuicFrame { typ: F_PATH_RESPONSE, data: (&first[..]).into(), ..Default::default() };
        QuicFramerVisitor::on_path_response_frame(&*s.connection, &response).unwrap();
        if mode != "challenge-first" {
            challenge();
        }
        m.receiving.take();
        s.on_probe_events(s.start());
        assert!(
            path.validated.get()
                && m.validator.retry_timer.is_set()
                && !same_object(s.reader().as_ref(), Some(&path.reader))
                && path.pending_response.borrow().as_deref() == Some(b"12345678"),
            "lost reverse challenge, write deadline, or original path ({mode})"
        );
        if mode == "timeout" {
            for _ in 0..=MAX_PATH_VALIDATION_RETRIES {
                m.validator.fire_retry_timer();
            }
            s.assert_no_error();
            assert!(
                peer.closes() == 1
                    && m.validator.path().is_none()
                    && !same_object(s.reader().as_ref(), Some(&path.reader)),
                "stalled write promoted or leaked a candidate"
            );
            continue;
        }
        finish_probe_write(&path);
        s.on_probe_events(s.start());
        assert!(
            same_object(s.reader().as_ref(), Some(&path.reader))
                && path.pending_response.borrow().is_none()
                && path.writer.is_write_blocked()
                && m.validator.path().is_none(),
            "probe completion did not hand off response and socket ({mode})"
        );
        s.framer.expected_client_connection_id_length.set(s.creator.server_id.borrow().len() as u8);
        let frames = s.read_application_frames(&path.writer.current_packet()).1;
        assert!(
            frames.len() == 2
                && frames[0].typ == F_PATH_RESPONSE
                && *frames[0].data == *b"12345678"
                && frames[1].typ == F_PADDING,
            "missing padded response on the candidate socket {frames:?}"
        );
        finish_probe_write(&path);
        assert_eq!(peer.writes(), 2, "want one challenge and one response");
    }
}

#[test]
fn test_port_migration_reader_yield() {
    for mode in ["validating", "migrated"] {
        let deadline = TimeTicks::now() + sec(3600);
        let s = active_test_session();
        let m = test_migration(&s);
        let mut readers = Vec::new();
        let mut add = || {
            let (wire, peer) = hook_datagram(|packet| Poll::Ready(Ok(packet.len())));
            let reader = ChromiumPacketReader::new(DatagramSocket::new(wire));
            reader.started.set(true);
            reader.read_pending.set(true);
            reader.yield_after.set(deadline);
            readers.push(peer);
            PathValidationContext::new(reader, held_writer(), None, false)
        };
        let initial = add();
        if mode == "validating" {
            *m.validator.path.borrow_mut() = Some(add());
        } else {
            *m.original.borrow_mut() = Some(initial.clone());
            *m.paths.borrow_mut() = vec![add(), add()];
        }
        let rounds = YIELD_AFTER_PACKETS_READ as usize + 1;
        let mut count = vec![0; readers.len()];
        // Every socket stays readable. A continuous synchronous burst on
        // one reader must eventually yield to all other posted callbacks.
        for _ in 0..rounds * readers.len() {
            for (index, peer) in readers.iter().enumerate() {
                if peer.queued() == 0 {
                    peer.send(&vec![0; index + 1]);
                }
            }
            let (_, incoming) = s.poll_completions(&initial.reader).incoming.expect("missing a ready datagram");
            count[incoming.unwrap() - 1] += 1;
        }
        assert_eq!(count, vec![rounds; readers.len()], "distribution of the callbacks ({mode})");
        m.validator.path.take();
    }
}
