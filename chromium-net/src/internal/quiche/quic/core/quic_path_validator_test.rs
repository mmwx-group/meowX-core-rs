// Rust translation of internal/quiche/quic/core/quic_path_validator_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use super::quic_chromium_packet_writer_test::no_buffer_error;
use super::quic_interop_test::*;
use super::quic_packet_flusher_test::*;
use super::quic_port_migration_caddy_test::*;
use super::quic_session_pool_test::*;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::net::base::{net_error_to_io_error, ERR_ABORTED};
use crate::internal::testutil::on_sequence;

const APP: EncryptionLevel = EncryptionLevel::Application;

pub(super) fn endpoint(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// A dial that ends with net.ErrClosed.
fn failing_redial() -> Redial {
    Rc::new(|| Box::pin(async { Err(net_error_to_io_error(ERR_ABORTED)) }))
}

/// s.migration = &clientMigration{}
pub(super) fn test_migration(s: &Session) -> Rc<ClientMigration> {
    let m = Rc::new(ClientMigration {
        peer: endpoint("127.0.0.1:3128"),
        redial: failing_redial(),
        dial_ready: RefCell::default(),
        cancel_dial: RefCell::default(),
        preferred: Cell::default(),
        validator: PathValidator::new(s),
        alternative: RefCell::default(),
        receiving: RefCell::default(),
        original: RefCell::default(),
        paths: RefCell::default(),
        send_packet_after_migration: Cell::default(),
        next_reader: Cell::default(),
    });
    *s.migration.borrow_mut() = Some(m.clone());
    m
}

/// &pathValidationContext{reader: ..., writer: ...}
pub(super) fn test_path(writer: Rc<ChromiumPacketWriter>, preferred: bool) -> Rc<PathValidationContext> {
    PathValidationContext::new(test_reader(), writer, None, preferred)
}

/// &chromiumPacketReader{}
pub(super) fn test_reader() -> Rc<ChromiumPacketReader> {
    ChromiumPacketReader::new(DatagramSocket::new(blocked_datagram()))
}

/// startIO without the packet pump: a signal only records that it is due.
pub(super) fn idle_events(s: &Session, runner: &Rc<SingleThreadTaskRunner>) {
    let events = SessionIO::new(runner.clone(), s.reader().unwrap());
    events.scheduled.set(true);
    *s.events.borrow_mut() = Some(events);
}

pub(super) async fn dial_migration_session(p: &InteropServer, redial: Redial) -> Rc<Session> {
    dial_wrapped_migration_session(p, |c| c, redial).await
}

pub(super) async fn dial_wrapped_migration_session(
    p: &InteropServer,
    wrap: impl FnOnce(HostDatagramConn) -> HostDatagramConn,
    redial: Redial,
) -> Rc<Session> {
    let udp = wrap(dial_udp(p.port));
    let target = udp.remote_addr.unwrap();
    let s = p.pool.new_test_transport(udp, p.key.clone(), true, &p.config()).unwrap();
    s.set_port_migration_dialer(target, redial);
    assert!(s.migration().is_some(), "missing port migration");
    s.start_reading();
    within(8 * SECOND, "handshake", s.start_crypto_connect()).await.unwrap().unwrap();
    s
}

pub(super) fn trigger_path_degrading(s: &Session) {
    s.on_path_degrading_detected();
    s.signal();
}

#[track_caller]
pub(super) fn await_probe(s: &Rc<Session>, attempts: u32) -> impl std::future::Future<Output = ()> {
    let location = std::panic::Location::caller();
    let s = s.clone();
    async move {
        let m = s.migration().unwrap();
        let deadline = tokio::time::Instant::now() + 4 * SECOND;
        let done = || {
            s.sent.stats.num_client_probing_attempts.get() >= attempts
                && m.validator.path().is_none()
                && m.cancel_dial.borrow().is_none()
        };
        loop {
            s.assert_no_error();
            if done() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{location}: probe did not finish: attempts={} responses={} addresses={:?}/{:?}",
                s.sent.stats.num_client_probing_attempts.get(),
                s.sent.stats.num_path_response_received.get(),
                s.local.get(),
                s.self_address.get(),
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

#[tokio::test]
async fn test_quic_interop_port_migration() {
    for mode in ["success", "ENOBUFS", "retry", "timeout", "write-error"] {
        on_sequence(|runner| async move {
            let Some(p) = migration_peer(&runner) else { return };
            let (writes, dials) = (Arc::new(AtomicUsize::new(0)), Rc::new(Cell::new(0)));
            let (port, count, dial) = (p.port, writes.clone(), dials.clone());
            let redial: Redial = Rc::new(move || {
                dial.set(dial.get() + 1);
                let count = count.clone();
                Box::pin(async move {
                    Ok(wrap(dial_udp(port), |conn| WriteHookConn {
                        conn,
                        write: move |udp: &mut Wire, cx: &mut Context<'_>, b: &[u8]| {
                            let n = count.load(Ordering::Relaxed) + 1;
                            let result = match mode {
                                "ENOBUFS" if n == 1 => Err(no_buffer_error()),
                                "retry" if n == 1 => Ok(b.len()),
                                "timeout" => Ok(b.len()),
                                "write-error" => Err(net_error_to_io_error(ERR_ABORTED)),
                                _ => ready!(udp.poll_send(cx, b)),
                            };
                            count.store(n, Ordering::Relaxed);
                            Poll::Ready(result)
                        },
                    }))
                })
            });
            let s = dial_migration_session(&p, redial).await;
            expect_source_port(&s, None, s.local_addr().unwrap().port()).await;
            let st = s.open_stream().await.unwrap();
            let (before, prior_id) = (s.self_address.get().unwrap(), s.server_id());
            trigger_path_degrading(&s);
            await_probe(&s, 1).await;
            let (after, new_id) = (s.self_address.get().unwrap(), s.server_id());
            let responses = s.sent.stats.num_path_response_received.get();
            let writes = writes.load(Ordering::Relaxed);
            let want = mode != "timeout" && mode != "write-error";
            assert!(
                before.ip() == after.ip()
                    && (before.port() != after.port()) == want
                    && (new_id != prior_id) == want
                    && (responses != 0) == want
                    && dials.get() == 1,
                "unexpected migration ({mode}): {before} to {after} CID changed={} responses={responses} dials={} writes={writes}",
                new_id != prior_id,
                dials.get()
            );
            assert!(mode != "timeout" || writes == 3, "timeout writes={writes}, want 3");
            assert!(
                st.local_addr() == Some(after) && s.local_addr() == Some(after),
                "stream or session reported stale local endpoint"
            );
            expect_source_port(&s, Some(st), after.port()).await;
            expect_source_port(&s, None, after.port()).await;
            s.close().await;
        })
        .await;
    }
}

#[tokio::test]
async fn test_quic_interop_port_migration_cancels_dial() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &[]) else { return };
        let (started, stopped) = (Gate::default(), Gate::default());
        let (start, stop) = (started.clone(), stopped.clone());
        let redial: Redial = Rc::new(move || {
            start.open();
            let stop = OpenOnDrop(stop.clone());
            Box::pin(async move {
                let _stop = stop;
                std::future::pending().await
            })
        });
        let s = dial_migration_session(&p, redial).await;
        p.echo(&s, b"before cancellation").await;
        trigger_path_degrading(&s);
        within(SECOND, "missing probe dial", started.wait()).await;
        s.close().await;
        within(SECOND, "probe dial survived close", stopped.wait()).await;
    })
    .await;
}

#[tokio::test]
async fn test_path_migration_host_boundary() {
    on_sequence(|runner| async move {
        let target = endpoint("127.0.0.1:3128");
        let mut wire = blocked_datagram();
        wire.local_addr = Some(endpoint("127.0.0.1:32100"));
        wire.remote_addr = Some(target);
        let s = active_test_session_over(wire, Some(&new_test_session_pool()), test_proxy_key(3128));
        idle_events(&s, &runner);
        let dial: Redial = Rc::new(|| panic!("attempted unauthorized probe"));
        s.set_port_migration_dialer(endpoint("127.0.0.1:3129"), dial.clone());
        assert!(s.migration().is_none(), "installed dialer for different host-provided endpoint");
        s.set_port_migration_dialer(target, dial);
        let m = s.migration().expect("missing dialer for exact proxy endpoint");
        for other in ["127.0.0.1:3129", "127.0.0.2:3128", "[::1]:3128"] {
            s.on_server_preferred_address_available(endpoint(other));
        }
        s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
        s.on_path_degrading();
        s.crypto_stream.state.set(HandshakeState::HandshakeConfirmed);
        s.connection_migration_disabled.set(true);
        s.on_path_degrading();
        assert!(m.cancel_dial.borrow().is_none(), "started prohibited path validation");
    })
    .await;
}

/// probeConn: the peer accepts every datagram and never answers.
pub(super) fn probe_socket(local: &str, remote: &str) -> (HostDatagramConn, HookPeer) {
    let (mut wire, peer) = hook_datagram(|packet| Poll::Ready(Ok(packet.len())));
    wire.local_addr = Some(endpoint(local));
    wire.remote_addr = Some(endpoint(remote));
    (wire, peer)
}

pub(super) fn path_test_session(spare: bool) -> (Rc<Session>, HostDatagramConn, HookPeer) {
    let (c, peer) = probe_socket("127.0.0.1:31201", "127.0.0.1:3128");
    (path_test_session_with(spare, failing_redial()), c, peer)
}

fn new_id(sequence_number: u64, retire_prior_to: u64, id: &[u8], token: u8) -> NewConnectionIDFrame {
    let mut stateless_reset_token = [0; STATELESS_RESET_TOKEN_LENGTH];
    stateless_reset_token[0] = token;
    NewConnectionIDFrame { connection_id: ConnectionID::new(id), sequence_number, stateless_reset_token, retire_prior_to }
}

impl Session {
    #[track_caller]
    fn receive_connection_id(&self, frame: NewConnectionIDFrame) {
        assert!(!self.peer_issued_cid_manager.borrow_mut().on_new_connection_id_frame(frame).unwrap(), "duplicate");
    }

    fn server_id(&self) -> ConnectionID {
        self.creator.server_id.borrow().clone()
    }

    fn reset_token(&self) -> Vec<u8> {
        self.peer_reset_token.borrow().clone()
    }

    fn expect_client_id_length(&self, id: &ConnectionID) {
        self.framer.expected_client_connection_id_length.set(id.len() as u8);
    }
}

fn path_test_session_with(spare: bool, redial: Redial) -> Rc<Session> {
    let (local, peer) = (endpoint("127.0.0.1:31200"), endpoint("127.0.0.1:3128"));
    let mut wire = blocked_datagram();
    wire.local_addr = Some(local);
    wire.remote_addr = Some(peer);
    let s = active_test_session_over(wire, Some(&new_test_session_pool()), test_proxy_key(3128));
    s.self_address.set(Some(local));
    s.set_port_migration_dialer(peer, redial);
    s.replace_initial_server_connection_id(ConnectionID::new(b"old"));
    *s.peer_reset_token.borrow_mut() = vec![0; 16];
    if spare {
        s.receive_connection_id(new_id(1, 0, b"new", 1));
    }
    s
}

#[track_caller]
pub(super) fn finish_probe_write(path: &PathValidationContext) {
    let d = path.writer.take_completed().expect("missing probe");
    path.writer.on_write_complete(d).unwrap();
}

#[test]
fn test_probe_interleaved_with_pending_control_packet() {
    let old = ConnectionID::new(b"old");
    for alternate in [&b"new"[..], b"longer"] {
        let alternate = ConnectionID::new(alternate);
        for stop_first in [false, true] {
            let (s, _decoder, st) = decoder_write_session();
            s.creator.set_server_connection_id(old.clone());
            let path = test_path(held_writer(), false);
            let m = test_migration(&s);
            *m.receiving.borrow_mut() = Some(path.reader.clone());
            *m.validator.path.borrow_mut() = Some(path.clone());
            m.alternative.borrow_mut().connection_id = alternate.clone();
            let stop = QuicFrame { typ: F_STOP_SENDING, id: st.id, value: 0x10c, ..Default::default() };
            let mut recv = [path_challenge(b"12345678"), stop];
            if stop_first {
                recv.swap(0, 1);
            }
            s.receive_test_frames(1, &recv).unwrap();
            let writer = s.writer().unwrap();
            assert!(writer.pending_len() == 1 && path.writer.pending_len() == 1, "missing control or probe packet");
            s.expect_client_id_length(&old);
            let (control, frames) = s.read_application_frames(&writer.take_pending());
            s.expect_client_id_length(&alternate);
            let (probe, response) = s.read_application_frames(&path.writer.take_pending());
            let want = if stop_first && alternate.len() != old.len() { 1 } else { 2 };
            assert!(
                control.packet_number == want
                    && probe.packet_number == 3 - want
                    && s.sent.unacked.largest_sent.get() == 2
                    && s.creator.packet_number.get() == 2,
                "alternate {alternate} stop first {stop_first}: control {}, probe {}",
                control.packet_number,
                probe.packet_number
            );
            assert!(
                control.destination_connection_id == old
                    && probe.destination_connection_id == alternate
                    && s.server_id() == old,
                "path CID not restored"
            );
            assert!(
                frames[0].typ == F_ACK && response[0].typ == F_PATH_RESPONSE && *response[0].data == *b"12345678",
                "wrong path for ACK or PATH_RESPONSE {frames:?} {response:?}"
            );
        }
    }
}

fn path_challenge(data: &'static [u8]) -> QuicFrame<'static> {
    QuicFrame { typ: F_PATH_CHALLENGE, data: data.into(), ..Default::default() }
}

#[test]
fn test_probe_flush_before_checking_writer() {
    let old = ConnectionID::new(b"old");
    for alternate in [&b"new"[..], b"longer", b""] {
        let alternate = ConnectionID::new(alternate);
        let s = active_test_session();
        s.creator.set_server_connection_id(old.clone());
        let writer = held_writer();
        writer.set_packet(b"pending");
        let path = test_path(writer, false);
        path.wrote_challenge.set(true);
        let m = test_migration(&s);
        *m.receiving.borrow_mut() = Some(path.reader.clone());
        m.alternative.borrow_mut().connection_id = alternate.clone();
        // An empty ID belongs to a prior socket that is no longer under validation.
        if !alternate.is_empty() {
            *m.validator.path.borrow_mut() = Some(path.clone());
        }
        let f = s.connection.scoped_packet_flusher(s.start());
        let p = f.packet_at_level(APP).unwrap();
        let ack = quic_sent_packet_manager_test::ack_frame(23, &[(23, 24)]);
        let ack = QuicFrame { typ: F_ACK, ack: Some(Box::new(ack)), ..Default::default() };
        assert!(
            p.flush_ack_frame(&ack) && s.send_path_response(b"12345678"),
            "queued ACK or blocked path response rejected"
        );
        assert!(
            s.creator.has_pending_frames() == (alternate.len() == old.len()) && s.server_id() == old,
            "connection ID length change must flush before checking the alternate socket"
        );
        assert!(
            path.pending_response.borrow().is_some() != alternate.is_empty()
                && path.writer.current_packet() == b"pending",
            "deferred response lost or sent to a retired path"
        );
        assert!(
            !f.flush().unwrap().is_empty() && s.creator.packet_number.get() == 1,
            "expected only one default-path ACK"
        );
    }
}

impl PathValidator {
    pub(super) fn fire_retry_timer(&self) {
        let now = self.retry_timer.deadline.get();
        self.retry_timer.cancel();
        self.on_retry_timeout(now);
    }
}

#[test]
fn test_path_validation_responses() {
    let (s, c, peer) = path_test_session(true);
    s.finish_start_probing(Some(c), s.start());
    let m = s.migration().unwrap();
    let v = &m.validator;
    let old = ConnectionID::new(b"old");
    let path = v.path().expect("no path");
    assert!(
        m.alternative.borrow().connection_id == ConnectionID::new(b"new")
            && s.server_id() == old
            && v.retry_timer.deadline.get() == s.start() + ms(300),
        "probe did not reserve a separate CID and deadline"
    );
    let first = v.probing_data.get()[0];
    finish_probe_write(&path);
    let mut bad = first;
    bad[0] ^= 1;
    v.on_path_response(&bad, Some(&path.reader));
    v.on_path_response(&first, s.reader().as_ref());
    assert!(!path.validated.get() && v.retry_timer.is_set(), "wrong reader or mismatched nonce accepted");
    for i in 1..=2 {
        let now = v.retry_timer.deadline.get();
        v.fire_retry_timer();
        assert!(v.retry_count.get() == i && v.retry_timer.deadline.get() == now + ms(300), "retry schedule {i}");
        finish_probe_write(&path);
    }
    assert!(peer.writes() == 3 && v.probing_data.get()[0] == first, "retry count or original nonce lost");
    v.on_path_response(&first, Some(&path.reader));
    assert!(
        path.validated.get() && !v.retry_timer.is_set() && s.server_id() == old,
        "late response did not validate original challenge"
    );
    s.on_probe_events(s.start() + sec(1));
    assert!(
        s.connection_error().internal == Q_CONNECTION_MIGRATION_NO_MIGRATABLE_STREAMS
            && s.server_id() == old
            && peer.closes() == 1,
        "idle migration must close the session, never promote the probe"
    );
}

#[test]
fn test_path_validation_current_round() {
    let (s, c, first_peer) = path_test_session(true);
    s.create_stream(0);
    let m = s.migration().unwrap();
    let v = &m.validator;
    // The second socket reuses the same local port. A real all-zero
    // challenge is valid once it has appeared in the current round.
    let zero = [0; 8];
    let nonces = [&b"previousoldretry"[..], &zero, b"newretry"].concat();
    *s.creator.random.secure.borrow_mut() = Box::new(io::Cursor::new(nonces));
    s.finish_start_probing(Some(c), s.start());
    let first = v.path().unwrap();
    finish_probe_write(&first);
    v.fire_retry_timer();
    finish_probe_write(&first);
    v.cancel_path_validation();
    assert!(first_peer.closes() == 1 && v.path().is_none(), "old validation survived cancellation");
    s.receive_connection_id(new_id(2, 0, b"two", 2));
    let (second_socket, second_peer) = probe_socket("127.0.0.1:31201", "127.0.0.1:3128");
    s.finish_start_probing(Some(second_socket), s.start());
    let second = v.path().unwrap();
    assert!(
        !Rc::ptr_eq(&second.reader, &first.reader) && v.probing_data.get()[0] == zero,
        "missing fresh validation"
    );
    v.on_path_response(&zero, Some(&first.reader));
    v.on_path_response(b"previous", Some(&second.reader));
    v.on_path_response(b"oldretry", Some(&second.reader));
    assert!(!second.validated.get(), "old challenge or old reader validated the next path");
    finish_probe_write(&second);
    v.fire_retry_timer();
    finish_probe_write(&second);
    v.on_path_response(b"oldretry", Some(&second.reader));
    assert!(
        !second.validated.get() && second_peer.writes() == 2 && v.probing_data.get()[1] == *b"newretry",
        "wrong set of outstanding probes"
    );
    v.on_path_response(&zero, Some(&second.reader));
    assert!(
        second.validated.get()
            && v.path().is_none()
            && same_object(s.reader().as_ref(), Some(&second.reader))
            && s.server_id() == ConnectionID::new(b"two"),
        "late response to the first submitted challenge failed"
    );
}

#[test]
fn test_path_migration_transfers_path_state() {
    for with_id in [true, false] {
        let (s, c, _peer) = path_test_session(with_id);
        let local = c.local_addr;
        s.create_stream(0);
        if !with_id {
            s.replace_initial_server_connection_id(ConnectionID::default());
        }
        s.peer_reset_token.borrow_mut()[0] = 42;
        let old_token = s.reset_token();
        let valid = |token: &[u8]| QuicFramerConnection::is_valid_stateless_reset_token(&*s.connection, token);
        s.finish_start_probing(Some(c), s.start());
        let m = s.migration().unwrap();
        let path = m.validator.path().expect("missing validation path");
        finish_probe_write(&path);
        assert!(valid(&old_token), "probe changed the default path");
        s.is_path_degrading.set(true);
        s.buffered_packets.borrow_mut().push_back(b"queued".to_vec());
        m.validator.on_path_response(&m.validator.probing_data.get()[0], Some(&path.reader));
        s.assert_no_error();
        assert!(
            same_object(s.reader().as_ref(), Some(&path.reader))
                && same_object(s.writer().as_ref(), Some(&path.writer))
                && s.self_address.get() == local,
            "failed to promote validated path"
        );
        assert!(
            !s.is_path_degrading.get()
                && s.stats.num_forward_progress_after_path_degrading.get() == 1
                && m.alternative.borrow().connection_id.is_empty(),
            "incomplete migration"
        );
        assert!(!valid(&old_token), "new path accepted the old reset token");
        let queue_empty = s.buffered_packets.borrow().empty();
        let token = s.reset_token();
        if with_id {
            assert!(
                queue_empty && s.server_id() == ConnectionID::new(b"new") && token.len() == 16 && token[0] == 1,
                "failed to replace ID and reset token or discard queued packets"
            );
        } else {
            assert!(
                !queue_empty && s.server_id().is_empty() && token.is_empty(),
                "without a CID manager only the old reset token should be discarded"
            );
        }
    }
}

#[test]
fn test_path_validation_cid_and_reset() {
    let (s, c, peer) = path_test_session(true);
    s.finish_start_probing(Some(c), s.start());
    let m = s.migration().unwrap();
    let path = m.validator.path().unwrap();
    finish_probe_write(&path);
    s.retire_peer_issued_connection_ids_no_longer_on_path();
    assert!(s.peer_issued_cid_manager.borrow().retiring.is_empty(), "retired active probing CID");
    let alt = m.alternative.borrow().stateless_reset_token;
    let token = s.reset_token();
    let valid = |token: &[u8]| QuicFramerConnection::is_valid_stateless_reset_token(&*s.connection, token);
    let receive_on = |reader: Rc<ChromiumPacketReader>| *m.receiving.borrow_mut() = Some(reader);
    receive_on(s.reader().unwrap());
    assert!(valid(&token) && !valid(&alt), "default path used alternate token");
    receive_on(test_reader());
    assert!(!valid(&token) && !valid(&alt), "old socket accepted a reset token");
    receive_on(path.reader.clone());
    assert!(!valid(&token) && valid(&alt), "probing path used wrong reset token");
    let reset = || QuicFramerConnection::on_authenticated_ietf_stateless_reset_packet(&*s.connection);
    reset().unwrap();
    s.assert_no_error();
    assert!(
        peer.closes() == 1
            && m.validator.path().is_none()
            && s.stats.num_stateless_resets_on_alternate_path.get() == 1,
        "alternate reset closed main session or leaked probe"
    );
    {
        let ids = s.peer_issued_cid_manager.borrow();
        assert!(
            m.alternative.borrow().connection_id.is_empty()
                && ids.retiring.len() == 1
                && ids.retiring[0].sequence_number == 1,
            "abandoned CID not retired"
        );
    }
    receive_on(s.reader().unwrap());
    assert!(reset().is_err(), "default reset ignored");
}

#[test]
fn test_path_validation_cid_replacement() {
    let (s, c, _peer) = path_test_session(true);
    s.finish_start_probing(Some(c), s.start());
    let m = s.migration().unwrap();
    finish_probe_write(&m.validator.path().unwrap());
    s.receive_connection_id(new_id(2, 2, b"first", 2));
    s.receive_connection_id(new_id(3, 2, b"second", 3));
    s.retire_connection_id_alarm().fire();
    let alternative = m.alternative.borrow();
    assert!(
        s.server_id() == ConnectionID::new(b"second")
            && s.reset_token()[0] == 3
            && alternative.connection_id == ConnectionID::new(b"first")
            && alternative.stateless_reset_token[0] == 2
            && s.stats.num_retire_connection_id_sent.get() == 2,
        "default and probing paths must rotate independently"
    );
}

#[test]
fn test_path_validation_rejects_socket() {
    for mode in ["no-id", "same-port", "other-ip", "other-port", "other-local", "missing-local"] {
        let (s, mut c, peer) = path_test_session(mode != "no-id");
        match mode {
            "same-port" => c.local_addr = s.self_address.get(),
            "other-ip" => c.remote_addr = Some(endpoint("127.0.0.2:3128")),
            "other-port" => c.remote_addr = Some(endpoint("127.0.0.1:3130")),
            "other-local" => c.local_addr = Some(endpoint("127.0.0.2:31201")),
            "missing-local" => c.local_addr = None,
            _ => {}
        }
        s.finish_start_probing(Some(c), s.start());
        s.assert_no_error();
        assert!(
            peer.closes() == 1
                && peer.writes() == 0
                && s.migration().unwrap().validator.path().is_none()
                && s.stats.num_client_probing_attempts.get() == 0,
            "unusable socket must be rejected before sending any packet ({mode})"
        );
    }
}

/// A dial that returns this connection once.
fn redial_once(c: HostDatagramConn) -> Redial {
    let c = Cell::new(Some(c));
    Rc::new(move || {
        let wire = c.take().ok_or_else(|| net_error_to_io_error(ERR_ABORTED));
        Box::pin(async move { wire })
    })
}

#[tokio::test]
async fn test_path_validation_pinned_preferred_address() {
    on_sequence(|runner| async move {
        let (c, _peer) = probe_socket("127.0.0.1:31201", "127.0.0.1:3128");
        let local = c.local_addr;
        let s = path_test_session_with(true, redial_once(c));
        idle_events(&s, &runner);
        let m = s.migration().unwrap();
        s.received_server_preferred_address.set(Some(m.peer));
        s.connection_migration_disabled.set(true);
        s.on_handshake_complete(s.start());
        let ready = || m.dial_ready.borrow().is_some();
        wait_until("equal preferred address did not trigger a probe", ready).await;
        let wire = m.dial_ready.take().unwrap();
        s.finish_start_probing(wire, s.start());
        let path = m.validator.path().unwrap();
        finish_probe_write(&path);
        m.validator.on_path_response(&m.validator.probing_data.get()[0], Some(&path.reader));
        s.on_probe_events(s.start());
        s.assert_no_error();
        assert!(
            s.self_address.get() == local
                && s.stats.server_preferred_address_validated.get()
                && same_object(s.reader().as_ref(), Some(&path.reader))
                && same_object(s.writer().as_ref(), Some(&path.writer))
                && s.server_id() == ConnectionID::new(b"new")
                && s.reset_token()[0] == 1,
            "preferred path not activated"
        );
        let original = m.original.borrow().clone();
        // The previous path has no writer before the packet loop starts.
        let previous = original.map_or_else(test_reader, |original| original.reader.clone());
        assert!(!previous.process_read_result(&s, Err(ERR_ABORTED), s.start()));
        s.assert_no_error();
    })
    .await;
}

/// The host hands over ownership of a dialed socket, so it cannot return the
/// one that the session uses. A second socket at the current endpoint is the
/// closest case. It is dropped, and the active socket stays open.
#[tokio::test]
async fn test_path_validation_dialer_returns_current_socket() {
    on_sequence(|runner| async move {
        let (c, peer) = probe_socket("127.0.0.1:31200", "127.0.0.1:3128");
        let s = path_test_session_with(true, redial_once(c));
        idle_events(&s, &runner);
        let m = s.migration().unwrap();
        s.on_path_degrading();
        wait_until("probe dial not completed", || m.dial_ready.borrow().is_some()).await;
        let wire = m.dial_ready.take().unwrap();
        s.finish_start_probing(wire, s.start());
        assert!(
            !s.reader().unwrap().socket.is_closed() && m.validator.path().is_none() && peer.writes() == 0,
            "the active socket was closed or probed"
        );
    })
    .await;
}

/// The candidate path, the frame that validates it, and the packet number of
/// its challenge.
fn start_migration_probe(
    s: &Session,
    alternate: &ConnectionID,
) -> (Rc<PathValidationContext>, QuicFrame<'static>, u64) {
    let path = test_path(held_writer(), true);
    let m = test_migration(s);
    *m.receiving.borrow_mut() = Some(path.reader.clone());
    m.alternative.borrow_mut().connection_id = alternate.clone();
    m.validator.start_path_validation(path.clone(), s.start());
    assert_eq!(path.writer.pending_len(), 1, "missing challenge on the candidate socket");
    let wire = path.writer.take_pending();
    let saved = s.framer.expected_client_connection_id_length.get();
    s.expect_client_id_length(alternate);
    let (header, frames) = s.read_application_frames(&wire);
    s.framer.expected_client_connection_id_length.set(saved);
    assert!(
        header.destination_connection_id == *alternate
            && frames[0].typ == F_PATH_CHALLENGE
            && frames[0].data.len() == 8,
        "wrong challenge packet {frames:?}"
    );
    let validate =
        QuicFrame { typ: F_PATH_RESPONSE, data: frames[0].data.to_vec().into(), ..Default::default() };
    m.validator.on_probe_write_complete(DatagramWrite { n: wire.len(), ..Default::default() });
    (path, validate, header.packet_number)
}

#[test]
fn test_migration_during_control_packet() {
    let old_id = ConnectionID::new(b"old");
    for alternate in [&b"new"[..], b"longer"] {
        let alternate = ConnectionID::new(alternate);
        for stop_first in [false, true] {
            let (s, _decoder, st) = decoder_write_session();
            s.creator.set_server_connection_id(old_id.clone());
            let old = s.writer().unwrap();
            let (path, validate, probe_number) = start_migration_probe(&s, &alternate);
            let m = s.migration().unwrap();
            let stop = QuicFrame { typ: F_STOP_SENDING, id: st.id, value: 0x10c, ..Default::default() };
            let mut recv = [validate, stop];
            if stop_first {
                recv.swap(0, 1);
            }
            s.receive_test_frames(1, &recv).expect("migration and STOP_SENDING");
            let writer = s.writer().unwrap();
            assert!(
                Rc::ptr_eq(&writer, &path.writer)
                    && writer.force_write_blocked.get()
                    && same_object(s.reader().as_ref(), Some(&path.reader))
                    && m.validator.path().is_none()
                    && writer.pending_len() == 0,
                "migration did not take effect during frame processing"
            );
            let old_count = old.pending_len() as u64;
            m.receiving.take();
            s.write_to_new_socket(s.start());
            s.assert_no_error();
            assert!(!writer.force_write_blocked.get() && writer.pending_len() == 1, "missing first send");
            let want_old = stop_first && alternate.len() != old_id.len();
            assert_eq!(old_count == 1, want_old, "{alternate} stop first {stop_first}: {old_count} old writes");
            if want_old {
                s.expect_client_id_length(&old_id);
                let (header, frames) = s.read_application_frames(&old.take_pending());
                assert!(
                    header.destination_connection_id == old_id
                        && header.packet_number == probe_number + 1
                        && frames[0].typ == F_ACK,
                    "wrong control packet on previous socket {frames:?}"
                );
            }
            s.expect_client_id_length(&alternate);
            let (header, frames) = s.read_application_frames(&writer.take_pending());
            assert!(
                header.destination_connection_id == alternate
                    && header.packet_number == probe_number + 1 + old_count
                    && !frames.is_empty(),
                "wrong packet on new socket {frames:?}"
            );
        }
    }
}

#[test]
fn test_migration_reverse_challenge() {
    for mode in
        ["same-packet", "challenge-first", "bundled", "next-packet", "wrong-reader", "busy", "closed", "replaced"]
    {
        let (s, _decoder, st) = decoder_write_session();
        s.creator.set_server_connection_id(ConnectionID::new(b"old"));
        let new = ConnectionID::new(b"new");
        let (path, validate, _) = start_migration_probe(&s, &new);
        let (m, w) = (s.migration().unwrap(), path.writer.clone());
        if mode == "busy" {
            // Leave a non-challenge probe in flight during promotion.
            assert!(
                s.write_path_probe(Some(&path), F_PATH_RESPONSE, b"previous", s.start()) && w.pending_len() == 1,
                "failed to prime the candidate writer"
            );
            w.take_pending();
        }
        let challenge = path_challenge(b"12345678");
        let mut frames = vec![validate, challenge.clone(), path_challenge(b"87654321")];
        match mode {
            "challenge-first" => frames.swap(0, 1),
            "bundled" => {
                frames.insert(0, QuicFrame { typ: F_STOP_SENDING, id: st.id, value: 0x10c, ..Default::default() })
            }
            "next-packet" | "wrong-reader" => frames.truncate(1),
            _ => {}
        }
        s.receive_test_frames(1, &frames).unwrap();
        if mode == "next-packet" {
            s.receive_test_frames(2, &[challenge.clone()]).unwrap();
        }
        if mode == "wrong-reader" {
            *m.receiving.borrow_mut() = Some(test_reader());
            s.has_path_challenge_in_current_packet.set(false);
            let f = s.connection.scoped_packet_flusher(s.start());
            QuicFramerVisitor::on_path_challenge_frame(&*s.connection, &challenge).unwrap();
            f.clear();
        }
        let saved = path.pending_response.borrow().clone();
        let want_saved = matches!(mode, "same-packet" | "closed" | "replaced").then(|| b"12345678".to_vec());
        assert_eq!(saved, want_saved, "saved a different or duplicate challenge ({mode})");
        m.receiving.take();
        if mode == "closed" {
            *s.err.borrow_mut() = Some(QuicError::Closed);
        }
        if mode == "replaced" {
            s.set_writer(&held_writer());
        }
        s.write_to_new_socket(s.start());
        assert!(path.pending_response.borrow().is_none(), "challenge survived the posted write ({mode})");
        if matches!(mode, "closed" | "replaced" | "busy") {
            assert!(
                w.pending_len() == 0 && s.writer().unwrap().pending_len() == 0,
                "sent on an unavailable path ({mode})"
            );
            continue;
        }
        assert_eq!(w.pending_len(), 1, "missing post-migration packet ({mode})");
        s.expect_client_id_length(&new);
        let (header, packet) = s.read_application_frames(&w.take_pending());
        assert_eq!(header.destination_connection_id, new, "response sent with previous CID");
        let responses: Vec<_> = packet.iter().filter(|f| f.typ == F_PATH_RESPONSE).collect();
        assert!(responses.iter().all(|f| *f.data == *b"12345678"), "replied to the wrong challenge");
        let want = !matches!(mode, "next-packet" | "wrong-reader") as usize;
        assert_eq!(responses.len(), want, "responses ({mode})");
    }
}

/// Both active IDs can be retired before the pending PATH_RESPONSE
/// arrives. A sole replacement belongs to the default path. Promoting
/// the probe with an empty destination ID would block further writes.
#[test]
fn test_path_validation_retires_both_ids_with_one_replacement() {
    let (s, c, peer) = path_test_session(true);
    s.create_stream(0);
    let (original, reader, writer) = (s.self_address.get(), s.reader(), s.writer());
    s.finish_start_probing(Some(c), s.start());
    let m = s.migration().unwrap();
    let path = m.validator.path().unwrap();
    finish_probe_write(&path);
    let challenge = m.validator.probing_data.get()[0];
    s.receive_connection_id(new_id(2, 2, b"fresh", 2));
    s.retire_connection_id_alarm().fire();
    let fresh = ConnectionID::new(b"fresh");
    assert!(
        s.server_id() == fresh
            && m.alternative.borrow().connection_id.is_empty()
            && s.stats.num_retire_connection_id_sent.get() == 2,
        "replacement ID did not go to the default path"
    );
    m.validator.on_path_response(&challenge, Some(&path.reader));
    assert!(
        path.validated.get() && peer.closes() == 1 && m.validator.path().is_none() && m.paths.borrow().is_empty(),
        "candidate with retired ID was promoted or left open"
    );
    s.assert_no_error();
    assert!(
        same_object(s.reader().as_ref(), reader.as_ref())
            && same_object(s.writer().as_ref(), writer.as_ref())
            && s.self_address.get() == original
            && !s.is_missing_destination_connection_id()
            && s.server_id() == fresh
            && s.reset_token()[0] == 2,
        "default path lost its replacement ID"
    );
}
